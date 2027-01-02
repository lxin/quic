// SPDX-License-Identifier: GPL-2.0-or-later
/* QUIC kernel implementation
 * (C) Copyright Red Hat Corp. 2023
 *
 * This file is part of the QUIC kernel implementation
 *
 * Outgoing frame queue management.
 *
 * Written or modified by:
 *    Xin Long <lucien.xin@gmail.com>
 */

#include "socket.h"

/* Return true a frame can not be transmitted based on congestion control and
 * Anti-Amplification.
 */
static bool quic_outq_limit_check(struct sock *sk, struct quic_frame *frame,
				  u8 level)
{
	struct quic_path_group *paths = quic_paths(sk);
	struct quic_packet *packet = quic_packet(sk);
	struct quic_outqueue *outq = quic_outq(sk);
	u8 path_id = quic_path_id(frame->path);
	struct quic_pnspace *space;
	struct quic_cong *cong;
	u32 len;

	/* If in single-packet mode, allow only one packet to transmit. */
	if (outq->single && outq->count)
		return true;

	if (quic_mp_prepare_path(sk, path_id))
		return true;
	quic_packet_config(sk, level, frame->path);

	len = packet->len + frame->len + frame->padding;
	/* Such packets are padded to 1200 bytes later. */
	if ((frame->level == QUIC_CRYPTO_INITIAL &&
	     quic_frame_ack_eliciting(frame->type)) ||
	    packet->path_validating || quic_mp_pad_path(sk, frame))
		len = max_t(u32, len, QUIC_MIN_UDP_PAYLOAD);

	/* Enforce congestion control for ack-eliciting frames except PING. */
	if (!outq->single && quic_frame_ack_eliciting(frame->type) &&
	    !quic_frame_ping(frame->type)) {
		cong = quic_cong(sk, path_id);
		space = quic_pnspace(sk, packet->level, path_id);
		if (quic_path_inflight(sk, space) + len > cong->window)
			return true;
	}

	/* rfc9000#section-21.1.1.1: Anti-amplification limit for server before
	 * path validation.
	 */
	if (quic_is_serv(sk)) {
		if (packet->path > 1)
			return quic_mp_ampl_blocked(paths, packet->path, len);
		if (!paths->validated &&
		    paths->ampl_sndlen + len > paths->ampl_rcvlen * 3) {
			paths->blocked = 1;
			return true;
		}
	}

	return false;
}

/* Flush any appended frames or coalesced/bundled packets. */
static int quic_outq_transmit_flush(struct sock *sk, gfp_t gfp)
{
	struct quic_packet *packet = quic_packet(sk);
	struct quic_outqueue *outq = quic_outq(sk);
	int count = outq->count;

	outq->count = 0;
	if (!quic_packet_empty(packet) &&
	    !quic_packet_create_and_xmit(sk, gfp) && packet->frames)
		count++;
	quic_packet_flush(sk);

	return count;
}

/* Finish the previous packet before checking the next path's window
 * and anti-amplification budget. Never coalesce across paths.
 */
static int quic_outq_flush_path(struct sock *sk, u8 slot, gfp_t gfp)
{
	struct quic_packet *packet = quic_packet(sk);
	int err;

	if (packet->path == slot || quic_packet_empty(packet))
		return 0;
	err = quic_packet_create_and_xmit(sk, gfp);
	if (err)
		return err;
	if (packet->frames)
		quic_outq(sk)->count++;
	return 0;
}

/* Preserve ordering on a delayed path while other paths make progress. */
static bool quic_outq_skip_path(struct sock *sk, u8 slot, u8 *blocked)
{
	struct quic_path_group *paths = quic_paths(sk);
	struct quic_outqueue *outq = quic_outq(sk);

	if (!paths->multipath_enabled || outq->single || outq->data_level)
		return false;
	*blocked |= BIT(quic_path_id(slot));
	return *blocked != GENMASK(paths->max_path_id, 0);
}

/* Transmits control frames at a given encryption level (Initial, Handshake,
 * 1-RTT)).
 */
static void quic_outq_transmit_ctrl(struct sock *sk, u8 level, gfp_t gfp)
{
	struct quic_packet *packet = quic_packet(sk);
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_frame *frame, *next;
	struct list_head *head;
	u8 blocked = 0;

	if (!quic_crypto(sk, level)->send_ready)
		return;

	quic_outq_send_acks(sk, level, gfp);

	head = &outq->control_list;
	list_for_each_entry_safe(frame, next, head, list) {
		if (!frame->level && level) /* Initial/Handshake before 1-RTT */
			break;
		if (frame->level != level)
			continue;
		if ((outq->single && frame->path != outq->single_path) ||
		    (blocked & BIT(quic_path_id(frame->path))))
			continue;
		if (quic_outq_flush_path(sk, frame->path, gfp))
			break;
		if (quic_outq_limit_check(sk, frame, level)) {
			if (quic_outq_skip_path(sk, frame->path, &blocked))
				continue;
			break;
		}
		if (quic_packet_tail(sk, frame))
			continue; /* Frame appended. */
		/* Flush already appended frames before processing this one. */
		if (quic_packet_create_and_xmit(sk, gfp))
			break;
		if (packet->frames)
			outq->count++;
		next = frame; /* Re-append this frame. */
	}
}

/* Applies pacing and Nagle’s algorithm. Returns true if sending should be
 * delayed, false if immediate send.
 */
static bool quic_outq_delay_check(struct sock *sk, u8 level, bool nodelay,
				  bool fin)
{
	struct quic_packet *packet = quic_packet(sk);
	struct quic_outqueue *outq = quic_outq(sk);
	u8 path_id = quic_path_id(packet->path);
	u32 inflight = outq->inflight;
	u64 pacing_time;

	if (level || outq->close_pending)
		return false; /* No delay for early data/closing conn */

	pacing_time = quic_cong(sk, path_id)->pacing_time;
	if (pacing_time > ktime_get_ns()) { /* Delay data TX in PACE timer. */
		quic_timer_start(sk, QUIC_TIMER_PACE, pacing_time);
		return true;
	}

	if (nodelay) /* If the frame is not the last part of a msg. */
		return false;
	/* If there’s already data queued in the packet, send immediately. */
	if (!quic_packet_empty(packet))
		return false;
	/* Outstanding probes on other paths must not delay a small write. */
	if (quic_paths(sk)->multipath_enabled)
		inflight = quic_path_inflight(sk,
					      quic_pnspace(sk, level, path_id));
	/* If Nagle is disabled via config, no data is in flight or the frame
	 * ends its stream (as for a TCP FIN, no more data can follow it), and
	 * MSG_MORE isn't set, allow immediate send.
	 */
	if ((outq->stream_data_nodelay || !inflight || fin) &&
	    !outq->force_delay)
		return false;
	/* If enough stream data is available to build a full-sized packet,
	 * send immediately.
	 */
	if (outq->stream_list_len >= quic_packet_max_payload(packet))
		return false;
	return true; /* Otherwise, delay sending to coalesce more data. */
}

/* Transmit application datagrams (QUIC DATAGRAM frames). */
static void quic_outq_transmit_dgram(struct sock *sk, gfp_t gfp)
{
	struct quic_packet *packet = quic_packet(sk);
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_frame *frame, *next;
	struct list_head *head;
	u8 blocked = 0;

	if (!quic_crypto(sk, outq->data_level)->send_ready)
		return;

	head = &outq->datagram_list;
	list_for_each_entry_safe(frame, next, head, list) {
		if ((outq->single && frame->path != outq->single_path) ||
		    (blocked & BIT(quic_path_id(frame->path))))
			continue;
		if (quic_outq_flush_path(sk, frame->path, gfp))
			break;
		if (quic_outq_limit_check(sk, frame, outq->data_level) ||
		    quic_outq_delay_check(sk, outq->data_level, true, false)) {
			if (quic_outq_skip_path(sk, frame->path, &blocked))
				continue;
			break;
		}
		if (quic_packet_tail(sk, frame))
			continue;
		if (quic_packet_create_and_xmit(sk, gfp))
			break;
		if (packet->frames)
			outq->count++;
		next = frame;
	}
}

/* Applies stream and connection-level flow control. Returns 1 if blocked, 0
 * otherwise.  Send a STREAM_DATA_BLOCKED or DATA_BLOCKED frame if blocked and
 * sndblock is true.
 */
int quic_outq_flow_control(struct sock *sk, struct quic_stream *stream,
			   u32 bytes, bool sndblock, gfp_t gfp)
{
	struct quic_outqueue *outq = quic_outq(sk);
	u8 blocked = 0, transmit = 0;
	u16 type;

	/* Check connection-level flow control. */
	if (outq->bytes + bytes <= outq->max_bytes)
		goto stream_out;

	/* Send a DATA_BLOCKED frame only after the previous one is ACKed, and
	 * max_bytes has been updated via a received MAX_DATA frame.
	 */
	if (!outq->max_bytes || outq->last_max_bytes < outq->max_bytes) {
		type = QUIC_FRAME_DATA_BLOCKED;
		if (sndblock && !outq->data_blocked &&
		    !quic_outq_transmit_frame(sk, type, outq, 0, true, gfp)) {
			outq->last_max_bytes = outq->max_bytes;
			outq->data_blocked = 1;
			transmit = 1;
		}
	}
	blocked = 1;

stream_out:
	/* Check stream-level flow control. */
	if (stream->send.bytes + bytes <= stream->send.max_bytes)
		goto out;

	/* Send a STREAM_DATA_BLOCKED frame only after the previous one is
	 * ACKed, and stream->send.max_bytes has been updated via a received
	 * MAX_STREAM_DATA frame.
	 */
	if (!stream->send.max_bytes ||
	    stream->send.last_max_bytes < stream->send.max_bytes) {
		type = QUIC_FRAME_STREAM_DATA_BLOCKED;
		if (sndblock && !stream->send.data_blocked &&
		    !quic_outq_transmit_frame(sk, type, stream, 0, true,
					      gfp)) {
			stream->send.last_max_bytes = stream->send.max_bytes;
			stream->send.data_blocked = 1;
			transmit = 1;
		}
	}
	blocked = 1;

out:
	if (transmit)
		quic_outq_transmit(sk, gfp);

	return blocked;
}

/* Returns available writable space considering stream limits if stream is set,
 * otherwise connection limits.
 */
u64 quic_outq_wspace(struct sock *sk, struct quic_stream *stream)
{
	struct quic_outqueue *outq = quic_outq(sk);
	int wspace = sk_stream_wspace(sk);
	u64 len;

	if (wspace <= 0 || outq->max_bytes <= outq->bytes)
		return 0;
	len = min_t(u64, wspace, outq->max_bytes - outq->bytes);

	if (!stream)
		return len;

	if (stream->send.max_bytes <= stream->send.bytes)
		return 0;

	return min_t(u64, len, stream->send.max_bytes - stream->send.bytes);
}

/* Sends stream data frames. */
static void quic_outq_transmit_stream(struct sock *sk, gfp_t gfp)
{
	struct quic_pnspace *space = quic_pnspace(sk, QUIC_CRYPTO_APP, 0);
	struct quic_stream_table *streams = quic_streams(sk);
	bool multipath = quic_paths(sk)->multipath_enabled;
	struct quic_packet *packet = quic_packet(sk);
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_frame *frame, *next;
	struct list_head *head;
	bool sent = false;
	u32 count = 0;

	/* Although frame->level is always App, stream data may need to be sent
	 * at App or Early level depending on key availability. Use
	 * outq->data_level to select the level.
	 */
	if (!quic_crypto(sk, outq->data_level)->send_ready)
		return;

	head = &outq->stream_list;
	list_for_each_entry_safe(frame, next, head, list) {
		if (count && frame->stream->send.deferred == streams->tx_round)
			continue;
		if (outq->single && frame->path != outq->single_path) {
			if (!multipath)
				continue;
			goto skip;
		}
		if (quic_outq_flush_path(sk, frame->path, gfp))
			break;
		if (quic_outq_limit_check(sk, frame, outq->data_level) ||
		    quic_outq_delay_check(sk, outq->data_level, frame->nodelay,
					  frame->stream_fin)) {
			if (!multipath || outq->single || outq->data_level)
				break;
skip:
			/* Preserve stream order during PTO too. */
			if (quic_stream_defer(streams, frame->stream, &count))
				continue;
			break;
		}
		if (quic_packet_tail(sk, frame)) {
			sent = true;
			outq->stream_list_len -= frame->len;
			continue;
		}
		if (quic_packet_create_and_xmit(sk, gfp))
			break;
		if (packet->frames)
			outq->count++;
		next = frame;
	}

	/* Bundle an ACK frame if there is a pending delayed ACK. */
	if (sent && space->sack_pending) {
		space->need_sack = 1;
		space->sack_path = 0;
		space->sack_pending = 0;
		quic_outq_transmit_ctrl(sk, QUIC_CRYPTO_APP, gfp);
	}
}

/* Sends pending frames at a specific encryption level from transmitted_list. */
static void quic_outq_transmit_old(struct sock *sk, u8 level, gfp_t gfp)
{
	struct quic_packet *packet = quic_packet(sk);
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_frame *frame, *next;
	struct list_head *head;

	head = &outq->transmitted_list;
	list_for_each_entry_safe(frame, next, head, list) {
		if (!frame->level && level)
			break;
		if (frame->level != level || frame->path != outq->single_path)
			continue;
		if (!quic_frame_retransmittable(frame->type))
			continue;
		if (!quic_crypto(sk, frame->level)->send_ready)
			break;
		if (quic_outq_flush_path(sk, frame->path, gfp))
			break;
		if (quic_outq_limit_check(sk, frame, level))
			break;
		if (quic_packet_tail(sk, frame))
			continue;
		if (quic_packet_create_and_xmit(sk, gfp))
			break;
		if (packet->frames)
			outq->count++;
		next = frame;
	}
}

/* Sends all pending frames from outqueue. Returns the number of ACK-eliciting
 * packets sent.
 */
int quic_outq_transmit(struct sock *sk, gfp_t gfp)
{
	quic_outq_transmit_ctrl(sk, QUIC_CRYPTO_INITIAL, gfp);
	quic_outq_transmit_ctrl(sk, QUIC_CRYPTO_HANDSHAKE, gfp);
	quic_outq_transmit_ctrl(sk, QUIC_CRYPTO_APP, gfp);

	quic_outq_transmit_dgram(sk, gfp);
	quic_outq_transmit_stream(sk, gfp);

	return quic_outq_transmit_flush(sk, gfp);
}

/* Transmits at most one packet at the specified encryption level. */
static int quic_outq_transmit_single(struct sock *sk, u8 level, u8 path_id,
				     gfp_t gfp)
{
	struct quic_outqueue *outq = quic_outq(sk);

	outq->single = 1; /* Mark single-packet transmission. */
	outq->single_path = quic_slot_id(path_id);
	quic_outq_transmit_ctrl(sk, level, gfp);

	if (level == QUIC_CRYPTO_APP) {
		/* Transmit DATAGRAM and STREAM frames at app level. */
		quic_outq_transmit_dgram(sk, gfp);
		quic_outq_transmit_stream(sk, gfp);
	}

	/* Try sending frames in transmitted_list if no new frame was packed. */
	quic_outq_transmit_old(sk, level, gfp);
	outq->single = 0;

	return quic_outq_transmit_flush(sk, gfp);
}

/* Frees socket send memory resources. */
static void quic_outq_data_wfree(int len, struct sock *sk)
{
	if (!len)
		return;

	WARN_ON_ONCE(refcount_sub_and_test(len, &sk->sk_wmem_alloc));
	sk_wmem_queued_add(sk, -len);
	sk_mem_uncharge(sk, len);

	if (sk->sk_socket && sk_stream_is_writeable(sk) &&
	    test_and_clear_bit(SOCK_NOSPACE, &sk->sk_socket->flags))
		sk->sk_write_space(sk);
}

/* Charges memory to socket for new frame. */
static void quic_outq_data_wcharge(int len, struct sock *sk)
{
	if (!len)
		return;

	refcount_add(len, &sk->sk_wmem_alloc);
	sk_wmem_queued_add(sk, len);
	sk_mem_charge(sk, len);
}

static void quic_outq_wcharge(struct quic_frame *frame, struct sock *sk)
{
	struct quic_outqueue *outq = quic_outq(sk);

	outq->unsent_bytes += frame->bytes;
	outq->unacked_bytes += frame->bytes;
	quic_outq_data_wcharge(quic_frame_size(frame), sk);
}

/* Appends data to an existing stream frame at the tail of the stream_list if
 * possible.
 */
int quic_outq_stream_append(struct sock *sk, struct quic_msginfo *info,
			    bool pack)
{
	struct quic_stream_table *streams = quic_streams(sk);
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_stream *stream = info->stream;
	struct quic_frame *frame;
	struct list_head *head;
	int len, bytes;

	head = &outq->stream_list;
	if (list_empty(head))
		return -ENOENT;
	/* Append only if it's the same stream, the frame is last part of a msg
	 * (i.e., !nodelay) and it hasn't been transmitted yet (number < 0).
	 */
	frame = list_last_entry(head, struct quic_frame, list);
	if (frame->stream != stream || frame->nodelay || frame->number >= 0 ||
	    frame->path != quic_slot_id(info->path_id))
		return -EINVAL;

	len = frame->len;
	bytes = quic_frame_stream_append(sk, frame, info, pack);
	/* If append failed or this was a size probe, return immediately. */
	if (bytes < 0 || !pack)
		return bytes;

	/* If FIN bit is now set and the stream was in SEND state, mark it SENT
	 * and clear active_stream_id if it matches.
	 */
	if (frame->type & QUIC_STREAM_BIT_FIN &&
	    stream->send.state == QUIC_STREAM_SEND_STATE_SEND) {
		if (streams->active_stream_id == stream->id)
			streams->active_stream_id = -1;
		stream->send.state = QUIC_STREAM_SEND_STATE_SENT;
	}

	/* Update accounting. */
	stream->send.bytes += bytes;

	outq->bytes += bytes;
	outq->stream_list_len += (frame->len - len);
	outq->unsent_bytes += bytes;
	outq->unacked_bytes += bytes;
	quic_outq_data_wcharge(bytes, sk);

	return bytes;
}

/* Queues a stream frame at the tail of the stream list and optionally triggers
 * transmission.
 */
void quic_outq_stream_tail(struct sock *sk, struct quic_frame *frame, bool cork)
{
	struct quic_stream_table *streams = quic_streams(sk);
	struct quic_stream *stream = frame->stream;
	struct quic_outqueue *outq = quic_outq(sk);

	/* rfc9000#section-3.1:
	 *
	 * Sending the first STREAM or STREAM_DATA_BLOCKED frame causes a
	 * sending part of a stream to enter the "Send" state.
	 *
	 * After the application indicates that all stream data has been sent
	 * and a STREAM frame containing the FIN bit is sent, the sending part
	 * of the stream enters the "Data Sent" state.
	 */
	if (stream->send.state == QUIC_STREAM_SEND_STATE_READY)
		stream->send.state = QUIC_STREAM_SEND_STATE_SEND;

	if (frame->type & QUIC_STREAM_BIT_FIN &&
	    stream->send.state == QUIC_STREAM_SEND_STATE_SEND) {
		/* Clear active_stream_id if it matches the finished stream. */
		if (streams->active_stream_id == stream->id)
			streams->active_stream_id = -1;
		stream->send.state = QUIC_STREAM_SEND_STATE_SENT;
	}

	/* Update accounting. */
	stream->send.frags++;
	stream->send.bytes += frame->bytes;

	outq->bytes += frame->bytes;
	outq->stream_list_len += frame->len;
	quic_outq_wcharge(frame, sk);

	list_add_tail(&frame->list, &outq->stream_list);
	if (!cork) /* If not corked, trigger transmission immediately. */
		quic_outq_transmit(sk, GFP_KERNEL);
}

/* Queues a datagram frame at the tail of the datagram list and optionally
 * transmits.
 */
void quic_outq_dgram_tail(struct sock *sk, struct quic_frame *frame, bool cork)
{
	quic_outq_wcharge(frame, sk);
	list_add_tail(&frame->list, &quic_outq(sk)->datagram_list);
	if (!cork)
		quic_outq_transmit(sk, GFP_KERNEL);
}

/* Map level 0 (QUIC_CRYPTO_APP) to lowest priority. */
static u8 quic_level_prio(u8 level)
{
	return level ?: QUIC_CRYPTO_MAX;
}

static u8 quic_frame_prio(u16 type)
{
	return !quic_frame_ping(type) * (1 + quic_frame_ack_eliciting(type));
}

/* Queues a control frame in control_list in correct order and optionally
 * transmits.
 */
void quic_outq_ctrl_tail(struct sock *sk, struct quic_frame *frame, bool cork,
			 gfp_t gfp)
{
	struct list_head *head = &quic_outq(sk)->control_list;
	u8 f_prio, p_prio, frame_prio;
	struct quic_frame *pos;

	/* Insert frame in priority order:
	 *
	 *   Initial (level == 1) > Handshake (level == 2) > Application
	 *   (level == 0); At same level: Ping > Non-ack-eliciting >
	 *   Ack-eliciting.
	 */
	f_prio = quic_level_prio(frame->level);
	frame_prio = quic_frame_prio(frame->type);
	list_for_each_entry(pos, head, list) {
		p_prio = quic_level_prio(pos->level);

		if (f_prio > p_prio)
			continue;
		if (f_prio < p_prio) {
			head = &pos->list;
			break;
		}
		if (frame_prio < quic_frame_prio(pos->type)) {
			head = &pos->list;
			break;
		}
	}

	quic_outq_wcharge(frame, sk);
	list_add_tail(&frame->list, head);
	if (!cork)
		quic_outq_transmit(sk, gfp);
}

/* Inserts a frame into transmitted_list in order by level and number (first
 * transmission).
 */
void quic_outq_transmitted_tail(struct sock *sk, struct quic_frame *frame)
{
	struct list_head *head = &quic_outq(sk)->transmitted_list;
	struct quic_frame *pos;
	u8 f_prio, p_prio;

	/* Insert frame in priority order:
	 *
	 *   Initial (level == 1) > Handshake (level == 2) > Application
	 *   (level == 0); At same level: first transmission less >
	 *   first transmission greater.
	 */
	f_prio = quic_level_prio(frame->level);
	list_for_each_entry_reverse(pos, head, list) {
		p_prio = quic_level_prio(pos->level);

		if (f_prio < p_prio)
			continue;
		if (f_prio > p_prio) {
			head = &pos->list;
			break;
		}
		if (frame->number >= pos->number) {
			head = &pos->list;
			break;
		}
	}

	frame->transmitted = 1; /* Mark as in transmitted_list. */
	list_add(&frame->list, head);
}

/* Inserts a sent packet into packet_sent_list in order by level. */
void quic_outq_packet_sent_tail(struct sock *sk, struct quic_packet_sent *sent)
{
	struct list_head *head = &quic_outq(sk)->packet_sent_list;
	struct quic_packet_sent *pos;
	struct quic_pnspace *space;
	u8 s_prio, p_prio;

	space = quic_pnspace(sk, sent->level, sent->path_id);
	/* Insert sent packet in priority order:
	 *
	 *   Initial (level == 1) > Handshake (level == 2) > Application
	 *   (level == 0).
	 */
	if (sent->level) {
		s_prio = quic_level_prio(sent->level);
		list_for_each_entry(pos, head, list) {
			p_prio = quic_level_prio(pos->level);

			if (s_prio > p_prio)
				continue;
			if (s_prio < p_prio) {
				head = &pos->list;
				break;
			}
		}
	}
	list_add_tail(&sent->list, head);
	list_add_tail(&sent->space_list, &space->sent_list);
}

/* Transmit a probe packet (PING frame with padding) to assist with PLPMTUD. */
void quic_outq_transmit_probe(struct sock *sk, gfp_t gfp)
{
	struct quic_pnspace *space = quic_pnspace(sk, QUIC_CRYPTO_APP, 0);
	struct quic_path_group *paths = quic_paths(sk);
	u32 taglen = quic_packet(sk)->taglen;
	struct quic_probeinfo info = {};
	u32 pathmtu;

	if (!quic_is_established(sk) ||
	    quic_path(paths, 0)->abandoned)
		return;

	/* Save the packet number used for confirming the probe via ACK. */
	pathmtu = quic_path_pl_send(paths, space->next_pn);
	if (pathmtu) /* Pathmtu may drop if probe failures exceeds. */
		quic_packet_mss_update(sk, pathmtu + taglen, 0);
	/* Set probe packet size and encryption level. */
	info.size = paths->pl.probe_size;
	info.level = QUIC_CRYPTO_APP;
	if (quic_outq_transmit_frame(sk, QUIC_FRAME_PING, &info, 0, false, gfp))
		paths->pl.number = 0;

	/* Restart the PLPMTUD timer for future probes if this one fails. */
	quic_timer_reset(sk, QUIC_TIMER_PMTU, paths->plpmtud_interval);
}

/* Queue and send a CONNECTION_CLOSE frame to terminate the connection.
 *
 * rfc9000#section-10.2.3: send the close at every level we still have send
 * keys for, so the peer can process at least one.  Keys of a level are
 * discarded once the peer is known to process the next one.
 */
void quic_outq_transmit_close(struct sock *sk, u16 frame, u32 errcode,
			      gfp_t gfp)
{
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_connection_close c = {};
	u8 i;

	if (errcode) {
		c.errcode = errcode;
		c.frame = frame;
		quic_inq_event_recv(sk, QUIC_EVENT_CONNECTION_CLOSE, &c,
				    sizeof(c), gfp);
		outq->close_errcode = errcode;
		outq->close_frame = frame;
		/* Drop any stale app-set phrase from this transport close. */
		kfree(outq->close_phrase);
		outq->close_phrase = NULL;
	}

	for (i = 0; i <= QUIC_CRYPTO_HANDSHAKE; i++) {
		if (!quic_crypto(sk, i)->send_ready)
			continue;
		quic_outq_transmit_frame(sk, QUIC_FRAME_CONNECTION_CLOSE, &i, 0,
					 true, gfp);
	}

	quic_outq_transmit(sk, gfp); /* Flush the queued close frames. */
	quic_set_state(sk, QUIC_SS_CLOSED);
}

/* Send an application-initiated close, typically from close() or shutdown().
 *
 * CONNECTION_CLOSE_APP is sent once the handshake is confirmed; before that
 * it is not allowed in Initial and Handshake packets, so fall back to
 * quic_outq_transmit_close().
 */
void quic_outq_transmit_app_close(struct sock *sk)
{
	struct quic_outqueue *outq = quic_outq(sk);
	u8 level = QUIC_CRYPTO_APP;
	gfp_t gfp = GFP_KERNEL;

	if (quic_is_closed(sk) || quic_is_listen(sk))
		return;

	if (!quic_is_confirmed(sk)) {
		/* Keep a TLS alert (rfc9001#section-4.8). */
		if (outq->close_errcode < QUIC_TRANSPORT_ERROR_CRYPTO ||
		    outq->close_errcode > QUIC_TRANSPORT_ERROR_CRYPTO + 0xff)
			outq->close_errcode = QUIC_TRANSPORT_ERROR_APPLICATION;
		quic_outq_transmit_close(sk, 0, 0, GFP_KERNEL);
		return;
	}

	outq->close_pending = 1;
	quic_outq_transmit(sk, gfp); /* Flush before sending close frame. */
	quic_outq_transmit_frame(sk, QUIC_FRAME_CONNECTION_CLOSE_APP, &level, 0,
				 false, gfp);
}

/* Processes frames in a sent packet that have been ACKed. */
static void quic_outq_psent_sack_frames(struct sock *sk,
					struct quic_packet_sent *sent,
					gfp_t gfp)
{
	struct quic_outqueue *outq = quic_outq(sk);
	int len = 0, bytes = 0, i;
	struct quic_frame *frame;

	/* Release all frames held in this sent packet. */
	for (i = 0; i < sent->frames; i++) {
		frame = sent->frame_array[i];
		if (list_empty(&frame->list)) {
			/* It is already ACKed by another packet: just drop
			 * reference held in frame_array.
			 */
			quic_frame_put(frame);
			continue;
		}
		quic_frame_put(frame); /* Drop reference held in frame_array. */

		len += quic_frame_size(frame);
		bytes += frame->bytes;
		/* Remove from send/transmitted list and release reference. */
		if (!frame->transmitted && quic_frame_stream(frame->type))
			outq->stream_list_len -= frame->len;
		list_del_init(&frame->list);
		frame->transmitted = 0;
		quic_frame_ack(sk, frame, gfp);
	}
	outq->unacked_bytes -= bytes;
	quic_outq_data_wfree(len, sk);
}

/* Confirms the path probe and triggers PLPMTUD state machine. */
static void quic_outq_path_confirm(struct sock *sk, u8 level, s64 largest,
				   s64 smallest, gfp_t gfp)
{
	struct quic_path_group *paths = quic_paths(sk);
	bool raise_timer, complete;
	u32 pathmtu, intv;

	/* Check if this packet number confirms PLPMTUD probe in APP level. */
	if (level != QUIC_CRYPTO_APP ||
	    !quic_path_pl_confirm(paths, largest, smallest))
		return;

	/* Get new path MTU and check if raise timer is needed. */
	pathmtu = quic_path_pl_recv(paths, &raise_timer, &complete);
	if (pathmtu) {
		pathmtu += quic_packet_taglen(quic_packet(sk));
		quic_packet_mss_update(sk, pathmtu, 0);
	}
	if (!complete) /* Continue sending probe if PLPMTUD incomplete. */
		quic_outq_transmit_probe(sk, gfp);
	if (raise_timer) { /* Reset the probe timer as raise timer if needed. */
		intv = paths->plpmtud_interval * QUIC_PMTUD_RAISE_TIMER_FACTOR;
		quic_timer_reset(sk, QUIC_TIMER_PMTU, intv);
	}
}

/* rfc9002#appendix-A.8 PeerCompletedAddressValidation(): a server validates the
 * peer address implicitly (always true); a client only once the peer has acked
 * a Handshake or 1-RTT packet (tracked by paths->validated).
 */
static bool quic_outq_peer_validated(struct sock *sk)
{
	return quic_is_serv(sk) || quic_paths(sk)->validated;
}

/* Update the timeouts derived from the PTO after an RTT sample.
 *
 * rfc9000#section-10.1: the idle timeout is at least three times the
 * current PTO, which includes max_ack_delay once confirmed.  inq->timeout
 * is separate from the max_idle_timeout parameter, so raise it here.
 */
static void quic_outq_sync_timeouts(struct sock *sk, u32 pto, u8 level,
				    struct quic_pnspace *space)
{
	struct quic_inqueue *inq = quic_inq(sk);

	space->max_time_limit = pto * 2;
	if (level != QUIC_CRYPTO_APP || !quic_paths(sk)->multipath_enabled)
		quic_crypto(sk, level)->key_update_time = pto * 2;

	if (!inq->timeout)
		return;
	if (quic_is_confirmed(sk))
		pto += quic_outq(sk)->max_ack_delay;
	inq->timeout = max(inq->timeout, pto * 3);
}

/* rfc9002#section-a.7: OnAckReceived()
 *
 * Process ACK reception for transmitted packets: This function identifies
 * newly acknowledged packets in the specified packet number space, updates
 * congestion control and RTT measurements, removes acknowledged packets from
 * tracking, and adjusts send window and pacing accordingly.
 */
void quic_outq_transmitted_sack(struct sock *sk, u8 level, u8 path_id,
				struct quic_ack_range *ranges, int nr,
				u32 ack_delay, u64 *largest_time, gfp_t gfp)
{
	struct quic_pnspace *space = quic_pnspace(sk, level, path_id);
	struct quic_cong *cong = quic_cong(sk, path_id);
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_packet_sent *sent, *prev;
	u32 window = cong->window;
	struct list_head *head;
	u32 acked = 0;
	int i;

	if (quic_path(quic_paths(sk), path_id)->abandoned)
		return;

	/* Confirm a PLPMTUD probe per range. */
	if (!path_id) {
		for (i = 0; i < nr; i++)
			quic_outq_path_confirm(sk, level, ranges[i].largest,
					       ranges[i].smallest, gfp);
	}

	head = &space->sent_list;

	/* Skip the descending scan if the largest ACKed is below the smallest
	 * outstanding packet at this level (the first same-level list entry).
	 */
	if (!list_empty(head)) {
		sent = list_first_entry(head, struct quic_packet_sent,
					space_list);
		if (ranges[0].largest < sent->number)
			return;
	}

	/* List and ranges are both descending; walk the list once, advancing
	 * through the ranges instead of rescanning per range.
	 */
	i = 0;
	list_for_each_entry_safe_reverse(sent, prev, head, space_list) {
		while (i < nr && sent->number < ranges[i].smallest)
			i++; /* skip ranges above this packet */
		if (i == nr)
			break; /* below all ranges */
		if (sent->number > ranges[i].largest)
			continue; /* in a gap */

		outq->inflight -= sent->len;
		space->inflight -= sent->len;
		/* Process the frames contained in the acknowledged packet. */
		quic_outq_psent_sack_frames(sk, sent, gfp);

		/* rfc9000#section-13.4.2:
		 *
		 * To perform ECN validation for a new path:
		 *
		 * The endpoint monitors whether all packets sent with an ECT
		 * codepoint are eventually deemed lost, indicating that ECN
		 * validation has failed.
		 */
		quic_pnspace_inc_ecn_acked(space, sent->ecn);

		if (largest_time && !*largest_time)
			*largest_time = sent->sent_time;

		if (sent->number == ranges[0].largest) {
			/* Update RTT if largest acknowledged is newly ACKed. */
			quic_cong_rtt_update(cong, sent->sent_time, ack_delay);
			quic_outq_sync_timeouts(sk, cong->pto, level, space);
		}
		/* Call cong.on_packet_acked(). */
		quic_cong_on_packet_acked(cong, sent->sent_time, sent->len,
					  sent->number);

		/* Mark the previous packet as a gap boundary if it is from the
		 * same level. This prevents persistent congestion detection
		 * from spanning an ACKed packet.
		 */
		if (!list_is_first(&sent->space_list, head))
			prev->gap = 1;

		acked += sent->len;
		list_del(&sent->list);
		list_del(&sent->space_list);
		kfree(sent);
	}
	if (!acked)
		return;

	if (window != cong->window)
		quic_outq_sync_window(sk);

	/* Reset pto_count unless the client is unsure if the server has
	 * validated the client's address.
	 */
	if (quic_outq_peer_validated(sk)) {
		outq->pto_count = 0;
		space->pto_count = 0;
	}
	quic_cong_pace_update(cong, READ_ONCE(sk->sk_max_pacing_rate));
}

static void quic_outq_psent_list_purge(struct sock *sk, u8 level, gfp_t gfp)
{
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_packet_sent *sent, *next;
	struct quic_pnspace *space;

	list_for_each_entry_safe(sent, next, &outq->packet_sent_list, list) {
		if (level != QUIC_CRYPTO_MAX && level != sent->level)
			continue;

		space = quic_pnspace(sk, sent->level, sent->path_id);
		space->inflight -= sent->len;
		outq->inflight -= sent->len;
		quic_outq_psent_sack_frames(sk, sent, gfp);

		list_del(&sent->list);
		list_del(&sent->space_list);
		kfree(sent);
	}
}

/* Purge frames from a list, filtered by stream or crypto level. */
static void quic_outq_list_purge_level(struct sock *sk, struct list_head *head,
				       struct quic_stream *stream, u8 level)
{
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_frame *frame, *next;
	int len = 0, bytes = 0;

	list_for_each_entry_safe(frame, next, head, list) {
		if (stream) {
			if (frame->stream != stream)
				continue;
			/* Purge the frames only after the corresponding stream
			 * side closes. An unacked RESET_STREAM must survive
			 * until its own ack, so a peer reset cannot drop it.
			 */
			if (quic_frame_recv_ctrl(frame->type)) {
				if (stream->recv.state <
				    QUIC_STREAM_RECV_STATE_RECVD)
					continue;
			} else if (stream->send.state <
				   QUIC_STREAM_SEND_STATE_RECVD ||
				   frame->type == QUIC_FRAME_RESET_STREAM) {
				continue;
			}
		} else if (level != QUIC_CRYPTO_MAX) {
			if (frame->level != level)
				continue;
		}

		if (head == &outq->stream_list)
			outq->stream_list_len -= frame->len;
		if (frame->number < 0)
			outq->unsent_bytes -= frame->bytes;

		len += quic_frame_size(frame);
		bytes += frame->bytes;
		list_del_init(&frame->list);
		quic_frame_put(frame);
	}
	outq->unacked_bytes -= bytes;
	quic_outq_data_wfree(len, sk);
}

/* Purge frames from an outq list: only those for a given stream, or all if
 * stream is NULL.
 */
void quic_outq_list_purge(struct sock *sk, struct list_head *head,
			  struct quic_stream *stream)
{
	quic_outq_list_purge_level(sk, head, stream, QUIC_CRYPTO_MAX);
}

/* rfc9002#section-a.11: OnPacketNumberSpaceDiscarded()
 *
 * Discard the Initial or Handshake packet number space: drop the space's keys,
 * remove its still-outstanding packets from bytes in flight (without treating
 * them as acknowledged), reset the space's loss detection state, and re-arm the
 * loss detection timer.
 */
void quic_outq_space_discard(struct sock *sk, u8 level, gfp_t gfp)
{
	struct quic_pnspace *space = quic_pnspace(sk, level, 0);
	struct quic_crypto *crypto = quic_crypto(sk, level);
	struct quic_outqueue *outq = quic_outq(sk);

	/* Already discarded, e.g. on a retransmitted HANDSHAKE_DONE: do not
	 * reset the PTO backoff again.
	 */
	if (crypto->discarded)
		return;

	quic_outq_psent_list_purge(sk, level, gfp);
	quic_outq_list_purge_level(sk, &outq->control_list, NULL, level);
	quic_outq_list_purge_level(sk, &outq->transmitted_list, NULL, level);
	quic_crypto_discard(crypto);

	outq->pto_count = 0;
	space->loss_time = 0;
	space->last_sent_time = 0;
	quic_outq_update_loss_timer(sk);
}

/* rfc9002#section-a.8: GetLossTimeAndSpace()
 *
 * Find the earliest loss detection timer among the packet number spaces:
 * Initial, Handshake, and Application. Return the earliest loss time and
 * update the level and path ID to indicate its packet number space.
 */
static u64 quic_outq_get_loss_time(struct sock *sk, u8 *level, u8 *path_id)
{
	struct quic_pnspace *s;
	u64 time, t;
	u8 id;

	/* Start with Initial packet number space loss time. */
	s = quic_pnspace(sk, QUIC_CRYPTO_INITIAL, 0);
	t = s->loss_time;
	time = t;
	*level = QUIC_CRYPTO_INITIAL;
	*path_id = 0;

	/* Check Handshake packet number space for an earlier loss time. */
	s = quic_pnspace(sk, QUIC_CRYPTO_HANDSHAKE, 0);
	t = s->loss_time;
	if (t && (!time || time > t)) {
		time = t;
		*level = QUIC_CRYPTO_HANDSHAKE;
	}

	/* Check App packet number space for an even earlier loss time. */
	quic_for_each_path(quic_paths(sk), id, 0) {
		s = quic_pnspace(sk, QUIC_CRYPTO_APP, id);
		if (!s)
			continue;
		t = s->loss_time;
		if (t && (!time || time > t)) {
			time = t;
			*level = QUIC_CRYPTO_APP;
			*path_id = id;
		}
	}

	return time;
}

/* rfc9002#section-a.8: GetPtoTimeAndSpace()
 *
 * Calculate the earliest Probe Timeout (PTO) expiration time across packet
 * number spaces.  Returns the time at which the PTO expires and updates the
 * level indicating the packet number space associated with the PTO timer.
 */
static u64 quic_outq_get_pto_time(struct sock *sk, u8 *level, u8 *path_id)
{
	u64 duration, t, time = 0, now = quic_ktime_get_us();
	struct quic_path_group *paths = quic_paths(sk);
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_pnspace *s;
	u8 id;

	/* PTO duration scaled by (2 ^ pto_count). */
	duration = (u64)quic_cong(sk, 0)->pto * BIT(outq->pto_count);

	*path_id = 0;

	/* Check Initial packet space PTO expiration time. */
	s = quic_pnspace(sk, QUIC_CRYPTO_INITIAL, 0);
	if (s->inflight) {
		t = s->last_sent_time + duration;
		time = t;
		*level = QUIC_CRYPTO_INITIAL;
	}

	/* Check Handshake packet space PTO expiration and choose earliest. */
	s = quic_pnspace(sk, QUIC_CRYPTO_HANDSHAKE, 0);
	if (s->inflight) {
		t = s->last_sent_time + duration;
		if (!time || time > t) {
			time = t;
			*level = QUIC_CRYPTO_HANDSHAKE;
		}
	}

	if (time)
		return time;

	/* rfc9002#section-6.2.2.1: until validated, a client keeps a PTO armed
	 * to unblock the server, even with no Initial/Handshake packet in
	 * flight (e.g.  only 0-RTT data), and only while it still has keys to
	 * send the probe.
	 */
	if (!quic_is_confirmed(sk) &&
	    !quic_is_serv(sk) && !quic_paths(sk)->validated) {
		if (quic_crypto(sk, QUIC_CRYPTO_HANDSHAKE)->send_ready)
			*level = QUIC_CRYPTO_HANDSHAKE;
		else if (quic_crypto(sk, QUIC_CRYPTO_INITIAL)->send_ready)
			*level = QUIC_CRYPTO_INITIAL;
		else
			return 0;
		return now + duration;
	}

	/* rfc9002#section-6.2.1: no 1-RTT PTO before handshake confirmation. */
	if (!quic_is_confirmed(sk))
		return time;

	/* Check Application packet space PTO expiration time. */
	quic_for_each_path(paths, id, 0) {
		s = quic_pnspace(sk, QUIC_CRYPTO_APP, id);
		if (!s || !s->inflight || quic_path(paths, id)->blocked)
			continue;
		duration = (u64)quic_cong(sk, id)->pto + outq->max_ack_delay;
		t = s->last_sent_time + duration * BIT(s->pto_count);
		if (!time || time > t) {
			time = t;
			*level = QUIC_CRYPTO_APP;
			*path_id = id;
		}
	}

	return time;
}

/* rfc9002#section-a.8: SetLossDetectionTimer()
 *
 * Update the loss detection timer for the socket based on the earliest loss
 * time or PTO. If no loss time is found, and (no inflight packets exist with
 * path validated OR path is blocked due to anti-amplification limit), stop the
 * loss timer. Otherwise, set it to the earliest PTO time.
 */
void quic_outq_update_loss_timer(struct sock *sk)
{
	u64 t = jiffies_to_usecs(1), time, now = quic_ktime_get_us();
	struct quic_path_group *paths = quic_paths(sk);
	struct quic_outqueue *outq = quic_outq(sk);
	u8 path_id;
	u8 level;

	time = quic_outq_get_loss_time(sk, &level, &path_id);
	if (time)
		goto out;

	if ((!outq->inflight && quic_outq_peer_validated(sk)) || paths->blocked)
		return quic_timer_stop(sk, QUIC_TIMER_LOSS);

	time = quic_outq_get_pto_time(sk, &level, &path_id);
	if (!time)
		return quic_timer_stop(sk, QUIC_TIMER_LOSS);

out:
	if (time > now + t)
		t = min_t(u64, time - now, U32_MAX);
	quic_timer_reset(sk, QUIC_TIMER_LOSS, t);
}

/* Syncs the congestion window with the socket send buffer size.  Called after
 * congestion control updates the window.
 */
void quic_outq_sync_window(struct sock *sk)
{
	struct quic_outqueue *outq = quic_outq(sk);
	u32 window = quic_outq_window(sk);
	int sndbuf;

	if (outq->window == window)
		return;
	outq->window = window;

	if (!window || (sk->sk_userlocks & SOCK_SNDBUF_LOCK))
		return;

	/* Dynamically adjust sk_sndbuf based on the congestion window,
	 * but enforce the system-wide limit from sysctl_quic_wmem[2].
	 */
	sndbuf = min_t(u64, (u64)window * 4, READ_ONCE(sysctl_quic_wmem[2]));
	WRITE_ONCE(sk->sk_sndbuf, sndbuf);
	if (sk_stream_wspace(sk) > 0)
		sk->sk_write_space(sk); /* Wake blocked senders */
}

/* Put the timeout frame back to the corresponding outqueue for transmitting. */
static void quic_outq_retransmit_frame(struct sock *sk,
				       struct quic_frame *frame,
				       struct quic_frame **last)
{
	bool stream = quic_frame_stream(frame->type);
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_frame *pos;
	struct list_head *head;
	u8 f_prio, p_prio;

	head = &outq->control_list;
	if (stream) {
		head = &outq->stream_list;

		outq->stream_list_len += frame->len;
	}

	/* Insert frame in priority order, matching quic_outq_ctrl_tail():
	 *
	 *   Initial (level == 1) > Handshake (level == 2) > Application
	 *   (level == 0); at same level: lower packet number first, then
	 *   not-yet-sent (number < 0) last.  A retransmitted frame is always
	 *   ack-eliciting, so keep it behind any higher-priority (Ping,
	 *   Non-ack-eliciting) frame already queued.
	 */
	f_prio = quic_level_prio(frame->level);
	/* A loss batch normally arrives in first transmission order. */
	pos = last[stream];
	if (!pos || pos->level != frame->level || pos->number > frame->number)
		pos = list_entry(head, struct quic_frame, list);
	last[stream] = frame;
	list_for_each_entry_continue(pos, head, list) {
		p_prio = quic_level_prio(pos->level);

		if (f_prio > p_prio)
			continue;
		if (f_prio < p_prio) {
			head = &pos->list;
			break;
		}
		if (!stream && (quic_frame_ping(pos->type) ||
				!quic_frame_ack_eliciting(pos->type)))
			continue;
		if (pos->number < 0 || frame->number < pos->number) {
			head = &pos->list;
			break;
		}
	}
	list_add_tail(&frame->list, head);
	QUIC_INC_STATS(sock_net(sk), QUIC_MIB_FRM_RETRANS);
}

/* Retransmits retransmittable frames from a sent packet.  Called when a packet
 * is declared lost.
 */
static void quic_outq_psent_retransmit_frames(struct sock *sk,
					      struct quic_packet_sent *sent,
					      struct quic_frame **last)
{
	struct quic_outqueue *outq = quic_outq(sk);
	int len = 0, bytes = 0, i;
	struct quic_frame *frame;

	for (i = 0; i < sent->frames; i++) {
		frame = sent->frame_array[i];
		if (list_empty(&frame->list)) { /* ACKed by another packet. */
			quic_frame_put(frame);
			continue;
		}
		quic_frame_put(frame);

		if (!frame->transmitted)
			continue;  /* Already in queue for transmitting. */

		list_del_init(&frame->list);
		if (!quic_frame_retransmittable(frame->type)) {
			len += quic_frame_size(frame);
			bytes += frame->bytes;
			quic_frame_put(frame);
			continue;
		}
		/* Clear transmitted bit and enqueue for transmitting. */
		frame->transmitted = 0;
		quic_outq_retransmit_frame(sk, frame, last);
	}
	outq->unacked_bytes -= bytes;
	quic_outq_data_wfree(len, sk);
}

/* rfc9002#section-a.10: DetectAndRemoveLostPackets()
 *
 * Identify and mark packets as lost in the specified packet number space.
 * This function scans sent packets and moves those considered lost back to the
 * send queue. It updates loss time, congestion control state, inflight bytes,
 * and the send window accordingly.  Returns true if a packet was lost.
 */
bool quic_outq_retransmit_mark(struct sock *sk, u8 level, u8 path_id)
{
	struct quic_pnspace *space = quic_pnspace(sk, level, path_id);
	s64 probe = path_id ? 0 : quic_paths(sk)->pl.number;
	struct quic_cong *cong = quic_cong(sk, path_id);
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_packet_sent *sent, *next;
	s64 max = space->max_pn_acked_seen;
	struct quic_frame *last[2] = {};
	u64 delay = cong->loss_delay;
	u32 window = cong->window;
	bool lost = false;

	space->loss_time = 0;
	cong->time = quic_ktime_get_us();

	/* Reset persistent congestion tracking for this round. */
	cong->pc_start_time = 0;
	cong->pc_detected = 0;

	list_for_each_entry_safe(sent, next, &space->sent_list, space_list) {
		/* rfc9002#section-6.1:
		 *
		 * A packet is declared lost if it meets all of the following
		 * conditions:
		 *
		 * - The packet is unacknowledged, and was sent prior to an
		 *   acknowledged packet.
		 * - The packet was sent kPacketThreshold packets before an
		 *   acknowledged packet, or it was sent long enough
		 *   (loss_delay) in the past.
		 */
		max = space->max_pn_acked_seen;
		if (sent->number > max)
			break;

		if (sent->sent_time + delay > cong->time &&
		    sent->number + QUIC_KPACKET_THRESHOLD > max) {
			if (!space->loss_time ||
			    space->loss_time > sent->sent_time + delay)
				space->loss_time = sent->sent_time + delay;
			break;
		}

		outq->inflight -= sent->len;
		space->inflight -= sent->len;
		/* Move frames from the lost packet back to the send queue. */
		quic_outq_psent_retransmit_frames(sk, sent, last);

		/* Call cong.on_packet_lost() and sync send window, except for
		 * a lost PMTU probe (rfc9000#section-14.4).
		 */
		if (sent->level || !probe || sent->number != probe)
			quic_cong_on_packet_lost(cong, sent->sent_time,
						 sent->len, sent->number);

		/* Reset persistent congestion tracking at ACKed packet gaps. */
		if (sent->gap)
			cong->pc_start_time = 0;

		list_del(&sent->list);
		list_del(&sent->space_list);
		kfree(sent);
		lost = true;
	}
	if (window != cong->window)
		quic_outq_sync_window(sk);
	return lost;
}

/* Requeue all outstanding packets of a space for retransmission, e.g. on a
 * Retry or Version Negotiation. Not a loss, so congestion control is untouched.
 */
void quic_outq_retransmit_all(struct sock *sk, u8 level)
{
	struct quic_pnspace *space = quic_pnspace(sk, level, 0);
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_packet_sent *sent, *next;
	struct quic_frame *last[2] = {};

	space->loss_time = 0;

	list_for_each_entry_safe(sent, next, &space->sent_list, space_list) {
		outq->inflight -= sent->len;
		space->inflight -= sent->len;
		/* Move frames from the packet back to the send queue. */
		quic_outq_psent_retransmit_frames(sk, sent, last);

		list_del(&sent->list);
		list_del(&sent->space_list);
		kfree(sent);
	}
}

/* Removes each frame from the list and queues it for retransmission.  Called
 * when packet construction fails using frames in the packet list.
 */
void quic_outq_retransmit_list(struct sock *sk, struct list_head *head)
{
	struct quic_packet *packet = quic_packet(sk);
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_frame *frame, *next;
	struct quic_frame *last[2] = {};
	struct quic_pnspace *space;
	int len = 0, bytes = 0;

	space = quic_pnspace(sk, packet->level, quic_path_id(packet->path));
	/* Clear transmitted bit and put them in queue for transmitting. */
	list_for_each_entry_safe(frame, next, head, list) {
		list_del_init(&frame->list);
		if (frame->number < 0) {
			outq->unsent_bytes -= frame->bytes;
			frame->number = quic_mp_frame_order(quic_paths(sk),
							    frame->level,
							    space->next_pn);
		}
		if (!quic_frame_retransmittable(frame->type)) {
			len += quic_frame_size(frame);
			bytes += frame->bytes;
			quic_frame_put(frame);
			continue;
		}
		frame->transmitted = 0;
		quic_outq_retransmit_frame(sk, frame, last);
	}
	outq->unacked_bytes -= bytes;
	quic_outq_data_wfree(len, sk);
}

#define QUIC_MAX_PTO_COUNT	8

/* rfc9002#section-a.9: OnLossDetectionTimeout()
 *
 * Handle Probe Timeout (PTO) expiration: This function is invoked when the
 * loss detection timer expires.  It attempts to retransmit frames contained in
 * the lost packets if any are detected.  Otherwise, it sends probe packets to
 * elicit acknowledgments and maintain connection liveness.  It also manages
 * the PTO count and resets the loss timer.
 */
void quic_outq_transmit_pto(struct sock *sk)
{
	struct quic_path_group *paths = quic_paths(sk);
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_probeinfo info = {};
	gfp_t gfp = GFP_ATOMIC;
	u8 path_id;
	u64 time;
	int sent;
	u8 level;

	/* Retransmit frames if any loss time set */
	time = quic_outq_get_loss_time(sk, &level, &path_id);
	if (time) {
		/* Move frames from lost packets back to the send queue, update
		 * the loss detection timer, and retransmit the frames.
		 */
		quic_outq_retransmit_mark(sk, level, path_id);
		quic_outq_update_loss_timer(sk);
		quic_outq_transmit(sk, gfp);
		return;
	}

	/* The timer may have expired just before an ACK emptied the flight,
	 * and run after it: quic_timer_stop() does not stop a timer handler
	 * waiting for the socket lock or deferred to release_sock().  Stop
	 * the timer as quic_outq_update_loss_timer() does.  Otherwise, with
	 * nothing in flight, quic_outq_get_pto_time() picks the Handshake
	 * level, whose keys the peer has discarded. Also stop while blocked,
	 * so a PTO does not grow pto_count in vain.
	 */
	if ((!outq->inflight && quic_outq_peer_validated(sk)) || paths->blocked)
		return quic_timer_stop(sk, QUIC_TIMER_LOSS);

	/* No loss detected, get PTO time and associated packet number space. */
	if (!quic_outq_get_pto_time(sk, &level, &path_id))
		return quic_timer_stop(sk, QUIC_TIMER_LOSS);

	/* Attempt to send one ACK-eliciting probe packets for PTO. */
	sent = quic_outq_transmit_single(sk, level, path_id, gfp);
	/* rfc9002#section-6.2.4: also probe the Initial space.  The peer can
	 * not process Handshake packets if the Initial data was lost, and the
	 * congestion window may not allow to send it again otherwise.
	 */
	if (level == QUIC_CRYPTO_HANDSHAKE)
		quic_outq_transmit_single(sk, QUIC_CRYPTO_INITIAL, 0, gfp);
	if (sent)
		goto out;

	/* Blocked by the anti-amplification limit only now: a PING would stay
	 * in the queue, and be sent later instead of the lost data.
	 */
	if (paths->blocked || quic_path(paths, path_id)->blocked)
		return quic_outq_update_loss_timer(sk);

	/* If still no packet can be sent, send a PING frame to elicit ACK. */
	if (level) {
		info.level = level;
		info.size = QUIC_MIN_UDP_PAYLOAD;
	}
	quic_outq_transmit_frame(sk, QUIC_FRAME_PING, &info,
				 quic_slot_id(path_id), false, gfp);

out:
	if (level == QUIC_CRYPTO_APP) {
		struct quic_pnspace *space = quic_pnspace(sk, level, path_id);

		if (space->pto_count < QUIC_MAX_PTO_COUNT)
			space->pto_count++;
	} else if (outq->pto_count < QUIC_MAX_PTO_COUNT) {
		outq->pto_count++; /* Used in quic_outq_get_pto_time(). */
	}
	quic_outq_update_loss_timer(sk);
}

/* Clear the ECN marks of the packets in flight and stop sending ECT.  On a
 * failed validation (rfc9000#section-13.4.2.2), also stop probing so that a
 * late ACK of a probe cannot enable ECN again; otherwise, e.g. on a new path,
 * restart the probes.
 */
void quic_outq_reset_ecn(struct sock *sk, u8 path_id, bool fail)
{
	struct quic_pnspace *space = quic_pnspace(sk, QUIC_CRYPTO_APP, path_id);
	struct quic_path *path = quic_path(quic_paths(sk), path_id);
	struct quic_packet_sent *sent;

	list_for_each_entry(sent, &space->sent_list, space_list)
		sent->ecn = 0;
	path->ecn_probes = fail ? U8_MAX : 0;
	path->ecn_enabled = 0;
}

int quic_path_probe(struct sock *sk, u8 slot, bool cork, gfp_t gfp)
{
	struct quic_path *path = quic_slot(quic_paths(sk), slot);

	return quic_outq_transmit_frame(sk, QUIC_FRAME_PATH_CHALLENGE,
					path->entropy, slot, cork, gfp);
}

/* Initiate probing of an alternative QUIC path to support path migration. */
int quic_outq_probe_path_alt(struct sock *sk, bool cork, gfp_t gfp)
{
	struct quic_conn_id_set *id_set = quic_dest(sk);
	struct quic_path_group *paths = quic_paths(sk);
	int err;

	/* Try to select an alternate connection ID for the new path. */
	if (!quic_conn_id_select_alt(id_set, false)) {
		struct quic_pathinfo info = {};

		/* If a probe is already pending, we cannot proceed. */
		if (quic_path_alt_state(paths, QUIC_PATH_ALT_PENDING))
			return -EINVAL;

		/* No alternate ID available; retire the old connection ID and
		 * request a new connection ID to prepare for migration.
		 */
		info.value = quic_conn_id_first_number(id_set, 0);
		err = quic_outq_transmit_frame(sk,
					       QUIC_FRAME_RETIRE_CONNECTION_ID,
					       &info, 0, cork, gfp);
		if (err)
			return err;

		/* Mark path migration as pending. */
		quic_path_set_alt_state(paths, QUIC_PATH_ALT_PENDING);
		return 0;
	}

	/* Alternate connection ID selected; start active probing. */
	quic_path_set_alt_state(paths, QUIC_PATH_ALT_PROBING);
	/* Reset ECN state when switching/probing a new path to avoid cross-path
	 * mixing.
	 */
	quic_outq_reset_ecn(sk, 0, false);
	/* Send PATH_CHALLENGE frame on the new path and reset path timer. */
	quic_path_probe(sk, 1, cork, gfp);
	paths->path[1].expires = quic_path_probe_deadline(sk);
	quic_timer_reset_path(sk);
	return 0;
}

/* Resets the path ID of all frames in the control and transmitted lists, and
 * the path the next delayed ACK will be sent on.
 * Called after a path is unbound or swapped.
 */
void quic_outq_update_path(struct sock *sk)
{
	struct quic_pnspace *space = quic_pnspace(sk, QUIC_CRYPTO_APP, 0);
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_frame *pos;

	space->sack_path = 0;

	list_for_each_entry(pos, &outq->control_list, list)
		if (pos->path <= 1)
			pos->path = 0;

	list_for_each_entry(pos, &outq->transmitted_list, list)
		if (pos->path <= 1)
			pos->path = 0;
}

/* Find a queued control frame of the given type and path, or NULL. */
struct quic_frame *quic_outq_control_find(struct sock *sk, u16 type, u8 path)
{
	struct quic_frame *pos;

	list_for_each_entry(pos, &quic_outq(sk)->control_list, list)
		if (pos->type == type && pos->path == path)
			return pos;
	return NULL;
}

/* Create and queue a QUIC control frame for transmission.
 *
 * This function creates a new quic_frame with the given type and data, sets
 * the path for the frame, and appends it to the control frame queue.
 */
int quic_outq_transmit_frame(struct sock *sk, u16 type, void *data, u8 path,
			     bool cork, gfp_t gfp)
{
	struct quic_frame *frame;

	frame = quic_frame_create(sk, type, data, gfp);
	if (IS_ERR(frame))
		return PTR_ERR(frame);

	if (!quic_frame_path_validating(type))
		path = quic_mp_ack_path(sk, path);
	frame->path = path;
	quic_outq_ctrl_tail(sk, frame, cork, gfp);
	return 0;
}

/* Send RESET_STREAM and purge the stream's frames: rfc9000#section-3.3 forbids
 * sending STREAM or STREAM_DATA_BLOCKED frames in the "Reset Sent" state.
 */
int quic_outq_transmit_reset_stream(struct sock *sk, struct quic_stream *stream,
				    struct quic_errinfo *info, bool cork,
				    gfp_t gfp)
{
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_frame *frame;

	frame = quic_frame_create(sk, QUIC_FRAME_RESET_STREAM, info, gfp);
	if (IS_ERR(frame))
		return PTR_ERR(frame);

	stream->send.state = QUIC_STREAM_SEND_STATE_RESET_SENT;
	quic_outq_list_purge(sk, &outq->transmitted_list, stream);
	quic_outq_list_purge(sk, &outq->control_list, stream);
	quic_outq_list_purge(sk, &outq->stream_list, stream);
	frame->path = quic_mp_ack_path(sk, 0);
	quic_outq_ctrl_tail(sk, frame, cork, gfp);
	return 0;
}

/* Send NEW_CONNECTION_ID frames for sequence numbers (last known + 1) ..
 * (max_count + prior + dead - 1); dead (count - use_count) covers retired CIDs
 * above prior, so an out-of-order retirement still issues replacements.
 */
int quic_outq_transmit_new_conn_id(struct sock *sk, u64 prior, u8 path,
				   u8 path_id, bool cork, gfp_t gfp)
{
	struct quic_pathinfo info = { .path_id = path_id };
	struct quic_conn_id_set *id_set = quic_source(sk);
	u64 max, seqno, next;
	u16 type;
	int err;

	if (path_id && !quic_mp_allowed(quic_paths(sk), path_id))
		return -EINVAL;

	next = quic_conn_id_next_number(id_set, path_id);
	if (path_id) {
		/* Replenish retired IDs, respecting the requested floor. */
		type = QUIC_FRAME_PATH_NEW_CONNECTION_ID;
		prior = max_t(u64, prior, next - id_set->use_count[path_id]);
		max = prior + id_set->max_count;
	} else {
		type = QUIC_FRAME_NEW_CONNECTION_ID;
		max = id_set->max_count + prior +
		      quic_conn_id_dead_count(id_set, prior);
	}

	info.value = prior;
	for (seqno = next; seqno < max; seqno++) {
		err = quic_outq_transmit_frame(sk, type, &info, path, true,
					       gfp);
		if (err)
			return err;
	}
	if (!cork)
		quic_outq_transmit(sk, gfp);
	return 0;
}

/* Send RETIRE_CONNECTION_ID frames.
 *
 * This function queues RETIRE_CONNECTION_ID frames for all sequence numbers
 * from the first known ID up to the specified prior sequence number.
 */
int quic_outq_transmit_retire_conn_id(struct sock *sk, u64 prior, u8 path,
				      u8 path_id, bool cork, gfp_t gfp)
{
	struct quic_pathinfo info = { .path_id = path_id };
	struct quic_conn_id_set *id_set = quic_dest(sk);
	struct quic_path *p = NULL;
	u64 seqno, first;
	u16 type;
	int err;

	if (path_id) {
		type = QUIC_FRAME_PATH_RETIRE_CONNECTION_ID;
		p = quic_path(quic_paths(sk), path_id);
		first = p->retire_prior_to;
	} else {
		type = QUIC_FRAME_RETIRE_CONNECTION_ID;
		first = quic_conn_id_first_number(id_set, 0);
	}

	for (seqno = first; seqno < prior; seqno++) {
		info.value = seqno;
		err = quic_outq_transmit_frame(sk,
					       type, &info, path, true, gfp);
		if (err)
			return err;
		if (p)
			p->retire_prior_to = seqno + 1;
	}
	if (!cork)
		quic_outq_transmit(sk, gfp);
	return 0;
}

/* Configure outqueue from transport parameters. */
void quic_outq_set_param(struct sock *sk, struct quic_transport_param *p)
{
	struct quic_path_group *paths = quic_paths(sk);
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_cong *cong = quic_cong(sk, 0);
	u8 i, slots;

	if (!p->remote)
		return;

	outq->disable_compatible_version = !!p->disable_compatible_version;
	outq->disable_1rtt_encryption = !!p->disable_1rtt_encryption;
	outq->max_datagram_frame_size = p->max_datagram_frame_size;
	outq->max_udp_payload_size = p->max_udp_payload_size;
	outq->ack_delay_exponent = p->ack_delay_exponent;
	outq->max_idle_timeout = p->max_idle_timeout;
	outq->grease_quic_bit = !!p->grease_quic_bit;
	outq->stateless_reset = !!p->stateless_reset;
	outq->max_ack_delay = p->max_ack_delay;
	outq->max_data = p->max_data;

	outq->max_bytes = outq->max_data;
	cong->max_ack_delay = outq->max_ack_delay;

	/* max_datagram_frame_size or max_udp_payload_size changed; reset the
	 * route so quic_packet_config() recalculates the MSS.
	 */
	paths->route_mtu = 0;
	slots = rcu_access_pointer(paths->mp) ? QUIC_PATH_SLOTS : 2;
	for (i = 0; i < slots; i++) {
		dst_release(quic_slot(paths, i)->dst);
		quic_slot(paths, i)->dst = NULL;
	}
	quic_packet_route(sk);
}

/* Populate transport parameters from outqueue. */
void quic_outq_get_param(struct sock *sk, struct quic_transport_param *p)
{
	struct quic_outqueue *outq = quic_outq(sk);

	if (!p->remote)
		return;

	p->disable_compatible_version = outq->disable_compatible_version;
	p->disable_1rtt_encryption = outq->disable_1rtt_encryption;
	p->max_datagram_frame_size = outq->max_datagram_frame_size;
	p->max_udp_payload_size = outq->max_udp_payload_size;
	p->ack_delay_exponent = outq->ack_delay_exponent;
	p->max_idle_timeout = outq->max_idle_timeout;
	p->grease_quic_bit = outq->grease_quic_bit;
	p->stateless_reset = outq->stateless_reset;
	p->max_ack_delay = outq->max_ack_delay;
	p->max_data = outq->max_data;
}

void quic_outq_init(struct sock *sk)
{
	struct quic_outqueue *outq = quic_outq(sk);

	outq->ack_delay_exponent = QUIC_DEF_ACK_DELAY_EXPONENT;

	INIT_LIST_HEAD(&outq->stream_list);
	INIT_LIST_HEAD(&outq->control_list);
	INIT_LIST_HEAD(&outq->datagram_list);
	INIT_LIST_HEAD(&outq->transmitted_list);
	INIT_LIST_HEAD(&outq->packet_sent_list);
}

void quic_outq_free(struct sock *sk)
{
	struct quic_outqueue *outq = quic_outq(sk);

	quic_outq_psent_list_purge(sk, QUIC_CRYPTO_MAX, GFP_KERNEL);
	quic_outq_list_purge(sk, &outq->transmitted_list, NULL);
	quic_outq_list_purge(sk, &outq->datagram_list, NULL);
	quic_outq_list_purge(sk, &outq->control_list, NULL);
	quic_outq_list_purge(sk, &outq->stream_list, NULL);
	kfree(outq->close_phrase);
	outq->close_phrase = NULL;
}

void quic_outq_send_acks(struct sock *sk, u8 level, gfp_t gfp)
{
	struct quic_pathinfo info = { .value = level };
	struct quic_pnspace *space;
	u16 type = QUIC_FRAME_ACK;
	u8 slot, id;

	if (level == QUIC_CRYPTO_APP && quic_paths(sk)->multipath_enabled)
		type = QUIC_FRAME_PATH_ACK;
	quic_for_each_path(quic_paths(sk), id, 0) {
		if (id && level != QUIC_CRYPTO_APP)
			break;
		space = quic_pnspace(sk, level, id);
		if (!space || !space->need_sack)
			continue;
		info.path_id = id;
		slot = id ? quic_slot_id(id) : space->sack_path;
		if (quic_outq_transmit_frame(sk, type, &info, slot, true, gfp))
			continue;
		space->need_sack = 0;

		/* Elicit key phase confirmation on ACK-only connections. */
		if (type == QUIC_FRAME_PATH_ACK && !quic_outq(sk)->inflight &&
		    quic_multipath(quic_paths(sk))->key_update_at == U64_MAX &&
		    !quic_outq_control_find(sk, QUIC_FRAME_PING, slot)) {
			struct quic_probeinfo probe = {};

			quic_outq_transmit_frame(sk, QUIC_FRAME_PING, &probe,
						 slot, true, gfp);
		}
	}
}

u32 quic_outq_window(struct sock *sk)
{
	struct quic_path_group *paths = quic_paths(sk);
	u64 total = quic_cong(sk, 0)->window;
	struct quic_multipath *mp;
	u32 i;

	/* Abandoned paths retain recovery state for late ACKs. */
	if (paths->path[0].abandoned)
		total = 0;
	mp = quic_multipath(paths);
	if (!mp)
		return total;
	for (i = 0; i < ARRAY_SIZE(mp->cong); i++)
		if (mp->cong[i] && !mp->path[i].abandoned)
			total += mp->cong[i]->window;
	return min_t(u64, total, U32_MAX);
}

void quic_outq_path_reroute(struct sock *sk, u8 slot)
{
	struct quic_outqueue *outq = quic_outq(sk);
	u8 new_slot = quic_mp_ack_path(sk, slot);
	struct quic_packet_sent *sent, *next;
	u8 path_id = quic_path_id(slot);
	struct quic_frame *last[2] = {};
	struct quic_frame *frame, *tmp;
	struct quic_pnspace *space;

	space = quic_pnspace(sk, QUIC_CRYPTO_APP, path_id);
	if (space) {
		list_for_each_entry_safe(sent, next, &space->sent_list,
					 space_list) {
			outq->inflight -= sent->len;
			space->inflight -= sent->len;
			quic_outq_psent_retransmit_frames(sk, sent, last);

			list_del(&sent->list);
			list_del(&sent->space_list);
			kfree(sent);
		}
		space->loss_time = 0;
		space->pto_count = 0;
	}

	list_for_each_entry_safe(frame, tmp, &outq->control_list, list) {
		if ((frame->type == QUIC_FRAME_PATH_CIDS_BLOCKED &&
		     quic_frame_path_id(frame) == path_id) ||
		    (quic_frame_path_validating(frame->type) &&
		     quic_path_id(frame->path) == path_id)) {
			list_del_init(&frame->list);
			quic_frame_put(frame);
			continue;
		}
		if (quic_path_id(frame->path) == path_id)
			frame->path = new_slot;
	}
	list_for_each_entry(frame, &outq->stream_list, list)
		if (frame->path == slot)
			frame->path = new_slot;
	list_for_each_entry(frame, &outq->datagram_list, list)
		if (frame->path == slot)
			frame->path = new_slot;
	list_for_each_entry(frame, &outq->transmitted_list, list)
		if (frame->path == slot)
			frame->path = new_slot;
}

static void quic_outq_mp_purge_list(struct sock *sk, struct list_head *head)
{
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_frame *frame, *next;
	int len = 0, bytes = 0;

	list_for_each_entry_safe(frame, next, head, list) {
		if (!quic_frame_path(frame->type))
			continue;
		if (frame->number < 0)
			outq->unsent_bytes -= frame->bytes;
		len += quic_frame_size(frame);
		bytes += frame->bytes;
		list_del_init(&frame->list);
		if (frame->type == QUIC_FRAME_PATH_NEW_CONNECTION_ID ||
		    frame->type == QUIC_FRAME_PATH_RETIRE_CONNECTION_ID)
			quic_frame_ack(sk, frame, GFP_ATOMIC);
		else
			quic_frame_put(frame);
	}
	outq->unacked_bytes -= bytes;
	quic_outq_data_wfree(len, sk);
}

void quic_outq_mp_purge(struct sock *sk)
{
	struct quic_path_group *paths = quic_paths(sk);

	quic_outq_mp_purge_list(sk, &quic_outq(sk)->control_list);
	quic_outq_mp_purge_list(sk, &quic_outq(sk)->transmitted_list);
	paths->pending_abandon = 0;
	paths->pending_cids = 0;
	paths->cid_retry = 0;
	quic_timer_reset_path(sk);
}
