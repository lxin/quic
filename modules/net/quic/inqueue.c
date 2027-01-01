// SPDX-License-Identifier: GPL-2.0-or-later
/* QUIC kernel implementation
 * (C) Copyright Red Hat Corp. 2023
 *
 * This file is part of the QUIC kernel implementation
 *
 * Incoming frame queue management.
 *
 * Written or modified by:
 *    Xin Long <lucien.xin@gmail.com>
 */

#ifndef LINUX_KERNEL_NO_f3d93817fba3
#include <net/proto_memory.h>
#endif

#include "socket.h"

/* Frees socket receive memory resources. */
void quic_inq_data_rfree(int len, struct sock *sk)
{
	if (!len)
		return;

	atomic_sub(len, &sk->sk_rmem_alloc);
	sk_mem_uncharge(sk, len);
}

/* Charges socket receive memory for new frame. */
static void quic_inq_data_rcharge(int len, struct sock *sk)
{
	if (!len)
		return;

	atomic_add(len, &sk->sk_rmem_alloc);
	sk_mem_charge(sk, len);
}

static void quic_inq_rfree(struct quic_frame *frame, struct sock *sk)
{
	quic_inq_data_rfree(quic_frame_size(frame), sk);
}

static void quic_inq_rcharge(struct quic_frame *frame, struct sock *sk)
{
	quic_inq_data_rcharge(quic_frame_size(frame), sk);
}

#define QUIC_INQ_RWND_SHIFT	4

/* Update receive flow control windows and send MAX_DATA or MAX_STREAM_DATA
 * frames if needed.
 */
void quic_inq_flow_control(struct sock *sk, struct quic_stream *stream,
			   u32 bytes, gfp_t gfp)
{
	struct quic_pnspace *space = quic_pnspace(sk, QUIC_CRYPTO_APP);
	struct quic_inqueue *inq = quic_inq(sk);
	u8 transmit = 0;
	u64 max_bytes;
	u32 window;
	u16 type;

	if (!bytes)
		return;

	inq->bytes += bytes; /* Account for bytes read at connection. */

	/* Connection-level flow control. Shrink the window first so hysteresis
	 * uses effective window; the max_bytes check guards the subtraction.
	 */
	window = inq->max_data;
	if (sk_under_memory_pressure(sk))
		window >>= 1;
	if (inq->max_bytes >= inq->bytes + window)
		goto stream_out;
	if (inq->bytes + window - inq->max_bytes <
	    max_t(u32, 1, (window >> QUIC_INQ_RWND_SHIFT)))
		goto stream_out;
	type = QUIC_FRAME_MAX_DATA;
	max_bytes = inq->max_bytes;
	inq->max_bytes = inq->bytes + window;
	if (quic_outq_transmit_frame(sk, type, inq, 0, true, gfp)) {
		inq->max_bytes = max_bytes;
		goto stream_out;
	}
	transmit = 1;

stream_out:
	if (!stream)
		goto out;

	stream->recv.bytes += bytes; /* Account for bytes read at stream. */

	/* Check and update stream-level flow control (see the note above). */
	if (stream->recv.state >= QUIC_STREAM_RECV_STATE_SIZE_KNOWN)
		goto out;
	window = stream->recv.window;
	if (sk_under_memory_pressure(sk))
		window >>= 1;
	if (stream->recv.max_bytes >= stream->recv.bytes + window)
		goto out;
	if (stream->recv.bytes + window - stream->recv.max_bytes <
	    max_t(u32, 1, (window >> QUIC_INQ_RWND_SHIFT)))
		goto out;
	type = QUIC_FRAME_MAX_STREAM_DATA;
	max_bytes = stream->recv.max_bytes;
	stream->recv.max_bytes = stream->recv.bytes + window;
	if (quic_outq_transmit_frame(sk, type, stream, 0, true, gfp)) {
		stream->recv.max_bytes = max_bytes;
		goto out;
	}
	transmit = 1;

out:
	if (transmit) {
		space->need_sack = 1; /* Bundle an ACK frame with it. */
		quic_outq_transmit(sk, gfp);
	}
}

/* Deliver stream frame in order. Returns true when all stream data has been
 * delivered.
 */
static bool quic_inq_stream_tail(struct sock *sk, struct quic_stream *stream,
				 struct quic_frame *frame, gfp_t gfp)
{
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_inqueue *inq = quic_inq(sk);
	struct quic_stream_update update = {};
	bool fin = frame->stream_fin;
	struct list_head *head;
	u64 overlap;

	/* Calculate overlap between stream's current recv offset and frame
	 * offset.
	 */
	overlap = stream->recv.offset - frame->offset;
	if (overlap) { /* Drop overlapping prefix and fix memory accounting. */
		quic_frame_rx_trim(frame, overlap, gfp);
		quic_inq_data_rfree(overlap, sk);
	}
	stream->recv.offset += frame->bytes; /* Advance receive offset. */

	/* Queue frame for app delivery: early 0-RTT frames go to early_list,
	 * moved to recv_list after handshake.
	 */
	head = &inq->recv_list;
	if (frame->level && !quic_crypto(sk, QUIC_CRYPTO_APP)->recv_ready)
		head = &inq->early_list;
	else
		inq->unread_bytes += frame->bytes;
	frame->level = QUIC_CRYPTO_APP;
	frame->stream_id = stream->id; /* Reuse frame->offset field. */
	list_add_tail(&frame->list, head);
	if (!fin)
		goto out;

	/* Notify that the stream has been fully received. */
	update.id = stream->id;
	update.state = QUIC_STREAM_RECV_STATE_RECVD;
	update.finalsz = stream->recv.offset;
	quic_inq_event_recv(sk, QUIC_EVENT_STREAM_UPDATE, &update,
			    sizeof(update), gfp);
	/* rfc9000#section-3.2:
	 *
	 * Once all data for the stream has been received, the receiving part
	 * enters the "Data Recvd" state.
	 */
	stream->recv.state = update.state;
	stream->recv.finalsz = update.finalsz;

	/* Detach stream from recv_list frames and purge from stream_list. */
	list_for_each_entry(frame, head, list) {
		if (frame->stream_id == stream->id)
			frame->stream = NULL;
	}
	quic_inq_list_purge(sk, &inq->stream_list, stream);
	/* Purge outgoing recv control frames (e.g. MAX_STREAM_DATA) that
	 * reference this stream, to prevent use-after-free on ACK.
	 */
	quic_outq_list_purge(sk, &outq->transmitted_list, stream);
	quic_outq_list_purge(sk, &outq->control_list, stream);
	/* Release stream and update limits for new streams. */
	quic_stream_put(quic_streams(sk), stream, quic_is_serv(sk), false);

out:
	sk->sk_data_ready(sk); /* Notify socket that data is available. */
	return fin;
}

#define QUIC_RCVBUF_OOO_LIMIT(sk)	((sk)->sk_rcvbuf / 4 * 3)
/* Max distance of buffered CRYPTO data from the in-order point, per level. */
#define QUIC_INQ_CRYPTO_OOO_MAX		(256 * 1024)
/* rfc9000#section-7.5:
 *
 * Implementations MUST support buffering at least 4096 bytes of data
 * received in out-of-order CRYPTO frames.
 */
#define QUIC_INQ_CRYPTO_OOO_MIN		4096
/* Max out-of-order CRYPTO frames per level, to bound the sorted insert below:
 * enough to buffer QUIC_INQ_CRYPTO_OOO_MIN bytes even in 1-byte frames.
 */
#define QUIC_INQ_CRYPTO_OOO_FRAGS	QUIC_INQ_CRYPTO_OOO_MIN

/* Process an incoming QUIC stream frame.
 *
 * Validates memory limits, flow control limits, and deduplicates before
 * queuing.  Inserts frame either in-order or out-of-order depending on stream
 * state.
 *
 * Returns 0 on success, -ENOBUFS if memory/flow limits are hit, or -EINVAL on
 * protocol violation.
 */
int quic_inq_stream_recv(struct sock *sk, struct quic_frame *frame,
			 gfp_t gfp)
{
	u64 offset = frame->offset, off, highest = 0;
	struct quic_stream *stream = frame->stream;
	struct quic_inqueue *inq = quic_inq(sk);
	struct quic_stream_update update = {};
	struct net *net = sock_net(sk);
	int rcvbuf = sk->sk_rcvbuf;
	s64 stream_id = stream->id;
	struct list_head *head;
	struct quic_frame *pos;
	bool size_known;

	/* The final size is known in every state past RECV. */
	size_known = (stream->recv.state >= QUIC_STREAM_RECV_STATE_SIZE_KNOWN);
	off = offset + frame->bytes;

	/* rfc9000#section-4.5:
	 *
	 * Once a final size for a stream is known, it cannot change.  If a
	 * RESET_STREAM or STREAM frame is received indicating a change in the
	 * final size for the stream, an endpoint SHOULD respond with an error
	 * of type FINAL_SIZE_ERROR.
	 */
	if (frame->stream_fin) {
		if (off < stream->recv.highest ||
		    (size_known && stream->recv.finalsz != off)) {
			frame->errcode = QUIC_TRANSPORT_ERROR_FINAL_SIZE;
			return -EINVAL;
		}
	}

	/* Discard duplicate frames that are fully covered by the current
	 * receive offset.  However, do not discard if this frame carries a FIN
	 * and the stream has not yet received any FIN, to ensure proper
	 * handling of stream termination.
	 */
	if (stream->recv.offset >= off) {
		if (size_known || !frame->stream_fin) {
			quic_frame_put(frame);
			return 0;
		}
	}

	if (off > stream->recv.highest) { /* Beyond current highest seen. */
		/* rfc9000#section-4.1:
		 *
		 * A receiver MUST close the connection with an error of type
		 * FLOW_CONTROL_ERROR if the sender violates the advertised
		 * connection or stream data limits.
		 */
		highest = off - stream->recv.highest;
		/* Beyond previous highest offset. */
		if (inq->highest + highest > inq->max_bytes ||
		    stream->recv.highest + highest > stream->recv.max_bytes) {
			frame->errcode = QUIC_TRANSPORT_ERROR_FLOW_CONTROL;
			return -ENOBUFS;
		}
		/* Check for violation of known final size (protocol error). */
		if (size_known && off > stream->recv.finalsz) {
			frame->errcode = QUIC_TRANSPORT_ERROR_FINAL_SIZE;
			return -EINVAL;
		}
	}

	if (stream->recv.state >= QUIC_STREAM_RECV_STATE_RECVD ||
	    (!frame->bytes && !frame->stream_fin)) {
		quic_frame_put(frame);
		return 0;
	}

	/* Restrict out-of-order buffering to a smaller one . */
	if (stream->recv.offset < offset)
		rcvbuf = QUIC_RCVBUF_OOO_LIMIT(sk);
	if (sk_rmem_alloc_get(sk) + frame->bytes > rcvbuf ||
	    !quic_sk_rmem_schedule(sk, frame->bytes)) {
		QUIC_INC_STATS(net, QUIC_MIB_FRM_RCVBUFDROP);
		return -ENOBUFS;
	}

	if (!stream->recv.highest) { /* Notify first data on stream. */
		update.id = stream->id;
		update.state = QUIC_STREAM_RECV_STATE_RECV;
		quic_inq_event_recv(sk, QUIC_EVENT_STREAM_UPDATE, &update,
				    sizeof(update), gfp);
	}
	head = &inq->stream_list;
	if (stream->recv.offset < offset) { /* Out-of-order: insert in order. */
		list_for_each_entry(pos, head, list) {
			if (pos->stream->id < stream_id)
				continue;
			if (pos->stream->id > stream_id) {
				head = &pos->list;
				break;
			}
			if (pos->offset > offset) {
				head = &pos->list;
				break;
			}
			if (pos->offset + pos->bytes >= offset + frame->bytes &&
			    (pos->stream_fin || !frame->stream_fin)) {
				/* Duplicate or overlapping frame.  Keep if it
				 * has FIN while the other does not.
				 */
				quic_frame_put(frame);
				return 0;
			}
		}

		if (!frame->stream_fin || size_known)
			goto add;

		/* Notify that the stream has known the final size. */
		update.id = stream->id;
		update.state = QUIC_STREAM_RECV_STATE_SIZE_KNOWN;
		update.finalsz = off;
		quic_inq_event_recv(sk, QUIC_EVENT_STREAM_UPDATE, &update,
				    sizeof(update), gfp);

		/* rfc9000#section-3.2:
		 *
		 * When a STREAM frame with a FIN bit is received, the final
		 * size of the stream is known; The receiving part of the
		 * stream then enters the "Size Known" state.
		 */
		stream->recv.state = update.state;
		stream->recv.finalsz = update.finalsz;
add:
		quic_inq_rcharge(frame, sk);
		list_add_tail(&frame->list, head);
		stream->recv.frags++;
		inq->highest += highest;
		stream->recv.highest += highest;
		return 0;
	}

	/* In-order: directly handled and queued. */
	quic_inq_rcharge(frame, sk);
	inq->highest += highest;
	stream->recv.highest += highest;
	if (quic_inq_stream_tail(sk, stream, frame, gfp) || !stream->recv.frags)
		return 0;

	/* Check the buffered frames list and merge any frames contiguous with
	 * the current stream offset to maintain ordered data delivery.
	 */
	list_for_each_entry_safe(frame, pos, head, list) {
		if (frame->stream->id < stream_id)
			continue;
		if (frame->stream->id > stream_id)
			break;
		if (frame->offset > stream->recv.offset)
			break;
		list_del(&frame->list);
		stream->recv.frags--;
		if (stream->recv.offset >= frame->offset + frame->bytes &&
		    !frame->stream_fin) {
			/* Duplicate frame. Do not discard if it has FIN. */
			quic_inq_rfree(frame, sk);
			quic_frame_put(frame);
			continue;
		}
		if (quic_inq_stream_tail(sk, stream, frame, gfp))
			break;
	}
	return 0;
}

/* Purge frames from an inq list: only those for a given stream, or all if
 * stream is NULL.
 */
void quic_inq_list_purge(struct sock *sk, struct list_head *head,
			 struct quic_stream *stream)
{
	struct quic_inqueue *inq = quic_inq(sk);
	struct quic_frame *frame, *next;
	int len = 0, bytes = 0;

	list_for_each_entry_safe(frame, next, head, list) {
		if (stream && frame->stream != stream)
			continue;
		list_del(&frame->list);
		len += quic_frame_size(frame);
		bytes += frame->bytes - frame->read_offset;
		quic_frame_put(frame);
	}
	if (head == &inq->recv_list)
		inq->unread_bytes -= bytes;
	quic_inq_data_rfree(len, sk);
}

/* Handle in-order crypto (handshake) frame delivery.
 *
 * Similar to quic_inq_stream_tail(), but with special handling for New Session
 * Ticket Message in crypto frame (level == 0). Tickets are saved in
 * quic_ticket() and exposed to userspace via getsockopt().
 */
static void quic_inq_handshake_tail(struct sock *sk, struct quic_frame *frame,
				    gfp_t gfp)
{
	struct quic_crypto *crypto = quic_crypto(sk, frame->level);
	struct quic_data *ticket = quic_ticket(sk);
	struct quic_inqueue *inq = quic_inq(sk);
	u64 overlap, type, length;
	struct list_head *head;
	struct quic_frame *pos;
	u32 len;
	u8 *p;

	overlap = crypto->recv_offset - frame->offset;
	if (overlap) {
		quic_frame_rx_trim(frame, overlap, gfp);
		quic_inq_data_rfree(overlap, sk);
	}
	crypto->recv_offset += frame->bytes;

	if (frame->level) {
		/* For handshake messages, insert frame before any data/event
		 * frames.
		 */
		head = &inq->recv_list;
		list_for_each_entry(pos, head, list) {
			if (!pos->level) {
				head = &pos->list;
				break;
			}
		}

		inq->unread_bytes += frame->bytes;
		frame->offset = -1; /* Reset for stream ID reuse. */
		list_add_tail(&frame->list, head);
		sk->sk_data_ready(sk);
		return;
	}

	/* Special handling for New Session Ticket Message (level == 0). */
	if (!crypto->ticket_ready &&
	    crypto->recv_offset <= QUIC_TICKET_MAX_LEN &&
	    crypto->recv_offset == ticket->len + frame->bytes) {
		/* Append received frame data to ticket buffer. On failure,
		 * abandon ticket assembly and suppress further processing to
		 * avoid using a partial or corrupted ticket.
		 */
		if (quic_data_append(ticket, frame->data, frame->bytes, gfp)) {
			pr_debug("%s: offset: %llu, len: %u\n", __func__,
				 crypto->recv_offset, frame->bytes);
			quic_data_free(ticket);
			goto out;
		}

		if (ticket->len < 4)
			goto out;
		/* Parse TLS message if ≥4-byte header available */
		p = ticket->data;
		len = ticket->len;
		quic_get_int(&p, &len, &type, 1);
		quic_get_int(&p, &len, &length, 3);

		if (ticket->len < length + 4)
			goto out;
		ticket->len = length + 4;
		/* Full TLS message available; mark ticket ready. */
		crypto->ticket_ready = 1;
		/* Notify userspace with the full ticket message. Applications
		 * can receive it via NEW_SESSION_TICKET event or getsockopt().
		 */
		quic_inq_event_recv(sk, QUIC_EVENT_NEW_SESSION_TICKET,
				    ticket->data, ticket->len, gfp);
	}
out:
	quic_inq_rfree(frame, sk);
	quic_frame_put(frame); /* Copied to ticket buffer; release frame. */
}

#define TLS_MT_NEW_SESSION_TICKET	4
#define TLS_MT_KEY_UPDATE		24
#define TLS_ALERT_UNEXPECTED_MESSAGE	10

/* Process an incoming QUIC crypto (handshake) frame.
 *
 * This function behaves similarly to quic_inq_stream_recv(), but operates on
 * different crypto levels instead of streams.
 *
 * Returns: 0 on success, -ENOBUFS if buffer limits are exceeded, or -EINVAL on
 * protocol violation.
 */
int quic_inq_handshake_recv(struct sock *sk, struct quic_frame *frame,
			    gfp_t gfp)
{
	u64 offset = frame->offset, crypto_offset, dist;
	struct quic_inqueue *inq = quic_inq(sk);
	u32 rcvbuf = sk->sk_rcvbuf;
	struct quic_crypto *crypto;
	u8 level = frame->level;
	struct list_head *head;
	struct quic_frame *pos;

	crypto = quic_crypto(sk, level);
	crypto_offset = crypto->recv_offset;
	pr_debug("%s: recv_offset: %llu, offset: %llu, level: %u, len: %u\n",
		 __func__, crypto_offset, offset, level, frame->bytes);

	if (crypto_offset >= offset + frame->bytes) {
		quic_frame_put(frame);
		return 0;
	}

	/* rfc9001#section-4.1.3: no new data at a previous level. */
	if ((level == QUIC_CRYPTO_INITIAL &&
	     quic_crypto(sk, QUIC_CRYPTO_HANDSHAKE)->recv_ready) ||
	    (level == QUIC_CRYPTO_HANDSHAKE &&
	     quic_crypto(sk, QUIC_CRYPTO_APP)->recv_ready)) {
		frame->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
		return -EINVAL;
	}

	/* rfc9001#section-4.4, section-6: post-handshake, a server accepts no
	 * 1-RTT CRYPTO; a client only NewSessionTicket.
	 */
	if (level == QUIC_CRYPTO_APP &&
	    (quic_is_serv(sk) ||
	     (!offset && frame->data[0] != TLS_MT_NEW_SESSION_TICKET))) {
		frame->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
		if (!offset && frame->data[0] == TLS_MT_KEY_UPDATE)
			frame->errcode = QUIC_TRANSPORT_ERROR_CRYPTO +
					 TLS_ALERT_UNEXPECTED_MESSAGE;
		return -EINVAL;
	}

	if (offset <= crypto_offset) {
		/* It fills the gap: allow the same room as for the data that
		 * is waiting for it.
		 */
		if (crypto->recv_frags)
			rcvbuf += QUIC_INQ_CRYPTO_OOO_MIN *
				  (1 + sizeof(*frame));
	} else {
		/* offset < 2^62 and bytes < 2^16: no overflow. */
		dist = offset + frame->bytes - crypto_offset;
		if (dist > QUIC_INQ_CRYPTO_OOO_MAX) {
			frame->errcode =
				QUIC_TRANSPORT_ERROR_CRYPTO_BUF_EXCEEDED;
			return -ENOBUFS;
		}
		/* Leave room for the first QUIC_INQ_CRYPTO_OOO_MIN bytes, also
		 * as 1-byte frames, whose metadata is charged too.
		 */
		if (offset - crypto_offset <= QUIC_INQ_CRYPTO_OOO_MIN)
			rcvbuf += QUIC_INQ_CRYPTO_OOO_MIN *
				  (1 + sizeof(*frame));
		else
			rcvbuf = QUIC_RCVBUF_OOO_LIMIT(sk);
	}
	if (sk_rmem_alloc_get(sk) + frame->bytes > rcvbuf ||
	    !quic_sk_rmem_schedule(sk, frame->bytes)) {
		/* rfc9000#section-7.5:
		 *
		 * If an endpoint's buffer is exceeded during the handshake, it
		 * can expand its buffer temporarily to complete the handshake.
		 * If an endpoint does not expand its buffer, it MUST close the
		 * connection with a CRYPTO_BUFFER_EXCEEDED error code.
		 */
		QUIC_INC_STATS(sock_net(sk), QUIC_MIB_FRM_RCVBUFDROP);
		frame->errcode = QUIC_TRANSPORT_ERROR_CRYPTO_BUF_EXCEEDED;
		return -ENOBUFS;
	}

	head = &inq->handshake_list;
	if (offset > crypto_offset) {
		list_for_each_entry(pos, head, list) {
			if (pos->level < level)
				continue;
			if (pos->level > level) {
				head = &pos->list;
				break;
			}
			if (pos->offset > offset) {
				head = &pos->list;
				break;
			}
			if (pos->offset + pos->bytes >= offset + frame->bytes) {
				quic_frame_put(frame);
				return 0;
			}
		}
		if (crypto->recv_frags >= QUIC_INQ_CRYPTO_OOO_FRAGS) {
			frame->errcode =
				QUIC_TRANSPORT_ERROR_CRYPTO_BUF_EXCEEDED;
			return -ENOBUFS;
		}
		quic_inq_rcharge(frame, sk);
		list_add_tail(&frame->list, head);
		crypto->recv_frags++;
		return 0;
	}

	quic_inq_rcharge(frame, sk);
	quic_inq_handshake_tail(sk, frame, gfp);

	list_for_each_entry_safe(frame, pos, head, list) {
		if (frame->level < level)
			continue;
		if (frame->level > level)
			break;
		if (frame->offset > crypto->recv_offset)
			break;
		list_del(&frame->list);
		crypto->recv_frags--;
		if (crypto->recv_offset >= frame->offset + frame->bytes) {
			quic_inq_rfree(frame, sk);
			quic_frame_put(frame);
			continue;
		}
		quic_inq_handshake_tail(sk, frame, gfp);
	}
	return 0;
}

/* Populate transport parameters from inqueue. */
void quic_inq_get_param(struct sock *sk, struct quic_transport_param *p)
{
	struct quic_inqueue *inq = quic_inq(sk);

	if (p->remote)
		return;

	p->disable_compatible_version = inq->disable_compatible_version;
	p->disable_1rtt_encryption = inq->disable_1rtt_encryption;
	p->max_datagram_frame_size = inq->max_datagram_frame_size;
	p->max_udp_payload_size = inq->max_udp_payload_size;
	p->ack_delay_exponent = inq->ack_delay_exponent;
	p->max_idle_timeout = inq->max_idle_timeout;
	p->grease_quic_bit = inq->grease_quic_bit;
	p->stateless_reset = inq->stateless_reset;
	p->max_ack_delay = inq->max_ack_delay;
	p->max_data = inq->max_data;
}

/* Whether TLS has CRYPTO data of a level below the one being installed left
 * to consume.  That level's data cannot be queued before its RX key is set,
 * so any CRYPTO data out of order, or any non-APP CRYPTO data not read yet,
 * is from a lower level.  CRYPTO frames sit before data/event frames in
 * recv_list.
 */
bool quic_inq_has_crypto_data(struct sock *sk)
{
	struct quic_inqueue *inq = quic_inq(sk);
	struct quic_frame *frame;

	if (!list_empty(&inq->handshake_list))
		return true;
	if (list_empty(&inq->recv_list))
		return false;

	frame = list_first_entry(&inq->recv_list, struct quic_frame, list);

	return frame->level != QUIC_CRYPTO_APP;
}

/* rfc9000#section-10.1: the idle timeout is at least three times the current
 * PTO.
 */
void quic_inq_update_timeout(struct sock *sk, u32 pto)
{
	struct quic_inqueue *inq = quic_inq(sk);

	inq->timeout = inq->idle_timeout;
	if (inq->timeout)
		inq->timeout = max(inq->timeout, pto * 3);
}

/* Configure inqueue from transport parameters. */
void quic_inq_set_param(struct sock *sk, struct quic_transport_param *p)
{
	struct quic_packet *packet = quic_packet(sk);
	struct quic_inqueue *inq = quic_inq(sk);
	int rcvbuf;

	if (p->remote) {
		if (!inq->max_idle_timeout || !p->max_idle_timeout)
			inq->idle_timeout = inq->max_idle_timeout +
					    p->max_idle_timeout;
		else
			inq->idle_timeout = min(inq->max_idle_timeout,
						p->max_idle_timeout);
		quic_inq_update_timeout(sk, quic_cong(sk)->pto);

		packet->taglen = QUIC_TAG_LEN;
		if (inq->disable_1rtt_encryption && p->disable_1rtt_encryption)
			packet->taglen = 0;
		return;
	}

	inq->disable_compatible_version = !!p->disable_compatible_version;
	inq->disable_1rtt_encryption = !!p->disable_1rtt_encryption;
	inq->max_datagram_frame_size = p->max_datagram_frame_size;
	inq->max_udp_payload_size = p->max_udp_payload_size;
	inq->ack_delay_exponent = p->ack_delay_exponent;
	inq->max_idle_timeout = p->max_idle_timeout;
	inq->grease_quic_bit = !!p->grease_quic_bit;
	inq->stateless_reset = !!p->stateless_reset;
	inq->max_ack_delay = p->max_ack_delay;
	inq->max_data = p->max_data;

	inq->idle_timeout = inq->max_idle_timeout;
	quic_inq_update_timeout(sk, quic_cong(sk)->pto);
	inq->max_bytes = inq->max_data;

	if (sk->sk_userlocks & SOCK_RCVBUF_LOCK)
		return;

	/* Derive sk_rcvbuf from max_data, clamped to the sysctl_quic_rmem[]
	 * min/max so a tiny max_data cannot drop it below a single packet.
	 */
	rcvbuf = clamp_t(int, p->max_data * 4, READ_ONCE(sysctl_quic_rmem[0]),
			 READ_ONCE(sysctl_quic_rmem[2]));
	WRITE_ONCE(sk->sk_rcvbuf, rcvbuf);
}

/* Room for events beyond sk_rcvbuf, so that unread data can not block them. */
#define QUIC_INQ_EVENT_MIN		4096

/* Process an incoming QUIC event and handle it for delivery. */
int quic_inq_event_recv(struct sock *sk, u8 event, void *data, u32 len,
			gfp_t gfp)
{
	u32 rcvbuf = sk->sk_rcvbuf + QUIC_INQ_EVENT_MIN;
	struct quic_inqueue *inq = quic_inq(sk);
	struct quic_frame *frame, *pos;
	struct list_head *head;
	u8 *p;

	if (!event || event >= QUIC_EVENT_MAX)
		return -EINVAL;

	if (!(quic_inq(sk)->events & BIT(event)))
		return 0;  /* Event type not subscribed by user. */

	if (sk_rmem_alloc_get(sk) + 1 + len > rcvbuf ||
	    !quic_sk_rmem_schedule(sk, 1 + len)) {
		pr_debug("%s: nobuf: %u, len: %u\n", __func__, event, len);
		return -ENOBUFS;
	}

	frame = quic_frame_alloc(1 + len, NULL, gfp);
	if (!frame) {
		pr_debug("%s: nomem: %u, len: %u\n", __func__, event, len);
		return -ENOMEM;
	}
	p = quic_put_data(frame->data, &event, 1);
	quic_put_data(p, data, len);
	frame->event = 1; /* Mark this frame as an event. */
	frame->bytes = frame->len;

	/* Insert event frame ahead of stream or dgram data. */
	head = &inq->recv_list;
	list_for_each_entry(pos, head, list) {
		if (!pos->level && !pos->event) {
			head = &pos->list;
			break;
		}
	}
	quic_inq_rcharge(frame, sk);
	inq->unread_bytes += frame->bytes;
	list_add_tail(&frame->list, head);
	sk->sk_data_ready(sk);
	return 0;
}

/* Process an incoming QUIC datagram frame. */
int quic_inq_dgram_recv(struct sock *sk, struct quic_frame *frame)
{
	struct quic_inqueue *inq = quic_inq(sk);
	struct list_head *head;

	if (sk_rmem_alloc_get(sk) + frame->bytes > sk->sk_rcvbuf ||
	    !quic_sk_rmem_schedule(sk, frame->bytes)) {
		QUIC_INC_STATS(sock_net(sk), QUIC_MIB_FRM_RCVBUFDROP);
		return -ENOBUFS;
	}

	quic_inq_rcharge(frame, sk);
	frame->dgram = 1; /* Mark frame as datagram for delivery. */

	/* Queue frame for app delivery: early 0-RTT frames go to early_list,
	 * moved to recv_list after handshake.
	 */
	head = &inq->recv_list;
	if (frame->level && !quic_crypto(sk, QUIC_CRYPTO_APP)->recv_ready)
		head = &inq->early_list;
	else
		inq->unread_bytes += frame->bytes;
	frame->level = QUIC_CRYPTO_APP;
	list_add_tail(&frame->list, head);
	sk->sk_data_ready(sk);
	return 0;
}

void quic_inq_init(struct sock *sk)
{
	struct quic_inqueue *inq = quic_inq(sk);

	INIT_LIST_HEAD(&inq->handshake_list);
	INIT_LIST_HEAD(&inq->stream_list);
	INIT_LIST_HEAD(&inq->early_list);
	INIT_LIST_HEAD(&inq->recv_list);
}

void quic_inq_free(struct sock *sk)
{
	struct quic_inqueue *inq = quic_inq(sk);

	quic_inq_list_purge(sk, &inq->handshake_list, NULL);
	quic_inq_list_purge(sk, &inq->stream_list, NULL);
	quic_inq_list_purge(sk, &inq->early_list, NULL);
	quic_inq_list_purge(sk, &inq->recv_list, NULL);
}
