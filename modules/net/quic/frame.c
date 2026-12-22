// SPDX-License-Identifier: GPL-2.0-or-later
/* QUIC kernel implementation
 * (C) Copyright Red Hat Corp. 2023
 *
 * This file is part of the QUIC kernel implementation
 *
 * Frame creation, processing and acknowledging.
 *
 * Written or modified by:
 *    Xin Long <lucien.xin@gmail.com>
 */

#include <crypto/algapi.h>

#ifndef LINUX_KERNEL_NO_f3d93817fba3
#include <net/proto_memory.h>
#endif

#include "socket.h"

/* rfc9000#section-19.3:
 *
 * ACK or ACK_ECN Frame {
 *  Type (i) = 0x02..0x03,
 *  Largest Acknowledged (i),
 *  ACK Delay (i),
 *  ACK Range Count (i),
 *  First ACK Range (i),
 *  ACK Range (..) ...,
 *  [ECN Counts (..)],
 * }
 *
 * ACK Range {
 *   Gap (i),
 *   ACK Range Length (i),
 * }
 *
 * ECN Counts {
 *   ECT0 Count (i),
 *   ECT1 Count (i),
 *   ECN-CE Count (i),
 * }
 *
 * Receivers send ACK or ACK_ECN frames to inform senders of packets they have
 * received and processed. The ACK frame contains one or more ACK Ranges. ACK
 * Ranges identify acknowledged packets. If ACK_ECN frames also contain the
 * cumulative count of QUIC packets with associated ECN marks received on the
 * connection up until this point.
 */
static struct quic_frame *
quic_frame_ack_create(struct sock *sk, void *data, u16 type, gfp_t gfp)
{
	struct quic_gap_ack_block gabs[QUIC_PN_MAP_MAX_GABS];
	u64 largest, smallest, range, delay, *ecn_count;
	bool path_ack = quic_frame_path_ack(type);
	struct quic_inqueue *inq = quic_inq(sk);
	struct quic_pathinfo *info = data;
	u8 *p, level = info->value;
	struct quic_pnspace *space;
	u32 frame_len, num_gabs, i;
	struct quic_frame *frame;
	u8 path_id = 0;

	if (path_ack)
		path_id = info->path_id;
	space = quic_pnspace(sk, level, path_id);
	/* If ECN counts are present, use ACK_ECN frame type. */
	type += quic_pnspace_has_ecn_local(space);
	/* Collect gap-based ACK blocks from the PN space. */
	num_gabs = quic_pnspace_num_gabs(space, gabs);

	/* Determine the Largest Acknowledged and First ACK Range. */
	largest = space->max_pn_seen;
	smallest = space->min_pn_seen;
	if (num_gabs)
		smallest = space->base_pn + gabs[num_gabs - 1].end;
	/* rfc9000#section-19.3.1: smallest = largest - ack_range. */
	range = largest - smallest;
	/* Calculate ACK Delay, adjusted by the ACK delay exponent. */
	delay = quic_ktime_get_us() - space->max_pn_time;
	delay >>= inq->ack_delay_exponent;

	/* Estimate the maximum frame length:
	 *   type + 4 * varints + ranges + ECN Counts.
	 */
	frame_len = 1 + quic_var_len(largest) + quic_var_len(delay) +
		    quic_var_len(num_gabs) + quic_var_len(range) +
		    quic_var_len(QUIC_PN_MAP_SIZE) * 2 * num_gabs +
		    sizeof(*ecn_count) * QUIC_ECN_MAX;
	if (path_ack)
		frame_len += quic_var_len(path_id);
	frame = quic_frame_alloc(frame_len, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	p = quic_put_var(frame->data, type);
	if (path_ack)
		p = quic_put_var(p, path_id);
	p = quic_put_var(p, largest); /* Largest Acknowledged. */
	p = quic_put_var(p, delay); /* ACK Delay. */
	p = quic_put_var(p, num_gabs); /* ACK Count. */
	p = quic_put_var(p, range); /* First ACK Range. */

	if (num_gabs) { /* Encode additional ACK Ranges and Gaps if present. */
		for (i = num_gabs - 1; i > 0; i--) {
			/* Gap. */
			p = quic_put_var(p, gabs[i].end - gabs[i].start);
			/* ACK Range Length. */
			p = quic_put_var(p,
					 gabs[i].start - gabs[i - 1].end - 2);
		}
		/* Final gap and range. */
		p = quic_put_var(p, gabs[0].end - gabs[0].start); /* Gap. */
		largest = gabs[0].start - 1 + space->base_pn - 1;
		range = largest - space->min_pn_seen;
		p = quic_put_var(p, range); /* ACK Range Length. */
	}
	if (quic_frame_ack_ecn(type)) {
		ecn_count = space->ecn_count[QUIC_ECN_LOCAL];
		p = quic_put_var(p, ecn_count[QUIC_ECN_ECT0]); /* ECT0 Count. */
		p = quic_put_var(p, ecn_count[QUIC_ECN_ECT1]); /* ECT1 Count. */
		p = quic_put_var(p, ecn_count[QUIC_ECN_CE]); /* ECN-CE Count. */
	}
	/* Finalize frame metadata. */
	frame->type = type;
	frame->len = (u16)(p - frame->data);
	frame->dlen = frame->len;
	frame->level = level;

	return frame;
}

/* rfc9000#section-19.2:
 *
 * PING Frame {
 *   Type (i) = 0x01,
 * }
 *
 * Endpoints can use PING frames to verify that their peers are still alive or
 * to check reachability to the peer.
 *
 * It is also used for PMTUD probing. When probe size is provided, it fills the
 * rest of the frame with zeros and sets the padding flag.
 */
static struct quic_frame *
quic_frame_ping_create(struct sock *sk, void *data, u16 type, gfp_t gfp)
{
	struct quic_probeinfo *info = data;
	u8 *p, buf[QUIC_FRAME_BUF_SMALL];
	struct quic_frame *frame;
	u32 overhead, frame_len;

	p = quic_put_var(buf, type);
	frame_len = (u32)(p - buf);

	frame = quic_frame_alloc(frame_len, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	frame->level = info->level;
	quic_put_data(frame->data, buf, frame_len);

	/* If a probe size is specified and larger than the overhead, request
	 * padding to reach that total size.
	 */
	overhead = quic_packet_overhead(sk, info->level, 0);
	if (info->size > overhead + frame_len)
		frame->padding = info->size - overhead - frame_len;
	return frame;
}

/* rfc9000#section-19.1:
 *
 * PADDING Frame {
 *   Type (i) = 0x00,
 * }
 *
 * A PADDING frame (type=0x00) has no semantic value. PADDING frames can be
 * used to increase the size of a packet.
 */
static struct quic_frame *
quic_frame_padding_create(struct sock *sk, void *data, u16 type, gfp_t gfp)
{
	struct quic_frame *frame;
	u32 *frame_len = data;

	frame = quic_frame_alloc(*frame_len + 1, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	quic_put_var(frame->data, type);
	memset(frame->data + 1, 0, *frame_len);

	return frame;
}

/* rfc9000#section-19.7:
 *
 *
 * NEW_TOKEN Frame {
 *   Type (i) = 0x07,
 *   Token Length (i),
 *   Token (..),
 * }
 *
 * The NEW_TOKEN frame is used by servers to provide address validation tokens
 * to clients.  These tokens can be used by clients to skip address validation
 * in future connections.
 */
static struct quic_frame *
quic_frame_new_token_create(struct sock *sk, void *data, u16 type, gfp_t gfp)
{
	struct quic_crypto *crypto = quic_crypto(sk, QUIC_CRYPTO_INITIAL);
	struct quic_conn_id_set *id_set = quic_source(sk);
	struct quic_path_group *paths = quic_paths(sk);
	struct quic_outqueue *outq = quic_outq(sk);
	u8 *p, buf[QUIC_FRAME_BUF_LARGE];
	struct quic_frame *frame;
	union quic_addr daddr;
	u32 tlen;
	int err;

	quic_get_bare_addr(&daddr, quic_path_daddr(paths, 0));

	/* Write token flags into buffer: QUIC_TOKEN_FLAG_REGULAR means regular
	 * token.
	 */
	buf[0] = QUIC_TOKEN_FLAG_REGULAR;
	/* Generate token into buf; includes client's address and conn ID. */
	err = quic_crypto_generate_token(crypto, &daddr, sizeof(daddr),
					 quic_conn_id_active(id_set, 0),
					 buf, &tlen);
	if (err)
		return ERR_PTR(err);

	frame = quic_frame_alloc(tlen + 1 + quic_var_len(tlen), NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	p = quic_put_var(frame->data, type);
	p = quic_put_var(p, tlen);
	p = quic_put_data(p, buf, tlen);
	frame->len = (u16)(p - frame->data);
	frame->dlen = frame->len;
	outq->token_pending = 1; /* Mark token pending until it gets ACKed. */

	return frame;
}

static struct quic_frame_frag *quic_frame_frag_alloc(u16 len)
{
	struct quic_frame_frag *frag;

	frag = kmalloc(sizeof(*frag) + len, GFP_KERNEL);
	if (frag) {
		frag->dlen = len;
		frag->next = NULL;
	}

	return frag;
}

static void quic_frame_frag_add(struct quic_frame *frame,
				struct quic_frame_frag *frag)
{
	if (frame->flist) {
		frag->next = frame->flist->next;
		frame->flist->next = frag;
	} else {
		frag->next = frag;
	}
	frame->flist = frag;
}

static void quic_frame_frags_free(struct quic_frame *frame)
{
	struct quic_frame_frag *head = frame->flist->next, *frag = head, *next;

	do {
		next = frag->next;
		kfree(frag);
		frag = next;
	} while (frag != head);
}

/* rfc9000#section-19.8:
 *
 * STREAM Frame {
 *  Type (i) = 0x08..0x0f,
 *  Stream ID (i),
 *  [Offset (i)],
 *  [Length (i)],
 *  Stream Data (..),
 * }
 *
 * STREAM frames implicitly create a stream and carry stream data. The Type
 * field in the STREAM frame takes the form 0b00001XXX (or the set of values
 * from 0x08 to 0x0f). The three low-order bits of the frame type determine the
 * fields that are present in the frame: The OFF bit (0x04); The LEN bit
 * (0x02); The FIN bit (0x01).
 */
static struct quic_frame *
quic_frame_stream_create(struct sock *sk, void *data, u16 type, gfp_t gfp)
{
	struct quic_msginfo *info = data;
	struct quic_frame_frag *frag;
	u32 max_frame_len, hlen = 1;
	struct quic_stream *stream;
	struct quic_frame *frame;
	u64 msg_len, wspace;
	u8 *p, nodelay = 0;

	stream = info->stream;
	/* Estimate header length: type (1 byte) + varint stream ID. */
	hlen += quic_var_len(stream->id);
	/* If there is a non-zero offset, include it and set OFF bit. */
	if (stream->send.bytes) {
		type |= QUIC_STREAM_BIT_OFF;
		hlen += quic_var_len(stream->send.bytes); /* varint Offset. */
	}
	max_frame_len = quic_packet_max_payload(quic_packet(sk)); /* MSS. */
	msg_len = iov_iter_count(info->msg); /* Total user message length. */
	wspace = quic_outq_wspace(sk, stream); /* Flow control limit. */

	/* Trim msg_len to respect flow control and MSS constraints. */
	if (msg_len <= wspace) { /* All data fits in flow control limit. */
		if (msg_len <= max_frame_len - hlen) { /* Fits in MSS. */
			/* If fully fits, include FIN bit if requested. */
			if (info->flags & MSG_QUIC_STREAM_FIN)
				type |= QUIC_STREAM_BIT_FIN;
		} else { /* Limit to MSS and mark as nodelay. */
			nodelay = 1;
			msg_len = max_frame_len - hlen;
		}
	} else { /* Limit to flow control limit. */
		msg_len = wspace;
		if (msg_len > max_frame_len - hlen) {
			/* Limit to MSS and mark as nodelay. */
			nodelay = 1;
			msg_len = max_frame_len - hlen;
		}
	}

	/* Use LEN when data is small so more frames can be appended;
	 * omit LEN when data is big as it extends to the end of the packet.
	 */
	if (msg_len + hlen + quic_var_len(msg_len) < max_frame_len) {
		type |= QUIC_STREAM_BIT_LEN;
		hlen += quic_var_len(QUIC_MAX_UDP_PAYLOAD);
	}

	frame = quic_frame_alloc(hlen, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	frame->stream = stream;
	frame->path = quic_slot_id(info->path_id);

	if (msg_len) { /* Allocate and attach frame fragment for the payload. */
		frag = quic_frame_frag_alloc(msg_len);
		if (!frag) {
			quic_frame_put(frame);
			return ERR_PTR(-ENOMEM);
		}
		/* Copy user data into the frame fragment. */
		if (!copy_from_iter_full(frag->data, msg_len, info->msg)) {
			quic_frame_put(frame);
			kfree(frag);
			return ERR_PTR(-EFAULT);
		}
		quic_frame_frag_add(frame, frag);
	}

	/* Encode STREAM frame header. */
	p = quic_put_var(frame->data, type);
	p = quic_put_var(p, stream->id);
	if (type & QUIC_STREAM_BIT_OFF)
		p = quic_put_var(p, stream->send.bytes);
	if (type & QUIC_STREAM_BIT_LEN)
		p = quic_put_var(p, msg_len);
	else
		frame->last = 1;

	/* Finalize frame metadata. */
	frame->type = type;
	frame->dlen = (u16)(p - frame->data);
	frame->bytes = (u16)msg_len;
	frame->len = frame->dlen + frame->bytes;
	frame->nodelay = nodelay;
	frame->stream_fin = !!(type & QUIC_STREAM_BIT_FIN);

	return frame;
}

/* rfc9000#section-19.20:
 *
 * HANDSHAKE_DONE Frame {
 *   Type (i) = 0x1e,
 * }
 *
 * The server uses a HANDSHAKE_DONE frame (type=0x1e) to signal confirmation of
 * the handshake to the client.
 */
static struct quic_frame *
quic_frame_handshake_done_create(struct sock *sk, void *data, u16 type,
				 gfp_t gfp)
{
	u8 *p, buf[QUIC_FRAME_BUF_SMALL];
	struct quic_frame *frame;
	u32 frame_len;

	p = quic_put_var(buf, type);
	frame_len = (u32)(p - buf);

	frame = quic_frame_alloc(frame_len, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	quic_put_data(frame->data, buf, frame_len);

	return frame;
}

/* rfc9000#section-19.6:
 *
 * CRYPTO Frame {
 *   Type (i) = 0x06,
 *   Offset (i),
 *   Length (i),
 *   Crypto Data (..),
 * }
 *
 * A CRYPTO frame (type=0x06) is used to transmit cryptographic handshake
 * messages. It can be sent in all packet types except 0-RTT. The CRYPTO frame
 * offers the cryptographic protocol an in-order stream of bytes. CRYPTO frames
 * are functionally identical to STREAM frames, except that they do not bear a
 * stream identifier.
 */
static struct quic_frame *
quic_frame_crypto_create(struct sock *sk, void *data, u16 type, gfp_t gfp)
{
	u32 max_frame_len, wspace, hlen = 1;
	struct quic_msginfo *info = data;
	struct quic_crypto *crypto;
	struct quic_frame *frame;
	u64 msg_len, offset;
	u8 *p;

	max_frame_len = quic_packet_max_payload(quic_packet(sk)); /* MSS. */
	/* Reserve space for a possible retry token in Client Initial. */
	if (info->level == QUIC_CRYPTO_INITIAL && !quic_is_serv(sk))
		max_frame_len -= (quic_var_len(QUIC_TOKEN_MAX_LEN) +
				  QUIC_TOKEN_MAX_LEN);
	crypto = quic_crypto(sk, info->level);
	msg_len = iov_iter_count(info->msg);
	wspace = sk_stream_wspace(sk);

	offset = crypto->send_offset;
	hlen += quic_var_len(offset);
	hlen += quic_var_len(max_frame_len);
	/* Trim msg_len to respect socket sndbuf and MSS constraints. */
	if (msg_len > wspace)
		msg_len = wspace;
	if (msg_len > max_frame_len - hlen)
		msg_len = max_frame_len - hlen;

	frame = quic_frame_alloc(msg_len + hlen, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	p = quic_put_var(frame->data, type);
	p = quic_put_var(p, offset);
	p = quic_put_var(p, msg_len);
	if (!copy_from_iter_full(p, msg_len, info->msg)) {
		quic_frame_put(frame);
		return ERR_PTR(-EFAULT);
	}
	p += msg_len;

	frame->bytes = (u16)msg_len;
	frame->len = (u16)(p - frame->data);
	frame->dlen = frame->len;
	frame->level = info->level;

	return frame;
}

/* rfc9000#section-19.16:
 *
 * RETIRE_CONNECTION_ID Frame {
 *   Type (i) = 0x19,
 *   Sequence Number (i),
 * }
 *
 * An endpoint sends a RETIRE_CONNECTION_ID frame (type=0x19) to indicate that
 * it will no longer use a connection ID that was issued by its peer.
 */
static struct quic_frame *
quic_frame_retire_conn_id_create(struct sock *sk, void *data, u16 type,
				 gfp_t gfp)
{
	struct quic_conn_id_set *id_set = quic_dest(sk);
	struct quic_connection_id_info info = {};
	struct quic_pathinfo *cid = data;
	u8 *p, buf[QUIC_FRAME_BUF_SMALL];
	struct quic_conn_id *active;
	u8 path_id = cid->path_id;
	struct quic_frame *frame;
	u32 frame_len;

	p = quic_put_var(buf, type);
	if (type == QUIC_FRAME_PATH_RETIRE_CONNECTION_ID)
		p = quic_put_var(p, path_id);
	p = quic_put_var(p, cid->value);
	frame_len = (u32)(p - buf);

	frame = quic_frame_alloc(frame_len, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	quic_put_data(frame->data, buf, frame_len);
	/* Remove the specified connection ID from the destination CID set. */
	quic_conn_id_retire(id_set, path_id, cid->value);
	quic_outq(sk)->retire_count[path_id]++;

	/* Notify the QUIC stack that a CID has been retired. */
	info.dest = 1;
	info.path_id = path_id;
	info.prior_to = quic_conn_id_first_number(id_set, path_id);
	active = quic_conn_id_active(id_set, path_id);
	if (!active)
		return frame;
	info.active = quic_conn_id_number(active);
	quic_inq_event_recv(sk, QUIC_EVENT_CONNECTION_ID, &info, sizeof(info),
			    gfp);

	return frame;
}

/* rfc9000#section-19.15:
 *
 * NEW_CONNECTION_ID Frame {
 *   Type (i) = 0x18,
 *   Sequence Number (i),
 *   Retire Prior To (i),
 *   Length (8),
 *   Connection ID (8..160),
 *   Stateless Reset Token (128),
 * }
 *
 * An endpoint sends a NEW_CONNECTION_ID frame (type=0x18) to provide its peer
 * with alternative connection IDs that can be used to break linkability when
 * migrating connections.
 */
static struct quic_frame *
quic_frame_new_conn_id_create(struct sock *sk, void *data, u16 type, gfp_t gfp)
{
	struct quic_crypto *crypto = quic_crypto(sk, QUIC_CRYPTO_INITIAL);
	u8 *p, buf[QUIC_FRAME_BUF_LARGE], token[QUIC_CONN_ID_TOKEN_LEN];
	struct quic_conn_id_set *id_set = quic_source(sk);
	u32 frame_len, tlen = QUIC_CONN_ID_TOKEN_LEN;
	struct quic_pathinfo *cid = data;
	struct quic_conn_id scid = {};
	u8 path_id = cid->path_id;
	struct quic_frame *frame;
	u64 seqno;
	int err;

	/* Compute the next sequence number for the new connection ID. */
	seqno = quic_conn_id_next_number(id_set, path_id);

	p = quic_put_var(buf, type);
	if (type == QUIC_FRAME_PATH_NEW_CONNECTION_ID)
		p = quic_put_var(p, path_id);
	p = quic_put_var(p, seqno);
	p = quic_put_var(p, cid->value);
	/* Generate value for the new source connection ID (SCID). */
	quic_conn_id_generate(&scid);
	p = quic_put_int(p, scid.len, 1);
	p = quic_put_data(p, scid.data, scid.len);
	/* rfc9000#section-10.3:
	 *
	 * A stateless reset token is specific to a connection ID. An endpoint
	 * issues a stateless reset token by including the value in the
	 * Stateless Reset Token field of a NEW_CONNECTION_ID frame.
	 */
	err = quic_crypto_derive_secret(crypto, scid.data, scid.len,
					"stateless_reset", token, tlen);
	if (err)
		return ERR_PTR(err);
	p = quic_put_data(p, token, tlen);
	frame_len = (u32)(p - buf);

	frame = quic_frame_alloc(frame_len, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	quic_put_data(frame->data, buf, frame_len);

	/* Register the new SCID in the connection ID set with the new sequence
	 * number.
	 */
	err = quic_conn_id_add(id_set, &scid, seqno, sk, path_id, gfp);
	if (err) {
		quic_frame_put(frame);
		return ERR_PTR(err);
	}
	quic_outq(sk)->issue_count[path_id]++;

	return frame;
}

/* rfc9000#section-19.18:
 *
 * PATH_RESPONSE Frame {
 *   Type (i) = 0x1b,
 *   Data (64),
 * }
 *
 * A PATH_RESPONSE frame (type=0x1b) is sent in response to a PATH_CHALLENGE
 * frame.
 */
static struct quic_frame *
quic_frame_path_response_create(struct sock *sk, void *data, u16 type,
				gfp_t gfp)
{
	u8 *p, buf[QUIC_FRAME_BUF_SMALL], *entropy = data;
	struct quic_frame *frame;
	u32 frame_len, len;

	p = quic_put_var(buf, type);
	p = quic_put_data(p, entropy, QUIC_PATH_ENTROPY_LEN);
	frame_len = (u32)(p - buf);

	len = frame_len;
	if (quic_paths(sk)->multipath_enabled)
		len = sizeof(struct quic_path_response);
	frame = quic_frame_alloc(len, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	frame->len = frame_len;
	frame->dlen = frame_len;
	quic_put_data(frame->data, buf, frame_len);

	return frame;
}

/* rfc9000#section-19.17:
 *
 * PATH_CHALLENGE Frame {
 *   Type (i) = 0x1a,
 *   Data (64),
 * }
 *
 * Endpoints can use PATH_CHALLENGE frames (type=0x1a) to check reachability to
 * the peer and for path validation during connection migration.
 */
static struct quic_frame *
quic_frame_path_challenge_create(struct sock *sk, void *data, u16 type,
				 gfp_t gfp)
{
	u8 *p, *entropy, buf[QUIC_FRAME_BUF_SMALL];
	struct quic_frame *frame;
	u32 frame_len;

	entropy = data;
	/* Generate new entropy each time. */
	get_random_bytes(entropy, QUIC_PATH_ENTROPY_LEN);

	p = quic_put_var(buf, type);
	p = quic_put_data(p, entropy, QUIC_PATH_ENTROPY_LEN);
	frame_len = (u32)(p - buf);

	frame = quic_frame_alloc(frame_len, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	quic_put_data(frame->data, buf, frame_len);

	return frame;
}

/* rfc9000#section-19.4:
 *
 * RESET_STREAM Frame {
 *   Type (i) = 0x04,
 *   Stream ID (i),
 *   Application Protocol Error Code (i),
 *   Final Size (i),
 * }
 *
 * An endpoint uses a RESET_STREAM frame (type=0x04) to abruptly terminate the
 * sending part of a stream.
 */
static struct quic_frame *
quic_frame_reset_stream_create(struct sock *sk, void *data, u16 type, gfp_t gfp)
{
	struct quic_stream_table *streams = quic_streams(sk);
	struct quic_errinfo *info = data; /* Error info. */
	u8 *p, buf[QUIC_FRAME_BUF_LARGE];
	struct quic_stream *stream;
	struct quic_frame *frame;
	u32 frame_len;

	stream = quic_stream_find(streams, info->stream_id, sock_net(sk));
	if (WARN_ON_ONCE(!stream))
		return ERR_PTR(-ENOENT);

	p = quic_put_var(buf, type);
	p = quic_put_var(p, info->stream_id);
	p = quic_put_var(p, info->errcode);
	p = quic_put_var(p, stream->send.bytes);
	frame_len = (u32)(p - buf);

	frame = quic_frame_alloc(frame_len, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	quic_put_data(frame->data, buf, frame_len);
	stream->send.errcode = info->errcode;
	frame->stream = stream;

	/* Clear active stream ID if this stream was active. */
	if (streams->active_stream_id == stream->id)
		streams->active_stream_id = -1;

	return frame;
}

/* rfc9000#section-19.5:
 *
 * STOP_SENDING Frame {
 *   Type (i) = 0x05,
 *   Stream ID (i),
 *   Application Protocol Error Code (i),
 * }
 *
 * An endpoint uses a STOP_SENDING frame (type=0x05) to communicate that
 * incoming data is being discarded on receipt per application request.
 * STOP_SENDING requests that a peer cease transmission on a stream.
 */
static struct quic_frame *
quic_frame_stop_sending_create(struct sock *sk, void *data, u16 type, gfp_t gfp)
{
	struct quic_stream_table *streams = quic_streams(sk);
	struct quic_errinfo *info = data; /* Error info. */
	u8 *p, buf[QUIC_FRAME_BUF_SMALL];
	struct quic_stream *stream;
	struct quic_frame *frame;
	u32 frame_len;

	stream = quic_stream_find(streams, info->stream_id, sock_net(sk));
	if (WARN_ON_ONCE(!stream))
		return ERR_PTR(-ENOENT);

	p = quic_put_var(buf, type);
	p = quic_put_var(p, info->stream_id);
	p = quic_put_var(p, info->errcode);
	frame_len = (u32)(p - buf);

	frame = quic_frame_alloc(frame_len, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	quic_put_data(frame->data, buf, frame_len);
	stream->recv.stop_sent = 1; /* Mark stop sending request sent. */
	frame->stream = stream;

	return frame;
}

/* rfc9000#section-19.9:
 *
 * MAX_DATA Frame {
 *   Type (i) = 0x10,
 *   Maximum Data (i),
 * }
 *
 * A MAX_DATA frame (type=0x10) is used in flow control to inform the peer of
 * the maximum amount of data that can be sent on the connection as a whole.
 */
static struct quic_frame *
quic_frame_max_data_create(struct sock *sk, void *data, u16 type, gfp_t gfp)
{
	u8 *p, buf[QUIC_FRAME_BUF_SMALL];
	struct quic_inqueue *inq = data;
	struct quic_frame *frame;
	u32 frame_len;

	p = quic_put_var(buf, type);
	p = quic_put_var(p, inq->max_bytes);
	frame_len = (u32)(p - buf);

	frame = quic_frame_alloc(frame_len, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	quic_put_data(frame->data, buf, frame_len);

	return frame;
}

/* rfc9000#section-19.10:
 *
 * MAX_STREAM_DATA Frame {
 *   Type (i) = 0x11,
 *   Stream ID (i),
 *   Maximum Stream Data (i),
 * }
 *
 * A MAX_STREAM_DATA frame (type=0x11) is used in flow control to inform a peer
 * of the maximum amount of data that can be sent on a stream.
 */
static struct quic_frame *
quic_frame_max_stream_data_create(struct sock *sk, void *data, u16 type,
				  gfp_t gfp)
{
	struct quic_stream *stream = data;
	u8 *p, buf[QUIC_FRAME_BUF_SMALL];
	struct quic_frame *frame;
	u32 frame_len;

	p = quic_put_var(buf, type);
	p = quic_put_var(p, stream->id);
	p = quic_put_var(p, stream->recv.max_bytes);
	frame_len = (u32)(p - buf);

	frame = quic_frame_alloc(frame_len, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	quic_put_data(frame->data, buf, frame_len);
	frame->stream = stream;

	return frame;
}

/* rfc9000#section-19.11:
 *
 * MAX_STREAMS (_UNI or _BIDI) Frame {
 *   Type (i) = 0x12..0x13,
 *   Maximum Streams (i),
 * }
 *
 * A MAX_STREAMS frame (type=0x12 or 0x13) informs the peer of the cumulative
 * number of streams of a given type it is permitted to open. A
 * MAX_STREAMS_BIDI frame applies to bidirectional streams, and a
 * MAX_STREAMS_UNI frame applies to unidirectional streams.
 */
static struct quic_frame *
quic_frame_max_streams_uni_create(struct sock *sk, void *data, u16 type,
				  gfp_t gfp)
{
	u8 *p, buf[QUIC_FRAME_BUF_SMALL];
	struct quic_frame *frame;
	u64 *max = data;
	u32 frame_len;

	p = quic_put_var(buf, type);
	p = quic_put_var(p, *max);
	frame_len = (u32)(p - buf);

	frame = quic_frame_alloc(frame_len, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	quic_put_data(frame->data, buf, frame_len);

	return frame;
}

/* Similar to quic_frame_max_streams_uni_create(). */
static struct quic_frame *
quic_frame_max_streams_bidi_create(struct sock *sk, void *data, u16 type,
				   gfp_t gfp)
{
	u8 *p, buf[QUIC_FRAME_BUF_SMALL];
	struct quic_frame *frame;
	u64 *max = data;
	u32 frame_len;

	p = quic_put_var(buf, type);
	p = quic_put_var(p, *max);
	frame_len = (u32)(p - buf);

	frame = quic_frame_alloc(frame_len, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	quic_put_data(frame->data, buf, frame_len);

	return frame;
}

/* rfc9000#section-19.19:
 *
 * CONNECTION_CLOSE or CONNECTION_CLOSE_APP Frame {
 *   Type (i) = 0x1c..0x1d,
 *   Error Code (i),
 *   [Frame Type (i)],
 *   Reason Phrase Length (i),
 *   Reason Phrase (..),
 * }
 *
 * An endpoint sends a CONNECTION_CLOSE or CONNECTION_CLOSE_APP frame to notify
 * its peer that the connection is being closed. The CONNECTION_CLOSE frame is
 * used to signal errors at only the QUIC layer, or the absence of errors (with
 * the NO_ERROR code). The CONNECTION_CLOSE_APP is used to signal an error with
 * the application that uses QUIC.
 */
static struct quic_frame *
quic_frame_connection_close_create(struct sock *sk, void *data, u16 type,
				   gfp_t gfp)
{
	u8 *p, buf[QUIC_FRAME_BUF_LARGE], *phrase, *level = data;
	struct quic_outqueue *outq = quic_outq(sk);
	u32 frame_len, phrase_len = 0, ftype;
	struct quic_frame *frame;

	p = quic_put_var(buf, type);
	p = quic_put_var(p, outq->close_errcode);

	phrase = outq->close_phrase;
	ftype = outq->close_frame;
	if (type == QUIC_FRAME_CONNECTION_CLOSE) {
		if (outq->close_errcode == QUIC_TRANSPORT_ERROR_APPLICATION) {
			phrase = NULL;
			ftype = 0;
		}
		p = quic_put_var(p, ftype);
	}

	if (phrase)
		phrase_len = strlen(phrase);
	p = quic_put_var(p, phrase_len);
	p = quic_put_data(p, phrase, phrase_len);

	frame_len = (u32)(p - buf);

	frame = quic_frame_alloc(frame_len, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	if (type == QUIC_FRAME_CONNECTION_CLOSE)
		QUIC_INC_STATS(sock_net(sk), QUIC_MIB_FRM_OUTCLOSES);
	frame->level = *level;
	quic_put_data(frame->data, buf, frame_len);

	pr_debug("%s: level: %d, errcode: %u, frame: %u\n", __func__,
		 frame->level, outq->close_errcode, outq->close_frame);

	return frame;
}

/* rfc9000#section-19.12:
 *
 * DATA_BLOCKED Frame {
 *   Type (i) = 0x14,
 *   Maximum Data (i),
 * }
 *
 * A sender SHOULD send a DATA_BLOCKED frame (type=0x14) when it wishes to send
 * data but is unable to do so due to connection-level flow control.
 */
static struct quic_frame *
quic_frame_data_blocked_create(struct sock *sk, void *data, u16 type, gfp_t gfp)
{
	struct quic_outqueue *outq = data;
	u8 *p, buf[QUIC_FRAME_BUF_SMALL];
	struct quic_frame *frame;
	u32 frame_len;

	p = quic_put_var(buf, type);
	p = quic_put_var(p, outq->max_bytes);
	frame_len = (u32)(p - buf);

	frame = quic_frame_alloc(frame_len, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	quic_put_data(frame->data, buf, frame_len);

	return frame;
}

/* rfc9000#section-19.13:
 *
 * STREAM_DATA_BLOCKED Frame {
 *   Type (i) = 0x15,
 *   Stream ID (i),
 *   Maximum Stream Data (i),
 * }
 *
 * A sender SHOULD send a STREAM_DATA_BLOCKED frame (type=0x15) when it wishes
 * to send data but is unable to do so due to stream-level flow control. This
 * frame is analogous to DATA_BLOCKED.
 */
static struct quic_frame *
quic_frame_stream_data_blocked_create(struct sock *sk, void *data, u16 type,
				      gfp_t gfp)
{
	struct quic_stream *stream = data;
	u8 *p, buf[QUIC_FRAME_BUF_SMALL];
	struct quic_frame *frame;
	u32 frame_len;

	p = quic_put_var(buf, type);
	p = quic_put_var(p, stream->id);
	p = quic_put_var(p, stream->send.max_bytes);
	frame_len = (u32)(p - buf);

	frame = quic_frame_alloc(frame_len, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	quic_put_data(frame->data, buf, frame_len);
	frame->stream = stream;

	return frame;
}

/* rfc9000#section-19.14:
 *
 * STREAMS_BLOCKED (_UNI or _BIDI) Frame {
 *   Type (i) = 0x16..0x17,
 *   Maximum Streams (i),
 * }
 *
 * A sender SHOULD send a STREAMS_BLOCKED frame when it wishes to open a stream
 * but is unable to do so due to the maximum stream limit set by its peer. A
 * STREAMS_BLOCKED_BIDI frame is used to indicate reaching the bidirectional
 * stream limit, and a STREAMS_BLOCKED_UNI frame is used to indicate reaching
 * the unidirectional stream limit.
 */
static struct quic_frame *
quic_frame_streams_blocked_uni_create(struct sock *sk, void *data, u16 type,
				      gfp_t gfp)
{
	struct quic_stream_table *streams = quic_streams(sk);
	s64 max = streams->send.max_uni_stream_id;
	u8 *p, buf[QUIC_FRAME_BUF_SMALL];
	struct quic_frame *frame;
	u32 frame_len;

	p = quic_put_var(buf, type);
	p = quic_put_var(p, quic_stream_id_to_streams(max));
	frame_len = (u32)(p - buf);

	frame = quic_frame_alloc(frame_len, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	quic_put_data(frame->data, buf, frame_len);
	streams->send.uni_blocked = 1;

	return frame;
}

/* Similar to quic_frame_streams_blocked_uni_create(). */
static struct quic_frame *
quic_frame_streams_blocked_bidi_create(struct sock *sk, void *data, u16 type,
				       gfp_t gfp)
{
	struct quic_stream_table *streams = quic_streams(sk);
	s64 max = streams->send.max_bidi_stream_id;
	u8 *p, buf[QUIC_FRAME_BUF_SMALL];
	struct quic_frame *frame;
	u32 frame_len;

	p = quic_put_var(buf, type);
	p = quic_put_var(p, quic_stream_id_to_streams(max));
	frame_len = (u32)(p - buf);

	frame = quic_frame_alloc(frame_len, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	quic_put_data(frame->data, buf, frame_len);
	streams->send.bidi_blocked = 1;

	return frame;
}

static struct quic_frame *quic_frame_rx_alloc(struct quic_frame *frame, u8 *p,
					      u16 len, gfp_t gfp)
{
	struct quic_frame *nframe;

	/* Copy out if the payload uses < 1/4 of the skb; pinning the whole skb
	 * while charging only the payload would let a peer bypass sk_rcvbuf.
	 */
	if ((u32)len * 4 < frame->skb->truesize) {
		nframe = quic_frame_alloc(len, NULL, gfp);
		if (nframe)
			memcpy(nframe->data, p, len);
		return nframe;
	}

	nframe = quic_frame_alloc(len, p, gfp);
	if (nframe)
		nframe->skb = skb_get(frame->skb);
	return nframe;
}

/* Drop an already-received prefix from an RX frame. A copied frame is shifted
 * to stay at its kmalloc() base. An skb-backed frame advances into the shared
 * data; once the remainder uses < 1/4 of the skb, copy it out and release the
 * skb so a trimmed overlap cannot pin a whole skb charged as a few bytes.
 */
void quic_frame_rx_trim(struct quic_frame *frame, u16 overlap, gfp_t gfp)
{
	u16 len = frame->len - overlap;
	u8 *data;

	if (!frame->skb) {
		memmove(frame->data, frame->data + overlap, len);
		goto out;
	}

	frame->data += overlap;
	if ((u32)len * 4 < frame->skb->truesize) {
		data = kmalloc(len, gfp);
		if (data) {
			memcpy(data, frame->data, len);
			consume_skb(frame->skb);
			frame->skb = NULL;
			frame->data = data;
		}
	}
out:
	frame->len -= overlap;
	frame->bytes -= overlap;
	frame->offset += overlap;
}

static int quic_frame_crypto_process(struct sock *sk, struct quic_frame *frame,
				     u16 type, gfp_t gfp)
{
	struct quic_frame *nframe;
	u32 len = frame->len;
	u8 *p = frame->data;
	u64 offset, length;
	int err;

	if (!quic_get_var(&p, &len, &offset))
		return -EBADMSG;
	if (!quic_get_var(&p, &len, &length) || length > len)
		return -EBADMSG;
	if (!length)
		goto out;
	/* rfc9000#section-19.6:
	 *
	 * The largest offset delivered on a stream -- the sum of the offset
	 * and data length -- cannot exceed 2^62-1. Receipt of a frame that
	 * exceeds this limit MUST be treated as a connection error of type
	 * FRAME_ENCODING_ERROR or CRYPTO_BUFFER_EXCEEDED.
	 */
	if (offset + length > QUIC_VARINT_8BYTE_MAX) {
		frame->errcode = QUIC_TRANSPORT_ERROR_FRAME_ENCODING;
		return -EINVAL;
	}

	/* Allocate a new frame for the crypto payload. */
	nframe = quic_frame_rx_alloc(frame, p, length, gfp);
	if (!nframe)
		return -ENOMEM;

	nframe->offset = offset;
	nframe->level = frame->level;
	nframe->bytes = nframe->len;

	/* Submit the CRYPTO frame to inqueue for reassembly and processing. */
	err = quic_inq_handshake_recv(sk, nframe, gfp);
	if (err) {
		frame->errcode = nframe->errcode; /* Propagate error reason. */
		quic_frame_put(nframe);
		return err;
	}
out:
	len -= length;
	/* Return number of bytes consumed from the original frame. */
	return (int)(frame->len - len);
}

static int quic_frame_stream_error(struct quic_stream *stream,
				   struct quic_frame *frame)
{
	int err = PTR_ERR(stream);

	if (err == -ENOSTR) /* Stream already released. */
		return 0;
	if (err == -ENOMEM)
		return err;
	if (err == -EAGAIN)
		frame->errcode = QUIC_TRANSPORT_ERROR_STREAM_LIMIT;
	else
		frame->errcode = QUIC_TRANSPORT_ERROR_STREAM_STATE;
	return err;
}

static int quic_frame_stream_process(struct sock *sk, struct quic_frame *frame,
				     u16 type, gfp_t gfp)
{
	struct quic_stream_table *streams = quic_streams(sk);
	u64 stream_id, payload_len, offset = 0;
	struct quic_stream *stream;
	struct quic_frame *nframe;
	u32 len = frame->len;
	u8 *p = frame->data;
	int err;

	if (!quic_get_var(&p, &len, &stream_id))
		return -EBADMSG;
	if (type & QUIC_STREAM_BIT_OFF) {
		if (!quic_get_var(&p, &len, &offset))
			return -EBADMSG;
	}

	payload_len = len;
	if (type & QUIC_STREAM_BIT_LEN) {
		if (!quic_get_var(&p, &len, &payload_len) || payload_len > len)
			return -EBADMSG;
	}
	/* rfc9000#section-19.8:
	 *
	 * The largest offset delivered on a stream -- the sum of the offset
	 * and data length -- cannot exceed 2^62-1, as it is not possible to
	 * provide flow control credit for that data. Receipt of a frame that
	 * exceeds this limit MUST be treated as a connection error of type
	 * FRAME_ENCODING_ERROR or FLOW_CONTROL_ERROR.
	 */
	if (offset + payload_len > QUIC_VARINT_8BYTE_MAX) {
		frame->errcode = QUIC_TRANSPORT_ERROR_FRAME_ENCODING;
		return -EINVAL;
	}

	/* Look up the stream for receiving data (may create it if valid). */
	stream = quic_stream_get(streams, (s64)stream_id, MSG_QUIC_STREAM_NEW,
				 quic_is_serv(sk), false, false, sock_net(sk),
				 gfp);
	if (IS_ERR(stream)) {
		/* rfc9000#section-4.6:
		 *
		 * An endpoint that receives a frame with a stream ID exceeding
		 * the limit it has sent MUST treat this as a connection error
		 * of type STREAM_LIMIT_ERROR.
		 *
		 * rfc9000#section-19.8:
		 *
		 * An endpoint MUST terminate the connection with error
		 * STREAM_STATE_ERROR if it receives a STREAM frame for a
		 * locally initiated stream that has not yet been created, or
		 * for a send-only stream.
		 */
		err = quic_frame_stream_error(stream, frame);
		if (err)
			return err;
		goto out;
	}

	/* Follows the same processing logic as quic_frame_crypto_process(). */
	nframe = quic_frame_rx_alloc(frame, p, payload_len, gfp);
	if (!nframe)
		return -ENOMEM;

	nframe->offset = offset;
	nframe->stream = stream;
	nframe->stream_fin = !!(type & QUIC_STREAM_BIT_FIN);
	nframe->level = frame->level;
	nframe->bytes = nframe->len;

	err = quic_inq_stream_recv(sk, nframe, gfp);
	if (err) {
		frame->errcode = nframe->errcode;
		quic_frame_put(nframe);
		return err;
	}

out:
	len -= payload_len;
	return (int)(frame->len - len);
}

static int quic_frame_ack_process(struct sock *sk, struct quic_frame *frame,
				  u16 type, gfp_t gfp)
{
	u64 largest, smallest, first_range, range, delay, count, gap, i;
	struct quic_ack_range ranges[QUIC_PN_MAP_MAX_GABS + 1];
	struct quic_outqueue *outq = quic_outq(sk);
	u8 *p = frame->data, level = frame->level;
	u64 ecn_count[QUIC_ECN_MAX], time = 0;
	struct quic_pnspace *space;
	struct quic_cong *cong;
	u32 len = frame->len;
	s64 max_pn_acked;
	u8 path_id = 0;
	int nr = 0;
	int err;

	if (quic_frame_path_ack(type)) {
		err = quic_mp_parse_cid_path(frame, &p, &len, &path_id,
					     quic_paths(sk)->max_path_id);
		if (err)
			return err;
	}

	if (!quic_get_var(&p, &len, &largest) ||
	    !quic_get_var(&p, &len, &delay) ||
	    !quic_get_var(&p, &len, &count) ||
	    !quic_get_var(&p, &len, &first_range))
		return -EBADMSG;

	cong = quic_cong(sk, path_id);
	space = quic_pnspace(sk, level, path_id);
	/* Parse but ignore ACKs for abandoned paths (RFC 10069, 3.4.3). */
	if (level == QUIC_CRYPTO_APP &&
	    quic_path(quic_paths(sk), path_id)->abandoned)
		space = NULL;
	if (space && (s64)largest >= space->next_pn) {
		/* rfc9000#section-13.1:
		 *
		 * An endpoint SHOULD treat receipt of an acknowledgment for a
		 * packet it did not send as a connection error of type
		 * PROTOCOL_VIOLATION, if it is able to detect the condition.
		 */
		frame->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
		return -EINVAL;
	}

	/* rfc9000#section-19.3.1:
	 *
	 * smallest = largest - ack_range.
	 *
	 * If any computed packet number is negative, an endpoint MUST generate
	 * a connection error of type FRAME_ENCODING_ERROR.
	 */
	if (first_range > largest) {
		frame->errcode = QUIC_TRANSPORT_ERROR_FRAME_ENCODING;
		return -EINVAL;
	}

	smallest = largest - first_range;
	ranges[nr].largest = (s64)largest;
	ranges[nr].smallest = (s64)smallest;
	nr++;
	for (i = 0; i < count; i++) {
		if (!quic_get_var(&p, &len, &gap) ||
		    !quic_get_var(&p, &len, &range))
			return -EBADMSG;
		/* rfc9000#section-19.3.1:
		 *
		 * smallest = largest - ack_range;
		 * largest = previous_smallest - gap - 2.
		 *
		 * If any computed packet number is negative, an endpoint MUST
		 * generate a connection error of type FRAME_ENCODING_ERROR.
		 */
		if (gap + 2 > smallest || range > smallest - gap - 2) {
			frame->errcode = QUIC_TRANSPORT_ERROR_FRAME_ENCODING;
			return -EINVAL;
		}
		largest = smallest - gap - 2;
		smallest = largest - range;
		/* Bound work to the first QUIC_PN_MAP_MAX_GABS gaps. */
		if (nr <= QUIC_PN_MAP_MAX_GABS) {
			ranges[nr].largest = (s64)largest;
			ranges[nr].smallest = (s64)smallest;
			nr++;
		}
	}

	if (quic_frame_ack_ecn(type) &&
	    (!quic_get_var(&p, &len, &ecn_count[QUIC_ECN_ECT0]) ||
	     !quic_get_var(&p, &len, &ecn_count[QUIC_ECN_ECT1]) ||
	     !quic_get_var(&p, &len, &ecn_count[QUIC_ECN_CE])))
		return -EBADMSG;
	if (!space)
		return (int)(frame->len - len);

	quic_packet(sk)->has_sack |= BIT(path_id);
	cong->time = QUIC_SKB_CB(frame->skb)->time;
	max_pn_acked = space->max_pn_acked_seen;
	quic_pnspace_reset_ecn_acked(space);

	/* Adjust by the ACK delay exponent, capping to avoid shift/u32
	 * overflow; an overlarge delay is dropped by the RTT update.
	 */
	delay = min_t(u64, delay, U32_MAX >> outq->ack_delay_exponent);
	delay <<= outq->ack_delay_exponent;
	/* rfc9002#section-5.3:
	 *
	 * SHOULD ignore the peer's max_ack_delay until the handshake is
	 * confirmed;
	 *
	 * MUST use the lesser of the acknowledgment delay and the peer's
	 * max_ack_delay after the handshake is confirmed;
	 */
	if (quic_is_confirmed(sk) && delay > cong->max_ack_delay)
		delay = cong->max_ack_delay;

	/* rfc9002#section-7.8:
	 *
	 * Snapshot whether the sender was cwnd-limited before processing this
	 * ACK batch. One MSS of slack matches the send-path blocking check.
	 */
	cong->window_limited = quic_path_inflight(sk, space) + cong->mss >
			       cong->window;

	/* ACK all parsed ranges in one pass. */
	quic_outq_transmitted_sack(sk, level, path_id, ranges, nr, delay, &time,
				   gfp);
	quic_pnspace_set_max_pn_acked_seen(space, ranges[0].largest);
	if (level == QUIC_CRYPTO_APP && quic_paths(sk)->multipath_enabled)
		quic_mp_key_update_ack(sk, frame, path_id, ranges[0].largest);

	if (!time) /* No RTT/ECN processing if nothing was acked. */
		goto out;

	if (!quic_frame_ack_ecn(type)) {
		/* ECN-marked packets acknowledged without ECN counts; skip
		 * reordered ACKs as below.
		 */
		if (space->max_pn_acked_seen > max_pn_acked &&
		    quic_pnspace_has_ecn_acked(space))
			quic_outq_reset_ecn(sk, path_id, true);
		goto out;
	}

	/* rfc9000#section-13.4.2.1:
	 *
	 * Validating ECN counts from reordered ACK frames can result in
	 * failure. An endpoint MUST NOT fail ECN validation as a result of
	 * processing an ACK frame that does not increase the largest
	 * acknowledged packet number.
	 */
	if (space->max_pn_acked_seen > max_pn_acked) {
		if (!quic_pnspace_validate_ecn(space, ecn_count)) {
			quic_outq_reset_ecn(sk, path_id, true);
			goto out;
		}
		if (quic_pnspace_has_ecn_acked(space))
			quic_path(quic_paths(sk), path_id)->ecn_enabled = 1;
	}
	if (quic_pnspace_set_ecn_peer(space, ecn_count)) {
		quic_cong_on_process_ecn(cong, time);
		quic_outq_sync_window(sk);
	}
out:
	return (int)(frame->len - len);
}

static int quic_frame_new_conn_id_process(struct sock *sk,
					  struct quic_frame *frame, u16 type,
					  gfp_t gfp)
{
	struct quic_conn_id_set *id_set = quic_dest(sk);
	u64 seqno, prior, length, first, last;
	struct quic_conn_id dcid = {};
	u8 *p = frame->data, *token;
	u32 len = frame->len;
	u8 path_id = 0;
	int err;

	if (type == QUIC_FRAME_PATH_NEW_CONNECTION_ID) {
		/* The peer's MAX_PATH_ID may still be in flight. */
		err = quic_mp_parse_cid_path(frame, &p, &len, &path_id,
					     quic_paths(sk)->local_max_path_id);
		if (err)
			return err;
	} else if (!quic_conn_id_active(id_set, path_id)->len) {
		/* rfc9000#section-19.15:
		 *
		 * An endpoint that is sending packets with a zero-length
		 * Destination Connection ID MUST treat receipt of a
		 * NEW_CONNECTION_ID frame as a connection error of type
		 * PROTOCOL_VIOLATION.
		 */
		frame->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
		return -EINVAL;
	}
	if (!quic_get_var(&p, &len, &seqno) ||
	    !quic_get_var(&p, &len, &prior) ||
	    !quic_get_int(&p, &len, &length, 1))
		return -EBADMSG;
	/* rfc9000#section-19.15: a Length outside 1..20 or a Retire Prior To
	 * greater than the Sequence Number is a FRAME_ENCODING_ERROR.
	 */
	if (!length || length > QUIC_CONN_ID_MAX_LEN || prior > seqno) {
		frame->errcode = QUIC_TRANSPORT_ERROR_FRAME_ENCODING;
		return -EINVAL;
	}
	if (length + QUIC_CONN_ID_TOKEN_LEN > len)
		return -EBADMSG;
	if (seqno > U32_MAX) /* Valid, but not supported. */
		return -EINVAL;

	if (quic_path(quic_paths(sk), path_id)->abandoned)
		return frame->len - len + length + QUIC_CONN_ID_TOKEN_LEN;

	memcpy(dcid.data, p, length);
	dcid.len = (u8)length;
	token = p + length;

	/* Reject prior beyond the last CID to limit out-of-order
	 * NEW_CONNECTION_ID frames cached in the list, unless the frame adds
	 * the next CID and retires all earlier ones.
	 */
	last = quic_conn_id_last_number(id_set, path_id);
	if (last == U32_MAX ? prior != 0 : prior > last && seqno != last + 1)
		return -EINVAL;

	/* On additional paths, CID 0 can arrive after a higher sequence. */
	first = path_id ? quic_path(quic_paths(sk), path_id)->retire_prior_to :
			  quic_conn_id_first_number(id_set, 0);
	if (first == U32_MAX)
		first = 0;
	if (seqno < first) /* This seqno was already used, skip processing. */
		goto out;
	if (prior < first)
		prior = first;
	if (seqno - prior + 1 > id_set->max_count) {
		/* rfc9000#section-5.1.1:
		 *
		 * After processing a NEW_CONNECTION_ID frame and adding and
		 * retiring active connection IDs, if the number of active
		 * connection IDs exceeds the value advertised in its
		 * active_connection_id_limit transport parameter, an endpoint
		 * MUST close the connection with an error of type
		 * CONNECTION_ID_LIMIT_ERROR.
		 */
		frame->errcode = QUIC_TRANSPORT_ERROR_CONNECTION_ID_LIMIT;
		return -EINVAL;
	}

	err = quic_conn_id_add(id_set, &dcid, seqno, token, path_id, gfp);
	if (err)
		return err;

	/* rfc9000#section-5.1.2:
	 *
	 * Upon receipt of an increased Retire Prior To field, the peer MUST
	 * stop using the corresponding connection IDs and retire them with
	 * RETIRE_CONNECTION_ID frames before adding the newly provided
	 * connection ID to the set of active connection IDs.
	 */
	if (prior > first &&
	    (path_id || prior <= quic_conn_id_last_number(id_set, path_id))) {
		/* Bound unacked RETIRE frames a flooding peer can queue. */
		if (quic_outq(sk)->retire_count[path_id] >=
		    id_set->max_count * 2) {
			frame->errcode =
				QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
			return -EINVAL;
		}
		err = quic_outq_transmit_retire_conn_id(sk, prior, frame->path,
							path_id, true, gfp);
		if (err)
			return err;
	}

	/* If path migration is pending due to missing connection IDs, trigger
	 * probing on the alternate path to continue the migration.
	 */
	if (!path_id &&
	    quic_path_alt_state(quic_paths(sk), QUIC_PATH_ALT_PENDING))
		quic_outq_probe_path_alt(sk, true, gfp);

out:
	len -= (length + QUIC_CONN_ID_TOKEN_LEN);
	return (int)(frame->len - len);
}

static int quic_frame_retire_conn_id_process(struct sock *sk,
					     struct quic_frame *frame, u16 type,
					     gfp_t gfp)
{
	struct quic_conn_id_set *id_set = quic_source(sk);
	struct quic_connection_id_info info = {};
	struct quic_conn_id *conn_id;
	u64 seqno, last, first;
	u32 len = frame->len;
	u8 *p = frame->data;
	u8 path_id = 0;
	int err;

	if (type == QUIC_FRAME_PATH_RETIRE_CONNECTION_ID) {
		err = quic_mp_parse_cid_path(frame, &p, &len, &path_id,
					     quic_paths(sk)->max_path_id);
		if (err)
			return err;
	} else if (!quic_conn_id_active(id_set, path_id)->len) {
		/* rfc9000#section-19.16:
		 *
		 * An endpoint that provides a zero-length connection ID MUST
		 * treat receipt of a RETIRE_CONNECTION_ID frame as a
		 * connection error of type PROTOCOL_VIOLATION.
		 */
		frame->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
		return -EINVAL;
	}
	if (!quic_get_var(&p, &len, &seqno))
		return -EBADMSG;

	if (quic_path_id(QUIC_SKB_CB(frame->skb)->path) == path_id &&
	    QUIC_SKB_CB(frame->skb)->seqno == seqno) {
		/* The sequence number specified in a RETIRE_CONNECTION_ID
		 * frame MUST NOT refer to the Destination Connection ID field
		 * of the packet in which the frame is contained. The peer MAY
		 * treat this as a connection error of type PROTOCOL_VIOLATION.
		 */
		frame->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
		return -EINVAL;
	}
	first = quic_conn_id_first_number(id_set, path_id);
	last = quic_conn_id_last_number(id_set, path_id);
	if (first == U32_MAX || last == U32_MAX) {
		/* Ignore late retirements after draining (RFC 10069, 4). */
		if (quic_path(quic_paths(sk), path_id)->abandoned)
			goto out;
		frame->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
		return -EINVAL;
	}
	if (seqno > last) {
		/* rfc9000#section-19.16:
		 *
		 * Receipt of a RETIRE_CONNECTION_ID frame containing a sequence
		 * number greater than any previously sent to the peer MUST be
		 * treated as a connection error of type PROTOCOL_VIOLATION.
		 */
		frame->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
		return -EINVAL;
	}
	/* Keep the initial SCID for reordered packets during draining. */
	if (!path_id && quic_paths(sk)->path[0].abandoned)
		goto out;
	if (seqno + 1 + id_set->max_count > U32_MAX)
		return -EINVAL;
	conn_id = quic_conn_id_find(id_set, path_id, seqno);
	if (seqno >= first && conn_id && !quic_conn_id_dead(conn_id)) {
		if (id_set->use_count[path_id] == 1 &&
		    (!path_id ||
		     !quic_path(quic_paths(sk), path_id)->abandoned)) {
			/* Retiring the last active Connection ID is a
			 * PROTOCOL_VIOLATION.
			 */
			frame->errcode =
				QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
			return -EINVAL;
		}

		/* Notify application of connection IDs change. */
		quic_conn_id_retire(id_set, path_id, seqno);
		first = quic_conn_id_first_number(id_set, path_id);
		info.prior_to = first;
		info.path_id = path_id;
		conn_id = quic_conn_id_active(id_set, path_id);
		if (!conn_id) /* Last CID of an abandoned path. */
			goto out;
		info.active = quic_conn_id_number(conn_id);
		quic_inq_event_recv(sk, QUIC_EVENT_CONNECTION_ID, &info,
				    sizeof(info), gfp);
	}

	/* Skip the issuance limit check when no replacement is needed. */
	if (quic_path(quic_paths(sk), path_id)->abandoned ||
	    id_set->use_count[path_id] >= id_set->max_count)
		goto out;

	/* Bound unacked NEW_CONNECTION_ID frames a flooding peer can force. */
	if (quic_outq(sk)->issue_count[path_id] >= id_set->max_count * 2) {
		frame->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
		return -EINVAL;
	}

	/* rfc9000#section-5.1.2:
	 *
	 * Sending a RETIRE_CONNECTION_ID frame indicates that the connection
	 * ID will not be used again and requests that the peer replace it with
	 * a new connection ID using a NEW_CONNECTION_ID frame.
	 */
	err = quic_outq_transmit_new_conn_id(sk, first, frame->path, path_id,
					     true, gfp);
	if (err)
		return err;
out:
	return (int)(frame->len - len);
}

static int quic_frame_new_token_process(struct sock *sk,
					struct quic_frame *frame, u16 type,
					gfp_t gfp)
{
	struct quic_data *token = quic_token(sk);
	u32 len = frame->len;
	u8 *p = frame->data;
	u64 length;

	if (quic_is_serv(sk)) {
		/* rfc9000#section-19.7:
		 *
		 * A server MUST treat receipt of a NEW_TOKEN frame as a
		 * connection error of type PROTOCOL_VIOLATION.
		 */
		frame->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
		return -EINVAL;
	}

	if (!quic_get_var(&p, &len, &length) || length > len)
		return -EBADMSG;
	if (!length) {
		/* rfc9000#section-19.7:
		 *
		 * The token MUST NOT be empty. A client MUST treat receipt of
		 * a NEW_TOKEN frame with an empty Token field as a connection
		 * error of type FRAME_ENCODING_ERROR.
		 */
		frame->errcode = QUIC_TRANSPORT_ERROR_FRAME_ENCODING;
		return -EINVAL;
	}
	/* Using a token is optional (rfc9000#section-8.1.3): skip one that is
	 * too long to store instead of dropping the whole packet.
	 */
	if (length > QUIC_TOKEN_MAX_LEN)
		goto out;

	/* Store the token internally so user space can retrieve it via
	 * getsockopt().
	 */
	if (quic_data_dup(token, p, length, gfp))
		return -ENOMEM;
	/* Notify upper layers that a valid NEW_TOKEN was received. */
	quic_inq_event_recv(sk, QUIC_EVENT_NEW_TOKEN, token->data, token->len,
			    gfp);

out:
	len -= length;
	return (int)(frame->len - len);
}

static int quic_frame_handshake_done_process(struct sock *sk,
					     struct quic_frame *frame, u16 type,
					     gfp_t gfp)
{
	struct quic_path_group *paths = quic_paths(sk);

	if (quic_is_serv(sk)) {
		/* rfc9000#section-19.20:
		 *
		 * A server MUST treat receipt of a HANDSHAKE_DONE frame as a
		 * connection error of type PROTOCOL_VIOLATION.
		 */
		frame->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
		return -EINVAL;
	}

	/* Handshake is complete and clean up transmitted handshake packets. */
	paths->validated = 1;
	quic_outq_space_discard(sk, QUIC_CRYPTO_HANDSHAKE, gfp);

	if (paths->pref_addr) {
		/* Initiate probing on the new path to validate it (e.g., send
		 * PATH_CHALLENGE).  This starts the connection migration
		 * procedure.
		 */
		quic_outq_probe_path_alt(sk, true, gfp);
		paths->pref_addr = 0;
	}
	return 0;
}

static int quic_frame_padding_process(struct sock *sk, struct quic_frame *frame,
				      u16 type, gfp_t gfp)
{
	u8 *p = frame->data;

	/* Some implementations put the PADDING frame ahead of other frames.
	 * We need to skip over zero bytes and find the first non-zero byte,
	 * which marks the start of the next frame.
	 */
	for (; p != frame->data + frame->len && !(*p); p++)
		;
	return (int)(p - frame->data);
}

static int quic_frame_ping_process(struct sock *sk, struct quic_frame *frame,
				   u16 type, gfp_t gfp)
{
	return 0; /* No content. */
}

static int quic_frame_path_challenge_process(struct sock *sk,
					     struct quic_frame *frame, u16 type,
					     gfp_t gfp)
{
	struct quic_path_response *response;
	struct quic_frame *pos;
	u32 len = frame->len;

	if (len < QUIC_PATH_ENTROPY_LEN)
		return -EBADMSG;
	/* rfc9000#section-19.17:
	 *
	 * The recipient of this frame MUST generate a PATH_RESPONSE frame
	 * containing the same Data value.
	 */
	if (quic_path(quic_paths(sk), quic_path_id(frame->path))->abandoned)
		goto out;

	/* Keep at most one unsent PATH_RESPONSE per path. */
	pos = quic_outq_control_find(sk, QUIC_FRAME_PATH_RESPONSE, frame->path);
	if (pos) {
		memcpy(pos->data + 1, frame->data, QUIC_PATH_ENTROPY_LEN);
	} else {
		pos = quic_frame_create(sk, QUIC_FRAME_PATH_RESPONSE,
					frame->data, gfp);
		if (IS_ERR(pos))
			return PTR_ERR(pos);
		pos->path = frame->path;
		quic_outq_ctrl_tail(sk, pos, true, gfp);
	}

	if (frame->path > 1) {
		response = (void *)pos->data;
		response->received = frame->skb->len;
		response->saddr = quic_packet(sk)->daddr;
		response->daddr = quic_packet(sk)->saddr;
		quic_mp_recv_challenge(sk, frame->path, gfp);
	}

out:
	len -= QUIC_PATH_ENTROPY_LEN;
	return (int)(frame->len - len);
}

static int quic_frame_reset_stream_process(struct sock *sk,
					   struct quic_frame *frame, u16 type,
					   gfp_t gfp)
{
	struct quic_stream_table *streams = quic_streams(sk);
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_inqueue *inq = quic_inq(sk);
	struct quic_stream_update update = {};
	u64 stream_id, errcode, finalsz;
	struct quic_stream *stream;
	u32 len = frame->len;
	u8 *p = frame->data;
	int err;

	if (!quic_get_var(&p, &len, &stream_id) ||
	    !quic_get_var(&p, &len, &errcode) ||
	    !quic_get_var(&p, &len, &finalsz))
		return -EBADMSG;

	stream = quic_stream_get(streams, (s64)stream_id, MSG_QUIC_STREAM_NEW,
				 quic_is_serv(sk), false, false, sock_net(sk),
				 gfp);
	if (IS_ERR(stream)) {
		/* rfc9000#section-19.4:
		 *
		 * An endpoint that receives a RESET_STREAM frame for a
		 * send-only stream MUST terminate the connection with error
		 * STREAM_STATE_ERROR.
		 */
		err = quic_frame_stream_error(stream, frame);
		if (err)
			return err;
		goto out;
	}

	if (finalsz < stream->recv.highest ||
	    (stream->recv.state == QUIC_STREAM_RECV_STATE_SIZE_KNOWN &&
	     stream->recv.finalsz != finalsz)) {
		/* rfc9000#section-4.5:
		 *
		 * Once a final size for a stream is known, it cannot change.
		 * If a RESET_STREAM or STREAM frame is received indicating a
		 * change in the final size for the stream, an endpoint SHOULD
		 * respond with an error of type FINAL_SIZE_ERROR.
		 */
		frame->errcode = QUIC_TRANSPORT_ERROR_FINAL_SIZE;
		return -EINVAL;
	}

	if (stream->recv.state >= QUIC_STREAM_RECV_STATE_RECVD) {
		if (finalsz != stream->recv.offset) {
			frame->errcode = QUIC_TRANSPORT_ERROR_FINAL_SIZE;
			return -EINVAL;
		}
		goto out; /* Skip if stream has received all data or a reset. */
	}

	if (finalsz > stream->recv.max_bytes ||
	    inq->highest + (finalsz - stream->recv.highest) > inq->max_bytes) {
		frame->errcode = QUIC_TRANSPORT_ERROR_FLOW_CONTROL;
		return -EINVAL;
	}

	/* Notify that stream has received a reset. */
	update.id = (s64)stream_id;
	update.state = QUIC_STREAM_RECV_STATE_RESET_RECVD;
	update.errcode = errcode;
	update.finalsz = finalsz;
	quic_inq_event_recv(sk, QUIC_EVENT_STREAM_UPDATE, &update,
			    sizeof(update), gfp);

	/* rfc9000#section-3.2:
	 *
	 * Receiving a RESET_STREAM frame in the "Recv" or "Size Known" state
	 * causes the stream to enter the "Reset Recvd" state.
	 */
	stream->recv.state = update.state;
	stream->recv.finalsz = update.finalsz;
	stream->recv.offset = update.finalsz;

	/* rfc9000#section-19.4:
	 *
	 * A receiver of RESET_STREAM can discard any data that it already
	 * received on that stream.
	 */
	quic_inq_list_purge(sk, &inq->stream_list, stream);
	quic_inq_list_purge(sk, &inq->early_list, stream);
	quic_inq_list_purge(sk, &inq->recv_list, stream);

	/* Purge receive control frames (MAX_STREAM_DATA, STOP_SENDING) for the
	 * reset stream; a pending RESET_STREAM of ours is kept by the purge.
	 */
	quic_outq_list_purge(sk, &outq->transmitted_list, stream);
	quic_outq_list_purge(sk, &outq->control_list, stream);

	/* Account remaining stream data as consumed for connection-level flow
	 * control. Otherwise inq->bytes diverges from peer outq->bytes after
	 * RESET_STREAM.
	 */
	inq->highest += (finalsz - stream->recv.highest);
	quic_inq_flow_control(sk, NULL, finalsz - stream->recv.bytes, gfp);

	/* Advance recv.highest too, so bytes accounted here are not re-checked
	 * against the flow-control budget by a reordered STREAM frame.
	 */
	stream->recv.highest = finalsz;

	/* Release the receive stream. */
	quic_stream_put(streams, stream, quic_is_serv(sk), false);
	/* Wake up processes blocked while attempting to open a stream. */
	sk->sk_write_space(sk);
out:
	return (int)(frame->len - len);
}

static int quic_frame_stop_sending_process(struct sock *sk,
					   struct quic_frame *frame, u16 type,
					   gfp_t gfp)
{
	struct quic_stream_table *streams = quic_streams(sk);
	struct quic_stream_update update = {};
	struct quic_stream *stream;
	struct quic_errinfo info;
	u64 stream_id, errcode;
	u32 len = frame->len;
	u8 *p = frame->data;
	int err;

	if (!quic_get_var(&p, &len, &stream_id) ||
	    !quic_get_var(&p, &len, &errcode))
		return -EBADMSG;

	stream = quic_stream_get(streams, (s64)stream_id, MSG_QUIC_STREAM_NEW,
				 quic_is_serv(sk), true, false, sock_net(sk),
				 gfp);
	if (IS_ERR(stream)) {
		/* rfc9000#section-19.5:
		 *
		 * Receiving a STOP_SENDING frame for a locally initiated
		 * stream that has not yet been created MUST be treated as a
		 * connection error of type STREAM_STATE_ERROR.  An endpoint
		 * that receives a STOP_SENDING frame for a receive-only stream
		 * MUST terminate the connection with error STREAM_STATE_ERROR.
		 */
		err = quic_frame_stream_error(stream, frame);
		if (err)
			return err;
		goto out;
	}

	if (stream->send.state >= QUIC_STREAM_SEND_STATE_RECVD)
		goto out;

	/* rfc9000#section-3.1:
	 *
	 * Alternatively, an endpoint might receive a STOP_SENDING frame from
	 * its peer. In either case, the endpoint sends a RESET_STREAM frame,
	 * which causes the stream to enter the "Reset Sent" state.
	 */
	info.stream_id = (s64)stream_id;
	info.errcode = errcode;
	err = quic_outq_transmit_reset_stream(sk, stream, &info, true, gfp);
	if (err)
		return err;

	/* Notify that stream has received a stop_sending and sent a reset. */
	update.id = (s64)stream_id;
	update.state = QUIC_STREAM_SEND_STATE_RESET_SENT;
	update.errcode = errcode;
	update.finalsz = stream->send.bytes;
	quic_inq_event_recv(sk, QUIC_EVENT_STREAM_UPDATE, &update,
			    sizeof(update), gfp);

	sk->sk_write_space(sk);
out:
	return (int)(frame->len - len);
}

static int quic_frame_max_data_process(struct sock *sk,
				       struct quic_frame *frame, u16 type,
				       gfp_t gfp)
{
	struct quic_outqueue *outq = quic_outq(sk);
	u32 len = frame->len;
	u8 *p = frame->data;
	u64 max_bytes;

	if (!quic_get_var(&p, &len, &max_bytes))
		return -EBADMSG;

	if (max_bytes > outq->max_bytes) {
		/* Update only if the peer increases the allowed send data.
		 * Wake up processes blocked while attempting to send more
		 * data.
		 */
		outq->max_bytes = max_bytes;
		sk->sk_write_space(sk);
	}

	return (int)(frame->len - len);
}

static int quic_frame_max_stream_data_process(struct sock *sk,
					      struct quic_frame *frame,
					      u16 type, gfp_t gfp)
{
	struct quic_stream_table *streams = quic_streams(sk);
	struct quic_stream_max_data data;
	struct quic_stream *stream;
	u64 max_bytes, stream_id;
	u32 len = frame->len;
	u8 *p = frame->data;
	int err;

	if (!quic_get_var(&p, &len, &stream_id) ||
	    !quic_get_var(&p, &len, &max_bytes))
		return -EBADMSG;

	stream = quic_stream_get(streams, (s64)stream_id, MSG_QUIC_STREAM_NEW,
				 quic_is_serv(sk), true, false, sock_net(sk),
				 gfp);
	if (IS_ERR(stream)) {
		/* rfc9000#section-19.10:
		 *
		 * Receiving a MAX_STREAM_DATA frame for a locally initiated
		 * stream that has not yet been created MUST be treated as a
		 * connection error of type STREAM_STATE_ERROR. An endpoint
		 * that receives a MAX_STREAM_DATA frame for a receive-only
		 * stream MUST terminate the connection with error
		 * STREAM_STATE_ERROR.
		 */
		err = quic_frame_stream_error(stream, frame);
		if (err)
			return err;
		goto out;
	}

	if (max_bytes > stream->send.max_bytes) {
		/* Update only if the peer increases the allowed send data.
		 * Wake up processes blocked while attempting to send more
		 * data.
		 */
		stream->send.max_bytes = max_bytes;
		sk->sk_write_space(sk);
		/* Notify the application of updated per-stream flow control.
		 * This is useful for userspace to prioritize or schedule data
		 * transmission across multiple streams.
		 */
		data.id = stream->id;
		data.max_data = max_bytes;
		quic_inq_event_recv(sk, QUIC_EVENT_STREAM_MAX_DATA, &data,
				    sizeof(data), gfp);
	}
out:
	return (int)(frame->len - len);
}

#define QUIC_MAX_STREAMS_LIMIT	BIT_ULL(60)

static int quic_frame_max_streams_uni_process(struct sock *sk,
					      struct quic_frame *frame,
					      u16 type, gfp_t gfp)
{
	struct quic_stream_table *streams = quic_streams(sk);
	s64 stream_id = streams->send.max_uni_stream_id;
	u32 len = frame->len;
	u8 *p = frame->data;
	u64 max;

	if (!quic_get_var(&p, &len, &max))
		return -EBADMSG;

	if (max > QUIC_MAX_STREAMS_LIMIT) {
		/* rfc9000#section-19.11:
		 *
		 * This value cannot exceed 2^60, as it is not possible to
		 * encode stream IDs larger than 2^62-1. Receipt of a frame
		 * that permits opening of a stream larger than this limit MUST
		 * be treated as a connection error of type
		 * FRAME_ENCODING_ERROR.
		 */
		frame->errcode = QUIC_TRANSPORT_ERROR_FRAME_ENCODING;
		return -EINVAL;
	}

	/* rfc9000#section-19.11:
	 *
	 * Loss or reordering can cause an endpoint to receive a MAX_STREAMS
	 * frame with a lower stream limit than was previously received.
	 * MAX_STREAMS frames that do not increase the stream limit MUST be
	 * ignored.
	 */
	if (max <= quic_stream_id_to_streams(stream_id))
		goto out;

	type = QUIC_STREAM_TYPE_CLIENT_UNI;
	if (quic_is_serv(sk))
		type = QUIC_STREAM_TYPE_SERVER_UNI;
	/* Notify the application of updated maximum uni-directional stream ID
	 * allowed to open.
	 */
	stream_id = quic_stream_streams_to_id(max, type);
	quic_inq_event_recv(sk, QUIC_EVENT_STREAM_MAX_STREAM, &stream_id,
			    sizeof(stream_id), gfp);

	streams->send.max_uni_stream_id = stream_id;
	/* Wake up processes blocked while attempting to open a stream. */
	sk->sk_write_space(sk);
out:
	return (int)(frame->len - len);
}

static int quic_frame_max_streams_bidi_process(struct sock *sk,
					       struct quic_frame *frame,
					       u16 type, gfp_t gfp)
{
	struct quic_stream_table *streams = quic_streams(sk);
	u32 len = frame->len;
	u8 *p = frame->data;
	s64 stream_id;
	u64 max;

	if (!quic_get_var(&p, &len, &max))
		return -EBADMSG;

	/* Similar to quic_frame_max_streams_uni_process(), but applies to
	 * bidirectional streams.
	 */
	if (max > QUIC_MAX_STREAMS_LIMIT) {
		frame->errcode = QUIC_TRANSPORT_ERROR_FRAME_ENCODING;
		return -EINVAL;
	}

	stream_id = streams->send.max_bidi_stream_id;
	if (max <= quic_stream_id_to_streams(stream_id))
		goto out;

	type = QUIC_STREAM_TYPE_CLIENT_BIDI;
	if (quic_is_serv(sk))
		type = QUIC_STREAM_TYPE_SERVER_BIDI;
	stream_id = quic_stream_streams_to_id(max, type);
	quic_inq_event_recv(sk, QUIC_EVENT_STREAM_MAX_STREAM, &stream_id,
			    sizeof(stream_id), gfp);

	streams->send.max_bidi_stream_id = stream_id;
	sk->sk_write_space(sk);
out:
	return (int)(frame->len - len);
}

static int quic_frame_connection_close_process(struct sock *sk,
					       struct quic_frame *frame,
					       u16 type, gfp_t gfp)
{
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_connection_close c = {};
	u64 err_code, phrase_len, ftype = 0;
	u8 *p = frame->data, *data = NULL;
	u32 len = frame->len;

	if (!quic_get_var(&p, &len, &err_code))
		return -EBADMSG;
	if (type == QUIC_FRAME_CONNECTION_CLOSE &&
	    !quic_get_var(&p, &len, &ftype))
		return -EBADMSG;

	if (!quic_get_var(&p, &len, &phrase_len) || phrase_len > len)
		return -EBADMSG;

	/* Notify that the peer closed connection with error info. */
	if (phrase_len) {
		if (phrase_len > QUIC_CLOSE_PHRASE_BUFFER_SIZE - 1)
			phrase_len = QUIC_CLOSE_PHRASE_BUFFER_SIZE - 1;
		memcpy(c.phrase, p, phrase_len);
		data = kmemdup(c.phrase, phrase_len + 1, gfp);
	}
	if (type == QUIC_FRAME_CONNECTION_CLOSE)
		QUIC_INC_STATS(sock_net(sk), QUIC_MIB_FRM_INCLOSES);
	c.errcode = err_code;
	c.frame = ftype;
	quic_inq_event_recv(sk, QUIC_EVENT_CONNECTION_CLOSE, &c, sizeof(c),
			    gfp);

	/* Save close frame info so that user space can retrieve it via
	 * getsockopt().
	 */
	outq->close_errcode = err_code;
	outq->close_frame = ftype;
	kfree(outq->close_phrase);
	outq->close_phrase = data;

	quic_set_state(sk, QUIC_SS_CLOSED);
	pr_debug("%s: level: %d, errcode: %u, frame: %u\n", __func__,
		 frame->level, c.errcode, c.frame);

	/* Stop processing further frames after a CLOSE frame. */
	return (int)frame->len;
}

static int quic_frame_data_blocked_process(struct sock *sk,
					   struct quic_frame *frame, u16 type,
					   gfp_t gfp)
{
	struct quic_inqueue *inq = quic_inq(sk);
	u64 window, max_bytes, recv_max_bytes;
	u32 len = frame->len;
	u8 *p = frame->data;
	int err;

	if (!quic_get_var(&p, &len, &max_bytes))
		return -EBADMSG;

	/* rfc9000#section-19.12:
	 *
	 * DATA_BLOCKED frames can be used as input to tuning of flow control
	 * algorithms.
	 *
	 * Like quic_inq_flow_control() but without the window-growth threshold.
	 */
	window = inq->max_data;
	if (sk_under_memory_pressure(sk))
		window >>= 1;
	recv_max_bytes = inq->max_bytes;
	if (recv_max_bytes >= inq->bytes + window)
		goto out;

	inq->max_bytes = inq->bytes + window;
	err = quic_outq_transmit_frame(sk, QUIC_FRAME_MAX_DATA, inq, 0, true,
				       gfp);
	if (err) {
		/* If sending fails, restore previous max_bytes value. */
		inq->max_bytes = recv_max_bytes;
		return err;
	}
out:
	return (int)(frame->len - len);
}

static int quic_frame_stream_data_blocked_process(struct sock *sk,
						  struct quic_frame *frame,
						  u16 type, gfp_t gfp)
{
	struct quic_stream_table *streams = quic_streams(sk);
	u64 stream_id, max_bytes, recv_max_bytes;
	u32 window, len = frame->len;
	struct quic_stream *stream;
	u8 *p = frame->data;
	int err;

	if (!quic_get_var(&p, &len, &stream_id) ||
	    !quic_get_var(&p, &len, &max_bytes))
		return -EBADMSG;

	stream = quic_stream_get(streams, (s64)stream_id, MSG_QUIC_STREAM_NEW,
				 quic_is_serv(sk), false, false, sock_net(sk),
				 gfp);
	if (IS_ERR(stream)) {
		/* rfc9000#section-19.13:
		 *
		 * An endpoint that receives a STREAM_DATA_BLOCKED frame for a
		 * send-only stream MUST terminate the connection with error
		 * STREAM_STATE_ERROR.
		 */
		err = quic_frame_stream_error(stream, frame);
		if (err)
			return err;
		goto out;
	}

	if (stream->recv.state >= QUIC_STREAM_RECV_STATE_SIZE_KNOWN)
		goto out; /* Skip if the final size is known or a reset. */

	/* Follows the same processing logic as
	 * quic_frame_data_blocked_process().
	 */
	window = stream->recv.window;
	if (sk_under_memory_pressure(sk))
		window >>= 1;
	recv_max_bytes = stream->recv.max_bytes;
	if (recv_max_bytes >= stream->recv.bytes + window)
		goto out;

	stream->recv.max_bytes = stream->recv.bytes + window;
	err = quic_outq_transmit_frame(sk, QUIC_FRAME_MAX_STREAM_DATA, stream,
				       0, true, gfp);
	if (err) {
		stream->recv.max_bytes = recv_max_bytes;
		return err;
	}
out:
	return (int)(frame->len - len);
}

static int quic_frame_streams_blocked_uni_process(struct sock *sk,
						  struct quic_frame *frame,
						  u16 type, gfp_t gfp)
{
	struct quic_stream_table *streams = quic_streams(sk);
	s64 stream_id = streams->recv.max_uni_stream_id;
	u32 len = frame->len;
	u8 *p = frame->data;
	u64 max;
	int err;

	if (!quic_get_var(&p, &len, &max))
		return -EBADMSG;
	if (max > QUIC_MAX_STREAMS_LIMIT) {
		/* rfc9000#section-19.14:
		 *
		 * This value cannot exceed 2^60, as it is not possible to
		 * encode stream IDs larger than 2^62-1. Receipt of a frame
		 * that encodes a larger stream ID MUST be treated as a
		 * connection error of type STREAM_LIMIT_ERROR or
		 * FRAME_ENCODING_ERROR.
		 */
		frame->errcode = QUIC_TRANSPORT_ERROR_FRAME_ENCODING;
		return -EINVAL;
	}
	if (max >= quic_stream_id_to_streams(stream_id))
		goto out; /* Peer already knows the current limit. */
	/* Prevent resource exhaustion: Only send MAX_STREAMS response if we
	 * haven't already sent one that's awaiting acknowledgment.
	 */
	if (streams->recv.uni_blocked)
		goto out;
	max = quic_stream_id_to_streams(stream_id);
	err = quic_outq_transmit_frame(sk, QUIC_FRAME_MAX_STREAMS_UNI, &max, 0,
				       true, gfp);
	if (err)
		return err;
	streams->recv.uni_blocked = 1;
out:
	return (int)(frame->len - len);
}

static int quic_frame_streams_blocked_bidi_process(struct sock *sk,
						   struct quic_frame *frame,
						   u16 type, gfp_t gfp)
{
	struct quic_stream_table *streams = quic_streams(sk);
	u32 len = frame->len;
	u8 *p = frame->data;
	s64 stream_id;
	u64 max;
	int err;

	if (!quic_get_var(&p, &len, &max))
		return -EBADMSG;
	/* Follows the same processing logic as
	 * quic_frame_streams_blocked_uni_process().
	 */
	if (max > QUIC_MAX_STREAMS_LIMIT) {
		frame->errcode = QUIC_TRANSPORT_ERROR_FRAME_ENCODING;
		return -EINVAL;
	}
	stream_id = streams->recv.max_bidi_stream_id;
	if (max >= quic_stream_id_to_streams(stream_id))
		goto out;
	if (streams->recv.bidi_blocked)
		goto out;
	max = quic_stream_id_to_streams(stream_id);
	err = quic_outq_transmit_frame(sk, QUIC_FRAME_MAX_STREAMS_BIDI, &max, 0,
				       true, gfp);
	if (err)
		return err;
	streams->recv.bidi_blocked = 1;
out:
	return (int)(frame->len - len);
}

static int quic_frame_path_response_process(struct sock *sk,
					    struct quic_frame *frame, u16 type,
					    gfp_t gfp)
{
	struct quic_path_group *paths = quic_paths(sk);
	u8 local, entropy[QUIC_PATH_ENTROPY_LEN];
	union quic_addr *sa, *da;
	u32 len = frame->len;

	if (len < QUIC_PATH_ENTROPY_LEN)
		return -EBADMSG;

	/* Verify path challenge entropy. */
	memcpy(entropy, frame->data, QUIC_PATH_ENTROPY_LEN);
	if (frame->path > 1) {
		quic_mp_recv_response(sk, frame->path, entropy);
		goto out;
	}

	if (!quic_path_alt_state(paths, QUIC_PATH_ALT_PROBING) ||
	    !quic_path_validate(&paths->path[1], entropy))
		goto out;

	/* If this was a probe for connection migration, Promotes the alternate
	 * path (path[1]) to become the new active path.
	 */
	sk->sk_prot->unhash(sk);
	quic_path_swap(paths);
	quic_pmtu_sock_update(paths, 1, sk);
	sa = quic_path_saddr(paths, 0);
	da = quic_path_daddr(paths, 0);
	quic_set_sk_addr(sk, sa, true);
	quic_set_sk_addr(sk, da, false);
	sk->sk_prot->hash(sk);
	/* Notify application of updated path; indicate whether it is a local
	 * address change.
	 */
	if (!quic_cmp_sk_addr(sk, quic_path_saddr(paths, 1), sa)) {
		local = 1;
		quic_inq_event_recv(sk, QUIC_EVENT_CONNECTION_MIGRATION,
				    &local, sizeof(local), gfp);
	}
	if (!quic_cmp_sk_addr(sk, quic_path_daddr(paths, 1), da)) {
		local = 0;
		quic_inq_event_recv(sk, QUIC_EVENT_CONNECTION_MIGRATION,
				    &local, sizeof(local), gfp);
	}

	/* Update path ID for all control and transmitted frames, reset route,
	 * and use the active connection ID for the new path.
	 */
	frame->path = 0;
	__sk_dst_reset(sk);
	quic_outq_update_path(sk);
	quic_conn_id_swap_active(quic_dest(sk));

out:
	len -= 8;
	return (int)(frame->len - len);
}

static struct quic_frame *
quic_frame_invalid_create(struct sock *sk, void *data, u16 type, gfp_t gfp)
{
	return ERR_PTR(-EINVAL);
}

/* rfc9221#section-4:
 *
 * DATAGRAM or DATAGRAM_LEN Frame {
 *   Type (i) = 0x30..0x31,
 *   [Length (i)],
 *   Datagram Data (..),
 * }
 *
 * DATAGRAM frames are used to transmit application data in an unreliable
 * manner. There is a Length field present in DATAGRAM_LEN Frame.
 */
static struct quic_frame *
quic_frame_datagram_create(struct sock *sk, void *data, u16 type, gfp_t gfp)
{
	struct quic_outqueue *outq = quic_outq(sk);
	u32 hlen, frame_len, max_frame_len;
	struct iov_iter *msg = data;
	struct quic_frame *frame;
	u64 msg_len;
	u8 *p;

	/* MSS for dgram. */
	max_frame_len = quic_packet_max_payload(quic_packet(sk));
	if (max_frame_len > outq->max_datagram_frame_size)
		max_frame_len = outq->max_datagram_frame_size;

	/* rfc9221#section-5:
	 *
	 * DATAGRAM frames cannot be fragmented; therefore, application
	 * protocols need to handle cases where the maximum datagram size is
	 * limited by other factors.
	 */
	msg_len = iov_iter_count(msg);

	/* Use DATAGRAM_LEN when data is small so more frames can be appended;
	 * use DATAGRAM when data is big as it extends to the end of the packet.
	 */
	hlen = 1 + quic_var_len(msg_len);
	if (msg_len + hlen >= max_frame_len) {
		if (msg_len + 1 > max_frame_len)
			return ERR_PTR(-EMSGSIZE);
		hlen = 1;
	} else {
		type = QUIC_FRAME_DATAGRAM_LEN;
	}

	frame = quic_frame_alloc(msg_len + hlen, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);

	p = quic_put_var(frame->data, type);
	if (type == QUIC_FRAME_DATAGRAM_LEN)
		p = quic_put_var(p, msg_len);
	else
		frame->last = 1;

	if (!copy_from_iter_full(p, msg_len, msg)) {
		quic_frame_put(frame);
		return ERR_PTR(-EFAULT);
	}
	p += msg_len;
	frame_len = (u32)(p - frame->data);

	frame->type = type;
	frame->bytes = (u16)msg_len;
	frame->len = (u16)frame_len;
	frame->dlen = frame->len;
	frame->dgram = 1;

	return frame;
}

static int quic_frame_invalid_process(struct sock *sk,
				      struct quic_frame *frame, u16 type,
				      gfp_t gfp)
{
	/* rfc9000#section-12.4:
	 *
	 * An endpoint MUST treat the receipt of a frame of unknown type as a
	 * connection error of type FRAME_ENCODING_ERROR.
	 */
	frame->errcode = QUIC_TRANSPORT_ERROR_FRAME_ENCODING;
	return -EPROTONOSUPPORT;
}

static int quic_frame_datagram_process(struct sock *sk,
				       struct quic_frame *frame, u16 type,
				       gfp_t gfp)
{
	struct quic_inqueue *inq = quic_inq(sk);
	struct quic_frame *nframe;
	u32 len = frame->len;
	u8 *p = frame->data;
	u64 payload_len;
	int err;

	payload_len = frame->len;
	if (type == QUIC_FRAME_DATAGRAM_LEN) {
		if (!quic_get_var(&p, &len, &payload_len) || payload_len > len)
			return -EBADMSG;
	}

	/* rfc9221#section-3:
	 *
	 * An endpoint that receives a DATAGRAM frame that is larger than the
	 * value it sent in its max_datagram_frame_size transport parameter
	 * MUST terminate the connection with an error of type
	 * PROTOCOL_VIOLATION.
	 */
	if (payload_len + (p - frame->data) + 1 >
	    inq->max_datagram_frame_size) {
		frame->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
		return -EINVAL;
	}

	if (!payload_len)
		goto out;

	/* Follows the same processing logic as quic_frame_crypto_process(). */
	nframe = quic_frame_rx_alloc(frame, p, payload_len, gfp);
	if (!nframe)
		return -ENOMEM;
	nframe->level = frame->level;
	nframe->bytes = nframe->len;

	err = quic_inq_dgram_recv(sk, nframe);
	if (err) {
		quic_frame_put(nframe);
		return err;
	}
out:
	len -= payload_len;
	return (int)(frame->len - len);
}

static void quic_frame_padding_ack(struct sock *sk, struct quic_frame *frame,
				   gfp_t gfp)
{
}

static void quic_frame_ping_ack(struct sock *sk, struct quic_frame *frame,
				gfp_t gfp)
{
}

static void quic_frame_ack_ack(struct sock *sk, struct quic_frame *frame,
			       gfp_t gfp)
{
}

static void quic_frame_reset_stream_ack(struct sock *sk,
					struct quic_frame *frame, gfp_t gfp)
{
	struct quic_stream_table *streams = quic_streams(sk);
	struct quic_stream *stream = frame->stream;
	struct quic_stream_update update = {};

	/* Notify that stream has been reset. */
	update.id = stream->id;
	update.state = QUIC_STREAM_SEND_STATE_RESET_RECVD;
	update.errcode = stream->send.errcode;
	update.finalsz = stream->send.bytes;
	quic_inq_event_recv(sk, QUIC_EVENT_STREAM_UPDATE, &update,
			    sizeof(update), gfp);

	/* rfc9000#section-3.1:
	 *
	 * Once a packet containing a RESET_STREAM has been acknowledged, the
	 * sending part of the stream enters the "Reset Recvd" state, which is
	 * a terminal state.
	 */
	stream->send.state = update.state;
	/* Release the send stream. */
	quic_stream_put(streams, stream, quic_is_serv(sk), true);
	/* Wake up processes blocked while attempting to open a stream. */
	sk->sk_write_space(sk);
}

static void quic_frame_stop_sending_ack(struct sock *sk,
					struct quic_frame *frame, gfp_t gfp)
{
	struct quic_stream *stream = frame->stream;

	stream->recv.stop_sent = 0;
}

static void quic_frame_crypto_ack(struct sock *sk, struct quic_frame *frame,
				  gfp_t gfp)
{
}

static void quic_frame_new_token_ack(struct sock *sk, struct quic_frame *frame,
				     gfp_t gfp)
{
	struct quic_outqueue *outq = quic_outq(sk);

	outq->token_pending = 0; /* Clear to allow new NEW_TOKEN frame. */
}

static void quic_frame_stream_ack(struct sock *sk, struct quic_frame *frame,
				  gfp_t gfp)
{
	struct quic_stream_table *streams = quic_streams(sk);
	struct quic_stream *stream = frame->stream;
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_stream_update update = {};

	stream->send.frags--;
	if (stream->send.frags ||
	    stream->send.state != QUIC_STREAM_SEND_STATE_SENT)
		return; /* Skip if data in flight or stream not "Sent". */

	/* Notify that stream received all data by peer. */
	update.id = stream->id;
	update.state = QUIC_STREAM_SEND_STATE_RECVD;
	update.finalsz = stream->send.bytes;
	quic_inq_event_recv(sk, QUIC_EVENT_STREAM_UPDATE, &update,
			    sizeof(update), gfp);

	/* rfc9000#section-3.1:
	 *
	 * Once all stream data has been successfully acknowledged, the sending
	 * part of the stream enters the "Data Recvd" state, which is a
	 * terminal state.
	 */
	stream->send.state = update.state;
	/* Release the send stream. */
	quic_outq_list_purge(sk, &outq->transmitted_list, stream);
	quic_outq_list_purge(sk, &outq->control_list, stream);
	quic_outq_list_purge(sk, &outq->stream_list, stream);
	quic_stream_put(streams, stream, quic_is_serv(sk), true);
	/* Wake up processes blocked while attempting to open a stream. */
	sk->sk_write_space(sk);
}

static void quic_frame_max_data_ack(struct sock *sk, struct quic_frame *frame,
				    gfp_t gfp)
{
}

static void quic_frame_max_stream_data_ack(struct sock *sk,
					   struct quic_frame *frame, gfp_t gfp)
{
}

static void quic_frame_max_streams_bidi_ack(struct sock *sk,
					    struct quic_frame *frame, gfp_t gfp)
{
	struct quic_stream_table *streams = quic_streams(sk);

	streams->recv.bidi_blocked = 0;
}

static void quic_frame_max_streams_uni_ack(struct sock *sk,
					   struct quic_frame *frame, gfp_t gfp)
{
	struct quic_stream_table *streams = quic_streams(sk);

	streams->recv.uni_blocked = 0;
}

static void quic_frame_data_blocked_ack(struct sock *sk,
					struct quic_frame *frame, gfp_t gfp)
{
	struct quic_outqueue *outq = quic_outq(sk);

	outq->data_blocked = 0; /* Clear to allow new DATA_BLOCKED frame. */
}

static void quic_frame_stream_data_blocked_ack(struct sock *sk,
					       struct quic_frame *frame,
					       gfp_t gfp)
{
	struct quic_stream *stream = frame->stream;

	/* Clear to allow new STREAM_DATA_BLOCKED frame. */
	stream->send.data_blocked = 0;
}

static void quic_frame_streams_blocked_bidi_ack(struct sock *sk,
						struct quic_frame *frame,
						gfp_t gfp)
{
	struct quic_stream_table *streams = quic_streams(sk);

	/* Clear to allow new STREAMS_BLOCKED_BIDI frame. */
	streams->send.bidi_blocked = 0;
}

static void quic_frame_streams_blocked_uni_ack(struct sock *sk,
					       struct quic_frame *frame,
					       gfp_t gfp)
{
	struct quic_stream_table *streams = quic_streams(sk);

	/* Clear to allow new STREAMS_BLOCKED_UNI frame. */
	streams->send.uni_blocked = 0;
}

static void quic_frame_new_conn_id_ack(struct sock *sk,
				       struct quic_frame *frame, gfp_t gfp)
{
	int path_id = quic_frame_path_id(frame);

	if (path_id >= 0)
		quic_outq(sk)->issue_count[path_id]--;
}

static void quic_frame_retire_conn_id_ack(struct sock *sk,
					  struct quic_frame *frame, gfp_t gfp)
{
	int path_id = quic_frame_path_id(frame);

	if (path_id >= 0)
		quic_outq(sk)->retire_count[path_id]--;
}

static void quic_frame_path_challenge_ack(struct sock *sk,
					  struct quic_frame *frame, gfp_t gfp)
{
}

static void quic_frame_path_response_ack(struct sock *sk,
					 struct quic_frame *frame, gfp_t gfp)
{
}

static void quic_frame_connection_close_ack(struct sock *sk,
					    struct quic_frame *frame, gfp_t gfp)
{
}

static void quic_frame_handshake_done_ack(struct sock *sk,
					  struct quic_frame *frame, gfp_t gfp)
{
}

static void quic_frame_invalid_ack(struct sock *sk, struct quic_frame *frame,
				   gfp_t gfp)
{
}

static void quic_frame_datagram_ack(struct sock *sk, struct quic_frame *frame,
				    gfp_t gfp)
{
}

#define quic_frame_create_and_process_and_ack(type, attr) \
	{ \
		.frame_create	= quic_frame_##type##_create, \
		.frame_process	= quic_frame_##type##_process, \
		.frame_ack	= quic_frame_##type##_ack, \
		.frame_attr	= attr, \
	}

enum quic_frame_attr {
	QUIC_A_1	= BIT(QUIC_CRYPTO_APP),       /* Valid at App */
	QUIC_A_I	= BIT(QUIC_CRYPTO_INITIAL),   /* Valid at Initial */
	QUIC_A_H	= BIT(QUIC_CRYPTO_HANDSHAKE), /* Valid at Handshake */
	QUIC_A_0	= BIT(QUIC_CRYPTO_EARLY),     /* Valid at Early */
	QUIC_A_R	= BIT(QUIC_CRYPTO_MAX),       /* Retransmittable */
	QUIC_A_P	= BIT(QUIC_CRYPTO_MAX + 1),   /* Probing */
	QUIC_A_N	= BIT(QUIC_CRYPTO_MAX + 2),   /* Non-ack-eliciting */
};

/* 12.4. Frames and Frame Types. */
#define QUIC_A_NP_IH01 (QUIC_A_N | QUIC_A_P | QUIC_A_0 | QUIC_A_H | QUIC_A_I | \
			QUIC_A_1)
#define QUIC_A_N__IH01 (QUIC_A_N | QUIC_A_0 | QUIC_A_H | QUIC_A_I | QUIC_A_1)
#define QUIC_A_N____01 (QUIC_A_N | QUIC_A_0 | QUIC_A_1)
#define QUIC_A_N__IH_1 (QUIC_A_N | QUIC_A_H | QUIC_A_I | QUIC_A_1)
#define QUIC_A__PR__01 (QUIC_A_P | QUIC_A_R | QUIC_A_0 | QUIC_A_1)
#define QUIC_A__P___01 (QUIC_A_P | QUIC_A_0 | QUIC_A_1)
#define QUIC_A__P____1 (QUIC_A_P | QUIC_A_1)
#define QUIC_A___RIH_1 (QUIC_A_R | QUIC_A_I | QUIC_A_H | QUIC_A_1)
#define QUIC_A___R__01 (QUIC_A_R | QUIC_A_0 | QUIC_A_1)
#define QUIC_A___R___1 (QUIC_A_R | QUIC_A_1)
#define QUIC_A____IH01 (QUIC_A_0 | QUIC_A_H | QUIC_A_I | QUIC_A_1)
#define QUIC_A______01 (QUIC_A_0 | QUIC_A_1)

static const struct quic_frame_ops
quic_frame_ops[QUIC_FRAME_DATAGRAM_LEN + 1] = {
	/* 0x00 */
	quic_frame_create_and_process_and_ack(padding, QUIC_A_NP_IH01),
	quic_frame_create_and_process_and_ack(ping, QUIC_A____IH01),
	quic_frame_create_and_process_and_ack(ack, QUIC_A_N__IH_1),
	quic_frame_create_and_process_and_ack(ack, QUIC_A_N__IH_1),
	quic_frame_create_and_process_and_ack(reset_stream, QUIC_A___R__01),
	quic_frame_create_and_process_and_ack(stop_sending, QUIC_A___R__01),
	quic_frame_create_and_process_and_ack(crypto, QUIC_A___RIH_1),
	quic_frame_create_and_process_and_ack(new_token, QUIC_A___R___1),
	quic_frame_create_and_process_and_ack(stream, QUIC_A___R__01),
	quic_frame_create_and_process_and_ack(stream, QUIC_A___R__01),
	quic_frame_create_and_process_and_ack(stream, QUIC_A___R__01),
	quic_frame_create_and_process_and_ack(stream, QUIC_A___R__01),
	quic_frame_create_and_process_and_ack(stream, QUIC_A___R__01),
	quic_frame_create_and_process_and_ack(stream, QUIC_A___R__01),
	quic_frame_create_and_process_and_ack(stream, QUIC_A___R__01),
	quic_frame_create_and_process_and_ack(stream, QUIC_A___R__01),
	/* 0x10 */
	quic_frame_create_and_process_and_ack(max_data, QUIC_A___R__01),
	quic_frame_create_and_process_and_ack(max_stream_data, QUIC_A___R__01),
	quic_frame_create_and_process_and_ack(max_streams_bidi, QUIC_A___R__01),
	quic_frame_create_and_process_and_ack(max_streams_uni, QUIC_A___R__01),
	quic_frame_create_and_process_and_ack(data_blocked, QUIC_A___R__01),
	quic_frame_create_and_process_and_ack(stream_data_blocked,
					      QUIC_A___R__01),
	quic_frame_create_and_process_and_ack(streams_blocked_bidi,
					      QUIC_A___R__01),
	quic_frame_create_and_process_and_ack(streams_blocked_uni,
					      QUIC_A___R__01),
	quic_frame_create_and_process_and_ack(new_conn_id, QUIC_A__PR__01),
	quic_frame_create_and_process_and_ack(retire_conn_id, QUIC_A___R___1),
	quic_frame_create_and_process_and_ack(path_challenge, QUIC_A__P___01),
	quic_frame_create_and_process_and_ack(path_response, QUIC_A__P____1),
	quic_frame_create_and_process_and_ack(connection_close, QUIC_A_N__IH01),
	quic_frame_create_and_process_and_ack(connection_close, QUIC_A_N____01),
	quic_frame_create_and_process_and_ack(handshake_done, QUIC_A___R___1),
	quic_frame_create_and_process_and_ack(invalid, 0),
	/* 0x20 */
	quic_frame_create_and_process_and_ack(invalid, 0),
	quic_frame_create_and_process_and_ack(invalid, 0),
	quic_frame_create_and_process_and_ack(invalid, 0),
	quic_frame_create_and_process_and_ack(invalid, 0),
	quic_frame_create_and_process_and_ack(invalid, 0),
	quic_frame_create_and_process_and_ack(invalid, 0),
	quic_frame_create_and_process_and_ack(invalid, 0),
	quic_frame_create_and_process_and_ack(invalid, 0),
	quic_frame_create_and_process_and_ack(invalid, 0),
	quic_frame_create_and_process_and_ack(invalid, 0),
	quic_frame_create_and_process_and_ack(invalid, 0),
	quic_frame_create_and_process_and_ack(invalid, 0),
	quic_frame_create_and_process_and_ack(invalid, 0),
	quic_frame_create_and_process_and_ack(invalid, 0),
	quic_frame_create_and_process_and_ack(invalid, 0),
	quic_frame_create_and_process_and_ack(invalid, 0),
	/* 0x30 */
	quic_frame_create_and_process_and_ack(datagram, QUIC_A______01),
	quic_frame_create_and_process_and_ack(datagram, QUIC_A______01),
};

static const struct quic_frame_ops *quic_frame_ops_get(u64 type)
{
	if (type <= QUIC_FRAME_DATAGRAM_LEN)
		return &quic_frame_ops[type];
	if (quic_frame_path_ack(type))
		return &quic_frame_ops[QUIC_FRAME_ACK];
	if (type == QUIC_FRAME_PATH_NEW_CONNECTION_ID)
		return &quic_frame_ops[QUIC_FRAME_NEW_CONNECTION_ID];
	if (type == QUIC_FRAME_PATH_RETIRE_CONNECTION_ID)
		return &quic_frame_ops[QUIC_FRAME_RETIRE_CONNECTION_ID];
	if (type >= QUIC_FRAME_PATH_ABANDON && type <= QUIC_FRAME_MAX)
		return &quic_frame_mp_ops;
	return NULL;
}

static bool quic_frame_level_valid(u8 level, u16 type)
{
	const struct quic_frame_ops *ops = quic_frame_ops_get(type);

	return ops && !!(ops->frame_attr & BIT(level));
}

static bool quic_frame_non_probe(u16 type)
{
	const struct quic_frame_ops *ops = quic_frame_ops_get(type);

	return !ops || !(ops->frame_attr & QUIC_A_P);
}

bool quic_frame_retransmittable(u16 type)
{
	const struct quic_frame_ops *ops = quic_frame_ops_get(type);

	return ops && !!(ops->frame_attr & QUIC_A_R);
}

bool quic_frame_ack_eliciting(u16 type)
{
	const struct quic_frame_ops *ops = quic_frame_ops_get(type);

	return !ops || !(ops->frame_attr & QUIC_A_N);
}

void quic_frame_ack(struct sock *sk, struct quic_frame *frame, gfp_t gfp)
{
	quic_frame_ops_get(frame->type)->frame_ack(sk, frame, gfp);
	quic_frame_put(frame);
}

int quic_frame_process(struct sock *sk, struct quic_frame *frame, gfp_t gfp)
{
	struct quic_skb_cb *cb = QUIC_SKB_CB(frame->skb);
	struct quic_packet *packet = quic_packet(sk);
	const struct quic_frame_ops *ops;
	u8 level = frame->level;
	u64 value;
	u16 type;
	int ret;

	if (!frame->len) {
		/* rfc9000#section-12.4:
		 *
		 * An endpoint MUST treat receipt of a packet containing no
		 * frames as a connection error of type PROTOCOL_VIOLATION.
		 */
		cb->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
		return -EINVAL;
	}

	while (frame->len > 0) {
		ret = frame->len;
		if (!quic_get_var(&frame->data, &ret, &value)) {
			cb->errcode = QUIC_TRANSPORT_ERROR_FRAME_ENCODING;
			return -EINVAL;
		}
		frame->len = ret;

		if (value <= QUIC_FRAME_MAX &&
		    quic_frame_path(value) &&
		    (!quic_paths(sk)->multipath_enabled ||
		     level != QUIC_CRYPTO_APP)) {
			cb->errframe = value;
			cb->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
			return -EINVAL;
		}
		ops = quic_frame_ops_get(value);
		if (!ops || !ops->frame_attr) {
			pr_debug("%s: unknown frame, type: %llx, level: %d\n",
				 __func__, value, level);
			/* rfc9000#section-12.4:
			 *
			 * An endpoint MUST treat the receipt of a frame of
			 * unknown type as a connection error of type
			 * FRAME_ENCODING_ERROR.
			 */
			cb->errcode = QUIC_TRANSPORT_ERROR_FRAME_ENCODING;
			return -EPROTONOSUPPORT;
		}
		type = (u16)value;
		if (!quic_frame_level_valid(level, type)) {
			pr_debug("%s: invalid frame, type: %x, level: %d\n",
				 __func__, type, level);
			/* An endpoint MUST treat receipt of a frame in a
			 * packet type that is not permitted as a connection
			 * error of type PROTOCOL_VIOLATION.
			 */
			cb->errframe = type;
			cb->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
			return -EINVAL;
		}
		ret = ops->frame_process(sk, frame, type, gfp);
		if (ret < 0) {
			pr_debug("%s: failed, type: %x, level: %d, err: %d\n",
				 __func__, type, level, ret);
			cb->errframe = type;
			cb->errcode = frame->errcode;
			/* rfc9000#section-20.1: FRAME_ENCODING_ERROR: An
			 * endpoint received a frame that was badly formatted.
			 */
			if (ret == -EBADMSG)
				cb->errcode =
					QUIC_TRANSPORT_ERROR_FRAME_ENCODING;
			return ret;
		}
		pr_debug("%s: done, type: %x, level: %d\n", __func__, type,
			 level);
		if (quic_frame_ack_eliciting(type)) {
			packet->ack_eliciting = 1;
			/* Require immediate ACKs for non-crypto, non-stream,
			 * non-datagram or stream-FIN frames.
			 */
			if (!quic_frame_crypto(type) &&
			    !quic_frame_dgram(type) &&
			    (!quic_frame_stream(type) ||
			     (type & QUIC_STREAM_BIT_FIN)))
				packet->ack_immediate = 1;
		}
		if (quic_frame_non_probe(type))
			packet->non_probing = 1;

		frame->data += ret;
		frame->len -= ret;
	}
	return 0;
}

struct quic_frame *quic_frame_create(struct sock *sk, u16 type, void *data,
				     gfp_t gfp)
{
	const struct quic_frame_ops *ops = quic_frame_ops_get(type);
	struct quic_frame *frame;

	if (!ops || !ops->frame_attr)
		return ERR_PTR(-EINVAL);
	frame = ops->frame_create(sk, data, type, gfp);
	if (IS_ERR(frame)) {
		pr_debug("%s: failed, type: %x, err: %pe\n", __func__, type,
			 frame);
		return frame;
	}
	INIT_LIST_HEAD(&frame->list);
	if (!frame->type)
		frame->type = type;
	pr_debug("%s: done, type: %x, len: %u\n", __func__, type, frame->len);
	return frame;
}

struct quic_frame *quic_frame_alloc(u16 size, u8 *data, gfp_t gfp)
{
	struct quic_frame *frame;

	frame = kmem_cache_zalloc(quic_frame_cachep, gfp);
	if (!frame)
		return NULL;
	if (data) {
		frame->data = data;
		goto out;
	}
	frame->data = kmalloc(size, gfp);
	if (!frame->data) {
		kmem_cache_free(quic_frame_cachep, frame);
		return NULL;
	}
out:
	refcount_set(&frame->refcnt, 1);
	frame->offset = -1;
	frame->len = size;
	frame->dlen = frame->len;
	return frame;
}

static void quic_frame_free(struct quic_frame *frame)
{
	/* Handle RX stream/crypto/dgram frames. Use !frame->type to detect RX,
	 * since frame->skb shares a union with frame->flist, used only on TX.
	 */
	if (!frame->type && frame->skb) {
		consume_skb(frame->skb);
		goto out;
	}

	if (frame->flist)
		quic_frame_frags_free(frame);
	kfree(frame->data);
out:
	kmem_cache_free(quic_frame_cachep, frame);
}

struct quic_frame *quic_frame_get(struct quic_frame *frame)
{
	refcount_inc(&frame->refcnt);
	return frame;
}

void quic_frame_put(struct quic_frame *frame)
{
	if (refcount_dec_and_test(&frame->refcnt))
		quic_frame_free(frame);
}

/* Appends stream data to a QUIC frame. */
int quic_frame_stream_append(struct sock *sk, struct quic_frame *frame,
			     struct quic_msginfo *info, bool pack)
{
	struct quic_stream *stream = info->stream;
	u64 msg_len, wspace, offset = 0;
	struct quic_frame_frag *frag;
	u32 max_frame_len, hlen = 1;
	u16 type = frame->type;
	u8 *p, nodelay = 0;

	/* Calculate header length:
	 *   frame type + stream ID + (optional) offset + length.
	 */
	hlen += quic_var_len(stream->id);
	offset = stream->send.bytes - frame->bytes;
	if (offset)
		hlen += quic_var_len(offset);
	max_frame_len = quic_packet_max_payload(quic_packet(sk)); /* MSS. */
	if (type & QUIC_STREAM_BIT_LEN)
		hlen += quic_var_len(max_frame_len);
	if (max_frame_len - hlen <= frame->bytes)
		return -EMSGSIZE; /* Not enough space for more payload. */

	/* Trim msg_len to respect flow control and MSS constraints, similar to
	 * quic_frame_stream_create().
	 */
	msg_len = iov_iter_count(info->msg);
	wspace = quic_outq_wspace(sk, stream);
	if (msg_len <= wspace) {
		if (msg_len <= max_frame_len - hlen - frame->bytes) {
			if (info->flags & MSG_QUIC_STREAM_FIN)
				type |= QUIC_STREAM_BIT_FIN;
		} else {
			nodelay = 1;
			msg_len = max_frame_len - hlen - frame->bytes;
		}
	} else {
		msg_len = wspace;
		if (msg_len > max_frame_len - hlen - frame->bytes) {
			nodelay = 1;
			msg_len = max_frame_len - hlen - frame->bytes;
		}
	}
	if (!pack) /* Only calculating how much to append. */
		return msg_len;

	if (msg_len) { /* Attach data to frame as fragment. */
		frag = quic_frame_frag_alloc(msg_len);
		if (!frag)
			return -ENOMEM;
		if (!copy_from_iter_full(frag->data, msg_len, info->msg)) {
			kfree(frag);
			return -EFAULT;
		}
		quic_frame_frag_add(frame, frag);
	}

	/* Update stream data header and frame fields. */
	p = quic_put_var(frame->data, type);
	p = quic_put_var(p, stream->id);
	if (offset)
		p = quic_put_var(p, offset);
	if (type & QUIC_STREAM_BIT_LEN)
		p = quic_put_var(p, frame->bytes + msg_len);

	frame->type = type;
	frame->dlen = (u16)(p - frame->data);
	frame->bytes += msg_len;
	frame->len = frame->dlen + frame->bytes;
	frame->nodelay = nodelay;
	frame->stream_fin = !!(type & QUIC_STREAM_BIT_FIN);

	return msg_len;
}

/* rfc9000#section-18:
 *
 * Transport Parameter {
 *   Transport Parameter ID (i),
 *   Transport Parameter Length (i),
 *   Transport Parameter Value (..),
 * }
 */
static u8 *quic_frame_put_conn_id(u8 *p, u16 id, struct quic_conn_id *conn_id)
{
	p = quic_put_var(p, id);
	p = quic_put_var(p, conn_id->len);
	p = quic_put_data(p, conn_id->data, conn_id->len);
	return p;
}

/* rfc9368#section-3:
 *
 * Version Information {
 *   Chosen Version (32),
 *   Available Versions (32) ...,
 * }
 */
static u8 *quic_frame_put_version_info(u8 *p, u16 id, u32 version)
{
	u32 *versions, i, len = 0;

	versions = quic_packet_compatible_versions(version);
	if (!versions)
		return p;

	for (i = 0; versions[i]; i++)
		len += QUIC_VERSION_LEN;
	p = quic_put_var(p, id);
	p = quic_put_var(p, len);

	for (i = 0; versions[i]; i++)
		p = quic_put_int(p, versions[i], QUIC_VERSION_LEN);

	return p;
}

/* rfc9000#section-18.2:
 *
 * Preferred Address {
 *   IPv4 Address (32),
 *   IPv4 Port (16),
 *   IPv6 Address (128),
 *   IPv6 Port (16),
 *   Connection ID Length (8),
 *   Connection ID (..),
 *   Stateless Reset Token (128),
 * }
 */
static u8 *quic_frame_put_address(u8 *p, u16 id, union quic_addr *addr,
				  struct quic_conn_id *conn_id, u8 *token,
				  struct sock *sk)
{
	p = quic_put_var(p, id);
	p = quic_put_var(p, QUIC_PREF_ADDR_LEN + 1 + conn_id->len +
			    QUIC_CONN_ID_TOKEN_LEN);
	quic_set_pref_addr(sk, p, addr);
	p += QUIC_PREF_ADDR_LEN;

	p = quic_put_int(p, conn_id->len, 1);
	p = quic_put_data(p, conn_id->data, conn_id->len);
	p = quic_put_data(p, token, QUIC_CONN_ID_TOKEN_LEN);
	return p;
}

static u64 quic_usec_to_msec(u32 usec)
{
	return DIV_ROUND_UP_ULL(usec, 1000);
}

static u64 quic_msec_to_usec(u64 msec)
{
	return msec > U32_MAX / 1000 ? U32_MAX : msec * 1000;
}

/* Construct full encoded transport parameters extension for QUIC connection. */
int quic_frame_build_transport_params_ext(struct sock *sk,
					  struct quic_transport_param *params,
					  u8 *data, u32 *len)
{
	struct quic_conn_id *active, *scid, *dcid, conn_id = {};
	struct quic_conn_id_set *id_set = quic_source(sk);
	struct quic_path_group *paths = quic_paths(sk);
	u8 *p = data, token[QUIC_CONN_ID_TOKEN_LEN];
	u32 tlen = QUIC_CONN_ID_TOKEN_LEN;
	bool is_serv = quic_is_serv(sk);
	struct quic_crypto *crypto;
	u16 param_id;
	int err;

	active = quic_conn_id_active(id_set, 0);
	if (!is_serv)
		goto out;

	crypto = quic_crypto(sk, QUIC_CRYPTO_INITIAL);
	/* rfc9000#section-10.3:
	 *
	 * A server includes the Destination Connection ID field from the first
	 * Initial packet it received from the client in the
	 * original_destination_connection_id transport parameter; if the
	 * server sent a Retry packet, this refers to the first Initial packet
	 * received before sending the Retry packet.
	 */
	param_id = QUIC_TRANSPORT_PARAM_ORIGINAL_DESTINATION_CONNECTION_ID;
	p = quic_frame_put_conn_id(p, param_id, &paths->orig_dcid);
	if (params->stateless_reset) {
		/* rfc9000#section-10.3:
		 *
		 * Servers can also issue a stateless_reset_token transport
		 * parameter during the handshake that applies to the
		 * connection ID that it selected during the handshake.
		 */
		p = quic_put_var(p, QUIC_TRANSPORT_PARAM_STATELESS_RESET_TOKEN);
		p = quic_put_var(p, tlen);
		err = quic_crypto_derive_secret(crypto, active->data,
						active->len, "stateless_reset",
						token, tlen);
		if (err)
			return err;
		p = quic_put_data(p, token, tlen);
	}
	if (paths->retry) {
		/* rfc9000#section-10.3:
		 *
		 * If it sends a Retry packet, a server also includes the Source
		 * Connection ID field from the Retry packet in the
		 * retry_source_connection_id transport parameter.
		 */
		param_id = QUIC_TRANSPORT_PARAM_RETRY_SOURCE_CONNECTION_ID;
		p = quic_frame_put_conn_id(p, param_id, &paths->retry_dcid);
	}
	if (paths->pref_addr) {
		/* Write preferred address parameter with an associated conn ID
		 * and stateless reset token.
		 */
		scid = quic_conn_id_find(id_set, 0, 1);
		if (!scid) {
			quic_conn_id_generate(&conn_id);
			err = quic_conn_id_add(id_set, &conn_id, 1, sk, 0,
					       GFP_KERNEL);
			if (err)
				return err;
			scid = &conn_id;
		}
		err = quic_crypto_derive_secret(crypto, scid->data, scid->len,
						"stateless_reset", token, tlen);
		if (err)
			return err;
		param_id = QUIC_TRANSPORT_PARAM_PREFERRED_ADDRESS;
		p = quic_frame_put_address(p, param_id,
					   quic_path_saddr(paths, 1), scid,
					   token, sk);
	}

out:
	/* rfc9000#section-10.3:
	 *
	 * Each endpoint includes the value of the Source Connection ID field
	 * from the first Initial packet it sent in the
	 * initial_source_connection_id transport parameter.
	 */
	param_id = QUIC_TRANSPORT_PARAM_INITIAL_SOURCE_CONNECTION_ID;
	p = quic_frame_put_conn_id(p, param_id, active);
	param_id = QUIC_TRANSPORT_PARAM_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL;
	if (params->max_stream_data_bidi_local)
		p = quic_put_param(p, param_id,
				   params->max_stream_data_bidi_local);
	param_id = QUIC_TRANSPORT_PARAM_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE;
	if (params->max_stream_data_bidi_remote)
		p = quic_put_param(p, param_id,
				   params->max_stream_data_bidi_remote);
	param_id = QUIC_TRANSPORT_PARAM_INITIAL_MAX_STREAM_DATA_UNI;
	if (params->max_stream_data_uni)
		p = quic_put_param(p, param_id, params->max_stream_data_uni);
	if (params->max_data)
		p = quic_put_param(p, QUIC_TRANSPORT_PARAM_INITIAL_MAX_DATA,
				   params->max_data);
	param_id = QUIC_TRANSPORT_PARAM_INITIAL_MAX_STREAMS_BIDI;
	if (params->max_streams_bidi)
		p = quic_put_param(p, param_id, params->max_streams_bidi);
	param_id = QUIC_TRANSPORT_PARAM_INITIAL_MAX_STREAMS_UNI;
	if (params->max_streams_uni)
		p = quic_put_param(p, param_id, params->max_streams_uni);
	if (params->max_udp_payload_size != QUIC_MAX_UDP_PAYLOAD)
		p = quic_put_param(p, QUIC_TRANSPORT_PARAM_MAX_UDP_PAYLOAD_SIZE,
				   params->max_udp_payload_size);
	if (params->ack_delay_exponent != QUIC_DEF_ACK_DELAY_EXPONENT)
		p = quic_put_param(p, QUIC_TRANSPORT_PARAM_ACK_DELAY_EXPONENT,
				   params->ack_delay_exponent);
	param_id = QUIC_TRANSPORT_PARAM_DISABLE_ACTIVE_MIGRATION;
	if (params->disable_active_migration) {
		p = quic_put_var(p, param_id);
		p = quic_put_var(p, 0);
	}
	param_id = QUIC_TRANSPORT_PARAM_DISABLE_1RTT_ENCRYPTION;
	if (params->disable_1rtt_encryption) {
		p = quic_put_var(p, param_id);
		p = quic_put_var(p, 0);
	}
	param_id = QUIC_TRANSPORT_PARAM_VERSION_INFORMATION;
	if (!params->disable_compatible_version &&
	    (!is_serv || !quic_outq(sk)->disable_compatible_version))
		p = quic_frame_put_version_info(p, param_id,
						quic_packet(sk)->version);
	if (params->grease_quic_bit) {
		p = quic_put_var(p, QUIC_TRANSPORT_PARAM_GREASE_QUIC_BIT);
		p = quic_put_var(p, 0);
	}
	if (params->max_ack_delay != QUIC_DEF_ACK_DELAY)
		p = quic_put_param(p, QUIC_TRANSPORT_PARAM_MAX_ACK_DELAY,
				   quic_usec_to_msec(params->max_ack_delay));
	if (params->max_idle_timeout)
		p = quic_put_param(p, QUIC_TRANSPORT_PARAM_MAX_IDLE_TIMEOUT,
				   quic_usec_to_msec(params->max_idle_timeout));
	param_id = QUIC_TRANSPORT_PARAM_ACTIVE_CONNECTION_ID_LIMIT;
	if (params->active_connection_id_limit &&
	    params->active_connection_id_limit != QUIC_CONN_ID_LEAST)
		p = quic_put_param(p, param_id,
				   params->active_connection_id_limit);
	param_id = QUIC_TRANSPORT_PARAM_MAX_DATAGRAM_FRAME_SIZE;
	if (params->max_datagram_frame_size)
		p = quic_put_param(p, param_id,
				   params->max_datagram_frame_size);
	dcid = quic_conn_id_active(quic_dest(sk), 0);
	if (!params->remote && params->initial_max_path_id_set &&
	    active->len && dcid && dcid->len)
		p = quic_put_param(p, QUIC_TRANSPORT_PARAM_INITIAL_MAX_PATH_ID,
				   params->initial_max_path_id);
	*len = p - data;
	return 0;
}

/* Parse a QUIC Connection ID transport parameter. */
static int quic_frame_get_conn_id(struct quic_conn_id *conn_id, u8 **pp,
				  u32 *plen)
{
	u64 valuelen;

	if (!quic_get_var(pp, plen, &valuelen))
		return -EINVAL;

	if ((u64)*plen < valuelen || valuelen > QUIC_CONN_ID_MAX_LEN)
		return -EINVAL;

	memcpy(conn_id->data, *pp, valuelen);
	conn_id->len = (u8)valuelen;

	*pp += valuelen;
	*plen -= valuelen;
	return 0;
}

#define QUIC_MAX_VERSIONS	16

/* Parse QUIC version information transport parameter. */
static int quic_frame_get_version_info(u32 *versions, u8 *count, u8 **pp,
				       u32 *plen, bool is_serv)
{
	u64 valuelen, v = 0;
	u8 n = 0, found = 0;
	u32 i, total;

	if (!quic_get_var(pp, plen, &valuelen) || !valuelen ||
	    (u64)*plen < valuelen)
		return -EINVAL;

	if (valuelen % QUIC_VERSION_LEN)
		return -EINVAL;

	/* Keep the Chosen Version, the first Available Version (to detect an
	 * empty list) and the supported ones.
	 */
	total = (u32)(valuelen / QUIC_VERSION_LEN);
	for (i = 0; i < total; i++) {
		quic_get_int(pp, plen, &v, QUIC_VERSION_LEN);
		if (!v)
			return -EINVAL;
		if (i > 0 && versions[0] == v)
			found = 1;
		if (n < QUIC_MAX_VERSIONS &&
		    (i < 2 || quic_packet_compatible_versions(v)))
			versions[n++] = v;
	}
	*count = n;
	/* rfc9368#section-4:
	 *
	 * If a server receives Version Information where the Chosen Version is
	 * not included in Available Versions, it MUST treat it as a parsing
	 * failure.
	 */
	if (is_serv && !found)
		return -EINVAL;
	return 0;
}

/* Parse Preferred Address transport parameter. */
static int quic_frame_get_address(union quic_addr *addr,
				  struct quic_conn_id *conn_id, u8 *token,
				  u8 **pp, u32 *plen, struct sock *sk)
{
	u64 valuelen, len;

	if (!quic_get_var(pp, plen, &valuelen))
		return -EINVAL;

	if ((u64)*plen < valuelen || valuelen < QUIC_PREF_ADDR_LEN + 1)
		return -EINVAL;

	quic_get_pref_addr(sk, addr, pp, plen);

	if (!quic_get_int(pp, plen, &len, 1) ||
	    !len || len > QUIC_CONN_ID_MAX_LEN)
		return -EINVAL;
	if (valuelen != QUIC_PREF_ADDR_LEN + 1 + len + QUIC_CONN_ID_TOKEN_LEN)
		return -EINVAL;

	conn_id->len = len;
	if (!quic_get_data(pp, plen, conn_id->data, conn_id->len))
		return -EINVAL;
	if (!quic_get_data(pp, plen, token, QUIC_CONN_ID_TOKEN_LEN))
		return -EINVAL;
	return 0;
}

enum {
	QUIC_TRANSPORT_PARAM_IDX_MAX_DATAGRAM_FRAME_SIZE =
					QUIC_TRANSPORT_PARAM_MAX + 1,
	QUIC_TRANSPORT_PARAM_IDX_GREASE_QUIC_BIT,
	QUIC_TRANSPORT_PARAM_IDX_DISABLE_1RTT_ENCRYPTION,
	QUIC_TRANSPORT_PARAM_IDX_INITIAL_MAX_PATH_ID,
	QUIC_TRANSPORT_PARAM_IDX_MAX,
};

static u32 quic_frame_param_idx(u64 param)
{
	if (param <= QUIC_TRANSPORT_PARAM_MAX)
		return param;

	if (param == QUIC_TRANSPORT_PARAM_MAX_DATAGRAM_FRAME_SIZE)
		return QUIC_TRANSPORT_PARAM_IDX_MAX_DATAGRAM_FRAME_SIZE;
	if (param == QUIC_TRANSPORT_PARAM_INITIAL_MAX_PATH_ID)
		return QUIC_TRANSPORT_PARAM_IDX_INITIAL_MAX_PATH_ID;
	if (param == QUIC_TRANSPORT_PARAM_GREASE_QUIC_BIT)
		return QUIC_TRANSPORT_PARAM_IDX_GREASE_QUIC_BIT;
	if (param == QUIC_TRANSPORT_PARAM_DISABLE_1RTT_ENCRYPTION)
		return QUIC_TRANSPORT_PARAM_IDX_DISABLE_1RTT_ENCRYPTION;

	return QUIC_TRANSPORT_PARAM_IDX_MAX;
}

/* Parse full encoded transport parameters extension for QUIC connection. */
int quic_frame_parse_transport_params_ext(struct sock *sk,
					  struct quic_transport_param *params,
					  u8 *data, u32 len)
{
	u8 *p = data, count, token[QUIC_CONN_ID_TOKEN_LEN];
	u8 param_seen[QUIC_TRANSPORT_PARAM_IDX_MAX] = {};
	struct quic_conn_id_set *id_set = quic_dest(sk);
	struct quic_path_group *paths = quic_paths(sk);
	u32 idx, versions[QUIC_MAX_VERSIONS] = {};
	struct quic_conn_id *active, conn_id = {};
	bool is_serv = quic_is_serv(sk);
	u64 type, value, valuelen;
	union quic_addr addr;
	int err;

	/* Apply default values if the peer omits these transport parameters. */
	params->max_udp_payload_size = QUIC_MAX_UDP_PAYLOAD;
	params->ack_delay_exponent = QUIC_DEF_ACK_DELAY_EXPONENT;
	params->max_ack_delay = QUIC_DEF_ACK_DELAY;
	params->active_connection_id_limit = QUIC_CONN_ID_LEAST;
	params->disable_compatible_version = 1;

	active = quic_conn_id_active(id_set, 0);
	while (len > 0) {
		if (!quic_get_var(&p, &len, &type))
			return -EINVAL;

		/* rfc9000#section-7.4:
		 *
		 * An endpoint MUST NOT send a parameter more than once in a
		 * given transport parameters extension. An endpoint SHOULD
		 * treat receipt of duplicate transport parameters as a
		 * connection error of type TRANSPORT_PARAMETER_ERROR.
		 */
		idx = quic_frame_param_idx(type);
		if (idx != QUIC_TRANSPORT_PARAM_IDX_MAX) {
			if (param_seen[idx])
				return -EINVAL;
			param_seen[idx] = 1;
		}

		switch (type) {
		case QUIC_TRANSPORT_PARAM_ORIGINAL_DESTINATION_CONNECTION_ID:
			if (is_serv)
				return -EINVAL;
			err = quic_frame_get_conn_id(&conn_id, &p, &len);
			if (err)
				return err;
			/* Validate original_destination_connection_id sent by
			 * the server.
			 */
			if (quic_conn_id_cmp(&paths->orig_dcid, &conn_id))
				return -EINVAL;
			break;
		case QUIC_TRANSPORT_PARAM_RETRY_SOURCE_CONNECTION_ID:
			if (is_serv || !paths->retry)
				return -EINVAL;
			err = quic_frame_get_conn_id(&conn_id, &p, &len);
			if (err)
				return err;
			/* Validate retry_source_connection_id sent by the
			 * server.
			 */
			if (quic_conn_id_cmp(&paths->retry_dcid, &conn_id))
				return -EINVAL;
			break;
		case QUIC_TRANSPORT_PARAM_INITIAL_SOURCE_CONNECTION_ID:
			err = quic_frame_get_conn_id(&conn_id, &p, &len);
			if (err)
				return err;
			/* Validate initial_source_connection_id sent by the
			 * peer.
			 */
			if (quic_conn_id_cmp(active, &conn_id))
				return -EINVAL;
			break;
		case QUIC_TRANSPORT_PARAM_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL:
			if (!quic_get_param(&params->max_stream_data_bidi_local,
					    &p, &len))
				return -EINVAL;
			break;
		case QUIC_TRANSPORT_PARAM_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE:
			if (!quic_get_param(&value, &p, &len))
				return -EINVAL;
			params->max_stream_data_bidi_remote = value;
			break;
		case QUIC_TRANSPORT_PARAM_INITIAL_MAX_STREAM_DATA_UNI:
			if (!quic_get_param(&params->max_stream_data_uni, &p,
					    &len))
				return -EINVAL;
			break;
		case QUIC_TRANSPORT_PARAM_INITIAL_MAX_DATA:
			if (!quic_get_param(&params->max_data, &p, &len))
				return -EINVAL;
			break;
		case QUIC_TRANSPORT_PARAM_INITIAL_MAX_STREAMS_BIDI:
			if (!quic_get_param(&value, &p, &len))
				return -EINVAL;
			if (value > QUIC_MAX_STREAMS_LIMIT)
				return -EINVAL;
			params->max_streams_bidi = min(value, QUIC_MAX_STREAMS);
			break;
		case QUIC_TRANSPORT_PARAM_INITIAL_MAX_STREAMS_UNI:
			if (!quic_get_param(&value, &p, &len))
				return -EINVAL;
			if (value > QUIC_MAX_STREAMS_LIMIT)
				return -EINVAL;
			params->max_streams_uni = min(value, QUIC_MAX_STREAMS);
			break;
		case QUIC_TRANSPORT_PARAM_MAX_IDLE_TIMEOUT:
			if (!quic_get_param(&value, &p, &len))
				return -EINVAL;
			value = quic_msec_to_usec(value);
			if (value && value < QUIC_MIN_IDLE_TIMEOUT)
				value = QUIC_MIN_IDLE_TIMEOUT;
			params->max_idle_timeout = value;
			break;
		case QUIC_TRANSPORT_PARAM_MAX_UDP_PAYLOAD_SIZE:
			if (!quic_get_param(&value, &p, &len))
				return -EINVAL;
			if (value < QUIC_MIN_UDP_PAYLOAD)
				return -EINVAL;
			if (value > QUIC_MAX_UDP_PAYLOAD)
				value = QUIC_MAX_UDP_PAYLOAD;
			params->max_udp_payload_size = value;
			break;
		case QUIC_TRANSPORT_PARAM_ACK_DELAY_EXPONENT:
			if (!quic_get_param(&value, &p, &len))
				return -EINVAL;
			if (value > QUIC_MAX_ACK_DELAY_EXPONENT)
				return -EINVAL;
			params->ack_delay_exponent = value;
			break;
		case QUIC_TRANSPORT_PARAM_DISABLE_ACTIVE_MIGRATION:
			if (!quic_get_var(&p, &len, &valuelen))
				return -EINVAL;
			if (valuelen)
				return -EINVAL;
			params->disable_active_migration = 1;
			break;
		case QUIC_TRANSPORT_PARAM_DISABLE_1RTT_ENCRYPTION:
			if (!quic_get_var(&p, &len, &valuelen) ||
			    (u64)len < valuelen)
				return -EINVAL;
			if (!is_serv && valuelen)
				return -EINVAL;
			params->disable_1rtt_encryption = 1;
			len -= valuelen;
			p += valuelen;
			break;
		case QUIC_TRANSPORT_PARAM_GREASE_QUIC_BIT:
			if (!quic_get_var(&p, &len, &valuelen))
				return -EINVAL;
			if (valuelen)
				return -EINVAL;
			params->grease_quic_bit = 1;
			break;
		case QUIC_TRANSPORT_PARAM_MAX_ACK_DELAY:
			if (!quic_get_param(&value, &p, &len))
				return -EINVAL;
			value = quic_msec_to_usec(value);
			if (value >= QUIC_MAX_ACK_DELAY)
				return -EINVAL;
			params->max_ack_delay = value;
			break;
		case QUIC_TRANSPORT_PARAM_ACTIVE_CONNECTION_ID_LIMIT:
			if (!quic_get_param(&value, &p, &len))
				return -EINVAL;
			if (value < QUIC_CONN_ID_LEAST)
				return -EINVAL;
			if (value > QUIC_CONN_ID_LIMIT)
				value = QUIC_CONN_ID_LIMIT;
			params->active_connection_id_limit = value;
			break;
		case QUIC_TRANSPORT_PARAM_MAX_DATAGRAM_FRAME_SIZE:
			if (!quic_get_param(&value, &p, &len))
				return -EINVAL;
			if (value && value > QUIC_PATH_MAX_PMTU)
				value = QUIC_PATH_MAX_PMTU;
			params->max_datagram_frame_size = value;
			break;
		case QUIC_TRANSPORT_PARAM_INITIAL_MAX_PATH_ID:
			if (!quic_get_param(&value, &p, &len) ||
			    value > U32_MAX)
				return -EINVAL;
			params->initial_max_path_id = value;
			params->initial_max_path_id_set = 1;
			break;
		case QUIC_TRANSPORT_PARAM_STATELESS_RESET_TOKEN:
			if (is_serv)
				return -EINVAL;
			if (!quic_get_var(&p, &len, &valuelen) ||
			    (u64)len < valuelen ||
			    valuelen != QUIC_CONN_ID_TOKEN_LEN)
				return -EINVAL;
			quic_conn_id_set_token(active, p);
			params->stateless_reset = 1;
			len -= valuelen;
			p += valuelen;
			break;
		case QUIC_TRANSPORT_PARAM_VERSION_INFORMATION:
			err = quic_frame_get_version_info(versions, &count, &p,
							  &len, is_serv);
			if (err)
				return err;
			err = quic_packet_select_version(sk, versions, count);
			if (err)
				return err;
			params->disable_compatible_version = 0;
			break;
		case QUIC_TRANSPORT_PARAM_PREFERRED_ADDRESS:
			/* rfc9000#section-18.2: not allowed with a zero-length
			 * server connection ID.
			 */
			if (is_serv || !active->len)
				return -EINVAL;
			err = quic_frame_get_address(&addr, &conn_id, token, &p,
						     &len, sk);
			if (err)
				return err;
			err = quic_conn_id_add(id_set, &conn_id, 1, token, 0,
					       GFP_KERNEL);
			if (err)
				return err;
			/* rfc9000#section-21.5.6: do not migrate to a loopback
			 * address provided at a non-loopback address.
			 */
			if (quic_is_loopback_addr(&addr) &&
			    !quic_is_loopback_addr(quic_path_daddr(paths, 0)))
				break;
			/* Mark and set preferred address if it's valid and
			 * differs from the original.
			 */
			if (addr.v4.sin_port &&
			    !quic_cmp_sk_addr(sk, quic_path_daddr(paths, 0),
					      &addr)) {
				paths->pref_addr = 1;
				quic_path_set_daddr(paths, 1, &addr);
			}
			break;
		default:
			/* Ignore unknown parameter. */
			if (!quic_get_var(&p, &len, &valuelen) ||
			    (u64)len < valuelen)
				return -EINVAL;
			len -= valuelen;
			p += valuelen;
			break;
		}
	}

	/* rfc9000#section-7.3:
	 *
	 * An endpoint MUST treat the absence of the
	 * initial_source_connection_id transport parameter from either
	 * endpoint or the absence of the original_destination_connection_id
	 * transport parameter from the server as a connection error of type
	 * TRANSPORT_PARAMETER_ERROR.
	 *
	 * An endpoint MUST treat absence of the retry_source_connection_id
	 * transport parameter from the server after receiving a Retry packet,
	 * as a connection error of type TRANSPORT_PARAMETER_ERROR or
	 * PROTOCOL_VIOLATION.
	 */
	type = QUIC_TRANSPORT_PARAM_INITIAL_SOURCE_CONNECTION_ID;
	if (!param_seen[quic_frame_param_idx(type)])
		return -EINVAL;
	if (!is_serv) {
		if (paths->retry) {
			type = QUIC_TRANSPORT_PARAM_RETRY_SOURCE_CONNECTION_ID;
			if (!param_seen[quic_frame_param_idx(type)])
				return -EINVAL;
		}
		type = QUIC_TRANSPORT_PARAM_ORIGINAL_DESTINATION_CONNECTION_ID;
		if (!param_seen[quic_frame_param_idx(type)])
			return -EINVAL;
		/* rfc9368#section-4: a client reacting to a Version Negotiation
		 * packet MUST NOT complete the handshake if version_information
		 * is missing. rfc9368#section-8 exempts QUIC v1.
		 */
		type = QUIC_TRANSPORT_PARAM_VERSION_INFORMATION;
		if (paths->version &&
		    quic_packet(sk)->version != QUIC_VERSION_V1 &&
		    !param_seen[quic_frame_param_idx(type)])
			return -EPROTONOSUPPORT;
		/* rfc9221#section-3: a client that stored the value with its
		 * 0-RTT state MUST terminate the connection with
		 * PROTOCOL_VIOLATION if the new one is smaller, including 0
		 * when the parameter is omitted.
		 */
		if (params->max_datagram_frame_size <
		    quic_outq(sk)->max_datagram_frame_size)
			return -EACCES;
	}
	return 0;
}
