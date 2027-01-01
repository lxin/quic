/* SPDX-License-Identifier: GPL-2.0-or-later */
/* QUIC kernel implementation
 * (C) Copyright Red Hat Corp. 2023
 *
 * This file is part of the QUIC kernel implementation
 *
 * Written or modified by:
 *    Xin Long <lucien.xin@gmail.com>
 */

enum {
	QUIC_SACK_FLAG_NONE, /* No SACK pending (idle timeout) */
	QUIC_SACK_FLAG_XMIT, /* Send previously queued SACK frames */
	QUIC_SACK_FLAG_APP,  /* Generate and send new APP-level SACK frames */
};

struct quic_inqueue {
	struct list_head handshake_list; /* CRYPTO frames awaiting reassembly */
	struct list_head stream_list;    /* STREAM frames awaiting reassembly */
	struct list_head early_list;     /* 0-RTT STREAM and DATAGRAM frames */
	struct list_head recv_list;      /* Frames ready for user delivery */

	/* Flow Control */
	u64 max_bytes;  /* Maximum data allowed to be received */
	u64 bytes;      /* Data already read by the application */

	u8 sack_flag:2; /* SACK timer handling flag; See QUIC_SACK_FLAG_* */
	u8 idle_sent:1; /* Idle timer restarted on send since last receive */

	/* Transport Parameters (local) */
	u8 disable_compatible_version:1; /* rfc9368#section-3 */
	/* draft-banks-quic-disable-encryption#section-2.1 */
	u8 disable_1rtt_encryption:1;
	u8 grease_quic_bit:1;  /* rfc9287.html#section-3 */
	u8 stateless_reset:1;  /* rfc9000#section-18.2 */
	u8 ack_delay_exponent; /* rfc9000#section-18.2 */
	u16 max_datagram_frame_size; /* rfc9000#section-18.2 */
	u16 max_udp_payload_size;    /* rfc9000#section-18.2 */
	u32 max_idle_timeout;        /* rfc9000#section-18.2 */
	u32 max_ack_delay;           /* rfc9000#section-18.2 */
	u64 max_data;                /* rfc9000#section-18.2 */
	u64 highest; /* Highest received offset across all streams */

	u32 unread_bytes; /* Payload bytes ready for reading */
	u32 idle_timeout; /* Negotiated idle timeout */
	u32 timeout;      /* Idle timeout duration, at least 3 * PTO */
	u32 version;      /* Original used QUIC version */
	u32 events;       /* Event bitmask for notifications */
};

int quic_inq_event_recv(struct sock *sk, u8 event, void *data, u32 len,
			gfp_t gfp);
int quic_inq_handshake_recv(struct sock *sk, struct quic_frame *frame,
			    gfp_t gfp);
int quic_inq_stream_recv(struct sock *sk, struct quic_frame *frame,
			 gfp_t gfp);
int quic_inq_dgram_recv(struct sock *sk, struct quic_frame *frame);

void quic_inq_list_purge(struct sock *sk, struct list_head *head,
			 struct quic_stream *stream);
void quic_inq_data_rfree(int len, struct sock *sk);
bool quic_inq_has_crypto_data(struct sock *sk);

void quic_inq_flow_control(struct sock *sk, struct quic_stream *stream,
			   u32 bytes, gfp_t gfp);
void quic_inq_get_param(struct sock *sk, struct quic_transport_param *p);
void quic_inq_set_param(struct sock *sk, struct quic_transport_param *p);
void quic_inq_update_timeout(struct sock *sk, u32 pto);
void quic_inq_init(struct sock *sk);
void quic_inq_free(struct sock *sk);
