/* SPDX-License-Identifier: GPL-2.0-or-later */
/* QUIC kernel implementation
 * (C) Copyright Red Hat Corp. 2023
 *
 * This file is part of the QUIC kernel implementation
 *
 * Written or modified by:
 *    Xin Long <lucien.xin@gmail.com>
 */

#define QUIC_TOKEN_MAX_LEN		254

#define QUIC_TICKET_MIN_LEN		18
#define QUIC_TICKET_MAX_LEN		4096

#define QUIC_FRAME_BUF_SMALL		20
#define QUIC_FRAME_BUF_LARGE		100

enum {
	QUIC_FRAME_PADDING = 0x00,
	QUIC_FRAME_PING = 0x01,
	QUIC_FRAME_ACK = 0x02,
	QUIC_FRAME_ACK_ECN = 0x03,
	QUIC_FRAME_RESET_STREAM = 0x04,
	QUIC_FRAME_STOP_SENDING = 0x05,
	QUIC_FRAME_CRYPTO = 0x06,
	QUIC_FRAME_NEW_TOKEN = 0x07,
	QUIC_FRAME_STREAM = 0x08,
	QUIC_FRAME_MAX_DATA = 0x10,
	QUIC_FRAME_MAX_STREAM_DATA = 0x11,
	QUIC_FRAME_MAX_STREAMS_BIDI = 0x12,
	QUIC_FRAME_MAX_STREAMS_UNI = 0x13,
	QUIC_FRAME_DATA_BLOCKED = 0x14,
	QUIC_FRAME_STREAM_DATA_BLOCKED = 0x15,
	QUIC_FRAME_STREAMS_BLOCKED_BIDI = 0x16,
	QUIC_FRAME_STREAMS_BLOCKED_UNI = 0x17,
	QUIC_FRAME_NEW_CONNECTION_ID = 0x18,
	QUIC_FRAME_RETIRE_CONNECTION_ID = 0x19,
	QUIC_FRAME_PATH_CHALLENGE = 0x1a,
	QUIC_FRAME_PATH_RESPONSE = 0x1b,
	QUIC_FRAME_CONNECTION_CLOSE = 0x1c,
	QUIC_FRAME_CONNECTION_CLOSE_APP = 0x1d,
	QUIC_FRAME_HANDSHAKE_DONE = 0x1e,
	QUIC_FRAME_DATAGRAM = 0x30, /* RFC 9221 */
	QUIC_FRAME_DATAGRAM_LEN = 0x31,
	QUIC_FRAME_PATH_ACK = 0x3e,
	QUIC_FRAME_PATH_ACK_ECN = 0x3f,
	QUIC_FRAME_PATH_ABANDON = 0x3e75,
	QUIC_FRAME_PATH_STATUS_BACKUP = 0x3e76,
	QUIC_FRAME_PATH_STATUS_AVAILABLE = 0x3e77,
	QUIC_FRAME_PATH_NEW_CONNECTION_ID = 0x3e78,
	QUIC_FRAME_PATH_RETIRE_CONNECTION_ID = 0x3e79,
	QUIC_FRAME_MAX_PATH_ID = 0x3e7a,
	QUIC_FRAME_PATHS_BLOCKED = 0x3e7b,
	QUIC_FRAME_PATH_CIDS_BLOCKED = 0x3e7c,
	QUIC_FRAME_MAX = QUIC_FRAME_PATH_CIDS_BLOCKED,
};

enum {
	QUIC_TRANSPORT_PARAM_ORIGINAL_DESTINATION_CONNECTION_ID = 0x0000,
	QUIC_TRANSPORT_PARAM_MAX_IDLE_TIMEOUT = 0x0001,
	QUIC_TRANSPORT_PARAM_STATELESS_RESET_TOKEN = 0x0002,
	QUIC_TRANSPORT_PARAM_MAX_UDP_PAYLOAD_SIZE = 0x0003,
	QUIC_TRANSPORT_PARAM_INITIAL_MAX_DATA = 0x0004,
	QUIC_TRANSPORT_PARAM_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL = 0x0005,
	QUIC_TRANSPORT_PARAM_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE = 0x0006,
	QUIC_TRANSPORT_PARAM_INITIAL_MAX_STREAM_DATA_UNI = 0x0007,
	QUIC_TRANSPORT_PARAM_INITIAL_MAX_STREAMS_BIDI = 0x0008,
	QUIC_TRANSPORT_PARAM_INITIAL_MAX_STREAMS_UNI = 0x0009,
	QUIC_TRANSPORT_PARAM_ACK_DELAY_EXPONENT = 0x000a,
	QUIC_TRANSPORT_PARAM_MAX_ACK_DELAY = 0x000b,
	QUIC_TRANSPORT_PARAM_DISABLE_ACTIVE_MIGRATION = 0x000c,
	QUIC_TRANSPORT_PARAM_PREFERRED_ADDRESS = 0x000d,
	QUIC_TRANSPORT_PARAM_ACTIVE_CONNECTION_ID_LIMIT = 0x000e,
	QUIC_TRANSPORT_PARAM_INITIAL_SOURCE_CONNECTION_ID = 0x000f,
	QUIC_TRANSPORT_PARAM_RETRY_SOURCE_CONNECTION_ID = 0x0010,
	QUIC_TRANSPORT_PARAM_VERSION_INFORMATION = 0x0011,
	QUIC_TRANSPORT_PARAM_MAX = QUIC_TRANSPORT_PARAM_VERSION_INFORMATION,
	QUIC_TRANSPORT_PARAM_MAX_DATAGRAM_FRAME_SIZE = 0x0020,
	QUIC_TRANSPORT_PARAM_INITIAL_MAX_PATH_ID = 0x003e,
	QUIC_TRANSPORT_PARAM_GREASE_QUIC_BIT = 0x2ab2,
	QUIC_TRANSPORT_PARAM_DISABLE_1RTT_ENCRYPTION = 0xbaad,
};

/* Arguments passed to create a STREAM frame */
struct quic_msginfo {
	struct quic_stream *stream; /* The stream associated with this frame */
	struct iov_iter *msg;       /* Iterator over message data to send */
	u32 flags; /* Flags controlling stream frame creation */
	u8 level;  /* Encryption level for this frame */
	u8 path_id; /* RFC 10069 path selected by the application */
};

/* Arguments passed to create a PING frame */
struct quic_probeinfo {
	u16 size; /* Size of the PING packet */
	u8 level; /* Encryption level for this frame */
};

struct quic_pathinfo {
	u64 value; /* ACK level, CID value, path limit, sequence or error */
	u8 path_id;
};

/* Operations for creating, processing, and acknowledging QUIC frames */
struct quic_frame_ops {
	struct quic_frame *(*frame_create)(struct sock *sk, void *data,
					   u16 type, gfp_t gfp);
	int (*frame_process)(struct sock *sk, struct quic_frame *frame,
			     u16 type, gfp_t gfp);
	void (*frame_ack)(struct sock *sk, struct quic_frame *frame,
			  gfp_t gfp);
	u8 frame_attr;
};

/* Fragment of data appended to a STREAM frame */
struct quic_frame_frag {
	struct quic_frame_frag *next; /* Next fragment in the linked list */
	u16 dlen;  /* Length of the data fragment */
	u8 data[]; /* Flexible array member holding fragment data */
};

struct quic_frame {
	union {
		struct quic_frame_frag *flist; /* TX: frag list, circular */
		struct sk_buff *skb;           /* RX: skb with raw frame data */
	};
	struct quic_stream *stream; /* Stream related to this frame */
	struct list_head list;      /* List node for queuing frames */
	union {
		s64 stream_id; /* READ: cached stream ID; stream freed on FIN */
		s64 offset;    /* RX: stream/crypto receive offset */
		s64 number;    /* TX: first packet number used */
	};
	u8  *data; /* Pointer to the actual frame data buffer */

	refcount_t refcnt;
	union {
		u16 read_offset; /* READ: offset already read in frame data */
		u16 errcode;     /* RX: error code set in frame processing */
		u16 padding;     /* TX: padding bytes to append after frame */
	};
	u16 bytes;   /* Number of user data bytes */
	u16 dlen;    /* Length of the data buffer */
	u16 len;     /* Total frame length including appended fragments */
	u16 type;    /* Frame type identifier */
	u8  level;   /* Encryption level (may be EARLY) or PN space */
	u8  path;    /* Path slot used to send this frame */

	u8  ack_eliciting:1; /* Frame requires acknowledgment */
	u8  transmitted:1;   /* Frame is in the transmitted queue */
	u8  stream_fin:1;    /* Frame includes FIN flag for stream */
	u8  nodelay:1;       /* Frame bypasses Nagle's algorithm for sending */
	u8  dgram:1;         /* Frame represents a datagram message */
	u8  event:1;         /* Frame represents an event (RX only) */
	u8  last:1;          /* No frame can be appended after this one */
};

/* Locally encoded PATH_ACK and path CID frames name the path after the type. */
static inline int quic_frame_path_id(const struct quic_frame *frame)
{
	u32 len = frame->dlen;
	u8 *p = frame->data;
	u64 type, id;

	if (frame->type == QUIC_FRAME_NEW_CONNECTION_ID ||
	    frame->type == QUIC_FRAME_RETIRE_CONNECTION_ID)
		return 0;
	if (!quic_get_var(&p, &len, &type) || !quic_get_var(&p, &len, &id) ||
	    id >= QUIC_MAX_PATHS)
		return -EINVAL;
	return (int)id;
}

static inline bool quic_frame_dgram(u16 type)
{
	return type == QUIC_FRAME_DATAGRAM || type == QUIC_FRAME_DATAGRAM_LEN;
}

static inline bool quic_frame_stream(u16 type)
{
	return type >= QUIC_FRAME_STREAM && type < QUIC_FRAME_MAX_DATA;
}

static inline bool quic_frame_path_ack(u64 type)
{
	return type == QUIC_FRAME_PATH_ACK || type == QUIC_FRAME_PATH_ACK_ECN;
}

static inline bool quic_frame_ack_ecn(u16 type)
{
	return type == QUIC_FRAME_ACK_ECN || type == QUIC_FRAME_PATH_ACK_ECN;
}

static inline bool quic_frame_ping(u16 type)
{
	return type == QUIC_FRAME_PING;
}

static inline bool quic_frame_crypto(u16 type)
{
	return type == QUIC_FRAME_CRYPTO;
}

static inline bool quic_frame_close(u16 type)
{
	return type == QUIC_FRAME_CONNECTION_CLOSE ||
	       type == QUIC_FRAME_CONNECTION_CLOSE_APP;
}

static inline bool quic_frame_path_validating(u16 type)
{
	return type == QUIC_FRAME_PATH_CHALLENGE ||
	       type == QUIC_FRAME_PATH_RESPONSE;
}

static inline bool quic_frame_recv_ctrl(u16 type)
{
	return type == QUIC_FRAME_STOP_SENDING ||
	       type == QUIC_FRAME_MAX_STREAM_DATA;
}

static inline bool quic_frame_path(u16 type)
{
	return quic_frame_path_ack(type) ||
	       (type >= QUIC_FRAME_PATH_ABANDON &&
		type <= QUIC_FRAME_PATH_CIDS_BLOCKED);
}

/* Return total memory used for socket accounting by a QUIC frame, including
 * frame metadata and user bytes. STREAM_FIN frames may carry no user bytes.
 */
static inline int quic_frame_size(struct quic_frame *frame)
{
	if (!frame->bytes && !frame->stream_fin && !frame->dgram)
		return 0;
	return frame->bytes + sizeof(*frame);
}

int quic_frame_build_transport_params_ext(struct sock *sk,
					  struct quic_transport_param *params,
					  u8 *data, u32 *len);
int quic_frame_parse_transport_params_ext(struct sock *sk,
					  struct quic_transport_param *params,
					  u8 *data, u32 len);
int quic_frame_stream_append(struct sock *sk, struct quic_frame *frame,
			     struct quic_msginfo *info, bool pack);
void quic_frame_rx_trim(struct quic_frame *frame, u16 overlap, gfp_t gfp);

struct quic_frame *quic_frame_alloc(u16 size, u8 *data, gfp_t gfp);
struct quic_frame *quic_frame_get(struct quic_frame *frame);
void quic_frame_put(struct quic_frame *frame);

struct quic_frame *quic_frame_create(struct sock *sk, u16 type, void *data,
				     gfp_t gfp);
int quic_frame_process(struct sock *sk, struct quic_frame *frame, gfp_t gfp);
void quic_frame_ack(struct sock *sk, struct quic_frame *frame, gfp_t gfp);

bool quic_frame_retransmittable(u16 type);
bool quic_frame_ack_eliciting(u16 type);
