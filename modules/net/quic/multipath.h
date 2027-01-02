/* SPDX-License-Identifier: GPL-2.0-or-later */
/* MPQUIC: Multipath for QUIC (RFC 10069). */

#define QUIC_MAX_PATH_PROBES		8

/* PATH_ABANDON error codes (RFC 10069, Section 4.2.1). */
#define QUIC_APPLICATION_ABANDON_PATH	0x3e
#define QUIC_PATH_UNSTABLE_OR_POOR	0x3e76
#define QUIC_NO_CID_AVAILABLE_FOR_PATH	0x3e77

#define quic_for_each_path(__paths, __id, __start)	\
	for (__id = __start; __id <= (__paths)->max_path_id; __id++)

struct quic_path_group;
struct quic_frame;

static inline void quic_mp_cid_sent(struct quic_conn_id_set *ids, u8 path_id,
				    struct sk_buff *skb)
{
	struct quic_skb_cb *cb = QUIC_SKB_CB(skb);
	u32 off = sizeof(struct quichdr);
	struct quic_common_conn_id *cid;

	if (!path_id || cb->level || !ids->path_active)
		return;

	/* Asynchronous encryption may complete after DCID retirement. */
	cid = ids->path_active[path_id];
	if (cid && !cid->used && cb->number_offset == off + cid->id.len &&
	    !memcmp(skb->data + off, cid->id.data, cid->id.len))
		cid->used = true;
}

/* The local limit caps the negotiated path ID before it is used as an
 * array index. Check wire values before narrowing them to u32.
 */
static inline bool quic_mp_allowed(const struct quic_path_group *paths,
				   u64 path_id)
{
	return paths->multipath_enabled && path_id <= paths->max_path_id;
}

static inline struct quic_path *quic_path(struct quic_path_group *paths,
					  u8 path_id)
{
	return quic_slot(paths, quic_slot_id(path_id));
}

struct quic_pnspace *quic_mp_recv_path(struct sock *sk, struct quic_skb_cb *cb,
				       gfp_t gfp);

int quic_mp_parse_cid_path(struct quic_frame *frame, u8 **p, u32 *len,
			   u8 *path_id, u32 limit);

int quic_mp_prepare_path(struct sock *sk, u8 path_id);
void quic_mp_free(struct sock *sk);

/* Path-local packet numbers cannot order a shared application queue. */
static inline s64 quic_mp_frame_order(struct quic_path_group *paths, u8 level,
				      s64 pn)
{
	if (level || !paths->multipath_enabled)
		return pn;
	return quic_multipath(paths)->frame_order++;
}

static inline bool quic_mp_cid_allowed(struct sock *sk, u8 id)
{
	struct quic_path_group *paths = quic_paths(sk);

	return (!id || quic_mp_allowed(paths, id)) &&
	       !quic_path(paths, id)->abandoned;
}

u64 quic_mp_key_update_delay(struct sock *sk);
void quic_mp_key_update_start(struct sock *sk);
bool quic_mp_key_update_ready(struct sock *sk);

static inline void quic_mp_key_update_ack(struct sock *sk,
					  struct quic_frame *frame,
					  u8 id, s64 largest)
{
	struct quic_multipath *mp = quic_multipath(quic_paths(sk));
	struct quic_skb_cb *cb = QUIC_SKB_CB(frame->skb);

	if (mp->key_update_at != U64_MAX || largest < mp->key_update_pn[id] ||
	    cb->key_phase != quic_crypto(sk, QUIC_CRYPTO_APP)->key_phase)
		return;

	/* Start the wait once, on the first ACK of the new phase. */
	mp->key_update_at = quic_ktime_get_us() + quic_mp_key_update_delay(sk);
}

static inline bool quic_mp_ampl_allowed(struct quic_path *path, u32 len)
{
	return path->validated ||
	       (u64)path->ampl_sndlen + len <= (u64)path->ampl_rcvlen * 3;
}

static inline bool quic_mp_response_alt(struct sock *sk,
					struct quic_frame *frame)
{
	struct quic_path *path = quic_slot(quic_paths(sk), frame->path);
	struct quic_path_response *response = (void *)frame->data;

	return !quic_cmp_sk_addr(sk, &path->daddr, &response->daddr) ||
	       !quic_cmp_sk_addr(sk, &path->saddr, &response->saddr);
}

static inline bool quic_mp_pad_path(struct sock *sk, struct quic_frame *frame)
{
	struct quic_path *path;

	if (frame->type != QUIC_FRAME_PATH_RESPONSE || frame->path <= 1 ||
	    !quic_is_serv(sk))
		return quic_frame_path_validating(frame->type);

	if (quic_mp_response_alt(sk, frame)) {
		struct quic_path_response *response = (void *)frame->data;

		return response->received * 3 >= QUIC_MIN_UDP_PAYLOAD;
	}
	path = quic_slot(quic_paths(sk), frame->path);
	return quic_mp_ampl_allowed(path, QUIC_MIN_UDP_PAYLOAD);
}

bool quic_mp_ampl_blocked(struct quic_path_group *paths, u8 slot, u32 len);

u8 quic_mp_ack_path(struct sock *sk, u8 preferred_slot);
u64 quic_mp_probe_timeout(struct sock *sk);
void quic_mp_update_addrs(struct sock *sk, struct sk_buff *skb);
void quic_mp_recv_challenge(struct sock *sk, u8 slot, gfp_t gfp);
void quic_mp_recv_response(struct sock *sk, u8 slot, const u8 *entropy);
bool quic_mp_retransmit_probe(struct sock *sk, gfp_t gfp);

void quic_mp_rebind(struct sock *sk, struct sk_buff *skb, gfp_t gfp);

extern const struct quic_frame_ops quic_frame_mp_ops;

int quic_mp_select_path(struct sock *sk, struct quic_stream_info *info);
int quic_mp_set_path(struct sock *sk, struct quic_path_info *info, u32 len);
int quic_mp_get_path(struct sock *sk, u32 len, sockptr_t optval,
		     sockptr_t optlen);

int quic_mp_init_conn_ids(struct sock *sk, gfp_t gfp);
