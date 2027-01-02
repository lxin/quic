/* SPDX-License-Identifier: GPL-2.0-or-later */
/* QUIC kernel implementation
 * (C) Copyright Red Hat Corp. 2023
 *
 * This file is part of the QUIC kernel implementation
 *
 * Written or modified by:
 *    Xin Long <lucien.xin@gmail.com>
 */

#include <crypto/utils.h>

#define QUIC_PATH_MIN_PMTU	1200U
#define QUIC_PATH_MAX_PMTU	65535U
#define QUIC_PATH_MTU_EXPIRES	(10 * 60 * HZ)

#define QUIC_PATH_ENTROPY_LEN	8
/* Path 0 needs an extra slot (slot 1) for connection migration. */
#define QUIC_PATH_SLOTS		(QUIC_MAX_PATHS + 1)

#define QUIC_PMTUD_RAISE_TIMER_FACTOR	30

extern struct workqueue_struct	*quic_wq;

/* Connection Migration State Machine:
 *
 * +--------+      recv non-probing, free old path    +----------+
 * |  NONE  | <-------------------------------------- | SWAPPED  |
 * +--------+                                         +----------+
 *      |   ^ \                                            ^
 *      |    \ \                                           |
 *      |     \ \   new path detected,                     | recv
 *      |      \ \  has another DCID,                      | Path
 *      |       \ \ snd Path Challenge                     | Response
 *      |        \ -------------------------------         |
 *      |         ------------------------------- \        |
 *      | new path detected,            Path     \ \       |
 *      | has no other DCID,            Challenge \ \      |
 *      | request a new DCID            failed     \ \     |
 *      v                                           \ v    |
 * +----------+                                       +----------+
 * | PENDING  | ------------------------------------> | PROBING  |
 * +----------+  recv a new DCID, snd Path Challenge  +----------+
 */
enum {
	QUIC_PATH_ALT_NONE,
	QUIC_PATH_ALT_PENDING, /* Waiting for new dest conn ID for migration */
	QUIC_PATH_ALT_PROBING, /* Validating alternate path (PATH_CHALLENGE) */
	QUIC_PATH_ALT_SWAPPED, /* Alternate path is now active; roles swapped */
};

struct quic_udp_sock {
	struct work_struct work; /* Workqueue to destroy UDP tunnel socket */
	struct hlist_node node;  /* Node in addr-based UDP socket hash table */
	union quic_addr addr; /* Source addr of underlying UDP tunnel socket */
	int bind_ifindex;
	refcount_t refcnt;
	struct sock *sk; /* Underlying UDP tunnel socket */
};

/* ICMP can arrive while the backlog swaps the active and alternate paths. */
struct quic_pmtu_info {
	union quic_addr saddr;
	union quic_addr daddr;
	u32 mtu_info; /* PMTU value from received ICMP, pending apply */
};

struct quic_pmtu_entry {
	struct hlist_nulls_node	node;
	struct rcu_head		rcu;
	struct sock		*sk;
	u32 hash;
	u8 slot;
};

struct quic_path {
	union quic_addr daddr; /* Destination address */
	union quic_addr saddr; /* Source address */
	struct flowi fl;       /* Cached route for this path */
	struct quic_pmtu_entry *pmtu_entry;
	struct dst_entry *dst;
	u32 dst_cookie;
	u32 pmtu;
	unsigned long pmtu_stamp;
	u64 expires; /* Validation or draining deadline in microseconds */
	u64 peer_status_seq;
	u64 status_seq;
	u32 retire_prior_to; /* Destination CID retirement floor */
	u32 ampl_sndlen;
	u32 ampl_rcvlen;
	u8 entropy[QUIC_PATH_ENTROPY_LEN]; /* Entropy for PATH_CHALLENGE */
	u8 probes; /* Number of PATH_CHALLENGE probes sent */
	u8 cid_waits;
	u8 ecn_probes; /* U8_MAX after ECN validation fails */
	u8 ecn_enabled:1;
	u8 blocked:1;
	u8 validated:1;
	u8 used:1;
	u8 abandoned:1;
	u8 peer_backup:1;
	u8 peer_status_seen:1;
	u8 backup:1;

	/* Wrapped UDP socket for receiving QUIC */
	struct quic_udp_sock *udp_sk;
	/* Cached UDP tunnel socket and source addr for RCU access */
	union quic_addr uaddr;
	struct sock *usk;
};

struct quic_multipath {
	struct quic_path path[QUIC_PATH_SLOTS - 2];
	struct quic_pmtu_info mtu[QUIC_PATH_SLOTS - 2];
	struct quic_pnspace *space[QUIC_MAX_PATHS - 1];
	struct quic_cong *cong[QUIC_MAX_PATHS - 1];
	union quic_addr previous[QUIC_MAX_PATHS - 1];
	union quic_addr handshake_addr;
	u64 abandon_error[QUIC_MAX_PATHS];
	u64 frame_order;
	s64 key_update_pn[QUIC_MAX_PATHS]; /* First PN in the new phase */
	u64 key_update_at; /* Earliest next update, U64_MAX until confirmed */
};

struct quic_path_group {
	/* Connection ID validation during handshake (rfc9000#section-7.3) */
	struct quic_conn_id retry_dcid; /* Source CID from Retry packet */
	struct quic_conn_id orig_dcid;  /* Destination CID from first Initial */

	/* Path validation (rfc9000#section-8.2) */
	struct quic_path path[2]; /* Active path (0) and alternate path (1) */
	struct quic_multipath __rcu *mp;

	/* Anti-amplification limit (rfc9000#section-8) */
	u32 ampl_sndlen; /* Bytes sent before address is validated */
	u32 ampl_rcvlen; /* Bytes received to lift amplification limit */

	/* MTU discovery handling */
	struct { /* PLPMTUD probing (rfc8899) */
		s64 number; /* Packet number used for current probe */
		u16 pmtu;   /* Confirmed path MTU */

		u16 probe_size; /* Current probe packet size */
		u16 probe_high; /* Highest failed probe size */
		u8 probe_count; /* Retry count for current probe_size */
		u8 state;       /* Probe state machine (rfc8899#section-5.2) */
	} pl;
	struct quic_pmtu_info mtu[2];
	u32 route_mtu;/* Last route MTU on path 0 */

	u32 plpmtud_interval;   /* Time interval for the PLPMTUD probe timer */
	u32 keepalive_interval; /* Time interval to maintain path liveness */

	seqcount_t path_seq; /* Protects path[0] and retry(_dcid) during swap */
	u8 retry;            /* Retry used in initial packet */

	u8 serv_scid:1; /* Server SCID adopted as DCID from first Initial */
	u8 validated:1; /* Path validated with PATH_RESPONSE */
	u8 blocked:1;   /* Blocked by anti-amplification limit */
	u8 version:1;   /* Version negotiation performed */

	/* Connection Migration (rfc9000#section-9) */
	u8 disable_saddr_alt:1; /* Remote disable_active_migration parameter */
	u8 disable_daddr_alt:1; /* Local disable_active_migration parameter */
	u8 pref_addr:1; /* Preferred address offered (rfc9000#section-18.2) */
	u8 alt_state;   /* Connection migration state (see above) */
	u8 pending_cids;
	u8 pending_abandon;

	u8 multipath_enabled:1; /* RFC 10069 negotiated */
	u8 local_multipath_enabled:1;
	u8 remote_multipath_enabled:1;
	u32 max_path_id;
	u32 local_max_path_id;
	u32 remote_max_path_id;
	u32 remote_initial_max_path_id;
	u64 cid_retry;  /* Deadline for retrying CID allocation */
};

struct quic_path_response {
	u8 data[1 + QUIC_PATH_ENTROPY_LEN];
	u16 received; /* Credit for a probe from a different address */
	union quic_addr saddr;
	union quic_addr daddr;
};

/* Published once and freed by the RCU-delayed socket destructor.
 * Readers hold a socket reference or the RCU read lock.
 */
static inline struct quic_multipath *
quic_multipath(struct quic_path_group *paths)
{
	return rcu_dereference_raw(paths->mp);
}

static inline struct quic_path *quic_slot(struct quic_path_group *paths,
					  u8 slot)
{
	if (slot < 2)
		return &paths->path[slot];
	return &quic_multipath(paths)->path[slot - 2];
}

static inline union quic_addr *quic_path_saddr(struct quic_path_group *paths,
					       u8 path)
{
	return &quic_slot(paths, path)->saddr;
}

static inline void quic_path_seq_begin(struct quic_path_group *paths)
{
	local_bh_disable();
	preempt_disable_nested();
	write_seqcount_begin(&paths->path_seq);
}

static inline void quic_path_seq_end(struct quic_path_group *paths)
{
	write_seqcount_end(&paths->path_seq);
	preempt_enable_nested();
	local_bh_enable();
}

void quic_pmtu_sock_update(struct quic_path_group *paths, u8 slot,
			   struct sock *sk);

static inline void quic_path_set_saddr(struct quic_path_group *paths, u8 path,
				       union quic_addr *addr)
{
	struct quic_path *p = quic_slot(paths, path);

	quic_pmtu_sock_update(paths, path, NULL);
	dst_release(p->dst);
	p->dst = NULL;
	p->pmtu = 0;
	quic_path_seq_begin(paths);
	memcpy(&p->saddr, addr, sizeof(*addr));
	quic_path_seq_end(paths);
}

static inline union quic_addr *quic_path_daddr(struct quic_path_group *paths,
					       u8 path)
{
	return &quic_slot(paths, path)->daddr;
}

static inline void quic_path_set_daddr(struct quic_path_group *paths, u8 path,
				       union quic_addr *addr)
{
	struct quic_path *p = quic_slot(paths, path);

	quic_pmtu_sock_update(paths, path, NULL);
	dst_release(p->dst);
	p->dst = NULL;
	p->pmtu = 0;
	quic_path_seq_begin(paths);
	memcpy(&p->daddr, addr, sizeof(*addr));
	quic_path_seq_end(paths);
}

static inline union quic_addr *quic_path_uaddr(struct quic_path_group *paths,
					       u8 path)
{
	return &quic_slot(paths, path)->uaddr;
}

static inline struct sock *quic_path_usock(struct quic_path_group *paths,
					   u8 path)
{
	return quic_slot(paths, path)->usk;
}

static inline bool quic_path_validate(struct quic_path *path, const u8 *entropy)
{
	if (!path->expires || path->abandoned ||
	    crypto_memneq(path->entropy, entropy, QUIC_PATH_ENTROPY_LEN))
		return false;

	path->expires = 0;
	path->probes = 0;
	path->validated = 1;
	path->blocked = 0;
	return true;
}

static inline bool quic_path_alt_state(struct quic_path_group *paths, u8 state)
{
	return paths->alt_state == state;
}

static inline void quic_path_set_alt_state(struct quic_path_group *paths,
					   u8 state)
{
	paths->alt_state = state;
}

/* Returns the destination Connection ID (DCID) used for identifying the
 * connection.  Per rfc9000#section-7.3, handshake packets are considered part
 * of the same connection if their DCID matches the one returned here.
 */
static inline struct quic_conn_id *
quic_path_orig_dcid(struct quic_path_group *paths)
{
	return paths->retry ? &paths->retry_dcid : &paths->orig_dcid;
}

int quic_packet_rcv(struct sock *sk, struct sk_buff *skb, bool icmp);
void quic_path_init(struct quic_path_group *paths);

bool quic_path_detect_alt(struct quic_path_group *paths, union quic_addr *sa,
			  union quic_addr *da, struct sock *sk, bool late);
void quic_path_share_usock(struct quic_path_group *npaths,
			   struct quic_path_group *paths);

int quic_path_bind(struct sock *sk, struct quic_path_group *paths, u8 path);
void quic_path_unbind(struct sock *sk, struct quic_path_group *paths, u8 path);
void quic_path_swap(struct quic_path_group *paths);

u32 quic_path_pl_recv(struct quic_path_group *paths, bool *raise_timer,
		      bool *complete);
u32 quic_path_pl_toobig(struct quic_path_group *paths, u32 pmtu,
			bool *reset_timer);
u32 quic_path_pl_send(struct quic_path_group *paths, s64 number);

void quic_path_get_param(struct quic_path_group *paths,
			 struct quic_transport_param *p);
int quic_path_set_param(struct quic_path_group *paths,
			struct quic_transport_param *p);
bool quic_path_pl_confirm(struct quic_path_group *paths,
			  s64 largest, s64 smallest);
void quic_path_pl_reset(struct quic_path_group *paths);

static inline struct quic_pmtu_info *
quic_path_mtu_info(struct quic_path_group *paths, u8 slot)
{
	if (slot < 2)
		return &paths->mtu[slot];
	return &quic_multipath(paths)->mtu[slot - 2];
}

static inline void quic_path_save_mtu(struct quic_path_group *paths, u8 slot,
				      union quic_addr *sa, union quic_addr *da,
				      u32 info)
{
	struct quic_pmtu_info *mtu = quic_path_mtu_info(paths, slot);
	struct quic_pmtu_info *cur;
	u8 i;

	/* Migration can move the same tuple between slots 0 and 1. */
	for (i = 0; i < (slot < 2 ? 2 : 1); i++) {
		cur = i ? &paths->mtu[!slot] : mtu;
		if (cur->mtu_info && !memcmp(&cur->saddr, sa, sizeof(*sa)) &&
		    !memcmp(&cur->daddr, da, sizeof(*da))) {
			cur->mtu_info = min(cur->mtu_info, info);
			return;
		}
		if (!cur->mtu_info && mtu->mtu_info)
			mtu = cur;
	}
	mtu->saddr = *sa;
	mtu->daddr = *da;
	mtu->mtu_info = info;
}
