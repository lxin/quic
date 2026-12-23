// SPDX-License-Identifier: GPL-2.0-or-later
/* MPQUIC: Multipath for QUIC (RFC 10069). */

#include "socket.h"

/* Path 0 uses the socket's original application packet number space. */
static struct quic_pnspace *
quic_mp_init_path(struct sock *sk, u8 path_id, gfp_t gfp)
{
	struct quic_multipath *mp = quic_multipath(quic_paths(sk));
	struct quic_cong *base = quic_cong(sk, 0);
	struct quic_pnspace *space;
	struct quic_cong *cong;

	space = quic_pnspace(sk, QUIC_CRYPTO_APP, path_id);
	if (!path_id || space)
		return space;

	space = kzalloc_obj(*space, gfp);
	if (!space)
		return ERR_PTR(-ENOMEM);
	if (quic_pnspace_init(space, gfp)) {
		kfree(space);
		return ERR_PTR(-ENOMEM);
	}
	space->path_id = path_id;
	mp->space[path_id - 1] = space;

	cong = kzalloc_obj(*cong, gfp);
	if (!cong) {
		quic_pnspace_free(space);
		kfree(space);
		mp->space[path_id - 1] = NULL;
		return ERR_PTR(-ENOMEM);
	}
	quic_cong_init(cong);
	quic_cong_set_algo(cong, base->algo);
	quic_cong_set_srtt(cong, base->initial_srtt);
	cong->max_ack_delay = base->max_ack_delay;
	quic_cong_set_mss(cong, quic_packet(sk)->mss);
	mp->cong[path_id - 1] = cong;
	quic_outq_sync_window(sk);
	return space;
}

struct quic_pnspace *quic_mp_recv_path(struct sock *sk, struct quic_skb_cb *cb,
				       gfp_t gfp)
{
	struct quic_path_group *paths = quic_paths(sk);
	u8 path_id = quic_path_id(cb->path);
	struct quic_pnspace *space;

	/* Actual traffic requires a common path ID (RFC 10069, 3). */
	if (path_id && !quic_mp_allowed(paths, path_id)) {
		cb->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
		return ERR_PTR(-EINVAL);
	}
	if (path_id && quic_path(paths, path_id)->abandoned &&
	    !quic_path(paths, path_id)->expires)
		return ERR_PTR(-EINVAL);
	space = quic_mp_init_path(sk, path_id, gfp);
	if (IS_ERR(space))
		cb->errcode = QUIC_TRANSPORT_ERROR_INTERNAL;
	return space;
}

int quic_mp_parse_cid_path(struct quic_frame *frame, u8 **p, u32 *len,
			   u8 *path_id, u32 limit)
{
	u64 id;

	if (!quic_get_var(p, len, &id))
		return -EBADMSG;
	if (id > limit) {
		frame->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
		return -EINVAL;
	}
	*path_id = id;
	return 0;
}

static bool quic_mp_has_conn_ids(struct sock *sk, u8 path_id)
{
	return quic_conn_id_active(quic_source(sk), path_id) &&
	       quic_conn_id_active(quic_dest(sk), path_id);
}

int quic_mp_prepare_path(struct sock *sk, u8 path_id)
{
	struct quic_path_group *paths = quic_paths(sk);

	if (path_id && !quic_mp_allowed(paths, path_id))
		return -EAGAIN;
	if (quic_path(paths, path_id)->abandoned)
		return -EHOSTUNREACH;
	if (path_id && !quic_mp_has_conn_ids(sk, path_id))
		return -EAGAIN;
	return PTR_ERR_OR_ZERO(quic_mp_init_path(sk, path_id, GFP_ATOMIC));
}

void quic_mp_free(struct sock *sk)
{
	struct quic_multipath *mp = quic_multipath(quic_paths(sk));
	struct quic_pnspace *space;
	u8 i;

	if (!mp)
		return;
	for (i = 0; i < ARRAY_SIZE(mp->space); i++) {
		kfree(mp->cong[i]);
		space = mp->space[i];
		if (!space)
			continue;
		quic_pnspace_free(space);
		kfree(space);
	}
}

/* RFC 10069, 2.5: all paths share a key phase. */
u64 quic_mp_key_update_delay(struct sock *sk)
{
	struct quic_path_group *paths = quic_paths(sk);
	u32 pto = 0;
	u8 id;

	quic_for_each_path(paths, id, 0) {
		if (!quic_pnspace(sk, QUIC_CRYPTO_APP, id) ||
		    quic_path(paths, id)->abandoned)
			continue;
		pto = max(pto, quic_cong(sk, id)->pto);
	}
	return 3ULL * ((u64)pto + quic_outq(sk)->max_ack_delay);
}

void quic_mp_key_update_start(struct sock *sk)
{
	struct quic_path_group *paths = quic_paths(sk);
	struct quic_crypto *crypto;
	struct quic_pnspace *space;
	struct quic_multipath *mp;
	u8 id;

	if (!paths->multipath_enabled)
		return;

	mp = quic_multipath(paths);
	/* Record the first new-phase PN separately for each path. */
	quic_for_each_path(paths, id, 0) {
		space = quic_pnspace(sk, QUIC_CRYPTO_APP, id);
		mp->key_update_pn[id] = space ? space->next_pn : 0;
	}
	mp->key_update_at = U64_MAX;
	crypto = quic_crypto(sk, QUIC_CRYPTO_APP);
	crypto->key_update_time = quic_mp_key_update_delay(sk);
}

bool quic_mp_key_update_ready(struct sock *sk)
{
	struct quic_path_group *paths = quic_paths(sk);
	struct quic_crypto *crypto;
	struct quic_multipath *mp;

	if (!paths->multipath_enabled)
		return true;

	mp = quic_multipath(paths);
	if (!mp->key_update_at)
		return true;
	if (quic_ktime_get_us() < mp->key_update_at)
		return false;
	/* The confirming ACK may have been the last packet received. */
	crypto = quic_crypto(sk, QUIC_CRYPTO_APP);
	crypto->key_pending = 0;
	crypto->key_update_send_time = 0;
	return true;
}

bool quic_mp_ampl_blocked(struct quic_path_group *paths, u8 slot, u32 len)
{
	struct quic_path *path = quic_slot(paths, slot);

	if (quic_mp_ampl_allowed(path, len))
		return false;
	path->blocked = 1;
	return true;
}

u64 quic_mp_probe_timeout(struct sock *sk)
{
	struct quic_path_group *paths = quic_paths(sk);
	u64 now, deadline, expires = 0;
	u8 i;

	if (quic_path_alt_state(paths, QUIC_PATH_ALT_PROBING))
		expires = min_not_zero(expires, paths->path[1].expires);
	quic_for_each_path(paths, i, 1) {
		deadline = quic_path(paths, i)->expires;
		if (deadline && (!expires || deadline < expires))
			expires = deadline;
	}
	if (!expires)
		return 0;
	now = quic_ktime_get_us();
	return expires > now ? expires - now : 1;
}

/* Both endpoints must verify reachability before sending on a new path. */
static int quic_mp_probe_path(struct sock *sk, u8 slot, bool cork, gfp_t gfp)
{
	struct quic_path *path = quic_slot(quic_paths(sk), slot);
	int err;

	err = quic_path_probe(sk, slot, cork, gfp);
	if (err && !quic_is_serv(sk))
		return err;

	path->used = 1;
	path->probes = !err;
	path->expires = quic_path_probe_deadline(sk);
	quic_timer_reset_path(sk);
	return 0;
}

void quic_mp_recv_challenge(struct sock *sk, u8 slot, gfp_t gfp)
{
	struct quic_path *path = quic_slot(quic_paths(sk), slot);

	/* Failure to queue a reverse probe must not suppress PATH_RESPONSE. */
	if (quic_is_serv(sk) && !path->used && !path->abandoned)
		quic_mp_probe_path(sk, slot, true, gfp);
}

void quic_mp_recv_response(struct sock *sk, u8 slot, const u8 *entropy)
{
	struct quic_path_group *paths = quic_paths(sk);
	struct quic_path *path = quic_slot(paths, slot);

	if (path->used && quic_path_validate(path, entropy))
		quic_multipath(paths)->previous[slot - 2].v4.sin_port = 0;
}

void quic_mp_update_addrs(struct sock *sk, struct sk_buff *skb)
{
	struct quic_path_group *paths = quic_paths(sk);
	struct quic_packet *packet = quic_packet(sk);
	struct quic_skb_cb *cb = QUIC_SKB_CB(skb);
	struct quic_path *path;

	path = quic_slot(paths, cb->path);
	if (!path->saddr.v4.sin_port)
		quic_path_set_saddr(paths, cb->path, &packet->daddr);
	if (!path->daddr.v4.sin_port)
		quic_path_set_daddr(paths, cb->path, &packet->saddr);
	if (quic_is_serv(sk) && !path->validated &&
	    quic_cmp_sk_addr(sk, &path->daddr, &packet->saddr)) {
		path->ampl_rcvlen += skb->len;
		if (path->blocked) {
			path->blocked = 0;
			quic_outq_update_loss_timer(sk);
		}
	}
}

static bool quic_mp_usable(struct sock *sk, u8 path_id)
{
	struct quic_path *path = quic_path(quic_paths(sk), path_id);

	if (path->abandoned || !quic_mp_has_conn_ids(sk, path_id))
		return false;
	return !path_id || (path->used && path->validated);
}

u8 quic_mp_ack_path(struct sock *sk, u8 preferred_slot)
{
	u8 path_id = quic_path_id(preferred_slot);
	u8 i;

	if (!quic_path(quic_paths(sk), path_id)->abandoned &&
	    (!path_id || quic_mp_has_conn_ids(sk, path_id)))
		return preferred_slot;
	quic_for_each_path(quic_paths(sk), i, 0) {
		if (i == path_id)
			continue;
		if (quic_mp_usable(sk, i))
			return quic_slot_id(i);
	}
	return preferred_slot;
}

static int quic_mp_request_cid(struct sock *sk, u8 path_id, gfp_t gfp)
{
	struct quic_pathinfo info = { .path_id = path_id };
	struct quic_outqueue *outq = quic_outq(sk);
	struct quic_frame *frame;

	list_for_each_entry(frame, &outq->control_list, list)
		if (frame->type == QUIC_FRAME_PATH_CIDS_BLOCKED &&
		    quic_frame_path_id(frame) == path_id)
			return 0;
	list_for_each_entry(frame, &outq->transmitted_list, list)
		if (frame->type == QUIC_FRAME_PATH_CIDS_BLOCKED &&
		    quic_frame_path_id(frame) == path_id)
			return 0;

	info.value = quic_conn_id_next_number(quic_dest(sk), path_id);
	return quic_outq_transmit_frame(sk, QUIC_FRAME_PATH_CIDS_BLOCKED,
					&info, 0, false, gfp);
}

static void quic_mp_retire_path(struct sock *sk, u8 path_id)
{
	struct quic_path_group *paths = quic_paths(sk);
	u8 slot = quic_slot_id(path_id);
	struct quic_path *path;

	path = quic_slot(paths, slot);
	path->abandoned = 1;
	if (!path_id) {
		quic_timer_stop(sk, QUIC_TIMER_PMTU);
		quic_path_unbind(sk, paths, 1);
	} else {
		/* Drain reordered packets for three PTOs (RFC 10069, 3.4). */
		path->expires = quic_ktime_get_us() +
				3ULL * quic_cong(sk, path_id)->pto;
	}
	if (!quic_is_closed(sk))
		quic_outq_path_reroute(sk, slot);
	quic_conn_id_abandon(quic_dest(sk), path_id);
	quic_outq_sync_window(sk);
	if (quic_is_established(sk)) {
		quic_outq_update_loss_timer(sk);
		quic_timer_reset_path(sk);
	}
}

/* Reply on another path if the peer sent PATH_ABANDON on the path
 * being abandoned. Prefer path 0 unless it is the one being retired.
 */
static int quic_mp_reply_slot(struct sock *sk, u8 path_id, u8 slot)
{
	struct quic_path_group *paths = quic_paths(sk);
	u8 i;

	if (quic_path_id(slot) != path_id &&
	    quic_mp_usable(sk, quic_path_id(slot)))
		return slot;

	quic_for_each_path(paths, i, 0)
		if (i != path_id && quic_mp_usable(sk, i))
			return quic_slot_id(i);
	return -EHOSTUNREACH;
}

static int quic_mp_abandon_path(struct sock *sk, u8 path_id, u64 error,
				gfp_t gfp)
{
	struct quic_pathinfo info = { .path_id = path_id, .value = error };
	int slot, err;

	if (quic_path(quic_paths(sk), path_id)->abandoned)
		return -EALREADY;
	slot = quic_mp_reply_slot(sk, path_id, 0);
	if (slot < 0)
		return -EINVAL;

	err = quic_outq_transmit_frame(sk, QUIC_FRAME_PATH_ABANDON, &info, slot,
				       true, gfp);
	if (err)
		return err;
	quic_mp_retire_path(sk, path_id);
	quic_outq_transmit(sk, gfp);
	return 0;
}

bool quic_mp_retransmit_probe(struct sock *sk, gfp_t gfp)
{
	struct quic_path_group *paths = quic_paths(sk);
	u64 now = quic_ktime_get_us();
	struct quic_path *path;
	bool pending = false;
	int err;
	u8 i;

	quic_for_each_path(paths, i, 1) {
		u8 slot = quic_slot_id(i);
		union quic_addr *old;

		path = quic_path(paths, i);
		if (!path->expires || path->expires > now)
			continue;
		if (path->abandoned) {
			path->expires = 0;
			quic_conn_id_abandon(quic_source(sk), i);
			quic_path_unbind(sk, paths, slot);
			continue;
		}

		/* The amplification limit can stall a queued probe. */
		old = &quic_multipath(paths)->previous[i - 1];
		if (old->v4.sin_port &&
		    (path->blocked || path->probes >= QUIC_MAX_PATH_PROBES)) {
			u16 type = QUIC_FRAME_PATH_CHALLENGE;
			struct quic_frame *probe;

			probe = quic_outq_control_find(sk, type, slot);
			if (probe) {
				list_del_init(&probe->list);
				quic_frame_put(probe);
			}
			quic_path_set_daddr(paths, slot, old);
			old->v4.sin_port = 0;
			path->validated = 1;
			path->blocked = 0;
			path->expires = 0;
			quic_outq_transmit(sk, gfp);
			continue;
		}

		/* Retry allocation failures without consuming a probe. */
		path->expires = quic_path_probe_deadline(sk);
		pending = true;
		/* A peer's PATH_CHALLENGE may precede its first CID. Keep
		 * PATH_RESPONSE on this path and signal the blockage once.
		 */
		if (!quic_conn_id_active(quic_dest(sk), i)) {
			u64 error = QUIC_NO_CID_AVAILABLE_FOR_PATH;

			if (path->cid_waits >= QUIC_MAX_PATH_PROBES) {
				err = quic_mp_abandon_path(sk, i, error, gfp);
				if (err == -EINVAL)
					goto no_viable;
			} else if (path->cid_waits ||
				   !quic_mp_request_cid(sk, i, gfp))
				path->cid_waits++;
			continue;
		}
		path->cid_waits = 0;
		if (path->probes >= QUIC_MAX_PATH_PROBES) {
			u64 error = QUIC_PATH_UNSTABLE_OR_POOR;

			err = quic_mp_abandon_path(sk, i, error, gfp);
			if (err == -EINVAL)
				goto no_viable;
			continue;
		}
		if (quic_outq_control_find(sk, QUIC_FRAME_PATH_CHALLENGE,
					   slot)) {
			quic_outq_transmit(sk, gfp);
			continue;
		}
		if (!quic_path_probe(sk, slot, false, gfp))
			path->probes++;
	}
	return pending;
no_viable:
	quic_outq_transmit_close(sk, 0, QUIC_TRANSPORT_ERROR_NO_VIABLE_PATH,
				 gfp);
	quic_mp_retire_path(sk, i);
	path->expires = 0;
	return pending;
}

/* Keep the last validated address until the new one passes validation. */
void quic_mp_rebind(struct sock *sk, struct sk_buff *skb, gfp_t gfp)
{
	struct quic_path_group *paths = quic_paths(sk);
	struct quic_packet *packet = quic_packet(sk);
	u8 slot = QUIC_SKB_CB(skb)->path;
	struct quic_path *path;

	path = quic_slot(paths, slot);
	if (!path->validated || path->abandoned ||
	    quic_cmp_sk_addr(sk, &path->daddr, &packet->saddr) ||
	    !quic_cmp_sk_addr(sk, &path->saddr, &packet->daddr))
		return;

	quic_multipath(paths)->previous[slot - 2] = path->daddr;
	quic_path_set_daddr(paths, slot, &packet->saddr);
	path->validated = 0;
	path->ampl_sndlen = 0;
	path->ampl_rcvlen = skb->len;
	quic_outq_reset_ecn(sk, quic_path_id(slot), false);
	quic_mp_probe_path(sk, slot, true, gfp);
}
