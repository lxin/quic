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
	u64 now, deadline, expires = paths->cid_retry;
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
	paths->pending_cids &= ~BIT(path_id);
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

static void quic_mp_retry_control(struct sock *sk)
{
	struct quic_path_group *paths = quic_paths(sk);

	if (!paths->cid_retry) {
		paths->cid_retry = quic_path_probe_deadline(sk);
		quic_timer_reset_path(sk);
	}
}

static void quic_mp_reply_abandon(struct sock *sk, u8 id, u64 error,
				  u8 slot, gfp_t gfp)
{
	struct quic_pathinfo info = { .path_id = id, .value = error };
	struct quic_path_group *paths = quic_paths(sk);
	int reply = quic_mp_reply_slot(sk, id, slot);

	if (reply < 0) {
		quic_outq_transmit_close(sk, 0,
					 QUIC_TRANSPORT_ERROR_NO_VIABLE_PATH,
					 gfp);
	} else if (quic_outq_transmit_frame(sk, QUIC_FRAME_PATH_ABANDON,
					    &info, reply, true, gfp)) {
		quic_multipath(paths)->abandon_error[id] = error;
		paths->pending_abandon |= BIT(id);
		quic_mp_retry_control(sk);
	}
}

static void quic_mp_supply_cids(struct sock *sk, u8 id, gfp_t gfp)
{
	struct quic_path_group *paths = quic_paths(sk);

	if (id > paths->max_path_id || quic_path(paths, id)->abandoned)
		return;
	if (!quic_outq_transmit_new_conn_id(sk, 0, 0, id, true, gfp)) {
		paths->pending_cids &= ~BIT(id);
		return;
	}
	paths->pending_cids |= BIT(id);
	quic_mp_retry_control(sk);
}

bool quic_mp_retransmit_probe(struct sock *sk, gfp_t gfp)
{
	struct quic_path_group *paths = quic_paths(sk);
	u64 now = quic_ktime_get_us();
	struct quic_path *path;
	bool pending = false;
	int err;
	u8 i;

	if (paths->cid_retry && now >= paths->cid_retry) {
		struct quic_multipath *mp = quic_multipath(paths);
		u8 replies = paths->pending_abandon;

		paths->cid_retry = 0;
		paths->pending_abandon = 0;
		while (replies) {
			i = __ffs(replies);
			replies &= ~BIT(i);
			quic_mp_reply_abandon(sk, i, mp->abandon_error[i],
					      0, gfp);
			if (quic_is_closed(sk))
				return false;
		}
		quic_for_each_path(paths, i, 0)
			if (paths->pending_cids & BIT(i))
				quic_mp_supply_cids(sk, i, gfp);
		quic_outq_transmit(sk, gfp);
	}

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

static void quic_mp_recv_abandon(struct sock *sk, u8 path_id, u64 error,
				 u8 slot, gfp_t gfp)
{
	if (quic_path(quic_paths(sk), path_id)->abandoned)
		return;

	quic_mp_reply_abandon(sk, path_id, error, slot, gfp);
	quic_mp_retire_path(sk, path_id);
}

static void quic_mp_recv_status(struct sock *sk, u8 path_id, u64 seq,
				bool backup)
{
	struct quic_path *path = quic_path(quic_paths(sk), path_id);

	if (path->abandoned ||
	    (path->peer_status_seen && seq <= path->peer_status_seq))
		return;

	path->peer_status_seq = seq;
	path->peer_status_seen = 1;
	path->peer_backup = backup;
}

static int quic_mp_update_max_path_id(struct sock *sk, u64 limit, gfp_t gfp)
{
	struct quic_path_group *paths = quic_paths(sk);
	u32 max_path_id = paths->max_path_id;
	u8 i;

	if (limit > U32_MAX || limit < paths->remote_initial_max_path_id)
		return -EINVAL;
	if (limit > paths->remote_max_path_id) {
		paths->remote_max_path_id = limit;
		paths->max_path_id = min(paths->local_max_path_id,
					 paths->remote_max_path_id);
	}
	for (i = max_path_id + 1; i <= paths->max_path_id; i++)
		quic_mp_supply_cids(sk, i, gfp);
	return 0;
}

static int quic_mp_process_frame(struct sock *sk, u16 type, u8 slot, u64 first,
				 u64 second, gfp_t gfp)
{
	struct quic_path_group *paths = quic_paths(sk);

	if (type == QUIC_FRAME_MAX_PATH_ID)
		return quic_mp_update_max_path_id(sk, first, gfp);

	/* Check our advertised limit as MAX_PATH_ID may arrive later. */
	if (first > paths->local_max_path_id)
		return -EINVAL;

	switch (type) {
	case QUIC_FRAME_PATHS_BLOCKED:
		break;
	case QUIC_FRAME_PATH_CIDS_BLOCKED:
		if (quic_path(paths, first)->abandoned)
			break;
		if (second > quic_conn_id_next_number(quic_source(sk), first))
			return -EINVAL;
		quic_mp_supply_cids(sk, first, gfp);
		break;
	case QUIC_FRAME_PATH_STATUS_BACKUP:
	case QUIC_FRAME_PATH_STATUS_AVAILABLE:
		quic_mp_recv_status(sk, first, second,
				    type == QUIC_FRAME_PATH_STATUS_BACKUP);
		break;
	case QUIC_FRAME_PATH_ABANDON:
		/* RFC 10069, 3.4 permits abandoning an unused ID. */
		quic_mp_recv_abandon(sk, first, second, slot, gfp);
		break;
	default:
		return -EINVAL;
	}
	return 0;
}

/* Encode and parse the integer-only RFC 10069 path control frames. */
static bool quic_frame_mp_pair(u16 type)
{
	return type == QUIC_FRAME_PATH_ABANDON ||
	       type == QUIC_FRAME_PATH_STATUS_BACKUP ||
	       type == QUIC_FRAME_PATH_STATUS_AVAILABLE ||
	       type == QUIC_FRAME_PATH_CIDS_BLOCKED;
}

static struct quic_frame *quic_frame_mp_create(struct sock *sk, void *data,
					       u16 type, gfp_t gfp)
{
	struct quic_pathinfo *info = data;
	u8 buf[QUIC_FRAME_BUF_SMALL], *p;
	struct quic_frame *frame;

	if (!info)
		return ERR_PTR(-EINVAL);
	p = quic_put_var(buf, type);
	if (quic_frame_mp_pair(type))
		p = quic_put_var(p, info->path_id);
	p = quic_put_var(p, info->value);
	frame = quic_frame_alloc(p - buf, NULL, gfp);
	if (!frame)
		return ERR_PTR(-ENOMEM);
	quic_put_data(frame->data, buf, p - buf);
	return frame;
}

static int quic_frame_mp_process(struct sock *sk, struct quic_frame *frame,
				 u16 type, gfp_t gfp)
{
	u64 first, second = 0;
	u32 len = frame->len;
	u8 *p = frame->data;

	if (!quic_get_var(&p, &len, &first) ||
	    (quic_frame_mp_pair(type) && !quic_get_var(&p, &len, &second)))
		return -EBADMSG;
	if (quic_mp_process_frame(sk, type, frame->path, first, second, gfp)) {
		frame->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
		return -EINVAL;
	}
	if (quic_is_closed(sk))
		return frame->len;
	return frame->len - len;
}

static void quic_frame_mp_ack(struct sock *sk, struct quic_frame *frame,
			      gfp_t gfp)
{
}

const struct quic_frame_ops quic_frame_mp_ops = {
	.frame_create	= quic_frame_mp_create,
	.frame_process	= quic_frame_mp_process,
	.frame_ack	= quic_frame_mp_ack,
	/* Retransmittable, 1-RTT only. */
	.frame_attr	= BIT(QUIC_CRYPTO_MAX) | BIT(QUIC_CRYPTO_APP),
};

int quic_mp_select_path(struct sock *sk, struct quic_stream_info *info)
{
	struct quic_path_group *paths = quic_paths(sk);
	struct quic_path *path;

	if (!(info->stream_flags & MSG_QUIC_STREAM_PATH))
		info->path_id = quic_path_id(quic_mp_ack_path(sk, 0));
	if (!info->path_id)
		return paths->path[0].abandoned ? -ENETUNREACH : 0;
	if (!quic_is_established(sk) || !quic_mp_allowed(paths, info->path_id))
		return -EINVAL;

	path = quic_path(paths, info->path_id);
	if (!path->used || path->abandoned)
		return -EINVAL;
	return path->validated ? 0 : -EAGAIN;
}

static void quic_mp_uninit_path(struct sock *sk, u8 path_id)
{
	struct quic_multipath *mp = quic_multipath(quic_paths(sk));
	struct quic_pnspace *space = mp->space[path_id - 1];

	if (space) {
		quic_pnspace_free(space);
		kfree(space);
	}
	mp->space[path_id - 1] = NULL;
	kfree(mp->cong[path_id - 1]);
	mp->cong[path_id - 1] = NULL;
	quic_outq_sync_window(sk);
}

static int quic_mp_open_path(struct sock *sk, struct quic_path_info *info)
{
	struct quic_path_group *paths = quic_paths(sk);
	u8 slot = quic_slot_id(info->path_id);
	struct quic_path *path, *other;
	union quic_addr local, remote;
	u8 path_id = info->path_id;
	bool new_state;
	int err;
	u8 i;

	path = quic_slot(paths, slot);
	if (quic_is_serv(sk) || !path_id || path->used || path->abandoned)
		return -EINVAL;
	if (!quic_is_confirmed(sk))
		return -EAGAIN;

	if (!quic_mp_has_conn_ids(sk, path_id)) {
		quic_mp_request_cid(sk, path_id, GFP_KERNEL);
		return -EAGAIN;
	}

	err = quic_get_user_addr(sk, &local,
				 (struct sockaddr *)&info->local_addr,
				 sizeof(info->local_addr), true, false);
	if (err)
		return err;
	err = quic_get_user_addr(sk, &remote,
				 (struct sockaddr *)&info->remote_addr,
				 sizeof(info->remote_addr), false, false);
	if (err)
		return err;
	if (!remote.v4.sin_port || local.sa.sa_family != remote.sa.sa_family)
		return -EINVAL;
	quic_for_each_path(paths, i, 0) {
		other = quic_path(paths, i);
		if (other->udp_sk &&
		    quic_cmp_sk_addr(sk, &other->saddr, &local) &&
		    quic_cmp_sk_addr(sk, &other->daddr, &remote))
			return -EINVAL;
	}
	other = quic_slot(paths, 1);
	if (other->udp_sk && quic_cmp_sk_addr(sk, &other->saddr, &local) &&
	    quic_cmp_sk_addr(sk, &other->daddr, &remote))
		return -EINVAL;
	/* RFC 10069, 2.2 forbids new paths to the peer's handshake address. */
	if (paths->disable_saddr_alt) {
		union quic_addr *addr = &quic_multipath(paths)->handshake_addr;

		if (!addr->v4.sin_port)
			addr = quic_path_daddr(paths, 0);
		if (quic_cmp_sk_addr(sk, addr, &remote))
			return -EINVAL;
	}

	quic_path_set_saddr(paths, slot, &local);
	quic_path_set_daddr(paths, slot, &remote);
	err = quic_path_bind(sk, paths, slot);
	if (err)
		goto unbind;
	new_state = !quic_pnspace(sk, QUIC_CRYPTO_APP, path_id);
	err = quic_packet_update(sk, QUIC_CRYPTO_APP, slot, true);
	if (err)
		goto uninit;
	err = quic_mp_probe_path(sk, slot, false, GFP_KERNEL);
	if (!err)
		return 0;
uninit:
	if (new_state)
		quic_mp_uninit_path(sk, path_id);
unbind:
	quic_path_unbind(sk, paths, slot);
	return err;
}

static int quic_mp_set_status(struct sock *sk, u8 path_id, bool backup)
{
	struct quic_path *path = quic_path(quic_paths(sk), path_id);
	struct quic_pathinfo info = { .path_id = path_id };
	u16 type;
	int err;

	/* RFC 10069, 4.3 permits status updates before first use. */
	if (path->abandoned)
		return -EINVAL;
	if (path->backup == backup)
		return 0;
	if (path->status_seq >= QUIC_VARINT_8BYTE_MAX)
		return -EOVERFLOW;

	info.value = path->status_seq++;
	type = backup ? QUIC_FRAME_PATH_STATUS_BACKUP :
			QUIC_FRAME_PATH_STATUS_AVAILABLE;
	err = quic_outq_transmit_frame(sk, type, &info, 0, false, GFP_KERNEL);
	if (!err)
		path->backup = backup;
	return err;
}

int quic_mp_set_path(struct sock *sk, struct quic_path_info *info, u32 len)
{
	struct quic_path_group *paths = quic_paths(sk);

	if (len < sizeof(*info) || !quic_is_established(sk) ||
	    !quic_mp_allowed(paths, info->path_id))
		return -EINVAL;

	switch (info->operation) {
	case QUIC_PATH_OPEN:
		return quic_mp_open_path(sk, info);
	case QUIC_PATH_ABANDON:
		return quic_mp_abandon_path(sk, info->path_id,
					    QUIC_APPLICATION_ABANDON_PATH,
					    GFP_KERNEL);
	case QUIC_PATH_BACKUP:
	case QUIC_PATH_AVAILABLE:
		return quic_mp_set_status(sk, info->path_id,
					  info->operation == QUIC_PATH_BACKUP);
	default:
		return -EINVAL;
	}
}

int quic_mp_get_path(struct sock *sk, u32 len, sockptr_t optval,
		     sockptr_t optlen)
{
	struct quic_path_group *paths = quic_paths(sk);
	struct quic_path_status status = {};
	struct quic_path *path;

	if (len < sizeof(status.path_id))
		return -EINVAL;
	len = min_t(u32, len, sizeof(status));
	if (copy_from_sockptr(&status.path_id, optval, sizeof(status.path_id)))
		return -EFAULT;
	if (status.path_id && !quic_mp_allowed(paths, status.path_id))
		return -EINVAL;

	path = quic_path(paths, status.path_id);
	status.used = !status.path_id || path->used;
	status.validated = status.path_id ? path->validated : paths->validated;
	status.abandoned = path->abandoned;
	status.backup = path->backup;
	status.peer_backup = path->peer_backup;

	if (copy_to_sockptr(optlen, &len, sizeof(len)) ||
	    copy_to_sockptr(optval, &status, len))
		return -EFAULT;
	return 0;
}

int quic_mp_init_conn_ids(struct sock *sk, gfp_t gfp)
{
	struct quic_path_group *paths = quic_paths(sk);
	u8 path_id;
	int err;

	if (!paths->multipath_enabled)
		return 0;

	quic_for_each_path(paths, path_id, 1) {
		err = quic_outq_transmit_new_conn_id(sk, 0, 0, path_id,
						     true, gfp);
		if (err)
			return err;
	}
	return 0;
}
