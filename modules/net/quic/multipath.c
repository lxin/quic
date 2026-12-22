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
		if (!quic_pnspace(sk, QUIC_CRYPTO_APP, id))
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
