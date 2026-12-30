// SPDX-License-Identifier: GPL-2.0-or-later
/* MPQUIC: Multipath for QUIC (RFC 10069). */

#include "socket.h"

struct quic_pnspace *quic_mp_recv_path(struct sock *sk, struct quic_skb_cb *cb,
				       gfp_t gfp)
{
	struct quic_path_group *paths = quic_paths(sk);
	u8 path_id = quic_path_id(cb->path);

	/* Actual traffic requires a common path ID (RFC 10069, 3). */
	if (path_id && !quic_mp_allowed(paths, path_id)) {
		cb->errcode = QUIC_TRANSPORT_ERROR_PROTOCOL_VIOLATION;
		return ERR_PTR(-EINVAL);
	}
	return quic_pnspace(sk, QUIC_CRYPTO_APP);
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
