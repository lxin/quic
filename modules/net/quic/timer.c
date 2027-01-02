// SPDX-License-Identifier: GPL-2.0-or-later
/* QUIC kernel implementation
 * (C) Copyright Red Hat Corp. 2023
 *
 * This file is part of the QUIC kernel implementation
 *
 * Timer management.
 *
 * Written or modified by:
 *    Xin Long <lucien.xin@gmail.com>
 */

#include "socket.h"

static void quic_timer_timeout(struct quic_timer *t, int type, int defer_bit,
			       void (*handler)(struct sock *sk))
{
	struct quic_sock *qs = container_of(t, struct quic_sock, timers[type]);
	struct sock *sk = &qs->inet.sk;

	bh_lock_sock(sk);
	if (sock_owned_by_user(sk)) {
		if (!test_and_set_bit(defer_bit, &sk->sk_tsq_flags))
			sock_hold(sk);
		goto out;
	}

	handler(sk);
out:
	bh_unlock_sock(sk);
	sock_put(sk);
}

void quic_timer_sack_handler(struct sock *sk)
{
	struct quic_inqueue *inq = quic_inq(sk);
	struct quic_connection_close c = {};
	gfp_t gfp = GFP_ATOMIC;

	if (quic_is_closed(sk))
		return;

	/* Re-armed after it fired: this deferred run is stale, skip it. */
	if (timer_pending(quic_timer(sk, QUIC_TIMER_SACK)))
		return;

	if (inq->sack_flag == QUIC_SACK_FLAG_NONE) {
		/* Idle timer expired, close the connection. */
		quic_inq_event_recv(sk, QUIC_EVENT_CONNECTION_CLOSE, &c,
				    sizeof(c), gfp);
		quic_set_state(sk, QUIC_SS_CLOSED);

		pr_debug("%s: idle timeout\n", __func__);
		return;
	}

	/* The earliest delayed ACK arms the timer shared by all paths. */
	if (inq->sack_flag == QUIC_SACK_FLAG_APP) {
		struct quic_pnspace *space;
		u8 id;

		quic_for_each_path(quic_paths(sk), id, 0) {
			space = quic_pnspace(sk, QUIC_CRYPTO_APP, id);
			if (!space || !space->sack_pending)
				continue;
			space->need_sack = 1;
			space->sack_path = quic_slot_id(id);
			space->sack_pending = 0;
		}
	}

	/* Transmit queued frames, including ACKs. */
	quic_outq_transmit(sk, gfp);
	inq->sack_flag = QUIC_SACK_FLAG_NONE; /* Start as idle timer. */
	quic_timer_start(sk, QUIC_TIMER_IDLE, inq->timeout);
}

static void quic_timer_sack_timeout(struct timer_list *t)
{
	quic_timer_timeout((struct quic_timer *)t, QUIC_TIMER_SACK,
			   QUIC_SACK_DEFERRED, quic_timer_sack_handler);
}

void quic_timer_loss_handler(struct sock *sk)
{
	if (quic_is_closed(sk))
		return;

	quic_outq_transmit_pto(sk);
}

static void quic_timer_loss_timeout(struct timer_list *t)
{
	quic_timer_timeout((struct quic_timer *)t, QUIC_TIMER_LOSS,
			   QUIC_LOSS_DEFERRED, quic_timer_loss_handler);
}

#define QUIC_MAX_ALT_PROBES	3

void quic_timer_path_handler(struct sock *sk)
{
	struct quic_path_group *paths = quic_paths(sk);
	struct quic_probeinfo info = {};
	gfp_t gfp = GFP_ATOMIC;
	bool pending;

	if (quic_is_closed(sk))
		return;

	pending = quic_mp_retransmit_probe(sk, gfp);
	if (quic_is_closed(sk))
		return;
	if (quic_path_alt_state(paths, QUIC_PATH_ALT_PROBING)) {
		struct quic_path *path = &paths->path[1];

		if (path->expires > quic_ktime_get_us())
			return quic_timer_reset_path(sk);
		/* Increment probe attempts; give up if exceeded max allowed. */
		if (path->probes++ < QUIC_MAX_ALT_PROBES) {
			quic_path_probe(sk, 1, false, gfp);
			path->expires = quic_path_probe_deadline(sk);
			return quic_timer_reset_path(sk);
		}
		/* Probing failed; drop the alternate path. */
		quic_path_unbind(sk, paths, 1);
		quic_outq_update_path(sk);
	}

	if (pending || !paths->keepalive_interval)
		return quic_timer_reset_path(sk);

	/* Send PING to keep the path alive and help detect NAT rebinding. */
	info.level = QUIC_CRYPTO_APP;
	if (!quic_crypto(sk, info.level)->send_ready) {
		info.level = QUIC_CRYPTO_HANDSHAKE;
		if (!quic_crypto(sk, info.level)->send_ready)
			info.level = QUIC_CRYPTO_INITIAL;
	}
	quic_outq_transmit_frame(sk, QUIC_FRAME_PING, &info, 0, false, gfp);
	quic_timer_reset_path(sk);
}

static void quic_timer_path_timeout(struct timer_list *t)
{
	quic_timer_timeout((struct quic_timer *)t, QUIC_TIMER_PATH,
			   QUIC_PATH_DEFERRED, quic_timer_path_handler);
}

void quic_timer_pmtu_handler(struct sock *sk)
{
	if (quic_is_closed(sk))
		return;

	quic_outq_transmit_probe(sk, GFP_ATOMIC);
}

static void quic_timer_pmtu_timeout(struct timer_list *t)
{
	quic_timer_timeout((struct quic_timer *)t, QUIC_TIMER_PMTU,
			   QUIC_PMTU_DEFERRED, quic_timer_pmtu_handler);
}

void quic_timer_pace_handler(struct sock *sk)
{
	if (quic_is_closed(sk))
		return;

	quic_outq_transmit(sk, GFP_ATOMIC);
}

static enum hrtimer_restart quic_timer_pace_timeout(struct hrtimer *hr)
{
	quic_timer_timeout((struct quic_timer *)hr, QUIC_TIMER_PACE,
			   QUIC_PACE_DEFERRED, quic_timer_pace_handler);
	return HRTIMER_NORESTART;
}

void quic_timer_reset(struct sock *sk, u8 type, u64 timeout)
{
	struct timer_list *t = quic_timer(sk, type);

	/* Note that type must never be QUIC_TIMER_PACE for this helper. */
	if (WARN_ON_ONCE(type == QUIC_TIMER_PACE))
		return;
	if (timeout && !mod_timer(t, jiffies + usecs_to_jiffies(timeout)))
		sock_hold(sk);
}

void quic_timer_start(struct sock *sk, u8 type, u64 timeout)
{
	struct timer_list *t;
	struct hrtimer *hr;

	if (type == QUIC_TIMER_PACE) {
		hr = quic_timer(sk, type);

		if (hrtimer_is_queued(hr)) {
			/* Keep the earliest pacing deadline across paths. */
			if (timeout >= ktime_to_ns(hrtimer_get_expires(hr)) ||
			    hrtimer_try_to_cancel(hr) != 1)
				return;
		} else {
			sock_hold(sk);
		}
		hrtimer_start(hr, ns_to_ktime(timeout),
			      HRTIMER_MODE_ABS_PINNED_SOFT);
		return;
	}

	t = quic_timer(sk, type);
	if (timeout && !timer_pending(t)) {
		if (!mod_timer(t, jiffies + usecs_to_jiffies(timeout)))
			sock_hold(sk);
	}
}

void quic_timer_stop(struct sock *sk, u8 type)
{
	if (type == QUIC_TIMER_PACE) {
		if (hrtimer_try_to_cancel(quic_timer(sk, type)) == 1)
			sock_put(sk);
		return;
	}
#ifndef LINUX_KERNEL_NO_bb663f0f3c39
	if (timer_delete(quic_timer(sk, type)))
#else
	if (del_timer(quic_timer(sk, type)))
#endif
		sock_put(sk);
}

void quic_timer_init(struct sock *sk)
{
	struct hrtimer *hr;

	timer_setup(quic_timer(sk, QUIC_TIMER_LOSS), quic_timer_loss_timeout,
		    0);
	timer_setup(quic_timer(sk, QUIC_TIMER_SACK), quic_timer_sack_timeout,
		    0);
	timer_setup(quic_timer(sk, QUIC_TIMER_PATH), quic_timer_path_timeout,
		    0);
	timer_setup(quic_timer(sk, QUIC_TIMER_PMTU), quic_timer_pmtu_timeout,
		    0);

	hr = quic_timer(sk, QUIC_TIMER_PACE);
	/* Use hrtimer for pace timer, ensuring precise control over send
	 * timing.
	 */
#ifndef LINUX_KERNEL_NO_908a1d775422
	hrtimer_setup(hr, quic_timer_pace_timeout, CLOCK_MONOTONIC,
		      HRTIMER_MODE_ABS_PINNED_SOFT);
#else
	hrtimer_init(hr, CLOCK_MONOTONIC, HRTIMER_MODE_ABS_PINNED_SOFT);
	hr->function = quic_timer_pace_timeout;
#endif
}

void quic_timer_free(struct sock *sk)
{
	quic_timer_stop(sk, QUIC_TIMER_LOSS);
	quic_timer_stop(sk, QUIC_TIMER_SACK);
	quic_timer_stop(sk, QUIC_TIMER_PATH);
	quic_timer_stop(sk, QUIC_TIMER_PMTU);
	quic_timer_stop(sk, QUIC_TIMER_PACE);
}

u64 quic_path_probe_deadline(struct sock *sk)
{
	return quic_ktime_get_us() + max_t(u32, quic_cong(sk, 0)->pto * 2,
					   QUIC_MIN_PATH_TIMEOUT);
}

void quic_timer_reset_path(struct sock *sk)
{
	u64 timeout = quic_paths(sk)->keepalive_interval;
	u64 probe = quic_mp_probe_timeout(sk);

	if (quic_path_alt_state(quic_paths(sk), QUIC_PATH_ALT_PROBING))
		timeout = 0;
	if (probe) {
		struct timer_list *timer = quic_timer(sk, QUIC_TIMER_PATH);
		unsigned long expires;

		/* Traffic on another path must not postpone a due probe. */
		timeout = min_not_zero(timeout, probe);
		expires = jiffies + usecs_to_jiffies(timeout);
		if (!timer_reduce(timer, expires))
			sock_hold(sk);
		return;
	}
	if (timeout)
		quic_timer_reset(sk, QUIC_TIMER_PATH, timeout);
	else
		quic_timer_stop(sk, QUIC_TIMER_PATH);
}
