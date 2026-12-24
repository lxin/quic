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
	struct quic_pnspace *space = quic_pnspace(sk, QUIC_CRYPTO_APP);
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

	if (inq->sack_flag == QUIC_SACK_FLAG_APP && space->sack_pending) {
		space->need_sack = 1; /* Request APP-level ACK. */
		space->sack_path = 0; /* Send ACK on active path. */
		space->sack_pending = 0;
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
	u64 timeout;

	if (quic_is_closed(sk))
		return;

	if (quic_path_alt_state(paths, QUIC_PATH_ALT_PROBING)) {
		/* Increment probe attempts; give up if exceeded max allowed. */
		if (paths->alt_probes++ < QUIC_MAX_ALT_PROBES) {
			quic_outq_transmit_frame(sk, QUIC_FRAME_PATH_CHALLENGE,
						 NULL, 1, false, gfp);
			timeout = max_t(u64, quic_cong(sk)->pto * 2,
					QUIC_MIN_PATH_TIMEOUT);
			goto out;
		}
		/* Probing failed; drop the alternate path. */
		quic_path_unbind(sk, paths, 1);
		quic_outq_update_path(sk);
	}

	/* Send PING to keep the path alive and help detect NAT rebinding. */
	info.level = QUIC_CRYPTO_APP;
	if (!quic_crypto(sk, info.level)->send_ready) {
		info.level = QUIC_CRYPTO_HANDSHAKE;
		if (!quic_crypto(sk, info.level)->send_ready)
			info.level = QUIC_CRYPTO_INITIAL;
	}
	quic_outq_transmit_frame(sk, QUIC_FRAME_PING, &info, 0, false, gfp);
	timeout = paths->keepalive_interval;
out:
	quic_timer_reset(sk, QUIC_TIMER_PATH, timeout);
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

/* Convert a timeout in microseconds to jiffies.  usecs_to_jiffies() takes an
 * unsigned int, which a PTO or a path timeout derived from a long RTT exceeds.
 */
static unsigned long quic_timer_jiffies(u64 timeout)
{
	if (timeout <= U32_MAX)
		return usecs_to_jiffies((u32)timeout);

	timeout = nsecs_to_jiffies64(timeout * NSEC_PER_USEC) + 1;
	return (unsigned long)min_t(u64, timeout, MAX_JIFFY_OFFSET);
}

void quic_timer_reset(struct sock *sk, u8 type, u64 timeout)
{
	struct timer_list *t = quic_timer(sk, type);

	/* Note that type must never be QUIC_TIMER_PACE for this helper. */
	if (WARN_ON_ONCE(type == QUIC_TIMER_PACE))
		return;
	if (timeout && !mod_timer(t, jiffies + quic_timer_jiffies(timeout)))
		sock_hold(sk);
}

void quic_timer_start(struct sock *sk, u8 type, u64 timeout)
{
	struct timer_list *t;
	struct hrtimer *hr;

	if (type == QUIC_TIMER_PACE) {
		hr = quic_timer(sk, type);

		if (!hrtimer_is_queued(hr)) {
			hrtimer_start(hr, ns_to_ktime(timeout),
				      HRTIMER_MODE_ABS_PINNED_SOFT);
			sock_hold(sk);
		}
		return;
	}

	t = quic_timer(sk, type);
	if (timeout && !timer_pending(t)) {
		if (!mod_timer(t, jiffies + quic_timer_jiffies(timeout)))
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
