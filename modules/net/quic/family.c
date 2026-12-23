// SPDX-License-Identifier: GPL-2.0-or-later
/* QUIC kernel implementation
 * (C) Copyright Red Hat Corp. 2023
 *
 * This file is part of the QUIC kernel implementation
 *
 * Protocol and address family operations.
 *
 * Written or modified by:
 *    Xin Long <lucien.xin@gmail.com>
 */

#include <net/inet_common.h>
#include <net/udp_tunnel.h>
#include <linux/icmp.h>

#include "common.h"
#include "family.h"

static bool quic_v4_is_any_addr(union quic_addr *addr)
{
	return addr->v4.sin_addr.s_addr == htonl(INADDR_ANY);
}

static bool quic_v6_is_any_addr(union quic_addr *addr)
{
	return ipv6_addr_any(&addr->v6.sin6_addr);
}

static void quic_v4_seq_dump_addr(struct seq_file *seq, union quic_addr *addr)
{
	seq_printf(seq, "%pI4:%d\t", &addr->v4.sin_addr.s_addr,
		   ntohs(addr->v4.sin_port));
}

static void quic_v6_seq_dump_addr(struct seq_file *seq, union quic_addr *addr)
{
	seq_printf(seq, "%pI6c:%d\t", &addr->v6.sin6_addr,
		   ntohs(addr->v6.sin6_port));
}

static void quic_v4_udp_conf_init(struct sock *sk, struct udp_port_cfg *conf,
				  union quic_addr *a)
{
	conf->family = AF_INET;
	conf->local_ip.s_addr = a->v4.sin_addr.s_addr;
	conf->local_udp_port = a->v4.sin_port;
	conf->bind_ifindex = sk->sk_bound_dev_if;
}

static void quic_v6_udp_conf_init(struct sock *sk, struct udp_port_cfg *conf,
				  union quic_addr *a)
{
	conf->family = AF_INET6;
	conf->local_ip6 = a->v6.sin6_addr;
	conf->local_udp_port = a->v6.sin6_port;
	conf->use_udp6_rx_checksums = true;
	conf->use_udp6_tx_checksums = true;
	conf->bind_ifindex = quic_get_dev_if(sk, a);
}

static int quic_v4_flow_route(struct sock *sk, union quic_addr *da,
			      union quic_addr *sa, struct flowi *fl,
			      struct dst_entry **dstp, u32 *cookiep)
{
	struct flowi4 *fl4;
	struct rtable *rt;

	if (dstp) {
		if (*dstp && dst_check(*dstp, 0))
			return 1;
		dst_release(*dstp);
		*dstp = NULL;
	} else if (__sk_dst_check(sk, 0)) {
		return 1;
	}

	memset(fl, 0x00, sizeof(*fl));
	fl4 = &fl->u.ip4;
	fl4->saddr = sa->v4.sin_addr.s_addr;
	fl4->fl4_sport = sa->v4.sin_port;
	fl4->daddr = da->v4.sin_addr.s_addr;
	fl4->fl4_dport = da->v4.sin_port;
	fl4->flowi4_proto = IPPROTO_UDP;
	fl4->flowi4_oif = quic_get_dev_if(sk, da);

	fl4->flowi4_scope = ip_sock_rt_scope(sk);
#ifdef flowi4_dscp
	fl4->flowi4_dscp = inet_sk_dscp(inet_sk(sk));
#else
	fl4->flowi4_tos = ip_sock_rt_tos(sk);
#endif

	fl4->flowi4_uid = sk->sk_uid;
	fl4->flowi4_mark = sk->sk_mark;

	security_sk_classify_flow(sk, flowi4_to_flowi_common(fl4));
	rt = ip_route_output_flow(sock_net(sk), fl4, sk);
	if (IS_ERR(rt))
		return PTR_ERR(rt);
	if (rt->rt_flags & RTCF_BROADCAST) {
		ip_rt_put(rt);
		return -ENETUNREACH;
	}

	if (quic_v4_is_any_addr(sa)) {
		sa->v4.sin_family = AF_INET;
		sa->v4.sin_addr.s_addr = fl4->saddr;
	}
	if (dstp)
		*dstp = &rt->dst;
	else
		sk_setup_caps(sk, &rt->dst);
	return 0;
}

static int quic_v6_flow_route(struct sock *sk, union quic_addr *da,
			      union quic_addr *sa, struct flowi *fl,
			      struct dst_entry **dstp, u32 *cookiep)
{
	struct ipv6_pinfo *np = inet6_sk(sk);
	struct ip6_flowlabel *flowlabel;
	struct dst_entry *dst;
	struct flowi6 *fl6;

	if (dstp) {
		if (*dstp && dst_check(*dstp, *cookiep))
			return 1;
		dst_release(*dstp);
		*dstp = NULL;
	} else if (__sk_dst_check(sk, np->dst_cookie)) {
		return 1;
	}

	memset(fl, 0x00, sizeof(*fl));
	fl6 = &fl->u.ip6;
	fl6->saddr = sa->v6.sin6_addr;
	fl6->fl6_sport = sa->v6.sin6_port;
	fl6->daddr = da->v6.sin6_addr;
	fl6->fl6_dport = da->v6.sin6_port;
	fl6->flowi6_proto = IPPROTO_UDP;
	fl6->flowi6_oif = quic_get_dev_if(sk, da);

#ifdef inet6_test_bit
	if (inet6_test_bit(SNDFLOW, sk)) {
#else
	if (np->sndflow) {
#endif
		fl6->flowlabel = (da->v6.sin6_flowinfo & IPV6_FLOWINFO_MASK);
		if (fl6->flowlabel & IPV6_FLOWLABEL_MASK) {
			flowlabel = fl6_sock_lookup(sk, fl6->flowlabel);
			if (IS_ERR(flowlabel))
				return -EINVAL;
			fl6_sock_release(flowlabel);
		}
	}
	fl6->flowlabel = ip6_make_flowinfo(np->tclass, fl6->flowlabel);

	fl6->flowi6_uid = sk->sk_uid;
	fl6->flowi6_mark = sk->sk_mark;

	security_sk_classify_flow(sk, flowi6_to_flowi_common(fl6));

	dst = ip6_dst_lookup_flow(sock_net(sk), sk, fl6, NULL);
	if (IS_ERR(dst))
		return PTR_ERR(dst);

	if (quic_v6_is_any_addr(sa)) {
		sa->v6.sin6_family = AF_INET6;
		sa->v6.sin6_addr = fl6->saddr;
		if ((ipv6_addr_type(&fl6->saddr) & IPV6_ADDR_LINKLOCAL)) {
			rcu_read_lock();
			sa->v6.sin6_scope_id = READ_ONCE(dst->dev)->ifindex;
			rcu_read_unlock();
		}
	}
	if (dstp) {
		*cookiep = rt6_get_cookie(dst_rt6_info(dst));
		*dstp = dst;
	} else {
		ip6_dst_store(sk, dst, false, false);
	}
	return 0;
}

static void quic_v4_lower_xmit(struct sock *sk, struct sk_buff *skb,
			       union quic_addr *da, struct flowi *fl,
			       struct dst_entry *dst)
{
	struct quic_skb_cb *cb = QUIC_SKB_CB(skb);
	struct flowi4 *fl4 = &fl->u.ip4;
	u8 tos = inet_sk(sk)->tos;
	__be16 df = 0;
	int ttl;

	pr_debug("%s: skb: %p, len: %u, num: %lld, %pI4:%d -> %pI4:%d\n",
		 __func__, skb, skb->len, cb->number, &fl4->saddr,
		 ntohs(fl4->fl4_sport), &fl4->daddr, ntohs(fl4->fl4_dport));

	/* The route MTU can be too low for QUIC, e.g. after a forged ICMP
	 * message.  IP must fragment then, or it drops all packets.
	 */
	if (ip_dont_fragment(sk, dst) && !skb->ignore_df &&
	    dst_mtu(dst) >= quic_encap_len(da) + QUIC_MIN_UDP_PAYLOAD)
		df = htons(IP_DF);

	if (cb->ecn)
		tos = (tos & ~INET_ECN_MASK) | cb->ecn;
	ttl = READ_ONCE(inet_sk(sk)->uc_ttl);
	if (ttl < 0)
		ttl = ip4_dst_hoplimit(dst);
#ifndef LINUX_KERNEL_NO_e3411e326fa4
	udp_tunnel_xmit_skb((struct rtable *)dst, sk, skb, fl4->saddr,
			    fl4->daddr, tos, ttl, df, fl4->fl4_sport,
			    fl4->fl4_dport, false, false, 0);
#else
	udp_tunnel_xmit_skb((struct rtable *)dst, sk, skb, fl4->saddr,
			    fl4->daddr, tos, ttl, df, fl4->fl4_sport,
			    fl4->fl4_dport, false, false);
#endif
}

static void quic_v6_lower_xmit(struct sock *sk, struct sk_buff *skb,
			       union quic_addr *da, struct flowi *fl,
			       struct dst_entry *dst)
{
	struct quic_skb_cb *cb = QUIC_SKB_CB(skb);
	struct flowi6 *fl6 = &fl->u.ip6;
	u8 tc = inet6_sk(sk)->tclass;
	__be32 label;
	int ttl;

	pr_debug("%s: skb: %p, len: %u, num: %lld, %pI6c:%d -> %pI6c:%d\n",
		 __func__, skb, skb->len, cb->number, &fl6->saddr,
		 ntohs(fl6->fl6_sport), &fl6->daddr, ntohs(fl6->fl6_dport));

	if (cb->ecn)
		tc = (tc & ~INET_ECN_MASK) | cb->ecn;
	ttl = ip6_sk_dst_hoplimit(inet6_sk(sk), fl6, dst);
	label = ip6_make_flowlabel(sock_net(sk), skb, fl6->flowlabel, true,
				   fl6);
#ifndef LINUX_KERNEL_NO_f78c75d84fe8
	udp_tunnel6_xmit_skb(dst, sk, skb, NULL, &fl6->saddr, &fl6->daddr, tc,
			     ttl, label, fl6->fl6_sport, fl6->fl6_dport, false,
			     0);
#else
	udp_tunnel6_xmit_skb(dst, sk, skb, NULL, &fl6->saddr, &fl6->daddr, tc,
			     ttl, label, fl6->fl6_sport, fl6->fl6_dport, false);
#endif
}

static void quic_v4_get_msg_addrs(struct sk_buff *skb, union quic_addr *da,
				  union quic_addr *sa)
{
	struct udphdr *uh = udp_hdr(skb);

	sa->v4.sin_family = AF_INET;
	sa->v4.sin_port = uh->source;
	sa->v4.sin_addr.s_addr = ip_hdr(skb)->saddr;

	da->v4.sin_family = AF_INET;
	da->v4.sin_port = uh->dest;
	da->v4.sin_addr.s_addr = ip_hdr(skb)->daddr;
}

static void quic_v6_get_msg_addrs(struct sk_buff *skb, union quic_addr *da,
				  union quic_addr *sa)
{
	struct udphdr *uh = udp_hdr(skb);

	sa->v6.sin6_family = AF_INET6;
	sa->v6.sin6_port = uh->source;
	sa->v6.sin6_addr = ipv6_hdr(skb)->saddr;
	sa->v6.sin6_scope_id = skb->skb_iif;

	da->v6.sin6_family = AF_INET6;
	da->v6.sin6_port = uh->dest;
	da->v6.sin6_addr = ipv6_hdr(skb)->daddr;
	da->v6.sin6_scope_id = skb->skb_iif;
}

static int quic_v4_get_mtu_info(struct sk_buff *skb, u32 *info)
{
	struct icmphdr *hdr;

	hdr = (struct icmphdr *)(skb_network_header(skb) -
				 sizeof(struct icmphdr));
	if (hdr->type == ICMP_DEST_UNREACH && hdr->code == ICMP_FRAG_NEEDED) {
		*info = ntohs(hdr->un.frag.mtu);
		return 0;
	}

	/* Defer other types' processing to UDP error handler. */
	return -EINVAL;
}

static int quic_v6_get_mtu_info(struct sk_buff *skb, u32 *info)
{
	struct icmp6hdr *hdr;

	hdr = (struct icmp6hdr *)(skb_network_header(skb) -
				  sizeof(struct icmp6hdr));
	if (hdr->icmp6_type == ICMPV6_PKT_TOOBIG) {
		*info = ntohl(hdr->icmp6_mtu);
		return 0;
	}

	/* Defer other types' processing to UDP error handler. */
	return -EINVAL;
}

static u8 quic_v4_get_msg_ecn(struct sk_buff *skb)
{
	return (ip_hdr(skb)->tos & INET_ECN_MASK);
}

static u8 quic_v6_get_msg_ecn(struct sk_buff *skb)
{
	return (ipv6_get_dsfield(ipv6_hdr(skb)) & INET_ECN_MASK);
}

static int quic_v4_get_user_addr(struct sock *sk, union quic_addr *a,
				 struct sockaddr *addr, int addr_len, bool bind,
				 bool any)
{
	struct net *net = sock_net(sk);
	__be32 s_addr;
	bool is_any;
	int tb_id;

	if (addr_len < sizeof(struct sockaddr_in) || addr->sa_family != AF_INET)
		return -EINVAL;
	s_addr = quic_addr(addr)->v4.sin_addr.s_addr;
	if (ipv4_is_multicast(s_addr) || ipv4_is_lbcast(s_addr))
		return -EINVAL;
	is_any = (s_addr == htonl(INADDR_ANY));
	if (is_any && !any)
		return -EINVAL;

	if (bind && !is_any && !inet_can_nonlocal_bind(net, inet_sk(sk))) {
		tb_id = l3mdev_fib_table_by_index(net, sk->sk_bound_dev_if);
		if (!tb_id)
			tb_id = RT_TABLE_LOCAL;
		if (inet_addr_type_table(net, s_addr, tb_id) != RTN_LOCAL)
			return -EADDRNOTAVAIL;
	}

	memcpy(a, addr, offsetof(struct sockaddr_in, __pad));
	return 0;
}

static int quic_v6_get_user_addr(struct sock *sk, union quic_addr *a,
				 struct sockaddr *addr, int addr_len, bool bind,
				 bool any)
{
	u32 len = sizeof(struct sockaddr_in);
	struct net *net = sock_net(sk);
	struct net_device *dev = NULL;
	struct sockaddr_in sin = {};
	union quic_addr *ua;
	bool is_any, local;
	int type;

	if (addr_len < len)
		return -EINVAL;

	if (addr->sa_family != AF_INET6) {
		if (ipv6_only_sock(sk))
			return -EINVAL;
		return quic_v4_get_user_addr(sk, a, addr, addr_len, bind, any);
	}

	len = sizeof(struct sockaddr_in6);
	if (addr_len < len)
		return -EINVAL;
	ua = quic_addr(addr);
	type = ipv6_addr_type(&ua->v6.sin6_addr);
	if (type == IPV6_ADDR_MAPPED) {
		if (ipv6_only_sock(sk))
			return -EINVAL;

		sin.sin_family = AF_INET;
		sin.sin_port = ua->v6.sin6_port;
		sin.sin_addr.s_addr = ua->v6.sin6_addr.s6_addr32[3];

		addr_len = sizeof(sin);
		addr = (struct sockaddr *)&sin;
		return quic_v4_get_user_addr(sk, a, addr, addr_len, bind, any);
	}
	is_any = (type == IPV6_ADDR_ANY);
	if (!is_any && !(type & IPV6_ADDR_UNICAST))
		return -EINVAL;
	if (is_any && !any)
		return -EINVAL;

	local = (bind && !is_any && !ipv6_can_nonlocal_bind(net, inet_sk(sk)));
	if (type & IPV6_ADDR_LINKLOCAL) {
		if (!ua->v6.sin6_scope_id)
			return -EINVAL;

		if (!sk_dev_equal_l3scope(sk, ua->v6.sin6_scope_id))
			return -EINVAL;

		rcu_read_lock();
		dev = dev_get_by_index_rcu(net, ua->v6.sin6_scope_id);
		if (!dev) {
			rcu_read_unlock();
			return -EINVAL;
		}
		/* Validate addr ownership if binding without nonlocal_bind. */
		if (local && !ipv6_chk_addr(net, &ua->v6.sin6_addr, dev, 0)) {
			rcu_read_unlock();
			return -EADDRNOTAVAIL;
		}
		rcu_read_unlock();
	} else if (local) {
		rcu_read_lock();
		if (sk->sk_bound_dev_if) {
			dev = dev_get_by_index_rcu(net, sk->sk_bound_dev_if);
			if (!dev) {
				rcu_read_unlock();
				return -EINVAL;
			}
		}
		if (!ipv6_chk_addr(net, &ua->v6.sin6_addr, dev, 0)) {
			rcu_read_unlock();
			return -EADDRNOTAVAIL;
		}
		rcu_read_unlock();
	}

	memcpy(a, addr, len);

	/* Clear sin6_flowinfo and sin6_scope_id so listen socket address
	 * comparison can rely on memcmp() for hashing and lookup.
	 */
	if (any)
		a->v6.sin6_flowinfo = 0;
	if (!(type & IPV6_ADDR_LINKLOCAL))
		a->v6.sin6_scope_id = 0;
	return 0;
}

static void quic_v4_get_pref_addr(struct sock *sk, union quic_addr *addr,
				  u8 **pp, u32 *plen)
{
	u8 *p = *pp;

	memcpy(&addr->v4.sin_addr, p, QUIC_ADDR4_LEN);
	p += QUIC_ADDR4_LEN;
	memcpy(&addr->v4.sin_port, p, QUIC_PORT_LEN);
	p += QUIC_PORT_LEN;
	addr->v4.sin_family = AF_INET;
	/* Skip over IPv6 address and port, not used for AF_INET sockets. */
	p += QUIC_ADDR6_LEN;
	p += QUIC_PORT_LEN;

	if (!addr->v4.sin_port || quic_v4_is_any_addr(addr) ||
	    ipv4_is_multicast(addr->v4.sin_addr.s_addr) ||
	    ipv4_is_lbcast(addr->v4.sin_addr.s_addr))
		memset(addr, 0, sizeof(*addr));
	*plen -= (p - *pp);
	*pp = p;
}

static void quic_v6_get_pref_addr(struct sock *sk, union quic_addr *addr,
				  u8 **pp, u32 *plen)
{
	struct dst_entry *dst;
	u8 *p = *pp;
	int type;

	/* Skip over IPv4 address and port. */
	p += QUIC_ADDR4_LEN;
	p += QUIC_PORT_LEN;
	/* Try to use IPv6 address and port first. */
	memcpy(&addr->v6.sin6_addr, p, QUIC_ADDR6_LEN);
	p += QUIC_ADDR6_LEN;
	memcpy(&addr->v6.sin6_port, p, QUIC_PORT_LEN);
	p += QUIC_PORT_LEN;
	addr->v6.sin6_family = AF_INET6;

	type = ipv6_addr_type(&addr->v6.sin6_addr);
	if (!addr->v6.sin6_port || !(type & IPV6_ADDR_UNICAST)) {
		memset(addr, 0, sizeof(*addr));
		if (ipv6_only_sock(sk))
			goto out;
		/* Fallback to IPv4 if IPv6 address is not usable. */
		return quic_v4_get_pref_addr(sk, addr, pp, plen);
	}
	if (type & IPV6_ADDR_LINKLOCAL) {
		dst = __sk_dst_get(sk);
		if (dst) {
			rcu_read_lock();
			addr->v6.sin6_scope_id = READ_ONCE(dst->dev)->ifindex;
			rcu_read_unlock();
		}
	}
out:
	*plen -= (p - *pp);
	*pp = p;
}

static void quic_v4_set_pref_addr(struct sock *sk, u8 *p, union quic_addr *addr)
{
	memcpy(p, &addr->v4.sin_addr, QUIC_ADDR4_LEN);
	p += QUIC_ADDR4_LEN;
	memcpy(p, &addr->v4.sin_port, QUIC_PORT_LEN);
	p += QUIC_PORT_LEN;
	memset(p, 0, QUIC_ADDR6_LEN);
	p += QUIC_ADDR6_LEN;
	memset(p, 0, QUIC_PORT_LEN);
}

static void quic_v6_set_pref_addr(struct sock *sk, u8 *p, union quic_addr *addr)
{
	if (addr->sa.sa_family == AF_INET)
		return quic_v4_set_pref_addr(sk, p, addr);

	memset(p, 0, QUIC_ADDR4_LEN);
	p += QUIC_ADDR4_LEN;
	memset(p, 0, QUIC_PORT_LEN);
	p += QUIC_PORT_LEN;
	memcpy(p, &addr->v6.sin6_addr, QUIC_ADDR6_LEN);
	p += QUIC_ADDR6_LEN;
	memcpy(p, &addr->v6.sin6_port, QUIC_PORT_LEN);
}

static bool quic_v4_cmp_sk_addr(struct sock *sk, union quic_addr *a,
				union quic_addr *addr)
{
	if (a->v4.sin_port != addr->v4.sin_port)
		return false;
	if (a->v4.sin_family != addr->v4.sin_family)
		return false;
	/* Match only if socket is also ANY-bound. */
	if (addr->v4.sin_addr.s_addr == htonl(INADDR_ANY))
		return a->v4.sin_addr.s_addr == htonl(INADDR_ANY);
	if (a->v4.sin_addr.s_addr == htonl(INADDR_ANY))
		return true;
	return a->v4.sin_addr.s_addr == addr->v4.sin_addr.s_addr;
}

static bool quic_v6_cmp_sk_addr(struct sock *sk, union quic_addr *a,
				union quic_addr *addr)
{
	if (a->sa.sa_family == AF_INET && addr->sa.sa_family == AF_INET)
		return quic_v4_cmp_sk_addr(sk, a, addr);

	if (a->v4.sin_port != addr->v4.sin_port)
		return false;

	if (a->sa.sa_family != addr->sa.sa_family) {
		if (ipv6_only_sock(sk) || a->sa.sa_family == AF_INET)
			return false;
		return quic_is_any_addr(a);
	}

	/* Match only if socket is also ANY-bound. */
	if (ipv6_addr_any(&addr->v6.sin6_addr))
		return ipv6_addr_any(&a->v6.sin6_addr);
	if (ipv6_addr_any(&a->v6.sin6_addr))
		return true;
	if (!ipv6_addr_equal(&a->v6.sin6_addr, &addr->v6.sin6_addr))
		return false;
	if ((ipv6_addr_type(&a->v6.sin6_addr) & IPV6_ADDR_LINKLOCAL) &&
	    a->v6.sin6_scope_id && addr->v6.sin6_scope_id &&
	    a->v6.sin6_scope_id != addr->v6.sin6_scope_id)
		return false;
	return true;
}

static int quic_v4_get_sk_addr(struct socket *sock, struct sockaddr *uaddr,
			       int peer)
{
	return inet_getname(sock, uaddr, peer);
}

static int quic_v6_get_sk_addr(struct socket *sock, struct sockaddr *uaddr,
			       int peer)
{
	union quic_addr *a = quic_addr(uaddr);
	int ret;

	ret = inet6_getname(sock, uaddr, peer);
	if (ret < 0)
		return ret;

	if (a->sa.sa_family == AF_INET6 &&
	    ipv6_addr_v4mapped(&a->v6.sin6_addr)) {
		a->v4.sin_family = AF_INET;
		a->v4.sin_port = a->v6.sin6_port;
		a->v4.sin_addr.s_addr = a->v6.sin6_addr.s6_addr32[3];
	}

	if (a->sa.sa_family == AF_INET) {
		memset(a->v4.sin_zero, 0, sizeof(a->v4.sin_zero));
		return sizeof(struct sockaddr_in);
	}
	return sizeof(struct sockaddr_in6);
}

static void quic_v4_set_sk_addr(struct sock *sk, union quic_addr *a, bool src)
{
	if (src) {
		inet_sk(sk)->inet_num = ntohs(a->v4.sin_port);
		inet_sk(sk)->inet_sport = a->v4.sin_port;
		inet_sk(sk)->inet_saddr = a->v4.sin_addr.s_addr;
		inet_sk(sk)->inet_rcv_saddr = a->v4.sin_addr.s_addr;
	} else {
		inet_sk(sk)->inet_dport = a->v4.sin_port;
		inet_sk(sk)->inet_daddr = a->v4.sin_addr.s_addr;
	}
}

static void quic_v6_copy_sk_addr(struct in6_addr *skaddr, union quic_addr *a)
{
	if (a->sa.sa_family == AF_INET) {
		skaddr->s6_addr32[0] = 0;
		skaddr->s6_addr32[1] = 0;
		skaddr->s6_addr32[2] = htonl(0x0000ffff);
		skaddr->s6_addr32[3] = a->v4.sin_addr.s_addr;
	} else {
		*skaddr = a->v6.sin6_addr;
	}
}

static void quic_v6_set_sk_addr(struct sock *sk, union quic_addr *a, bool src)
{
	if (src) {
		inet_sk(sk)->inet_num = ntohs(a->v4.sin_port);
		inet_sk(sk)->inet_sport = a->v4.sin_port;
		quic_v6_copy_sk_addr(&sk->sk_v6_rcv_saddr, a);
		inet6_sk(sk)->saddr = sk->sk_v6_rcv_saddr;
	} else {
		inet_sk(sk)->inet_dport = a->v4.sin_port;
		quic_v6_copy_sk_addr(&sk->sk_v6_daddr, a);
#ifndef LINUX_KERNEL_NO_03ff0cb1a926
		inet6_sk(sk)->daddr = sk->sk_v6_daddr;
#endif
	}
}

u32 quic_encap_len(union quic_addr *a)
{
	return (quic_af_ipv4(a) ? sizeof(struct iphdr) :
				  sizeof(struct ipv6hdr)) +
	       sizeof(struct udphdr);
}

void quic_get_bare_addr(union quic_addr *addr, union quic_addr *a)
{
	*addr = *a;
	addr->v4.sin_port = 0;
	if (!quic_af_ipv4(addr))
		addr->v6.sin6_scope_id = 0;
}

bool quic_is_loopback_addr(union quic_addr *a)
{
	return quic_af_ipv4(a) ? ipv4_is_loopback(a->v4.sin_addr.s_addr) :
				 ipv6_addr_loopback(&a->v6.sin6_addr);
}

bool quic_is_any_addr(union quic_addr *a)
{
	return quic_af_ipv4(a) ? quic_v4_is_any_addr(a) :
				 quic_v6_is_any_addr(a);
}

void quic_seq_dump_addr(struct seq_file *seq, union quic_addr *addr)
{
	quic_af_ipv4(addr) ? quic_v4_seq_dump_addr(seq, addr) :
			     quic_v6_seq_dump_addr(seq, addr);
}

void quic_udp_conf_init(struct sock *sk, struct udp_port_cfg *conf,
			union quic_addr *a)
{
	quic_af_ipv4(a) ? quic_v4_udp_conf_init(sk, conf, a) :
			  quic_v6_udp_conf_init(sk, conf, a);
}

int quic_flow_route(struct sock *sk, union quic_addr *da, union quic_addr *sa,
		    struct flowi *fl, struct dst_entry **dstp, u32 *cookiep)
{
	/* Reject an unroutable destination: a family of 0 (an unbound path)
	 * would dispatch to the IPv6 route and NULL-deref inet6_sk() on an
	 * AF_INET socket; a bound source of a different family cannot route
	 * it, except an IPv6 wildcard whose dual-stack socket reaches either
	 * family.
	 */
	if (!da->sa.sa_family ||
	    (sa->sa.sa_family && sa->sa.sa_family != da->sa.sa_family &&
	     !(sa->sa.sa_family == AF_INET6 && quic_v6_is_any_addr(sa))))
		return -EINVAL;

	return quic_af_ipv4(da) ? quic_v4_flow_route(sk, da, sa, fl,
						     dstp, cookiep) :
				  quic_v6_flow_route(sk, da, sa, fl,
						     dstp, cookiep);
}

void quic_lower_xmit(struct sock *sk, struct sk_buff *skb, union quic_addr *da,
		     struct flowi *fl, struct dst_entry *dst)
{
	if (!dst) {
		kfree_skb(skb);
		return;
	}
	local_bh_disable();
	quic_af_ipv4(da) ? quic_v4_lower_xmit(sk, skb, da, fl, dst) :
			   quic_v6_lower_xmit(sk, skb, da, fl, dst);
	local_bh_enable();
}

void quic_get_msg_addrs(struct sk_buff *skb, union quic_addr *da,
			union quic_addr *sa)
{
	memset(sa, 0, sizeof(*sa));
	memset(da, 0, sizeof(*da));
	quic_skb_ipv4(skb) ? quic_v4_get_msg_addrs(skb, da, sa) :
			     quic_v6_get_msg_addrs(skb, da, sa);
}

int quic_get_mtu_info(struct sk_buff *skb, u32 *info)
{
	return quic_skb_ipv4(skb) ? quic_v4_get_mtu_info(skb, info) :
				    quic_v6_get_mtu_info(skb, info);
}

u8 quic_get_msg_ecn(struct sk_buff *skb)
{
	return quic_skb_ipv4(skb) ? quic_v4_get_msg_ecn(skb) :
				    quic_v6_get_msg_ecn(skb);
}

int quic_get_user_addr(struct sock *sk, union quic_addr *a,
		       struct sockaddr *addr, int addr_len, bool bind,
		       bool any)
{
	memset(a, 0, sizeof(*a));
	return quic_pf_ipv4(sk) ?
	       quic_v4_get_user_addr(sk, a, addr, addr_len, bind, any) :
	       quic_v6_get_user_addr(sk, a, addr, addr_len, bind, any);
}

void quic_get_pref_addr(struct sock *sk, union quic_addr *addr, u8 **pp,
			u32 *plen)
{
	memset(addr, 0, sizeof(*addr));
	quic_pf_ipv4(sk) ? quic_v4_get_pref_addr(sk, addr, pp, plen) :
			   quic_v6_get_pref_addr(sk, addr, pp, plen);
}

void quic_set_pref_addr(struct sock *sk, u8 *p, union quic_addr *addr)
{
	quic_pf_ipv4(sk) ? quic_v4_set_pref_addr(sk, p, addr) :
			   quic_v6_set_pref_addr(sk, p, addr);
}

bool quic_cmp_sk_addr(struct sock *sk, union quic_addr *a,
		      union quic_addr *addr)
{
	return quic_pf_ipv4(sk) ? quic_v4_cmp_sk_addr(sk, a, addr) :
				  quic_v6_cmp_sk_addr(sk, a, addr);
}

int quic_get_sk_addr(struct socket *sock, struct sockaddr *a, int peer)
{
	return quic_pf_ipv4(sock->sk) ? quic_v4_get_sk_addr(sock, a, peer) :
					quic_v6_get_sk_addr(sock, a, peer);
}

void quic_set_sk_addr(struct sock *sk, union quic_addr *a, bool src)
{
	quic_pf_ipv4(sk) ? quic_v4_set_sk_addr(sk, a, src) :
			   quic_v6_set_sk_addr(sk, a, src);
}

int quic_get_dev_if(struct sock *sk, union quic_addr *a)
{
	if (!quic_af_ipv4(a) &&
	    ipv6_addr_type(&a->v6.sin6_addr) & IPV6_ADDR_LINKLOCAL &&
	    a->v6.sin6_scope_id)
		return a->v6.sin6_scope_id;

	return sk->sk_bound_dev_if;
}

void quic_set_skb_iif(struct sk_buff *skb)
{
	/* Save the inet/inet6 iif before skb dst/cb are cleared. */
	skb->skb_iif = quic_skb_ipv4(skb) ? inet_iif(skb) : inet6_iif(skb);
}

int quic_common_setsockopt(struct sock *sk, int level, int optname,
			   sockptr_t optval, unsigned int optlen)
{
	return quic_pf_ipv4(sk) ?
	       ip_setsockopt(sk, level, optname, optval, optlen) :
	       ipv6_setsockopt(sk, level, optname, optval, optlen);
}

int quic_common_getsockopt(struct sock *sk, int level, int optname,
			   char __user *optval, int __user *optlen)
{
	return quic_pf_ipv4(sk) ?
	       ip_getsockopt(sk, level, optname, optval, optlen) :
	       ipv6_getsockopt(sk, level, optname, optval, optlen);
}

bool quic_sk_accept_pmtu(struct sock *sk, struct sk_buff *skb)
{
	return quic_skb_ipv4(skb) ? ip_sk_accept_pmtu(sk) :
				    ip6_sk_accept_pmtu(sk);
}

void quic_sk_destruct(struct sock *sk)
{
#ifndef LINUX_KERNEL_NO_1651951ebea5
	quic_pf_ipv4(sk) ? inet_sock_destruct(sk) : inet6_sock_destruct(sk);
#else
	if (!quic_pf_ipv4(sk))
		inet6_cleanup_sock(sk);
	inet_sock_destruct(sk);
#endif
}
