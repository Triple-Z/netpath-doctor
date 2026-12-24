// SPDX-License-Identifier: MIT OR GPL-2.0-only
//
// Compiles the programs of ktrace.bpf.c against a fake kernel made of host
// memory and runs the timings that decide whether a packet is attributed to a
// connection. Everything is deterministic: the scenarios drive the real hooks
// and the real helpers, and only the kernel objects are doubles.
//
// The scenarios are the ones a reviewer can reproduce by hand:
//
//   control            a live connection attributes an answer
//   closed             the connection is closed and released, its fields are
//                      still readable
//   closed, held       the same, with the socket not released yet
//   unreadable         the socket memory cannot be read any more
//   ambiguous, reading two connections claim the addresses, and somebody
//                      looks them up while the ambiguity is being published
//   lost insert        the second registration loses to the first one
//   ambiguous, in flight  a read that already resolved the owner when the
//                      addresses turned ambiguous
//   stale read, marker a read that holds an entry which no longer holds, while
//                      another CPU wrote the marker of an ambiguity
//
// Build: cc -std=gnu11 -I stub -o harness stub/harness.c   (see stub_test.go)

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>

/* ---------------------------------------------------------- the programs */

#include "../ktrace.bpf.c"

#include "fake.h"

/* ------------------------------------------------------------- the scene */

/* The programs only need the type to exist. */
struct socket {
	int unused;
};

static struct net net;
static struct net_device dev;
static struct sock sk, other;
static struct socket sockobj;
static struct cred cred;
static struct sk_buff out_skb, in_skb;
static unsigned char packet[128];

static __be32 ip4(unsigned a, unsigned b, unsigned c, unsigned d)
{
	return (__be32)((a << 24) | (b << 16) | (c << 8) | d);
}

/* A TCP packet: 20 bytes of IPv4 and 20 bytes of TCP, sender first. */
static void build(unsigned char *p, __be32 src, __be32 dst, __u16 sport, __u16 dport, __u8 flags)
{
	memset(p, 0, 40);
	p[0] = 0x45;
	p[2] = 0;
	p[3] = 40;
	p[8] = 64;
	p[9] = 6;
	memcpy(p + 12, &src, 4);
	memcpy(p + 16, &dst, 4);
	p[20] = sport >> 8, p[21] = sport & 0xff;
	p[22] = dport >> 8, p[23] = dport & 0xff;
	p[32] = 5 << 4;
	p[33] = flags;
}

static void socket_setup(struct sock *s, __u16 local, __u16 remote)
{
	memset(s, 0, sizeof(*s));
	s->__sk_common.skc_family = 2;
	s->__sk_common.skc_num = local;
	s->__sk_common.skc_dport = bpf_htons(remote);
	s->__sk_common.skc_daddr = ip4(198, 51, 100, 2);
	s->__sk_common.skc_rcv_saddr = ip4(198, 51, 100, 1);
	s->__sk_common.skc_net.net = &net;
	s->sk_protocol = 6;
#ifdef NPD_SOCKET_LIFECYCLE
	s->__sk_common.skc_state = 2; /* TCP_SYN_SENT */
	s->sk_socket = &sockobj;
#endif
	readable(s, sizeof(*s));
}

static void scene(void)
{
	map_init(&npd_conns, sizeof(__u64), sizeof(struct conn), 64);
	map_init(&npd_tuples, sizeof(struct tuple), sizeof(struct index), 64);
	map_init(&npd_pids, sizeof(__u32), sizeof(struct proc), 8);
	map_init(&npd_lost, sizeof(__u32), sizeof(__u64), 4);
	map_init(&npd_unparsed, sizeof(__u32), sizeof(__u64), 4);

	memset(&net, 0, sizeof(net));
	memset(&dev, 0, sizeof(dev));
	memset(&current_task, 0, sizeof(current_task));
	memset(&cred, 0, sizeof(cred));
	memset(&out_skb, 0, sizeof(out_skb));
	memset(&in_skb, 0, sizeof(in_skb));
	current_task.cred = &cred;
	current_task.group_leader = &current_task;
	net.ns.inum = 0; /* own_netns is zero in the harness */
	dev.ifindex = 3;
	dev.nd_net.net = &net;
	readable(&net, sizeof(net));
	readable(&dev, sizeof(dev));
	readable(&current_task, sizeof(current_task));
	readable(&cred, sizeof(cred));
	readable(&sockobj, sizeof(sockobj));
	readable(&out_skb, sizeof(out_skb));
	readable(&in_skb, sizeof(in_skb));
	readable(packet, sizeof(packet));

	struct proc p = { .start = 0 };

	bpf_map_update_elem(&npd_pids, &current_tgid, &p, BPF_ANY);
}

/* The key of the address index for a connection from 198.51.100.1:port to
 * 198.51.100.2:443, exactly as the programs build it from the packet. */
static struct tuple tuple_key(__u16 port)
{
	struct tuple t = { .family = 4, .sport = port, .dport = 443 };
	__be32 local = ip4(198, 51, 100, 1), peer = ip4(198, 51, 100, 2);

	memcpy(t.saddr, &local, 4);
	memcpy(t.daddr, &peer, 4);
	return t;
}

static int events_of_kind(__u32 kind)
{
	int n = 0;

	for (int i = 0; i < nemitted; i++)
		if (emitted[i].kind == kind)
			n++;
	return n;
}

/* An answer of the peer to the SYN of s. */
static void answer(struct sock *s, __u8 flags)
{
	in_skb = (struct sk_buff){ .dev = &dev, .sk = NULL, .head = packet, .data = packet,
				   .network_header = 0, .len = 40, .data_len = 0 };
	build(packet, s->__sk_common.skc_daddr, s->__sk_common.skc_rcv_saddr,
	      bpf_ntohs(s->__sk_common.skc_dport), s->__sk_common.skc_num, flags);
	npd_receive(&in_skb);
}

/* Open a connection and send its SYN. */
static void open_connection(struct sock *s, __u16 local, __u16 remote)
{
	socket_setup(s, local, remote);
	npd_state(s, 7, 2); /* CLOSE -> SYN_SENT */
	out_skb = (struct sk_buff){ .dev = &dev, .sk = s, .head = packet, .data = packet + 20,
				    .network_header = 0, .len = 40, .data_len = 0 };
	build(packet, s->__sk_common.skc_rcv_saddr, s->__sk_common.skc_daddr, local, remote, 0x02);
	npd_xmit(&out_skb, &dev);
}

/* ----------------------------------------------------------- scenarios */

static int failures;

static void check(const char *what, bool ok, const char *detail)
{
	printf("%-22s %-6s %s\n", what, ok ? "ok" : "FAILED", detail);
	if (!ok)
		failures++;
}

/* A live connection attributes the answer. */
static void scenario_control(void)
{
	nemitted = npool = 0;
	open_connection(&sk, 40000, 443);
	answer(&sk, 0x12); /* SYN-ACK */
	check("control", events_of_kind(EV_RX) == 1, "one answer is attributed");
}

#ifdef NPD_SOCKET_LIFECYCLE
/* The connection is closed and released, its fields are still readable. */
static void scenario_closed(void)
{
	struct tuple key = tuple_key(40001);

	nemitted = npool = 0;
	open_connection(&sk, 40001, 443);
	sk.__sk_common.skc_state = 7; /* TCP_CLOSE */
	sk.sk_socket = NULL;          /* released */
	answer(&sk, 0x12);
	check("closed", events_of_kind(EV_RX) == 0, "nothing is attributed");
	check("closed: index", bpf_map_lookup_elem(&npd_tuples, &key) == NULL, "the entry is dropped");
}

/* The same, with the socket object still held by its file. */
static void scenario_closed_held(void)
{
	nemitted = npool = 0;
	open_connection(&sk, 40002, 443);
	sk.__sk_common.skc_state = 7; /* TCP_CLOSE */
	answer(&sk, 0x12);
	check("closed, held", events_of_kind(EV_RX) == 0, "nothing is attributed");
}
#endif

/* The memory of the socket cannot be read any more. */
static void scenario_unreadable(void)
{
	nemitted = npool = 0;
	open_connection(&sk, 40003, 443);
	for (int i = 0; i < nregions; i++)
		if (regions[i].lo == (const char *)&sk)
			regions[i].lo = regions[i].hi = NULL; /* nothing is readable there now */
	answer(&sk, 0x12);
	check("unreadable", events_of_kind(EV_RX) == 0 && read_failures > 0, "nothing is attributed");
}

/* Two connections claim the addresses; somebody looks them up while the
 * ambiguity is being published, that is at the first notification. */
static int attributed_while_publishing;

static void read_while_publishing(void)
{
	struct tuple key = tuple_key(40004);
	struct index *ix = bpf_map_lookup_elem(&npd_tuples, &key);

	if (ix && index_conn(&key, ix))
		attributed_while_publishing++;
}

static void second_owner(__u16 port)
{
	struct tuple t = tuple_key(port);
	__u64 key = (__u64)&other;
	struct conn *c;

	socket_setup(&other, port, 443);
	npd_state(&other, 7, 2); /* a second connection with the same addresses */
	c = bpf_map_lookup_elem(&npd_conns, &key);
	if (!c)
		return;
	on_submit = read_while_publishing;
	index_tuple(c, &other, &t);
	on_submit = NULL;
}

static void scenario_ambiguous(void)
{
	nemitted = npool = 0;
	attributed_while_publishing = 0;
	open_connection(&sk, 40004, 443);
	second_owner(40004);
	check("ambiguous, reading", attributed_while_publishing == 0,
	      "nobody attributes while it is published");
	check("ambiguous, marked", events_of_kind(EV_AMBIGUOUS) >= 1, "the owners are told");
}

/* The second registration loses to the first one. */
static void scenario_lost_insert(void)
{
	nemitted = npool = 0;
	open_connection(&sk, 40005, 443);
	second_owner(40005);
	answer(&sk, 0x12);
	check("lost insert", events_of_kind(EV_RX) == 0 && events_of_kind(EV_AMBIGUOUS) >= 1,
	      "nothing is attributed to a single owner");
}

#ifdef NPD_REVALIDATE
/* A read that holds the entry of the owner and has resolved it must not hand
 * out evidence once the addresses turned ambiguous. */
static void scenario_in_flight(void)
{
	struct tuple key = tuple_key(40006);
	struct index *ix;
	struct conn *c;

	nemitted = npool = 0;
	open_connection(&sk, 40006, 443);
	ix = bpf_map_lookup_elem(&npd_tuples, &key);
	c = ix ? index_conn(&key, ix) : 0;
	if (!c) {
		check("ambiguous, in flight", false, "the owner was not resolved");
		return;
	}
	second_owner(40006); /* the addresses turn ambiguous now */
	check("ambiguous, in flight", !still_ours(&key, c->id),
	      "a read that holds the old entry attributes nothing");
}
#endif

/* A read that holds an entry which no longer holds must not undo what another
 * CPU wrote in the meantime: the marker of the ambiguity stays. */
static void scenario_stale_delete(void)
{
	struct tuple key = tuple_key(40007);
	__u64 sk_key = (__u64)&sk;
	struct index *ix, *now;
	struct conn *c;

	nemitted = npool = 0;
	open_connection(&sk, 40007, 443);
	ix = bpf_map_lookup_elem(&npd_tuples, &key); /* the entry of the owner */
	c = bpf_map_lookup_elem(&npd_conns, &sk_key);
	if (!ix || !c) {
		check("stale read, marker", false, "the owner was not registered");
		return;
	}
	c->cookie ^= 0xff;    /* the entry no longer describes the socket */
	second_owner(40007);  /* the marker is written meanwhile */
	index_conn(&key, ix); /* the read drops what it holds */
	now = bpf_map_lookup_elem(&npd_tuples, &key);
	check("stale read, marker", now && now->id == 0, "the marker of the ambiguity survives");
}

int main(void)
{
	scene();
	scenario_control();
#ifdef NPD_SOCKET_LIFECYCLE
	scenario_closed();
	scenario_closed_held();
#endif
	scenario_unreadable();
	scenario_ambiguous();
	scenario_lost_insert();
#ifdef NPD_REVALIDATE
	scenario_in_flight();
#endif
	scenario_stale_delete();
	printf("%s\n", failures ? "FAILED" : "PASS");
	return failures ? 1 : 0;
}
