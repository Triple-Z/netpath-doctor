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
//   ambiguous, after compare  the ambiguity is published inside the helper
//                      that removes an entry, after the comparison and before
//                      the removal; a third connection registers afterwards
//   close, after compare  the same, in the cleanup that runs when a
//                      connection ends
//   stale read, new owner  another CPU ends the connection and a new one
//                      registers while the read removes the entry
//   conns delete, new connection  a newer connection starts on the same socket
//                      before the removal of the old entry is committed
//   conns delete, committed  the same after it is committed: not followed,
//                      and the trace says that something was lost
//   record full       the record of the addresses claimed twice is full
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
static struct sock sk, other, third;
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
#ifdef NPD_AMBIGUOUS_STATE
	map_init(&npd_ambiguous, sizeof(struct tuple), sizeof(__u64), 64);
#endif
#ifdef NPD_GUARD
	map_init(&npd_guard, sizeof(__u32), sizeof(__u64), 1);
#endif
	{
		__u32 k = 0;
		__u64 v = 0;

		bpf_map_update_elem(&npd_lost, &k, &v, BPF_ANY);
		bpf_map_update_elem(&npd_unparsed, &k, &v, BPF_ANY);
	}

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

static int events_of_kind_from(int from, __u32 kind)
{
	int n = 0;

	for (int i = from; i < nemitted; i++)
		if (emitted[i].kind == kind)
			n++;
	return n;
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

static void dump_events(const char *path);
static int lost_events(void);

/* Every scenario starts from an empty trace: nothing lost, and no ambiguity
 * that could not be remembered. */
static void reset_trace(void)
{
	__u32 k = 0;
	__u64 v = 0;

	bpf_map_update_elem(&npd_lost, &k, &v, BPF_ANY);
	bpf_map_update_elem(&npd_unparsed, &k, &v, BPF_ANY);
#ifdef NPD_GUARD
	bpf_map_update_elem(&npd_guard, &k, &v, BPF_ANY);
#endif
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

/* A connection that registers the same addresses as an earlier one. */
static void claim_again(__u16 port, struct sock *s)
{
	struct tuple t = tuple_key(port);
	__u64 key = (__u64)s;
	struct conn *c;

	socket_setup(s, port, 443);
	npd_state(s, 7, 2); /* CLOSE -> SYN_SENT */
	c = bpf_map_lookup_elem(&npd_conns, &key);
	if (c)
		index_tuple(c, s, &t);
}

/* Another CPU publishes the ambiguity while a caller is inside the helper
 * that removes an entry: after its comparison, before its removal. */
static __u16 interleaved_port;
static struct sock *interleaved_socket;
static bool interleaved_done;
static bool interleaved_ends;

static void publish_at_delete(void *map, const void *key)
{
	struct tuple t = tuple_key(interleaved_port);

	if (interleaved_done || map != (void *)&npd_tuples || memcmp(key, &t, sizeof(t)))
		return;
	interleaved_done = true;
	if (interleaved_ends) {
		/* The connection whose entry is being removed ends meanwhile. */
		__u64 owner_key = (__u64)&sk;
		struct conn *owner = bpf_map_lookup_elem(&npd_conns, &owner_key);

		if (owner)
			forget_tuple(&t, owner->id);
	}
	claim_again(interleaved_port, interleaved_socket);
}

/* A read found the entry stale and removes it; the ambiguity is published in
 * between, and a third connection registers the addresses afterwards. */
static void scenario_compare_then_delete(void)
{
	__u64 sk_key = (__u64)&sk;
	struct conn *c;

	nemitted = npool = 0;
	open_connection(&sk, 40008, 443);
	c = bpf_map_lookup_elem(&npd_conns, &sk_key);
	if (!c) {
		check("ambiguous, after compare", false, "the owner was not registered");
		return;
	}
	c->cookie ^= 0xff; /* the entry no longer describes the socket */

	interleaved_port = 40008;
	interleaved_socket = &other;
	interleaved_ends = false;
	interleaved_done = false;
	on_delete = publish_at_delete;
	answer(&sk, 0x12); /* the read removes the entry it found stale */
	on_delete = NULL;
	if (!interleaved_done) {
		check("ambiguous, after compare", false, "the ambiguity was not published");
		return;
	}

	claim_again(40008, &third); /* a third connection registers the addresses */
	answer(&sk, 0x12);
	check("ambiguous, after compare", events_of_kind(EV_RX) == 0,
	      "the third connection does not get them alone");
	check("ambiguous, told", events_of_kind(EV_AMBIGUOUS) >= 1, "the owners are told");
}

/* The same in the cleanup that runs when a connection ends. */
static void scenario_close_after_compare(void)
{
	nemitted = npool = 0;
	open_connection(&sk, 40009, 443);

	interleaved_port = 40009;
	interleaved_socket = &other;
	interleaved_ends = false;
	interleaved_done = false;
	on_delete = publish_at_delete;
	npd_state(&sk, 2, 7); /* ESTABLISHED -> CLOSE */
	on_delete = NULL;
	if (!interleaved_done) {
		check("close, after compare", false, "the ambiguity was not published");
		return;
	}

	claim_again(40009, &third);
	answer(&sk, 0x12);
	check("close, after compare", events_of_kind(EV_RX) == 0,
	      "the third connection does not get them alone");
}

/* While the read is inside the helper, another CPU ends the connection and a
 * new one registers the addresses: the read must not remove what the new
 * owner wrote, and nobody gets the addresses alone. */
static void scenario_delete_newer_owner(void)
{
	__u64 sk_key = (__u64)&sk;
	struct conn *c;

	nemitted = npool = 0;
	open_connection(&sk, 40011, 443);
	c = bpf_map_lookup_elem(&npd_conns, &sk_key);
	if (!c) {
		check("stale read, new owner", false, "the owner was not registered");
		return;
	}
	c->cookie ^= 0xff; /* the entry no longer describes the socket */

	interleaved_port = 40011;
	interleaved_socket = &other;
	interleaved_ends = true;
	interleaved_done = false;
	on_delete = publish_at_delete;
	answer(&sk, 0x12); /* the read removes the entry it found stale */
	on_delete = NULL;
	if (!interleaved_done) {
		check("stale read, new owner", false, "the other CPU did not run");
		return;
	}

	claim_again(40011, &third);
	answer(&sk, 0x12);
	check("stale read, new owner", events_of_kind(EV_RX) == 0,
	      "the read does not remove the entry of a new owner");
}

#ifdef NPD_AMBIGUOUS_STATE
/* The record of the addresses claimed twice is full: the entry of the index
 * still says so, and no connection gets the addresses alone. */
static void scenario_record_full(void)
{
	struct tuple key = tuple_key(40010);
	struct index *now;

	nemitted = npool = 0;
	for (unsigned port = 41000; port < 41064; port++) {
		struct tuple t = tuple_key(port);
		__u64 v = 1;

		bpf_map_update_elem(&npd_ambiguous, &t, &v, BPF_ANY);
	}
	open_connection(&sk, 40010, 443);
	claim_again(40010, &other); /* the record cannot be written any more */
	claim_again(40010, &third);
	answer(&sk, 0x12);
	now = bpf_map_lookup_elem(&npd_tuples, &key);
	check("record full", events_of_kind(EV_RX) == 0 && now && now->id == 0,
	      "the entry of the index still says so");
}
#endif

/* A newer connection starts on the same socket while a cleanup removes the
 * entry of the connection table. */
static bool start_at_index_delete;  /* before the removal is committed */
static bool start_at_conns_delete;  /* after it is committed */
static bool started;

static void start_connection_at_delete(void *map, const void *key)
{
	(void)key;
	if (started)
		return;
	if (start_at_index_delete && map == (void *)&npd_tuples) {
		started = true;
		npd_state(&sk, 7, 2); /* CLOSE -> SYN_SENT: a newer connection on this socket */
	} else if (start_at_conns_delete && map == (void *)&npd_conns) {
		started = true;
		npd_state(&sk, 7, 2);
	}
}

/* A cleanup that found the entry of a connection stale removes it; a newer
 * connection starts on the same socket before that removal is committed. The
 * newer connection must keep its entry and be followed. */
static void scenario_conns_delete_new_connection(void)
{
	__u64 sk_key = (__u64)&sk;
	struct conn *c;
	int mark;

	nemitted = npool = 0;
	open_connection(&sk, 40013, 443);
	c = bpf_map_lookup_elem(&npd_conns, &sk_key);
	if (!c) {
		check("conns delete, new connection", false, "the owner was not registered");
		return;
	}
	c->cookie ^= 0xff; /* the entry no longer describes the socket */

	start_at_index_delete = true;
	start_at_conns_delete = false;
	started = false;
	on_delete = start_connection_at_delete;
	out_skb = (struct sk_buff){ .dev = &dev, .sk = &sk, .head = packet, .data = packet + 20,
				    .network_header = 0, .len = 40, .data_len = 0 };
	build(packet, sk.__sk_common.skc_rcv_saddr, sk.__sk_common.skc_daddr, 40013, 443, 0x02);
	npd_xmit(&out_skb, &dev); /* finds the entry stale and cleans up */
	on_delete = NULL;
	if (!started) {
		check("conns delete, new connection", false, "the newer connection did not start");
		return;
	}

	/* The connection that started meanwhile must still be followed. */
	mark = nemitted;
	npd_xmit(&out_skb, &dev); /* its SYN */
	check("conns delete, new connection", events_of_kind_from(mark, EV_TX) == 1,
	      "the connection that started meanwhile is still followed");
	dump_events(getenv("NPD_EVENTS_CONNS_DELETE"));
}

/* The same, after the removal was committed: the newer connection cannot take
 * the entry over, it is not followed, and the trace says that something was
 * lost, so that nothing is concluded from its absence. */
static void scenario_conns_delete_committed(void)
{
	__u64 sk_key = (__u64)&sk;
	struct conn *c;
	int mark, before = lost_events();

	nemitted = npool = 0;
	open_connection(&sk, 40014, 443);
	c = bpf_map_lookup_elem(&npd_conns, &sk_key);
	if (!c) {
		check("conns delete, committed", false, "the owner was not registered");
		return;
	}
	c->cookie ^= 0xff; /* the entry no longer describes the socket */

	start_at_index_delete = false;
	start_at_conns_delete = true;
	started = false;
	on_delete = start_connection_at_delete;
	out_skb = (struct sk_buff){ .dev = &dev, .sk = &sk, .head = packet, .data = packet + 20,
				    .network_header = 0, .len = 40, .data_len = 0 };
	build(packet, sk.__sk_common.skc_rcv_saddr, sk.__sk_common.skc_daddr, 40014, 443, 0x02);
	npd_xmit(&out_skb, &dev); /* finds the entry stale and cleans up */
	on_delete = NULL;
	if (!started) {
		check("conns delete, committed", false, "the newer connection did not start");
		return;
	}

	mark = nemitted;
	npd_xmit(&out_skb, &dev); /* its SYN */
	check("conns delete, committed",
	      events_of_kind_from(mark, EV_TX) == 0 && lost_events() > before,
	      "it is not followed, and the trace says that something was lost");
	dump_events(getenv("NPD_EVENTS_CONNS_COMMITTED"));
}

#ifdef NPD_AMBIGUOUS_STATE
/* The record of the ambiguous addresses is full, and the ambiguity is
 * published while an entry is being removed: the entry cannot be marked and
 * the record cannot be written. A third connection must still not get the
 * addresses alone. */
static void scenario_record_full_after_compare(void)
{
	__u64 sk_key = (__u64)&sk;
	struct conn *c;

	nemitted = npool = 0;
	for (unsigned port = 41000; port < 41064; port++) {
		struct tuple t = tuple_key(port);
		__u64 v = 1;

		bpf_map_update_elem(&npd_ambiguous, &t, &v, BPF_ANY);
	}
	open_connection(&sk, 40012, 443);
	c = bpf_map_lookup_elem(&npd_conns, &sk_key);
	if (!c) {
		check("record full, after compare", false, "the owner was not registered");
		return;
	}
	c->cookie ^= 0xff; /* the entry no longer describes the socket */

	interleaved_port = 40012;
	interleaved_socket = &other;
	interleaved_ends = false;
	interleaved_done = false;
	on_delete = publish_at_delete;
	answer(&sk, 0x12); /* the read removes the entry it found stale */
	on_delete = NULL;
	if (!interleaved_done) {
		check("record full, after compare", false, "the ambiguity was not published");
		return;
	}
	check("record full, after compare", events_of_kind(EV_RX) == 0,
	      "the third connection does not get them alone");
	dump_events(getenv("NPD_EVENTS_RECORD_FULL"));
}
#endif

/* The events of a scenario as the helper would deliver them, so that the
 * final text and JSON can be checked on what the programs really emitted. */
static const char *addr_of(char *out, size_t n, __u8 family, const __u8 *a, __u16 port)
{
	if (family == 4)
		snprintf(out, n, "%u.%u.%u.%u:%u", a[0], a[1], a[2], a[3], port);
	else
		snprintf(out, n, "[%u:%u::%u]:%u", a[0], a[1], a[14], port);
	return out;
}

static int lost_events(void)
{
	__u32 k = 0;
	__u64 *n = bpf_map_lookup_elem(&npd_lost, &k);

	return n ? (int)*n : 0;
}

static void dump_events(const char *path)
{
	static const char *kinds[] = { "", "state", "drop", "tx", "rx", "ambiguous" };
	char src[64], dst[64];
	FILE *f;

	if (!path || !(f = fopen(path, "w")))
		return;
	fprintf(f, "{\"lost\":%d,\"events\":[", lost_events());
	for (int i = 0; i < nemitted; i++) {
		struct event *e = &emitted[i];

		fprintf(f, "%s{\"kind\":\"%s\",\"ts\":%llu,\"conn\":%llu", i ? "," : "",
			e->kind <= 5 ? kinds[e->kind] : "", (unsigned long long)e->ts, (unsigned long long)e->conn);
		if (e->kind == EV_STATE)
			fprintf(f, ",\"pid\":%u,\"comm\":\"%s\",\"cookie\":%llu,\"same_netns\":%s",
				e->tgid, (const char *)e->comm, (unsigned long long)e->cookie,
				e->same_netns ? "true" : "false");
		fprintf(f, ",\"old\":%u,\"new\":%u,\"errno\":%u,\"retrans\":%u",
			e->oldstate, e->newstate, e->err, e->retrans);
		fprintf(f, ",\"src\":\"%s\",\"dst\":\"%s\"",
			addr_of(src, sizeof(src), e->family, e->saddr, e->sport),
			addr_of(dst, sizeof(dst), e->family, e->daddr, e->dport));
		fprintf(f, ",\"flags\":%u,\"ifindex\":%u", e->tcp_flags, e->ifindex);
		if (e->kind == EV_DROP)
			fprintf(f, ",\"dir\":\"%s\",\"reason\":\"NETFILTER_DROP\"",
				e->ingress ? "ingress" : "egress");
		fprintf(f, "}");
	}
	fprintf(f, "]}\n");
	fclose(f);
}

int main(void)
{
	scene();
	reset_trace();
	scenario_control();
#ifdef NPD_SOCKET_LIFECYCLE
	reset_trace();
	scenario_closed();
	reset_trace();
	scenario_closed_held();
#endif
	reset_trace();
	scenario_unreadable();
	reset_trace();
	scenario_ambiguous();
	reset_trace();
	scenario_lost_insert();
#ifdef NPD_REVALIDATE
	reset_trace();
	scenario_in_flight();
#endif
	reset_trace();
	scenario_stale_delete();
	reset_trace();
	scenario_compare_then_delete();
	reset_trace();
	scenario_close_after_compare();
	reset_trace();
	scenario_delete_newer_owner();
	reset_trace();
	scenario_conns_delete_new_connection();
	reset_trace();
	scenario_conns_delete_committed();
#ifdef NPD_AMBIGUOUS_STATE
	reset_trace();
	scenario_record_full();
	reset_trace();
	scenario_record_full_after_compare();
#endif
	printf("%s\n", failures ? "FAILED" : "PASS");
	return failures ? 1 : 0;
}
