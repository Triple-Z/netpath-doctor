// SPDX-License-Identifier: MIT OR GPL-2.0-only
// Observation-only tp_btf programs for the T0 feasibility experiment.
#include <linux/bpf.h>
#include <linux/types.h>
#include <stdbool.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual MIT/GPL";

// Only the kernel fields that are read, relocated through CO-RE.
#define CORE __attribute__((preserve_access_index))
struct ns_common { unsigned int inum; } CORE;
struct net { struct ns_common ns; } CORE;
typedef struct { struct net *net; } CORE possible_net_t;
struct net_device { int ifindex; possible_net_t nd_net; } CORE;
struct in6_addr { __u8 b[16]; };
struct sock_common {
	__be32 skc_daddr;
	__be32 skc_rcv_saddr;
	__be16 skc_dport;
	__u16 skc_num;
	unsigned short skc_family;
	possible_net_t skc_net;
	struct in6_addr skc_v6_daddr;
	struct in6_addr skc_v6_rcv_saddr;
} CORE;
struct sock { struct sock_common __sk_common; __u16 sk_protocol; } CORE;
struct sk_buff {
	struct sock *sk;
	struct net_device *dev;
	__u16 network_header;
	unsigned char *head, *data;
} CORE;

enum event_kind { EV_STATE = 1, EV_DROP = 2, EV_TX = 3, EV_RX = 4 };

struct event {
	__u64 ts;
	__u64 sk;		// correlation key; user space must never print it
	__u32 kind;
	__u32 tgid;		// only meaningful for CLOSE -> SYN_SENT
	__u32 ifindex;
	__u32 netns;
	__u32 reason;
	__u16 sport, dport;	// host order
	__u8 family;		// 4 or 6
	__u8 tcp_flags;
	__u8 oldstate, newstate;
	__u8 saddr[16], daddr[16];
	__u8 comm[16];
};
const struct event *unused_event __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} npd_events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} npd_lost SEC(".maps");

volatile const __u32 want_netns;	// 0: every namespace
volatile const __u16 want_port;		// 0: every port
volatile const __u32 wake_bytes;	// 0: wake the reader for every event
volatile const __u64 reason_mask[4];	// bit n: report drop reason n

// Waking the reader per event costs far more than the programs themselves, so
// it is only woken once enough is buffered; it also polls on a timer.
static __always_inline void submit(struct event *e)
{
	__u64 flags = 0;

	if (wake_bytes)
		flags = bpf_ringbuf_query(&npd_events, BPF_RB_AVAIL_DATA) >= wake_bytes ?
				BPF_RB_FORCE_WAKEUP : BPF_RB_NO_WAKEUP;
	bpf_ringbuf_submit(e, flags);
}

struct pkt {
	__u8 family, flags;
	__u16 sport, dport;
	__u8 saddr[16], daddr[16];
};

static __always_inline struct event *reserve(__u32 kind)
{
	struct event *e = bpf_ringbuf_reserve(&npd_events, sizeof(*e), 0);
	if (!e) {
		__u32 k = 0;
		__u64 *n = bpf_map_lookup_elem(&npd_lost, &k);
		if (n)
			(*n)++;
		return 0;
	}
	__builtin_memset(e, 0, sizeof(*e));
	e->ts = bpf_ktime_get_ns();
	e->kind = kind;
	return e;
}

static __always_inline bool parse_tcp(const unsigned char *l3, struct pkt *p)
{
	__u8 h[40], t[14];
	__u32 off;

	if (bpf_probe_read_kernel(h, 20, l3))
		return false;
	if ((h[0] >> 4) == 4) {
		if (h[9] != 6 || ((h[6] & 0x1f) | h[7]))
			return false;
		p->family = 4;
		off = (h[0] & 0xf) * 4;
		__builtin_memcpy(p->saddr, h + 12, 4);
		__builtin_memcpy(p->daddr, h + 16, 4);
	} else if ((h[0] >> 4) == 6) {
		if (h[6] != 6 || bpf_probe_read_kernel(h, 40, l3))
			return false;
		p->family = 6;
		off = 40;
		__builtin_memcpy(p->saddr, h + 8, 16);
		__builtin_memcpy(p->daddr, h + 24, 16);
	} else {
		return false;
	}
	if (bpf_probe_read_kernel(t, sizeof(t), l3 + off))
		return false;
	p->sport = (__u16)t[0] << 8 | t[1];
	p->dport = (__u16)t[2] << 8 | t[3];
	p->flags = t[13];
	return !want_port || p->sport == want_port || p->dport == want_port;
}

static __always_inline void emit_pkt(__u32 kind, struct pkt *p, __u32 ifindex,
				     __u32 netns, __u32 reason, __u64 sk)
{
	struct event *e = reserve(kind);
	if (!e)
		return;
	e->sk = sk;
	e->ifindex = ifindex;
	e->netns = netns;
	e->reason = reason;
	e->sport = p->sport;
	e->dport = p->dport;
	e->family = p->family;
	e->tcp_flags = p->flags;
	__builtin_memcpy(e->saddr, p->saddr, 16);
	__builtin_memcpy(e->daddr, p->daddr, 16);
	submit(e);
}

static __always_inline int device_event(__u32 kind, const struct sk_buff *skb,
					const struct net_device *dev,
					const unsigned char *l3)
{
	struct pkt p = {};
	__u32 netns = dev->nd_net.net->ns.inum;

	if (want_netns && netns != want_netns)
		return 0;
	if (!parse_tcp(l3, &p) || !(p.flags & 0x06)) // SYN or RST only
		return 0;
	emit_pkt(kind, &p, dev->ifindex, netns, 0, (__u64)skb->sk);
	return 0;
}

SEC("tp_btf/net_dev_start_xmit")
int BPF_PROG(npd_xmit, struct sk_buff *skb, struct net_device *dev)
{
	return device_event(EV_TX, skb, dev, skb->head + skb->network_header);
}

// The network header offset is not reset yet at this tracepoint, but data
// already points at L3.
SEC("tp_btf/netif_receive_skb")
int BPF_PROG(npd_receive, struct sk_buff *skb)
{
	return device_event(EV_RX, skb, skb->dev, skb->data);
}

SEC("tp_btf/kfree_skb")
int BPF_PROG(npd_drop, struct sk_buff *skb, void *location, __u32 reason)
{
	struct net_device *dev;
	struct sock *sk;
	struct pkt p = {};
	__u32 netns = 0, ifindex = 0, word = reason >> 6;

	barrier_var(word); // keep the bounds check where the verifier sees it
	if (word >= 4 || !(reason_mask[word] & (1ULL << (reason & 63))))
		return 0;
	dev = BPF_CORE_READ(skb, dev);
	sk = BPF_CORE_READ(skb, sk);
	if (dev) {
		netns = BPF_CORE_READ(dev, nd_net.net, ns.inum);
		ifindex = BPF_CORE_READ(dev, ifindex);
	} else if (sk) {
		netns = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
	}
	if (want_netns && netns != want_netns)
		return 0;
	if (!parse_tcp(BPF_CORE_READ(skb, head) + BPF_CORE_READ(skb, network_header), &p))
		return 0;
	emit_pkt(EV_DROP, &p, ifindex, netns, reason, (__u64)sk);
	return 0;
}

SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(npd_state, struct sock *sk, int oldstate, int newstate)
{
	struct event *e;
	__u16 sport, dport;
	__u32 netns;

	if (sk->sk_protocol != 6)
		return 0;
	netns = sk->__sk_common.skc_net.net->ns.inum;
	if (want_netns && netns != want_netns)
		return 0;
	sport = sk->__sk_common.skc_num;
	dport = bpf_ntohs(sk->__sk_common.skc_dport);
	if (want_port && sport != want_port && dport != want_port)
		return 0;
	e = reserve(EV_STATE);
	if (!e)
		return 0;
	e->sk = (__u64)sk;
	e->netns = netns;
	e->sport = sport;
	e->dport = dport;
	e->oldstate = oldstate;
	e->newstate = newstate;
	e->tgid = bpf_get_current_pid_tgid() >> 32;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	if (sk->__sk_common.skc_family == 2) {
		e->family = 4;
		BPF_CORE_READ_INTO((__be32 *)e->saddr, sk, __sk_common.skc_rcv_saddr);
		BPF_CORE_READ_INTO((__be32 *)e->daddr, sk, __sk_common.skc_daddr);
	} else {
		e->family = 6;
		BPF_CORE_READ_INTO((struct in6_addr *)e->saddr, sk, __sk_common.skc_v6_rcv_saddr);
		BPF_CORE_READ_INTO((struct in6_addr *)e->daddr, sk, __sk_common.skc_v6_daddr);
	}
	submit(e);
	return 0;
}
