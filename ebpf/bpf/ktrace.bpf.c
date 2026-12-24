//go:build ignore

// SPDX-License-Identifier: MIT OR GPL-2.0-only
//
// Observation-only programs of netpath-doctor-ebpf. All of them are tp_btf:
// they can neither drop, change nor redirect a packet. A connection is only
// reported when one of the processes in npd_pids opened it, so a caller never
// learns about the traffic of anybody else.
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
typedef struct { __s64 counter; } CORE atomic64_t;
typedef struct { __u32 val; } CORE kuid_t;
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
	atomic64_t skc_cookie;
} CORE;
struct sock {
	struct sock_common __sk_common;
	__u16 sk_protocol;
	int sk_err;
	kuid_t sk_uid;		// file system UID of the process that made the socket
} CORE;
struct tcp_sock { __u32 total_retrans; } CORE;
struct sk_buff {
	struct sock *sk;
	struct net_device *dev;
	__be16 protocol;
	__u16 network_header;
	unsigned char *head, *data;
} CORE;
struct cred {
	kuid_t uid;
	kuid_t suid;
	kuid_t euid;
	kuid_t fsuid;
} CORE;
struct task_struct { struct cred *cred; } CORE;

enum event_kind { EV_STATE = 1, EV_DROP = 2, EV_TX = 3, EV_RX = 4 };
enum { TCP_ESTABLISHED = 1, TCP_SYN_SENT = 2, TCP_SYN_RECV = 3, TCP_CLOSE = 7 };
enum { FLAG_SYN = 0x02, FLAG_RST = 0x04 };

struct event {
	__u64 ts;
	__u64 conn;		// serial number, never a kernel address
	__u64 cookie;
	__u32 kind;
	__u32 tgid;
	__u32 ifindex;
	__u32 reason;
	__u32 retrans;
	__u32 err;
	__u16 sport, dport;	// host order
	__u8 family;		// 4 or 6
	__u8 tcp_flags;
	__u8 oldstate, newstate;
	__u8 same_netns;
	__u8 ingress;
	__u8 pad[6];
	__u8 saddr[16], daddr[16];
	__u8 comm[16];
};
const struct event *unused_event __attribute__((unused));

// Addresses as they are in the packet header, sender first.
struct tuple {
	__u8 saddr[16], daddr[16];
	__u16 sport, dport;	// host order
	__u32 family;
};

struct conn {
	__u64 id;
	struct tuple wire;	// of the first SYN; family 0 until then
	struct tuple sock;	// as the socket sees it, when NAT changed the packet
	__u32 open_family;	// the peer of the socket when it was opened
	__u16 open_dport;
	__u8 open_daddr[16];
	__u8 simopen;		// went through SYN_RECV: an active simultaneous open
	__u8 pad[5];
};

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

// TCP packets these programs could not read. Such a packet may have been the
// answer or the drop that is missing from the events, so "not seen" proves
// nothing while this is above zero.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} npd_unparsed SEC(".maps");

// Processes to follow, filled before anything is attached.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u8);
} npd_pids SEC(".maps");

// Open connections by socket. The kernel reuses socket memory quickly, so the
// entry is removed as soon as the socket closes.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64);
	__type(value, struct conn);
} npd_conns SEC(".maps");

// Outgoing tuples of open connections: an arriving packet has no socket yet.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct tuple);
	__type(value, __u64);
} npd_tuples SEC(".maps");

volatile const __u32 own_netns;		// network namespace of the helper
volatile const __u32 only_uid;		// ignored when any_uid is set
volatile const bool any_uid;
volatile const __u32 wake_bytes;	// buffered bytes that wake the reader
volatile const __u64 reason_mask[4];	// bit n: report drop reason n
__u64 last_id;

static __always_inline void count_lost(void)
{
	__u32 k = 0;
	__u64 *n = bpf_map_lookup_elem(&npd_lost, &k);

	if (n)
		(*n)++;
}

static __always_inline void count_unparsed(void)
{
	__u32 k = 0;
	__u64 *n = bpf_map_lookup_elem(&npd_unparsed, &k);

	if (n)
		(*n)++;
}

static __always_inline struct event *reserve(__u32 kind, __u64 conn)
{
	struct event *e = bpf_ringbuf_reserve(&npd_events, sizeof(*e), 0);

	if (!e) {
		count_lost();
		return 0;
	}
	__builtin_memset(e, 0, sizeof(*e));
	e->ts = bpf_ktime_get_ns();
	e->kind = kind;
	e->conn = conn;
	return e;
}

// Waking the reader per event costs far more than the programs themselves, so
// it is only woken once enough is buffered; it also polls on a timer.
static __always_inline void submit(struct event *e)
{
	bpf_ringbuf_submit(e, bpf_ringbuf_query(&npd_events, BPF_RB_AVAIL_DATA) >= wake_bytes ?
				      BPF_RB_FORCE_WAKEUP : BPF_RB_NO_WAKEUP);
}

// peer_of reads the address and port the socket is connected to.
static __always_inline void peer_of(struct sock *sk, __u32 *family, __u16 *dport, __u8 *daddr)
{
	*dport = bpf_ntohs(sk->__sk_common.skc_dport);
	if (sk->__sk_common.skc_family == 2) {
		*family = 4;
		BPF_CORE_READ_INTO((__be32 *)daddr, sk, __sk_common.skc_daddr);
	} else {
		*family = 6;
		BPF_CORE_READ_INTO((struct in6_addr *)daddr, sk, __sk_common.skc_v6_daddr);
	}
}

// same_socket reports whether sk is still the socket that was opened. The
// kernel reuses socket memory for other connections, in this namespace and in
// others; those have another peer.
static __always_inline bool same_socket(struct sock *sk, const struct conn *c)
{
	__u8 daddr[16] = {};
	__u32 family;
	__u16 dport;

	peer_of(sk, &family, &dport, daddr);
	return family == c->open_family && dport == c->open_dport &&
	       !__builtin_memcmp(daddr, c->open_daddr, sizeof(daddr));
}

static __always_inline void sock_addrs(struct sock *sk, struct event *e)
{
	e->sport = sk->__sk_common.skc_num;
	e->dport = bpf_ntohs(sk->__sk_common.skc_dport);
	if (sk->__sk_common.skc_family == 2) {
		e->family = 4;
		BPF_CORE_READ_INTO((__be32 *)e->saddr, sk, __sk_common.skc_rcv_saddr);
		BPF_CORE_READ_INTO((__be32 *)e->daddr, sk, __sk_common.skc_daddr);
	} else {
		e->family = 6;
		BPF_CORE_READ_INTO((struct in6_addr *)e->saddr, sk, __sk_common.skc_v6_rcv_saddr);
		BPF_CORE_READ_INTO((struct in6_addr *)e->daddr, sk, __sk_common.skc_v6_daddr);
	}
}

// own_process reports whether the calling process still has the credentials of
// the user the helper works for. A program that execs a set-uid binary keeps
// its real UID and changes the others; it must not be followed any more.
static __always_inline bool own_process(__u32 uid)
{
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	struct cred *c;

	if (!t)
		return false;
	c = BPF_CORE_READ(t, cred);
	if (!c)
		return false;
	return BPF_CORE_READ(c, uid.val) == uid && BPF_CORE_READ(c, euid.val) == uid &&
	       BPF_CORE_READ(c, suid.val) == uid && BPF_CORE_READ(c, fsuid.val) == uid;
}

// forget_tuple removes the index entry of a tuple, unless another connection
// has taken it over in the meantime.
static __always_inline void forget_tuple(const struct tuple *t, __u64 id)
{
	__u64 *cur;

	if (!t->family)
		return;
	cur = bpf_map_lookup_elem(&npd_tuples, t);
	if (cur && *cur == id)
		bpf_map_delete_elem(&npd_tuples, t);
}

// The kernel skips a program that interrupts itself on the same CPU, so the end
// of a connection can be missed. A socket that starts a new life then still has
// the old entry, which must not be mistaken for its own.
static __always_inline void forget(struct sock *sk)
{
	__u64 key = (__u64)sk;
	struct conn *c = bpf_map_lookup_elem(&npd_conns, &key);

	if (c) {
		forget_tuple(&c->wire, c->id);
		forget_tuple(&c->sock, c->id);
	}
	bpf_map_delete_elem(&npd_conns, &key);
}

// open_conn runs in the context of connect(), the only moment at which the
// current process is known to be the owner.
static __always_inline int open_conn(struct sock *sk, int oldstate)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	__u32 uid = (__u32)bpf_get_current_uid_gid();	// the low half is the UID
	__u64 key = (__u64)sk;
	struct conn c = {};
	struct conn *old;
	struct event *e;

	if (!bpf_map_lookup_elem(&npd_pids, &tgid) || sk->sk_protocol != 6 ||
	    (!any_uid && (uid != only_uid || !own_process(only_uid) ||
			  BPF_CORE_READ(sk, sk_uid.val) != only_uid))) {
		forget(sk);
		return 0;
	}
	// The socket memory may be that of a connection whose end was missed.
	old = bpf_map_lookup_elem(&npd_conns, &key);
	if (old) {
		forget_tuple(&old->wire, old->id);
		forget_tuple(&old->sock, old->id);
	}
	c.id = __sync_fetch_and_add(&last_id, 1) + 1;
	peer_of(sk, &c.open_family, &c.open_dport, c.open_daddr);
	if (bpf_map_update_elem(&npd_conns, &key, &c, BPF_ANY)) {
		count_lost();
		return 0;
	}
	e = reserve(EV_STATE, c.id);
	if (!e)
		return 0;
	e->oldstate = oldstate;
	e->newstate = TCP_SYN_SENT;
	e->tgid = tgid;
	e->cookie = BPF_CORE_READ(sk, __sk_common.skc_cookie.counter);
	e->same_netns = sk->__sk_common.skc_net.net->ns.inum == own_netns;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	sock_addrs(sk, e);
	submit(e);
	return 0;
}

SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(npd_state, struct sock *sk, int oldstate, int newstate)
{
	__u64 key = (__u64)sk;
	struct event *e;
	struct conn *c;

	if (newstate == TCP_SYN_SENT)
		return open_conn(sk, oldstate);
	if (newstate != TCP_SYN_RECV && newstate != TCP_ESTABLISHED && newstate != TCP_CLOSE)
		return 0;
	c = bpf_map_lookup_elem(&npd_conns, &key);
	if (!c)
		return 0;
	// The entry may belong to a connection whose end was missed and whose
	// memory now serves another one.
	if (!same_socket(sk, c)) {
		forget(sk);
		return 0;
	}
	if (newstate == TCP_SYN_RECV) {
		// An accepted connection has no entry; a socket that has one is an
		// active simultaneous open, which stays.
		c->simopen = 1;
		return 0;
	}
	if (newstate == TCP_ESTABLISHED && oldstate != TCP_SYN_SENT &&
	    !(oldstate == TCP_SYN_RECV && c->simopen)) {
		forget(sk);
		return 0;
	}
	e = reserve(EV_STATE, c->id);
	if (e) {
		e->oldstate = oldstate;
		e->newstate = newstate;
		e->err = sk->sk_err;
		e->retrans = BPF_CORE_READ((struct tcp_sock *)sk, total_retrans);
		sock_addrs(sk, e);
		submit(e);
	}
	if (newstate == TCP_CLOSE) {
		forget_tuple(&c->wire, c->id);
		forget_tuple(&c->sock, c->id);
		bpf_map_delete_elem(&npd_conns, &key);
	}
	return 0;
}

// What parse_tcp returns.
enum { PARSE_OTHER = 0, PARSE_OK = 1, PARSE_UNSUPPORTED = 2 };

static __always_inline bool extension_header(__u8 next)
{
	switch (next) {
	case 0:		// hop by hop
	case 43:	// routing
	case 44:	// fragment
	case 51:	// authentication
	case 60:	// destination options
	case 135:	// mobility
	case 139:	// host identity
	case 140:	// shim6
		return true;
	}
	return false;
}

// parse_tcp reads the addresses and the flags of a TCP packet. It returns
// PARSE_UNSUPPORTED for a TCP packet whose header it cannot reach, so that the
// caller can record that something was not seen.
static __always_inline int parse_tcp(const unsigned char *l3, struct tuple *t, __u8 *flags)
{
	__u8 h[40], tcp[14], ext[8], next;
	__u32 off;
	int i;

	if (bpf_probe_read_kernel(h, 20, l3))
		return PARSE_OTHER;
	if ((h[0] >> 4) == 4) {
		if (h[9] != 6 || (h[0] & 0xf) < 5)
			return PARSE_OTHER;
		if (((h[6] & 0x1f) << 8) | h[7])
			return PARSE_UNSUPPORTED;	// not the first fragment
		t->family = 4;
		off = (h[0] & 0xf) * 4;
		__builtin_memcpy(t->saddr, h + 12, 4);
		__builtin_memcpy(t->daddr, h + 16, 4);
	} else if ((h[0] >> 4) == 6) {
		if (bpf_probe_read_kernel(h, 40, l3))
			return PARSE_OTHER;
		t->family = 6;
		off = 40;
		next = h[6];
		__builtin_memcpy(t->saddr, h + 8, 16);
		__builtin_memcpy(t->daddr, h + 24, 16);
		// Walk the extension headers, four at most.
		for (i = 0; i < 4 && next != 6; i++) {
			if (!extension_header(next))
				return PARSE_OTHER;
			if (bpf_probe_read_kernel(ext, sizeof(ext), l3 + off))
				return PARSE_UNSUPPORTED;
			off += next == 44 ? 8 : next == 51 ? ((__u32)ext[1] + 2) * 4 : ((__u32)ext[1] + 1) * 8;
			if (off > 8192)
				return PARSE_UNSUPPORTED;
			next = ext[0];
		}
		if (next != 6)
			return PARSE_UNSUPPORTED;
	} else {
		return PARSE_OTHER;
	}
	if (bpf_probe_read_kernel(tcp, sizeof(tcp), l3 + off))
		return PARSE_UNSUPPORTED;
	t->sport = (__u16)tcp[0] << 8 | tcp[1];
	t->dport = (__u16)tcp[2] << 8 | tcp[3];
	*flags = tcp[13];
	return PARSE_OK;
}

static __always_inline __u64 *lookup_reply(const struct tuple *t)
{
	struct tuple r = { .sport = t->dport, .dport = t->sport, .family = t->family };

	__builtin_memcpy(r.saddr, t->daddr, 16);
	__builtin_memcpy(r.daddr, t->saddr, 16);
	return bpf_map_lookup_elem(&npd_tuples, &r);
}

static __always_inline void emit_packet(__u32 kind, __u64 conn, const struct tuple *t,
					__u8 flags, __u32 ifindex, __u32 reason, bool ingress)
{
	struct event *e = reserve(kind, conn);

	if (!e)
		return;
	e->ifindex = ifindex;
	e->reason = reason;
	e->ingress = ingress;
	e->sport = t->sport;
	e->dport = t->dport;
	e->family = t->family;
	e->tcp_flags = flags;
	__builtin_memcpy(e->saddr, t->saddr, 16);
	__builtin_memcpy(e->daddr, t->daddr, 16);
	submit(e);
}

// index_tuple makes a tuple of an open connection recognisable. Two
// connections can claim the same addresses on different devices or in
// different routing domains; from then on no packet is attributed to either.
static __always_inline void index_tuple(struct conn *c, const struct tuple *t)
{
	__u64 *cur = bpf_map_lookup_elem(&npd_tuples, t);

	if (cur) {
		if (*cur != c->id)
			bpf_map_delete_elem(&npd_tuples, t);
		return;
	}
	if (bpf_map_update_elem(&npd_tuples, t, &c->id, BPF_NOEXIST))
		count_lost();
}

// remember_tuple makes the replies to a SYN recognisable, before and after a
// possible address translation on the way back.
static __always_inline void remember_tuple(struct conn *c, struct sock *sk, const struct tuple *wire)
{
	struct tuple s = {};

	if (c->wire.family)
		return;
	c->wire = *wire;
	index_tuple(c, wire);
	s.family = wire->family;
	s.sport = sk->__sk_common.skc_num;
	s.dport = bpf_ntohs(sk->__sk_common.skc_dport);
	if (s.family == 4) {
		BPF_CORE_READ_INTO((__be32 *)s.saddr, sk, __sk_common.skc_rcv_saddr);
		BPF_CORE_READ_INTO((__be32 *)s.daddr, sk, __sk_common.skc_daddr);
	} else {
		BPF_CORE_READ_INTO((struct in6_addr *)s.saddr, sk, __sk_common.skc_v6_rcv_saddr);
		BPF_CORE_READ_INTO((struct in6_addr *)s.daddr, sk, __sk_common.skc_v6_daddr);
	}
	if (__builtin_memcmp(&s, wire, sizeof(s))) {
		c->sock = s;
		index_tuple(c, &s);
	}
}

// Runs for every packet sent: most of them leave at the first two checks.
SEC("tp_btf/net_dev_start_xmit")
int BPF_PROG(npd_xmit, struct sk_buff *skb, struct net_device *dev)
{
	struct sock *sk = skb->sk;
	__u64 key = (__u64)sk;
	struct tuple t = {};
	struct conn *c;
	__u8 flags = 0;
	int rc;

	if (!sk)
		return 0;
	c = bpf_map_lookup_elem(&npd_conns, &key);
	if (!c || dev->nd_net.net->ns.inum != own_netns)
		return 0;
	rc = parse_tcp(skb->head + skb->network_header, &t, &flags);
	if (rc == PARSE_UNSUPPORTED)
		count_unparsed();
	if (rc != PARSE_OK || !(flags & (FLAG_SYN | FLAG_RST)))
		return 0;
	if (!same_socket(sk, c)) {
		forget(sk);
		return 0;
	}
	if (flags & FLAG_SYN)
		remember_tuple(c, sk, &t);
	emit_packet(EV_TX, c->id, &t, flags, dev->ifindex, 0, false);
	return 0;
}

// Runs for every packet received. The network header offset is not reset yet
// at this tracepoint, but data already points at L3; a VLAN tag that the
// kernel has not removed yet is still in front of it.
SEC("tp_btf/netif_receive_skb")
int BPF_PROG(npd_receive, struct sk_buff *skb)
{
	struct net_device *dev = skb->dev;
	const unsigned char *l3 = skb->data;
	struct tuple t = {};
	__be16 proto = BPF_CORE_READ(skb, protocol);
	__u8 flags = 0, tag[4];
	__u64 *id;
	int rc;

	if (dev->nd_net.net->ns.inum != own_netns)
		return 0;
	if (proto == bpf_htons(0x8100) || proto == bpf_htons(0x88a8)) {
		l3 += 4;
		if (!bpf_probe_read_kernel(tag, sizeof(tag), l3) &&
		    ((tag[0] == 0x81 && tag[1] == 0x00) || (tag[0] == 0x88 && tag[1] == 0xa8)))
			l3 += 4;	// a second tag
	}
	rc = parse_tcp(l3, &t, &flags);
	if (rc == PARSE_UNSUPPORTED)
		count_unparsed();
	if (rc != PARSE_OK || !(flags & (FLAG_SYN | FLAG_RST)))
		return 0;
	id = lookup_reply(&t);
	if (id)
		emit_packet(EV_RX, *id, &t, flags, dev->ifindex, 0, true);
	return 0;
}

SEC("tp_btf/kfree_skb")
int BPF_PROG(npd_drop, struct sk_buff *skb, void *location, __u32 reason)
{
	__u32 word = reason >> 6, ifindex = 0;
	struct net_device *dev;
	struct tuple t = {};
	struct sock *sk;
	__u8 flags = 0;
	__u64 key, id;
	int rc;

	barrier_var(word); // keep the bounds check where the verifier sees it
	if (word >= 4 || !(reason_mask[word] & (1ULL << (reason & 63))))
		return 0;
	rc = parse_tcp(BPF_CORE_READ(skb, head) + BPF_CORE_READ(skb, network_header), &t, &flags);
	if (rc == PARSE_UNSUPPORTED)
		count_unparsed();
	if (rc != PARSE_OK)
		return 0;
	dev = BPF_CORE_READ(skb, dev);
	if (dev) {
		if (BPF_CORE_READ(dev, nd_net.net, ns.inum) != own_netns)
			return 0;
		ifindex = BPF_CORE_READ(dev, ifindex);
	}
	sk = BPF_CORE_READ(skb, sk);
	key = (__u64)sk;
	if (sk) {
		struct conn *c = bpf_map_lookup_elem(&npd_conns, &key);

		if (c) {
			// Arriving packets can already carry their socket.
			bool in = t.dport == BPF_CORE_READ(sk, __sk_common.skc_num) &&
				  t.sport == bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));

			emit_packet(EV_DROP, c->id, &t, flags, ifindex, reason, in);
			return 0;
		}
	}
	{
		__u64 *p = lookup_reply(&t);
		bool in = p;

		if (!p)
			p = bpf_map_lookup_elem(&npd_tuples, &t);
		if (!p)
			return 0;
		id = *p;
		emit_packet(EV_DROP, id, &t, flags, ifindex, reason, in);
	}
	return 0;
}
