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

// The programs check that a socket is still a connection, which needs the
// state and the back pointer to its file, that a read which was overtaken
// hands out nothing, and that an address which was claimed twice stays that
// way. The stub harness reads these to know which fields and functions it may
// use.
#define NPD_SOCKET_LIFECYCLE 1
#define NPD_REVALIDATE 1
#define NPD_AMBIGUOUS_STATE 1
#define NPD_GUARD 1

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
	volatile unsigned char skc_state;
	possible_net_t skc_net;
	struct in6_addr skc_v6_daddr;
	struct in6_addr skc_v6_rcv_saddr;
	atomic64_t skc_cookie;
} CORE;
struct socket;
struct sock {
	struct sock_common __sk_common;
	__u16 sk_protocol;
	int sk_err;
	kuid_t sk_uid;		// file system UID of the process that made the socket
	struct socket *sk_socket;	// NULL once the socket is released
} CORE;
struct sk_buff {
	struct sock *sk;
	struct net_device *dev;
	__be16 protocol;
	__u16 network_header;
	__u32 len;
	__u32 data_len;		// bytes that are not in the linear part
	unsigned char *head, *data;
} CORE;
struct tcp_sock { __u32 total_retrans; } CORE;
struct cred {
	kuid_t uid;
	kuid_t suid;
	kuid_t euid;
	kuid_t fsuid;
} CORE;
struct task_struct {
	struct cred *cred;
	struct task_struct *group_leader;
	__u64 start_time;
	__u64 start_boottime;
} CORE;

enum event_kind { EV_STATE = 1, EV_DROP = 2, EV_TX = 3, EV_RX = 4, EV_AMBIGUOUS = 5 };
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

// A process to follow, with the start time of the instance that was checked.
struct proc {
	__u64 start;		// clock ticks since boot, as /proc/<pid>/stat shows it
};

struct conn {
	__u64 id;
	struct tuple wire;	// of the first SYN; family 0 until then
	struct tuple sock;	// as the socket sees it, when NAT changed the packet
	__u64 cookie;		// the kernel's identity of this socket instance
	__u32 open_family;	// what the socket was when it was opened
	__u32 open_netns;
	__u32 open_uid;
	__u16 open_dport;
	__u8 open_daddr[16];
	__u8 open_saddr[16];	// zero while the kernel has not chosen it
	__u8 simopen;		// went through SYN_RECV: an active simultaneous open
	__u8 pad[3];
};

// An entry of the address index. id 0 means that two connections claim these
// addresses: nothing is attributed to either of them. INDEX_DELETING is the
// claim of a CPU that is about to remove the entry; it never names a
// connection.
#define INDEX_DELETING (~0ULL)

// An entry of the connection table is removed in two steps, because a delete
// looks the current element up by key: CONN_CLAIMED is the claim of a CPU
// that is removing it, and a connection that starts on the same socket may
// still take it over; CONN_REMOVING is that CPU's commitment, after which
// nothing takes the entry over and the delete that follows removes this
// element and no other.
#define CONN_CLAIMED  (~0ULL)
#define CONN_REMOVING (~0ULL - 1)

struct index {
	__u64 id;
	__u64 sk;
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
	__type(value, struct proc);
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
	__type(value, struct index);
} npd_tuples SEC(".maps");

// Addresses that two connections claimed. An entry is only ever written here,
// never removed and never read by a packet: whether an address is claimed
// twice must not depend on an entry of the index above staying in place, since
// an update replaces an element and a delete looks the current one up by key.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct tuple);
	__type(value, __u64);
} npd_ambiguous SEC(".maps");

// Set once the record of the ambiguous addresses could not be written: from
// then on no connection gets an address alone, because an ambiguity could no
// longer be remembered.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} npd_guard SEC(".maps");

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

// unrecorded remembers that an ambiguity could not be written down, and
// is_unrecorded reports it: a registration must then not take an address
// alone, because a second claim could not be noticed any more.
static __always_inline void unrecorded(void)
{
	__u32 k = 0;
	__u64 v = 1;

	bpf_map_update_elem(&npd_guard, &k, &v, BPF_ANY);
}

static __always_inline bool is_unrecorded(void)
{
	__u32 k = 0;
	__u64 *v = bpf_map_lookup_elem(&npd_guard, &k);

	return v && *v;
}

// conn_going reports that the entry of a connection is being removed: it
// names no connection any more, so nothing is attributed to it.
static __always_inline bool conn_going(struct conn *c)
{
	return c->id == CONN_CLAIMED || c->id == CONN_REMOVING;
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

static __always_inline void emit_ambiguous(__u64 conn)
{
	struct event *e = reserve(EV_AMBIGUOUS, conn);

	if (e)
		submit(e);
}

// peer_of reads the address and port the socket is connected to. Every read
// goes through CO-RE, because in the packet hooks the socket is not a typed
// argument, and reports whether it could read them: the socket may be one
// whose memory is gone.
static __always_inline bool peer_of(struct sock *sk, __u32 *family, __u16 *dport, __u8 *daddr)
{
	__be32 d4 = 0;
	__u16 f = 0;

	if (bpf_core_read(&f, sizeof(f), &sk->__sk_common.skc_family) ||
	    bpf_core_read(dport, sizeof(*dport), &sk->__sk_common.skc_dport))
		return false;
	*dport = bpf_ntohs(*dport);
	if (f == 2) {
		if (bpf_core_read(&d4, sizeof(d4), &sk->__sk_common.skc_daddr))
			return false;
		*family = 4;
		__builtin_memcpy(daddr, &d4, 4);
	} else {
		if (bpf_core_read(daddr, 16, &sk->__sk_common.skc_v6_daddr))
			return false;
		*family = 6;
	}
	return true;
}

// local_of reads the address of the local end, zero while it is not chosen.
static __always_inline bool local_of(struct sock *sk, __u8 *saddr)
{
	__be32 s4 = 0;
	__u16 f = 0;

	if (bpf_core_read(&f, sizeof(f), &sk->__sk_common.skc_family))
		return false;
	if (f == 2) {
		if (bpf_core_read(&s4, sizeof(s4), &sk->__sk_common.skc_rcv_saddr))
			return false;
		__builtin_memcpy(saddr, &s4, 4);
	} else if (bpf_core_read(saddr, 16, &sk->__sk_common.skc_v6_rcv_saddr)) {
		return false;
	}
	return true;
}

static __always_inline bool all_zero(const __u8 *a, int n)
{
	int i;

	for (i = 0; i < n; i++)
		if (a[i])
			return false;
	return true;
}

// netns_of_sock and netns_of_dev read the network namespace of a socket and of
// a device; a read that fails says nothing about it.
static __always_inline bool netns_of_sock(struct sock *sk, __u32 *inum)
{
	struct net *net = 0;

	return !bpf_core_read(&net, sizeof(net), &sk->__sk_common.skc_net.net) && net &&
	       !bpf_core_read(inum, sizeof(*inum), &net->ns.inum);
}

static __always_inline bool netns_of_dev(struct net_device *dev, __u32 *inum)
{
	struct net *net = 0;

	return !bpf_core_read(&net, sizeof(net), &dev->nd_net.net) && net &&
	       !bpf_core_read(inum, sizeof(*inum), &net->ns.inum);
}

// same_socket reports whether sk is still the socket that was opened. The
// kernel reuses socket memory for other connections, in this namespace and in
// others; those have another cookie, another namespace, another owner or
// another peer.
static __always_inline bool same_socket(struct sock *sk, const struct conn *c)
{
	__u8 daddr[16] = {}, saddr[16] = {};
	__u64 cookie = 0;
	__u32 family, netns = 0, uid = 0;
	__u16 dport;

	// The cookie is made in the state hook, where the socket is a typed
	// argument; here it is only read. A read that fails means that this is not
	// the socket any more, and that is treated as "another socket".
	if (bpf_core_read(&cookie, sizeof(cookie), &sk->__sk_common.skc_cookie.counter) ||
	    cookie != c->cookie)
		return false;
	if (!netns_of_sock(sk, &netns) || netns != c->open_netns)
		return false;
	if (bpf_core_read(&uid, sizeof(uid), &sk->sk_uid.val) || uid != c->open_uid)
		return false;
	if (!peer_of(sk, &family, &dport, daddr))
		return false;
	if (family != c->open_family || dport != c->open_dport ||
	    __builtin_memcmp(daddr, c->open_daddr, sizeof(daddr)))
		return false;
	// The local address is not chosen yet when the socket is opened.
	if (all_zero(c->open_saddr, sizeof(c->open_saddr)))
		return true;
	return local_of(sk, saddr) && !__builtin_memcmp(saddr, c->open_saddr, sizeof(saddr));
}

// attributable reports whether a socket can still be attributed to. A socket
// that was closed keeps its identity fields, and its object can outlive the
// connection: the kernel detaches it from the hash tables first and updates the
// state afterwards, and releases it only later. A read that succeeds proves
// that the memory is readable, not that the connection is still there.
static __always_inline bool attributable(struct sock *sk)
{
	__u8 state = 0;
	struct socket *sock = 0;

	if (bpf_core_read(&state, sizeof(state), &sk->__sk_common.skc_state) || state == TCP_CLOSE)
		return false;
	if (bpf_core_read(&sock, sizeof(sock), &sk->sk_socket) || !sock)
		return false;	// released: detached from its file
	return true;
}

// drop_entry removes the entry of an address from the index when the entry
// that was read is still the current one. A read must not remove what another
// CPU wrote in the meantime: an update replaces the element of a map, and a
// delete looks the current element up by key, so comparing and then deleting
// by key can remove the marker of an ambiguity or the entry of a new owner.
// Every change of an entry is therefore made on the element itself, and a
// removal claims the element first: from then on nothing else can change it,
// so the delete that follows removes this element and no other.
static __always_inline void drop_entry(const struct tuple *t, __u64 id)
{
	struct index *cur = bpf_map_lookup_elem(&npd_tuples, t);

	if (!cur || cur->id != id || id == INDEX_DELETING || id == CONN_REMOVING)
		return;	// it is not the entry of this connection, or it is claimed already
	if (__sync_val_compare_and_swap(&cur->id, id, INDEX_DELETING) != id)
		return;	// somebody else claimed it, or it is already gone
	bpf_map_delete_elem(&npd_tuples, t);
}

// forget_tuple removes the index entry of a tuple, unless another connection
// has taken it over in the meantime.
static __always_inline void forget_tuple(const struct tuple *t, __u64 id)
{
	if (!t->family)
		return;
	drop_entry(t, id);
}

// The kernel skips a program that interrupts itself on the same CPU, so the end
// of a connection can be missed. A socket that starts a new life then still has
// the old entry, which must not be mistaken for its own.
// drop_conn removes the entry of a connection. An older CPU that is on its
// way to remove an entry must not remove the entry of a connection that
// started on the same socket in the meantime, and a delete cannot say which
// element it removes: the entry is therefore claimed first, and committed
// before the delete. A connection that starts may take a claimed entry over;
// nothing takes a committed one over, so the delete removes this element and
// no other.
static __always_inline void drop_conn(__u64 key, struct conn *c)
{
	struct tuple wire = c->wire, sock = c->sock;
	__u64 id = c->id;

	if (conn_going(c))
		return;	// somebody else is removing it
	if (__sync_val_compare_and_swap(&c->id, id, CONN_CLAIMED) != id)
		return;	// a newer connection took it over
	forget_tuple(&wire, id);
	forget_tuple(&sock, id);
	if (__sync_val_compare_and_swap(&c->id, CONN_CLAIMED, CONN_REMOVING) != CONN_CLAIMED)
		return;	// a newer connection took it over meanwhile
	bpf_map_delete_elem(&npd_conns, &key);
}

static __always_inline void forget(struct sock *sk)
{
	__u64 key = (__u64)sk;
	struct conn *c = bpf_map_lookup_elem(&npd_conns, &key);

	if (c)
		drop_conn(key, c);
}

// start_ns is the start time of the process the task belongs to. Only the
// group leader counts: a thread that starts later is still the same process.
static __always_inline __u64 start_ns(struct task_struct *t)
{
	struct task_struct *leader = BPF_CORE_READ(t, group_leader);

	if (!leader)
		return 0;
	if (bpf_core_field_exists(leader->start_boottime))
		return BPF_CORE_READ(leader, start_boottime);
	return BPF_CORE_READ(leader, start_time);
}

// own_credentials reports whether the calling process still has the four UIDs
// of the user the helper works for. A program that execs a set-uid binary keeps
// its real UID and changes the others.
static __always_inline bool own_credentials(struct task_struct *t, __u32 uid)
{
	struct cred *c;

	if (!t)
		return false;
	c = BPF_CORE_READ(t, cred);
	if (!c)
		return false;
	return BPF_CORE_READ(c, uid.val) == uid && BPF_CORE_READ(c, euid.val) == uid &&
	       BPF_CORE_READ(c, suid.val) == uid && BPF_CORE_READ(c, fsuid.val) == uid;
}

// same_process reports whether the calling process is still the instance that
// was checked. A PID that is reused belongs to another process altogether.
static __always_inline bool same_process(struct task_struct *t, __u64 start)
{
	__u64 now;

	if (!start)
		return true;
	if (!t)
		return false;
	// /proc shows the start time in clock ticks of 10 ms.
	now = start_ns(t);
	return now + 10000000ULL >= start * 10000000ULL && start * 10000000ULL + 10000000ULL >= now;
}

// open_conn runs in the context of connect(), the only moment at which the
// current process is known to be the owner.
static __always_inline int open_conn(struct sock *sk, int oldstate)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	__u32 uid = (__u32)bpf_get_current_uid_gid();	// the low half is the UID
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	__u64 key = (__u64)sk;
	struct conn c = {};
	struct conn *old;
	struct proc *p;
	struct event *e;

	p = bpf_map_lookup_elem(&npd_pids, &tgid);
	if (!p || BPF_CORE_READ(sk, sk_protocol) != 6 || !same_process(t, p->start) ||
	    (!any_uid && (uid != only_uid || BPF_CORE_READ(sk, sk_uid.val) != only_uid ||
			  !own_credentials(t, only_uid)))) {
		forget(sk);
		return 0;
	}
	// The socket memory may be that of a connection whose end was missed.
	old = bpf_map_lookup_elem(&npd_conns, &key);
	if (old && !conn_going(old)) {
		forget_tuple(&old->wire, old->id);
		forget_tuple(&old->sock, old->id);
	}
	c.id = __sync_fetch_and_add(&last_id, 1) + 1;
	c.cookie = bpf_get_socket_cookie(sk);
	if (!netns_of_sock(sk, &c.open_netns) ||
	    bpf_core_read(&c.open_uid, sizeof(c.open_uid), &sk->sk_uid.val))
		return 0;	// nothing to bind the connection to
	if (!peer_of(sk, &c.open_family, &c.open_dport, c.open_daddr) ||
	    !local_of(sk, c.open_saddr))
		return 0;	// nothing to bind the connection to
	// The entry is taken over on the element itself, never replaced: an
	// update by key would make an older CPU that is removing the entry remove
	// this one.
	if (old) {
		__u64 was = old->id;

		if (was == CONN_REMOVING) {
			count_lost();	// the entry is on its way out for good
			return 0;
		}
		if (__sync_val_compare_and_swap(&old->id, was, c.id) != was) {
			count_lost();	// somebody else changed it
			return 0;
		}
		*old = c;
	} else if (bpf_map_update_elem(&npd_conns, &key, &c, BPF_NOEXIST)) {
		count_lost();
		return 0;
	}
	e = reserve(EV_STATE, c.id);
	if (!e)
		return 0;
	e->oldstate = oldstate;
	e->newstate = TCP_SYN_SENT;
	e->tgid = tgid;
	e->cookie = c.cookie;
	e->same_netns = c.open_netns == own_netns;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	e->sport = BPF_CORE_READ(sk, __sk_common.skc_num);
	e->dport = c.open_dport;
	e->family = c.open_family;
	__builtin_memcpy(e->saddr, c.open_saddr, sizeof(e->saddr));
	__builtin_memcpy(e->daddr, c.open_daddr, sizeof(e->daddr));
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
	if (!c || conn_going(c))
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
		__u32 family;
		__u16 dport;
		__u8 daddr[16] = {}, saddr[16] = {};

		e->oldstate = oldstate;
		e->newstate = newstate;
		e->err = BPF_CORE_READ(sk, sk_err);
		e->retrans = BPF_CORE_READ((struct tcp_sock *)sk, total_retrans);
		e->sport = BPF_CORE_READ(sk, __sk_common.skc_num);
		peer_of(sk, &family, &dport, daddr);
		local_of(sk, saddr);
		e->dport = dport;
		e->family = family;
		__builtin_memcpy(e->saddr, saddr, sizeof(e->saddr));
		__builtin_memcpy(e->daddr, daddr, sizeof(e->daddr));
		submit(e);
	}
	if (newstate == TCP_CLOSE)
		drop_conn(key, c);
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

// parse_tcp reads the addresses and the flags of a TCP packet that starts at
// l3, of which avail bytes are there. It returns PARSE_UNSUPPORTED for a TCP
// packet whose header it cannot reach, so that the caller can record that
// something was not seen.
static __always_inline int parse_tcp(const unsigned char *l3, __u32 avail, struct tuple *t, __u8 *flags)
{
	__u8 h[40], tcp[14], ext[8], next;
	__u32 off;
	int i;

	if (avail < 20 || bpf_probe_read_kernel(h, 20, l3))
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
		if (avail < 40 || bpf_probe_read_kernel(h, 40, l3))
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
			if (off + 8 > avail || bpf_probe_read_kernel(ext, sizeof(ext), l3 + off))
				return PARSE_UNSUPPORTED;
			if (next == 44) {
				// The offset is in the upper 13 bits of the next two bytes.
				if ((((unsigned)ext[2] << 8) | ext[3]) & 0xfff8)
					return PARSE_UNSUPPORTED;	// not the first fragment
				off += 8;
			} else {
				off += next == 51 ? ((__u32)ext[1] + 2) * 4 : ((__u32)ext[1] + 1) * 8;
			}
			if (off > 8192)
				return PARSE_UNSUPPORTED;
			next = ext[0];
		}
		if (next != 6)
			return PARSE_UNSUPPORTED;
	} else {
		return PARSE_OTHER;
	}
	if (off + 14 > avail || bpf_probe_read_kernel(tcp, sizeof(tcp), l3 + off))
		return PARSE_UNSUPPORTED;
	t->sport = (__u16)tcp[0] << 8 | tcp[1];
	t->dport = (__u16)tcp[2] << 8 | tcp[3];
	*flags = tcp[13];
	return PARSE_OK;
}

// head_len is the number of bytes in the linear part of the packet, counted
// from skb->data: what a read of skb->data may touch.
static __always_inline __u32 head_len(struct sk_buff *skb)
{
	__u32 len = BPF_CORE_READ(skb, len);
	__u32 data_len = BPF_CORE_READ(skb, data_len);

	return len > data_len ? len - data_len : 0;
}

// bytes_from is how many bytes of the linear part lie at or after the offset
// start, counted from skb->head. The linear part ends at skb->data plus its
// length; behind it there is nothing a read may touch, and the subtraction
// never goes below zero.
static __always_inline __u32 bytes_from(struct sk_buff *skb, __u32 start)
{
	__u32 data = (__u32)(BPF_CORE_READ(skb, data) - BPF_CORE_READ(skb, head));
	__u32 end = data + head_len(skb);

	return start >= end ? 0 : end - start;
}

// lookup_reply looks the tuple of an arriving packet up as the answer to a SYN
// of ours, and hands out the key it used.
static __always_inline struct index *lookup_reply(const struct tuple *t, struct tuple *key)
{
	*key = (struct tuple){ .sport = t->dport, .dport = t->sport, .family = t->family };

	__builtin_memcpy(key->saddr, t->daddr, 16);
	__builtin_memcpy(key->daddr, t->saddr, 16);
	return bpf_map_lookup_elem(&npd_tuples, key);
}

// index_conn is the connection an index entry stands for, if it still stands
// for one. Both tables can keep an entry of a connection whose end was missed,
// so the socket the entry was made for is checked as well: it must still be
// the socket that was opened, and it must still be a connection. Otherwise the
// entry is dropped and nothing is attributed to it.
static __always_inline struct conn *index_conn(const struct tuple *key, const struct index *ix)
{
	__u64 id = ix->id, sk = ix->sk;
	struct conn *c;

	if (!id || id == INDEX_DELETING)
		return 0;	// two connections claim these addresses, or it is on its way out
	c = bpf_map_lookup_elem(&npd_conns, &sk);
	if (c && c->id == id && same_socket((struct sock *)sk, c) && attributable((struct sock *)sk))
		return c;
	drop_entry(key, id);
	return 0;
}

// still_ours reports whether the index entry names this connection right now.
// An entry can turn ambiguous between the lookup that found it and the moment
// the evidence is handed out, so it is read again before that.
static __always_inline bool still_ours(const struct tuple *key, __u64 id)
{
	struct index *ix = bpf_map_lookup_elem(&npd_tuples, key);

	return ix && ix->id == id;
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

// mark_ambiguous records that two connections claim these addresses. The
// record is written and never removed, and the entry of the index is marked on
// the element itself, so neither a removal nor a replacement of that entry can
// undo it. The notifications follow.
static __always_inline void mark_ambiguous(const struct tuple *t, __u64 other, __u64 mine)
{
	struct index *cur;
	__u64 first = other;

	if (bpf_map_update_elem(&npd_ambiguous, t, &first, BPF_ANY)) {
		count_lost();
		unrecorded();	// this ambiguity cannot be remembered
	}
	cur = bpf_map_lookup_elem(&npd_tuples, t);
	if (cur && cur->id && cur->id != INDEX_DELETING)
		__sync_val_compare_and_swap(&cur->id, cur->id, 0);
	if (other && other != mine)
		emit_ambiguous(other);
	emit_ambiguous(mine);
}

// index_tuple makes a tuple of an open connection recognisable. Two
// connections can claim the same addresses on different devices, in different
// routing domains or in different namespaces; from then on no packet is
// attributed to either of them.
static __always_inline void index_tuple(struct conn *c, struct sock *sk, const struct tuple *t)
{
	struct index *cur;
	struct index v = { .id = c->id, .sk = (__u64)sk };

	// Addresses that were claimed twice stay that way, whatever happened to
	// the entry of the index.
	if (bpf_map_lookup_elem(&npd_ambiguous, t)) {
		mark_ambiguous(t, 0, c->id);
		return;
	}
	// Once an ambiguity could not be remembered, no connection gets an
	// address alone: this one is told so, and nothing else is touched.
	if (is_unrecorded()) {
		count_lost();
		emit_ambiguous(c->id);
		return;
	}
	cur = bpf_map_lookup_elem(&npd_tuples, t);
	if (cur) {
		if (cur->id == c->id)
			return;
		// Another connection claims these addresses, or its entry is on its
		// way out. Either way this connection does not get them alone.
		mark_ambiguous(t, cur->id == INDEX_DELETING ? 0 : cur->id, c->id);
		return;
	}
	if (bpf_map_update_elem(&npd_tuples, t, &v, BPF_NOEXIST) == 0) {
		// Another CPU may have recorded these addresses, or lost an
		// ambiguity, while this one was registering: then nobody has them.
		if (bpf_map_lookup_elem(&npd_ambiguous, t) || is_unrecorded())
			mark_ambiguous(t, 0, c->id);
		return;
	}
	// Another CPU registered these addresses between the lookup and the
	// insert, or the entry was removed in between. Either way two connections
	// had them, so the state stays ambiguous and nothing is attributed.
	cur = bpf_map_lookup_elem(&npd_tuples, t);
	if (!cur)
		count_lost();	// the table is full: the entry is not there at all
	mark_ambiguous(t, cur && cur->id != INDEX_DELETING ? cur->id : 0, c->id);
}

// remember_tuple makes the replies to a SYN recognisable, before and after a
// possible address translation on the way back.
static __always_inline void remember_tuple(struct conn *c, struct sock *sk, const struct tuple *wire)
{
	struct tuple s = {};

	if (c->wire.family)
		return;
	c->wire = *wire;
	index_tuple(c, sk, wire);
	s.family = wire->family;
	s.sport = BPF_CORE_READ(sk, __sk_common.skc_num);
	s.dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	if (s.family == 4) {
		BPF_CORE_READ_INTO((__be32 *)s.saddr, sk, __sk_common.skc_rcv_saddr);
		BPF_CORE_READ_INTO((__be32 *)s.daddr, sk, __sk_common.skc_daddr);
	} else {
		BPF_CORE_READ_INTO((struct in6_addr *)s.saddr, sk, __sk_common.skc_v6_rcv_saddr);
		BPF_CORE_READ_INTO((struct in6_addr *)s.daddr, sk, __sk_common.skc_v6_daddr);
	}
	if (__builtin_memcmp(&s, wire, sizeof(s))) {
		c->sock = s;
		index_tuple(c, sk, &s);
	}
}

// Runs for every packet sent: most of them leave at the first two checks.
SEC("tp_btf/net_dev_start_xmit")
int BPF_PROG(npd_xmit, struct sk_buff *skb, struct net_device *dev)
{
	struct sock *sk = BPF_CORE_READ(skb, sk);
	__u64 key = (__u64)sk;
	struct tuple t = {};
	struct conn *c;
	__u8 flags = 0;
	__u32 start;
	int rc;

	if (!sk)
		return 0;
	c = bpf_map_lookup_elem(&npd_conns, &key);
	if (!c || conn_going(c) || dev->nd_net.net->ns.inum != own_netns)
		return 0;
	start = BPF_CORE_READ(skb, network_header);
	rc = parse_tcp(skb->head + start, bytes_from(skb, start), &t, &flags);
	if (rc == PARSE_UNSUPPORTED)
		count_unparsed();
	if (rc != PARSE_OK || !(flags & (FLAG_SYN | FLAG_RST)))
		return 0;
	if (!same_socket(sk, c)) {
		forget(sk);
		return 0;
	}
	if (!attributable(sk))
		return 0;	// the connection is over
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
	struct tuple t = {}, key = {};
	__be16 proto = BPF_CORE_READ(skb, protocol);
	__u32 linear = head_len(skb), skip = 0, avail;
	__u8 flags = 0, tag[4];
	struct index *ix;
	struct conn *c;
	int rc;

	if (dev->nd_net.net->ns.inum != own_netns)
		return 0;
	if (proto == bpf_htons(0x8100) || proto == bpf_htons(0x88a8)) {
		if (linear < 4)
			return 0;	// the tag is not in the linear part
		skip = 4;
		if (linear >= 8 && !bpf_probe_read_kernel(tag, sizeof(tag), l3 + 4) &&
		    ((tag[0] == 0x81 && tag[1] == 0x00) || (tag[0] == 0x88 && tag[1] == 0xa8)))
			skip = 8;	// a second tag
	}
	avail = linear > skip ? linear - skip : 0;
	rc = parse_tcp(l3 + skip, avail, &t, &flags);
	if (rc == PARSE_UNSUPPORTED)
		count_unparsed();
	if (rc != PARSE_OK || !(flags & (FLAG_SYN | FLAG_RST)))
		return 0;
	ix = lookup_reply(&t, &key);
	if (!ix)
		return 0;
	c = index_conn(&key, ix);
	if (c && still_ours(&key, c->id))
		emit_packet(EV_RX, c->id, &t, flags, dev->ifindex, 0, true);
	return 0;
}

SEC("tp_btf/kfree_skb")
int BPF_PROG(npd_drop, struct sk_buff *skb, void *location, __u32 reason)
{
	__u32 word = reason >> 6, ifindex = 0, start;
	struct net_device *dev;
	struct tuple t = {}, key = {};
	struct sock *sk;
	struct index *ix;
	struct conn *c;
	__u8 flags = 0;
	bool ingress;
	int rc;

	barrier_var(word); // keep the bounds check where the verifier sees it
	if (word >= 4 || !(reason_mask[word] & (1ULL << (reason & 63))))
		return 0;
	start = BPF_CORE_READ(skb, network_header);
	rc = parse_tcp(BPF_CORE_READ(skb, head) + start, bytes_from(skb, start), &t, &flags);
	if (rc == PARSE_UNSUPPORTED)
		count_unparsed();
	if (rc != PARSE_OK)
		return 0;
	dev = BPF_CORE_READ(skb, dev);
	if (dev) {
		__u32 inum = 0;

		if (!netns_of_dev(dev, &inum) || inum != own_netns)
			return 0;
		ifindex = BPF_CORE_READ(dev, ifindex);
	}
	sk = BPF_CORE_READ(skb, sk);
	if (sk) {
		__u64 key = (__u64)sk;

		c = bpf_map_lookup_elem(&npd_conns, &key);
		if (c && !conn_going(c)) {
			if (!same_socket(sk, c)) {
				forget(sk);	// the memory serves another connection
				return 0;
			}
			// The end of the connection is reported by the state hook; a
			// packet of a connection that is over is not attributed.
			if (!attributable(sk))
				return 0;
			// Arriving packets can already carry their socket.
			emit_packet(EV_DROP, c->id, &t, flags, ifindex, reason,
				    t.dport == BPF_CORE_READ(sk, __sk_common.skc_num) &&
				    t.sport == bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport)));
			return 0;
		}
	}
	ix = lookup_reply(&t, &key);
	ingress = ix != 0;	// the packet answers a SYN of ours
	if (!ix) {
		ix = bpf_map_lookup_elem(&npd_tuples, &t);
		if (!ix)
			return 0;
		key = t;
	}
	c = index_conn(&key, ix);
	if (c && still_ours(&key, c->id))
		emit_packet(EV_DROP, c->id, &t, flags, ifindex, reason, ingress);
	return 0;
}
