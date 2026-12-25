/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/* The helpers and macros of libbpf that ktrace.bpf.c uses, declared so that
 * the programs compile on the host. harness.c implements them over memory. */
#ifndef NPD_STUB_HELPERS_H
#define NPD_STUB_HELPERS_H

#define SEC(x)
#define __always_inline inline __attribute__((always_inline))
#define __uint(name, val) long __map_##name
#define __type(name, val) long __type_##name
#define BPF_PROG(name, args...) name(args)
#define barrier_var(x) (void)(x)

struct sock;

void *bpf_map_lookup_elem(void *map, const void *key);
long bpf_map_update_elem(void *map, const void *key, const void *value, long flags);
long bpf_map_delete_elem(void *map, const void *key);
void *bpf_ringbuf_reserve(void *rb, unsigned long size, long flags);
void bpf_ringbuf_submit(void *e, long flags);
unsigned long bpf_ringbuf_query(void *rb, int what);
unsigned long long bpf_ktime_get_ns(void);
unsigned long long bpf_get_current_pid_tgid(void);
unsigned long long bpf_get_current_uid_gid(void);
void bpf_get_current_comm(char *buf, unsigned long size);
unsigned long long bpf_get_current_task(void);
unsigned long long bpf_get_socket_cookie(struct sock *sk);
long bpf_probe_read_kernel(void *dst, unsigned long size, const void *src);

#endif
