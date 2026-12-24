/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/* CO-RE reads as plain memory reads: the offsets are the ones the host
 * compiler computed for the declarations of ktrace.bpf.c. */
#ifndef NPD_STUB_CORE_READ_H
#define NPD_STUB_CORE_READ_H

long bpf_core_read(void *dst, unsigned long size, const void *src);
#define bpf_core_field_exists(field) 1

#define BPF_CORE_READ_INTO(dst, src, ...) \
	bpf_core_read((dst), sizeof(*(dst)), (const void *)&((src)->__VA_ARGS__))

/* BPF_CORE_READ(src, a, b, c) reads src->a->b->c, like the libbpf macro. */
#define __npd_nargs_(_1, _2, _3, _4, N, ...) N
#define __npd_nargs(...) __npd_nargs_(__VA_ARGS__, 4, 3, 2, 1)
#define __npd_cat(a, b) a##b
#define __npd_pick(n) __npd_cat(__npd_addr, n)
#define __npd_addr1(src, a) (&((src)->a))
#define __npd_addr2(src, a, b) (&((src)->a->b))
#define __npd_addr3(src, a, b, c) (&((src)->a->b->c))
#define __npd_addr4(src, a, b, c, d) (&((src)->a->b->c->d))

#define BPF_CORE_READ(src, ...) \
	__npd_core_read_value(__npd_pick(__npd_nargs(__VA_ARGS__))(src, __VA_ARGS__), \
			      sizeof(*__npd_pick(__npd_nargs(__VA_ARGS__))(src, __VA_ARGS__)))

#define __npd_core_read_value(p, sz) \
	({ __typeof__(*(p)) __v = {}; bpf_core_read(&__v, (sz), (const void *)(p)); __v; })

#endif
