/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/* Just enough of <linux/types.h> to compile ktrace.bpf.c on the host. */
#ifndef NPD_STUB_TYPES_H
#define NPD_STUB_TYPES_H
typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef long long __s64;
typedef __u16 __be16;
typedef __u32 __be32;
#endif
