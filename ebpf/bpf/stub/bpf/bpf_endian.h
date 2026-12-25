/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
#ifndef NPD_STUB_ENDIAN_H
#define NPD_STUB_ENDIAN_H
static inline __u16 bpf_ntohs(__u16 v) { return (v >> 8) | (v << 8); }
static inline __u16 bpf_htons(__u16 v) { return bpf_ntohs(v); }
#endif
