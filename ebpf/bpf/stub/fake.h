/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/* The fake kernel: readable memory, maps, a ring buffer and the helpers of
 * libbpf, over host memory. Include it after ktrace.bpf.c. */
#ifndef NPD_STUB_FAKE_H
#define NPD_STUB_FAKE_H


struct region {
	const char *lo, *hi;
};
static struct region regions[64];
static int nregions;
static int read_failures;

static void readable(const void *p, unsigned long size)
{
	regions[nregions].lo = p;
	regions[nregions].hi = (const char *)p + size;
	nregions++;
}

static bool can_read(const void *p, unsigned long size)
{
	const char *lo = p, *hi = lo + size;

	for (int i = 0; i < nregions; i++)
		if (lo >= regions[i].lo && hi <= regions[i].hi)
			return true;
	return false;
}

long bpf_probe_read_kernel(void *dst, unsigned long size, const void *src)
{
	if (!can_read(src, size)) {
		read_failures++;
		return -1;
	}
	memcpy(dst, src, size);
	return 0;
}

long bpf_core_read(void *dst, unsigned long size, const void *src)
{
	return bpf_probe_read_kernel(dst, size, src);
}

/* A map of the kernel hands out a pointer to its current element, and an
 * update replaces that element instead of writing into it: a read that still
 * holds the old one keeps the old values. The doubles do the same, so that a
 * read which was overtaken can be told apart from one that was not. */
struct fakemap {
	const void *obj;
	unsigned key_size, value_size, cap, slots, n, alive;
	char *keys, *vals;
	unsigned char *current;
};
static struct fakemap maps[8];
static int nmaps;

static struct fakemap *fake(void *obj)
{
	for (int i = 0; i < nmaps; i++)
		if (maps[i].obj == obj)
			return &maps[i];
	return NULL;
}

static void map_init(void *obj, unsigned key_size, unsigned value_size, unsigned cap)
{
	struct fakemap *m = &maps[nmaps++];

	m->obj = obj;
	m->key_size = key_size;
	m->value_size = value_size;
	m->cap = cap;
	m->slots = cap * 16 + 1024; // every update replaces an element
	m->keys = calloc(m->slots, key_size);
	m->vals = calloc(m->slots, value_size);
	m->current = calloc(m->slots, 1);
}

static int slot_of(const struct fakemap *m, const void *key)
{
	for (int i = (int)m->n - 1; i >= 0; i--)
		if (m->current[i] && !memcmp(m->keys + i * m->key_size, key, m->key_size))
			return i;
	return -1;
}

void *bpf_map_lookup_elem(void *map, const void *key)
{
	struct fakemap *m = fake(map);
	int i;

	if (!m)
		return NULL;
	i = slot_of(m, key);
	return i < 0 ? NULL : m->vals + i * m->value_size;
}

long bpf_map_update_elem(void *map, const void *key, const void *value, long flags)
{
	struct fakemap *m = fake(map);
	int i;

	if (!m)
		return -1;
	i = slot_of(m, key);
	if (i >= 0 && flags == BPF_NOEXIST)
		return -17; /* EEXIST */
	if (m->n == m->slots)
		return -28; /* ENOSPC */
	if (i < 0 && m->alive == m->cap)
		return -28; /* ENOSPC */
	if (i >= 0) {
		m->current[i] = 0; /* the old element stays readable */
	} else {
		m->alive++;
	}
	memcpy(m->keys + m->n * m->key_size, key, m->key_size);
	memcpy(m->vals + m->n * m->value_size, value, m->value_size);
	m->current[m->n] = 1;
	m->n++;
	return 0;
}

static void (*on_delete)(void *map, const void *key);

long bpf_map_delete_elem(void *map, const void *key)
{
	struct fakemap *m = fake(map);
	int i;

	if (!m)
		return -1;
	// A scheduling point inside the helper that removes an element: another
	// CPU may run here, between the comparison a caller made and the removal.
	if (on_delete)
		on_delete(map, key);
	i = slot_of(m, key);
	if (i < 0)
		return -2; /* ENOENT */
	m->current[i] = 0;
	m->alive--;
	return 0;
}

static struct event pool[256];
static int npool;
static struct event emitted[256];
static int nemitted;
static void (*on_submit)(void);

void *bpf_ringbuf_reserve(void *rb, unsigned long size, long flags)
{
	(void)rb;
	(void)flags;
	if (size != sizeof(struct event) || npool == 256)
		return NULL;
	memset(&pool[npool], 0, sizeof(struct event));
	return &pool[npool++];
}

void bpf_ringbuf_submit(void *e, long flags)
{
	(void)flags;
	emitted[nemitted++] = *(struct event *)e;
	if (on_submit)
		on_submit();
}

unsigned long bpf_ringbuf_query(void *rb, int what)
{
	(void)rb;
	(void)what;
	return 0;
}

static unsigned long long clock_ns = 1000;
static unsigned long long last_cookie = 4000;
static __u32 current_tgid = 4242, current_uid;
static struct task_struct current_task;

unsigned long long bpf_ktime_get_ns(void)
{
	return clock_ns += 1000;
}

unsigned long long bpf_get_current_pid_tgid(void)
{
	return (unsigned long long)current_tgid << 32 | 1;
}

unsigned long long bpf_get_current_uid_gid(void)
{
	return (unsigned long long)current_uid << 32 | current_uid; /* the low half is the UID */
}

void bpf_get_current_comm(char *buf, unsigned long size)
{
	snprintf(buf, size, "harness");
}

unsigned long long bpf_get_current_task(void)
{
	return (unsigned long long)(uintptr_t)&current_task;
}

unsigned long long bpf_get_socket_cookie(struct sock *sk)
{
	if (!sk->__sk_common.skc_cookie.counter)
		sk->__sk_common.skc_cookie.counter = ++last_cookie;
	return sk->__sk_common.skc_cookie.counter;
}

#endif
