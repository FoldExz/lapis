/* LAPIS Programmable eBPF ACL — Atomic 2-Slot BPF Map Writer Implementation. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "acl_map_writer.h"

void acl_map_fds_reset(struct lapis_acl_map_fds *fds)
{
	if (!fds) return;
	memset(fds, 0, sizeof(*fds));
	fds->bind_fd = -1;
	fds->bmp_fd = -1;
	fds->lpm_v4_slots_fd = -1;
	fds->lpm_v6_slots_fd = -1;
	fds->tuples_fd = -1;
	fds->tss_slots_fd = -1;
	fds->complex_fd = -1;
	fds->stats_fd = -1;
	fds->ext_fd = -1;
	fds->frag_fd = -1;
	fds->meters_fd = -1;
	fds->ep_v4_slots_fd = -1;
	fds->ep_v6_slots_fd = -1;
	fds->aux_fd = -1;
	fds->devmap_fd = -1;
}

int acl_map_fds_init_from_obj(struct lapis_acl_map_fds *fds, struct bpf_object *obj)
{
	acl_map_fds_reset(fds);
	if (!obj) return -EINVAL;
	struct bpf_map *m_bind   = bpf_object__find_map_by_name(obj, "acl_bind_map");
	struct bpf_map *m_bmp    = bpf_object__find_map_by_name(obj, "acl_bmp_pool");
	struct bpf_map *m_lpm4   = bpf_object__find_map_by_name(obj, "acl_lpm_v4_slots");
	struct bpf_map *m_lpm6   = bpf_object__find_map_by_name(obj, "acl_lpm_v6_slots");
	struct bpf_map *m_tup    = bpf_object__find_map_by_name(obj, "acl_tuples");
	struct bpf_map *m_tss    = bpf_object__find_map_by_name(obj, "acl_tss_slots");
	struct bpf_map *m_comp   = bpf_object__find_map_by_name(obj, "acl_complex_rules");
	struct bpf_map *m_stats  = bpf_object__find_map_by_name(obj, "acl_stats");
	struct bpf_map *m_ext    = bpf_object__find_map_by_name(obj, "acl_ext_match");
	struct bpf_map *m_frag   = bpf_object__find_map_by_name(obj, "acl_frag_cache");
	struct bpf_map *m_meters = bpf_object__find_map_by_name(obj, "acl_meters");
	struct bpf_map *m_ep4    = bpf_object__find_map_by_name(obj, "acl_ep_v4_slots");
	struct bpf_map *m_ep6    = bpf_object__find_map_by_name(obj, "acl_ep_v6_slots");
	struct bpf_map *m_aux    = bpf_object__find_map_by_name(obj, "acl_aux_hash");
	struct bpf_map *m_dev    = bpf_object__find_map_by_name(obj, "acl_devmap");
	if (!m_bind || !m_bmp || !m_lpm4 || !m_lpm6 || !m_tup || !m_tss || !m_comp || !m_stats)
		return -ENOENT;

	fds->bind_fd = bpf_map__fd(m_bind);
	fds->bmp_fd = bpf_map__fd(m_bmp);
	fds->lpm_v4_slots_fd = bpf_map__fd(m_lpm4);
	fds->lpm_v6_slots_fd = bpf_map__fd(m_lpm6);
	fds->tuples_fd = bpf_map__fd(m_tup);
	fds->tss_slots_fd = bpf_map__fd(m_tss);
	fds->complex_fd = bpf_map__fd(m_comp);
	fds->stats_fd = bpf_map__fd(m_stats);
	if (m_ext)    fds->ext_fd = bpf_map__fd(m_ext);
	if (m_frag)   fds->frag_fd = bpf_map__fd(m_frag);
	if (m_meters) fds->meters_fd = bpf_map__fd(m_meters);
	if (m_ep4)    fds->ep_v4_slots_fd = bpf_map__fd(m_ep4);
	if (m_ep6)    fds->ep_v6_slots_fd = bpf_map__fd(m_ep6);
	if (m_aux)    fds->aux_fd = bpf_map__fd(m_aux);
	if (m_dev)    fds->devmap_fd = bpf_map__fd(m_dev);

	size_t bytes = (size_t)LAPIS_ACL_BMP_TOTAL_ENTRIES * sizeof(__u64);
	void *p = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fds->bmp_fd, 0);
	if (p != MAP_FAILED) {
		fds->bmp_mmap = (__u64 *)p;
		fds->bmp_mmap_bytes = bytes;
	}
	if (fds->meters_fd >= 0) {
		size_t mbytes = (size_t)LAPIS_ACL_METERS_TOTAL * sizeof(struct lapis_acl_meters);
		void *mp = mmap(NULL, mbytes, PROT_READ | PROT_WRITE, MAP_SHARED, fds->meters_fd, 0);
		if (mp != MAP_FAILED) {
			fds->meters_mmap = (struct lapis_acl_meters *)mp;
			fds->meters_mmap_bytes = mbytes;
		}
	}
	/* Initialize high-watermarks to full scrub on first write after startup/crash recovery. */
	for (unsigned s = 0; s < LAPIS_BUNDLE_SLOTS; s++) {
		fds->slot_rule_hwm[s] = LAPIS_ACL_MAX_RULES;
		fds->slot_tuple_hwm[s] = LAPIS_ACL_MAX_TUPLES;
		fds->slot_complex_hwm[s] = LAPIS_ACL_MAX_COMPLEX;
		fds->slot_ext_hwm[s] = LAPIS_ACL_MAX_EXT;
		fds->slot_meter_hwm[s] = LAPIS_ACL_MAX_RULES;
	}
	return 0;
}

void acl_map_fds_close(struct lapis_acl_map_fds *fds)
{
	if (!fds) return;
	if (fds->bmp_mmap && fds->bmp_mmap_bytes) {
		munmap(fds->bmp_mmap, fds->bmp_mmap_bytes);
		fds->bmp_mmap = NULL;
		fds->bmp_mmap_bytes = 0;
	}
	if (fds->meters_mmap && fds->meters_mmap_bytes) {
		munmap(fds->meters_mmap, fds->meters_mmap_bytes);
		fds->meters_mmap = NULL;
		fds->meters_mmap_bytes = 0;
	}
}

static pthread_mutex_t bmp_sched_lock = PTHREAD_MUTEX_INITIALIZER;

static int stage_bmp_pool(struct lapis_acl_map_fds *fds, __u32 target_slot, const __u64 *bmp_bank)
{
	__u32 base = target_slot * LAPIS_ACL_BMP_BANK_STRIDE;
	if (fds->bmp_mmap) {
		/* Exclude LAPIS_ACL_BMP_SCHED_OFF from non-atomic memcpy to avoid C11 data race
		 * with main-thread acl_writer_set_sched_mask(); update SCHED_OFF atomically under lock. */
		if (LAPIS_ACL_BMP_SCHED_OFF > 0)
			memcpy(fds->bmp_mmap + base, bmp_bank, LAPIS_ACL_BMP_SCHED_OFF * sizeof(__u64));
		if (LAPIS_ACL_BMP_SCHED_OFF + 1U < LAPIS_ACL_BMP_BANK_STRIDE)
			memcpy(fds->bmp_mmap + base + LAPIS_ACL_BMP_SCHED_OFF + 1U,
			       bmp_bank + LAPIS_ACL_BMP_SCHED_OFF + 1U,
			       (LAPIS_ACL_BMP_BANK_STRIDE - LAPIS_ACL_BMP_SCHED_OFF - 1U) * sizeof(__u64));
		pthread_mutex_lock(&bmp_sched_lock);
		__atomic_store_n(&fds->bmp_mmap[base + LAPIS_ACL_BMP_SCHED_OFF],
		                 bmp_bank[LAPIS_ACL_BMP_SCHED_OFF], __ATOMIC_RELEASE);
		pthread_mutex_unlock(&bmp_sched_lock);
		__atomic_thread_fence(__ATOMIC_RELEASE);
		return 0;
	}
	/* Fallback for non-mmap environments: exclude SCHED_OFF from bulk write and update it under bmp_sched_lock. */
	__u32 *keys = malloc(LAPIS_ACL_BMP_BANK_STRIDE * sizeof(__u32));
	__u64 *vals = malloc(LAPIS_ACL_BMP_BANK_STRIDE * sizeof(__u64));
	int batch_ok = 0;
	if (keys && vals) {
		__u32 count = 0;
		for (__u32 i = 0; i < LAPIS_ACL_BMP_BANK_STRIDE; i++) {
			if (i == LAPIS_ACL_BMP_SCHED_OFF) continue;
			keys[count] = base + i;
			vals[count] = bmp_bank[i];
			count++;
		}
		if (count == 0 || bpf_map_update_batch(fds->bmp_fd, keys, vals, &count, NULL) == 0)
			batch_ok = 1;
	}
	free(keys);
	free(vals);
	if (!batch_ok) {
		for (__u32 i = 0; i < LAPIS_ACL_BMP_BANK_STRIDE; i++) {
			if (i == LAPIS_ACL_BMP_SCHED_OFF) continue;
			__u32 k = base + i;
			if (bpf_map_update_elem(fds->bmp_fd, &k, &bmp_bank[i], BPF_ANY))
				return errno ? -errno : -EIO;
		}
	}
	pthread_mutex_lock(&bmp_sched_lock);
	__u32 sk = base + LAPIS_ACL_BMP_SCHED_OFF;
	int src = bpf_map_update_elem(fds->bmp_fd, &sk, &bmp_bank[LAPIS_ACL_BMP_SCHED_OFF], BPF_ANY)
	          ? (errno ? -errno : -EIO) : 0;
	pthread_mutex_unlock(&bmp_sched_lock);
	return src;
}

static int create_lpm_v4_inner(const struct lapis_acl_compiled *comp)
{
	LIBBPF_OPTS(bpf_map_create_opts, opts, .map_flags = BPF_F_NO_PREALLOC);
	int inner = bpf_map_create(BPF_MAP_TYPE_LPM_TRIE, "acl_lpm_v4_s",
	                           sizeof(struct lapis_acl_lpm_v4_key), sizeof(__u64),
	                           LAPIS_ACL_MAX_LPM_V4, &opts);
	if (inner < 0)
		return errno ? -errno : -EIO;
	for (__u32 i = 0; i < comp->lpm_v4_count; i++) {
		if (bpf_map_update_elem(inner, &comp->lpm_v4[i].key, &comp->lpm_v4[i].mask, BPF_ANY)) {
			int err = errno ? -errno : -EIO;
			close(inner);
			return err;
		}
	}
	return inner;
}

static int create_lpm_v6_inner(const struct lapis_acl_compiled *comp)
{
	LIBBPF_OPTS(bpf_map_create_opts, opts, .map_flags = BPF_F_NO_PREALLOC);
	int inner = bpf_map_create(BPF_MAP_TYPE_LPM_TRIE, "acl_lpm_v6_s",
	                           sizeof(struct lapis_acl_lpm_v6_key), sizeof(__u64),
	                           LAPIS_ACL_MAX_LPM_V6, &opts);
	if (inner < 0)
		return errno ? -errno : -EIO;
	for (__u32 i = 0; i < comp->lpm_v6_count; i++) {
		if (bpf_map_update_elem(inner, &comp->lpm_v6[i].key, &comp->lpm_v6[i].mask, BPF_ANY)) {
			int err = errno ? -errno : -EIO;
			close(inner);
			return err;
		}
	}
	return inner;
}

static int stage_lpm_v4_slot(struct lapis_acl_map_fds *fds, __u32 target_slot,
                             const struct lapis_acl_compiled *comp)
{
	int inner = create_lpm_v4_inner(comp);
	if (inner < 0)
		return inner;
	__u32 inner_fd = (__u32)inner;
	int rc = bpf_map_update_elem(fds->lpm_v4_slots_fd, &target_slot, &inner_fd, BPF_ANY);
	int saved = errno;
	close(inner);
	return rc ? (saved ? -saved : -EIO) : 0;
}

static int stage_lpm_v6_slot(struct lapis_acl_map_fds *fds, __u32 target_slot,
                             const struct lapis_acl_compiled *comp)
{
	int inner = create_lpm_v6_inner(comp);
	if (inner < 0)
		return inner;
	__u32 inner_fd = (__u32)inner;
	int rc = bpf_map_update_elem(fds->lpm_v6_slots_fd, &target_slot, &inner_fd, BPF_ANY);
	int saved = errno;
	close(inner);
	return rc ? (saved ? -saved : -EIO) : 0;
}

static int stage_tss_slot(struct lapis_acl_map_fds *fds, __u32 target_slot,
                          const struct lapis_acl_compiled *comp)
{
	int inner = bpf_map_create(BPF_MAP_TYPE_HASH, "acl_tss_s",
	                           sizeof(struct lapis_acl_tss_key), sizeof(struct lapis_ace),
	                           LAPIS_ACL_MAX_RULES, NULL);
	if (inner < 0)
		return -errno;
	for (__u32 i = 0; i < comp->tss_count; i++) {
		if (bpf_map_update_elem(inner, &comp->tss[i].key, &comp->tss[i].ace, BPF_ANY)) {
			int err = errno ? -errno : -EIO;
			close(inner);
			return err;
		}
	}
	__u32 inner_fd = (__u32)inner;
	int rc = bpf_map_update_elem(fds->tss_slots_fd, &target_slot, &inner_fd, BPF_ANY);
	int saved = errno;
	close(inner);
	return rc ? (saved ? -saved : -EIO) : 0;
}

static int scrub_and_write_binds(struct lapis_acl_map_fds *fds, __u32 target_slot,
                                 const struct lapis_acl_compiled *comp)
{
	struct lapis_acl_bind_key to_del[LAPIS_ACL_MAX_BINDS];
	__u32 ndel = 0;
	struct lapis_acl_bind_key key = {}, next = {};
	int have = 0;
	while (!bpf_map_get_next_key(fds->bind_fd, have ? &key : NULL, &next)) {
		key = next;
		have = 1;
		if (key.slot == (__u8)target_slot && ndel < LAPIS_ACL_MAX_BINDS)
			to_del[ndel++] = key;
	}
	for (__u32 i = 0; i < ndel; i++) {
		if (bpf_map_delete_elem(fds->bind_fd, &to_del[i]) && errno != ENOENT)
			return -errno;
	}
	for (__u32 i = 0; i < comp->bind_count; i++) {
		struct lapis_acl_bind_key bk = comp->binds[i].key;
		bk.slot = (__u8)target_slot;
		if (bpf_map_update_elem(fds->bind_fd, &bk, &comp->binds[i].val, BPF_ANY))
			return -errno;
	}
	return 0;
}

static int scrub_and_write_tuples(struct lapis_acl_map_fds *fds, __u32 target_slot,
                                  const struct lapis_acl_compiled *comp)
{
	__u32 base = target_slot * LAPIS_ACL_MAX_TUPLES;
	struct lapis_acl_tuple_def zero = {};
	__u32 lim = comp->tuple_count > fds->slot_tuple_hwm[target_slot]
		? comp->tuple_count : fds->slot_tuple_hwm[target_slot];
	if (lim > LAPIS_ACL_MAX_TUPLES) lim = LAPIS_ACL_MAX_TUPLES;
	for (__u32 i = 0; i < lim; i++) {
		__u32 k = base + i;
		const struct lapis_acl_tuple_def *v = i < comp->tuple_count ? &comp->tuples[i] : &zero;
		if (bpf_map_update_elem(fds->tuples_fd, &k, v, BPF_ANY)) {
			int saved = errno ? errno : EIO;
			if (lim > fds->slot_tuple_hwm[target_slot])
				fds->slot_tuple_hwm[target_slot] = lim;
			return -saved;
		}
	}
	fds->slot_tuple_hwm[target_slot] = comp->tuple_count;
	return 0;
}

static int scrub_and_write_complex(struct lapis_acl_map_fds *fds, __u32 target_slot,
                                   const struct lapis_acl_compiled *comp)
{
	__u32 base = target_slot * LAPIS_ACL_MAX_COMPLEX;
	struct lapis_ace zero = {};
	__u32 lim = comp->complex_count > fds->slot_complex_hwm[target_slot]
		? comp->complex_count : fds->slot_complex_hwm[target_slot];
	if (lim > LAPIS_ACL_MAX_COMPLEX) lim = LAPIS_ACL_MAX_COMPLEX;
	for (__u32 i = 0; i < lim; i++) {
		__u32 k = base + i;
		const struct lapis_ace *v = i < comp->complex_count ? &comp->complex_rules[i] : &zero;
		if (bpf_map_update_elem(fds->complex_fd, &k, v, BPF_ANY)) {
			int saved = errno ? errno : EIO;
			if (lim > fds->slot_complex_hwm[target_slot])
				fds->slot_complex_hwm[target_slot] = lim;
			return -saved;
		}
	}
	fds->slot_complex_hwm[target_slot] = comp->complex_count;
	return 0;
}

static int scrub_stats_slot(struct lapis_acl_map_fds *fds, __u32 target_slot,
                            __u32 new_rule_count, unsigned ncpu)
{
	if (!ncpu || ncpu > LAPIS_MAXCPU) return -EINVAL;
	__u32 lim = new_rule_count > fds->slot_rule_hwm[target_slot]
		? new_rule_count : fds->slot_rule_hwm[target_slot];
	if (lim > LAPIS_ACL_MAX_RULES) lim = LAPIS_ACL_MAX_RULES;
	if (!lim) {
		fds->slot_rule_hwm[target_slot] = 0;
		return 0;
	}
	__u32 base = target_slot * LAPIS_ACL_MAX_RULES;
	struct lapis_acl_stats zeros[LAPIS_MAXCPU];
	memset(zeros, 0, ncpu * sizeof(zeros[0]));
	for (__u32 i = 0; i < lim; i++) {
		__u32 k = base + i;
		if (bpf_map_update_elem(fds->stats_fd, &k, zeros, BPF_ANY)) {
			int saved = errno ? errno : EIO;
			if (lim > fds->slot_rule_hwm[target_slot])
				fds->slot_rule_hwm[target_slot] = lim;
			return -saved;
		}
	}
	fds->slot_rule_hwm[target_slot] = new_rule_count;
	return 0;
}

static int scrub_and_write_ext(struct lapis_acl_map_fds *fds, __u32 target_slot,
                               const struct lapis_acl_compiled *comp)
{
	if (fds->ext_fd < 0) return 0;
	__u32 base = target_slot * LAPIS_ACL_MAX_EXT;
	struct lapis_ace_ext zero = {};
	__u32 lim = comp->ext_count > fds->slot_ext_hwm[target_slot]
		? comp->ext_count : fds->slot_ext_hwm[target_slot];
	if (lim > LAPIS_ACL_MAX_EXT) lim = LAPIS_ACL_MAX_EXT;
	for (__u32 i = 0; i < lim; i++) {
		__u32 k = base + i;
		const struct lapis_ace_ext *v = (i < comp->ext_count && comp->ext_rules)
			? &comp->ext_rules[i] : &zero;
		if (bpf_map_update_elem(fds->ext_fd, &k, v, BPF_ANY)) {
			int saved = errno ? errno : EIO;
			if (lim > fds->slot_ext_hwm[target_slot])
				fds->slot_ext_hwm[target_slot] = lim;
			return -saved;
		}
	}
	fds->slot_ext_hwm[target_slot] = comp->ext_count;
	return 0;
}

/* Scrub and seed ONLY inactive slot bank [target_slot*4096 .. +4095].
 * Tail [8192..9216] (cross-slot REJECT anti-flood meters) is NEVER scrubbed. */
static int stage_meters_slot(struct lapis_acl_map_fds *fds, __u32 target_slot,
                             const struct lapis_acl_compiled *comp)
{
	if (fds->meters_fd < 0) return 0;
	__u32 base = target_slot * LAPIS_ACL_MAX_RULES;
	if (fds->meters_mmap) {
		if (comp->meter_init) {
			memcpy(fds->meters_mmap + base, comp->meter_init,
			       (size_t)LAPIS_ACL_MAX_RULES * sizeof(struct lapis_acl_meters));
		} else {
			memset(fds->meters_mmap + base, 0,
			       (size_t)LAPIS_ACL_MAX_RULES * sizeof(struct lapis_acl_meters));
		}
		__atomic_thread_fence(__ATOMIC_RELEASE);
		fds->slot_meter_hwm[target_slot] = comp->rule_count;
		return 0;
	}
	struct lapis_acl_meters zero = {};
	__u32 lim = comp->rule_count > fds->slot_meter_hwm[target_slot]
		? comp->rule_count : fds->slot_meter_hwm[target_slot];
	if (lim > LAPIS_ACL_MAX_RULES) lim = LAPIS_ACL_MAX_RULES;
	for (__u32 i = 0; i < lim; i++) {
		__u32 k = base + i;
		const struct lapis_acl_meters *v = (i < comp->rule_count && comp->meter_init)
			? &comp->meter_init[i] : &zero;
		if (bpf_map_update_elem(fds->meters_fd, &k, v, BPF_ANY)) {
			int saved = errno ? errno : EIO;
			if (lim > fds->slot_meter_hwm[target_slot])
				fds->slot_meter_hwm[target_slot] = lim;
			return -saved;
		}
	}
	fds->slot_meter_hwm[target_slot] = comp->rule_count;
	return 0;
}

static int stage_ep_v4_slot(struct lapis_acl_map_fds *fds, __u32 target_slot,
                            const struct lapis_acl_compiled *comp)
{
	if (fds->ep_v4_slots_fd < 0) return 0;
	LIBBPF_OPTS(bpf_map_create_opts, opts, .map_flags = BPF_F_NO_PREALLOC);
	int inner = bpf_map_create(BPF_MAP_TYPE_LPM_TRIE, "acl_ep_v4_s",
	                           sizeof(struct lapis_acl_lpm_v4_key), sizeof(struct lapis_acl_ep_val),
	                           LAPIS_ACL_MAX_EP_V4, &opts);
	if (inner < 0)
		return -errno;
	for (__u32 i = 0; i < comp->ep_v4_count; i++) {
		if (bpf_map_update_elem(inner, &comp->ep_v4[i].key, &comp->ep_v4[i].val, BPF_ANY)) {
			int err = errno ? -errno : -EIO;
			close(inner);
			return err;
		}
	}
	__u32 inner_fd = (__u32)inner;
	int rc = bpf_map_update_elem(fds->ep_v4_slots_fd, &target_slot, &inner_fd, BPF_ANY);
	int saved = errno;
	close(inner);
	return rc ? (saved ? -saved : -EIO) : 0;
}

static int stage_ep_v6_slot(struct lapis_acl_map_fds *fds, __u32 target_slot,
                            const struct lapis_acl_compiled *comp)
{
	if (fds->ep_v6_slots_fd < 0) return 0;
	LIBBPF_OPTS(bpf_map_create_opts, opts, .map_flags = BPF_F_NO_PREALLOC);
	int inner = bpf_map_create(BPF_MAP_TYPE_LPM_TRIE, "acl_ep_v6_s",
	                           sizeof(struct lapis_acl_lpm_v6_key), sizeof(struct lapis_acl_ep_val),
	                           LAPIS_ACL_MAX_EP_V6, &opts);
	if (inner < 0)
		return -errno;
	for (__u32 i = 0; i < comp->ep_v6_count; i++) {
		if (bpf_map_update_elem(inner, &comp->ep_v6[i].key, &comp->ep_v6[i].val, BPF_ANY)) {
			int err = errno ? -errno : -EIO;
			close(inner);
			return err;
		}
	}
	__u32 inner_fd = (__u32)inner;
	int rc = bpf_map_update_elem(fds->ep_v6_slots_fd, &target_slot, &inner_fd, BPF_ANY);
	int saved = errno;
	close(inner);
	return rc ? (saved ? -saved : -EIO) : 0;
}

static int scrub_and_write_aux(struct lapis_acl_map_fds *fds, __u32 target_slot,
                               const struct lapis_acl_compiled *comp)
{
	if (fds->aux_fd < 0) return 0;
	struct lapis_acl_aux_key *to_del = calloc(LAPIS_ACL_MAX_AUX, sizeof(*to_del));
	if (!to_del) return -ENOMEM;
	__u32 ndel = 0;
	struct lapis_acl_aux_key key = {}, next = {};
	int have = 0;
	while (!bpf_map_get_next_key(fds->aux_fd, have ? &key : NULL, &next)) {
		key = next;
		have = 1;
		if (key.slot == (__u8)target_slot && ndel < LAPIS_ACL_MAX_AUX)
			to_del[ndel++] = key;
	}
	for (__u32 i = 0; i < ndel; i++) {
		if (bpf_map_delete_elem(fds->aux_fd, &to_del[i]) && errno != ENOENT) {
			int err = -errno;
			free(to_del);
			return err;
		}
	}
	free(to_del);
	for (__u32 i = 0; i < comp->aux_count; i++) {
		struct lapis_acl_aux_key ak = comp->aux[i].key;
		ak.slot = (__u8)target_slot;
		if (bpf_map_update_elem(fds->aux_fd, &ak, &comp->aux[i].val, BPF_ANY))
			return -errno;
	}
	return 0;
}

int acl_writer_set_sched_mask(struct lapis_acl_map_fds *fds, __u64 mask)
{
	if (!fds || fds->bmp_fd < 0) return 0;
	pthread_mutex_lock(&bmp_sched_lock);
	for (__u32 s = 0; s < LAPIS_BUNDLE_SLOTS; s++) {
		__u32 idx = s * LAPIS_ACL_BMP_BANK_STRIDE + LAPIS_ACL_BMP_SCHED_OFF;
		if (fds->bmp_mmap) {
			__atomic_store_n(&fds->bmp_mmap[idx], mask, __ATOMIC_RELEASE);
		} else if (bpf_map_update_elem(fds->bmp_fd, &idx, &mask, BPF_ANY)) {
			int saved = errno;
			pthread_mutex_unlock(&bmp_sched_lock);
			return -saved;
		}
	}
	pthread_mutex_unlock(&bmp_sched_lock);
	return 0;
}

int acl_writer_upsert_ep_v4(const struct lapis_acl_map_fds *fds, __u32 slot,
                            const struct lapis_acl_lpm_v4_key *key,
                            const struct lapis_acl_ep_val *val)
{
	if (!fds || !key || !val || slot >= LAPIS_BUNDLE_SLOTS) return -EINVAL;
	if (fds->ep_v4_slots_fd < 0) return -ENOENT;
	__u32 inner_id = 0;
	if (bpf_map_lookup_elem(fds->ep_v4_slots_fd, &slot, &inner_id) || !inner_id)
		return -ENOENT;
	int inner_fd = bpf_map_get_fd_by_id(inner_id);
	if (inner_fd < 0) return -errno;
	int rc = bpf_map_update_elem(inner_fd, key, val, BPF_ANY);
	int saved = errno;
	close(inner_fd);
	return rc ? (saved ? -saved : -EIO) : 0;
}

int acl_writer_evict_ep_v4(const struct lapis_acl_map_fds *fds, __u32 slot,
                           const struct lapis_acl_lpm_v4_key *key)
{
	if (!fds || !key || slot >= LAPIS_BUNDLE_SLOTS) return -EINVAL;
	if (fds->ep_v4_slots_fd < 0) return -ENOENT;
	__u32 inner_id = 0;
	if (bpf_map_lookup_elem(fds->ep_v4_slots_fd, &slot, &inner_id) || !inner_id)
		return -ENOENT;
	int inner_fd = bpf_map_get_fd_by_id(inner_id);
	if (inner_fd < 0) return -errno;
	int rc = bpf_map_delete_elem(inner_fd, key);
	int saved = errno;
	close(inner_fd);
	return (rc && saved != ENOENT) ? (saved ? -saved : -EIO) : 0;
}

static int devmap_has_target(const __u32 *list, __u32 count, __u32 tgt)
{
	for (__u32 i = 0; i < count; i++)
		if (list[i] == tgt) return 1;
	return 0;
}

/* A06-6: Roll back newly inserted devmap entries on partial failure so none leak. */
static int sync_devmap_slot(struct lapis_acl_map_fds *fds, __u32 target_slot,
                            const struct lapis_acl_compiled *comp)
{
	if (fds->devmap_fd < 0) return 0;
	__u32 other = target_slot ^ 1U;
	__u32 added[LAPIS_ACL_MAX_REDIRECT];
	__u32 n_added = 0;
	for (__u32 i = 0; i < comp->redirect_count && i < LAPIS_ACL_MAX_REDIRECT; i++) {
		__u32 tgt = comp->redirect_targets[i];
		if (!tgt) continue;
		int existed = devmap_has_target(fds->slot_redirect_targets[target_slot],
		                                fds->slot_redirect_count[target_slot], tgt) ||
		              devmap_has_target(fds->slot_redirect_targets[other],
		                                fds->slot_redirect_count[other], tgt);
		if (bpf_map_update_elem(fds->devmap_fd, &tgt, &tgt, BPF_ANY)) {
			int saved = errno ? errno : EIO;
			for (__u32 r = 0; r < n_added; r++)
				(void)bpf_map_delete_elem(fds->devmap_fd, &added[r]);
			return -saved;
		}
		if (!existed && n_added < LAPIS_ACL_MAX_REDIRECT)
			added[n_added++] = tgt;
	}
	for (__u32 i = 0; i < fds->slot_redirect_count[target_slot] && i < LAPIS_ACL_MAX_REDIRECT; i++) {
		__u32 old_tgt = fds->slot_redirect_targets[target_slot][i];
		if (!old_tgt) continue;
		if (devmap_has_target(comp->redirect_targets, comp->redirect_count, old_tgt) ||
		    devmap_has_target(fds->slot_redirect_targets[other], fds->slot_redirect_count[other], old_tgt))
			continue;
		(void)bpf_map_delete_elem(fds->devmap_fd, &old_tgt);
	}
	__u32 cnt = comp->redirect_count < LAPIS_ACL_MAX_REDIRECT ? comp->redirect_count : LAPIS_ACL_MAX_REDIRECT;
	fds->slot_redirect_count[target_slot] = cnt;
	if (cnt)
		memcpy(fds->slot_redirect_targets[target_slot], comp->redirect_targets, cnt * sizeof(__u32));
	return 0;
}

static void rollback_devmap_slot(struct lapis_acl_map_fds *fds, __u32 target_slot,
                                 const __u32 *old_targets, __u32 old_cnt)
{
	if (fds->devmap_fd < 0) return;
	__u32 other = target_slot ^ 1U;
	for (__u32 i = 0; i < old_cnt && i < LAPIS_ACL_MAX_REDIRECT; i++) {
		__u32 tgt = old_targets[i];
		if (tgt) (void)bpf_map_update_elem(fds->devmap_fd, &tgt, &tgt, BPF_ANY);
	}
	for (__u32 i = 0; i < fds->slot_redirect_count[target_slot] && i < LAPIS_ACL_MAX_REDIRECT; i++) {
		__u32 cur_tgt = fds->slot_redirect_targets[target_slot][i];
		if (!cur_tgt) continue;
		if (devmap_has_target(old_targets, old_cnt, cur_tgt) ||
		    devmap_has_target(fds->slot_redirect_targets[other], fds->slot_redirect_count[other], cur_tgt))
			continue;
		(void)bpf_map_delete_elem(fds->devmap_fd, &cur_tgt);
	}
	fds->slot_redirect_count[target_slot] = old_cnt;
	if (old_cnt)
		memcpy(fds->slot_redirect_targets[target_slot], old_targets, old_cnt * sizeof(__u32));
}

/* A06-3: Build both inner LPM tries first and roll back v4 slot if v6 swap fails (no split-brain). */
int acl_writer_swap_lpm_slot(struct lapis_acl_map_fds *fds, __u32 active_slot,
                             const struct lapis_acl_compiled *comp)
{
	if (!fds || !comp || active_slot >= LAPIS_BUNDLE_SLOTS) return -EINVAL;
	if (fds->lpm_v4_slots_fd < 0 || fds->lpm_v6_slots_fd < 0) return 0;

	int v4_inner = create_lpm_v4_inner(comp);
	if (v4_inner < 0)
		return v4_inner;
	int v6_inner = create_lpm_v6_inner(comp);
	if (v6_inner < 0) {
		close(v4_inner);
		return v6_inner;
	}

	__u32 old_v4_id = 0;
	int old_v4_fd = -1;
	if (!bpf_map_lookup_elem(fds->lpm_v4_slots_fd, &active_slot, &old_v4_id) && old_v4_id)
		old_v4_fd = bpf_map_get_fd_by_id(old_v4_id);

	__u32 v4_fd_u32 = (__u32)v4_inner;
	if (bpf_map_update_elem(fds->lpm_v4_slots_fd, &active_slot, &v4_fd_u32, BPF_ANY)) {
		int saved = errno ? errno : EIO;
		if (old_v4_fd >= 0) close(old_v4_fd);
		close(v6_inner);
		close(v4_inner);
		return -saved;
	}

	__u32 v6_fd_u32 = (__u32)v6_inner;
	if (bpf_map_update_elem(fds->lpm_v6_slots_fd, &active_slot, &v6_fd_u32, BPF_ANY)) {
		int saved = errno ? errno : EIO;
		if (old_v4_fd >= 0) {
			__u32 prev_fd_u32 = (__u32)old_v4_fd;
			(void)bpf_map_update_elem(fds->lpm_v4_slots_fd, &active_slot, &prev_fd_u32, BPF_ANY);
			close(old_v4_fd);
		}
		close(v6_inner);
		close(v4_inner);
		return -saved;
	}

	if (old_v4_fd >= 0) close(old_v4_fd);
	close(v6_inner);
	close(v4_inner);
	return 0;
}

int acl_writer_stage_slot(struct lapis_acl_map_fds *fds, __u32 target_slot,
                          const struct lapis_acl_compiled *comp, unsigned ncpu)
{
	if (!fds || !comp || target_slot >= LAPIS_BUNDLE_SLOTS)
		return -EINVAL;
	if (fds->bind_fd < 0 || fds->bmp_fd < 0 || fds->lpm_v4_slots_fd < 0 ||
	    fds->lpm_v6_slots_fd < 0 || fds->tuples_fd < 0 || fds->tss_slots_fd < 0 ||
	    fds->complex_fd < 0 || fds->stats_fd < 0)
		return 0; /* ACL maps unavailable (e.g. partial host mock without ACL maps) */

	/* A06-6: Snapshot HWMs & devmap state so partial staging failure never desyncs or leaks. */
	__u32 old_tuple_hwm   = fds->slot_tuple_hwm[target_slot];
	__u32 old_complex_hwm = fds->slot_complex_hwm[target_slot];
	__u32 old_ext_hwm     = fds->slot_ext_hwm[target_slot];
	__u32 old_meter_hwm   = fds->slot_meter_hwm[target_slot];
	__u32 old_rule_hwm    = fds->slot_rule_hwm[target_slot];
	__u32 old_redir_cnt   = fds->slot_redirect_count[target_slot];
	__u32 old_redir[LAPIS_ACL_MAX_REDIRECT];
	if (old_redir_cnt > LAPIS_ACL_MAX_REDIRECT) old_redir_cnt = LAPIS_ACL_MAX_REDIRECT;
	if (old_redir_cnt)
		memcpy(old_redir, fds->slot_redirect_targets[target_slot], old_redir_cnt * sizeof(__u32));
	int devmap_synced = 0;

	if (!comp->bmp_bank)
		return -EINVAL;
	int rc = stage_bmp_pool(fds, target_slot, comp->bmp_bank);
	if (!rc) rc = stage_lpm_v4_slot(fds, target_slot, comp);
	if (!rc) rc = stage_lpm_v6_slot(fds, target_slot, comp);
	if (!rc) rc = stage_ep_v4_slot(fds, target_slot, comp);
	if (!rc) rc = stage_ep_v6_slot(fds, target_slot, comp);
	if (!rc) rc = scrub_and_write_aux(fds, target_slot, comp);
	if (!rc) rc = stage_tss_slot(fds, target_slot, comp);
	if (!rc) rc = scrub_and_write_tuples(fds, target_slot, comp);
	if (!rc) rc = scrub_and_write_complex(fds, target_slot, comp);
	if (!rc) rc = scrub_and_write_ext(fds, target_slot, comp);
	if (!rc) rc = stage_meters_slot(fds, target_slot, comp);
	if (!rc) {
		rc = sync_devmap_slot(fds, target_slot, comp);
		if (!rc) devmap_synced = 1;
	}
	if (!rc) rc = scrub_stats_slot(fds, target_slot, comp->rule_count, ncpu);
	if (!rc) rc = scrub_and_write_binds(fds, target_slot, comp);

	if (rc) {
		if (old_tuple_hwm   > fds->slot_tuple_hwm[target_slot])   fds->slot_tuple_hwm[target_slot]   = old_tuple_hwm;
		if (old_complex_hwm > fds->slot_complex_hwm[target_slot]) fds->slot_complex_hwm[target_slot] = old_complex_hwm;
		if (old_ext_hwm     > fds->slot_ext_hwm[target_slot])     fds->slot_ext_hwm[target_slot]     = old_ext_hwm;
		if (old_meter_hwm   > fds->slot_meter_hwm[target_slot])   fds->slot_meter_hwm[target_slot]   = old_meter_hwm;
		if (old_rule_hwm    > fds->slot_rule_hwm[target_slot])    fds->slot_rule_hwm[target_slot]    = old_rule_hwm;
		if (devmap_synced)
			rollback_devmap_slot(fds, target_slot, old_redir, old_redir_cnt);
	}
	return rc;
}

int acl_writer_read_stats(const struct lapis_acl_map_fds *fds, __u32 active_slot,
                          __u32 rule_idx, unsigned ncpu, struct lapis_acl_stats *out)
{
	if (!fds || !out || active_slot >= LAPIS_BUNDLE_SLOTS ||
	    rule_idx >= LAPIS_ACL_MAX_RULES || !ncpu || ncpu > LAPIS_MAXCPU)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	if (fds->stats_fd < 0) return -ENOENT;
	struct lapis_acl_stats percpu[LAPIS_MAXCPU];
	memset(percpu, 0, ncpu * sizeof(percpu[0]));
	__u32 key = active_slot * LAPIS_ACL_MAX_RULES + rule_idx;
	if (bpf_map_lookup_elem(fds->stats_fd, &key, percpu))
		return -errno;
	for (unsigned c = 0; c < ncpu; c++) {
		out->matched_packets += percpu[c].matched_packets;
		out->matched_bytes += percpu[c].matched_bytes;
		out->rl_drops += percpu[c].rl_drops;
		if (percpu[c].last_hit_ns > out->last_hit_ns)
			out->last_hit_ns = percpu[c].last_hit_ns;
	}
	return 0;
}
