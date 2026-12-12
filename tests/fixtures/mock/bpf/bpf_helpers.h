/* Host-only helper shim. Never placed on the BPF include path. */
#ifndef LAPIS_MOCK_HELPERS
#define LAPIS_MOCK_HELPERS
#include <stddef.h>
#include <linux/bpf.h>
#define SEC(x)
#define __uint(n,v) int (*n)[v]
#define __type(n,t) t *n
#define __array(n,t) t *n[]
#ifndef __noinline
#define __noinline __attribute__((noinline))
#endif
#ifndef barrier_var
#define barrier_var(var) asm volatile("" : "+r"(var))
#endif
static void *bpf_map_lookup_elem(const void *, const void *);
static long mock_for_each_map_elem(const void *, long (*)(void *, const void *, const void *, void *), void *);
#define bpf_for_each_map_elem(map, fn, ctx, flags) \
	mock_for_each_map_elem(map, fn, ctx)
static void *bpf_map_lookup_percpu_elem(const void *, const void *, __u32);
static long bpf_map_update_elem(const void *, const void *, const void *, __u64);
static long bpf_map_delete_elem(const void *, const void *);
static long bpf_loop(__u32, long (*)(__u32, void *), void *, __u64);
static void *bpf_ringbuf_reserve(const void *, __u64, __u64);
static void bpf_ringbuf_submit(void *, __u64);
static __u64 bpf_ktime_get_ns(void);
static __u64 bpf_ktime_get_boot_ns(void);
static long bpf_timer_init(struct bpf_timer *, const void *, __u64);
static long bpf_timer_set_callback(struct bpf_timer *, int (*)(void *, __u32 *, void *));
/* Relax callback type only for host function-pointer checking. */
#define bpf_timer_set_callback(t,fn) mock_set_callback(t,(int (*)(void *, __u32 *, void *))(fn))
static long mock_set_callback(struct bpf_timer *, int (*)(void *, __u32 *, void *));
static long bpf_timer_start(struct bpf_timer *, __u64, __u64);
static long bpf_timer_cancel(struct bpf_timer *);
static long bpf_xdp_adjust_tail(struct xdp_md *, int);
static long bpf_xdp_load_bytes(struct xdp_md *, __u32, void *, __u32);
static __u64 bpf_xdp_get_buff_len(struct xdp_md *);
static __u32 bpf_get_smp_processor_id(void);
static long bpf_skb_pull_data(struct __sk_buff *, __u32);
struct tcphdr;
static struct bpf_sock *bpf_skc_lookup_tcp(struct xdp_md *, struct bpf_sock_tuple *, __u32, __u64, __u64);
static struct bpf_sock *bpf_sk_lookup_udp(struct xdp_md *, struct bpf_sock_tuple *, __u32, __u64, __u64);
struct tcp_sock;
static struct tcp_sock *bpf_skc_to_tcp_sock(void *);
static long bpf_tcp_check_syncookie(struct bpf_sock *, void *, __u32, struct tcphdr *, __u32);
static long bpf_sk_release(struct bpf_sock *);
static __u64 bpf_get_netns_cookie(void *);
static long bpf_sock_ops_cb_flags_set(struct bpf_sock_ops *, int);
static void bpf_spin_lock(struct bpf_spin_lock *);
static void bpf_spin_unlock(struct bpf_spin_lock *);
static int bpf_dynptr_from_xdp(struct xdp_md *, __u64, struct bpf_dynptr *);
static int bpf_dynptr_from_skb(struct __sk_buff *, __u64, struct bpf_dynptr *);
static void *bpf_dynptr_slice(const struct bpf_dynptr *, __u32, void *, __u32);
static void *bpf_dynptr_slice_rdwr(const struct bpf_dynptr *, __u32, void *, __u32);
static long bpf_dynptr_read(void *, __u32, const struct bpf_dynptr *, __u32, __u64);
static long bpf_dynptr_write(const struct bpf_dynptr *, __u32, void *, __u32, __u64);
static long bpf_redirect(__u32, __u64);
static long bpf_redirect_map(const void *, __u64, __u64);
#endif
