/* LAPIS ABI 8 -- shared between the BPF object, the loader and the tests.
 * Layered Admission and Protection In-kernel System.
 *
 * Conventions
 *  - IPv4 addresses are kept in network byte order exactly as loaded from the wire.
 *  - Ports in struct pkt are host order.
 *  - Offered counters precede policy; verification and baseline features are state-dependent.
 *  - No floating point anywhere. Division only in the periodic path.
 */
#ifndef LAPIS_H
#define LAPIS_H
#include <linux/types.h>
#include <linux/bpf.h>

#define LAPIS_ABI      8
#define LAPIS_MAXCPU   16
#define L_NS           1000000000ULL

/* ---- protocol classes (mutually exclusive) -------------------------------- */
enum cls { C_ARP, C_ICMP, C_TCP, C_UDP, C_DNS, C_N };
enum mode { M_NORMAL, M_SUSPECT, M_ATTACK, M_N };

/* ---- verdict reasons: one counter per (class, reason) --------------------- */
enum why {
	W_PASS_VERIFIED, W_PASS_BUDGET, W_PASS_DNS_MATCH, W_PASS_REVERSE, W_CHALLENGE_TX, W_CHALLENGE_OK,
	W_DROP_MALFORMED, W_DROP_SPOOF, W_DROP_BOGON, W_DROP_FLAGS, W_DROP_ICMPT,
	W_DROP_FRAG, W_DROP_BLOCKED, W_DROP_GUARD, W_DROP_DNS_UNM,
	W_DROP_L1, W_DROP_L2, W_DROP_L3, W_DROP_L4,
	W_TX_CHALLENGE, W_FAILOPEN_CAS, W_FAILOPEN_FULL,
	W_UNSUPPORTED, W_OUT_OF_SCOPE,
	W_DROP_PROTO, W_PASS_FLOW,
	W_N
};

/* ---- config flags --------------------------------------------------------- */
#define F_ENFORCE      (1U << 0)   /* verdicts applied; otherwise observe only        */
#define F_CHALLENGE    (1U << 3)   /* RST-cookie challenge in ATTACK mode (XDP_TX)    */
#define F_UDP_DEFDROP  (1U << 4)   /* UDP to unregistered service is dropped          */
#define F_DROP_UNSUP   (1U << 5)   /* IPv4 protocol other than ICMP/TCP/UDP toward the protected host is dropped (enforce) */

/* ---- GCRA parameters: T = 1e9/rate, tau = (burst-1)*T ---------------------- */
struct gcra_p { __u64 T_ns, tau_ns; };

/* Rule thresholds for LAPIS-R (permille unless stated). -1 disables a term. */
struct rule_cfg {
	__s32 atk_ratio_pm, sus_ratio_pm;   /* baseline_ratio_pm                */
	__s32 atk_vs_pm,    sus_vs_pm;      /* verif_success_pm <= value        */
	__s32 atk_pool_pm,  sus_pool_pm;    /* pool_util_pm >= value            */
};

#define NREFL 8
#define NBOGON_ALLOW 4

struct lapis_cfg {
	__u32 abi, flags;
	__u64 window_ns, settle_ns;
	__u64 recip_sub;                    /* (16<<32)/window_ns                */
	__u32 ncpu;                         /* CPUs summed by the timer          */
	__u32 outside_if, inside_if;
	__u32 protected_ip, gateway_ip;     /* network order                     */
	__u32 outside_net, outside_mask;    /* legitimate source prefix on outside */
	__u32 inside_net,  inside_mask;     /* protected prefix                  */
	__u32 allow_net[NBOGON_ALLOW], allow_mask[NBOGON_ALLOW]; /* lab special-purpose allow-list */
	__u32 floor_pps[C_N];
	struct gcra_p l1v[C_N], l1u[C_N], l2[C_N], l3[C_N], l4[C_N];
	__u32 l3_rate[C_N], l4_rate[C_N], reserve_rate[C_N]; /* pps, for the config invariant + slices */
	struct gcra_p arp_known;            /* per known MAC                     */
	struct gcra_p dns_unm;              /* global pool for UNMATCHED DNS     */
	struct gcra_p icmp_err, icmp_unpaired;
	struct gcra_p chal;                 /* challenge (SYN-ACK) global limiter */
	__u16 l3_scale_pm[M_N];             /* 1000, 500, 250                    */
	__u16 pad0;
	__u32 ttl_ver_s, block0_s, blockmax_s, probation_s;
	__u32 escalate_windows;
	__u32 hh_mult;                      /* heavy hitter = est > hh_mult * fair share */
	__u32 hh_min_pkts[C_N];
	__u8  model_sel[C_N];               /* 0=R 1=DT 2=RF 3=MLP 4=PROP-DT 5=PROP-RF 6=PROP-MLP */
	__u32 seed;
	__u32 refl_port[NREFL];             /* known reflection source ports (0 = end) */
	struct rule_cfg rule[C_N];
	__u64 secret[2][2];                 /* secret[0]: immutable per-load 128-bit CSPRNG key */
	__u32 test_cost_iters;              /* unused in production              */
	__u32 flow_idle_s;                  /* established-flow idle lifetime, refreshed only by the protected host (ABI 7) */
};

/* ---- parsed packet ---------------------------------------------------------- */
#define DNS_QUESTION_BYTES 132 /* existing parser bound: 128 name bytes + QTYPE/QCLASS */
struct dnsq_key {
	__u32 cip, sip; __u16 cport, txid; __u32 pad;
	__u8 question[DNS_QUESTION_BYTES]; /* exact bounded question, not a 32-bit hash identity */
};
struct pkt {
	__u32 src, dst, len, seq, ack, qfp, tpa;
	__u16 sport, dport, dnsid, icmpid, udplen, ip_pl, icmpseq, tcp_hlen;
	__u8  proto, tcpflags, icmptype, icmpcode;
	__u8  is_arp, arpop, is_frag, first_frag;
	__u8  qr, qcomplete, dns_ok, ihl;
	__u8  smac[6], sha[6];
	struct dnsq_key dns_key; /* canonical question, zero-padded; qfp is diagnostic only */
};

/* ---- map value types --------------------------------------------------------- */
struct skey { __u64 id; __u32 cls; __u32 pad; };           /* pad = TCP service port in verified ONLY; zero in blocked */

struct verified_ent { __u64 exp_ns; __u64 tat; __u8 mac[6]; __u8 pad[2]; __u32 flags; };
struct blocked_ent  { __u64 exp_ns; __u32 strikes; __u32 ttl_s; __u64 last_ns; };
struct arp_ent      { __u64 tat; __u64 known_until; };
struct hs_key  { __u32 cip, sip; __u16 cport, sport; };
struct hs_ent  { __u32 seq; __u32 client_next; __u64 exp_ns; };
/* Established TCP flow (ABI 7). Same 4-tuple key as tcp_hs. Created by a completed passive handshake or by evidence the protected
 * host itself sent (outbound SYN); extended ONLY by packets from the protected host while still live;
 * shortened by host FIN, removed by host RST. Unsolicited ACKs cannot create or revive trust.
 * Losing an entry (LRU, expiry) degrades the flow to the budgeted unverified path; it never hard-cuts a low-rate flow. */
/* Store closing state and deadline in one aligned word for atomic transitions. */
#define FLOW_CLOSING_BIT (1ULL << 63)
#define FLOW_DEADLINE_MASK (~FLOW_CLOSING_BIT)
struct flow_ent { __u64 exp_ns; };
#define FLOW_NEW_NS   (30ULL * L_NS)   /* host-originated SYN: pending until the host ACKs                 */
#define FLOW_CLOSE_NS (30ULL * L_NS)   /* host FIN: keep long enough for the closing ACKs, then forget     */
/* Pending challenges are bounded, short-lived and consumed under a map-value lock. */
struct chal_ent { struct bpf_spin_lock lock; __u32 used; __u64 exp_ns; __u32 cookie, isn; struct hs_key tuple; __u32 pad; };
#define CHAL_SLOTS 16384
/* Detection watchdog (audit X3). mode_step() ignores invalid windows, so a starved timer would freeze the mode in NORMAL
 * exactly when an attack saturates the CPUs. Fail-safe: after FAILSAFE_INVALID_WINDOWS consecutive invalid windows the mode
 * rises one level per window (blind -> assume the worst); valid windows resume the normal controller and its hysteresis.
 * If the timer stops completely (no rotation for STALE_WINDOWS windows after it has run once), the packet path itself
 * treats TCP as ATTACK for challenge issuance. */
#define FAILSAFE_INVALID_WINDOWS 3
#define STALE_WINDOWS 5
struct dnsq_ent { __u32 qfp; __u32 pad; __u64 exp_ns; };
struct echo_key { __u32 remote, local; __u16 id, seq; };
struct u5_key   { __u32 remote, local; __u16 rport, lport; __u8 proto, pad[3]; };
struct svc_key  { __u32 ip; __u16 port; __u8 proto, pad; };
#define SVC_SERVER 1
#define SVC_CLIENT 2
struct svc_ent  { __u32 role; __u32 pad; };
struct exp_ent  { __u64 exp_ns; };

/* ---- per-CPU window banks ----------------------------------------------------- */
struct bank_tag { __u32 ep[2]; };                         /* epoch whose data each bank holds */
struct pc_bank {
	__u64 off_total;
	__u64 off_pkts[C_N], off_bytes[C_N], off_unver[C_N];
	__u64 try_[C_N], ok_[C_N];                        /* verification attempts / successes  */
	__u64 drops[C_N], l4hit[C_N];                     /* post-action (never model input)    */
	__u32 szh[C_N][8];
	__u32 sub[C_N][16];
	__u64 syn_cnt, dns_cnt;                           /* proposal features: SYN w/o ACK, any UDP port 53 */
};
#define HLL_M 1024
struct hll_reg { __u8 r[HLL_M]; };
#define SS_SETS 32
#define SS_WAYS 4
struct ss_ent  { __u64 key; __u32 cnt; __u32 err; };
struct ss_bank { struct ss_ent e[SS_SETS * SS_WAYS]; };

struct why_s { __u64 c[(C_N + 1) * W_N]; };              /* reason counters, index cls*W_N+why, cls==C_N: none */

/* ---- global budget slice (per CPU) -------------------------------------------- */
struct slice { __u64 tat, T_ns, tau_ns; __u32 seq, pad; };
enum { LV_L3 = 0, LV_L4 = 1, LV_DNSU = 2, LV_ICMPE = 3, LV_ICMPU = 4, LV_CHAL = 5, LV_PROOF = 6, LV_N };

/* ---- epoch ---------------------------------------------------------------------- */
/* The lock protects the metadata pair and outstanding forward writers.
 * No helpers or packet processing execute while it is held. */
struct epoch_s {
 struct bpf_spin_lock lock;
 __u32 epoch;
 __u64 ws_ns;
 __u32 writers[2];
};

/* Ordered, single-copy accesses for the cross-CPU epoch publication below. Linux memory-barriers.txt: memory references not
 * protected by READ_ONCE()/WRITE_ONCE() may be merged, split or reordered by the compiler, so the "ws first, then epoch"
 * order the design relies on has to be spelled out. These are compiler-level only: the lab target is x86 (TSO keeps
 * store->store and load->load order in hardware). A weakly ordered CPU would need real release/acquire barriers. */
#define L_READ_ONCE(x)      (*(const volatile __typeof__(x) *)&(x))
#define L_WRITE_ONCE(x, v)  (*(volatile __typeof__(x) *)&(x) = (v))
#define L_BARRIER()         __asm__ __volatile__("" ::: "memory")

/* ---- mode / baseline state (timer is the only writer) --------------------------- */
struct mode_s { __u32 mode, since_epoch, stable, streak_atk, ncold, pad; __u64 baseline_pps; };

/* ---- model input vector (13 features, u16, <= 32767) -----------------------------
 * raw[NFEAT] is the log vector: 13 model features + F_DROP (metric, R_hard; post-action, never a model input).
 * enc.f[0..12] is the model input. enc.f[F_DROP] = enc.f[14] = enc.f[15] = 0 always.
 * For C_TCP, enc.f[F_VS] = 0 as well (spec 9, feature 4): the SYN success rate depends on the guard in enforce. */
#define NFEAT 14
struct feat { __u16 f[16]; };
enum { F_PPS, F_PPSU, F_UNVR, F_VS, F_NEWSRC, F_UNIQ, F_TOP1, F_TOP8, F_AVG, F_SZMODE,
       F_BURST, F_BASE, F_POOL, F_DROP };   /* F_DROP = rancangan 7.3 fitur 14: raw only */

/* ---- events ------------------------------------------------------------------------ */
enum { EV_WINDOW = 1, EV_MODE = 2, EV_BLOCK = 3, EV_SUMMARY = 4 };
struct lapis_event {
	__u32 abi, type, cls, valid;
	__u32 mode, prev_mode, enforce, model_sel;
	__u64 epoch, start_ns, end_ns;
	__u64 raw[NFEAT];            /* un-encoded evidence (pps etc.)                 */
	__u16 enc[16];               /* exact model input                              */
	__u64 off_pkts, off_unver, drops, cb_ns;
	__u64 ip;                    /* EV_BLOCK: source id                            */
	__u32 aux0, aux1;
};

/* ---- periodic path state (timer is the only writer) ------------------------------- */
#define CAND_N  512
struct cand_ent  { __u64 key; __u32 est; __u32 err; };    /* key = ((cls+1)<<56)|id, est = summed Space-Saving count */

struct cagg {                                              /* one window, one class, summed over CPUs */
	__u64 off_pkts, off_bytes, off_unver, try_, ok_, drops, l4hit;
	__u32 szh[8], sub[16];
	__u64 cpu_pkts[LAPIS_MAXCPU];
	__u32 uniq, new_src, top1, top8, top[8];
	__u64 raw[NFEAT];
	struct feat enc;
};
struct tstate {
	__u32 phase, running, ep_old, seen;
	__u64 ws_old, we_old, dt_ns, cb_start, cb_max_ns, off_total;
	__u32 valid, windows, ev_drops, cand_over;
	__u64 chal_nonce;                /* atomic issuance counter; key is cfg.secret[0] */
	__u32 prev_uniq[C_N];
	__u32 share[LAPIS_MAXCPU];                 /* scratch: per-CPU budget shares (rebal) */
	__u32 hll_pos[C_N], hll_cpu_pos[C_N], hll_zu[C_N], hll_zc[C_N];
	__u64 hll_su[C_N], hll_sc[C_N];
	__u32 a_unique, invalid_run;     /* a_unique: window-wide unique sources (proposal f[8]); invalid_run: consecutive invalid windows (watchdog) */
	__u64 a_syn, a_dns;              /* proposal features f[3], f[6]: window totals summed over CPUs */
	__s32 a_pred; __u32 a_pad;       /* proposal model verdict for this window: -1 none, 0 normal, 1..5 = class k+1 */
	__u64 a_f[9];                    /* the 9-feature vector the proposal model last saw (evidence/tests) */
	struct cagg c[C_N];
};
struct tctl { struct bpf_timer t; __u32 running; __u32 pad; };
enum { PH_ROTATE = 0, PH_SUM, PH_HLL0, PH_HLL1, PH_HLL2, PH_HLL3, PH_HLL4, PH_HH, PH_DECIDE, PH_BLOCK,
       PH_REBAL, PH_END, PH_N };
#define LAPIS_MODE_UNK 6

/* ---- test plumbing (only used by the test object) ------------------------------------ */
struct test_io { __s32 code; __u32 verdict; struct pkt p; };

/* ---- helpers shared with the host --------------------------------------------------- */
#ifndef L_INLINE
#define L_INLINE static __inline__ __attribute__((always_inline))
#endif
#endif
