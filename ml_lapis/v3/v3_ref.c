/* Exact C/eBPF-compatible integer reference for LAPIS-ML v3 (ABI 12 Candidate).
 * Zero floating-point operations; compiles both as a host shared library (.so)
 * for bit-exact parity testing and under clang -target bpf -mcpu=v3.
 */
#include <linux/types.h>

#ifdef __clang__
#define V3_NO_UNROLL _Pragma("clang loop unroll(disable)")
#else
#define V3_NO_UNROLL
#endif

#define Q14_ONE 16384U
#define Q10_ONE 1024
#define L_NS 1000000000ULL
#define N_V3_FEATS 14
#define GBDT_MAX_TREES 32
#define GBDT_MAX_NODES 15
#define ML_LEAF 255
#define ES_SETS 64
#define ES_WAYS 4
#define ES_LAMBDA 8

enum { C_ARP = 0, C_ICMP, C_TCP, C_UDP, C_DNS, C_N };
enum { M_NORMAL = 0, M_SUSPECT = 1, M_ATTACK = 2 };

struct v3_obs {
	__u64 dt_ns;
	__u64 off_pkts, off_bytes, off_struct_ok, off_ver_pre, off_opener, off_unver_req, off_port_anom;
	__u64 uniq, new_src, unv_top1, unv_top8;
	__u64 hs_ack_matched, rev_synack_tx, rev_rst_tx, rev_dns_q;
	__u64 udp_srv_new, rev_udp_promoted, dns_bad_or_incomp, icmp_bad_err_or_unp, arp_unsol_reply;
	__u64 l3_rate, floor_pps, l4hit, drops, sketch_factor;
	__u32 szh[8];
	__u32 sub_unv[16];
	__u32 cls, dport_bits;
	__u8  udp_srv_active, valid, blind_egress, sampling_step_change;
};

struct v3_baseline_state {
	__u32 mode, since_epoch, stable, ncold;
	__s32 cusum;
	__u32 prev_srv_syn_resp, prev_hs_ack_matched;
	__u64 prev_nv_rate, base_pps, anchor_pps, base_unv_pps;
	__u16 base_szh_q14[8];
	__u16 base_unvr_q14, base_open_q14, base_churn_q14, base_upp_q14;
	__u16 base_unv_top8_q14, base_port_anom_q14, base_burst_q14, base_dport_bits_q14;
	__u32 dist_init_mask, pad_bs;
};

struct v3_gbdt_node {
	union {
		__u16 threshold;
		__s16 leaf_q10;
	};
	__u8 feature;
	__u8 left;
	__u8 right;
	__u8 pad[3];
};

struct v3_gbdt_tree {
	struct v3_gbdt_node nodes[GBDT_MAX_NODES];
};

struct v3_gbdt_model {
	__u32 cls, n_trees;
	__s32 base_score_q10, tau_sus_q10, tau_atk_q10;
	__s32 cusum_indiff_q10, cusum_pos_cap, cusum_neg_cap;
	__s32 cusum_sus, cusum_atk, cusum_max;
	struct v3_gbdt_tree trees[GBDT_MAX_TREES];
};

struct v3_es_entry {
	__u64 key;
	__u32 pos_cnt;
	__u32 pad;
};

struct v3_es_bank {
	struct v3_es_entry ways[ES_SETS * ES_WAYS];
	__u32 neg[ES_SETS];
};

struct v3_feat_aux {
	__u64 pps, nv_rate, nv;
	int hs_conf;
	__u16 sz_bins[8];
	__u16 unvr_q14, open_q14, pa_q14, dbits_q14;
	__u16 churn_q14, upp_q14, top8_q14, burst_q14;
};

static __inline__ __attribute__((always_inline)) __u64 v3_mix64(__u64 x)
{
	x ^= x >> 30; x *= 0xbf58476d1ce4e5b9ULL;
	x ^= x >> 27; x *= 0x94d049bb133111ebULL;
	return x ^ (x >> 31);
}

static __inline__ __attribute__((always_inline)) __u32 q14_ratio(__u64 a, __u64 b)
{
	if (!b || !a) return 0;
	if (a >= b) return Q14_ONE;
	if (a <= (~0ULL >> 14)) return (__u32)((a << 14) / b);
	__u64 rem = a, q = 0;
V3_NO_UNROLL
	for (int i = 0; i < 14; i++) {
		__u64 carry = rem >> 63;
		rem <<= 1;
		q <<= 1;
		if (carry || rem >= b) {
			rem -= b;
			q |= 1;
		}
	}
	return (__u32)q;
}

static __inline__ __attribute__((always_inline)) __u32 q14_sat(__u64 a, __u64 b)
{
	if (!a) return 0;
	if (!b) return Q14_ONE;
	__u64 den = a + b;
	if (den < a)
		return q14_ratio(a >> 1, (a >> 1) + (b >> 1) + ((a & 1) & (b & 1)));
	return q14_ratio(a, den);
}

void v3_es_update(struct v3_es_bank *bank, __u32 cls, __u64 src_id, __u32 count, __u64 seed)
{
	if (!bank || cls >= C_N) return;
	__u64 key = ((__u64)(cls + 1) << 56) | (src_id & 0x00FFFFFFFFFFFFFFULL);
	__u32 s = (__u32)(v3_mix64(key ^ seed) >> 40) & (ES_SETS - 1);
	__u32 base = s * ES_WAYS;
	__u32 min_w = 0, min_c = 0xFFFFFFFFU;
V3_NO_UNROLL
	for (int w = 0; w < ES_WAYS; w++) {
		struct v3_es_entry *e = &bank->ways[base + w];
		if (e->key == key) { e->pos_cnt += count; return; }
		if (e->key == 0) { e->key = key; e->pos_cnt = count; return; }
		if (e->pos_cnt < min_c) { min_c = e->pos_cnt; min_w = (__u32)w; }
	}
	bank->neg[s] += count;
	if ((__u64)bank->neg[s] >= (__u64)ES_LAMBDA * min_c) {
		struct v3_es_entry *ev = &bank->ways[base + min_w];
		ev->key = key;
		ev->pos_cnt = count;
		bank->neg[s] = 0;
	}
}

static __inline__ __attribute__((always_inline)) __u64 abs_diff64(__u64 a, __u64 b)
{
	return a >= b ? a - b : b - a;
}

static __inline__ __attribute__((always_inline)) __u64 v3_slew_ewma(__u64 cur, __u64 obs)
{
	if (!cur) return obs;
	if (obs >= cur) {
		__u64 step = (obs - cur) >> 7;
		__u64 max_step = cur >> 7;
		if (!max_step) max_step = 1;
		if (step > max_step) step = max_step;
		else if (!step && obs > cur && cur < 128) step = 1;
		return cur + step;
	}
	return cur - ((cur - obs) >> 4);
}

static __inline__ __attribute__((always_inline)) __u16 v3_ewma_u16(__u16 cur, __u16 obs, int init_flag, int warmup)
{
	if (init_flag) return obs;
	int up_s = warmup ? 2 : 6;
	int dn_s = warmup ? 2 : 4;
	if (obs >= cur) return (__u16)(cur + ((obs - cur) >> up_s));
	return (__u16)(cur - ((cur - obs) >> dn_s));
}

static __inline__ __attribute__((always_inline)) int v3_l4_pressure(const struct v3_obs *o)
{
	__u64 p = o->off_pkts ? o->off_pkts : 1;
	return o->l4hit >= 2 && o->l4hit * 100 >= p;
}

__s32 v3_gbdt_predict(const struct v3_gbdt_model *m, const __u16 f[16])
{
	if (!m || !f) return 0;
	__s32 total = m->base_score_q10;
	__u32 nt = m->n_trees > GBDT_MAX_TREES ? GBDT_MAX_TREES : m->n_trees;
V3_NO_UNROLL
	for (__u32 t = 0; t < GBDT_MAX_TREES; t++) {
		if (t >= nt) break;
		__u32 idx = 0;
V3_NO_UNROLL
		for (int d = 0; d < 4; d++) {
			if (idx >= GBDT_MAX_NODES) break;
			const struct v3_gbdt_node *n = &m->trees[t].nodes[idx];
			if (n->feature == ML_LEAF) {
				total += n->leaf_q10;
				break;
			}
			if (n->feature >= N_V3_FEATS) break;
			idx = f[n->feature] <= n->threshold ? n->left : n->right;
		}
	}
	return total;
}

void v3_feat_calc(const struct v3_obs *obs, const struct v3_baseline_state *ms, __u16 f[16],
                  struct v3_feat_aux *aux)
{
	__u64 dt = obs->dt_ns ? obs->dt_ns : L_NS;
	__u64 p = obs->off_pkts;
	__u64 s_ok = obs->off_struct_ok < p ? obs->off_struct_ok : p;
	__u64 v_est = obs->off_ver_pre < s_ok ? obs->off_ver_pre : s_ok;
	__u64 rem = s_ok - v_est;
	__u64 op = obs->off_opener < rem ? obs->off_opener : rem;
	rem -= op;
	__u64 u_req = obs->off_unver_req < rem ? obs->off_unver_req : rem;
	__u64 nv = p - v_est;

	__u64 pps = p * L_NS / dt;
	__u64 nv_rate = nv * L_NS / dt;
	__u64 floor_p = obs->floor_pps ? obs->floor_pps : 1;
	__u64 floor_u = floor_p / 4;
	if (!floor_u) floor_u = 1;
	__u64 base_p = (ms->ncold >= 2 && ms->base_pps > floor_p) ? ms->base_pps : floor_p;
	__u64 base_u = (ms->ncold >= 2 && ms->base_unv_pps > floor_u) ? ms->base_unv_pps : floor_u;
	__u64 cap_win = obs->l3_rate * dt / L_NS;

	for (int i = 0; i < 16; i++) f[i] = 0;
	f[0] = pps > base_p ? (__u16)q14_ratio(pps - base_p, pps) : 0;
	f[1] = nv_rate > base_u ? (__u16)q14_ratio(nv_rate - base_u, nv_rate) : 0;
	if (cap_win) {
		__u64 db = cap_win >> 3;
		__u64 exc = nv > db ? nv - db : 0;
		f[2] = (__u16)q14_sat(exc, cap_win);
	}

	int q_ok = p >= 32;
	int q_n = nv >= 16;
	f[3] = q_ok ? (__u16)(Q14_ONE - q14_ratio(s_ok, p)) : 0;

	__u16 unvr_q14 = q_ok ? (__u16)q14_ratio(u_req, p) : 0;
	__u16 base_unvr_allow = (ms->ncold >= 2 && (ms->dist_init_mask & 1U)) ? (ms->base_unvr_q14 < 4096 ? ms->base_unvr_q14 : 4096) : 0;
	f[4] = unvr_q14 > base_unvr_allow ? unvr_q14 - base_unvr_allow : 0;

	__u16 hs_fail = 0;
	int hs_conf = 0;
	if (obs->cls == C_TCP) {
		__u64 srv_2w = obs->rev_synack_tx + obs->rev_rst_tx + ms->prev_srv_syn_resp;
		__u64 ack_2w = obs->hs_ack_matched + ms->prev_hs_ack_matched;
		if (!obs->blind_egress && srv_2w >= 8) {
			hs_conf = 1;
			hs_fail = (__u16)(Q14_ONE - q14_ratio(ack_2w < srv_2w ? ack_2w : srv_2w, srv_2w));
		}
	} else if (obs->cls == C_UDP) {
		if (!obs->blind_egress && obs->udp_srv_active && obs->udp_srv_new >= 8) {
			hs_conf = 1;
			__u64 prom = obs->rev_udp_promoted < obs->udp_srv_new ? obs->rev_udp_promoted : obs->udp_srv_new;
			hs_fail = (__u16)(Q14_ONE - q14_ratio(prom, obs->udp_srv_new));
		} else if (q_ok) {
			hs_fail = (__u16)q14_ratio(obs->off_port_anom, p);
		}
	} else if (obs->cls == C_DNS) {
		hs_fail = q_ok ? (__u16)q14_ratio(obs->dns_bad_or_incomp, p) : 0;
		if (!obs->blind_egress && obs->rev_dns_q >= 8) hs_conf = 1;
	} else if (obs->cls == C_ICMP) {
		hs_fail = q_ok ? (__u16)q14_ratio(obs->icmp_bad_err_or_unp, p) : 0;
	} else if (obs->cls == C_ARP) {
		hs_fail = q_ok ? (__u16)q14_ratio(obs->arp_unsol_reply, p) : 0;
	}
	f[5] = hs_fail;

	int q_init = ms->ncold >= 2 && (ms->dist_init_mask & 1U);
	__u16 open_q14 = q_ok ? (__u16)q14_ratio(op, p) : 0;
	if (q_ok && q_init)
		f[6] = open_q14 > ms->base_open_q14 ? open_q14 - ms->base_open_q14 : 0;
	else if (q_ok && obs->cls == C_TCP)
		f[6] = open_q14 > 5734 ? open_q14 - 5734 : 0;

	__u64 tvd_sum = 0;
V3_NO_UNROLL
	for (int b = 0; b < 8; b++) {
		__u16 val = q_ok ? (__u16)q14_ratio(obs->szh[b], p) : 0;
		aux->sz_bins[b] = val;
		if (q_ok && q_init)
			tvd_sum += abs_diff64(val, ms->base_szh_q14[b]);
	}
	if (q_ok && q_init) {
		tvd_sum >>= 1;
		f[7] = tvd_sum > Q14_ONE ? Q14_ONE : (__u16)tvd_sum;
	}

	__u16 pa_q14 = q_ok ? (__u16)q14_ratio(obs->off_port_anom, p) : 0;
	__u32 db_raw = obs->dport_bits * 256U;
	__u16 db_q14 = q_ok ? (__u16)(db_raw > Q14_ONE ? Q14_ONE : db_raw) : 0;
	if (q_ok) {
		__u16 b_pa = q_init ? ms->base_port_anom_q14 : 0;
		__u16 b_db = q_init ? ms->base_dport_bits_q14 : 2048;
		__u16 pa_exc = pa_q14 > b_pa ? pa_q14 - b_pa : 0;
		__u16 db_exc = db_q14 > b_db ? db_q14 - b_db : 0;
		f[8] = (__u16)((pa_exc + db_exc) >> 1);
	}

	__u16 churn_q14 = 0;
	if (obs->uniq >= 16 && !obs->sampling_step_change && obs->valid) {
		churn_q14 = (__u16)q14_ratio(obs->new_src < obs->uniq ? obs->new_src : obs->uniq, obs->uniq);
		if (ms->ncold >= 2 && (ms->dist_init_mask & 4U))
			f[9] = churn_q14 > ms->base_churn_q14 ? churn_q14 - ms->base_churn_q14 : 0;
	}

	__u16 upp_q14 = (q_ok && obs->uniq) ? (__u16)q14_ratio(obs->uniq < p ? obs->uniq : p, p) : 0;
	if (q_ok && obs->uniq && ms->ncold >= 2 && (ms->dist_init_mask & 2U))
		f[10] = upp_q14 > ms->base_upp_q14 ? upp_q14 - ms->base_upp_q14 : 0;

	__u16 top8_q14 = q_ok ? (__u16)q14_ratio(obs->unv_top8 < p ? obs->unv_top8 : p, p) : 0;
	if (q_ok && q_init)
		f[11] = top8_q14 > ms->base_unv_top8_q14 ? top8_q14 - ms->base_unv_top8_q14 : 0;

	__u16 burst_q14 = 0;
	if (q_n) {
		__u32 smax = 0;
V3_NO_UNROLL
		for (int i = 0; i < 16; i++)
			if (obs->sub_unv[i] > smax) smax = obs->sub_unv[i];
		__u64 num = (__u64)smax * 16ULL;
		if (num > nv) burst_q14 = (__u16)q14_ratio(num - nv, num);
		if (ms->ncold >= 2 && (ms->dist_init_mask & 8U))
			f[12] = burst_q14 > ms->base_burst_q14 ? burst_q14 - ms->base_burst_q14 : 0;
		else
			f[12] = burst_q14 > 4096 ? burst_q14 - 4096 : 0;
	}

	if (ms->ncold >= 1 && nv_rate > ms->prev_nv_rate) {
		__u64 mx = nv_rate > ms->prev_nv_rate ? nv_rate : ms->prev_nv_rate;
		f[13] = (__u16)q14_ratio(nv_rate - ms->prev_nv_rate, mx + base_u);
	}

	aux->pps = pps; aux->nv_rate = nv_rate; aux->nv = nv; aux->hs_conf = hs_conf;
	aux->unvr_q14 = unvr_q14; aux->open_q14 = open_q14; aux->pa_q14 = pa_q14; aux->dbits_q14 = db_q14;
	aux->churn_q14 = churn_q14; aux->upp_q14 = upp_q14; aux->top8_q14 = top8_q14; aux->burst_q14 = burst_q14;
}

static __inline__ __attribute__((always_inline)) __u32 v3_safety_cap(
	const struct v3_obs *obs, const __u16 f[16], __u64 pps, int hs_conf)
{
	if (!obs->off_pkts) return M_NORMAL;
	int hs_healthy = 0;
	if (obs->cls == C_TCP) {
		hs_healthy = hs_conf && f[5] <= 2458 && f[7] <= 8192;
	} else if (obs->cls == C_DNS) {
		hs_healthy = f[4] <= 492 && f[5] <= 819;
	} else if (obs->cls == C_UDP) {
		if (obs->udp_srv_active)
			hs_healthy = (hs_conf && f[5] <= 2458 && f[4] <= 492 && f[7] <= 3277 && f[8] <= 1638 && f[6] <= 2458)
			          || (f[5] <= 2458 && f[4] <= 492 && f[7] <= 4915 && f[8] <= 1638 && f[0] < 12288);
		else
			hs_healthy = f[5] <= 1638 && f[6] <= 1638 && f[8] <= 1638 && f[7] <= 6554;
	} else {
		hs_healthy = f[4] <= 492 && f[5] <= 492 && f[6] <= 1638 && f[1] <= 8192 && f[0] < 12288;
	}
	if (hs_conf && f[5] <= 2458 && f[4] <= 492 && f[3] <= 328 && f[7] <= 3277 &&
	    f[6] <= 2458 && f[8] <= 1638 && !v3_l4_pressure(obs))
		return M_NORMAL;
	int proto_clean = (f[4] <= 492) && (f[3] <= 328) && (f[2] <= 4096) && !v3_l4_pressure(obs);
	if (proto_clean && hs_healthy) return M_NORMAL;
	if (pps < obs->floor_pps) return M_SUSPECT;
	return M_ATTACK;
}

static __inline__ __attribute__((always_inline)) int v3_proof_gate(
	const struct v3_obs *obs, const __u16 f[16])
{
	if (f[4] >= 2458 || f[5] >= 4915 || f[3] >= 1638 || f[2] >= 4096 || v3_l4_pressure(obs) ||
	    (f[4] >= 1229 && (f[1] >= 8192 || f[7] >= 2048 || f[6] >= 1229 || f[9] >= 3277)))
		return 1;
	if (f[0] >= 10923) {
		if (obs->cls == C_ICMP || obs->cls == C_ARP)
			return f[1] >= 10923;
		if (obs->cls == C_TCP)
			return f[6] >= 3277 || f[7] >= 3277 || f[8] >= 2458;
		if (obs->cls == C_UDP)
			return f[7] >= 4096 || f[8] >= 2458 || f[6] >= 3277 || f[12] >= 6554;
		return f[1] >= 10923 || f[7] >= 4096;
	}
	return 0;
}

static __inline__ __attribute__((always_inline)) __u32 v3_rule_level(
	const struct v3_obs *obs, const struct v3_baseline_state *ms, int relax)
{
	__u64 dt = obs->dt_ns ? obs->dt_ns : L_NS;
	__u64 p = obs->off_pkts;
	__u64 pps = p * L_NS / dt;
	__u64 base = (ms->ncold >= 2 && ms->base_pps > obs->floor_pps) ? ms->base_pps : obs->floor_pps;
	if (!base) base = 1;
	__u64 ratio_pm = pps * 1000 / base;
	__u64 unv_leg = obs->off_unver_req + (obs->cls == C_UDP || obs->cls == C_ICMP || obs->cls == C_ARP ? obs->off_opener : 0);
	__u64 ppsu = unv_leg * L_NS / dt;
	__u64 pool_pm = obs->l3_rate ? ppsu * 1000 / obs->l3_rate : 0;
	if (obs->cls == C_TCP) {
		__u64 vs_pm = 1000;
		if (obs->off_opener + obs->off_unver_req >= 8 && p) {
			__u64 bad = (obs->off_opener + obs->off_unver_req) * 1000 / p;
			vs_pm = bad >= 1000 ? 0 : 1000 - bad;
		}
		if (ratio_pm >= (relax ? 2000ULL : 4000ULL) && vs_pm <= (relax ? 650ULL : 300ULL)) return M_ATTACK;
		if (ratio_pm >= (relax ? 1000ULL : 2000ULL) || vs_pm <= (relax ? 800ULL : 600ULL)) return M_SUSPECT;
		return M_NORMAL;
	}
	if (obs->cls == C_DNS) {
		__u64 vs_pm = 1000;
		if (p >= 8) {
			__u64 bad = obs->off_unver_req * 1000 / p;
			vs_pm = bad >= 1000 ? 0 : 1000 - bad;
		}
		__u64 fl = relax ? obs->floor_pps / 2 : obs->floor_pps;
		if (pps >= fl && vs_pm <= (relax ? 750ULL : 500ULL)) return M_ATTACK;
		if (vs_pm <= (relax ? 900ULL : 800ULL)) return M_SUSPECT;
		return M_NORMAL;
	}
	__u64 fl = relax ? obs->floor_pps / 2 : obs->floor_pps;
	if (pps >= fl && (ratio_pm >= (relax ? 2000ULL : 4000ULL) || pool_pm >= (relax ? 450ULL : 900ULL))) return M_ATTACK;
	if (ratio_pm >= (relax ? 1000ULL : 2000ULL) || pool_pm >= (relax ? 300ULL : 600ULL)) return M_SUSPECT;
	return M_NORMAL;
}

__s32 v3_mode_step(const struct v3_obs *obs, struct v3_baseline_state *ms,
                   const struct v3_gbdt_model *m, __u32 epoch, __u16 out_f[16])
{
	struct v3_feat_aux aux = {};
	v3_feat_calc(obs, ms, out_f, &aux);
	if (!obs->valid) return 0;

	__s32 margin = v3_gbdt_predict(m, out_f);
	__u32 ml_raw = margin >= m->tau_atk_q10 ? M_ATTACK : margin >= m->tau_sus_q10 ? M_SUSPECT : M_NORMAL;

	__s32 delta = margin - m->cusum_indiff_q10;
	if (delta > m->cusum_pos_cap) delta = m->cusum_pos_cap;
	else if (delta < -m->cusum_neg_cap) delta = -m->cusum_neg_cap;
	__s32 cnew = ms->cusum + delta;
	if (cnew < 0) cnew = 0;
	if (cnew > m->cusum_max) cnew = m->cusum_max;
	int cold_boot_clean = ms->ncold < 2 && out_f[5] <= 2458 && out_f[4] <= 819 &&
	                      out_f[3] <= 328 && out_f[6] <= 1638 && out_f[2] <= 5461 && !v3_l4_pressure(obs);
	if (cold_boot_clean && ml_raw != M_ATTACK)
		cnew = 0;
	ms->cusum = cnew;

	__u32 cusum_lvl = cnew >= m->cusum_atk ? M_ATTACK : cnew >= m->cusum_sus ? M_SUSPECT : M_NORMAL;
	__u32 cap = v3_safety_cap(obs, out_f, aux.pps, aux.hs_conf);
	__u32 rule_raw = v3_rule_level(obs, ms, 0);
	__u32 rule_stay = v3_rule_level(obs, ms, 1);

	__u32 want = (cold_boot_clean && ml_raw != M_ATTACK) ? M_NORMAL : (ml_raw > cusum_lvl ? ml_raw : cusum_lvl);
	int pgate = v3_proof_gate(obs, out_f);
	if (want == M_ATTACK && !pgate) want = M_SUSPECT;
	if (want > cap) want = cap;

	__u64 dt = obs->dt_ns ? obs->dt_ns : L_NS;
	__u64 hard_pool_pm = obs->l3_rate ? (aux.nv * L_NS / dt * 1000 / obs->l3_rate) : 0;
	int hard_ovr = aux.pps >= obs->floor_pps && (v3_l4_pressure(obs) || (obs->l3_rate && hard_pool_pm >= 950 && cap == M_ATTACK));
	__u32 prev = ms->mode;

	if (hard_ovr) {
		ms->mode = M_ATTACK;
		ms->stable = 0;
		if (prev != M_ATTACK) ms->since_epoch = epoch;
	} else if (want > prev) {
		ms->mode = prev + 1 > M_ATTACK ? M_ATTACK : prev + 1;
		ms->stable = 0;
		ms->since_epoch = epoch;
	} else if (want < prev) {
		int hold = (margin >= m->tau_sus_q10) || (ms->cusum >= m->cusum_sus) || (rule_stay >= prev && cap >= prev);
		if (hold) {
			ms->stable = 0;
		} else if (++ms->stable >= 5) {
			ms->mode = prev - 1;
			ms->stable = 0;
			ms->since_epoch = epoch;
		}
	} else {
		ms->stable = 0;
	}

	int proto_clean_cold = obs->valid && ms->mode == M_NORMAL && out_f[5] <= 2458 && out_f[4] <= 819 &&
	                       out_f[3] <= 328 && out_f[6] <= 1638 && out_f[2] <= 5461 && !v3_l4_pressure(obs);
	int clean = (ms->ncold < 5) ? proto_clean_cold : (
		proto_clean_cold && ml_raw == M_NORMAL && rule_raw == M_NORMAL && ms->cusum == 0 &&
		out_f[5] <= 1638 && out_f[2] <= 4096
	);
	if (clean) {
		int warmup = ms->ncold < 10;
		if (ms->ncold == 0) {
			ms->base_pps = aux.pps;
			ms->anchor_pps = aux.pps;
			ms->base_unv_pps = aux.nv_rate;
		} else if (warmup) {
			ms->anchor_pps = aux.pps >= ms->anchor_pps ? ms->anchor_pps + ((aux.pps - ms->anchor_pps) >> 2)
			                                           : ms->anchor_pps - ((ms->anchor_pps - aux.pps) >> 2);
			ms->base_pps = aux.pps >= ms->base_pps ? ms->base_pps + ((aux.pps - ms->base_pps) >> 2)
			                                       : ms->base_pps - ((ms->base_pps - aux.pps) >> 2);
			ms->base_unv_pps = aux.nv_rate >= ms->base_unv_pps ? ms->base_unv_pps + ((aux.nv_rate - ms->base_unv_pps) >> 2)
			                                                   : ms->base_unv_pps - ((ms->base_unv_pps - aux.nv_rate) >> 2);
		} else {
			if (aux.pps >= ms->anchor_pps) ms->anchor_pps += (aux.pps - ms->anchor_pps) >> 10;
			else ms->anchor_pps -= (ms->anchor_pps - aux.pps) >> 9;
			__u64 cand_pps = v3_slew_ewma(ms->base_pps, aux.pps);
			if ((out_f[6] > 1024 || out_f[9] > 1024 || out_f[7] > 1638 || out_f[1] > 4096) && ms->anchor_pps) {
				__u64 cap_a = ms->anchor_pps + (ms->anchor_pps >> 1);
				if (cand_pps > cap_a) cand_pps = cap_a;
			}
			ms->base_pps = cand_pps;
			ms->base_unv_pps = v3_slew_ewma(ms->base_unv_pps, aux.nv_rate);
		}
		if (obs->off_pkts >= 32) {
			int init_q = (ms->dist_init_mask & 1U) == 0;
V3_NO_UNROLL
			for (int b = 0; b < 8; b++)
				ms->base_szh_q14[b] = v3_ewma_u16(ms->base_szh_q14[b], aux.sz_bins[b], init_q, warmup);
			ms->base_unvr_q14 = v3_ewma_u16(ms->base_unvr_q14, aux.unvr_q14, init_q, warmup);
			ms->base_open_q14 = v3_ewma_u16(ms->base_open_q14, aux.open_q14, init_q, warmup);
			ms->base_port_anom_q14 = v3_ewma_u16(ms->base_port_anom_q14, aux.pa_q14, init_q, warmup);
			ms->base_dport_bits_q14 = v3_ewma_u16(ms->base_dport_bits_q14, aux.dbits_q14, init_q, warmup);
			ms->base_unv_top8_q14 = v3_ewma_u16(ms->base_unv_top8_q14, aux.top8_q14, init_q, warmup);
			ms->dist_init_mask |= 1U;
			if (obs->uniq) {
				int init_u = (ms->dist_init_mask & 2U) == 0;
				ms->base_upp_q14 = v3_ewma_u16(ms->base_upp_q14, aux.upp_q14, init_u, warmup);
				ms->dist_init_mask |= 2U;
			}
		}
		if (obs->uniq >= 16 && !obs->sampling_step_change) {
			int init_c = (ms->dist_init_mask & 4U) == 0;
			ms->base_churn_q14 = v3_ewma_u16(ms->base_churn_q14, aux.churn_q14, init_c, warmup);
			ms->dist_init_mask |= 4U;
		}
		if (aux.nv >= 16) {
			int init_b = (ms->dist_init_mask & 8U) == 0;
			ms->base_burst_q14 = v3_ewma_u16(ms->base_burst_q14, aux.burst_q14, init_b, warmup);
			ms->dist_init_mask |= 8U;
		}
		if (ms->ncold < 10000 && (obs->off_pkts >= 16 || ms->ncold > 0)) ms->ncold++;
	}

	ms->prev_nv_rate = aux.nv_rate;
	ms->prev_srv_syn_resp = (__u32)(obs->rev_synack_tx + obs->rev_rst_tx);
	ms->prev_hs_ack_matched = (__u32)obs->hs_ack_matched;
	return margin;
}
