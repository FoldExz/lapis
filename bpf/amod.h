/* LAPIS+A: window-wide, 9-feature, 6-class single-head model (DT / RF / Q14 MLP).
 *
 * LAPIS-M (models.h) keeps one binary model per traffic class on 13 evidence features. The proposal instead looks at
 * the WHOLE window once and names one class: 0 normal, 1 ARP, 2 ICMP, 3 SYN, 4 UDP, 5 DNS-amplification.
 * ph_a() builds those 9 features from the already-summed window state, runs the selected model once, and stores the
 * verdict in ts->a_pred. decide_class() then maps it onto each class (a_pred == k + 1 means "k is under attack"), so the
 * mode controller (two-window attack rule, floors, hysteresis, R_hard) is shared with every other variant and only the
 * detector differs.
 *
 *   f[0] packet_rate  f[1] byte_rate  f[2] arp_count  f[3] syn_count (SYN without ACK)  f[4] udp_count (non-DNS)
 *   f[5] icmp_count   f[6] dns_count (UDP port 53 either way)  f[7] avg_packet_size  f[8] unique_src (window-wide HLL)
 * Rates and counts are normalised to one second, so a window_ns other than 1 s sees the scale the model was trained on.
 * Selectors (lapis_cfg.model_sel): 4 = DT, 5 = RF, 6 = MLP. */
#ifndef LAPIS_AMOD_H
#define LAPIS_AMOD_H
struct hll_union { struct hll_reg *r[C_N]; __u64 S; };

static long hll_union_cb(__u32 j, void *vctx)
{
	struct hll_union *u = vctx;
	if (j >= HLL_M) return 1;
	__u8 v = 0;
#pragma unroll
	for (int k = 0; k < C_N; k++) {
		__u8 x = u->r[k]->r[j];
		if (x > v) v = x;
	}
	__u32 rr = v & 63;
	u->S += hll_pow32(rr) + ((__u64)(rr == 0) << 48);
	return 0;
}

/* Union of the five class registers (identities are hashed class-independently, so max-merging is a valid union):
 * the window-wide unique-source estimate that feature f[8] needs. Called once per window after the last class merge. */
__noinline int ph_a_uniq(struct tstate *ts)
{
	if (!ts) return -1;
	struct hll_union u = { .S = 0 };
#pragma unroll
	for (int k = 0; k < C_N; k++) {
		__u32 key = k;
		u.r[k] = bpf_map_lookup_elem(&hll_cur, &key);
		if (!u.r[k]) return -1;
	}
	bpf_loop(HLL_M, hll_union_cb, &u, 0);
	const __u64 ZMASK = (1ULL << 48) - 1;
	ts->a_unique = hll_from(u.S & ZMASK, (__u32)(u.S >> 48));
	return 0;
}

static __always_inline __u64 ph_a_rate(__u64 val, __u64 dt)
{
	if (val <= (~0ULL / L_NS))
		return val * L_NS / dt;
	__u64 dt_scaled = dt >> 16;
	return (val >> 16) * L_NS / (dt_scaled ? dt_scaled : 1);
}

static __noinline int ph_a(struct tstate *ts, const struct lapis_gen_bundle *b, __u64 now)
{
	(void)now;
	if (!ts || !b) return -1;
	const struct lapis_cfg *c = &b->cfg;
	ts->a_pred = -1;
	__u32 sel = 0;
#pragma unroll
	for (int k = 0; k < C_N; k++) {
		__u32 s = c->model_sel[k] & 7;
		if (s >= 4) { sel = s; break; }
	}
	if (sel < 4 || !ts->valid) return 0;       /* an invalid window never produces a verdict */

	__u64 dt = ts->dt_ns ? ts->dt_ns : c->window_ns;
	__u64 pk = 0, by = 0;
#pragma unroll
	for (int k = 0; k < C_N; k++) { pk += ts->c[k].off_pkts; by += ts->c[k].off_bytes; }
	__u64 dns = ts->a_dns;
	__u64 udp_all = ts->c[C_UDP].off_pkts + ts->c[C_DNS].off_pkts;
	__u64 udp = udp_all > dns ? udp_all - dns : 0;

	/* DECIDE owns tstate. Reuse its telemetry vector during inference. */
	_Static_assert(sizeof(ts->a_f) == sizeof(struct lapis_prop_features), "proposal feature vector size");
	__u64 *x = ts->a_f;
	x[0] = ph_a_rate(pk, dt);
	x[1] = ph_a_rate(by, dt);
	x[2] = ph_a_rate(ts->c[C_ARP].off_pkts, dt);
	x[3] = ph_a_rate(ts->a_syn, dt);
	x[4] = ph_a_rate(udp, dt);
	x[5] = ph_a_rate(ts->c[C_ICMP].off_pkts, dt);
	x[6] = ph_a_rate(dns, dt);
	x[7] = pk ? by / pk : 0;
	x[8] = b->ml.prop_dt.reserved & ML_PROP_P2 ? ph_a_rate(ts->a_unique, dt) : ts->a_unique;

	int p = lapis_ml_prop_predict(&b->ml, sel, (const struct lapis_prop_features *)x);
	ts->a_pred = (p >= 0 && p <= 5) ? p : -1;
	return 0;
}
#endif
