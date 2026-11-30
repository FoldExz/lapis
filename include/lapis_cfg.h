/* Host-side configuration helpers shared by the loader and the kernel tests.
 * Rates below are INITIAL engineering values [R], not DDoS limits; the spec requires them to be
 * calibrated on development benign traffic (FPR constraint) and then frozen. */
#ifndef LAPIS_CFG_H
#define LAPIS_CFG_H
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <errno.h>
#include <sys/random.h>
#include <arpa/inet.h>
#include "lapis.h"
#include "lapis_prim.h"
#if LAPIS_ABI == 12
#include "lapis_v3_shadow.h"
#endif

static inline __u64 gcra_interval(unsigned rate_pps) { return rate_pps ? L_NS / rate_pps : 0; }

static inline void gcra_set(struct gcra_p *g, unsigned rate_pps, unsigned burst)
{
	memset(g, 0, sizeof(*g));
	if (!rate_pps) return;                           /* T = 0 means "unlimited" in slices */
	g->T_ns = gcra_interval(rate_pps);
	g->tau_ns = (__u64)(burst ? burst - 1 : 0) * g->T_ns;
}

static inline unsigned gcra_rate(const struct gcra_p *g) { return g->T_ns ? (unsigned)(L_NS / g->T_ns) : 0; }
static inline __u64 gcra_burst(const struct gcra_p *g) { return gcra_burst_p(g); }

static inline int cfg_parse_model_sel(const char *s)
{
	if (!strcmp(s, "r") || !strcmp(s, "R") || !strcmp(s, "0")) return 0;
	if (!strcmp(s, "dt") || !strcmp(s, "DT") || !strcmp(s, "1")) return 1;
	if (!strcmp(s, "rf") || !strcmp(s, "RF") || !strcmp(s, "2")) return 2;
	if (!strcmp(s, "mlp") || !strcmp(s, "MLP") || !strcmp(s, "3")) return 3;
#if LAPIS_ENABLE_PROPOSAL
	if (!strcmp(s, "prop-dt") || !strcmp(s, "4")) return 4;
	if (!strcmp(s, "prop-rf") || !strcmp(s, "5")) return 5;
	if (!strcmp(s, "prop-mlp") || !strcmp(s, "6")) return 6;
#endif
	return -1;
}

static inline int cfg_set_tcp_cps(struct lapis_cfg *cfg, __u32 dst, __u32 port, __u32 rate, __u32 burst)
{
	__u32 count = cfg->tcp_cps_count;
	if (!port || port > 65535 || rate > LAPIS_OVERLOAD_MAX_PPS || burst > LAPIS_OVERLOAD_MAX_PPS ||
	    !!rate != !!burst || count > LAPIS_TCP_CPS_RULES) return -EINVAL;
	__u64 key = lapis_cps_key(dst, port);
	__u32 i = 0;
	while (i < count && lapis_cps_key(cfg->tcp_cps[i].dst, cfg->tcp_cps[i].port) < key) i++;
	int found = i < count && lapis_cps_key(cfg->tcp_cps[i].dst, cfg->tcp_cps[i].port) == key;
	if (!rate) {
		if (!found) return -ENOENT;
		memmove(&cfg->tcp_cps[i], &cfg->tcp_cps[i + 1], (count - i - 1) * sizeof(cfg->tcp_cps[0]));
		cfg->tcp_cps[--cfg->tcp_cps_count] = (struct lapis_tcp_cps){};
		return 0;
	}
	__u64 interval = (L_NS + rate - 1) / rate;
	if ((__u64)(burst - 1) * interval > 24 * L_NS) return -EINVAL;
	if (!found) {
		if (count == LAPIS_TCP_CPS_RULES) return -ENOSPC;
		memmove(&cfg->tcp_cps[i + 1], &cfg->tcp_cps[i], (count - i) * sizeof(cfg->tcp_cps[0]));
		cfg->tcp_cps_count++;
	}
	cfg->tcp_cps[i] = (struct lapis_tcp_cps){.dst = dst, .port = port, .rate = rate, .burst = burst,
	                                      .limit = {interval, (__u64)(burst - 1) * interval}};
	return 0;
}

static inline __u32 ip4(const char *s) { struct in_addr a; inet_pton(AF_INET, s, &a); return a.s_addr; }

static inline void cfg_defaults(struct lapis_cfg *c, __u32 outside_if, __u32 inside_if, unsigned ncpu)
{
	memset(c, 0, sizeof(*c));
	c->abi = LAPIS_ABI;
	c->flags = F_ENFORCE | F_UDP_DEFDROP | F_CHALLENGE | F_DROP_UNSUP | F_IPV6_GUARD_L4;
	c->window_ns = L_NS;
	c->settle_ns = 2000000ULL;
	c->recip_sub = (16ULL << 32) / c->window_ns;
	c->ncpu = ncpu;
	c->outside_if = outside_if; c->inside_if = inside_if;
	c->protected_ip = ip4("192.168.20.3");
	c->gateway_ip = ip4("192.168.10.2");
	c->outside_net = ip4("192.168.10.0"); c->outside_mask = ip4("255.255.255.0");
	c->inside_net = ip4("192.168.20.0");  c->inside_mask = ip4("255.255.255.0");
	c->allow_net[0] = ip4("198.18.0.0");  c->allow_mask[0] = ip4("255.255.255.0");   /* RFC 6890 / RFC 2544 benchmark reflector prefix allow-list */
	/* Minimum class PPS floors required to enter ATTACK mode. */
	unsigned floor_[C_N]  = { 15, 150, 500, 300, 80 };
	unsigned l1v[C_N][2]  = { {0,0}, {100,200}, {2000,4000}, {5000,10000}, {200,400} };
	unsigned l1u[C_N][2]  = { {0,0}, {10,20},   {50,100},    {40,40},      {20,40} };
	unsigned l2[C_N][2]   = { {0,0}, {100,200}, {500,1000},  {1000,2000},  {100,200} };
	unsigned l3[C_N][2]   = { {20,40}, {200,400}, {1000,2000}, {1000,1500}, {100,200} };
	unsigned l4[C_N][2]   = { {200,200}, {2000,2000}, {20000,20000}, {50000,50000}, {2000,2000} };
	unsigned res[C_N]     = { 100, 500, 5000, 10000, 500 };
	for (int k = 0; k < C_N; k++) {
		c->model_sel[k] = 0; /* LAPIS-R is the production default. */
		c->floor_pps[k] = floor_[k];
		gcra_set(&c->l1v[k], l1v[k][0], l1v[k][1]);
		gcra_set(&c->l1u[k], l1u[k][0], l1u[k][1]);
		gcra_set(&c->l2[k],  l2[k][0],  l2[k][1]);
		gcra_set(&c->l3[k],  l3[k][0],  l3[k][1]);
		gcra_set(&c->l4[k],  l4[k][0],  l4[k][1]);
		c->l3_rate[k] = l3[k][0]; c->l4_rate[k] = l4[k][0]; c->reserve_rate[k] = res[k];
		c->hh_min_pkts[k] = (k == C_ARP) ? 20 : 50;
	}
	gcra_set(&c->arp_known, 15, 15);            /* Cisco DAI default for untrusted ports */
	gcra_set(&c->dns_unm, 20, 40);
	gcra_set(&c->icmp_err, 100, 200);
	gcra_set(&c->icmp_unpaired, 50, 100);
	gcra_set(&c->chal, 2000, 2000);
	c->l3_scale_pm[0] = 1000; c->l3_scale_pm[1] = 500; c->l3_scale_pm[2] = 250;
	c->flow_idle_s = 3600;      /* Palo Alto / FortiGate default TCP session timeout is 3600 s; Linux conntrack established is 5 days */
	c->ttl_ver_s = 60; c->block0_s = 10; c->blockmax_s = 300; c->probation_s = 30;
	c->escalate_windows = 2; c->hh_mult = 2;
	c->seed = 0x5eed1234;
	c->refl_port[0] = 123; c->refl_port[1] = 161; c->refl_port[2] = 1900; c->refl_port[3] = 11211;
	/* Rule-based detector (LAPIS-R) thresholds; -1 disables a term. */
	struct rule_cfg syn = { .atk_ratio_pm = 4000, .sus_ratio_pm = 2000, .atk_vs_pm = 300, .sus_vs_pm = 600,
				.atk_pool_pm = -1, .sus_pool_pm = -1 };
	struct rule_cfg dns = { .atk_ratio_pm = -1, .sus_ratio_pm = -1, .atk_vs_pm = 500, .sus_vs_pm = 800,
				.atk_pool_pm = -1, .sus_pool_pm = -1 };
	struct rule_cfg oth = { .atk_ratio_pm = 4000, .sus_ratio_pm = 2000, .atk_vs_pm = -1, .sus_vs_pm = -1,
				.atk_pool_pm = 900, .sus_pool_pm = 600 };
	c->rule[C_ARP] = oth; c->rule[C_ICMP] = oth; c->rule[C_UDP] = oth;
	c->rule[C_TCP] = syn; c->rule[C_DNS] = dns;
}

/* Map (cls, lv) to its GCRA parameter struct, matching bpf/timer.h::rebal_one(). */
static inline const struct gcra_p *cfg_slice_param(const struct lapis_cfg *c, __u32 k, __u32 lv)
{
	if (k >= C_N || lv >= LV_N) return NULL;
	if (lv == LV_L3) return &c->l3[k];
	if (lv == LV_L4) return &c->l4[k];
	if (lv == LV_DNSU && k == C_DNS) return &c->dns_unm;
	if (lv == LV_ICMPE && k == C_ICMP) return &c->icmp_err;
	if (lv == LV_ICMPU && k == C_ICMP) return &c->icmp_unpaired;
	if ((lv == LV_CHAL || lv == LV_PROOF) && k == C_TCP) return &c->chal;
	if ((lv == LV_IPV6_CTRL && k == C_ICMP) || (lv == LV_IPV6_FRAG && k == C_UDP)) return &c->icmp_unpaired;
	if (lv == LV_IPV6_PTB && k == C_ICMP) return &c->icmp_err;
	if (lv == LV_IPV6_L4 && (k == C_UDP || k == C_TCP)) return &c->l4[C_UDP];
	if (lv == LV_MGMT && k == C_TCP) return &c->mgmt.limit;
	return NULL;
}

static inline int cfg_overload_valid(__u32 pps, __u32 factor)
{
	return (!pps && !factor) || (pps && pps <= LAPIS_OVERLOAD_MAX_PPS && factor >= 2 &&
	                            factor <= LAPIS_SKETCH_MAX_FACTOR && !(factor & (factor - 1)));
}

/* Keep the meter scope stable across modes. Share a finite meter if the
 * smallest configured burst cannot give every possible CPU its floor. */
static inline void cfg_prepare_slices(struct lapis_cfg *cfg)
{
	unsigned cpus = cfg->ncpu;
	cfg->shared_budget_mask = 0;
	if (cpus <= 1 || cpus > LAPIS_MAXCPU) return;
	unsigned floor = SHARE_ONE / (4 * cpus);
	for (__u32 k = 0; k < C_N; k++) {
		for (__u32 lv = 0; lv < LV_N; lv++) {
			const struct gcra_p *param = cfg_slice_param(cfg, k, lv);
			if (!param || !param->T_ns) continue;
			struct gcra_p limit = *param;
			if (lv == LV_L3) l3_mode_limit(&limit, cfg, M_ATTACK);
			if (gcra_burst_p(&limit) * floor < SHARE_ONE)
				cfg->shared_budget_mask |= 1ULL << (k * LV_N + lv);
		}
	}
}

/* Call before publication/attach; never seed a production key from defaults. */
static inline int cfg_seed_secret(struct lapis_cfg *c)
{
	unsigned char *p = (unsigned char *)c->secret[0];
	size_t done = 0;
	while (done < sizeof(c->secret[0])) {
		ssize_t n = getrandom(p + done, sizeof(c->secret[0]) - done, 0);
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) return -1;
		done += (size_t)n;
	}
	if (!(c->secret[0][0] | c->secret[0][1])) return -1;
	/* Hash seed for budget slots, space-saving sets and HLL: the default is a public constant, which lets an attacker compute
	 * colliding source addresses offline (tests/slot_collision_poc.c; Crosby & Wallach, USENIX Security 2003). */
	__u32 seed = 0;
	for (int tries = 0; tries < 8 && !seed; tries++) {
		size_t got = 0;
		while (got < sizeof(seed)) {
			ssize_t n = getrandom((unsigned char *)&seed + got, sizeof(seed) - got, 0);
			if (n < 0 && errno == EINTR) continue;
			if (n <= 0) return -1;
			got += (size_t)n;
		}
	}
	if (!seed) return -1;
	c->seed = seed;
	return 0;
}

static inline int cfg_safe_production_models(struct lapis_cfg *c)
{
	int changed = 0;
	if (!LAPIS_ENABLE_PROPOSAL && (c->flags & F_ENFORCE)) {
		for (int k = 0; k < C_N; k++) {
			changed |= c->model_sel[k] != 0;
			c->model_sel[k] = 0;
		}
	}
	return changed;
}

/* L4 budget invariant: L3_nominal + reserve_for_verified <= L4 so shared L4 capacity
 * always protects verified traffic. The loader rejects configurations that violate this. */
static inline int cfg_check(const struct lapis_cfg *c, char *why, unsigned n)
{
#if LAPIS_ABI == 12
	if ((c->flags & F_V3_OBSERVE) && (c->topology != TOPOLOGY_INLINE || c->window_ns != L_NS)) {
		snprintf(why, n, "v3 observer requires inline topology and a one-second window");
		return -1;
	}
	const struct lapis_v3_service_scope *scope = &c->v3_scope;
	if ((c->flags & F_V3_SHADOW) &&
	    (!(c->flags & F_V3_OBSERVE) || (c->flags & F_PASSIVE) || !scope->arp_peer_ip)) {
		snprintf(why, n, "v3 shadow requires an active inline observer and an ARP peer binding");
		return -1;
	}
	if (!!scope->arp_peer_ip != !!scope->arp_peer_mac || scope->pad ||
	    scope->arp_peer_mac > 0xffffffffffffULL || (scope->arp_peer_mac & (1ULL << 40)) ||
	    (scope->arp_peer_ip && (scope->arp_peer_ip == c->gateway_ip ||
	     (scope->arp_peer_ip & c->outside_mask) != (c->outside_net & c->outside_mask) ||
	     (ntohl(scope->arp_peer_ip) >> 28) >= 14)) || scope->udp_echo_port == 53) {
		snprintf(why, n, "invalid v3 ARP peer or UDP echo port");
		return -1;
	}
#endif
	for (int k = 0; k < C_N; k++) {
#if LAPIS_ABI == 12
		if ((c->flags & F_V3_SHADOW) && c->model_sel[k]) {
			snprintf(why, n, "v3 shadow requires LAPIS-R as the effective engine");
			return -1;
		}
		if (c->model_sel[k] == V3_MODEL_SEL) {
			snprintf(why, n, "class %d: use --v3-shadow with LAPIS-R for v3 scoring", k);
			return -1;
		}
#endif
		if (c->model_sel[k] > LAPIS_MODEL_MAX) {
			snprintf(why, n, "class %d model is unsupported by the %s profile", k, LAPIS_BUILD_PROFILE);
			return -1;
		}
		if (!LAPIS_ENABLE_PROPOSAL && (c->flags & F_ENFORCE) && c->model_sel[k]) {
			snprintf(why, n, "class %d: production enforcement requires LAPIS-R", k);
			return -1;
		}
	}
	for (int k = 0; k < C_N; k++)
		if ((__u64)c->l3_rate[k] + c->reserve_rate[k] > c->l4_rate[k]) {
			snprintf(why, n, "class %d: L3 %u + reserve %u > L4 %u", k, c->l3_rate[k], c->reserve_rate[k], c->l4_rate[k]);
			return -1;
		}
	if (c->abi != LAPIS_ABI || !c->window_ns || c->ncpu < 1 || c->ncpu > LAPIS_MAXCPU ||
	    c->window_ns < 100000000ULL || c->window_ns > 60 * L_NS ||
	    c->settle_ns >= c->window_ns || !c->ttl_ver_s || !c->flow_idle_s || c->flow_idle_s > 86400 ||
	    !c->outside_if || (c->topology == TOPOLOGY_INLINE &&
	    (!c->inside_if || c->outside_if == c->inside_if)) ||
	    (c->topology == TOPOLOGY_HOST && c->inside_if) || c->topology > TOPOLOGY_HOST) {
		snprintf(why, n, "abi/window/ncpu");
		return -1;
	}
	return 0;
}

static inline int cfg_add_service(struct lapis_cfg *cfg, const struct svc_key *svc, __u32 role)
{
	__u64 key = lapis_service_key(svc);
	__u32 i = 0, n = cfg->service_count;
	if (n > LAPIS_MAX_SERVICES || !role || role > (SVC_SERVER | SVC_CLIENT)) return -1;
	while (i < n && cfg->services[i].key < key) i++;
	if (i < n && cfg->services[i].key == key) {
		cfg->services[i].role = role;
		return 0;
	}
	if (n == LAPIS_MAX_SERVICES) return -1;
	memmove(&cfg->services[i + 1], &cfg->services[i], (n - i) * sizeof(cfg->services[0]));
	cfg->services[i] = (struct service_rule){.key = key, .role = role};
	cfg->service_count++;
	return 0;
}

static inline int cfg_check_tree(const struct lapis_ml_tree *tree, unsigned inputs, unsigned labels,
                                 unsigned formats)
{
	if (tree->count > MAX_NODES || (tree->reserved & ~formats)) return -1;
	unsigned depths[MAX_NODES] = {1};
	for (unsigned i = 0; i < tree->count; i++) {
		const struct lapis_ml_node *node = &tree->nodes[i];
		if (!depths[i] || depths[i] > ML_TREE_DEPTH + 1 || node->reserved) return -1;
		if (node->feature == ML_LEAF) {
			if (node->label >= labels || node->left || node->right || node->threshold) return -1;
			continue;
		}
		unsigned l = node->left, r = node->right, depth = depths[i] + 1;
		if (node->feature >= inputs || l <= i || r <= i ||
		    l >= tree->count || r >= tree->count || node->label) return -1;
		if (depths[l] < depth) depths[l] = depth;
		if (depths[r] < depth) depths[r] = depth;
	}
	return 0;
}

/* Validate before narrowing JSON weights. ABI 10 P2 uses the full s16
 * Q12 range, whereas legacy models use the original +/-1 range. */
static inline int cfg_ml_weight_valid(long long weight, int wide)
{
	return weight >= INT16_MIN && weight <= INT16_MAX &&
	       (wide || (weight >= -4096 && weight <= 4096));
}

static inline int cfg_e13_tree_unmasked(const struct lapis_ml_tree *tree)
{
	for (unsigned i = 0; i < tree->count; i++) {
		unsigned f = tree->nodes[i].feature;
		if (f < ML_INPUTS && (ML_E13_MASKED & (1U << f))) return 0;
	}
	return 1;
}

#if LAPIS_ABI == 12
static inline int cfg_check_v3_trees(const struct v3_gbdt_model *model)
{
	if (!model->n_trees || model->n_trees > V3_GBDT_MAX_TREES) return -1;
	for (unsigned t = 0; t < model->n_trees; t++) {
		unsigned depths[V3_GBDT_MAX_NODES] = {1};
		for (unsigned i = 0; i < V3_GBDT_MAX_NODES; i++) {
			const struct v3_gbdt_node *node = &model->trees[t].nodes[i];
			if (!depths[i]) continue;
			if (depths[i] > 4) return -1;
			if (node->feature == ML_LEAF) {
				if (node->left || node->right) return -1;
				continue;
			}
			if (node->feature >= V3_N_FEATS || node->threshold > V3_Q14_ONE ||
			    node->left <= i || node->right <= i ||
			    node->left >= V3_GBDT_MAX_NODES || node->right >= V3_GBDT_MAX_NODES)
				return -1;
			if (depths[node->left] < depths[i] + 1) depths[node->left] = depths[i] + 1;
			if (depths[node->right] < depths[i] + 1) depths[node->right] = depths[i] + 1;
		}
	}
	return 0;
}

static inline int cfg_check_v3_shadow(const struct v3_shadow_bank *bank)
{
	if (!bank->role) {
		static const struct v3_shadow_bank empty;
		return memcmp(bank, &empty, sizeof(empty)) ? -1 : 0;
	}
	static const __u8 zero_hash[32];
	const struct v3_gbdt_model *model = &bank->model;
	if (bank->role != V3_ROLE_ARP_GATEWAY || bank->observer_schema != V3_CAPTURE_SCHEMA ||
	    bank->feature_schema != V3_SHADOW_FEATURE_SCHEMA ||
	    !bank->outside_if || !bank->inside_if || bank->outside_if == bank->inside_if ||
	    !bank->gateway_ip || !bank->protected_ip || !bank->peer_ip || !bank->peer_mac || bank->params.l3_rate < 2 ||
	    !memcmp(bank->model_hash, zero_hash, sizeof(zero_hash)) ||
	    !bank->params.min_packets || !bank->params.min_burst_packets || !bank->params.min_transactions ||
	    bank->params.base_unmatched > V3_Q14_ONE || bank->params.base_open > V3_Q14_ONE ||
	    bank->params.base_churn > V3_Q14_ONE || bank->params.base_spray > V3_Q14_ONE ||
	    bank->params.base_top8 > V3_Q14_ONE || bank->params.base_burst > V3_Q14_ONE ||
	    model->cls != C_ARP || model->base_score_q10 < -V3_Q10_PARAM_MAX ||
	    model->base_score_q10 > V3_Q10_PARAM_MAX || model->tau_sus_q10 < -V3_Q10_PARAM_MAX ||
	    model->tau_sus_q10 >= model->tau_atk_q10 || model->tau_atk_q10 > V3_Q10_PARAM_MAX)
		return -1;
	unsigned sum = 0;
	for (unsigned i = 0; i < 8; i++) sum += bank->params.base_size[i];
	return sum != V3_Q14_ONE || cfg_check_v3_trees(model) ? -1 : 0;
}

static inline int cfg_check_v3_deployment(const struct lapis_cfg *cfg, const struct lapis_ml_bank *ml)
{
	if ((cfg->flags & F_V3_SHADOW) && !v3_shadow_scope_matches(cfg, &ml->v3_shadow)) {
		errno = EINVAL;
		return -1;
	}
	return 0;
}
#endif

static inline int cfg_check_ml_bank(const struct lapis_ml_bank *ml)
{
	int format5 = ml->per_class[0].dt.reserved == ML_E13_FORMAT5;
	unsigned active_format = UINT32_MAX;
	for (unsigned k = 0; k < C_N; k++) {
		const struct lapis_ml_class *m = &ml->per_class[k];
		unsigned format = m->dt.reserved;
		if (m->rf_count > ML_RF_TREES || m->mlp_ready > 1 ||
		    (format != 0 && format != ML_E13_P2 &&
		     format != (ML_E13_P2 | ML_E13_ABLATED) && format != ML_E13_FORMAT5) ||
		    format5 != (format == ML_E13_FORMAT5) ||
		    cfg_check_tree(&m->dt, ML_INPUTS, 2, format) ||
		    (format5 && !cfg_e13_tree_unmasked(&m->dt))) return -1;
		if (m->dt.count || m->rf_count || m->mlp_ready) {
			if (active_format != UINT32_MAX && active_format != format) return -1;
			active_format = format;
		}
		for (unsigned i = 0; i < m->rf_count; i++)
			if (!m->rf[i].count || cfg_check_tree(&m->rf[i], ML_INPUTS, 2, 0) ||
			    (format5 && !cfg_e13_tree_unmasked(&m->rf[i]))) return -1;
		if (!m->mlp_ready && !format5) continue;
		if (m->mlp.intercept < -(1 << 24) || m->mlp.intercept > (1 << 24)) return -1;
		for (unsigned f = 0; f < ML_INPUTS; f++)
			if (m->mlp.scale[f] < 0 || m->mlp.scale[f] > (1 << 24) ||
			    (format5 && (ML_E13_MASKED & (1U << f)) && m->mlp.scale[f])) return -1;
		for (unsigned i = 0; i < ML_HIDDEN; i++) {
			if (m->mlp.bias[i] < -(1 << 24) || m->mlp.bias[i] > (1 << 24)) return -1;
			if (m->mlp.output[i] < -(1 << 17) || m->mlp.output[i] > (1 << 17)) return -1;
			for (unsigned f = 0; f < ML_INPUTS; f++)
				if (!cfg_ml_weight_valid(m->mlp.weight[i][f], format & ML_E13_P2) ||
				    (format5 && (ML_E13_MASKED & (1U << f)) && m->mlp.weight[i][f])) return -1;
		}
	}
#if LAPIS_ENABLE_PROPOSAL
	if (ml->prop_rf_count > ML_PROP_RF_TREES || ml->prop_mlp_ready > 1 ||
	    cfg_check_tree(&ml->prop_dt, ML_PROP_INPUTS, ML_PROP_CLASSES, ML_PROP_P2)) return -1;
	for (unsigned i = 0; i < ml->prop_rf_count; i++)
		if (!ml->prop_rf[i].count || cfg_check_tree(&ml->prop_rf[i], ML_PROP_INPUTS, ML_PROP_CLASSES, 0)) return -1;
	if (ml->prop_mlp_ready) {
		for (unsigned f = 0; f < ML_PROP_INPUTS; f++) {
			if (ml->prop_mlp.mean[f] > ml->prop_mlp.clip[f]) return -1;
			if (ml->prop_mlp.scale[f] > (1U << 24)) return -1;
		}
		for (unsigned i = 0; i < ML_PROP_HIDDEN; i++) {
			if (ml->prop_mlp.bias[i] < -(1 << 24) || ml->prop_mlp.bias[i] > (1 << 24)) return -1;
			for (unsigned f = 0; f < ML_PROP_INPUTS; f++)
				if (!cfg_ml_weight_valid(ml->prop_mlp.weight[i][f], ml->prop_dt.reserved & ML_PROP_P2)) return -1;
		}
		for (unsigned k = 0; k < ML_PROP_CLASSES; k++) {
			if (ml->prop_mlp.intercept[k] < -(1 << 24) || ml->prop_mlp.intercept[k] > (1 << 24)) return -1;
			for (unsigned i = 0; i < ML_PROP_HIDDEN; i++)
				if (!cfg_ml_weight_valid(ml->prop_mlp.output[k][i], 1)) return -1;
		}
	} else {
		for (unsigned f = 0; f < ML_PROP_INPUTS; f++)
			if (ml->prop_mlp.scale[f] > (1U << 24)) return -1;
	}
#endif
#if LAPIS_ABI == 12
	if (ml->v3_ready > 1) return -1;
	if (ml->v3_ready == 1) {
		for (unsigned k = 0; k < C_N; k++) {
			const struct v3_gbdt_model *vm = &ml->v3_gbdt[k];
			if (vm->cls != k || !vm->n_trees || vm->n_trees > V3_GBDT_MAX_TREES) return -1;
			/* Leaves are s16 and there are at most 32 of them per score.
			 * These bounds also keep score minus indifference and CUSUM
			 * accumulation inside s32. */
			if (vm->base_score_q10 < -V3_Q10_PARAM_MAX || vm->base_score_q10 > V3_Q10_PARAM_MAX ||
			    vm->tau_sus_q10 < -V3_Q10_PARAM_MAX || vm->tau_atk_q10 > V3_Q10_PARAM_MAX ||
			    vm->cusum_indiff_q10 < -V3_Q10_PARAM_MAX || vm->cusum_indiff_q10 > V3_Q10_PARAM_MAX ||
			    vm->cusum_pos_cap > V3_Q10_PARAM_MAX || vm->cusum_neg_cap > V3_Q10_PARAM_MAX ||
			    vm->cusum_sus <= 0 || vm->cusum_max > V3_Q10_PARAM_MAX) return -1;
			if (vm->tau_sus_q10 > vm->tau_atk_q10 || vm->cusum_sus > vm->cusum_atk ||
			    vm->cusum_atk > vm->cusum_max || vm->cusum_pos_cap < 0 || vm->cusum_neg_cap < 0)
				return -1;
			if (cfg_check_v3_trees(vm)) return -1;
		}
	}
	if (cfg_check_v3_shadow(&ml->v3_shadow)) return -1;
#endif
	return 0;
}

/* Parse LAPIS_UDP_ECHO_PORTS (e.g. "9000,9001,9002") or populate the default registered UDP server ports. */
static inline int cfg_default_udp_ports(__u16 *ports, int max_ports)
{
	if (!ports || max_ports <= 0) return 0;
	const char *env = getenv("LAPIS_UDP_ECHO_PORTS");
	int n = 0;
	if (env && *env) {
		const char *p = env;
		while (*p && n < max_ports) {
			while (*p == ',' || *p == ' ') p++;
			if (!*p) break;
			char *end = NULL;
			errno = 0;
			unsigned long v = strtoul(p, &end, 10);
			if (!errno && end != p && v > 0 && v <= 65535) ports[n++] = (__u16)v;
			p = (*end == ',') ? end + 1 : end;
			if (!*end) break;
			if (*end != ',' && *end != ' ') break;
		}
	}
	if (!n) {
		static const __u16 defaults[4] = { 53, 9000, 9001, 9002 };
		for (int i = 0; i < 4 && n < max_ports; i++) ports[n++] = defaults[i];
	} else if (n < max_ports) {
		const char *dns_env = getenv("LAPIS_DNS_PORT");
		unsigned long dp = (dns_env && *dns_env) ? strtoul(dns_env, NULL, 10) : 53;
		if (dp > 0 && dp <= 65535) {
			int seen = 0;
			for (int i = 0; i < n; i++) if (ports[i] == (__u16)dp) seen = 1;
			if (!seen) ports[n++] = (__u16)dp;
		}
	}
	return n;
}
#endif
