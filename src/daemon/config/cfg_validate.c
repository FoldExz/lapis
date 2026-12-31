#define _GNU_SOURCE
#include <stdio.h>
#include "cfg_internal.h"
#include "acl_blocks.h"
#include "local_scope.h"

/* Policy and invariant validation (RFC 6241 §8.6 validate capability). */
int validate_config(const struct lapis_cfg *c, char *why, size_t n)
{
	if (!why) n = 0;
	if (!c) {
		if (why && n) snprintf(why, n, "missing configuration");
		return -1;
	}
	struct lapis_cfg tmp;
	const struct lapis_cfg *chk = c;
	if (!g_xdp_attached && (!c->outside_if || (c->topology == TOPOLOGY_INLINE && !c->inside_if))) {
		tmp = *c;
		tmp.outside_if = 1; tmp.inside_if = c->topology == TOPOLOGY_HOST ? 0 : 2;
		chk = &tmp;
	}
	unsigned why_n = n > UINT_MAX ? UINT_MAX : (unsigned)n;
	if (cfg_check(chk, why, why_n)) return -1;
	if (!cfg_overload_valid(c->cpu_overload_pps, c->sketch_factor)) {
		snprintf(why, n, "overload requires a positive rate and a power-of-two factor from 2 to 256");
		return -1;
	}
	const struct lapis_mgmt *mgmt = &c->mgmt;
	if (mgmt->limit.T_ns || mgmt->limit.tau_ns || mgmt->src || mgmt->dst || mgmt->port) {
		unsigned src_octet = ntohl(mgmt->src) >> 24, dst_octet = ntohl(mgmt->dst) >> 24;
		if (!src_octet || !dst_octet || src_octet == 127 || dst_octet == 127 || src_octet >= 224 || dst_octet >= 224 ||
		    mgmt->src == mgmt->dst || !mgmt->port || mgmt->port > 65535 ||
		    (c->topology == TOPOLOGY_INLINE && mgmt->dst != c->protected_ip) ||
		    mgmt->limit.T_ns < gcra_interval(LAPIS_OVERLOAD_MAX_PPS) || mgmt->limit.T_ns > L_NS ||
		    mgmt->limit.tau_ns > 24ULL * L_NS) {
			snprintf(why, n, "management requires exact IPv4 endpoints, TCP port and a finite GCRA quota");
			return -1;
		}
	}
	if (c->tcp_cps_count > LAPIS_TCP_CPS_RULES) {
		snprintf(why, n, "too many TCP connection admission limits");
		return -1;
	}
	for (__u32 i = 0; i < c->tcp_cps_count; i++) {
		const struct lapis_tcp_cps *rule = &c->tcp_cps[i];
		unsigned dst_octet = ntohl(rule->dst) >> 24;
		if (rule->dst && (!dst_octet || dst_octet >= 224 ||
		                  (c->topology == TOPOLOGY_INLINE && rule->dst != c->protected_ip))) {
			snprintf(why, n, "TCP admission limit requires a protected IPv4 destination or wildcard");
			return -1;
		}
		if (!rule->port || rule->port > 65535 ||
		    !rule->rate || rule->rate > LAPIS_OVERLOAD_MAX_PPS ||
		    !rule->burst || rule->burst > LAPIS_OVERLOAD_MAX_PPS) {
			snprintf(why, n, "TCP admission limit has invalid port, rate, or burst");
			return -1;
		}
		__u64 expected_interval = (L_NS + rule->rate - 1) / rule->rate;
		__u64 expected_tau = (__u64)(rule->burst - 1) * expected_interval;
		if (rule->limit.T_ns != expected_interval || rule->limit.tau_ns != expected_tau ||
		    rule->limit.tau_ns > 24ULL * L_NS) {
			snprintf(why, n, "TCP admission limit has inconsistent GCRA timing");
			return -1;
		}
		if (i > 0 && lapis_cps_key(c->tcp_cps[i - 1].dst, c->tcp_cps[i - 1].port) >=
		             lapis_cps_key(rule->dst, rule->port)) {
			snprintf(why, n, "TCP admission limits must be strictly sorted and unique");
			return -1;
		}
	}
	if (c->topology != TOPOLOGY_HOST && (c->flags & (F_STRICT_SOCKETS | F_HOST_DNAT))) {
		snprintf(why, n, "socket and DNAT options require Host topology");
		return -1;
	}
	if ((c->flags & F_STRICT_SOCKETS) && ((c->flags & F_HOST_DNAT) || !host_forwarding_disabled() ||
	                                    namespace_has_sk_lookup())) {
		snprintf(why, n, "strict sockets require a verified namespace without SK_LOOKUP or Host DNAT");
		return -1;
	}
	if (c->acl_count > LAPIS_ACL_MAX) {
		snprintf(why, n, "too many permanent blocks");
		return -1;
	}
	for (unsigned i = 0; i < c->acl_count; i++) {
		if (c->acl[i].nports > LAPIS_ACL_INTERVALS) {
			snprintf(why, n, "permanent block has invalid port interval count");
			return -1;
		}
		for (unsigned p = 0; p < c->acl[i].nports; p++) {
			if (c->acl[i].ports[p].first > c->acl[i].ports[p].last) {
				snprintf(why, n, "permanent block has inverted port interval");
				return -1;
			}
		}
		if (acl_gateway_conflict(&c->acl[i], c)) {
			snprintf(why, n, "permanent block conflicts with the configured gateway");
			return -1;
		}
	}
	if (!c->protected_ip || !c->gateway_ip) {
		snprintf(why, n, "protected and gateway addresses must be non-zero");
		return -1;
	}
	if (c->protected_ip == c->gateway_ip ||
	    c->protected_ip == c->outside_net ||
	    c->gateway_ip == c->outside_net) {
		snprintf(why, n, "protected/gateway/outside addresses must be distinct");
		return -1;
	}
	if (!c->outside_mask || !c->inside_mask) {
		snprintf(why, n, "outside/inside network masks must be nonzero");
		return -1;
	}
	__u32 scaled_out = ntohl(c->outside_mask), scaled_in = ntohl(c->inside_mask);
	if ((~scaled_out & (~scaled_out + 1)) || (~scaled_in & (~scaled_in + 1))) {
		snprintf(why, n, "outside/inside network mask must be contiguous");
		return -1;
	}
	if ((c->outside_net & ~c->outside_mask) || (c->inside_net & ~c->inside_mask)) {
		snprintf(why, n, "outside/inside network address has host bits outside subnet mask");
		return -1;
	}
	if (c->l3_scale_pm[0] == 0 || c->l3_scale_pm[1] == 0 ||
	    c->l3_scale_pm[2] == 0 ||
	    c->l3_scale_pm[0] > 1000 || c->l3_scale_pm[1] > 1000 ||
	    c->l3_scale_pm[2] > 1000) {
		snprintf(why, n, "L3 scale per mode must be 1..1000 permille");
		return -1;
	}
	if (c->l3_scale_pm[M_NORMAL] < c->l3_scale_pm[M_SUSPECT] ||
	    c->l3_scale_pm[M_SUSPECT] < c->l3_scale_pm[M_ATTACK]) {
		snprintf(why, n, "L3 scale must tighten monotonically (normal >= suspect >= attack)");
		return -1;
	}
	if (!c->ttl_ver_s || c->ttl_ver_s > 86400 ||
	    c->block0_s < 1 || c->block0_s > c->blockmax_s ||
	    c->blockmax_s > 86400 || c->probation_s < 1 || c->probation_s > 86400 ||
	    c->flow_idle_s < 1 || c->flow_idle_s > 86400 ||
	    c->escalate_windows < 1 || c->escalate_windows > 360 ||
	    c->hh_mult < 1 || c->hh_mult > 100 ||
	    !c->settle_ns || c->settle_ns >= c->window_ns ||
	    c->detection_mode > DETECT_MODE_SHADOW || c->blind_egress > 1 ||
	    c->macro_eval_mask > MACRO_EVAL_MASK_ALL ||
	    c->macro_active_eng >= MACRO_ENG_N ||
	    !c->micro_probation_ttl_s || c->micro_probation_ttl_s > 86400 ||
	    !c->micro_block_ttl_s || c->micro_block_ttl_s > 86400 ||
	    !c->micro_ver_host_ttl_s || c->micro_ver_host_ttl_s > 86400) {
		snprintf(why, n, "invalid ttl/backoff/window/v5 guard values");
		return -1;
	}
	for (int k = 0; k < C_N; k++) {
		if (c->floor_pps[k] > 100000000 || c->l3_rate[k] > 100000000 ||
		    c->l4_rate[k] > 100000000 || c->reserve_rate[k] > c->l4_rate[k]) {
			snprintf(why, n, "class %d has invalid rate/floor values", k);
			return -1;
		}
		if (c->l3[k].T_ns != gcra_interval(c->l3_rate[k]) ||
		    c->l4[k].T_ns != gcra_interval(c->l4_rate[k])) {
			snprintf(why, n, "class %d has inconsistent l3/l4 rate and GCRA T_ns", k);
			return -1;
		}
		__u64 t3 = c->l3[k].T_ns, t4 = c->l4[k].T_ns;
		/* Compare reserve with L_NS/t4 - L_NS/t3 without rounding either rate. */
		if (c->reserve_rate[k] && t4 && (!t3 || t3 < t4 ||
		    (__uint128_t)c->reserve_rate[k] * t3 * t4 > (__uint128_t)L_NS * (t3 - t4))) {
			snprintf(why, n, "class %d has insufficient reserve at the encoded GCRA rates", k);
			return -1;
		}
		const struct gcra_p *gcra_values[5] = { &c->l1v[k], &c->l1u[k], &c->l2[k], &c->l3[k], &c->l4[k] };
		for (int g = 0; g < 5; g++) {
			if (gcra_values[g]->T_ns > L_NS ||
			    (gcra_values[g]->T_ns && gcra_values[g]->T_ns < 10ULL) ||
			    gcra_values[g]->tau_ns > 24ULL * L_NS ||
			    (!gcra_values[g]->T_ns && gcra_values[g]->tau_ns)) {
				snprintf(why, n, "class %d has invalid GCRA timing", k);
				return -1;
			}
		}
	}
	const struct gcra_p *special_gcra[7] = {
		&c->arp_known, &c->dns_unm, &c->icmp_err, &c->icmp_unpaired,
		&c->ipv4_frag, &c->chal, &c->probation_rl
	};
	for (int i = 0; i < 7; i++)
		if (special_gcra[i]->T_ns > L_NS ||
		    (special_gcra[i]->T_ns && special_gcra[i]->T_ns < 10ULL) ||
		    special_gcra[i]->tau_ns > 24ULL * L_NS ||
		    (!special_gcra[i]->T_ns && special_gcra[i]->tau_ns) ||
		    (i == 6 && special_gcra[i]->T_ns > L_NS / 4)) {
			snprintf(why, n, "special GCRA has invalid timing");
			return -1;
		}
	for (int i = 0; i < NBOGON_ALLOW; i++) {
		if (!c->allow_mask[i]) {
			if (c->allow_net[i]) {
				snprintf(why, n, "allowlist entry %d has nonzero net with zero mask", i);
				return -1;
			}
			continue;
		}
		__u32 hm = ntohl(c->allow_mask[i]);
		if (~hm & (~hm + 1)) {
			snprintf(why, n, "allowlist entry %d has invalid mask", i);
			return -1;
		}
		if (c->allow_net[i] & ~c->allow_mask[i]) {
			snprintf(why, n, "allowlist entry %d has host bits outside subnet mask", i);
			return -1;
		}
		/* A07-10: Check CIDR subnet containment against protected/gateway IPs. */
		if ((c->protected_ip & c->allow_mask[i]) == c->allow_net[i] ||
		    (c->gateway_ip & c->allow_mask[i]) == c->allow_net[i]) {
			snprintf(why, n, "allowlist entry %d conflicts with protected/gateway IP", i);
			return -1;
		}
	}
	for (int i = 0; i < NREFL; i++)
		if (c->refl_port[i] > 65535) {
			snprintf(why, n, "reflection port %d is out of range", i);
			return -1;
		}
	return 0;
}
