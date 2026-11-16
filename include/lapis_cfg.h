/* Host-side configuration helpers shared by the loader and the kernel tests.
 * Rates below are INITIAL engineering values [R], not DDoS limits; the spec requires them to be
 * calibrated on development benign traffic (FPR constraint) and then frozen. */
#ifndef LAPIS_CFG_H
#define LAPIS_CFG_H
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <sys/random.h>
#include <arpa/inet.h>
#include "lapis.h"
#include "lapis_prim.h"

static inline void gcra_set(struct gcra_p *g, unsigned rate_pps, unsigned burst)
{
	memset(g, 0, sizeof(*g));
	if (!rate_pps) return;                           /* T = 0 means "unlimited" in slices */
	g->T_ns = (__u32)(L_NS / rate_pps);
	g->tau_ns = (__u64)(burst ? burst - 1 : 0) * g->T_ns;
}

static inline unsigned gcra_rate(const struct gcra_p *g) { return g->T_ns ? (unsigned)(L_NS / g->T_ns) : 0; }
static inline unsigned gcra_burst(const struct gcra_p *g) { return gcra_burst_p(g); }

static inline __u32 ip4(const char *s) { struct in_addr a; inet_pton(AF_INET, s, &a); return a.s_addr; }

static inline void cfg_defaults(struct lapis_cfg *c, __u32 outside_if, __u32 inside_if, unsigned ncpu)
{
	memset(c, 0, sizeof(*c));
	c->abi = LAPIS_ABI;
	c->flags = F_ENFORCE | F_UDP_DEFDROP | F_CHALLENGE | F_DROP_UNSUP;
	c->window_ns = L_NS;
	c->settle_ns = 2000000ULL;
	c->recip_sub = (16ULL << 32) / c->window_ns;
	c->ncpu = ncpu;
	c->outside_if = outside_if; c->inside_if = inside_if;
	c->protected_ip = ip4("192.168.20.3");
	c->gateway_ip = ip4("192.168.10.2");
	c->outside_net = ip4("192.168.10.0"); c->outside_mask = ip4("255.255.255.0");
	c->inside_net = ip4("192.168.20.0");  c->inside_mask = ip4("255.255.255.0");
	c->allow_net[0] = ip4("198.18.0.0");  c->allow_mask[0] = ip4("255.255.255.0");   /* lab reflectors (G1) */
	/* floors: below these a class cannot enter ATTACK (guard G2) */
	unsigned floor_[C_N]  = { 200, 200, 500, 300, 100 };
	unsigned l1v[C_N][2]  = { {0,0}, {100,200}, {2000,4000}, {5000,10000}, {200,400} };
	unsigned l1u[C_N][2]  = { {0,0}, {10,20},   {50,100},    {40,40},      {20,40} };
	unsigned l2[C_N][2]   = { {0,0}, {100,200}, {500,1000},  {1000,2000},  {100,200} };
	unsigned l3[C_N][2]   = { {20,40}, {200,400}, {1000,2000}, {1000,1500}, {100,200} };
	unsigned l4[C_N][2]   = { {200,200}, {2000,2000}, {20000,20000}, {50000,50000}, {2000,2000} };
	unsigned res[C_N]     = { 100, 500, 5000, 10000, 500 };
	for (int k = 0; k < C_N; k++) {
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
	/* LAPIS-R thresholds (spec 7.4). -1 disables a term. */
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
	return NULL;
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

/* Spec 5.2 [G6]: L3_nominal + reserve_for_verified <= L4, otherwise "verified capacity is protected"
 * is false because L4 is shared. The loader refuses such a configuration. */
static inline int cfg_check(const struct lapis_cfg *c, char *why, unsigned n)
{
	for (int k = 0; k < C_N; k++)
		if ((__u64)c->l3_rate[k] + c->reserve_rate[k] > c->l4_rate[k]) {
			snprintf(why, n, "class %d: L3 %u + reserve %u > L4 %u", k, c->l3_rate[k], c->reserve_rate[k], c->l4_rate[k]);
			return -1;
		}
	if (c->abi != LAPIS_ABI || !c->window_ns || c->ncpu < 1 || c->ncpu > LAPIS_MAXCPU ||
	    c->window_ns < 100000000ULL || c->window_ns > 60 * L_NS ||
	    c->settle_ns >= c->window_ns || !c->ttl_ver_s || !c->flow_idle_s || c->flow_idle_s > 86400 ||
	    !c->outside_if || !c->inside_if || c->outside_if == c->inside_if) {
		snprintf(why, n, "abi/window/ncpu");
		return -1;
	}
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
