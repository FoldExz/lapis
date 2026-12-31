/* ASan/UBSan smoke fuzzer for LAPIS control-plane & ACL CLI/JSON/JCS parsers (Fase 2.5).
 * Exercises acl_cli_parse.c, acl_policy_json.c, acl_policy_json_encode.c, acl_validate.c,
 * acl_compiler.c, and cli_canonical.h against structured + mutated adversarial inputs. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lapis/userspace/config.h"
#include "acl_compiler.h"
#include "acl_policy_json.h"
#include "cli_canonical.h"

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;

static uint64_t xorshift64(void)
{
	uint64_t x = rng_state;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	rng_state = x;
	return x;
}

static void mutate_buf(char *buf, size_t cap, const char *seed)
{
	memset(buf, 0, cap);
	size_t slen = strlen(seed);
	if (slen >= cap) slen = cap - 1;
	memcpy(buf, seed, slen);
	buf[slen] = '\0';

	unsigned ops = (unsigned)(xorshift64() % 6) + 1;
	for (unsigned i = 0; i < ops; i++) {
		size_t cur = strlen(buf);
		unsigned kind = (unsigned)(xorshift64() % 5);
		if (kind == 0 && cur > 0) {
			/* Flip a byte */
			size_t idx = (size_t)(xorshift64() % cur);
			buf[idx] = (char)(32 + (xorshift64() % 95));
		} else if (kind == 1 && cur > 2) {
			/* Truncate */
			buf[xorshift64() % cur] = '\0';
		} else if (kind == 2 && cur + 16 < cap) {
			/* Append adversarial token */
			static const char *const extras[] = {
				" 9999999999999999999999", " -1", " 0xffffffffffffffff",
				" ::ffff:192.0.2.1/128", " 2001:0db8:0000::1/64",
				" seq=0", " src=999.999.999.999/33", " flags=syn,ack,rst,fin,urg,psh",
				" ===", " \"\\u0000\"", " [[[[[[[[[[[[[[[[[[[[", " }}}}}}",
			};
			const char *ex = extras[xorshift64() % (sizeof(extras) / sizeof(extras[0]))];
			size_t exlen = strlen(ex);
			if (cur + exlen < cap) {
				memcpy(buf + cur, ex, exlen);
				buf[cur + exlen] = '\0';
			}
		} else if (kind == 3 && cur > 0) {
			/* Insert control char */
			size_t idx = (size_t)(xorshift64() % cur);
			static const char ctrls[] = { '\r', '\n', '\t', 0x1b, 0x7f, '\0' };
			buf[idx] = ctrls[xorshift64() % sizeof(ctrls)];
		} else if (kind == 4 && cur + 8 < cap) {
			/* Duplicate prefix */
			size_t take = cur > 8 ? 8 : cur;
			memmove(buf + take, buf, cur - (cur + take >= cap ? (cur + take - cap + 1) : 0));
			buf[cap - 1] = '\0';
		}
	}
	buf[cap - 1] = '\0';
}

int main(int argc, char **argv)
{
	unsigned iters = 4096;
	if (argc > 1) {
		unsigned long v = strtoul(argv[1], NULL, 10);
		if (v >= 64 && v <= 200000) iters = (unsigned)v;
	}

	struct lapis_cfg cfg;
	cfg_defaults(&cfg, 11, 12, 2);

	struct lapis_acl_policy *pol = calloc(1, sizeof(*pol));
	struct lapis_acl_compiled *comp = calloc(1, sizeof(*comp));
	if (!pol || !comp) {
		fprintf(stderr, "fuzz_ctl_host: OOM\n");
		return 1;
	}

	static const char *const cli_seeds[] = {
		"seq=10 dir=ingress stage=pre if=outside act=drop proto=tcp dport=80",
		"seq=20 dir=ingress stage=post if=global act=permit-inspect src=192.0.2.0/24 dst=198.51.100.1/32 proto=udp sport=53 dport=1024-65535",
		"seq=30 dir=egress stage=post if=outside act=rate-limit rate=1000 burst=2000 l3=ipv6 src=2001:db8::/32",
		"seq=40 dir=ingress stage=pre if=global act=drop proto=icmp icmp-type=8 icmp-code=0",
		"seq=50 dir=ingress stage=post if=outside act=drop src-pfx-set=1 dst-pfx-set=2 sport-set=3 dport-set=4 proto-set=5",
		"pfx4 add 1 192.0.2.0/24",
		"pfx6 add 1 2001:db8::/32",
		"port add 1 80-443",
		"proto add 1 6",
		"mac-set add 1 aa:bb:cc:dd:ee:ff",
		"icmp-tc add 1 8:0",
		"add example.com pfx-set=1 family=v4 ttl=300",
		"set 1 days=0x7f start=08:00 end=17:00 tz=UTC name=work",
		"set dir=ingress hook=xdp stage=pre if=global acls=1 global-first=1 def-act=permit-inspect",
		"ingress pre global drop",
		"add 192.0.2.0/24 ugrp=0x1 dgrp=0x2",
		"add 2001:db8::/32 ugrp=0x1 dgrp=0x2",
		"seq=4294967295 dir=ingress stage=pre if=global act=drop dport=0-65535",
		"seq=1 seq=2 dir=ingress stage=pre if=global act=permit-inspect",
		"seq=1 dir=ingress stage=pre if=global act=drop\tsrc=192.0.2.1/32",
		"set 31 days=0x7f start=23:59 end=00:01 tz=UTC name=overnight",
		"add 255.255.255.255/32 ugrp=0xffffffffffffffff ttl=18446744073709551615",
	};

	/* Baselines aligned with the parser switch below, including valid inputs
	 * that reach past the leading token checks. */
	static const char *const parser_seeds[] = {
		"seq=10 dir=ingress stage=pre if=global act=drop proto=tcp dport=80",
		"seq=10 dir=ingress stage=pre if=global",
		"dir=ingress stage=pre if=global act=drop",
		"pfx4 add 1 192.0.2.0/24",
		"mac-set add 1 aa:bb:cc:dd:ee:ff",
		"add example.com pfx-set=1 family=v4 ttl=300",
		"set 1 days=0x7f start=08:00 end=17:00 tz=UTC name=work",
		"set dir=ingress hook=xdp stage=pre if=global acls=1 def-act=permit-inspect",
		"ingress pre global drop",
		"ingress pre global drop",
		"add 192.0.2.0/24 ugrp=0x1 dgrp=0x2",
		"add 2001:db8::/32 ugrp=0x1 dgrp=0x2",
	};

	static const char *const json_seeds[] = {
		"{}",
		"{\"acls\":[{\"acl_id\":1,\"def_act\":\"permit-inspect\",\"rules\":[{\"seq\":10,\"action\":\"drop\",\"l3\":\"ipv4\",\"proto\":6}]}]}",
		"{\"pfx_sets\":[{\"idx\":0,\"entries\":[\"192.0.2.0/24\"]}],\"fqdns\":[{\"hostname\":\"a.example\",\"pfx_set\":1}]}",
		"{\"nested\":{\"z\":\"2001:0db8:0000:0000:0000:0000:0000:0001\",\"a\":\"AA:BB:CC:DD:EE:FF\",\"m\":\"192.0.2.55/24\"}}",
		"[1,2,3,\"bad\",null,true,false]",
		"{\"deep\":[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]}",
		"{\"z\":-0.0,\"y\":-0e0,\"x\":1.0,\"w\":1E+2,\"v\":1e-07,\"u\":18446744073709551615}",
		"{\"acls\":[],\"acls\":[null],\"escape\":\"\\uD800\",\"nul\":\"\\u0000\"}",
		"{\"float\":[1e999,-1e-999,0.000000000000000000001],\"bad_escape\":\"\\u00xz\"}",
		"{\"acls\":[{\"acl_id\":0,\"rules\":[{\"seq\":4294967296,\"action\":null}]}]}",
	};

	char buf[512] = {0};
	char err[256] = {0};
	char jout[8192] = {0};

	for (unsigned i = 0; i < iters; i++) {
		acl_policy_init(pol);
		unsigned parser = i % 13;
		const char *seed = parser < 12 && (i & 3U) != 3U ? parser_seeds[parser] :
			cli_seeds[i % (sizeof(cli_seeds) / sizeof(cli_seeds[0]))];
		if (parser == 12)
			seed = json_seeds[(i / 13) % (sizeof(json_seeds) / sizeof(json_seeds[0]))];
		if ((i & 7U) == 0)
			snprintf(buf, sizeof(buf), "%s", seed);
		else
			mutate_buf(buf, sizeof(buf), seed);

		switch (parser) {
		case 0: (void)acl_policy_add_rule_cli(pol, buf, &cfg, err, sizeof(err)); break;
		case 1: (void)acl_policy_del_rule_cli(pol, buf, &cfg, err, sizeof(err)); break;
		case 2: (void)acl_policy_set_def_cli(pol, buf, &cfg, err, sizeof(err)); break;
		case 3: (void)acl_policy_set_cli(pol, buf, &cfg, err, sizeof(err)); break;
		case 4: (void)acl_policy_aux_cli(pol, buf, &cfg, err, sizeof(err)); break;
		case 5: (void)acl_policy_fqdn_cli(pol, buf, &cfg, err, sizeof(err)); break;
		case 6: (void)acl_policy_schedule_cli(pol, buf, &cfg, err, sizeof(err)); break;
		case 7: (void)acl_policy_attach_cli(pol, buf, &cfg, err, sizeof(err)); break;
		case 8: (void)acl_policy_frag_miss_cli(pol, buf, &cfg, err, sizeof(err)); break;
		case 9: (void)acl_policy_parse_err_cli(pol, buf, &cfg, err, sizeof(err)); break;
		case 10: (void)acl_policy_ep4_cli(pol, buf, &cfg, err, sizeof(err)); break;
		case 11: (void)acl_policy_ep6_cli(pol, buf, &cfg, err, sizeof(err)); break;
		case 12: {
			(void)acl_policy_from_json(buf, strlen(buf), pol, err, sizeof(err));
			(void)acl_policy_to_json(pol, jout, sizeof(jout));
			FILE *devnull = fopen("/dev/null", "w");
			if (devnull) {
				(void)lapis_emit_canonical_envelope(devnull, buf);
				fclose(devnull);
			}
			break;
		}
		}

		if ((i & 31U) == 0) {
			(void)acl_validate_policy_rules(pol, err, sizeof(err));
			memset(comp, 0, sizeof(*comp));
			if (acl_compile(&cfg, pol, comp, err, sizeof(err)) == 0)
				acl_compiled_free(comp);
		}
	}

	free(comp);
	free(pol);
	/* Deterministic RFC 8785 JCS number canonicalization check */
	{
		char *canon = NULL;
		size_t clen = 0;
		FILE *mf = open_memstream(&canon, &clen);
		if (!mf || lapis_emit_canonical_envelope(mf, "{\"z\":-0.0,\"y\":-0e0,\"x\":1.0,\"w\":1E+2,\"v\":1e-07,\"u\":18446744073709551615}") != 0) {
			if (mf) fclose(mf);
			free(canon);
			fprintf(stderr, "fuzz_ctl_host: JCS canonicalization failed\n");
			return 2;
		}
		fclose(mf);
		const char *want = "\"payload\":{\"u\":18446744073709551615,\"v\":1e-7,\"w\":100,\"x\":1,\"y\":0,\"z\":0}";
		if (!canon || !strstr(canon, want)) {
			fprintf(stderr, "fuzz_ctl_host: JCS mismatch: got %s\n", canon ? canon : "(null)");
			free(canon);
			return 2;
		}
		free(canon);
	}
	printf("fuzz_ctl_host: %u iterations passed (ASan/UBSan clean)\n", iters);
	return 0;
}
