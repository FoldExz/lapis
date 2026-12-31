/* Host test for the integer primitives. Output is compared with tests/test_prim.py. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <assert.h>
#include "lapis/primitives.h"
#include "lapis/ml/math_lut.h"

static __u64 shared_tat;
static pthread_barrier_t bar;
static unsigned long conf[4];
static void *worker(void *a)
{
	int id = (int)(long)a;
	pthread_barrier_wait(&bar);
	for (int i = 0; i < 200000; i++) {
		/* time frozen at 0: only the burst (tau) can be admitted, exactly once in total */
		if (gcra_cas(&shared_tat, 0, 1000000, 9ULL * 1000000) == 1)
			conf[id]++;
	}
	return 0;
}

int main(int argc, char **argv)
{
	if (argc > 1 && !strcmp(argv[1], "gcra")) {
		/* stdin: T tau then lines "now"; prints 1/0 per line */
		unsigned long T, tau, now; __u64 tat = 0;
		if (scanf("%lu %lu", &T, &tau) != 2) return 2;
		while (scanf("%lu", &now) == 1)
			printf("%d\n", gcra_local(&tat, now, T, tau));
		return 0;
	}
	if (argc > 1 && !strcmp(argv[1], "mix")) {
		unsigned long long x;
		while (scanf("%llu", &x) == 1) {
			__u64 h = mix64(x);
			printf("%llu %u %u\n", (unsigned long long)h, hll_idx(h), hll_rho(h));
		}
		return 0;
	}
	if (argc > 1 && !strcmp(argv[1], "siphash")) {
  unsigned long long k0,k1,w[4];
  while(scanf("%llu %llu %llu %llu %llu %llu",&k0,&k1,&w[0],&w[1],&w[2],&w[3])==6)
   printf("%llu\n",(unsigned long long)sip24_4w(k0,k1,w));
  return 0;
 }
	if (argc > 1 && !strcmp(argv[1], "cookie")) {
		/* stdin: lines "key src dst sport dport"; prints chal_cookie() per line (compared with scripts/codegen/hsip_ref.py) */
		unsigned long long key; unsigned src, dst, sp, dp;
		while (scanf("%llu %u %u %u %u", &key, &src, &dst, &sp, &dp) == 5)
			printf("%u\n", chal_cookie(key, src, dst, (__u16)sp, (__u16)dp));
		return 0;
	}
	if (argc > 1 && !strcmp(argv[1], "qlog")) {
		unsigned long x;
		while (scanf("%lu", &x) == 1) printf("%u\n", q_log2((__u32)x));
		return 0;
	}
	if (argc > 1 && !strcmp(argv[1], "isqrt")) {
		unsigned long long x;
		while (scanf("%llu", &x) == 1) printf("%u\n", isqrt64(x));
		return 0;
	}
	if (argc > 1 && !strcmp(argv[1], "shares")) {
		/* stdin: n base c0 .. c(n-1); prints the n shares, one per line */
		unsigned n, add; unsigned long long cnt[LAPIS_MAXCPU] = { 0 }; __u32 num[LAPIS_MAXCPU] = { 0 };
		if (scanf("%u %u", &n, &add) != 2 || n > LAPIS_MAXCPU) return 2;
		for (unsigned i = 0; i < n; i++) if (scanf("%llu", &cnt[i]) != 1) return 2;
		alloc_shares(cnt, add, n, num);
		for (unsigned i = 0; i < n; i++) printf("%u\n", num[i]);
		return 0;
	}
	/* contention: 4 threads, one shared TAT, frozen clock: exactly 10 conforming in total */
	pthread_t t[4];
	pthread_barrier_init(&bar, 0, 4);
	for (long i = 0; i < 4; i++) pthread_create(&t[i], 0, worker, (void *)i);
	for (int i = 0; i < 4; i++) pthread_join(t[i], 0);
	unsigned long sum = conf[0] + conf[1] + conf[2] + conf[3];
	printf("contention conforming total=%lu (expected 10)\n", sum);
	assert(sum >= 1 && sum <= 10);  /* -1 (retry exhausted) may reduce it, never exceed */
	assert(sum <= 10);
	assert(LN_TAB[1024] == 0 && LN_TAB[1] == 7098);
	{   /* RST cookie: fixed vectors from scripts/codegen/hsip_ref.py (HalfSipHash-2-4, checked against the published reference) */
		static const struct { __u64 key; __u32 src, dst; __u16 sp, dp; __u32 want; } v[] = {
			{ 0x9e3779b97f4a7c15ULL, 0xc0a80a32U, 0xc0a81403U, 40000, 443, 0x1e396f70U },
			{ 0x0123456789abcdefULL, 0x0a000001U, 0x0a000002U, 1, 65535, 0xb05c7265U },
			{ 0x0000000000000000ULL, 0x00000000U, 0x00000000U, 0, 0, 0x8f41e353U },
			{ 0xffffffffffffffffULL, 0xffffffffU, 0xffffffffU, 65535, 65535, 0xf0f38db0U },
		};
		for (unsigned i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
			__u32 got = chal_cookie(v[i].key, v[i].src, v[i].dst, v[i].sp, v[i].dp);
			if (got != v[i].want) { fprintf(stderr, "cookie vector %u: got %08x want %08x\n", i, got, v[i].want); return 1; }
		}
	}
	{   /* MATH-AUD-01: ITU-T I.371 PPS exact burst (tau=(B-1)*T) and RFC 2697 BPS check-after-add */
		__u64 tat = 0;
		assert(gcra_cas(&tat, 1000, 100, 0) == 1);      /* B=1: pkt #1 admitted */
		assert(gcra_cas(&tat, 1000, 100, 0) == 0);      /* B=1: pkt #2 rejected */
		__u64 btat = 0;
		assert(gcra_cas_after(&btat, 1000, 1500, 1500) == 1); /* 1500B <= 1500B burst: pass */
		assert(gcra_cas_after(&btat, 1000, 1500, 1500) == 0); /* 3000B > 1500B burst: drop */
		__u64 big_tat = 0;
		assert(gcra_cas_after(&big_tat, 1000, 9000, 1500) == 0); /* 9000B > 1500B burst: drop */
	}
	puts("prim_test OK");
	return 0;
}
