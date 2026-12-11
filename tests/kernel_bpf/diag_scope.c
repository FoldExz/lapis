/* Diagnostik H1: run_prog() tidak menyetel test_if/test_now -> paket out-of-scope (XDP_PASS).
 * Build: cc -O2 -Iinclude -Igenerated -pthread -Wno-unused-function -Wno-unused-variable \
 *        tests/diag_scope.c -o build/diag -lbpf -lelf -lz ; sudo build/diag build/lapis.test.bpf.o */
#include "kt.h"
int main(int argc, char **argv)
{
	struct env *e = env_new(argc > 1 ? argv[1] : "build/lapis.test.bpf.o", 0, 0);
	__u32 z = 0; struct lapis_test_ctx tc = {}; bpf_map_lookup_elem(e->m_test_ctx, &z, &tc);
	__u32 ifv = tc.ingress_ifindex;
	struct frame f; f_tcp(&f, ip4("192.168.10.50"), ip4("192.168.20.3"), 40000, 443, 0x02, 1, 0, MAC_N1);
	struct mode_s ms = { .mode = M_ATTACK }; __u32 mk = C_TCP;
	bpf_map_update_elem(e->m_mode, &mk, &ms, BPF_ANY);
	unsigned long long a = why(e, C_N, W_OUT_OF_SCOPE);
	int r = run_prog(e, "lapis_in", &f);
	printf("run_prog: test_if=%u ret=%d out_of_scope=+%llu\n", ifv, r, why(e, C_N, W_OUT_OF_SCOPE) - a);
	r = run(e, &f, OUT_IF, 100ULL * L_NS);
	printf("run     : ret=%d challenge_tx=%llu\n", r, why(e, C_TCP, W_CHALLENGE_TX));
	return 0;
}
