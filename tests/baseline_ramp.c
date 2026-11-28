/* Exercise production feature extraction and mode control with synthetic windows.
 * Helper emulation isolates baseline behavior, not remote exploitability or NIC capacity. */
#define SECURITY_HOST_NO_MAIN
#include "security_host.c"

static unsigned window;

static struct mode_s *feed(struct lapis_cfg *c, unsigned selector, unsigned pps, int verified, const char *scenario)
{
    __u32 zero = 0;
    struct tstate *ts = bpf_map_lookup_elem(&tstate, &zero);
    ts->valid = 1; ts->dt_ns = L_NS; ts->policy_slot = 0;
    ts->ep_old = ++window; ts->ws_old = T0 + window * L_NS; ts->we_old = ts->ws_old + L_NS;
    struct cagg *a = &ts->c[C_UDP];
    memset(a, 0, sizeof(*a));
    a->off_pkts = pps; a->off_bytes = (__u64)pps * 100;
    a->off_unver = verified ? 0 : pps;
    a->off_ver = verified ? pps : 0;
    a->try_ = pps; a->ok_ = verified ? pps : 0;
    a->uniq = 10; a->top1 = pps / 10; a->top8 = pps * 8 / 10;
    c->model_sel[C_UDP] = selector;
    CHECK(!decide_class(ts, fixture_bundle(c), C_UDP, ts->we_old));
    struct mode_s *ms = mode_get(0, C_UDP);
    printf("{\"scenario\":\"%s\",\"selector\":%u,\"window\":%u,\"offered_pps\":%u,\"verified\":%s,\"baseline_pps\":%llu,\"pool_pm\":%llu,\"mode\":%u}\n",
           scenario, selector, window, pps, verified ? "true" : "false",
           (unsigned long long)ms->baseline_pps, (unsigned long long)a->raw[F_POOL], ms->mode);
    return ms;
}

int main(void)
{
    initmaps();
    for (unsigned selector = 0; selector <= 3; selector++) {
        struct lapis_cfg *c = reset();
        for (unsigned i = 0; i < 32; i++) feed(c, selector, 100, 0, "warmup");
        for (unsigned pps = 100; pps <= 580; pps += 5) feed(c, selector, pps, 0, "unverified_ramp");
        struct mode_s *ms = mode_get(0, C_UDP);
        __u64 before = ms->baseline_pps;
        feed(c, selector, 950, 0, "hard_guard");
        CHECK(ms->mode == M_ATTACK);
        CHECK(ms->baseline_pps == before);
        /* Even an extreme synthetic baseline cannot suppress independent limits. */
        ms->baseline_pps = 1000000000ULL; ms->mode = M_NORMAL;
        feed(c, selector, 1000, 0, "inflated_baseline_hard_guard");
        CHECK(ms->mode == M_ATTACK && ms->baseline_pps == 1000000000ULL);
    }
    struct lapis_cfg *c = reset();
    for (unsigned i = 0; i < 32; i++) feed(c, 0, 100, 1, "verified_warmup");
    for (unsigned pps = 100; pps <= 2500; pps += 25)
        CHECK(feed(c, 0, pps, 1, "verified_growth")->mode == M_NORMAL);
    printf("{\"status\":\"PASS\",\"checks\":%d,\"windows\":%u,\"execution\":\"production functions with helper emulation\"}\n", checks, window);
    for (unsigned i = 0; i < nm; i++) { free(mm[i].keys); free(mm[i].vals); free(mm[i].used); }
    return 0;
}
