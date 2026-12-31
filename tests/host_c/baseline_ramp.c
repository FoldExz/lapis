/* Exercise production feature extraction and mode control with synthetic windows.
 * Helper emulation isolates baseline behavior, not remote exploitability or NIC capacity. */
#define SECURITY_HOST_NO_MAIN
#include "security_host.c"

static unsigned window;

static struct macro_cls_state st;

static struct macro_cls_state *feed(struct lapis_cfg *c, unsigned selector, unsigned pps, int verified, const char *scenario)
{
    ++window;
    struct macro_obs obs;
    memset(&obs, 0, sizeof(obs));
    obs.cls = C_UDP;
    obs.dt_ns = L_NS;
    obs.valid = 1;
    obs.off_pkts = pps;
    obs.off_bytes = (__u64)pps * 100;
    obs.off_struct_ok = pps;
    obs.off_ver_pre = verified ? pps : 0;
    obs.off_unver_req = verified ? 0 : pps;
    obs.unv_top8 = pps * 8 / 10;
    obs.l3_rate = c->l3_rate[C_UDP];
    obs.floor_pps = c->floor_pps[C_UDP];
    obs.szh[1] = pps;
    macro_mode_step(&st, &obs, (__u8)selector);
    printf("{\"scenario\":\"%s\",\"selector\":%u,\"window\":%u,\"offered_pps\":%u,\"verified\":%s,\"mu0\":%d,\"mode\":%u}\n",
           scenario, selector, window, pps, verified ? "true" : "false",
           st.norm.mu[0], st.mode);
    return &st;
}

int main(void)
{
    initmaps();
    for (unsigned selector = 0; selector < MACRO_ENG_N; selector++) {
        struct lapis_cfg *c = reset();
        c->l3_rate[C_UDP] = 1000;
        c->floor_pps[C_UDP] = 100;
        memset(&st, 0, sizeof(st));
        for (unsigned i = 0; i < 32; i++) feed(c, selector, 100, 1, "warmup");
        for (unsigned pps = 100; pps <= 580; pps += 5) feed(c, selector, pps, 0, "unverified_ramp");
        __s32 before = st.norm.mu[0];
        /* Universal Hard Capacity Saturation Override triggers when r_unv/(r_unv + l3_rate) >= 0.80 (r_unv >= 4 * l3_rate). */
        feed(c, selector, 4500, 0, "hard_guard_1");
        feed(c, selector, 4500, 0, "hard_guard_2");
        CHECK(st.mode == M_ATTACK);
        CHECK(st.norm.mu[0] == before);
        /* Even an extreme synthetic baseline cannot suppress independent limits. */
        st.norm.mu[0] = 65536; st.mode = M_NORMAL;
        feed(c, selector, 5000, 0, "inflated_baseline_1");
        feed(c, selector, 5000, 0, "inflated_baseline_2");
        CHECK(st.mode == M_ATTACK && st.norm.mu[0] == 65536);
    }
    struct lapis_cfg *c = reset();
    memset(&st, 0, sizeof(st));
    for (unsigned i = 0; i < 32; i++) feed(c, 0, 100, 1, "verified_warmup");
    for (unsigned pps = 100; pps <= 2500; pps += 25)
        CHECK(feed(c, 0, pps, 1, "verified_growth")->mode == M_NORMAL);
    printf("{\"status\":\"PASS\",\"checks\":%d,\"windows\":%u,\"execution\":\"production functions with helper emulation\"}\n", checks, window);
    for (unsigned i = 0; i < nm; i++) { free(mm[i].keys); free(mm[i].vals); free(mm[i].used); }
    return 0;
}
