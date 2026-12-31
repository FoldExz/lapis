#!/usr/bin/env python3
"""Regression test suite for all [CRITICAL] (C1-C13) and [MAJOR] (M1-M22, excl. M5) audit findings."""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT = ROOT / os.environ.get("LAPIS_TEST_OUT", "build")
LAPISCTL = OUT / "lapisctl"

sys.path.insert(0, str(ROOT))


class AuditRegressionTests(unittest.TestCase):
    # --- C1: RCU cooldown updated on COMMIT/CONFIRM/ROLLBACK & unconditional grace wait ---
    def test_c1_rcu_cooldown_updated_and_enforced(self):
        cfg_tx = (ROOT / "src/daemon/config/cfg_tx.c").read_text()
        ctl_tx = (ROOT / "src/daemon/ctl/ctl_tx.c").read_text()
        self.assertIn("MEMBARRIER_CMD_GLOBAL only synchronizes userspace", cfg_tx)
        self.assertIn("__atomic_load_n(&g_last_switch_mono_ns, __ATOMIC_ACQUIRE)", cfg_tx)
        switch_update = "__atomic_store_n(&g_last_switch_mono_ns, mono_ns(), __ATOMIC_RELEASE);"
        self.assertGreaterEqual(ctl_tx.count(switch_update), 4)

    # --- C2: Zero oracle label leakage (lbl == 0) & aligned z10[3] < 4096 gate ---
    def test_c2_no_oracle_leakage_and_aligned_gate(self):
        ts = (ROOT / "ml/pipelines/macro/train_supervised.py").read_text()
        header = (ROOT / "include/lapis/ml/macro_detector.h").read_text()
        self.assertIn("mode = lib.macro_host_step(ctypes.byref(state), ctypes.byref(obs), engine)", ts)
        self.assertIn("st->cusum == 0U && !ver_overload && st->diag.z10[3] < 4096U", header)

    # --- C3: macro_parity_report.json has no leaked local absolute paths ---
    def test_c3_parity_report_no_abs_path_leak(self):
        rep = (ROOT / "ml/results/macro_parity_report.json").read_text()
        self.assertNotIn("/" + "home/", rep)
        data = json.loads(rep)
        self.assertEqual(data["track_a"]["python_vs_host_c_mismatches"], 0)

    # --- C4: RFC 6241 candidate lock bound to SO_PEERCRED UID + DISCARD guard ---
    def test_c4_candidate_lock_uid_binding(self):
        ctl_tx = (ROOT / "src/daemon/ctl/ctl_tx.c").read_text()
        self.assertIn("candidate_lock.owner_uid != ctl_peer_uid", ctl_tx)
        self.assertIn("ADMIN privileges required to discard dirty candidate", ctl_tx)

    # --- C5: STAGE batch per-command RBAC check & unconditional ADMIN check on SET restore ---
    def test_c5_stage_rbac_and_set_restore_admin(self):
        ctl_srv = (ROOT / "src/daemon/ctl/ctl_server.c").read_text()
        ctl_set = (ROOT / "src/daemon/ctl/ctl_set.c").read_text()
        self.assertIn("ctl_peer_tier < command_required_tier(cmd)", ctl_srv)
        self.assertNotIn("memcmp(&restored.mgmt, &candidate_cfg->mgmt", ctl_set)

    # --- C6: Inline egress recovery & attachment_ready check ---
    def test_c6_inline_egress_recovery(self):
        nx = (ROOT / "src/daemon/net/netif_xdp.c").read_text()
        self.assertIn("Inline egress attachment missing", nx)
        self.assertIn("egress_attach_slot(0, ifs[0])", nx)
        self.assertIn("egress_attach_slot(1, ifs[1])", nx)

    # --- C7: local_scope closes netlink FD on ENODEV and returns -1 from poll_fd ---
    def test_c7_local_scope_no_busyloop(self):
        ls = (ROOT / "src/daemon/net/local_scope.c").read_text()
        self.assertIn("(subscriber >= 0 && published.ifindex && !replaced) ? subscriber : -1", ls)
        self.assertIn("close(subscriber);", ls)

    # --- C8 & M21: tx batch initializes resp & rejects bulk memfd commands ---
    def test_c8_m21_tx_batch_uninit_and_bulk_guard(self):
        ctl = (ROOT / "src/cli/lapisctl.c").read_text()
        self.assertIn("buf[0] = '\\0';", ctl)
        self.assertIn("if (resp && resp_len > 0)", ctl)
        self.assertIn("bulk file/memfd commands cannot be used in tx batch", ctl)

    # --- C9: Wire-protocol token smuggling rejected by lapisctl binary ---
    def test_c9_lapisctl_rejects_whitespace_and_bad_persist_id(self):
        if not LAPISCTL.exists():
            self.skipTest("lapisctl not built")
        # Space smuggling inside a single CLI argument must fail with syntax error (exit 2)
        p1 = subprocess.run(
            [str(LAPISCTL), "--dry-run", "ddos", "mode", "observe LABEL evil"],
            capture_output=True, text=True,
        )
        self.assertEqual(p1.returncode, 2)
        self.assertIn("forbidden whitespace/control byte", p1.stderr)
        # Invalid persist-id with special chars must fail
        p2 = subprocess.run(
            [str(LAPISCTL), "--dry-run", "tx", "commit", "--persist-id", "bad/id!"],
            capture_output=True, text=True,
        )
        self.assertEqual(p2.returncode, 2)
        self.assertIn("invalid persist-id", p2.stderr)
        # Valid --label with spaces is still allowed
        p3 = subprocess.run(
            [str(LAPISCTL), "--dry-run", "tx", "commit", "--label", "safe rollout label"],
            capture_output=True, text=True,
        )
        self.assertEqual(p3.returncode, 0)

    # --- C10 & M21: test_control_plane.sh has no bash -c injection and uses LAPIS 0.x verbs ---
    def test_c10_m21_control_plane_script_safe(self):
        sh = (ROOT / "scripts/ops/test_control_plane.sh").read_text()
        self.assertNotIn("bash -c", sh)
        self.assertNotIn("SET rule ", sh)
        self.assertNotIn("SET model ", sh)
        self.assertIn("SET macro-engine", sh)

    # --- C11 / S08: ablation_sensitivity multi-window persistent SrcState & gated update order ---
    def test_c11_ablation_warmup_no_tautology(self):
        ab = (ROOT / "ml/pipelines/micro/ablation_sensitivity.py").read_text()
        self.assertNotIn("pop.loda.total_ref = int(w_min)", ab)
        self.assertIn("for _ in range(25)", ab)
        self.assertIn("g0.micro_persrc_step_py(pop, st, obs, allow_pop_update=1)", ab)
        mlf = (ROOT / "ml/pipelines/micro/micro_loda_falsify.py").read_text()
        idx_upd = mlf.index("micro_norm_update_py(pop.norm, raw6)")
        idx_trn = mlf.index("z6, _ = micro_norm_transform_py(pop.norm, raw6)", idx_upd)
        self.assertLess(idx_upd, idx_trn)

    # --- C12: xdp_bench seeds macro_scratch & macro_state and checks abstained == 0 ---
    def test_c12_xdp_bench_no_abstain_measurement(self):
        xb = (ROOT / "experiments/benchmarks/micro/xdp_bench.c").read_text()
        self.assertIn("scr.window_complete = 1;", xb)
        self.assertIn("st.norm.ready_wins = 10;", xb)
        self.assertIn("check_st.diag.abstained", xb)

    # --- C13 & m17: eval_stats stratifies & raises on duplicate; exact Wilcoxon with ties ---
    def test_c13_eval_stats_no_silent_overwrite(self):
        from experiments.benchmarks import eval_stats
        cfg = {"statistics": {"alpha": 0.05, "bootstrap_resamples": 100}}
        # Different scenarios with same seed must NOT overwrite each other
        rows = [
            {"engine": "lapis-r+", "scenario": "s1", "target_pps": 1000, "seed": 1, "benign_drop_pct": 0.1},
            {"engine": "lapis-r+", "scenario": "s2", "target_pps": 1000, "seed": 1, "benign_drop_pct": 0.2},
            {"engine": "v4-dt", "scenario": "s1", "target_pps": 1000, "seed": 1, "benign_drop_pct": 0.05},
            {"engine": "v4-dt", "scenario": "s2", "target_pps": 1000, "seed": 1, "benign_drop_pct": 0.15},
        ]
        # S18: Mixed strata are rejected by default; explicit opt-in allows pooling without silent overwrite
        with self.assertRaises(ValueError):
            eval_stats.compare_engines(rows, "lapis-r+", "benign_drop_pct", cfg)
        res = eval_stats.compare_engines(rows, "lapis-r+", "benign_drop_pct", cfg, allow_mixed_strata=True)
        self.assertEqual(res[0]["n_paired"], 2)
        # Duplicate key in same stratum must raise ValueError
        dup_rows = rows + [
            {"engine": "lapis-r+", "scenario": "s1", "target_pps": 1000, "seed": 1, "benign_drop_pct": 0.9},
        ]
        with self.assertRaises(ValueError):
            eval_stats.compare_engines(dup_rows, "lapis-r+", "benign_drop_pct", cfg, allow_mixed_strata=True)
        # Tied small-n Wilcoxon runs exact enumeration cleanly
        w, p = eval_stats.wilcoxon_signed_rank_two_sided([1.0, 2.0, 3.0, 4.0], [2.0, 3.0, 4.0, 5.0])
        self.assertGreaterEqual(p, 0.0)
        self.assertLessEqual(p, 1.0)

    # --- M1, M2, M4, M7-M11: BPF dataplane fixes ---
    def test_m1_m2_m4_m7_m8_m9_m10_m11_bpf_invariants(self):
        ev = (ROOT / "src/bpf/acl/eval.h").read_text()
        pa = (ROOT / "src/bpf/acl/parse.h").read_text()
        obs = (ROOT / "src/bpf/ml/observe.h").read_text()
        v6 = (ROOT / "src/bpf/l3/ipv6.h").read_text()
        tcp = (ROOT / "src/bpf/proto/tcp.h").read_text()
        pipe = (ROOT / "src/bpf/policy/pipeline.h").read_text()
        udp = (ROOT / "include/lapis/parse/udp.h").read_text()
        # M1
        self.assertIn("acl_icmp4_error_related_dp", ev)
        self.assertIn("acl_icmp6_error_related_dp", ev)
        # M2
        self.assertIn("if (fr & 0x8000U)", pa)
        self.assertIn("if ((fr & 0x4000U) && (frag_off || mf))", pa)
        self.assertIn("if (mf && (!ip_pl || (ip_pl & 7U)))", pa)
        # M4
        self.assertIn("active[bank]", obs)
        # M7
        self.assertIn("(16U << 20)", v6)
        # M8
        self.assertLess(tcp.index("bpf_map_lookup_elem(&chal_consumed, &replay)"),
                        tcp.index("slice_ok(x, c, LV_PROOF, C_TCP)"))
        # M9
        self.assertIn("x->proof = PROOF_ECHO;", v6)
        self.assertIn("x->proof == PROOF_ECHO || m->ct_state == LAPIS_CT_ESTABLISHED", ev)
        # M10: inside the r == 0 post-DDoS path, acl_post_ddos_verdict precedes observe_ipv6_inline
        idx_post = pipe.index("acl_post_ddos_verdict(ctx, x, enforced, c, ing);")
        idx_obs_after = pipe.index("observe_ipv6_inline(ctx, x);", idx_post)
        self.assertLess(idx_post, idx_obs_after)
        # M11
        self.assertNotIn("o->sport == 443 ? o->sport : o->dport", udp)

    # --- M6, M12, M13, M14, M15, M16: Daemon fixes ---
    def test_m6_m12_m13_m14_m15_m16_daemon_invariants(self):
        dyn = (ROOT / "src/daemon/acl/acl_dynamic.c").read_text()
        mw = (ROOT / "src/daemon/acl/acl_map_writer.c").read_text()
        pj = (ROOT / "src/daemon/acl/acl_policy_json.c").read_text()
        val = (ROOT / "src/daemon/acl/acl_validate.c").read_text()
        cq = (ROOT / "src/daemon/ctl/ctl_query.c").read_text()
        cs = (ROOT / "src/daemon/ctl/ctl_server.c").read_text()
        self.assertIn("acl_writer_evict_ep_v4(&acl_map_fds, slot, &acl_dyn_ep4[i].key)", dyn)
        self.assertIn("LAPIS_FQDN_F_STALE | LAPIS_FQDN_F_TRUNCATED", dyn)
        self.assertIn("bmp_sched_lock", mw)
        self.assertIn("v4_mapped_pfx", pj)
        self.assertIn("invalid inverted range (min > max)", val)
        self.assertIn("esc_host", cq)
        self.assertNotIn("umask(0177)", cs)

    # --- M17, M18, M19, M20, M22: CLI/Tools/Baselines fixes ---
    def test_m17_m18_m19_m20_m22_invariants(self):
        tui = (ROOT / "src/cli/lapisctl_tui.h").read_text()
        ctl = (ROOT / "src/cli/lapisctl.c").read_text()
        rtb = (ROOT / "src/tools/restore_timed_blocks.c").read_text()
        bl = "\n".join(
            (ROOT / "experiments/benchmarks/comparators" / name).read_text()
            for name in ("nftables.py", "nfq.py", "xdpfw.py")
        )
        self.assertIn('"ml_ready"', tui)
        self.assertIn('"micro_probation_cnt"', tui)
        self.assertIn("cli_registry_find(g_repl_group, largv[0]) != NULL", ctl)
        self.assertIn("Sanitize daemon response before pretty TTY formatting", ctl)
        self.assertIn("target_bank = 1U - dst_cur_bank", rtb)
        self.assertIn("udp dport 53 add @flood_dns_qry", bl)
        self.assertIn("TCP RST flood", bl)
        self.assertIn("ip_pps = 300L, tcp_syn = true, tcp_ack = false", bl)


    # --- Argon Scope 11 & 12 invariants ---
    def test_argon_scope11_and_12_invariants(self):
        from experiments.benchmarks import eval_stats
        # A16-9: NaN/Inf must raise ValueError instead of silently poisoning stats
        with self.assertRaises(ValueError):
            eval_stats._extract_metric({"m": float("nan")}, "m")
        with self.assertRaises(ValueError):
            eval_stats._extract_metric({"m": float("inf")}, "m")
        # A10-3: O_NOFOLLOW lock acquisition in active campaign runner
        self.assertIn("os.O_NOFOLLOW",
                      (ROOT / "experiments/benchmarks/campaign/manifest.py").read_text())
        # S08 (superseding A10-7): Python matches C total_ref < MICRO_WARMUP_MIN directly and ablation flags > MICRO_LODA_WIN_SIZE
        self.assertIn("if l.total_ref < MICRO_WARMUP_MIN:",
                      (ROOT / "ml/pipelines/micro/micro_loda_falsify.py").read_text())
        self.assertIn("if w_min > g0.MICRO_LODA_WIN_SIZE:",
                      (ROOT / "ml/pipelines/micro/ablation_sensitivity.py").read_text())
        # A10-8: causal mode/cusum normalizer gate
        self.assertIn("st->mode == M_NORMAL && r_score < 180U && fused < 180U && a_score < 250U",
                      (ROOT / "include/lapis/ml/macro_detector.h").read_text())
        # A16-8: pulsing_rt3 OFF window labeled 0
        self.assertIn("y = 0  # OFF window has no attack traffic (A16-8)",
                      (ROOT / "ml/pipelines/macro/workload_corpus.py").read_text())
        # A16-10: version checks in release_gates & shadow_profile
        self.assertIn('deployment.get("version") == "0.1.0"',
                      (ROOT / "experiments/benchmarks/release_gates.py").read_text())
        self.assertIn('row.get("version") != 1',
                      (ROOT / "experiments/benchmarks/shadow_profile.py").read_text())
        # A18-1 & A18-2: BUILD_TYPE in PROFILE_ID & noexecstack hardening
        mk = (ROOT / "Makefile").read_text()
        self.assertIn("PROFILE_ID = v5-$(BUILD_TYPE)", mk)
        self.assertIn("-z,noexecstack", mk)
        self.assertIn("-fstack-clash-protection", mk)


if __name__ == "__main__":
    unittest.main()
