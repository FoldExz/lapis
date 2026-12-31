# SPDX-License-Identifier: BSD-2-Clause
"""Regression tests for P0 audit fixes (AUD-01, AUD-02, AUD-04, AUD-08, AUD-11, AUD-28)."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src" / "webui" / "backend") not in sys.path:
    sys.path.insert(0, str(ROOT / "src" / "webui" / "backend"))


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestP0AuditRegressions(unittest.TestCase):
    def test_aud01_cgnat_leak_detection_and_lab_allowlist(self):
        mod = _load_module("check_anonymity_test_mod", ROOT / "scripts/ops/check_anonymity.py")
        # Build synthetic RFC 6598 CGNAT test IPs without embedding raw literals in tracked source.
        fake_ts_a = ".".join(("100", "99", "88", "77"))
        fake_ts_b = ".".join(("100", "100", "5", "7"))
        text_hits = mod.scan_text_bytes("scripts/ops/example.sh", f"# root@{fake_ts_a}\n".encode())
        self.assertTrue(any(fake_ts_a in h for h in text_hits), text_hits)
        img_hits = mod.scan_image_bytes("paper/figures/sample.png", f"\x89PNG host {fake_ts_b}".encode("latin1"))
        self.assertTrue(any(fake_ts_b in h for h in img_hits), img_hits)
        # Lab CGNAT 100.64.24.0/24, RFC 6598 literal 100.64.0.0/10, and invalid octet strings (>255) must be allowed
        ok_hits = mod.scan_text_bytes("experiments/testbed/setup.sh", b"100.64.24.10 and 100.64.0.0/10 and 100.100.300.1\n")
        self.assertEqual(ok_hits, [])
        # bench_pin_proxmox.sh itself must be clean
        proxmox_bytes = (ROOT / "scripts/ops/bench_pin_proxmox.sh").read_bytes()
        self.assertEqual(mod.scan_text_bytes("scripts/ops/bench_pin_proxmox.sh", proxmox_bytes), [])

    def test_aud02_webui_excludes_tmp_and_blocks_open_toctou(self):
        from lapis_ui import telemetry_log

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.chmod(root, 0o1777)
            log_file = root / "lapis.jsonl"
            log_file.write_text('{"ev":"verdict","t":1,"d_pass":1}\n', encoding="utf-8")
            # Default candidate list must never include /tmp/lapis.jsonl
            src = (ROOT / "src/webui/backend/lapis_ui/telemetry_log.py").read_text(encoding="utf-8")
            self.assertNotIn('Path("/tmp/lapis.jsonl")', src)
            # _open_regular(follow_symlinks=False) must reject untrusted owner on fstat(fd)
            real_stat = log_file.stat()
            untrusted = mock.Mock(st_mode=real_stat.st_mode, st_size=real_stat.st_size, st_uid=os.geteuid() + 9999)
            with mock.patch.object(telemetry_log.os, "fstat", return_value=untrusted):
                with self.assertRaises(OSError):
                    with telemetry_log._open_regular(log_file, follow_symlinks=False):
                        pass

    def test_aud04_topology_svg_v2_clean_and_valid(self):
        svg_path = ROOT / "paper/figures/testbed_topology.svg"
        svg = svg_path.read_text(encoding="utf-8")
        ET.fromstring(svg)
        self.assertEqual(re.findall(r"Z240|i5-6500|Proxmox|100\.119\.", svg, re.I), [])
        for token in (
            "192.168.10.1/24", "192.168.10.2/24", "192.168.20.2/24", "192.168.20.3/24",
            "198.18.10.10..17", "198.18.20.10", "2001:2:0:20::10", "100.64.24.0/24", "10.0.0.101", "2222",
        ):
            self.assertIn(token, svg)
        png_path = ROOT / "paper/figures/testbed_topology.png"
        self.assertTrue(png_path.is_file())
        png_bytes = png_path.read_bytes()
        self.assertTrue(png_bytes.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(re.findall(rb"Z240|i5-6500|Proxmox|100\.119\.", png_bytes, re.I), [])

    def test_aud08_shared_python_helpers(self):
        from experiments.benchmarks.campaign import metrics
        from experiments.testbed.common import node1_util
        from ml.pipelines.common import resolve_build_dir

        self.assertEqual(metrics.percentile([10, 20, 30, 40], 50), 25.0)
        self.assertIsNone(metrics.percentile([], 50))
        # RFC 1071 standard IPv4 header test vector -> 0xb1e6
        hdr = b"\x45\x00\x00\x3c\x1c\x46\x40\x00\x40\x06\x00\x00\xac\x10\x0a\x63\xac\x10\x0a\x0c"
        self.assertEqual(node1_util.rfc1071_checksum(hdr), 0xB1E6)
        self.assertEqual(
            node1_util.validate_lab_ip_pool(["198.19.1.5"], allowed_ips=set(), allow_disjoint_rfc2544=True),
            ("198.19.1.5",),
        )
        with self.assertRaises(ValueError):
            node1_util.validate_lab_ip_pool(["8.8.8.8"], allowed_ips={"198.18.10.10"})
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("LAPIS_TEST_OUT", None)
            self.assertEqual(resolve_build_dir(None, default="build"), ROOT / "build")
            self.assertIsNone(resolve_build_dir(None, default=None))

    def test_aud11_testbed_lock_serializes_distinct_out_dirs_without_xdg(self):
        from experiments.benchmarks.campaign import manifest

        with tempfile.TemporaryDirectory() as tmp:
            dir_a = Path(tmp) / "campaign_a"
            dir_b = Path(tmp) / "campaign_b"
            with mock.patch.dict(os.environ, {"TMPDIR": tmp}, clear=False):
                os.environ.pop("XDG_RUNTIME_DIR", None)
                with manifest.testbed_lock(out_dir=dir_a):
                    with self.assertRaises(BlockingIOError) as ctx:
                        with manifest.testbed_lock(out_dir=dir_b):
                            pass
                    self.assertIn(f"pid={os.getpid()}", str(ctx.exception))
                    self.assertIn("campaign_a", str(ctx.exception))

    def test_aud28_s82_passes_allow_no_pcap_and_forwards_ood_manifest(self):
        from experiments.benchmarks.campaign import live_exec, manifest

        protocol = manifest.load_protocol()
        run = {
            "run_id": "S8.2-aud28test", "profile": "core", "scenario": "S8.2", "group": "S8",
            "variant": "default", "engine": "lapis-two-tier-loda", "track": "adaptive_inline_ml",
            "topology": "offline", "family_status": {"ipv4": "supported"},
            "status": "ready", "repeat": 1, "seed": 2026,
            "schedule": {"baseline_s": 0, "sustain_s": 1, "recovery_s": 0, "overhead_s": 0},
            "allow_supervised_engines": False, "requires_supervised_engines": False,
        }
        seen_cmds: list[list[str]] = []

        class _StubRunner:
            def run(self, argv, **_kwargs):
                cmd = [str(a) for a in argv]
                seen_cmds.append(cmd)
                if "verify_parity.py" in cmd[1]:
                    out_p = Path(cmd[cmd.index("--out-json") + 1])
                    out_p.parent.mkdir(parents=True, exist_ok=True)
                    out_p.write_text(json.dumps({
                        "track_a": {
                            "python_vs_host_c_mismatches": 0,
                            "total_steps": 10,
                            "kernel_bpf": {"mismatches": 0, "v4_parity_steps": 10},
                        }
                    }), encoding="utf-8")
                elif "eval_layer1.py" in cmd[1]:
                    out_d = Path(cmd[cmd.index("--out-dir") + 1])
                    out_d.mkdir(parents=True, exist_ok=True)
                    (out_d / "metrics.json").write_text(json.dumps({
                        "suite_1b_unseen_attacks": {"v4A-LODA": {"tp": 9, "tn": 10, "fp": 0, "fn": 1}},
                        "suite_1d_real_pcaps": {"v4A-LODA": {"tp": 8, "tn": 12, "fp": 0, "fn": 2}},
                    }), encoding="utf-8")
                return mock.Mock(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            cfg = live_exec.load_testbed_config(None)
            res_no_ood = live_exec._exec_s8(protocol, run, None, cfg, _StubRunner(), Path(tmp) / "w1")
            self.assertEqual(res_no_ood["observations"]["evaluation_scope"], "synthetic_unseen_attacks")
            self.assertIn("--allow-no-pcap", seen_cmds[0])
            self.assertIn("--allow-no-pcap", seen_cmds[1])

            seen_cmds.clear()
            ood_manifest = Path(tmp) / "ood.json"
            ood_manifest.write_text('{"captures": []}', encoding="utf-8")
            cfg["ood_pcap_manifest"] = ood_manifest
            res_ood = live_exec._exec_s8(protocol, run, None, cfg, _StubRunner(), Path(tmp) / "w2")
            self.assertEqual(res_ood["observations"]["evaluation_scope"], "cross_dataset_ood_pcap")
            self.assertIn("--ood-pcap-manifest", seen_cmds[1])
            self.assertIn(str(ood_manifest), seen_cmds[1])

    def test_aud29_campaign_recovers_orphans_before_benign_preflight(self):
        from experiments.benchmarks.campaign import live_exec, manifest
        from experiments.testbed.common.runner_util import Runner

        protocol = manifest.load_protocol()
        run = {
            "run_id": "S1.1-aud29test", "profile": "smoke", "scenario": "S1.1", "group": "S1",
            "variant": "default", "engine": "lapis-two-tier-rule", "track": "adaptive_inline_ml",
            "topology": "inline", "family_status": {"ipv4": "supported", "ipv6": "supported"},
            "status": "ready", "repeat": 1, "seed": 2026,
            "schedule": {"baseline_s": 1, "sustain_s": 1, "recovery_s": 1, "overhead_s": 0},
            "allow_supervised_engines": False, "requires_supervised_engines": False,
        }
        order: list[str] = []

        class _RealishRunner(Runner):
            def run(self, argv, **_kwargs):
                return mock.Mock(returncode=0, stdout="", stderr="")
            def ssh(self, host, argv, **_kwargs):
                return mock.Mock(returncode=0, stdout="", stderr="")
            def sleep(self, _s):
                pass

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(live_exec, "stop_system_lapisd", return_value=False), \
                 mock.patch.object(live_exec, "detach_stale_xdp"), \
                 mock.patch.object(live_exec, "run_preflight_check", return_value={"ok": True, "returncode": 0}), \
                 mock.patch.object(live_exec, "sync_node1_bundle"), \
                 mock.patch.object(live_exec, "prepare_node1_known_hosts"), \
                 mock.patch.object(live_exec, "_cleanup_orphan_lapis_run", side_effect=lambda *a, **k: order.append("cleanup_lapis")), \
                 mock.patch.object(live_exec, "_cleanup_orphan_baselines", side_effect=lambda *a, **k: order.append("cleanup_baselines")), \
                 mock.patch.object(live_exec, "recover_between_passes", side_effect=lambda *a, **k: (order.append("recover"), {"quiescent": True})[1]), \
                 mock.patch.object(live_exec, "verify_benign_probes_preflight", side_effect=lambda *a, **k: order.append("preflight")), \
                 mock.patch.object(live_exec, "execute_live_run", side_effect=RuntimeError("stop_after_preflight")), \
                 mock.patch.object(live_exec, "restore_system_lapisd"):
                live_exec.run_live_campaign(
                    protocol, [run], out_dir=Path(tmp) / "out", resume=False,
                    runner=_RealishRunner(),
                )
        self.assertEqual(order, ["cleanup_lapis", "cleanup_baselines", "recover", "preflight"])

    def test_aud30_ml_warmup_pauses_udp_on_stall_and_cleans_flags(self):
        import ast
        import base64
        from experiments.benchmarks.campaign import live_exec
        from experiments.testbed.common.runner_util import Runner

        polls = {"n": 0}
        ssh_cmds: list[list[str]] = []
        popen_cmds: list[list[str]] = []

        class _StallRunner(Runner):
            def run(self, argv, **_kwargs):
                if "ddos" in argv and "status" in argv:
                    polls["n"] += 1
                    if polls["n"] <= 8:
                        return mock.Mock(returncode=0, stdout="OK ml_ready=0 pop_ready_obs=88\n", stderr="")
                    return mock.Mock(returncode=0, stdout="OK ml_ready=1 pop_ready_obs=136\n", stderr="")
                return mock.Mock(returncode=0, stdout="", stderr="")

            def ssh(self, host, argv, **_kwargs):
                ssh_cmds.append([str(a) for a in argv])
                return mock.Mock(returncode=0, stdout="", stderr="")

            def popen(self, argv, **_kwargs):
                popen_cmds.append([str(a) for a in argv])
                p = mock.Mock()
                p.poll.return_value = 0
                p.wait.return_value = 0
                return p

            def sleep(self, _s):
                pass

        with tempfile.TemporaryDirectory() as tmp:
            cfg = live_exec.load_testbed_config(None)
            handle = live_exec.EngineHandle(engine="lapis-two-tier-rf", topology="inline", is_lapis=True, work_dir=Path(tmp))
            res = live_exec._wait_lapis_ml_warmup(
                _StallRunner(), cfg, handle, "lapis-two-tier-rf", work_dir=Path(tmp), timeout_s=20.0,
            )
        self.assertTrue(res["ml_ready"])
        self.assertGreaterEqual(res["pop_ready_obs"], 128)
        # AUD-S3-WARMUP: Never artificially coax UDP pause during ML warmup; only stop flag is touched.
        self.assertFalse(any("touch" in c and any("pause_udp" in x for x in c) for c in ssh_cmds), ssh_cmds)
        self.assertTrue(any("rm" in c and any("pause_udp" in x for x in c) for c in ssh_cmds), ssh_cmds)
        joined = " ".join(" ".join(c) for c in popen_cmds)
        self.assertIn("experiments.testbed.node1.ml_warmup", joined)
        self.assertIn("--pause-udp-flag", joined)
        self.assertNotIn("b64decode", joined)
        ast.parse((ROOT / "experiments" / "testbed" / "node1" / "ml_warmup.py").read_text(encoding="utf-8"))

    def test_aud31_setup_script_protects_dataplane_from_networkd(self):
        script = ROOT / "experiments" / "testbed" / "setup_testbed_v2.sh"
        text = script.read_text(encoding="utf-8")
        self.assertIn("ensure_networkd_unmanaged_dataplane()", text)
        self.assertIn("10-lapis-dataplane-unmanaged.network", text)
        self.assertIn("Unmanaged=yes", text)
        self.assertIn("10-lapis-preserve-foreign.conf", text)
        self.assertIn("ManageForeignRoutingPolicyRules=no", text)
        self.assertIn("ManageForeignRoutes=no", text)
        proc = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_aud31_execute_live_run_self_heals_transient_preflight_failure(self):
        from experiments.benchmarks.campaign import live_exec
        from experiments.testbed.common.runner_util import Runner

        pf_calls = {"n": 0}
        sw_modes: list[str] = []

        def fake_pf(_runner, _cfg, _topology):
            pf_calls["n"] += 1
            if pf_calls["n"] == 1:
                return {"ok": False, "mode": "inline-3vm", "returncode": 1, "stderr": "missing pref 5000"}
            return {"ok": True, "mode": "inline-3vm", "returncode": 0, "stderr": ""}

        def fake_sw(_runner, _cfg, mode):
            sw_modes.append(mode)
            return mock.Mock(returncode=0, stdout="", stderr="")

        run_spec = {
            "run_id": "S1.1-aud31-test", "scenario": "S1.1", "group": "S1",
            "variant": "default", "engine": "none", "topology": "inline",
            "seed": 1, "schedule": {"baseline_s": 1, "sustain_s": 1, "recovery_s": 1},
        }
        protocol = {"hardware_profiles": {"virtio_single_queue": {}}}
        with tempfile.TemporaryDirectory() as tmp:
            cfg = live_exec.load_testbed_config(None)
            with mock.patch.object(live_exec, "_cleanup_orphan_lapis_run"), \
                 mock.patch.object(live_exec, "_cleanup_orphan_baselines"), \
                 mock.patch.object(live_exec, "detach_stale_xdp"), \
                 mock.patch.object(live_exec, "recover_between_passes", return_value={"quiescence_ok": True}), \
                 mock.patch.object(live_exec, "run_preflight_check", side_effect=fake_pf), \
                 mock.patch.object(live_exec, "switch_testbed_topology", side_effect=fake_sw), \
                 mock.patch.object(live_exec, "prepare_node1_known_hosts"), \
                 mock.patch.object(live_exec, "capture_ethtool_k", return_value={}), \
                 mock.patch.object(live_exec, "capture_nic_provenance", side_effect=RuntimeError("healed_ok")):
                with self.assertRaisesRegex(RuntimeError, "healed_ok"):
                    live_exec.execute_live_run(
                        protocol, run_spec, work_dir=Path(tmp) / "work", cfg=cfg, runner=Runner(),
                    )
        self.assertEqual(sw_modes, ["inline-3vm"])
        self.assertEqual(pf_calls["n"], 2)

        # Negative path: when self-heal fails, execute_live_run still honestly returns preflight ok=False
        with tempfile.TemporaryDirectory() as tmp:
            cfg = live_exec.load_testbed_config(None)
            with mock.patch.object(live_exec, "_cleanup_orphan_lapis_run"), \
                 mock.patch.object(live_exec, "_cleanup_orphan_baselines"), \
                 mock.patch.object(live_exec, "detach_stale_xdp"), \
                 mock.patch.object(live_exec, "recover_between_passes", return_value={"quiescence_ok": True}), \
                 mock.patch.object(live_exec, "run_preflight_check",
                                   return_value={"ok": False, "mode": "inline-3vm", "returncode": 1, "stderr": "still broken"}), \
                 mock.patch.object(live_exec, "switch_testbed_topology",
                                   return_value=mock.Mock(returncode=1, stdout="", stderr="switch failed")):
                ev = live_exec.execute_live_run(
                    protocol, run_spec, work_dir=Path(tmp) / "work", cfg=cfg, runner=Runner(),
                )
        self.assertFalse(ev["preflight"]["ok"])
        self.assertTrue(ev["preflight"]["preflight_heal_attempted"])
        self.assertFalse(ev["preflight"]["preflight_recovered"])
        self.assertEqual(ev["preflight"]["preflight_heal_rc"], 1)

    def test_c2_p0_3_parse_driver_stats_virtio_net_plural_and_s92_host_reconciliation(self):
        from experiments.benchmarks.campaign import live_exec

        # Real OCI Ubuntu 26.04 / Linux 7.0 virtio_net ethtool -S enp2s0 format
        virtio_ethtool = (
            "NIC statistics:\n"
            "     rx_drops: 127253362\n"
            "     rx_xdp_packets: 340433824\n"
            "     rx_xdp_tx: 1796053\n"
            "     rx_xdp_redirects: 4\n"
            "     rx_xdp_drops: 127253362\n"
            "     rx0_drops: 127253362\n"
            "     rx0_xdp_packets: 340433824\n"
            "     rx0_xdp_tx: 1796053\n"
            "     rx0_xdp_drops: 127253362\n"
        )
        parsed = live_exec._parse_driver_stats(virtio_ethtool)
        # Aggregate fields must be used directly without double-counting rx0_*
        self.assertEqual(parsed["xdp_drop"], 127253362)
        self.assertEqual(parsed["rx_packets"], 340433824)
        self.assertEqual(parsed["xdp_tx"], 1796053)

        # Multi-queue fallback when aggregate is absent
        mq_only = (
            "NIC statistics:\n"
            "     rx0_xdp_packets: 1000\n"
            "     rx1_xdp_packets: 2000\n"
            "     rx0_xdp_drops: 400\n"
            "     rx1_xdp_drops: 600\n"
            "     rx0_xdp_tx: 10\n"
            "     rx1_xdp_tx: 20\n"
        )
        parsed_mq = live_exec._parse_driver_stats(mq_only)
        self.assertEqual(parsed_mq["rx_packets"], 3000)
        self.assertEqual(parsed_mq["xdp_drop"], 1000)
        self.assertEqual(parsed_mq["xdp_tx"], 30)

        # S9.2 host topology: sysfs rx_dropped includes XDP drops; subtracting parsed xdp_drop
        # prevents double-subtraction (forwarded must be >0 and dut_overload_loss == 0).
        pkt_args, _ = live_exec.build_packet_reconciliation(
            {"tx_packets": 0, "tx_bytes": 0, "tx_dropped": 0, "qdisc_dropped": 0},
            {"tx_packets": 50000, "tx_bytes": 3200000, "tx_dropped": 0, "qdisc_dropped": 0},
            {
                "outside": {"rx_packets": 0, "rx_bytes": 0, "rx_dropped": 0},
                "nic_stats": {"rx_packets": 0, "xdp_drop": 0, "xdp_tx": 0},
                "verdict": {"total": {"rx": 0, "drop": 0, "tx": 0}},
            },
            {
                "outside": {"rx_packets": 50000, "rx_bytes": 3200000, "rx_dropped": 44340},
                "nic_stats": {"rx_packets": 50000, "xdp_drop": 44340, "xdp_tx": 60},
                "verdict": {"total": {"rx": 50000, "drop": 44340, "tx": 60}},
            },
            {"nic": {}},
            {"nic": {}},
            seconds=10.0, topology="host", is_lapis=True,
        )
        self.assertEqual(pkt_args["forwarded"], 5600)
        self.assertEqual(pkt_args["dut_overload_loss"], 0)
        self.assertEqual(pkt_args["nic_drop_attributed"], 0)

    def test_c2_p0_4_s8_benign_roster_includes_crowd_and_cgnat_pools(self):
        from experiments.benchmarks.campaign import live_exec

        roster = live_exec._s8_benign_roster(["ipv4", "ipv6"])
        for ip in ("198.18.10.10", "198.18.10.42", "198.18.10.73", "100.64.24.10", "100.64.24.41"):
            self.assertIn(ip, roster)
        self.assertIn("2001:2:0:10::49", roster)
        self.assertIn("2001:2:0:64::29", roster)

    def test_c2_p0_7_aggregate_layer1_skips_phase_decomp_and_marks_s82_micro_na(self):
        from experiments.benchmarks.campaign import live_exec, metrics

        macro_cls = live_exec._classification_from_layer1_summary({"tp": 100, "tn": 500, "fp": 5, "fn": 10})
        self.assertTrue(macro_cls.get("is_aggregate_counts"))
        levels = metrics.classification_levels(
            macro_epoch=macro_cls,
            micro_source={"status": "N/A", "applicable": False, "reason": "offline_macro_layer1_only"},
        )
        self.assertNotIn("post_recovery_negatives", levels["macro_epoch"])
        self.assertNotIn("pre_attack_fpr", levels["macro_epoch"])
        self.assertEqual(levels["micro_source"]["status"], "N/A")
        self.assertFalse(levels["micro_source"]["applicable"])
        self.assertEqual(levels["micro_source"]["reason"], "offline_macro_layer1_only")

    def test_c3_p0_3_webui_set_block_requires_admin(self):
        sys.path.insert(0, str(ROOT / "src" / "webui" / "backend"))
        from lapis_ui.mutations import _command_requires_admin

        self.assertTrue(_command_requires_admin("SET block add 198.19.1.1/32"))
        self.assertTrue(_command_requires_admin("SET block delete 198.19.1.1/32"))
        self.assertFalse(_command_requires_admin("SET ddos enforce on"))

    def test_c2_p0_6a_micro_loda_asymmetry_floor_and_zero_benign_fp(self):
        sys.path.insert(0, str(ROOT / "ml" / "pipelines" / "micro"))
        import micro_loda_falsify as m

        pop, _ = m.build_warm_population()
        self.assertEqual(m.micro_loda_score_py(pop.loda, [0, 0, 0, 0, 0, 0]), 0)
        self.assertGreaterEqual(m.micro_loda_score_py(pop.loda, [0, 0, 0, 0, 6144, 0]), 480)
        self.assertGreaterEqual(m.micro_loda_score_py(pop.loda, [0, 0, 0, 0, 8192, 0]), 800)


if __name__ == "__main__":
    unittest.main()
