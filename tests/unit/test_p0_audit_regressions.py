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
import types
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
        # prevents double-subtraction. Host forwarded must come from SNMP IpInDelivers (or unobservable).
        pkt_args_unobs, _ = live_exec.build_packet_reconciliation(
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
        self.assertIsNone(pkt_args_unobs["forwarded"])
        self.assertIsNone(pkt_args_unobs["dut_overload_loss"])
        self.assertEqual(pkt_args_unobs["counter_provenance"]["forwarded_source"], "unobservable")
        self.assertEqual(pkt_args_unobs["nic_drop_attributed"], 0)

        pkt_args, _ = live_exec.build_packet_reconciliation(
            {"tx_packets": 0, "tx_bytes": 0, "tx_dropped": 0, "qdisc_dropped": 0},
            {"tx_packets": 50000, "tx_bytes": 3200000, "tx_dropped": 0, "qdisc_dropped": 0},
            {
                "outside": {"rx_packets": 0, "rx_bytes": 0, "rx_dropped": 0},
                "nic_stats": {"rx_packets": 0, "xdp_drop": 0, "xdp_tx": 0},
                "verdict": {"total": {"rx": 0, "drop": 0, "tx": 0}},
                "ip_snmp": {"InDelivers": 1000, "ReasmFails": 0},
            },
            {
                "outside": {"rx_packets": 50000, "rx_bytes": 3200000, "rx_dropped": 44340},
                "nic_stats": {"rx_packets": 50000, "xdp_drop": 44340, "xdp_tx": 60},
                "verdict": {"total": {"rx": 50000, "drop": 44340, "tx": 60}},
                "ip_snmp": {"InDelivers": 6600, "ReasmFails": 0},
            },
            {"nic": {}},
            {"nic": {}},
            seconds=10.0, topology="host", is_lapis=True,
        )
        self.assertEqual(pkt_args["forwarded"], 5600)
        self.assertEqual(pkt_args["dut_overload_loss"], 0)
        self.assertEqual(pkt_args["nic_drop_attributed"], 0)
        self.assertEqual(pkt_args["counter_provenance"]["forwarded_source"], "node2.snmp.IpInDelivers")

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

    def test_stage3_p0_1_fingerprint_hashes_schedule_cooldown_and_quiescence_thresholds(self):
        from experiments.benchmarks.campaign import manifest, scenarios
        from experiments.testbed.common import runner_util

        base_run = {
            "profile": "core", "scenario": "S1.1", "variant": "default",
            "engine": "lapis-two-tier-rule", "topology": "inline", "family": "dual_stack",
            "seed": 42, "block_id": "b1", "block_order": 0, "target_pps": None,
            "schedule": {"baseline_s": 30, "sustain_s": 300, "recovery_s": 45, "overhead_s": 10},
        }
        fast_run = {**base_run, "schedule": {"baseline_s": 5, "sustain_s": 12, "recovery_s": 5, "overhead_s": 4}}
        q_default = runner_util.quiescence_thresholds({})
        q_relaxed = runner_util.quiescence_thresholds({"quiescence_max_time_wait": 256})
        self.assertEqual(q_default["max_time_wait"], runner_util.DEFAULT_QUIESCENCE_MAX_TIME_WAIT)
        self.assertEqual(q_relaxed["max_time_wait"], 256)

        # workload_fingerprint differentiates schedule, cooldown_s, and quiescence thresholds
        wf_base = scenarios.workload_fingerprint(
            scenario="S1.1", variant="default", family="dual_stack", seed=42,
            target_pps=None, schedule=base_run["schedule"], cooldown_s=10.0, quiescence_thresholds=q_default,
        )
        wf_fast = scenarios.workload_fingerprint(
            scenario="S1.1", variant="default", family="dual_stack", seed=42,
            target_pps=None, schedule=fast_run["schedule"], cooldown_s=10.0, quiescence_thresholds=q_default,
        )
        wf_cd = scenarios.workload_fingerprint(
            scenario="S1.1", variant="default", family="dual_stack", seed=42,
            target_pps=None, schedule=base_run["schedule"], cooldown_s=2.0, quiescence_thresholds=q_default,
        )
        wf_q = scenarios.workload_fingerprint(
            scenario="S1.1", variant="default", family="dual_stack", seed=42,
            target_pps=None, schedule=base_run["schedule"], cooldown_s=10.0, quiescence_thresholds=q_relaxed,
        )
        self.assertEqual(len({wf_base, wf_fast, wf_cd, wf_q}), 4)

        # acquisition_fingerprint detects post-plan schedule mutation, cooldown_s change, and quiescence change
        kw = dict(hardware_profile="virtio_multi_queue", protocol_sha256="p" * 64, git_head_sha="a" * 40)
        af_base = manifest.acquisition_fingerprint(
            base_run, **kw, cooldown={"cooldown_s": 10.0, "thresholds": q_default},
        )
        af_sched = manifest.acquisition_fingerprint(
            fast_run, **kw, cooldown={"cooldown_s": 10.0, "thresholds": q_default},
        )
        af_cd = manifest.acquisition_fingerprint(
            base_run, **kw, cooldown={"cooldown_s": 2.0, "thresholds": q_default},
        )
        af_q = manifest.acquisition_fingerprint(
            base_run, **kw, cooldown={"cooldown_s": 10.0, "thresholds": q_relaxed},
        )
        self.assertEqual(len({af_base, af_sched, af_cd, af_q}), 4)

        # wait_for_quiescence records effective thresholds from cfg
        q_res = runner_util.wait_for_quiescence(
            {"quiescence_max_time_wait": 64, "quiescence_timeout_s": 0.0},
            runner_util.DryRunner(out=lambda *_: None),
        )
        self.assertEqual(q_res["thresholds"]["max_time_wait"], 64)

        # Autopilot runner must not monkey-patch runner_util.wait_for_quiescence
        autopilot_runner = ROOT / "experiments/results/_autopilot/audit_n2_runner.py"
        if autopilot_runner.is_file():
            src = autopilot_runner.read_text(encoding="utf-8")
            self.assertNotIn("wait_for_quiescence =", src)

    def test_stage3_p0_2_comparison_metrics_includes_s12_ndr_pps(self):
        from experiments.benchmarks.campaign import manifest, orchestrator

        self.assertIn("rate_search.ipv4.64.ndr_pps", orchestrator.COMPARISON_METRICS)
        self.assertIn("rate_search.ipv6.64.ndr_pps", orchestrator.COMPARISON_METRICS)
        proto = manifest.load_protocol()
        rows = []
        for seed in range(1, 11):
            for eng, v4_ndr, v6_ndr in (("lapis-two-tier-rule", 200000.0 + seed, 195000.0 + seed),
                                        ("nftables", 120000.0 + seed, 115000.0 + seed)):
                rows.append({
                    "profile": "core", "scenario": "S1.2", "variant": "default", "family": "dual_stack",
                    "engine": eng, "seed": seed, "block_id": f"b{seed}", "status": "valid",
                    "hardware_profile": "virtio_multi_queue", "protocol_sha256": "p" * 64,
                    "git_head": "a" * 40, "xdp_attach_mode": None,
                    "metrics": {
                        "rate_search": {
                            "ipv4": {"64": {"ndr_pps": v4_ndr}},
                            "ipv6": {"64": {"ndr_pps": v6_ndr}},
                        }
                    },
                })
        comps = orchestrator.build_comparisons(rows, protocol=proto, planned_runs=rows, expected_pairs=10)
        by_metric = {c["holm_family"][-2]: c for c in comps}
        self.assertIn("metrics.rate_search.ipv4.64.ndr_pps", by_metric)
        self.assertIn("metrics.rate_search.ipv6.64.ndr_pps", by_metric)
        self.assertEqual(by_metric["metrics.rate_search.ipv4.64.ndr_pps"]["metric_tier"], "primary")
        self.assertEqual(by_metric["metrics.rate_search.ipv6.64.ndr_pps"]["metric_tier"], "exploratory")

    def test_stage3_p0_3_s52_rfc_ipv6_kernel_drops_attributed_separately(self):
        from experiments.benchmarks.campaign import metrics
        from experiments.benchmarks.campaign.executors.s5.s5_2_ipv6_torture import S52Ipv6TortureExecutor

        self.assertAlmostEqual(S52Ipv6TortureExecutor.l2_local_arp_fraction, 0.25)
        self.assertAlmostEqual(S52Ipv6TortureExecutor.rfc_kernel_drop_fraction, 0.25)

        # Exact live S5.2 none/nftables conservation: 120k torture (30k L2 mcast + 30k RFC RH0/::1 kernel drops)
        rec_none = metrics.packet_reconciliation(
            offered=133921, rx=133921, forwarded=73921, dut_dropped=0, nic_delta=0, seconds=60.0,
            l2_local_offered=30000, l2_dropped_explicit=0, rfc_kernel_drops=30000,
        )
        self.assertEqual(rec_none["dut_overload_loss"], 60000)
        self.assertEqual(rec_none["l2_local_terminated"], 30000)
        self.assertEqual(rec_none["rfc_kernel_drops"], 30000)
        self.assertEqual(rec_none["dut_overload_loss_excl_l2"], 0)

        # Genuine overload of 5000 packets on top of L2 + RFC drops must still surface in dut_overload_loss_excl_l2
        rec_ovl = metrics.packet_reconciliation(
            offered=133921, rx=133921, forwarded=68921, dut_dropped=0, nic_delta=0, seconds=60.0,
            l2_local_offered=30000, l2_dropped_explicit=0, rfc_kernel_drops=30000,
        )
        self.assertEqual(rec_ovl["dut_overload_loss_excl_l2"], 5000)

    def test_stage3_p0_4_s7_separates_block_fpr_from_transient_probation_source_epochs(self):
        from experiments.benchmarks.campaign import metrics
        from experiments.benchmarks.campaign.executors.s7 import base_s7

        with tempfile.TemporaryDirectory() as td:
            work_dir = Path(td)
            tel_path = work_dir / "lapis_telemetry.jsonl"
            # 300 sustain epochs [t=100..399], 16 CGNAT benign IPs (6 have transient 3-epoch probation, 0 blocked),
            # 16 bot IPs (all blocked).
            lines = []
            for i in range(300):
                lines.append(json.dumps({
                    "ev": "window", "t": 100.0 + i, "epoch": 10 + i, "cls": 3, "mode": 2,
                    "macro_r_score": 500, "macro_cusum": 1200,
                }))
            for idx in range(6):
                ip = f"100.64.24.{10 + idx}"
                ep_on = 20 + idx * 40
                lines.append(json.dumps({
                    "ev": "v5_src", "t": 100.0 + (ep_on - 10), "epoch": ep_on,
                    "src_ip": ip, "src_action": "probation", "prev_src_action": "pass", "loda_score": 510,
                }))
                lines.append(json.dumps({
                    "ev": "v5_src", "t": 100.0 + (ep_on + 3 - 10), "epoch": ep_on + 3,
                    "src_ip": ip, "src_action": "pass", "prev_src_action": "probation", "loda_score": 0,
                }))
            for idx in range(16):
                ip = f"100.64.24.{100 + idx}"
                lines.append(json.dumps({
                    "ev": "v5_src", "t": 105.0, "epoch": 15,
                    "src_ip": ip, "src_action": "block", "prev_src_action": "probation", "loda_score": 850,
                }))
            tel_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            cgnat_per_ip = {f"100.64.24.{10 + i}": {"attempted": 100, "succeeded": 100} for i in range(16)}
            bot_per_ip = {f"100.64.24.{100 + i}": {"tx_packets": 100, "blocked_packets": 95} for i in range(16)}
            ablation_json = {
                "pure_benign": {"attempted": 300, "succeeded": 300},
                "cgnat_benign": {"attempted": 1600, "succeeded": 1600, "total_ips": 16, "per_ip": cgnat_per_ip},
                "bots": {"tx_packets": 1600, "blocked_packets": 1520, "verified_handshake_count": 16, "per_ip": bot_per_ip},
                "client_errors": 0,
            }

            class _FakeS7Proc:
                def wait(self, timeout=None):
                    return 0
                def poll(self):
                    return 0

            class _FakeS7Runner:
                SSH_OPTS = ()
                SSH_POPEN_OPTS = ()
                def run(self, argv, timeout=120):
                    joined = " ".join(map(str, argv))
                    if "ddos" in joined and "status" in joined:
                        return subprocess.CompletedProcess(argv, 0, "OK ml_ready=1 pop_ready_obs=140\n", "")
                    if "ddos" in joined and "sources" in joined:
                        return subprocess.CompletedProcess(argv, 0, "OK\n(none)\n", "")
                    if "verified_host" in joined:
                        return subprocess.CompletedProcess(argv, 0, json.dumps([{"key": [100, 64, 24, 100]}]), "")
                    return subprocess.CompletedProcess(argv, 0, "OK\n", "")
                def ssh(self, host, argv, timeout=120):
                    return subprocess.CompletedProcess(argv, 0, "OK\n", "")
                def popen(self, argv, stderr_path=None):
                    return _FakeS7Proc()
                def get(self, host, remote, local):
                    Path(local).write_text(json.dumps(ablation_json), encoding="utf-8")
                def sleep(self, sec):
                    pass

            clock_vals = iter([100.0, 100.0, 100.0, 100.0, 100.0, 340.0, 340.0])
            def _clock():
                return next(clock_vals, 340.0)

            handle = types.SimpleNamespace(is_lapis=True, log_path=tel_path)
            cfg = {
                "node1_ssh": "lab@10.0.0.101", "node1_if": "enp2s0",
                "remote_node1_dir": "/opt/node1", "vip_v4": "198.18.20.10",
                "pin_dir": "/sys/fs/bpf/lapis", "lapisctl_bin": "lapisctl",
                "ctl_socket": "/run/lapis/lapisd.sock",
            }
            proto = {"scenarios": {"S7.1": {"micro_readiness": {"observations": 128}}}}
            run = {
                "run_id": "S7.1-p04test", "scenario": "S7.1", "engine": "lapis-two-tier-loda",
                "seed": 1, "schedule": {"baseline_s": 10, "sustain_s": 300, "recovery_s": 10},
            }
            out = base_s7._exec_s7(proto, run, handle, cfg, _FakeS7Runner(), work_dir, monotonic=_clock)
            cls_eval = metrics.classification_levels(**out["extra_measurements"]["classification"])
            micro = cls_eval["micro_source"]
            self.assertEqual(micro["fpr"], 0.0)
            self.assertEqual(micro["block_fpr"], 0.0)
            self.assertEqual(micro["recall"], 1.0)
            self.assertAlmostEqual(micro["ever_probation_fpr"], 6 / 16)
            self.assertEqual(micro["benign_probation_epochs"], 18)
            self.assertEqual(micro["benign_block_epochs"], 0)
            self.assertEqual(micro["benign_source_epochs"], 16 * 300)
            self.assertAlmostEqual(micro["probation_source_epoch_fpr"], 18 / (16 * 300))
            self.assertEqual(micro["block_source_epoch_fpr"], 0.0)

    def test_stage3_p0_5_oob_probe_symmetric_ssh_keyscan_for_lapis_and_comparators(self):
        from experiments.benchmarks.campaign import live_exec, metrics

        class _OobRunner:
            def __init__(self):
                self.calls = []
                self.t = 10.0
            def run(self, argv, timeout=120):
                self.calls.append(list(argv))
                if argv[0] == "ssh-keyscan":
                    self.t += 0.020  # 20ms TCP OOB
                    return subprocess.CompletedProcess(argv, 0, "10.0.0.102 ssh-ed25519 AAAA\n", "")
                self.t += 0.001  # 1ms local lapisctl
                return subprocess.CompletedProcess(argv, 0, "OK state=running\n", "")
            def clock(self):
                return self.t

        cfg = {
            "mgmt_node2_ip": "10.0.0.102",
            "lapisctl_bin": "/opt/lapisctl",
            "ctl_socket": "/run/lapis/lapisd.sock",
        }
        r_lapis = _OobRunner()
        oob_lapis = live_exec.probe_oob_management(r_lapis, cfg, is_lapis=True, samples=3, monotonic=r_lapis.clock)
        self.assertEqual(oob_lapis["probe_method"], "ssh-keyscan")
        self.assertEqual(oob_lapis["timeouts"], 0)
        self.assertEqual(len(oob_lapis["samples_ms"]), 3)
        self.assertTrue(all(v >= 19.0 for v in oob_lapis["samples_ms"]))
        self.assertEqual(oob_lapis["lapisctl_timeouts"], 0)
        self.assertEqual(len(oob_lapis["lapisctl_samples_ms"]), 3)
        self.assertTrue(all(v <= 2.0 for v in oob_lapis["lapisctl_samples_ms"]))
        ks_calls = [c for c in r_lapis.calls if c[0] == "ssh-keyscan"]
        self.assertEqual(len(ks_calls), 3)
        summary_lapis = metrics.oob_latency(**oob_lapis)
        self.assertGreaterEqual(summary_lapis["p95_ms"], 19.0)
        self.assertLessEqual(summary_lapis["lapisctl"]["p95_ms"], 2.0)

        r_comp = _OobRunner()
        oob_comp = live_exec.probe_oob_management(r_comp, cfg, is_lapis=False, samples=3, monotonic=r_comp.clock)
        self.assertEqual(oob_comp["probe_method"], "ssh-keyscan")
        self.assertNotIn("lapisctl_samples_ms", oob_comp)
        self.assertTrue(all(c[0] == "ssh-keyscan" for c in r_comp.calls))

    def test_stage3_p0_6_host_mode_uses_snmp_ipindelivers_reasmfails_or_unobservable(self):
        from experiments.benchmarks.campaign import live_exec, metrics

        n1_b = {"tx_packets": 0, "tx_bytes": 0, "tx_dropped": 0, "qdisc_dropped": 0}
        n1_a = {"tx_packets": 10000, "tx_bytes": 640000, "tx_dropped": 0, "qdisc_dropped": 0}
        n3_empty = {"nic": {}}
        # 1. Observable SNMP IpInDelivers + ReasmFails
        pkt_obs, _ = live_exec.build_packet_reconciliation(
            n1_b, n1_a,
            {"outside": {"rx_packets": 0, "rx_bytes": 0, "rx_dropped": 0}, "nic_stats": {},
             "ip_snmp": {"InDelivers": 100, "ReasmFails": 5}},
            {"outside": {"rx_packets": 10000, "rx_bytes": 640000, "rx_dropped": 0}, "nic_stats": {},
             "ip_snmp": {"InDelivers": 8000, "ReasmFails": 105}},
            n3_empty, n3_empty, seconds=5.0, topology="host", is_lapis=False,
            baseline_diag={"engine": "nftables", "nft": {"drop_packets": 2000}},
        )
        self.assertEqual(pkt_obs["forwarded"], 7900)
        self.assertNotIn("rfc_kernel_drops", pkt_obs)
        self.assertEqual(pkt_obs["counter_provenance"]["node2_ip_reasm_fails"], 100)
        self.assertEqual(pkt_obs["counter_provenance"]["forwarded_source"], "node2.snmp.IpInDelivers")
        rec_obs = metrics.packet_reconciliation(**pkt_obs)
        self.assertTrue(rec_obs["forwarded_observable"])
        self.assertEqual(rec_obs["dut_overload_loss"], 100)
        self.assertNotIn("rfc_kernel_drops", rec_obs)
        self.assertEqual(rec_obs["dut_overload_loss_excl_l2"], 100)

        # 2. Contaminated host-wide SNMP (> rx + tol) degrades cleanly to unobservable without raising
        pkt_contam, _ = live_exec.build_packet_reconciliation(
            n1_b, n1_a,
            {"outside": {"rx_packets": 0, "rx_bytes": 0, "rx_dropped": 0}, "nic_stats": {},
             "ip_snmp": {"InDelivers": 100, "ReasmFails": 0}},
            {"outside": {"rx_packets": 10000, "rx_bytes": 640000, "rx_dropped": 0}, "nic_stats": {},
             "ip_snmp": {"InDelivers": 15000, "ReasmFails": 0}},
            n3_empty, n3_empty, seconds=5.0, topology="host", is_lapis=False,
            baseline_diag={"engine": "none"},
        )
        self.assertIsNone(pkt_contam["forwarded"])
        self.assertIsNone(pkt_contam["dut_overload_loss"])
        self.assertEqual(pkt_contam["counter_provenance"]["forwarded_source"], "unobservable_host_snmp_exceeds_rx")
        rec_contam = metrics.packet_reconciliation(**pkt_contam)
        self.assertFalse(rec_contam["forwarded_observable"])
        self.assertIsNone(rec_contam["dut_overload_loss_excl_l2"])

    def test_stage4_p0_nftables_tuned_pre_defrag_notrack_syn_cap_and_fast_jumps(self):
        from experiments.benchmarks.comparators.nftables import render_nftables_tuned_ruleset

        dual = render_nftables_tuned_ruleset(
            "enp2s0", "enp3s0", "198.18.20.10", hook="forward",
            protected_ip6="2001:2:0:20::10", enforce=True,
        )
        pre_defrag = dual.split("chain pre_defrag {")[1].split("chain prerouting {")[0]
        prerouting = dual.split("chain prerouting {")[1].split("chain protect_tuned {")[0]
        protect = dual.split("chain protect_tuned {")[1]

        # 1. pre_defrag marks surviving fragments `notrack accept` (parity with untuned) + early exit
        self.assertIn('iifname != "enp2s0" accept', pre_defrag)
        self.assertIn("ip daddr 198.18.20.10 ip frag-off & 0x3fff != 0 notrack accept", pre_defrag)
        self.assertIn("ip6 daddr 2001:2:0:20::10 exthdr frag exists notrack accept", pre_defrag)

        # 2. SYNPROXY challenge rate cap (10000/s) + early iifname exit + per-family jumps
        self.assertIn('limit rate over 10000/second burst 10000 packets counter drop comment "drop_syn_cap"', dual)
        self.assertIn('limit rate over 10000/second burst 10000 packets counter drop comment "drop_syn_cap_v6"', dual)
        self.assertIn('iifname != "enp2s0" accept', prerouting)
        self.assertIn("ip daddr 198.18.20.10 jump raw_ip", prerouting)
        self.assertIn("ip6 daddr 2001:2:0:20::10 jump raw_ip6", prerouting)
        self.assertIn('iifname != "enp2s0" accept', protect)
        self.assertIn("ip daddr 198.18.20.10 jump protect_ip", protect)
        self.assertIn("ip6 daddr 2001:2:0:20::10 jump protect_ip6", protect)

        # 3. Observe mode (enforce=False) stays non-dropping & skips synproxy/syn_cap
        obs = render_nftables_tuned_ruleset(
            "enp2s0", "enp3s0", "198.18.20.10", hook="forward",
            protected_ip6="2001:2:0:20::10", enforce=False,
        )
        self.assertNotIn("counter drop ", obs)
        self.assertNotIn("synproxy", obs)
        self.assertNotIn("drop_syn_cap", obs)

    def test_stage4_p0_s8_3_target_class_tcp_fail_closed_warmup_filter_and_recovery(self):
        import json
        import struct
        from pathlib import Path
        from unittest.mock import patch
        from experiments.benchmarks.campaign import live_exec, manifest, orchestrator, scenarios
        from tests.unit.testbed_and_eval.test_campaign import _MockLiveRunner

        protocol = manifest.load_protocol()
        run = next(
            r for r in scenarios.build_plan(protocol, "core", groups=("S8",), allow_supervised_engines=False)
            if r["scenario"] == "S8.3" and r["engine"] == "lapis-two-tier-loda"
        )
        cfg = {
            **live_exec.load_testbed_config(),
            "node1_if": "enp2s0", "outside_if": "enp2s0", "inside_if": "enp3s0", "node3_if": "enp2s0",
            "node1_mac": "bc:24:11:81:19:8b", "node2_outside_mac": "bc:24:11:62:80:25",
            "node2_inside_mac": "bc:24:11:0d:a6:a6", "node3_mac": "bc:24:11:09:05:7e",
            "vip_v4": "198.18.20.10", "vip_v6": "2001:2:0:20::10",
            "benign_primary_v4": "198.18.10.10", "benign_primary_v6": "2001:2:0:10::10",
            "benign_ssh_user": "lab", "benign_ssh_key": Path("/tmp/dummy_key"),
            "lapis_bin": "/opt/lapis_run", "lapisctl_bin": "/opt/lapisctl",
            "bpf_obj": "/opt/lapis.bpf.o", "pin_dir": "/sys/fs/bpf/lapis",
            "ctl_socket": "/run/lapis/lapisd.sock",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Valid S8.3: target_class == "tcp", ml_warmup epochs (t < t_exec_start) excluded,
            # r1 uses --warmup-s 1 --recovery-s 0, and post-r2 recovery >= 20s runs before stop.
            runner = _MockLiveRunner()
            sleeps = []
            orig_sleep = runner.sleep

            def _rec_sleep(sec):
                sleeps.append(float(sec))
                return orig_sleep(sec)

            runner.sleep = _rec_sleep
            with patch.dict(os.environ, {"LAPIS_BENCHMARK_HISTORY_DIR": ""}):
                ev = live_exec.execute_live_run(
                    protocol, run, work_dir=root / "s83_ok", cfg=cfg,
                    runner=runner, monotonic=runner.clock,
                )
            an = orchestrator.analyze_run(protocol, run, ev)
            self.assertEqual(an["status"], "valid", an)
            self.assertEqual(ev["observations"]["macro_drift_target_class"], "tcp")
            self.assertEqual(an["metrics"]["macro_drift"]["target_class"], "tcp")
            self.assertGreater(an["metrics"]["macro_drift"]["eligible_adjacent_pairs"], 0)
            self.assertGreaterEqual(ev["observations"]["recovery_s"], 20)
            self.assertTrue(any(s >= 20.0 for s in sleeps), f"expected >=20s recovery sleep, got {sleeps}")
            # Warmup epochs t=1.0, 2.0 (< exec_start_monotonic_s) must be filtered out of macro_epoch
            self.assertEqual(len(ev["measurements"]["classification"]["macro_epoch"]["labels"]), 3)
            r1_cmds = [" ".join(c) for c in runner.calls if "low_and_slow_ramp" in " ".join(c)]
            self.assertEqual(len(r1_cmds), 1)
            self.assertIn("--warmup-s 1", r1_cmds[0])
            self.assertIn("--recovery-s 0", r1_cmds[0])

            # 2. Detector-frozen normalizer (initialized=1, eval_delta>0, normalizer_delta=0,
            #    idle_or_saturated_polls>0) MUST succeed and report normalizer_frozen_by_detector=True.
            runner_frozen = _MockLiveRunner()
            orig_run_f = runner_frozen.run
            frozen_polls = {}

            def _frozen_macro_state(argv, timeout=120):
                if "bpftool" in argv and "macro_state" in " ".join(str(a) for a in argv):
                    kpos = argv.index("key")
                    cls_idx = int.from_bytes(bytes(int(x, 16) for x in argv[kpos + 1:kpos + 5]), "little") % 5
                    step = frozen_polls.get(cls_idx, 0)
                    frozen_polls[cls_idx] = step + 1
                    st = bytearray(live_exec.bpf_metrics.MACRO_CLS_STATE_SIZE)
                    struct.pack_into("<Ii", st, 0, 5, 100)  # frozen normalizer_count=5, mu=100
                    st[60] = 1                              # initialized=1 from ml_warmup
                    struct.pack_into("<I", st, 588, 10 + step)  # active evaluations (eval_delta > 0)
                    return runner_frozen._ok(argv, json.dumps({"value": [f"0x{b:02x}" for b in st]}))
                return orig_run_f(argv, timeout=timeout)

            runner_frozen.run = _frozen_macro_state
            with patch.dict(os.environ, {"LAPIS_BENCHMARK_HISTORY_DIR": ""}):
                ev_frozen = live_exec.execute_live_run(
                    protocol, run, work_dir=root / "s83_frozen", cfg=cfg,
                    runner=runner_frozen, monotonic=runner_frozen.clock,
                )
            an_frozen = orchestrator.analyze_run(protocol, run, ev_frozen)
            self.assertEqual(an_frozen["status"], "valid", an_frozen)
            self.assertEqual(an_frozen["metrics"]["macro_drift"]["eligible_adjacent_pairs"], 0)
            self.assertEqual(an_frozen["metrics"]["macro_drift"]["normalizer_delta"], 0)
            self.assertGreater(an_frozen["metrics"]["macro_drift"]["idle_or_saturated_polls"], 0)
            self.assertGreater(an_frozen["metrics"]["macro_drift"]["eval_delta"], 0)
            self.assertTrue(an_frozen["metrics"]["macro_drift"]["normalizer_frozen_by_detector"])
            self.assertTrue(ev_frozen["observations"]["normalizer_frozen_by_detector"])

            # 3. Vacuous target class (a: never initialized, or b: eval_delta == 0) MUST fail closed
            #    in both executor and scenarios.evaluate_measurements.
            for label, init_val, eval_step in (("never_init", 0, 1), ("zero_eval", 1, 0)):
                runner_vac = _MockLiveRunner()
                orig_run_v = runner_vac.run
                vac_polls = {}

                def _vac_macro_state(argv, timeout=120, _iv=init_val, _es=eval_step, _vp=vac_polls, _or=orig_run_v, _r=runner_vac):
                    if "bpftool" in argv and "macro_state" in " ".join(str(a) for a in argv):
                        kpos = argv.index("key")
                        cls_idx = int.from_bytes(bytes(int(x, 16) for x in argv[kpos + 1:kpos + 5]), "little") % 5
                        step = _vp.get(cls_idx, 0)
                        _vp[cls_idx] = step + 1
                        st = bytearray(live_exec.bpf_metrics.MACRO_CLS_STATE_SIZE)
                        struct.pack_into("<Ii", st, 0, 5, 100)
                        st[60] = _iv
                        struct.pack_into("<I", st, 588, 10 + step * _es)
                        return _r._ok(argv, json.dumps({"value": [f"0x{b:02x}" for b in st]}))
                    return _or(argv, timeout=timeout)

                runner_vac.run = _vac_macro_state
                with patch.dict(os.environ, {"LAPIS_BENCHMARK_HISTORY_DIR": ""}):
                    with self.assertRaisesRegex(RuntimeError, "vacuous"):
                        live_exec.execute_live_run(
                            protocol, run, work_dir=root / f"s83_vac_{label}", cfg=cfg,
                            runner=runner_vac, monotonic=runner_vac.clock,
                        )

            bad_uninit = json.loads(json.dumps(ev))
            for row in bad_uninit["measurements"]["macro_drift"]["samples"]:
                row["initialized"] = 0
            with self.assertRaisesRegex(ValueError, "vacuous"):
                scenarios.evaluate_measurements(protocol, run, bad_uninit)

            bad_noeval = json.loads(json.dumps(ev))
            for row in bad_noeval["measurements"]["macro_drift"]["samples"]:
                row["eval_count"] = 10
            with self.assertRaisesRegex(ValueError, "vacuous"):
                scenarios.evaluate_measurements(protocol, run, bad_noeval)

    def test_stage3_p1_s10_executed_schedule_provenance_and_cap_ssot(self):
        from experiments.benchmarks.campaign import manifest, orchestrator, scenarios

        proto = manifest.load_protocol()
        self.assertEqual(proto["scenarios"]["S10"]["chaos_attack_cap_s"], 30)
        run = {
            "run_id": "S10-test-exec-sched",
            "profile": "core",
            "scenario": "S10",
            "variant": "default",
            "engine": "lapis-two-tier-rule",
            "topology": "inline",
            "family": "dual_stack",
            "seed": 42,
            "block_id": "b1",
            "block_order": 0,
            "target_pps": None,
            "schedule": dict(proto["schedules"]["chaos"]),
        }
        exec_sched = {
            "baseline_s": 0, "sustain_s": 30, "recovery_s": 0, "overhead_s": 0,
            "pre_kill_s": 6.0, "probe_s": 32,
        }
        wf_nom = scenarios.workload_fingerprint(
            scenario="S10", variant="default", family="dual_stack", seed=42,
            target_pps=None, schedule=run["schedule"],
        )
        wf_exec = scenarios.workload_fingerprint(
            scenario="S10", variant="default", family="dual_stack", seed=42,
            target_pps=None, schedule=exec_sched,
        )
        self.assertNotEqual(wf_nom, wf_exec)

        archived = {
            "run_id": run["run_id"],
            "seed": run["seed"],
            "engine": run["engine"],
            "git_head": "a" * 40,
            "hardware_profile": "virtio_multi_queue",
            "preflight": {"ok": False},
            "ethtool_k": {},
            "executed_schedule": exec_sched,
            "workload_fingerprint": wf_exec,
        }
        res_exec = orchestrator.analyze_run(proto, run, archived)
        self.assertEqual(res_exec["executed_schedule"], exec_sched)
        self.assertEqual(res_exec["workload_fingerprint"], wf_exec)

        archived_nom = {k: v for k, v in archived.items() if k != "executed_schedule"}
        archived_nom["workload_fingerprint"] = wf_nom
        res_nom = orchestrator.analyze_run(proto, run, archived_nom)
        self.assertNotEqual(res_exec["acquisition_fingerprint"], res_nom["acquisition_fingerprint"])

    def test_stage3_p1_daemon_callbacks_hwm_semantics_and_resume_provenance(self):
        from experiments.benchmarks.campaign import manifest, metrics, orchestrator

        # Sticky cumulative HWM with one mid-session spike (100 -> 575 -> 575 -> 575)
        cb = metrics.daemon_callbacks([
            '{"cb_ns": 100}',
            '{"cb_ns": 100}',
            '{"cb_ns": 575}',
            '{"cb_ns": 575}',
        ])
        self.assertEqual(cb["cb_ns_semantics"], "cumulative_session_hwm")
        self.assertEqual(cb["hwm_final_cb_ns"], 575)
        self.assertEqual(cb["max_cb_ns"], 575)
        self.assertEqual(cb["hwm_jump_count"], 1)
        self.assertEqual(cb["mean_hwm_cb_ns"], cb["mean_cb_ns"])
        self.assertEqual(cb["samples"], 4)

        empty_cb = metrics.daemon_callbacks([])
        self.assertEqual(empty_cb["cb_ns_semantics"], "cumulative_session_hwm")
        self.assertIsNone(empty_cb["hwm_final_cb_ns"])
        self.assertEqual(empty_cb["hwm_jump_count"], 0)

        # Manifest written with production provenance keys must satisfy orchestrator.resume_result()
        proto = manifest.load_protocol()
        digest = orchestrator.protocol_digest(proto)
        git_head = "b" * 40
        run = {
            "run_id": "S10-resume-provenance-test",
            "profile": "core",
            "scenario": "S10",
            "variant": "default",
            "engine": "lapis-two-tier-rule",
            "topology": "inline",
            "family": "dual_stack",
            "seed": 42,
            "allow_supervised_engines": True,
            "block_id": "b1",
            "block_order": 0,
            "target_pps": None,
            "schedule": dict(proto["schedules"]["chaos"]),
        }
        provenance = {
            "run": run,
            "analyzer_git_head": git_head,
            "prng_seed": run["seed"],
            "allow_supervised_engines": run["allow_supervised_engines"],
            "protocol_sha256": digest,
        }
        recorded = {
            **provenance,
            "status": "valid",
            "git_head": git_head,
            "hardware_profile": "virtio_multi_queue",
            "analyzer_version": manifest.ANALYZER_VERSION,
            "metrics": {"callbacks": cb},
        }
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "run_manifest.json"
            manifest.write_json(target, recorded)
            resumed = orchestrator.resume_result(
                target, run, digest,
                hardware_profile="virtio_multi_queue",
                expected_git_head=git_head,
                expected_analyzer_version=manifest.ANALYZER_VERSION,
            )
            self.assertIsNotNone(resumed)
            self.assertEqual(resumed["protocol_sha256"], digest)
            self.assertEqual(resumed["analyzer_git_head"], git_head)
            self.assertEqual(resumed["prng_seed"], 42)
            self.assertTrue(resumed["allow_supervised_engines"])

    def test_prompt3c_segmented_hwm_acl_snapshot_and_ev_window_audit(self):
        from experiments.benchmarks.campaign import metrics
        from experiments.benchmarks.campaign.executors.runtime import (
            _summarize_lapis_telemetry,
            parse_acl_policy_snapshot,
        )
        from experiments.benchmarks.campaign.executors.s10.s10_chaos_recovery import (
            _compute_post_adopt_window_timing,
        )

        # 1. Segmented HWM across restart (instance_id change even without drop, plus value drop)
        cb_inst = metrics.daemon_callbacks([
            '{"cb_ns": 80000, "instance_id": "inst-a"}',
            '{"cb_ns": 99712, "instance_id": "inst-a"}',
            '{"cb_ns": 62825, "instance_id": "inst-b"}',
            '{"cb_ns": 97978, "instance_id": "inst-b"}',
        ])
        self.assertEqual(cb_inst["cb_ns_semantics"], "per_instance_hwm_segmented")
        self.assertEqual(cb_inst["hwm_reset_count"], 1)
        self.assertEqual(cb_inst["hwm_segments_max_cb_ns"], [99712, 97978])
        self.assertEqual(cb_inst["hwm_segments_final_cb_ns"], [99712, 97978])
        self.assertEqual(cb_inst["hwm_segments_counts"], [2, 2])
        self.assertEqual(cb_inst["hwm_jump_count"], 2)
        self.assertIsNone(cb_inst["mean_hwm_cb_ns"])
        self.assertIsNone(cb_inst["mean_cb_ns"])
        self.assertEqual(cb_inst["max_cb_ns"], 99712)
        self.assertEqual(cb_inst["hwm_final_cb_ns"], 97978)

        cb_inst_no_drop = metrics.daemon_callbacks([
            '{"cb_ns": 50000, "instance_id": "inst-a"}',
            '{"cb_ns": 50000, "instance_id": "inst-b"}',
        ])
        self.assertEqual(cb_inst_no_drop["cb_ns_semantics"], "per_instance_hwm_segmented")
        self.assertEqual(cb_inst_no_drop["hwm_reset_count"], 1)

        cb_drop_only = metrics.daemon_callbacks([
            '{"cb_ns": 90000}',
            '{"cb_ns": 60000}',
            '{"cb_ns": 70000}',
        ])
        self.assertEqual(cb_drop_only["cb_ns_semantics"], "per_instance_hwm_segmented")
        self.assertEqual(cb_drop_only["hwm_reset_count"], 1)
        self.assertEqual(cb_drop_only["hwm_jump_count"], 1)

        # 2. Canonical ACL policy snapshot uses "attaches", strips volatile fields, catches swaps
        pol_a = 'OK {"version":1,"boot_id":"b1","saved_wall_ns":1,"acls":[{"acl_id":1,"def_act":"permit-inspect","frag_miss_act":"permit-inspect","rules":[{"seq":10,"action":"drop","src":"198.19.99.0/24","ttl_rem_ns":999}]}],"attaches":[{"dir":"ingress","acls":[1]}]}\n'
        pol_b = 'OK {"version":1,"boot_id":"b2","saved_wall_ns":2,"acls":[{"acl_id":1,"def_act":"permit-inspect","frag_miss_act":"permit-inspect","rules":[{"seq":10,"action":"drop","src":"198.19.99.0/24","ttl_rem_ns":111}]}],"attaches":[{"dir":"ingress","acls":[1]}]}\n'
        pol_swap = 'OK {"version":1,"acls":[{"acl_id":1,"def_act":"permit-inspect","rules":[{"seq":10,"action":"drop","src":"198.19.98.0/24"}]}],"attaches":[{"dir":"ingress","acls":[1]}]}\n'
        sa = parse_acl_policy_snapshot(pol_a)
        sb = parse_acl_policy_snapshot(pol_b)
        ss = parse_acl_policy_snapshot(pol_swap)
        self.assertEqual(sa, sb)
        self.assertEqual(sa["rule_count"], 1)
        self.assertEqual(len(sa["attaches"]), 1)
        self.assertNotEqual(sa["rules"], ss["rules"])

        # 3. _summarize_lapis_telemetry does not read absent EV_WINDOW pop_ready_obs
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp) / "lapis_telemetry.jsonl"
            apath = Path(tmp) / "lapis_audit.jsonl"
            tpath.write_text(
                "\n".join([
                    '{"ev":"window","t":10.5,"valid":1,"ml_ready":0,"override_triggered":1,"mode":2,"instance_id":"i1","pop_ready_obs":999}',
                    '{"ev":"window","t":14.8,"valid":1,"ml_ready":0,"override_triggered":0,"mode":0,"instance_id":"i2"}',
                ]) + "\n",
                encoding="utf-8",
            )
            apath.write_text(
                "\n".join([
                    '{"t":1.0,"action":"start","result":"accepted","instance_id":"i1"}',
                    '{"t":11.5,"action":"discard","result":"accepted","instance_id":"i1"}',
                    '{"t":12.9,"action":"start","result":"accepted","instance_id":"i2"}',
                ]) + "\n",
                encoding="utf-8",
            )
            summ = _summarize_lapis_telemetry(tpath)
            self.assertEqual(summ["max_pop_ready_obs"], 0)
            self.assertEqual(summ["ml_audit_source"], "inspect_snapshot")
            self.assertIn("pop_ready_obs", summ["ev_window_omits_fields"])

            wt = _compute_post_adopt_window_timing(tpath, apath, None)
            self.assertAlmostEqual(wt["audit_discard_to_start_s"], 1.4, places=3)
            self.assertAlmostEqual(wt["first_post_adopt_window_s"], 1.9, places=3)
            self.assertAlmostEqual(wt["discard_to_first_window_s"], 3.3, places=3)

    def test_prompt3c_r2_target_saturation_node_elapsed_and_acl_probe(self):
        from experiments.benchmarks.campaign.executors.runtime import target_saturation
        from experiments.benchmarks.campaign.executors.s10.s10_chaos_recovery import (
            _acl_rule_hits,
            _send_s10_acl_probe,
        )

        # node2_seconds differs from elapsed; dut_max_core_pct and active_dut_max_core_pct must use node2_seconds
        n2_b = {"proc_stat": "cpu 0 0 0 1000 0 0 0 0\ncpu0 0 0 0 1000 0 0 0 0\n"}
        n2_a = {"proc_stat": "cpu 100 0 0 3900 0 0 0 0\ncpu0 100 0 0 3900 0 0 0 0\n"}
        sat = target_saturation(
            n2_b, n2_a, n2_b, n2_a,
            topology="inline", seconds=20.0, node2_seconds=40.0, node3_seconds=40.0, active_s=20.0,
        )
        # cpu0 delta=3000 jiffies, idle=2900, expected=40*100=4000 -> wall_busy=100*(1-2900/4000)=27.5%
        self.assertAlmostEqual(sat["dut_max_core_pct"], 27.5, places=3)
        # active_dut_max_core_pct scales by n2_sec/active_s = 40/20 = 2.0 -> 55.0%
        self.assertAlmostEqual(sat["active_dut_max_core_pct"], 55.0, places=3)

        # _acl_rule_hits isolates acl_id=1 seq=10 only
        stats_txt = (
            "OK slot=0 rules=2 total=2 offset=0 limit=256 counter_epoch=1\n"
            "rule=0 acl_id=1 seq=10 dir=ingress stage=pre if=2 act=2 pkts=5 bytes=300 rl_drops=0 last_ns=1\n"
            "rule=1 acl_id=1 seq=20 dir=ingress stage=pre if=2 act=2 pkts=99 bytes=990 rl_drops=0 last_ns=1\n"
        )
        self.assertEqual(_acl_rule_hits(stats_txt, acl_id=1, seq=10), 5)

        # _send_s10_acl_probe fails closed on wrong/empty stdout
        class _BadRunner:
            def ssh(self, host, cmd, timeout=15):
                return type("R", (), {"returncode": 0, "stdout": "OK\n", "stderr": ""})()

        with self.assertRaises(RuntimeError):
            _send_s10_acl_probe(
                _BadRunner(),
                {"node1_ssh": "h", "node1_if": "eth0", "node2_outside_mac": "00:11:22:33:44:55", "vip_v4": "198.18.10.10"},
                count=2,
            )


if __name__ == "__main__":
    unittest.main()
