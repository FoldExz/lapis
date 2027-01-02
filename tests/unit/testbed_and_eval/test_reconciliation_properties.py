"""Randomised invariants for packet reconciliation (audit F24).

`_MockLiveRunner` feeds constant, linear counters, so metric arithmetic bugs cannot show up there.
These tests drive `build_packet_reconciliation` + `metrics.packet_reconciliation` with seeded random
counters and assert invariants that must hold for every engine/topology.
"""
from pathlib import Path
import random
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from experiments.benchmarks.campaign import live_exec, metrics as m  # noqa: E402

_COMMON_DIR = str(Path(__file__).resolve().parents[3] / "experiments" / "testbed" / "common")
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
import bpf_metrics  # noqa: E402


def _snapshots(rng, *, tx, rx_frac, fwd_frac, nic_drop, tx_drop):
    rx = int(tx * rx_frac)
    fwd = int(rx * fwd_frac)
    n1_b = {"tx_packets": 7, "tx_bytes": 7 * 64, "tx_dropped": 0, "qdisc_dropped": 0}
    n1_a = {"tx_packets": 7 + tx, "tx_bytes": (7 + tx) * 64, "tx_dropped": tx_drop, "qdisc_dropped": 0}
    n2_b = {"outside": {"rx_packets": 3, "rx_bytes": 192, "rx_dropped": 0},
            "inside": {"tx_packets": 0, "tx_bytes": 0}, "nic_stats": {}}
    n2_a = {"outside": {"rx_packets": 3 + rx, "rx_bytes": (3 + rx) * 64, "rx_dropped": nic_drop},
            "inside": {"tx_packets": fwd, "tx_bytes": fwd * 64}, "nic_stats": {}}
    n3_b = {"nic": {"rx_packets": 0, "rx_bytes": 0}}
    n3_a = {"nic": {"rx_packets": fwd, "rx_bytes": fwd * 64}}
    return n1_b, n1_a, n2_b, n2_a, n3_b, n3_a, rx, fwd


class ReconciliationProperties(unittest.TestCase):
    def test_random_counters_keep_invariants(self):
        rng = random.Random(20261220)
        for _ in range(300):
            tx = rng.randint(1_000, 5_000_000)
            args = _snapshots(rng, tx=tx, rx_frac=rng.uniform(0.2, 1.0), fwd_frac=rng.uniform(0.0, 1.0),
                              nic_drop=rng.randint(0, 50), tx_drop=rng.randint(0, 20))
            *snaps, rx, fwd = args
            diag = {"engine": "none"}
            pkt, gen = live_exec.build_packet_reconciliation(
                *snaps, seconds=rng.uniform(1, 60), topology="inline", is_lapis=False, baseline_diag=diag)
            out = m.packet_reconciliation(**pkt)
            self.assertEqual(out["packets"]["offered"], tx)
            self.assertGreaterEqual(out["dut_overload_loss"], 0)
            self.assertGreaterEqual(out["pre_dut_unattributed"], 0)
            # pre-DUT loss is offered-rx; attribution can never exceed what was actually lost + counted drops
            self.assertLessEqual(out["pre_dut_unattributed"], max(0, tx - rx))
            # the DUT stage accounts for every received frame exactly
            self.assertEqual(out["dut_difference"], rx - fwd - 0 - 0)
            self.assertGreater(gen["tx_attempted"], 0)

    def test_unattributed_loss_is_detectable(self):
        # 10% of the frames vanish before the DUT with NO NIC counter explaining it (audit F4').
        snaps = _snapshots(random.Random(1), tx=100_000, rx_frac=0.9, fwd_frac=1.0, nic_drop=0, tx_drop=0)
        pkt, _ = live_exec.build_packet_reconciliation(
            *snaps[:6], seconds=10.0, topology="inline", is_lapis=False, baseline_diag={"engine": "none"})
        out = m.packet_reconciliation(**pkt)
        self.assertEqual(out["pre_dut_unattributed"], 10_000)
        self.assertEqual(out["offered_residual"], 0)  # the tautological check stays blind...
        # ...and an independent counter that explains the loss makes the unattributed part vanish.
        snaps2 = _snapshots(random.Random(1), tx=100_000, rx_frac=0.9, fwd_frac=1.0, nic_drop=10_000, tx_drop=0)
        pkt2, _ = live_exec.build_packet_reconciliation(
            *snaps2[:6], seconds=10.0, topology="inline", is_lapis=False, baseline_diag={"engine": "none"})
        self.assertEqual(m.packet_reconciliation(**pkt2)["pre_dut_unattributed"], 0)

    def test_lapis_verdict_stats_and_strict_directional_dump(self):
        rng = random.Random(20261221)
        for _ in range(150):
            tx = rng.randint(5_000, 1_000_000)
            rx = int(tx * rng.uniform(0.7, 1.0))
            drop = int(rx * rng.uniform(0.0, 0.8))
            dtx = int((rx - drop) * rng.uniform(0.0, 0.2))
            passed = rx - drop - dtx
            fwd = int(passed * rng.uniform(0.5, 1.0))
            n1_b = {"tx_packets": 100, "tx_bytes": 6400, "tx_dropped": 0, "qdisc_dropped": 0}
            n1_a = {"tx_packets": 100 + tx, "tx_bytes": (100 + tx) * 64, "tx_dropped": 0, "qdisc_dropped": 0}
            v_before = {
                "total": {"rx": 10, "aborted": 0, "drop": 2, "pass": 8, "tx": 0, "redirect": 0},
                "outside": {"rx": 10, "aborted": 0, "drop": 2, "pass": 8, "tx": 0, "redirect": 0},
                "inside": {"rx": 0, "aborted": 0, "drop": 0, "pass": 0, "tx": 0, "redirect": 0},
            }
            v_after = {
                "total": {"rx": 10 + rx, "aborted": 0, "drop": 2 + drop, "pass": 8 + passed, "tx": dtx, "redirect": 0},
                "outside": {"rx": 10 + rx, "aborted": 0, "drop": 2 + drop, "pass": 8 + passed, "tx": dtx, "redirect": 0},
                "inside": {"rx": fwd, "aborted": 0, "drop": 0, "pass": fwd, "tx": 0, "redirect": 0},
            }
            n2_b = {"outside": {"rx_packets": 0, "rx_bytes": 0, "rx_dropped": 0},
                    "inside": {"tx_packets": 0, "tx_bytes": 0}, "nic_stats": {}, "verdict": v_before}
            n2_a = {"outside": {"rx_packets": passed, "rx_bytes": passed * 64, "rx_dropped": 0},
                    "inside": {"tx_packets": fwd, "tx_bytes": fwd * 64}, "nic_stats": {}, "verdict": v_after}
            n3_b = {"nic": {"rx_packets": 0, "rx_bytes": 0}}
            n3_a = {"nic": {"rx_packets": fwd, "rx_bytes": fwd * 64}}
            pkt, _ = live_exec.build_packet_reconciliation(
                n1_b, n1_a, n2_b, n2_a, n3_b, n3_a, seconds=10.0, topology="inline", is_lapis=True,
            )
            out = m.packet_reconciliation(**pkt)
            self.assertEqual(out["counter_provenance"]["rx_source"], "node2.verdict.outside")
            self.assertEqual(out["packets"]["rx"], rx)
            self.assertEqual(out["dut_dropped_explicit"], drop)
            self.assertEqual(out["dut_tx"], dtx)
            self.assertEqual(out["dut_overload_loss"], rx - fwd - drop - dtx)
            self.assertEqual(out["dut_difference"], rx - fwd - drop - dtx)

        # Audit F20 / B18: strict=True with topology="inline" rejects dumps missing outside/inside slots
        total_only = [{"formatted": {"key": k, "values": [{"value": 10}]}} for k in range(5)]
        with self.assertRaisesRegex(ValueError, "incomplete for outside"):
            bpf_metrics.parse_verdict_dump_directional(total_only, strict=True, topology="inline")
        total_and_outside = total_only + [{"formatted": {"key": 8 + k, "values": [{"value": 10}]}} for k in range(5)]
        self.assertEqual(
            bpf_metrics.parse_verdict_dump_directional(total_and_outside, strict=True, topology="host")["outside"]["rx"],
            50,
        )
        with self.assertRaisesRegex(ValueError, "incomplete for inside"):
            bpf_metrics.parse_verdict_dump_directional(total_and_outside, strict=True, topology="inline")
        full_inline = total_and_outside + [{"formatted": {"key": 16 + k, "values": [{"value": 5}]}} for k in range(5)]
        parsed = bpf_metrics.parse_verdict_dump_directional(full_inline, strict=True, topology="inline")
        self.assertEqual((parsed["outside"]["rx"], parsed["inside"]["rx"]), (50, 25))

    def test_baselines_host_mode_and_l2_local_offered_invariants(self):
        rng = random.Random(20261222)
        for engine, diag_builder in (
            ("nftables", lambda d: {"engine": "nftables", "nft": {"drop_packets": d}}),
            ("suricata", lambda d: {"engine": "suricata", "suricata_stats": {"ips.dropped": d}}),
            ("xdpfw", lambda d: {"engine": "xdpfw", "xdpfw_stats": {"dropped": d}}),
            ("xdp-filter", lambda d: {"engine": "xdp-filter", "xdp_filter_stats": {"xdp_drop": d}}),
        ):
            for topology in ("inline", "host"):
                for _ in range(40):
                    tx = rng.randint(5_000, 500_000)
                    rx = int(tx * rng.uniform(0.8, 1.0))
                    drop = int(rx * rng.uniform(0.0, 0.7))
                    rx_drop = rng.randint(0, max(0, rx - drop)) if topology == "host" else 0
                    fwd = max(0, rx - drop - rx_drop) if topology == "host" else int((rx - drop) * rng.uniform(0.5, 1.0))
                    n1_b = {"tx_packets": 0, "tx_bytes": 0, "tx_dropped": 0, "qdisc_dropped": 0}
                    n1_a = {"tx_packets": tx, "tx_bytes": tx * 64, "tx_dropped": 0, "qdisc_dropped": 0}
                    n2_b = {"outside": {"rx_packets": 0, "rx_bytes": 0, "rx_dropped": 0},
                            "inside": {"tx_packets": 0, "tx_bytes": 0}, "nic_stats": {},
                            **({"ip_snmp": {"InDelivers": 0, "ReasmFails": 0}} if topology == "host" else {})}
                    n2_a = {"outside": {"rx_packets": rx, "rx_bytes": rx * 64, "rx_dropped": rx_drop},
                            "inside": {"tx_packets": fwd if topology == "inline" else 0,
                                       "tx_bytes": (fwd if topology == "inline" else 0) * 64},
                            "nic_stats": {"rx_packets": rx} if engine in {"xdpfw", "xdp-filter"} else {},
                            **({"ip_snmp": {"InDelivers": fwd, "ReasmFails": 0}} if topology == "host" else {})}
                    n3_b = {"nic": {"rx_packets": 0, "rx_bytes": 0}}
                    n3_a = {"nic": {"rx_packets": fwd if topology == "inline" else 0, "rx_bytes": fwd * 64}}
                    pkt, _ = live_exec.build_packet_reconciliation(
                        n1_b, n1_a, n2_b, n2_a, n3_b, n3_a, seconds=5.0,
                        topology=topology, is_lapis=False, baseline_diag=diag_builder(drop),
                    )
                    l2_arp = rng.randint(0, rx)
                    pkt["l2_local_offered"] = l2_arp
                    out = m.packet_reconciliation(**pkt)
                    self.assertEqual(out["dut_dropped_explicit"], drop)
                    self.assertGreaterEqual(out["dut_overload_loss_excl_l2"], 0)
                    self.assertLessEqual(out["l2_local_terminated"], out["dut_overload_loss"])
                    self.assertEqual(
                        out["dut_overload_loss_excl_l2"] + out["l2_local_terminated"],
                        out["dut_overload_loss"],
                    )
                    if topology == "host":
                        self.assertIsNone(out["target_rx"])
                        self.assertTrue(out["forwarded_observable"])
                        self.assertEqual(out["dut_overload_loss"], rx_drop)
                        # Without SNMP IpInDelivers, host mode must mark forwarded unobservable (never fabricate).
                        n2_b_nosnmp = {k: v for k, v in n2_b.items() if k != "ip_snmp"}
                        n2_a_nosnmp = {k: v for k, v in n2_a.items() if k != "ip_snmp"}
                        pkt_u, _ = live_exec.build_packet_reconciliation(
                            n1_b, n1_a, n2_b_nosnmp, n2_a_nosnmp, n3_b, n3_a, seconds=5.0,
                            topology="host", is_lapis=False, baseline_diag=diag_builder(drop),
                        )
                        pkt_u["l2_local_offered"] = l2_arp
                        out_u = m.packet_reconciliation(**pkt_u)
                        self.assertIsNone(out_u["packets"]["forwarded"])
                        self.assertIsNone(out_u["dut_overload_loss"])
                        self.assertIsNone(out_u["dut_overload_loss_excl_l2"])
                        self.assertFalse(out_u["forwarded_observable"])

        # Inconsistent drops > rx must raise ValueError
        with self.assertRaisesRegex(ValueError, "exceeds rx"):
            m.packet_reconciliation(offered=100, rx=100, forwarded=0, dut_dropped=101, nic_delta=0, seconds=1.0)


if __name__ == "__main__":
    unittest.main()
