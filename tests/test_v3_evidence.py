import json
import tempfile
import unittest
from pathlib import Path

from eval_suite import v3_campaign_evidence as campaign
from eval_suite import v3_shadow_evidence as evidence

NS = evidence.NS
BANK = "a" * 64


def write_lines(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))


def events(model=0, observer=True, shadow=True, format5=False):
    yield dict(ev="start", abi=12, enforce=1, xdp=["native", "native"],
               configured_models=[model] * 5, configured_generation=1, v3_observe=observer, v3_shadow=shadow)
    for epoch in range(4):
        for cls in range(5):
            interval = dict(abi=12, start_ns=epoch * NS, end_ns=(epoch + 1) * NS, epoch=epoch, cls=cls)
            mode = 2 if epoch == 1 else 0
            fmt, score = (5, 701 if epoch == 1 else 0) if format5 else (1, 0)
            yield dict(interval, ev="window", mode=mode, enforce=1, valid=1, window_gen_id=1,
                       event_drops=0, model_sel=0 if format5 else model, enc=[0] * 14 + [fmt, score])
            if observer:
                capture = dict(interval, ev="v3_capture", schema=5, quality=0, capture_drops=0,
                               effective_mode=mode, generation=1, scored=False)
                if shadow and cls == 0:
                    capture.update(role="arp-gateway", feature_schema=2, model_hash=BANK, mode_source="lapis-r",
                                   rule_mode=mode)
                    if epoch == 2:
                        capture["abstain_reason"] = "insufficient_samples"
                    else:
                        capture.update(scored=True, q14=[0] * 14, margin_q10=20, shadow_mode=mode, valid_mask=16127)
                yield capture


class ShadowEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "events.jsonl"

    def test_abstention_and_delay(self):
        write_lines(self.path, events())
        report = evidence.summarize(self.path, "lapis-v3-shadow", 0, 4, BANK,
                                    [dict(start_ns=NS, end_ns=3 * NS, label=1)])
        self.assertEqual(report["score_coverage"], 0.75)
        self.assertEqual(report["detection"]["v3-shadow"]["positive_abstentions"], 1)
        self.assertEqual(report["detection"]["v3-shadow"]["fnr"], 0.5)
        self.assertEqual(report["detection"]["v3-shadow"]["positive_intervals"][0]["delay_s"], 1)

    def test_capture_gap_and_missing_identity(self):
        rows = list(events())
        write_lines(self.path, rows[:-1])
        with self.assertRaisesRegex(ValueError, "observer epochs"):
            evidence.summarize(self.path, "lapis-v3-shadow", 0, 4, BANK)
        with self.assertRaisesRegex(ValueError, "verified bank"):
            evidence.summarize(self.path, "lapis-v3-shadow", 0, 4)
        rows[2]["model_hash"] = "b" * 64
        write_lines(self.path, rows)
        with self.assertRaisesRegex(ValueError, "bank identity"):
            evidence.summarize(self.path, "lapis-v3-shadow", NS // 2, 2, BANK)

    def test_e13_shadow_and_enforcement(self):
        for format5, mode in ((True, "e13-format5-shadow"), (False, "model-enforcement")):
            write_lines(self.path, events(model=1, observer=False, shadow=False, format5=format5))
            self.assertEqual(evidence.summarize(self.path, "lapis-dt", 0, 4)["model"]["decision_mode"], mode)
        with self.assertRaisesRegex(ValueError, "configuration"):
            evidence.summarize(self.path, "lapis-mlp", 0, 4)

    def test_actual_verdict_totals_keep_the_attach_scope(self):
        counters = {action: 0 for action in evidence.XDP_ACTIONS}
        observed = dict(counters, **{"pass": 4, "drop": 1})
        counts = {f"d_{key}": value for key, value in observed.items()}
        first = {"ev": "verdict", "epoch": 1, "rx": 5, **observed, **counts}
        terminal = dict(first, epoch=0, **dict.fromkeys(counts, 0))
        self.assertEqual(evidence.verdict_totals([first, terminal], [1])["totals"]["drop"], 1)
        with self.assertRaisesRegex(ValueError, "counter continuity"):
            evidence.verdict_totals([first, dict(terminal, d_drop=1)], [1])

    def test_wrong_pilot_hash_and_synthetic_provenance(self):
        bank = self.path.with_name("bank.json")
        bank.write_text("{}")
        pilot = dict(status="verified", model_hash=campaign.digest(bank), observer_schema=5,
                     role="arp-gateway", scored=1, provenance={"development": "testbed", "holdout": "testbed"})
        self.path.write_text(json.dumps(pilot))
        self.assertEqual(evidence.load_pilot_identity(bank, self.path), campaign.digest(bank))
        pilot["provenance"]["development"] = "synthetic"
        self.path.write_text(json.dumps(pilot))
        with self.assertRaisesRegex(ValueError, "parity evidence"):
            evidence.load_pilot_identity(bank, self.path)


class CampaignEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)

    def save(self, name, data):
        path = self.directory / name
        path.write_text(json.dumps(data))
        return path

    def spec(self, path):
        return {"path": path.name, "sha256": campaign.digest(path)}

    def test_measured_phases_and_pair_retry(self):
        config = self.spec(self.save("config.json", {"test": True}))
        parity = self.spec(self.save("parity.json", dict(status="verified", observer_schema=5, role="arp-gateway",
                                                         model_hash=config["sha256"], scored=1,
                                                         provenance={"development": "testbed", "holdout": "testbed"})))
        seeds = [12, 45, 64]
        order = campaign.schedule(seeds, 10)
        arms = {arm: {"mode": "lapis-r" if arm in evidence.ARMS else "baseline", "xdp": ["native", "native"],
                      "artifacts": {"config": config, "bpf_object": config, "daemon": config}}
                for arm in set(evidence.ARMS) | campaign.BASELINES}
        arms["lapis-v3-shadow"]["artifacts"].update(bank=config, pilot_parity=parity)
        plan = dict(seeds=seeds, order_seed=10, order=order, warmup_s=1, recovery_s=1, max_clock_bound_ns=100,
                    max_phase_overrun_ns=100, max_sample_ns=NS, max_arrival_gap_ns=NS,
                    max_service_gap_ns={"http": NS},
                    offered_relative_tolerance=0.05,
                    frozen={key: config for key in campaign.FROZEN}, arms=arms, services=["http"],
                    transaction_counts={str(seed): {phase: {"http": seconds}
                                                    for phase, seconds in zip(campaign.PHASES, (1, 600, 1))}
                                        for seed in seeds})
        plan_path = self.save("plan.json", plan)
        clock = self.spec(self.save("clock.json", dict(start_ns=0, end_ns=602 * NS, bound_ns=50)))
        tx_path = self.directory / "transactions.jsonl"
        transactions = [dict(id=str(s), service="http", scheduled_ns=s * NS, start_ns=s * NS, end_ns=s * NS + 100,
                             outcome="success", response_bytes=10, latency_ns=100) for s in range(602)]
        write_lines(tx_path, transactions)
        missed_path = self.directory / "missed.jsonl"
        write_lines(missed_path, [
            dict(row, outcome="missed", start_ns=None, response_bytes=0, latency_ns=0) if 90 <= i < 601 else row
            for i, row in enumerate(transactions)
        ])
        rule_path = self.directory / "events.jsonl"
        rules = [row for row in events(observer=False, shadow=False) if row["ev"] == "start"]
        prototype = [row for row in events(observer=False, shadow=False) if row["ev"] == "window" and row["epoch"] == 0]
        for i in range(1, 601):
            rules += [dict(row, start_ns=i * NS, end_ns=(i + 1) * NS, epoch=i) for row in prototype]
        write_lines(rule_path, rules)

        def attempt(arm, pps, tag, sustain_stop=601, tx=tx_path, loss=0):
            samples = self.directory / f"{tag}-samples.jsonl"
            write_lines(samples, [dict(start_ns=i * NS, end_ns=(i + 1) * NS, observations_lost=loss if i == 5 else 0,
                                       counter_resets=0,
                                       arrival={cls: dict(packets=pps, bytes=64 * pps) for cls in campaign.CLASSES},
                                       **dict.fromkeys(campaign.COUNTERS, 0), **dict.fromkeys(campaign.CPU, 25))
                                  for i in range(602)])
            raw = {"samples": self.spec(samples), "clock": clock, "transactions": self.spec(tx)}
            if arm == "lapis-r":
                raw["events"] = self.spec(rule_path)
            else:
                raw["engine_status"] = self.spec(self.save("status.json", dict(engine=arm, confirmed=True, mode="baseline")))
            return self.save(f"{tag}.json", dict(
                plan_sha256=campaign.digest(plan_path), seed=12, arm=arm, slot=order.index((12, arm)),
                frozen_sha256=dict.fromkeys(campaign.FROZEN, config["sha256"]),
                arm_sha256=dict.fromkeys(("config", "bpf_object", "daemon"), config["sha256"]),
                evidence=raw, warmup_start_ns=0, sustain_start_ns=NS,
                sustain_end_ns=sustain_stop * NS, recovery_end_ns=602 * NS,
            ))

        report = campaign.campaign(plan_path, [
            attempt("lapis-r", 100, "rule"), attempt("none", 80, "mismatch"),
            attempt("none", 100, "short", sustain_stop=600),
            attempt("none", 100, "truncated-probes", tx=missed_path),
            attempt("none", 100, "sample-loss", loss=1), attempt("none", 101, "retry"),
        ])
        self.assertEqual([run["status"] for run in report["attempts"]],
                         ["valid", "offered_load_mismatch", "invalid", "invalid", "invalid", "valid"])
        self.assertIn("shorter than 600", report["attempts"][2]["reason"])
        self.assertIn("service observation gap", report["attempts"][3]["reason"])
        self.assertIn("sample gap, phase overlap, loss or reset", report["attempts"][4]["reason"])
        paired = next(pair for pair in report["pairs"] if pair["seed"] == 12 and pair["arm"] == "none")
        self.assertEqual(paired["status"], "valid")
        self.assertEqual(paired["offered_relative_delta"]["offered_arp_packets"], 0.01)
        self.assertEqual(paired["arm_minus_reference"]["offered_arp_packets_s"], 1)
        self.assertFalse(report["complete"])

    def test_diagnostic_profile_duration_gate_preserves_600s_campaign_gate(self):
        config = self.spec(self.save("diag_cfg.json", {"diag": True}))
        order = campaign.schedule([7], 42, ["lapis-r"])
        arms = {"lapis-r": {"mode": "lapis-r", "xdp": ["native", "native"],
                            "effective": ["bpf_object", "daemon", "effective_config"],
                            "artifacts": {"effective_config": config, "bpf_object": config, "daemon": config}}}
        diag_plan = dict(
            schema=campaign.DIAGNOSTIC_SCHEMA, state="frozen", seeds=[7], order_seed=42,
            order=[list(item) for item in order],
            warmup_s=3, sustain_s=20, recovery_s=3,
            max_clock_bound_ns=20_000_000, max_phase_overrun_ns=100_000_000,
            max_sample_ns=1_100_000_000, max_arrival_gap_ns=2_000_000_000,
            max_cpu_alignment_ns=250_000_000,
            clock_contract={"max_gap_ns": 20 * NS, "drift_ppm": 1000},
            capture_scope={"interfaces": [{"ifname": "ens18", "ifindex": 2}, {"ifname": "ens20", "ifindex": 4}],
                           "gateway_ip": "192.168.10.2", "protected_ip": "192.168.20.3"},
            services=["http"], max_service_gap_ns={"http": 2 * NS},
            offered_relative_tolerance={cls: {"packets": 0.05, "bytes": 0.05} for cls in campaign.CLASSES},
            frozen={k: config for k in (*campaign.FROZEN, "arrival_profile")},
            arms=arms,
            transaction_counts={"7": {p: {"http": s} for p, s in zip(campaign.PHASES, (3, 20, 3))}},
        )
        self.assertEqual(campaign.plan_order(diag_plan), order)
        with self.assertRaisesRegex(ValueError, "10..120"):
            campaign.plan_order(dict(diag_plan, sustain_s=5))
        with self.assertRaisesRegex(ValueError, "10..120"):
            campaign.plan_order(dict(diag_plan, sustain_s=600))
        camp_plan = dict(diag_plan, schema=campaign.PLAN_SCHEMA, seeds=[1, 2, 3],
                         order=[list(item) for item in campaign.schedule([1, 2, 3], 42)],
                         arms={a: arms["lapis-r"] for a in set(evidence.ARMS) | campaign.BASELINES},
                         transaction_counts={str(seed): diag_plan["transaction_counts"]["7"] for seed in (1, 2, 3)})
        with self.assertRaisesRegex(ValueError, "600-second sustain"):
            campaign.plan_order(camp_plan)


class CaptureProvenanceTest(unittest.TestCase):
    def test_rejects_post_verdict_hook_and_wrong_interface(self):
        from eval_suite.v3_capture_evidence import native_hook

        program = {"id": 5054}
        link = {"ifname": "ens18", "ifindex": 2,
                "xdp": {"mode": 1, "prog": program, "attached": [{"mode": 1, "prog": program}]}}
        log = "listening on ens18, ingress XDP program ID 5054 func lapis_in, capture mode entry, capture size 2048 bytes"
        self.assertEqual(native_hook(link, log, "ens18", 2, "lapis_in")["program_id"], 5054)
        with self.assertRaisesRegex(ValueError, "native XDP entry"):
            native_hook(link, log.replace("entry", "exit"), "ens18", 2, "lapis_in")
        with self.assertRaisesRegex(ValueError, "native XDP entry"):
            native_hook(link, log, "ens18", 4, "lapis_in")

    def test_capture_loss_and_counter_reset(self):
        from eval_suite.v3_capture_evidence import capture, counter_report

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "ingress.log").write_text("1 packets captured\n1 packets dropped by perf ring\n")
            with self.assertRaisesRegex(ValueError, "capture loss"):
                capture(root, "ingress", {}, {}, 100, 200, "native-xdp-fentry")
        fields = ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes", "rx_dropped",
                  "rx_missed_errors", "rx_errors", "tx_dropped")
        a = dict(start_ns=0, end_ns=1, nic={"outside": dict.fromkeys(fields, 5),
                                           "inside": dict.fromkeys(fields, 10)}, softnet=[5, 0, 0])
        b = dict(start_ns=2, end_ns=3, nic={"outside": dict.fromkeys(fields, 20),
                                           "inside": dict.fromkeys(fields, 11)}, softnet=[6, 0, 0])
        self.assertEqual(counter_report([a, b], ("outside", "inside"))[0]["softnet"], [1, 0, 0])
        b["nic"]["inside"]["rx_packets"] = 2
        with self.assertRaisesRegex(ValueError, "inside/rx_packets: counter reset"):
            counter_report([a, b], ("outside", "inside"))

    def test_clock_ambiguity_changes_pair_validity(self):
        from eval_suite.v3_capture_evidence import clock_mapping, periodic_clock_mapping

        self.assertEqual(clock_mapping([[0, 100, 2]], [[10, 112, 12]])["offset_range_ns"], [98, 102])
        with self.assertRaisesRegex(ValueError, "out of order"):
            clock_mapping([[0, 100, 20]], [[10, 112, 12]])
        with self.assertRaisesRegex(ValueError, "gap or reversal"):
            periodic_clock_mapping([[[0, 100, 2]], [[10, 112, 12]]], 2, 10, 11, 1000)
        with self.assertRaisesRegex(ValueError, "clock step"):
            periodic_clock_mapping([[[0, 100, 2]], [[10, 120, 12]]], 2, 10, 12, 1000)
        self.assertGreater(campaign.relative_arrival((100, 3), (101, 3)), 0.05)
        self.assertIsNone(campaign.relative_arrival((100, 100), (101, 3)))

    def test_node2_local_egress_excluded_and_boundary_uncertainty_recorded(self):
        import struct
        from ipaddress import IPv4Address
        from eval_suite.v3_capture_evidence import packet_totals

        def icmp(source):
            eth = bytes.fromhex("0011223344551022334455660800")
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 0, 0, 64, 1, 0,
                             IPv4Address(source).packed, IPv4Address("192.168.20.3").packed)
            return eth + ip + bytes.fromhex("0800000000000000")

        def pcap(path, rows):
            with path.open("wb") as stream:
                stream.write(struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 262144, 1))
                for stamp, frame in rows:
                    stream.write(struct.pack("<IIII", 0, stamp, len(frame), len(frame)) + frame)

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            client, local = icmp("192.168.10.100"), icmp("192.168.20.2")
            pcap(root / "ingress.pcap", [(199, client)])
            pcap(root / "forwarded.pcap", [(205, client), (206, local)])
            validated = {"capture": {name: {"pcap": f"{name}.pcap"} for name in ("ingress", "forwarded")},
                         "clocks": {name: {"offset_ns": 0, "bound_ns": 2} for name in ("xdp", "wall")}}
            scope = dict(gateway_ip="192.168.10.2", protected_ip="192.168.20.3")
            report = packet_totals(root, validated, [100, 200, 300], scope,
                                   {int(IPv4Address("192.168.20.2"))}, campaign.CLASSES)
        self.assertEqual(report["totals"][0]["offered_icmp_packets"], 1)
        self.assertEqual(report["max_boundary_error"][1]["offered_icmp_packets"], 1)
        self.assertEqual(report["totals"][1]["forwarded_packets"], 1)
        self.assertEqual(report["excluded"]["forwarded_local_node2"], 1)

    def test_rejects_post_verdict_command_and_missing_counter_observations(self):
        from eval_suite.v3_capture_evidence import capture_command, option

        with self.assertRaisesRegex(ValueError, "ambiguous"):
            capture_command([], "ingress")
        argv = ["xdpdump", "-i", "ens18", "--rx-capture", "exit", "-p", "10", "--use-pcap", "-w", "ingress.pcap"]
        self.assertEqual(option(argv, "--rx-capture"), "exit")
        from eval_suite.v3_capture_evidence import counter_report

        with self.assertRaisesRegex(ValueError, "missing NIC"):
            counter_report([{"start_ns": 0, "end_ns": 1}], ("ens18", "ens20"))


class ArpGroundTruthTest(unittest.TestCase):
    def test_arp_protocol_type_is_separate_from_binding(self):
        from ml_lapis.v3.compare_capture_v3 import arp_category
        from ml_lapis.v3.shadow_arp import arp_semantics

        mac = b"abcdef"
        request = dict(arpop=1, src=10, dst=30, smac=mac, sha=mac)
        broadcast = b"\xff" * 6
        self.assertEqual(arp_semantics(request, broadcast), "request")
        self.assertEqual(arp_semantics(dict(request, src=0), broadcast), "probe")
        self.assertEqual(arp_semantics(dict(request, src=30), broadcast), "announcement")
        reply = dict(request, arpop=2, sha=b"abcdef")
        self.assertEqual(arp_semantics(reply, broadcast), "reply")
        self.assertEqual(arp_category(reply, False, (10, b"123456")), ("unmatched", None))
        self.assertEqual(arp_category(reply, False, (20, mac)), ("unknown", "arp_unbound_reply"))

    def test_positive_without_matching_arrival_is_excluded_and_abstention_is_a_miss(self):
        from ml_lapis.v3.shadow_arp import label_exclusion, stimulus_intervals

        self.assertEqual(label_exclusion({"stimulus_arrival_ns": None}, 1, True), "positive_arrival_unconfirmed")
        row = {"start_ns": 0, "end_ns": 2 * NS, "label": 1}
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / "stimulus.json"
            scope = {"ifindex": 2}
            manifest = dict(campaign="pilot", direction="reverse", scope=scope, ingress_sha256=BANK,
                            intervals=[dict(row, frames=[BANK])])
            path.write_text(json.dumps(manifest))
            session = dict(campaign="pilot", ingress={"sha256": BANK},
                           stimulus={"path": path.name, "sha256": campaign.digest(path)})
            with self.assertRaisesRegex(ValueError, "direction or scope"):
                stimulus_intervals(root, session, scope, [row])
            manifest["direction"] = "ingress"
            path.write_text(json.dumps(manifest))
            session["stimulus"]["sha256"] = campaign.digest(path)
            self.assertEqual(stimulus_intervals(root, session, scope, [row]), {(0, 2 * NS): {BANK}})
        windows = [(0, NS, None), (NS, 2 * NS, 2)]
        result = evidence.detection(windows, [dict(row, confirmed_epochs=[0], arrival_ns=NS // 4)], 0, 2 * NS)
        self.assertEqual(result["positive"], 1)
        self.assertEqual(result["fnr"], 1)
        result = evidence.detection(windows, [dict(row, confirmed_epochs=[0, NS], arrival_ns=NS // 4)], 0, 2 * NS)
        self.assertEqual(result["positive_intervals"][0]["delay_s"], 1.75)


class DiagnosticV2EndToEndTest(unittest.TestCase):
    @staticmethod
    def _write_nano_pcap(path: Path, frames):
        import struct
        with path.open("wb") as stream:
            stream.write(struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 262144, 1))
            for stamp_ns, frame in frames:
                sec, nsec = divmod(stamp_ns, NS)
                stream.write(struct.pack("<IIII", sec, nsec, len(frame), len(frame)) + frame)

    @staticmethod
    def _frames():
        import struct
        from ipaddress import IPv4Address

        smac = bytes.fromhex("bc241181198b")
        dmac = bytes.fromhex("bc2411628025")
        in_mac = bytes.fromhex("bc24110da6a6")
        srv_mac = bytes.fromhex("bc241109057e")
        cli = IPv4Address("192.168.10.100").packed
        gw = IPv4Address("192.168.10.2").packed
        loc = IPv4Address("192.168.20.2").packed
        srv = IPv4Address("192.168.20.3").packed

        arp_req = (b"\xff" * 6 + smac + b"\x08\x06"
                   + struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, smac, cli, b"\x00" * 6, gw)
                   + bytes(18))

        def ip_pkt(proto, src, dst, payload, sm=smac, dm=dmac):
            tot = 20 + len(payload)
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, tot, 1, 0, 64, proto, 0, src, dst)
            return dm + sm + b"\x08\x00" + ip + payload

        icmp_echo = ip_pkt(1, cli, srv, b"\x08\x00\x00\x00\x00\x01\x00\x01hello")
        icmp_local = ip_pkt(1, loc, srv, b"\x08\x00\x00\x00\x00\x02\x00\x01local", in_mac, srv_mac)
        tcp_syn = ip_pkt(6, cli, srv, struct.pack("!HHIIBBHHH", 12345, 8080, 1, 0, 0x50, 0x02, 65535, 0, 0))
        udp_echo = ip_pkt(17, cli, srv, struct.pack("!HHHH", 22222, 9000, 16, 0) + b"12345678")
        dns_q = ip_pkt(17, cli, srv, struct.pack("!HHHH", 33333, 53, 20, 0) + b"\x00" * 12)
        rev_icmp = ip_pkt(1, srv, cli, b"\x00\x00\x00\x00\x00\x01\x00\x01hello", srv_mac, in_mac)
        return dict(arp=arp_req, icmp=icmp_echo, local=icmp_local, tcp=tcp_syn, udp=udp_echo, dns=dns_q, rev=rev_icmp)

    def test_diagnostic_v2_normalizes_and_rejects_invalid_evidence(self):
        from eval_suite.v3_benign_v2_collector import normalize_run, write_diagnostic_plan_and_attempts

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            run_dir = root / "lapis-r-observer"
            run_dir.mkdir(parents=True)
            build_dir = root / "build"
            build_dir.mkdir()
            (build_dir / "lapis.bpf.o").write_bytes(b"bpf-obj")
            (build_dir / "lapis_run").write_bytes(b"daemon-bin")
            svc_cfg = root / "service-config.json"
            svc_cfg.write_text(json.dumps({"state": "frozen", "services": {}, "deployed": [], "probe_contract": {}}))

            # 2 warmup + 10 sustain + 2 recovery = 14 seconds -> 15 counter snapshots.
            phases = (2, 10, 2)
            total_s = sum(phases)
            t0 = 10 * NS
            points = [t0 + i * NS for i in range(total_s + 1)]
            bounds = [points[0], points[2], points[12], points[14]]
            counters = []
            for i, pt in enumerate(points):
                counters.append({
                    "start_ns": pt - 500, "end_ns": pt + 500,
                    "cpu": [100 + i * 10, 0, 10 + i, 500 + i * 100, 0, 0, 5 + i, 0],
                    "nic": {
                        "ens18": dict.fromkeys(("rx_packets", "tx_packets", "rx_bytes", "tx_bytes",
                                                "rx_dropped", "rx_missed_errors", "rx_errors", "tx_dropped"), i * 10),
                        "ens20": dict.fromkeys(("rx_packets", "tx_packets", "rx_bytes", "tx_bytes",
                                                "rx_dropped", "rx_missed_errors", "rx_errors", "tx_dropped"), i * 10),
                    },
                    "softnet": [10 + i * 5, 0, 0],
                })
            write_lines(run_dir / "node2-counters.jsonl", counters)
            (run_dir / "node3-cpu.jsonl").write_text(
                "".join(json.dumps([t0 + i * 100_000_000 - 1000, t0 + i * 100_000_000 + 1000,
                                    [50 + i, 0, 5, 400 + i * 20, 0, 0, 1, 0]]) + "\n"
                        for i in range(-5, total_s * 10 + 10))
            )

            pkts = self._frames()
            ingress_frames, reverse_frames, fwd_frames = [], [], []
            for s in range(total_s):
                base = t0 + s * NS + 300_000_000
                for off, cls_key in enumerate(("arp", "icmp", "tcp", "udp", "dns")):
                    ingress_frames.append((base + off * 1_000_000, pkts[cls_key]))
                    if cls_key != "arp":
                        fwd_frames.append((base + off * 1_000_000 + 200_000, pkts[cls_key]))
                fwd_frames.append((base + 10_000_000, pkts["local"]))
                reverse_frames.append((base + 500_000, pkts["rev"]))
            self._write_nano_pcap(run_dir / "ingress.pcap", ingress_frames)
            self._write_nano_pcap(run_dir / "reverse.pcap", reverse_frames)
            self._write_nano_pcap(run_dir / "forwarded.pcap", fwd_frames)

            (run_dir / "ingress.log").write_text(
                f"listening on ens18, ingress XDP program ID 500 func lapis_in, capture mode entry, capture size 262144 bytes\n"
                f"{len(ingress_frames)} packets captured\n0 packets dropped by perf ring\n"
            )
            (run_dir / "reverse.log").write_text(
                f"listening on ens20, ingress XDP program ID 500 func lapis_in, capture mode entry, capture size 262144 bytes\n"
                f"{len(reverse_frames)} packets captured\n0 packets dropped by perf ring\n"
            )
            (run_dir / "forwarded.log").write_text(
                f"listening on ens20, link-type EN10MB\n"
                f"{len(fwd_frames)} packets captured\n0 packets dropped by kernel\n"
            )
            cmds = [
                ["xdpdump", "-i", "ens18", "--rx-capture", "entry", "-p", "500", "--use-pcap", "-w", str(run_dir / "ingress.pcap")],
                ["xdpdump", "-i", "ens20", "--rx-capture", "entry", "-p", "500", "--use-pcap", "-w", str(run_dir / "reverse.pcap")],
                ["tcpdump", "-i", "ens20", "-Q", "out", "-w", str(run_dir / "forwarded.pcap")],
            ]
            write_lines(run_dir / "commands.jsonl", cmds)
            links = {
                "ens18": {"ifname": "ens18", "ifindex": 2, "address": "bc:24:11:62:80:25", "parentdev": "v2",
                          "xdp": {"mode": 1, "prog": {"id": 500}, "attached": [{"mode": 1, "prog": {"id": 500}}]}},
                "ens20": {"ifname": "ens20", "ifindex": 4, "address": "bc:24:11:0d:a6:a6", "parentdev": "v4",
                          "xdp": {"mode": 1, "prog": {"id": 500}, "attached": [{"mode": 1, "prog": {"id": 500}}]}},
            }
            (run_dir / "links-active.json").write_text(json.dumps(links))
            (run_dir / "links-end-active.json").write_text(json.dumps(links))
            addrs = [{"ifname": "ens20", "addr_info": [{"family": "inet", "local": "192.168.20.2"}]}]
            (run_dir / "node2-addresses-before.json").write_text(json.dumps(addrs))
            (run_dir / "node2-addresses-after.json").write_text(json.dumps(addrs))

            groups = {
                node: [[[t0 - 10_000_000, t0 - 9_999_000, t0 - 9_998_000]],
                       [[t0 + 6 * NS, t0 + 6 * NS + 1000, t0 + 6 * NS + 2000]],
                       [[t0 + 12 * NS, t0 + 12 * NS + 1000, t0 + 12 * NS + 2000]],
                       [[points[total_s] + 10_000_000, points[total_s] + 10_001_000, points[total_s] + 10_002_000]]]
                for node in ("node1", "node3", "wall")
            }
            meta = {
                "boundaries": bounds,
                "readiness_ns": {"ingress": t0 - 2 * NS, "reverse": t0 - 2 * NS, "forwarded": t0 - 2 * NS},
                "last_confirmed_live_ns": {"ingress": points[-1] + 2 * NS, "reverse": points[-1] + 2 * NS, "forwarded": points[-1] + 2 * NS},
                "completion_ns": {"ingress": points[-1] + 3 * NS, "reverse": points[-1] + 3 * NS, "forwarded": points[-1] + 3 * NS},
                "mapping_before": {"node1": groups["node1"][0], "node3": groups["node3"][0]},
                "mapping_after": {"node1": groups["node1"][-1], "node3": groups["node3"][-1]},
                "wall_brackets": [groups["wall"][0][0], groups["wall"][-1][0]],
                "clock_groups": groups,
                "statuses": {"ingress": 124, "reverse": 124, "forwarded": 124},
                "transaction_services": ["udp", "dns", "http", "icmp", "arp"],
                "phase_seconds": list(phases),
                "xdp_clock": "CLOCK_MONOTONIC (bpf_ktime_get_ns at ingress)",
                "xdp_pcap_minus_mono_ns": 0,
            }
            (run_dir / "collection.json").write_text(json.dumps(meta))
            txs = []
            for s in range(total_s):
                due = t0 + s * NS + 350_000_000
                for svc in ("udp", "dns", "http", "icmp", "arp"):
                    txs.append({"id": f"{svc}/{s}", "service": svc, "scheduled_ns": due,
                                "start_ns": due + 1000, "end_ns": due + 500_000,
                                "outcome": "success", "response_bytes": 64, "latency_ns": 499_000})
            write_lines(run_dir / "transactions-node1.jsonl", txs)

            ev_rows = [dict(ev="start", abi=12, enforce=1, xdp=["native", "native"],
                            configured_models=[0] * 5, configured_generation=1, v3_observe=True, v3_shadow=False)]
            for ep in range(total_s):
                s_ns, e_ns = points[ep], points[ep + 1]
                for cls in range(5):
                    iv = dict(abi=12, start_ns=s_ns, end_ns=e_ns, epoch=ep, cls=cls)
                    ev_rows.append(dict(iv, ev="window", mode=0, enforce=1, valid=1, window_gen_id=1,
                                        event_drops=0, model_sel=0, enc=[0] * 14 + [1, 0]))
                    ev_rows.append(dict(iv, ev="v3_capture", schema=5, quality=0, capture_drops=0,
                                        effective_mode=0, generation=1, scored=False))
            write_lines(run_dir / "events.jsonl", ev_rows)

            eff_cfg = {"arm": "lapis-r-observer"}
            (run_dir / "effective-config.json").write_text(json.dumps(eff_cfg))
            for stage in ("before", "after"):
                (run_dir / "effective" / stage).mkdir(parents=True, exist_ok=True)
                (run_dir / "effective" / stage / "effective_config.json").write_text(json.dumps(eff_cfg))
                (run_dir / "effective" / stage / "service_config.json").write_text(svc_cfg.read_text())

            norm = normalize_run(run_dir, build_dir, "lapis-r-observer", phases, svc_cfg, True)
            plan_path, attempt_paths = write_diagnostic_plan_and_attempts(root, [norm], build_dir, phases)
            report = campaign.campaign(plan_path, attempt_paths)
            self.assertTrue(report["complete"])
            self.assertEqual(report["attempts"][0]["status"], "valid")
            # Confirm Node 2 local traffic (14 packets across 14s) was excluded from forwarded_packets.
            self.assertEqual(report["attempts"][0]["raw_evidence"]["phase_packet_counts"]["excluded"]["forwarded_local_node2"], 14)

            # 1) Reject post-verdict hook (--rx-capture exit)
            bad_cmds = list(cmds)
            bad_cmds[0] = ["xdpdump", "-i", "ens18", "--rx-capture", "exit", "-p", "500", "--use-pcap", "-w", str(run_dir / "ingress.pcap")]
            write_lines(run_dir / "commands.jsonl", bad_cmds)
            att = json.loads(attempt_paths[0].read_text())
            att["capture"]["sha256"]["commands.jsonl"] = campaign.digest(run_dir / "commands.jsonl")
            attempt_paths[0].write_text(json.dumps(att))
            self.assertEqual(campaign.campaign(plan_path, attempt_paths)["attempts"][0]["status"], "invalid")
            write_lines(run_dir / "commands.jsonl", cmds)
            att["capture"]["sha256"]["commands.jsonl"] = campaign.digest(run_dir / "commands.jsonl")

            # 2) Reject ambiguous timestamps (clock gap > max_gap_ns)
            bad_meta = json.loads((run_dir / "collection.json").read_text())
            bad_meta["clock_groups"]["node1"] = [
                [[t0 - 10_000_000, t0 - 9_999_000, t0 - 9_998_000]],
                [[t0 + 30 * NS, t0 + 30 * NS + 1000, t0 + 30 * NS + 2000]],
            ]
            (run_dir / "collection.json").write_text(json.dumps(bad_meta))
            att["capture"]["sha256"]["collection.json"] = campaign.digest(run_dir / "collection.json")
            attempt_paths[0].write_text(json.dumps(att))
            res = campaign.campaign(plan_path, attempt_paths)["attempts"][0]
            self.assertEqual(res["status"], "invalid")
            self.assertIn("periodic clock", res["reason"])
            (run_dir / "collection.json").write_text(json.dumps(meta))

            # 3) Reject missing observation (observations_lost = 1)
            bad_samples = [json.loads(line) for line in (run_dir / "samples.jsonl").read_text().splitlines()]
            bad_samples[3]["observations_lost"] = 1
            write_lines(run_dir / "samples.jsonl", bad_samples)
            att["capture"]["sha256"]["collection.json"] = campaign.digest(run_dir / "collection.json")
            att["evidence"]["samples"]["sha256"] = campaign.digest(run_dir / "samples.jsonl")
            attempt_paths[0].write_text(json.dumps(att))
            res = campaign.campaign(plan_path, attempt_paths)["attempts"][0]
            self.assertEqual(res["status"], "invalid")
            self.assertIn("loss or reset", res["reason"])

            # 4) Reject Node 2 local traffic mixed into forwarded count
            bad_samples[3]["observations_lost"] = 0
            bad_samples[3]["forwarded_packets"] += 1
            write_lines(run_dir / "samples.jsonl", bad_samples)
            att["evidence"]["samples"]["sha256"] = campaign.digest(run_dir / "samples.jsonl")
            attempt_paths[0].write_text(json.dumps(att))
            res = campaign.campaign(plan_path, attempt_paths)["attempts"][0]
            self.assertEqual(res["status"], "invalid")
            self.assertIn("differs from raw PCAP", res["reason"])


if __name__ == "__main__":
    unittest.main()
