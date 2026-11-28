#!/usr/bin/env python3
"""Self-contained regression tests for all 7 generator fixes and LAPIS ABI 10 integration.

Uses local `frames.make_template` and `frames.checksum` (zero external repo dependencies).
"""
from pathlib import Path as _Path
import sys as _sys

_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "common"))
import env as _env  # noqa: E402
from collections import Counter
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "offline_fixtures"))

import capture_wire
import frames
import lapis_campaign

import attack_profiles as suite
import node3_service as n3
import pcap_check
from verify_arrivals import verify

SRC_MAC = b"\x02\x00\x00\x00\x00\x01"
DST_MAC = b"\x02\x00\x00\x00\x00\x02"
TPL = frames.make_template(SRC_MAC, DST_MAC)


def test_arp_unique_macs_and_spoof(template=TPL, checksum=frames.checksum):
    # 1. Verify that ARP churn produces distinct MACs per IP (RFC 826 / Cisco DAI)
    items = suite.schedule("arp", 1001)
    macs = set()
    for i, item in enumerate(items):
        frame = suite.frame_for(item, {"profile": "arp", "seed": 1001}, i, template, checksum)
        smac, sha = frame[6:12], frame[22:28]
        assert smac == sha, "Normal ARP must have Ethernet SMAC == ARP SHA"
        macs.add(smac)
    assert len(macs) > 50, f"Expected >50 unique MACs across ARP schedule, got {len(macs)}"

    # 2. Verify that arpspoof produces SMAC != SHA to trigger W_DROP_SPOOF in Stage S1
    spoof_items = suite.schedule("arpspoof", 1001)
    assert len(spoof_items) > 0
    s_item = dict(spoof_items[0], packets=2)
    s_frame = suite.frame_for(s_item, {"profile": "arp", "seed": 1001}, 0, template, checksum)
    assert s_frame[6:12] != s_frame[22:28], "arpspoof must generate mismatched Ethernet SMAC vs ARP SHA"
    start = 10_000_000_000
    due = start + s_item["offset_us"] * 1000
    sample = (due + 1, len(s_frame), s_frame)
    assert verify([sample, sample], "arp", [s_item], start, 0)["status"] == "PASS"


def test_tcpack_and_extended_arms(template=TPL, checksum=frames.checksum):
    # 3. Verify TCP ACK flood (tcpack) and jitter arms (RFC 9293 / Cloudflare flowtrackd)
    for arm, expected_flag in (("tcpack", 0x10), ("synjitter", 0x02)):
        job = dict(profile="syn", pps=3200, sources=8, seed=1001, phase_seconds=30, size=60)
        sched = suite.syn_schedule(arm, job)
        # RFC 2544 / 3511 phase symmetry: 24 active seconds (2..25) * 8 lanes = 192 items
        assert len(sched) == 192
        assert {it["second"] for it in sched} == set(range(2, 26))
        item = dict(sched[0], packets=1)
        frame = suite.syn_frame(item, job, template, checksum)
        assert frame[47] == expected_flag
        assert frames.checksum(frame[14:34]) == 0
        end = 14 + struct.unpack_from("!H", frame, 16)[0]
        pseudo = frame[26:34] + struct.pack("!BBH", 0, 6, end - 34) + frame[34:end]
        assert frames.checksum(pseudo) == 0
        start = 10_000_000_000
        due = start + item["offset_us"] * 1000
        assert verify([(due + 1, len(frame), frame)], "syn", [item], start, 0)["status"] == "PASS"

        # Verify VLAN-tagged frame in verify_arrivals.py
        vlan_frame = frame[:12] + b"\x81\x00\x00\x64" + frame[12:]
        vlan_item = dict(item, size=len(vlan_frame))
        assert verify([(due + 1, len(vlan_frame), vlan_frame)], "syn", [vlan_item], start, 0)["status"] == "PASS"

    # 4. Verify non-first IPv4 fragment (udpfrag, RFC 8900) and unsupported IPv4 proto (ipproto, ABI 7/8 F_DROP_UNSUP)
    for arm in ("udpfrag", "ipproto", "udpjitter"):
        sched = suite.schedule(arm, 1001)
        assert len(sched) > 0
        item = dict(sched[0], packets=2)
        frame = suite.frame_for(item, {"profile": "udp", "seed": 1001}, 0, template, checksum)
        assert frames.checksum(frame[14:34]) == 0
        if arm == "udpfrag":
            frag_word = struct.unpack_from("!H", frame, 20)[0]
            assert (frag_word & 0x1fff) == 37, "udpfrag must have non-zero fragment offset"
        elif arm == "ipproto":
            assert frame[23] == 47, "ipproto must set IPv4 protocol=47 (GRE)"
        start = 10_000_000_000
        due = start + item["offset_us"] * 1000
        sample = (due + 1, len(frame), frame)
        assert verify([sample, sample], "udp", [item], start, 0)["status"] == "PASS"


def test_pcap_check_observe_vs_enforce():
    # 5. Verify Observe vs Enforce semantics in pcap_check.py (RFC 9411 & FortiOS/Palo Alto DoS policy)
    expected = {"192.168.10.10": 1000, "192.168.10.11": 1000}
    benign = {"192.168.10.100": 50}
    seen_observe = Counter({"192.168.10.10": 1000, "192.168.10.11": 1000, "192.168.10.100": 50})
    res_obs = pcap_check.evaluate_counts(seen_observe, expected, mode="observe", benign_expected=benign,
                                         xdp_dropped=0, capture_drops=0)
    assert res_obs["ok"] is True

    # In enforce mode, 1800 stimulus packets were dropped by XDP at ingress, 200 reached egress (ens20)
    seen_enforce = Counter({"192.168.10.10": 100, "192.168.10.11": 100, "192.168.10.100": 50})
    res_enf_fail_old = pcap_check.evaluate_counts(seen_enforce, expected, mode="observe", benign_expected=benign,
                                                  xdp_dropped=0, capture_drops=0)
    assert res_enf_fail_old["ok"] is False, "Observe mode must reject dropped counts"

    res_enf_ok = pcap_check.evaluate_counts(seen_enforce, expected, mode="enforce", xdp_dropped=1800,
                                            benign_expected=benign, capture_drops=0)
    assert res_enf_ok["ok"] is True, "Enforce mode must pass when egress_seen + xdp_dropped == expected and benign is intact"

    # If benign traffic is dropped in enforce mode, it must flag benign_bad
    seen_benign_drop = Counter({"192.168.10.10": 100, "192.168.10.11": 100, "192.168.10.100": 45})
    res_benign_fail = pcap_check.evaluate_counts(seen_benign_drop, expected, mode="enforce", xdp_dropped=1800,
                                                 benign_expected=benign, capture_drops=0)
    assert res_benign_fail["ok"] is False and "192.168.10.100" in res_benign_fail["benign_bad"]
    seen_benign_extra = Counter({"192.168.10.10": 100, "192.168.10.11": 100, "192.168.10.100": 55})
    res_benign_extra = pcap_check.evaluate_counts(seen_benign_extra, expected, mode="enforce",
                                                  xdp_dropped=1800, benign_expected=benign, capture_drops=0)
    assert res_benign_extra["ok"] is False and "192.168.10.100" in res_benign_extra["benign_bad"]

    # Check capture_wire helpers
    assert capture_wire.bpf_filter_for("arp") == "arp and host 192.168.10.2"
    assert capture_wire.bpf_filter_for("syn") == "tcp and host 192.168.20.3"
    assert capture_wire.parse_kernel_drops("100 packets captured\n12 packets dropped by kernel\n") == 12
    assert capture_wire.parse_kernel_drops("100 packets captured\n0 packets dropped by kernel\n") == 0
    assert capture_wire.parse_kernel_drops("tcpdump terminated before statistics") is None


def test_lapis_campaign_log_and_dataset():
    # 6. Verify LAPIS ABI 8 JSONL parsing, conservation, boundary exclusion, and feature ablation
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        jsonl_path = tmp_dir / "lapis-observe.jsonl"
        records = [
            {"abi": 8, "t": 0.1, "ev": "start", "out": "ens18", "in": "ens20", "enforce": 0, "cpus": 2,
             "counter_scope": "attachment_all_ingress", "xdp": ["native", "native"]},
        ]
        # 5 epochs: epoch 1 (normal), epoch 2 (boundary start at 2s), epoch 3 (during attack), epoch 4 (boundary end at 4s), epoch 5 (normal)
        for ep in range(1, 6):
            s_ns = ep * 1_000_000_000
            e_ns = (ep + 1) * 1_000_000_000
            records.append({
                "t": float(ep), "ev": "verdict", "epoch": ep,
                "rx": ep * 100, "pass": ep * 100, "drop": 0, "tx": 0, "aborted": 0, "redirect": 0,
                "d_pass": 100, "d_drop": 0, "d_tx": 0, "d_redirect": 0, "challenge_tx": 0, "challenge_ok": 0
            })
            for cls_id in range(5):
                enc = [100 + cls_id, 50, 500, 900, 10, 8, 200, 800, 512, 1000, 25, 3000, 750, 0, 0, 0]
                raw = [1000, 500, 500, 900, 10, 8, 200, 800, 512, 1000, 25, 3000, 750, 100]
                records.append({
                    "abi": 8, "t": float(ep), "ev": "window", "cls": cls_id, "valid": 1,
                    "mode": 2 if (ep == 3 and cls_id == 2) else 0, "prev_mode": 0, "enforce": 0,
                    "epoch": ep, "start_ns": s_ns, "end_ns": e_ns,
                    "off_pkts": 1000, "would_drop": 100, "raw": raw, "enc": enc,
                    "off_unver": 500, "model_sel": 0, "cb_ns": 15000, "cand_over": 0
                })
        records.append({
            "t": 6.0, "ev": "verdict", "epoch": 0,
            "rx": 500, "pass": 500, "drop": 0, "tx": 0, "aborted": 0, "redirect": 0,
            "d_pass": 0, "d_drop": 0, "d_tx": 0, "d_redirect": 0, "challenge_tx": 0, "challenge_ok": 0
        })
        records.append({"t": 6.0, "ev": "health", "state": "OK", "enforce": 0, "window_events": 25, "invalid": 0,
                        "event_drops": 0, "state_update_failures": 0})
        records.append({"t": 6.1, "ev": "stop", "window_events": 25, "invalid": 0, "blocks": 0,
                        "verdict_read_errors": 0, "runtime_error": 0, "active_tail_excluded": True})
        jsonl_path.write_text("\n".join(json.dumps(r) for r in records) + "\n")

        summary = lapis_campaign.parse_lapis_jsonl(jsonl_path)
        assert summary["abi"] == 8 and summary["native_xdp"] is True
        assert summary["verdict_conserved"] is True and summary["health_ok"] is True
        assert summary["valid_window_records"] == 25

        manifest = [{
            "run_id": "run-syn-01",
            "seed": 1001,
            "profile": "syn",
            "jsonl": str(jsonl_path),
            "attack_start_ns": 2_500_000_000,  # Inside epoch 2 -> epoch 2 excluded
            "attack_end_ns": 4_500_000_000,    # Inside epoch 4 -> epoch 4 excluded
        }]
        out_csv = tmp_dir / "dataset.csv"
        out_json = tmp_dir / "dataset.json"
        res = lapis_campaign.extract_dataset_from_runs(manifest, out_csv, out_json, ablate_generator_features=True)
        # Epochs 1, 3, 5 kept (3 epochs * 5 classes = 15 samples); epochs 2 and 4 excluded at boundaries
        assert res["samples"] == 15
        ds = json.loads(out_json.read_text())
        for row in ds["rows"]:
            if row["cls"] == 2:
                assert row["enc"][3] == 0, "TCP F_VS must be zeroed in enc"
            assert row["enc"][9] == 0 and row["enc"][10] == 0, "Ablated F_SZMODE and F_BURST must be 0"
            if row["epoch"] == 3 and row["cls"] == 2:
                assert row["label"] == 1
            else:
                assert row["label"] == 0

        for row in records:
            if row.get("ev") == "window" and row["epoch"] == 1:
                row["sketch_history_invalid"] = 1
        jsonl_path.write_text("\n".join(json.dumps(r) for r in records) + "\n")
        res = lapis_campaign.extract_dataset_from_runs(manifest, out_csv, out_json)
        assert res["samples"] == 10
        assert {row["epoch"] for row in json.loads(out_json.read_text())["rows"]} == {3, 5}


def test_node3_edns0_and_tcp_stats():
    # 7. Verify Node3 DNS responder handles both standard (ar=0) and EDNS0 (ar=1, RFC 6891) queries
    q_std = struct.pack("!6H", 42, 0x100, 1, 0, 0, 0) + b"\x03web\x03lab\x04test\0" + struct.pack("!HH", 1, 1)
    r_std = n3.dns_reply(q_std, "192.168.20.3")
    assert r_std is not None and struct.unpack_from("!H", r_std, 10)[0] == 0

    opt_rr = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)
    q_edns = struct.pack("!6H", 42, 0x100, 1, 0, 0, 1) + b"\x03web\x03lab\x04test\0" + struct.pack("!HH", 1, 1) + opt_rr
    r_edns = n3.dns_reply(q_edns, "192.168.20.3")
    assert r_edns is not None and struct.unpack_from("!H", r_edns, 10)[0] == 1
    assert r_edns.endswith(opt_rr)
    assert isinstance(n3.kernel_tcp_stats(), dict)


def test_rfc_tcp_ip_len_and_burst_checksums(template=TPL, checksum=frames.checksum):
    # 8. RFC 9293 / IEEE 802.3 bare SYN/ACK size=60 MUST have IP tot_len=40 + 6B L2 pad so tcp_challenge() matches ip_pl == tcp_hlen
    syn_item = suite.syn_schedule("syn", {"phase_seconds": 30, "sources": 8, "pps": 3200, "seed": 1001, "size": 60})[0]
    f_syn = suite.syn_frame(syn_item, {"profile": "syn", "size": 60, "seed": 1001}, template, checksum)
    assert len(f_syn) == 60
    ip_tot = struct.unpack_from("!H", f_syn, 16)[0]
    assert ip_tot == 40, f"expected bare TCP SYN IP total_len=40 + L2 pad, got {ip_tot}"
    pseudo = f_syn[26:34] + struct.pack("!BBH", 0, 6, 20) + f_syn[34:54]
    assert checksum(pseudo) == 0

    import burst_sender
    for prof in ("syn", "udp"):
        pool = burst_sender._build_pool(prof, "02:00:00:00:00:01", "02:00:00:00:00:02", pool_size=8)
        for pkt in pool:
            assert len(pkt) == 60
            tot = struct.unpack_from("!H", pkt, 16)[0]
            proto = pkt[23]
            l4 = pkt[34 : 14 + tot]
            assert checksum(pkt[26:34] + struct.pack("!BBH", 0, proto, len(l4)) + l4) == 0
            if prof == "syn":
                assert tot == 40


def test_offline_extractors_kernel_parity(template=TPL, checksum=frames.checksum):
    # 9. Verify ml_lapis/pcap_to_e13.py & ml_proposal/pcap_to_9feat.py match bpf/pktpath.h + bpf/amod.h
    root = HERE.parents[1]
    sys.path.insert(0, str(root / "ml_lapis"))
    sys.path.insert(0, str(root / "ml_proposal"))
    import pcap_to_e13 as e13
    import pcap_to_9feat as p9

    assert e13.DEFAULT_L3_RATE == [20, 200, 1000, 1000, 100]
    assert e13.DEFAULT_REFL_PORTS == {123, 161, 1900, 11211}

    sim = e13.OfflineLapisE13Extractor()
    icmp_job = {"profile": "icmp", "size": 64, "seed": 1001}
    icmp_it = {"ip": "192.168.10.20", "size": 64, "unreachable": False}
    f_icmp = suite.frame_for(icmp_it, icmp_job, 0, template, checksum)
    for idx in range(20):
        sim.process_forward_packet(1_000_000_000 + idx * 1000, len(f_icmp), e13.parse_l2_l3_l4(f_icmp))
    assert sim.try_[e13.C_ICMP] == 0 and sim.ok_[e13.C_ICMP] == 0, "ICMP Echo Request must not touch try_/ok_"

    udp_job = {"profile": "udp", "size": 64, "seed": 1001}
    f_udp_srv = suite.frame_for({"ip": "192.168.10.21", "size": 64, "port": 9000}, udp_job, 0, template, checksum)
    sim.process_forward_packet(1_000_000_000, len(f_udp_srv), e13.parse_l2_l3_l4(f_udp_srv))
    assert sim.try_[e13.C_UDP] == 0, "Registered UDP server port 9000 must not touch try_/ok_"

    f_gre = suite.frame_for({"ip": "192.168.10.22", "size": 64, "port": 9000, "ip_proto": 47}, udp_job, 0, template, checksum)
    assert p9.classify_packet_9feat(f_gre, sim.protected_ip_int, sim.gateway_ip_int) is None, "GRE proto 47 must be skipped (classify==-1)"
    assert p9.classify_packet_9feat(f_icmp, sim.protected_ip_int, sim.gateway_ip_int) == ("icmp", int.from_bytes(b"\xc0\xa8\x0a\x14", "big"))

    h1 = p9.HLL1024()
    for i in range(10):
        h1.add(0xC0A80A01 + i)
    assert 8 <= h1.estimate() <= 12


def test_mixed_filter_and_dns_probe_regressions():
    # Regression checks: mixed-protocol BPF filter, DNS probe rate,
    # controller Node3 DNS probe wiring, and pulsed-trough zero-packet non-leakage in pcap_to_e13.
    import io
    from unittest import mock
    root = HERE.parents[1]
    sys.path.insert(0, str(root / "ml_lapis"))
    import pcap_to_e13 as e13
    import lapis_controller as lc
    import reflector

    # Gap B: include_benign keeps all protocols on wire instead of protocol-isolated TCP/UDP/ARP-only BPF
    assert capture_wire.bpf_filter_for("syn", include_benign=True) == "host 192.168.20.3 or (arp and host 192.168.10.2)"
    assert capture_wire.bpf_filter_for("dns-amp", include_benign=True) == "host 192.168.20.3 or (arp and host 192.168.10.2)"
    assert capture_wire.bpf_filter_for("syn", include_benign=False) == "tcp and host 192.168.20.3"

    # Gap C: reflector.probe supports fractional/multi-Hz rate cleanly via mocked UDP socket
    sent_qs = []
    class FakeSock:
        def __init__(self, *a, **kw): pass
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def setsockopt(self, *a): pass
        def bind(self, addr): self.bound = addr
        def settimeout(self, t): self.timeout = t
        def sendto(self, data, addr):
            sent_qs.append((data, addr))
            return len(data)
        def recvfrom(self, n):
            tok, reply = reflector.answer(sent_qs[-1][0])
            return reply, sent_qs[-1][1]

    with mock.patch("reflector.socket.socket", FakeSock), mock.patch("reflector.time.sleep"):
        rows = reflector.probe(1, rate=5)
    assert len(rows) == 5 and all(r["outcome"] == "success" for r in rows), f"expected 5/5 probe ok, got {rows}"

    # Gap B+C controller wiring: record_command includes --include-benign and dns_probe_command targets node3
    cfg = dict(node1="n1", node3="n3", node1_iface="ens18", outside="ens18", inside="ens20",
               dst_mac="bc:24:11:62:80:25", remote_dir="/opt/node1", lapis_obj="/tmp/lapis.o",
               lapis_run="/tmp/lapis_run", node3_state="/run/node3.json", with_benign=True,
               require_native=False, record_margin_s=4)
    job = dict(id="t-syn", arm="syn", profile="syn", enforce=False, phase_seconds=10)
    assert "--include-benign" in lc.record_command(cfg, job, "calibrate", Path("/tmp/r"), 14)
    assert lc.dns_probe_command(cfg, 10, rate=10)[-4:] == ["--rate", "10", "--seed", "1001"]

    class DummyRunner(lc.DryRunner):
        def __init__(self):
            super().__init__()
            self.ssh_cmds = []
        def ssh(self, host, argv, timeout=120):
            self.ssh_cmds.append((host, list(argv)))
            return super().ssh(host, argv, timeout=timeout)

    dr = DummyRunner()
    with tempfile.TemporaryDirectory() as tmp:
        lc.run_pass(cfg, job, "calibrate", Path(tmp) / "run", dr, "/tmp/job.json")
    assert any(h == "n3" and "reflector.py" in " ".join(c) and "probe" in c for h, c in dr.ssh_cmds)

    # Gap A: pcap_to_e13 must never label off_pkts==0 pulsed troughs as y=1 via ±1s PCAP smear
    with tempfile.TemporaryDirectory() as tmp:
        cdir = Path(tmp) / "runs-test"
        jdir = cdir / "lapis-1001-arppulse"
        (jdir / "lapis").mkdir(parents=True)
        (jdir / "calibrate").mkdir(parents=True)
        # Mono epoch t=2s..4s; wall_minus_mono = 1000s; stim window [1s, 6s)
        job_spec = {"id": "lapis-1001-arppulse", "arm": "arppulse", "profile": "arp", "seed": 1001}
        (jdir / "job.json").write_text(json.dumps(job_spec))
        res = {"id": "lapis-1001-arppulse", "arm": "arppulse", "profile": "arp", "kind": "stimulus",
               "seed": 1001, "status": "PASS", "clock": {"offset_ns": 0}}
        (jdir / "result.json").write_text(json.dumps(res))
        (jdir / "lapis" / "manifest.json").write_text(json.dumps({"host_stats": {"before": {"wall_ns": 1_002_000_000_000}}}))
        cli = {"start_ns": 1_001_000_000_000, "end_ns": 1_006_000_000_000,
                "variable_schedule": [{"offset_us": 1_000_000, "span_us": 1_000_000, "packets": 150}]}
        (jdir / "lapis-client.json").write_text(json.dumps(cli))
        # Epoch 2 has ARP burst (off_pkts=150), Epoch 3 has pulsed trough (off_pkts=0) adjacent in wall sec
        evs = [{"abi": 8, "ev": "start", "out": "ens18", "in": "ens20", "enforce": 0}]
        for ep in (2, 3):
            for k in range(5):
                is_arp_burst = (ep == 2 and k == 0)
                raw = [150 if is_arp_burst else 0] + [0] * 13
                enc = [150 if is_arp_burst else 0] + [0] * 15
                evs.append({
                    "abi": 8, "ev": "window", "cls": k, "valid": 1, "mode": 0, "prev_mode": 0, "enforce": 0,
                    "epoch": ep, "start_ns": ep * 1_000_000_000, "end_ns": (ep + 1) * 1_000_000_000,
                    "off_pkts": 150 if is_arp_burst else 0, "would_drop": 0, "raw": raw, "enc": enc,
                    "off_unver": 0, "model_sel": 0, "cb_ns": 1000, "cand_over": 0,
                })
        (jdir / "lapis-events.jsonl").write_text("\n".join(json.dumps(x) for x in evs) + "\n")
        # Write synthetic ARP attack PCAP in wall second 1002 (epoch 2), overlapping 1002..1003
        arp_pkt = suite.frame_for(
            suite.schedule("arppulse", seed=1001)[0],
            {"profile": "arp", "size": 60, "seed": 1001}, 0, TPL, frames.checksum
        )
        pcap_hdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        recs = b"".join(
            struct.pack("<IIII", 1002, i * 1000, len(arp_pkt), len(arp_pkt)) + arp_pkt
            for i in range(60)
        )
        (jdir / "lapis" / "ingress.pcap").write_bytes(pcap_hdr + recs)
        rows, _ = e13.extract_campaign_runs([cdir])
        zero_pkt_pos = [r for r in rows if r["y"] == 1 and r["off_pkts"] == 0]
        assert not zero_pkt_pos, f"zero-packet pulsed trough leaked as y=1: {zero_pkt_pos}"
        assert any(r["y"] == 1 and r["cls"] == 0 and r["off_pkts"] == 150 for r in rows)

        for row in evs:
            if row.get("epoch") == 2:
                row["sketch_history_invalid"] = 1
        (jdir / "lapis-events.jsonl").write_text("\n".join(json.dumps(x) for x in evs) + "\n")
        rows, _ = e13.extract_campaign_runs([cdir])
        assert rows and all(r["epoch"] == 3 for r in rows)

        # Kernel windows for protocol 47 have no E13 attack class. Its active
        # calibrate pass must stay out of the benign-only reconstruction.
        (jdir / "job.json").write_text(json.dumps(dict(job_spec, arm="ipproto", profile="udp")))
        (jdir / "calibrate" / "ingress.pcap").write_bytes(b"invalid calibration input")
        rows, runs = e13.extract_campaign_runs([cdir], include_ctrl_calibrate=True)
        assert runs[0]["profile"] == "control"
        assert rows and all(r["source"] == "kernel_ev_window" for r in rows)
        (jdir / "job.json").write_text(json.dumps(job_spec))

        # Round 4: FAIL runs must be rejected by both extractors (no partial/corrupt PCAP ingestion)
        sys.path.insert(0, str(root / "ml_proposal"))
        import pcap_to_9feat as p9
        (jdir / "result.json").write_text(json.dumps(dict(res, status="FAIL")))
        assert e13.extract_campaign_runs([cdir]) == ([], [])
        assert p9.extract_campaign_9feat([cdir]) == []


def test_corrupt_capture_and_schedule_isolation():
    import subprocess
    root = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(root / "ml_lapis"))
    sys.path.insert(0, str(root / "ml_proposal"))
    import pcap_to_e13 as e13
    import pcap_to_9feat as p9
    import train_and_export as te

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        # 1. Straddling boundary windows must never poison Normal (y=0 / label=0)
        cdir = tmp / "runs-straddle"
        jdir = cdir / "lapis-1001-arppulse-r1"
        (jdir / "lapis").mkdir(parents=True)
        job = {"id": "lapis-1001-arppulse-r1", "arm": "arppulse", "profile": "arp", "seed": 1001, "rep": 1}
        res = {"status": "PASS", "clock": {"offset_ns": 0}}
        # Stimulus starts at wall 1001.4s and ends at 1004.2s
        cli = {"job": job, "start_ns": 1001_400_000_000, "end_ns": 1004_200_000_000,
               "variable_schedule": [{"offset_us": 0, "span_us": 2_800_000, "packets": 1}]}
        man = {"complete": True, "host_stats": {"before": {"wall_ns": 1000_000_000_000}}, "captures": {}}
        (jdir / "job.json").write_text(json.dumps(job))
        (jdir / "result.json").write_text(json.dumps(res))
        (jdir / "lapis-client.json").write_text(json.dumps(cli))
        (jdir / "lapis" / "manifest.json").write_text(json.dumps(man))

        evs = []
        # ep 0: [0.0, 1.0) pre-stimulus normal
        # ep 1: [1.0, 2.0) straddles start 1.4s (ws < 1.4-0.5 is False? wait: ws=0.8..1.8 straddles!)
        # Wait: use epoch_start at 0.8s..1.8s and 3.8s..4.8s so ws < 1.4-0.5? 0.8 < 0.9 straddles start!
        # And 4.0..5.0 straddles end (4.2 + 0.5 = 4.7 < 5.0 while ws=4.0 < 4.2)!
        windows = [
            (0, 0, 900_000_000, 0),            # strictly pre-stimulus -> y=0
            (1, 800_000_000, 1_800_000_000, 300),  # ws=0.8 < 1.4-0.5=0.9 AND we=1.8 > 0.9 -> STRADDLE start!
            (2, 2_000_000_000, 3_000_000_000, 600),# interior [2.0, 3.0) -> y=1
            (3, 4_000_000_000, 5_000_000_000, 600),# ws=4.0 < 4.2 AND we=5.0 > 4.2+0.5=4.7 -> STRADDLE end!
        ]
        for ep, ws, we, pkts in windows:
            for k in range(5):
                is_a = (k == 0 and pkts > 0)
                raw = [pkts if is_a else 0] + [0] * 13
                enc = [pkts if is_a else 0] + [0] * 12
                evs.append({
                    "ev": "window", "valid": 1, "cls": k, "mode": 0, "epoch": ep,
                    "start_ns": ws, "end_ns": we, "off_pkts": pkts if k == 0 else 0,
                    "would_drop": 0, "raw": raw, "enc": enc, "off_unver": 0, "model_sel": 0, "cb_ns": 1000, "cand_over": 0,
                })
        (jdir / "lapis-events.jsonl").write_text("\n".join(json.dumps(x) for x in evs) + "\n")
        arp_pkt = suite.frame_for(suite.schedule("arppulse", seed=1001)[0], {"profile": "arp", "size": 60, "seed": 1001}, 0, TPL, frames.checksum)
        pcap_hdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        recs = b"".join(
            struct.pack("<IIII", sec, i * 1000, len(arp_pkt), len(arp_pkt)) + arp_pkt
            for sec in (1001, 1002, 1004) for i in range(60)
        )
        # Anchor window start at 1000.0s with 1 benign frame
        recs = struct.pack("<IIII", 1000, 0, len(arp_pkt), len(arp_pkt)) + arp_pkt + recs
        (jdir / "lapis" / "ingress.pcap").write_bytes(pcap_hdr + recs)

        e_rows, _ = e13.extract_campaign_runs([cdir])
        arp_poison = [r for r in e_rows if r["cls"] == 0 and r["y"] == 0 and r["off_pkts"] >= 100]
        assert not arp_poison, f"straddling E13 attack windows labeled y=0: {arp_poison}"
        assert any(r["cls"] == 0 and r["y"] == 1 and r["epoch"] == 2 for r in e_rows)

        p_rows = p9.extract_9feat_windows_from_pcap(
            jdir / "lapis" / "ingress.pcap", target_label=1,
            intervals=[(1001_400_000_000, 1004_200_000_000)],
        )
        p_poison = [r for r in p_rows if r["label"] == 0 and r["arp_count"] >= 15]
        assert not p_poison, f"straddling 9feat attack windows labeled 0: {p_poison}"
        assert any(r["label"] == 1 and r["arp_count"] == 60 for r in p_rows)

        # 2. render_mlp_c must not emit unused x{i} under -Wall -Wextra -Werror
        scale = [1024] * 13
        w1 = [[0] * 13 for _ in range(8)]
        w1[0][0] = 10  # only f[0] used; f[1..12] have zero weights
        mlp = te.QuantizedMLP(scale, w1, [0] * 8, [16384] + [0] * 7, -100, ablate_mask=True)
        code = (
            "#include <stdint.h>\n"
            "typedef int64_t __s64;\n"
            "typedef uint16_t __u16;\n"
            "struct feat { __u16 f[13]; };\n"
            + te.render_mlp_c(mlp, 0)
            + "int main(void){ struct feat f={{0}}; return lapis_mlp_c0(&f); }\n"
        )
        c_file = tmp / "mlp_test.c"
        c_file.write_text(code)
        proc = subprocess.run(["gcc", "-O2", "-Wall", "-Wextra", "-Werror", str(c_file), "-o", str(tmp / "mlp_test")], capture_output=True, text=True)
        assert proc.returncode == 0, f"render_mlp_c failed -Werror: {proc.stderr}"

        # 3. Missing PCAP / empty extraction must exit non-zero without clobbering existing CSV
        sentinel = tmp / "keep.csv"
        sentinel.write_text("KEEP\n")
        p_empty = subprocess.run(
            [sys.executable, str(root / "ml_proposal" / "pcap_to_9feat.py"), "--runs-dir", str(tmp / "missing"), "--out-csv", str(sentinel)],
            capture_output=True, text=True,
        )
        assert p_empty.returncode != 0 and sentinel.read_text() == "KEEP\n"


def test_benign_dns_and_udpslow_diversity():
    """Verify 60B ARP, benign/HTTP keep-alive & burst diversity, multi-size C_DNS & C_TCP, and udpslow retention."""
    import asyncio
    import types
    import unittest.mock as mock
    sys.path.insert(0, str(HERE.parent / "node1"))
    sys.path.insert(0, str(HERE.parent.parent / "ml_lapis"))
    import benign.probes as probes
    import reflector
    import verify_arrivals
    import pcap_to_e13 as e13

    # 1. ARP 60-byte wire frame padding + unicast reply check
    sent_frames = []
    class FakeRawArpSock:
        def __init__(self, *a, **kw): pass
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def bind(self, addr): self.addr = addr
        def settimeout(self, t): self.t = t
        def send(self, frame):
            sent_frames.append(frame)
            return len(frame)
        def recv(self, n):
            src_mac = b"\x02\x00\x00\x00\x00\x99"
            req = sent_frames[-1]
            # ARP reply from gateway 192.168.10.2 to 192.168.10.100
            body = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2, src_mac, req[38:42], req[6:12], req[28:32])
            return (req[6:12] + src_mac + b"\x08\x06" + body).ljust(60, b"\x00")

    with mock.patch("benign.probes.socket.socket", FakeRawArpSock), \
         mock.patch.object(Path, "read_text", return_value="02:00:00:00:00:aa\n"):
        assert probes.arp_probe_60b("ens21", "192.168.10.100", "192.168.10.2") == 0
    assert len(sent_frames) == 1 and len(sent_frames[0]) == 60
    assert sent_frames[0][:6] == b"\xff" * 6 and sent_frames[0][12:14] == b"\x08\x06"
    assert struct.unpack_from("!H", sent_frames[0], 20)[0] == 1

    # 2. Burst pattern no longer creates rigid 1 Hz odd-second 100% blackouts
    burst_grid = probes.grid(0, {"pattern": "burst", "seconds": 6, "rates": {"http": 4}, "vary_sizes": True, "seed": 1001}, "http", 0)
    assert len(burst_grid) == 24
    secs_hit = {ts // 1_000_000_000 for ts in burst_grid}
    assert {0, 1, 2, 3, 4, 5}.issubset(secs_hit), f"rigid 1Hz blackout still present: {secs_hit}"

    # 3. Live node3_service /tiny.bin + HTTP keep-alive persistent multi-GET burst
    async def check_http_keepalive():
        stopping = asyncio.Event()
        info = {}
        with tempfile.TemporaryDirectory() as tmp:
            args = types.SimpleNamespace(bind="127.0.0.1", state=str(Path(tmp) / "s.json"), echo_ports=[0],
                                         dns_port=0, http_port=0, https_port=0, cert=None, key=None)
            task = asyncio.create_task(n3.serve(args, ready=info.update, stopping=stopping))
            while not info:
                await asyncio.sleep(0.01)
            port = info["tcp_ports"][0]
            r, w = await asyncio.open_connection("127.0.0.1", port)
            try:
                b1 = await probes._http_get(r, w, "/tiny.bin", 64, keep_alive=True)
                b2 = await probes._http_get(r, w, "/tiny.bin", 64, keep_alive=True)
                b3 = await probes._http_get(r, w, "/small.bin", 1024, keep_alive=False)
                assert (b1, b2, b3) == (64, 64, 1024)
            finally:
                w.close()
                await w.wait_closed()
                stopping.set()
                await task
    asyncio.run(check_http_keepalive())

    # 4. Multi-resolver & multi-size reflector probe + variable stimulus DNS size parsing
    sent_probe_qs = []
    class FakeMultiDnsSock:
        def __init__(self, *a, **kw): pass
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def setsockopt(self, *a): pass
        def bind(self, addr): pass
        def settimeout(self, t): pass
        def sendto(self, data, addr):
            sent_probe_qs.append((data, addr))
            return len(data)
        def recvfrom(self, n):
            _, reply = reflector.answer(sent_probe_qs[-1][0])
            return reply, sent_probe_qs[-1][1]

    with mock.patch("reflector.socket.socket", FakeMultiDnsSock), mock.patch("reflector.time.sleep"):
        rows = reflector.probe(5, rate=8, seed=1001)
    assert len(rows) == 40 and all(r["outcome"] == "success" for r in rows)
    assert len({r["target"] for r in rows}) == len(reflector.REFLECTORS)
    assert {r["qtype"] for r in rows} == {1, 16}
    assert len({r["resp_bytes"] for r in rows if r["qtype"] == 16}) >= 3

    # Verify verify_arrivals accepts both base and sz<N> TXT stimulus labels
    tok_bytes = b"0123456789abcdef"
    opt = b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0)
    q_base = struct.pack("!6H", 7, 0x100, 1, 0, 0, 1) + b"\x10" + tok_bytes + reflector.ZONE + struct.pack("!HH", 16, 1) + opt
    q_sz256 = struct.pack("!6H", 8, 0x100, 1, 0, 0, 1) + b"\x10" + tok_bytes + b"\x05sz256" + reflector.ZONE + struct.pack("!HH", 16, 1) + opt
    t0, r0 = reflector.answer(q_base)
    t1, r1 = reflector.answer(q_sz256)
    assert t0 == t1 == tok_bytes.decode() and len(r1) < len(r0)
    eth_ip_udp = (
        DST_MAC + SRC_MAC + b"\x08\x00"
        + struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + 8 + len(r1), 1, 0, 64, 17, 0,
                      b"\xc6\x12\x00\x06", b"\xc0\xa8\x14\x03")
        + struct.pack("!HHHH", 53, 50001, 8 + len(r1), 0) + r1
    )
    parsed_dns = verify_arrivals.fields(eth_ip_udp, "dns-amp")
    assert parsed_dns == ("198.18.0.6", 50001, tok_bytes, 16, 8), f"unexpected dns fields: {parsed_dns}"

    # 5. C_TCP tcpack/synjitter produce multi-bucket sizes (>62B) with valid checksums
    for arm in ("tcpack", "synjitter"):
        job = dict(profile="syn", pps=3200, sources=8, seed=1001, phase_seconds=30, size=60)
        sched = suite.syn_schedule(arm, job)
        sizes = {it["size"] for it in sched}
        assert max(sizes) >= 256 and min(sizes) == 60, f"{arm} lacks size diversity: {sizes}"
        big_item = dict(next(it for it in sched if it["size"] >= 128), packets=1)
        f_big = suite.syn_frame(big_item, job, TPL, frames.checksum)
        assert len(f_big) == big_item["size"] and frames.checksum(f_big[14:34]) == 0
        ip_end = 14 + struct.unpack_from("!H", f_big, 16)[0]
        assert ip_end == len(f_big)
        pseudo = f_big[26:34] + struct.pack("!BBH", 0, 6, ip_end - 34) + f_big[34:ip_end]
        assert frames.checksum(pseudo) == 0

    # 6. Attack arms (including udpslow) use steady benign & udpslow 60 pps is retained while 0-pps troughs are dropped
    jobs_map = {j["arm"]: j for j in lapis_campaign.build_lapis_jobs(seed=1001)}
    assert jobs_map["udpslow"]["benign_pattern"] == "steady"
    assert jobs_map["flash"]["benign_pattern"] == "burst"

    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        cdir = tmp / "runs-r5"
        jdir = cdir / "lapis-09-udpslow-s1001-r1"
        (jdir / "lapis").mkdir(parents=True)
        (jdir / "job.json").write_text(json.dumps({"id": "lapis-09-udpslow-s1001-r1", "arm": "udpslow", "profile": "udp", "seed": 1001, "pps": 60, "phase_seconds": 30}))
        (jdir / "result.json").write_text(json.dumps({"status": "PASS", "kind": "stimulus", "clock": {"offset_ns": 0}}))
        (jdir / "lapis-client.json").write_text(json.dumps({"start_ns": 1001_000_000_000, "end_ns": 1005_000_000_000,
            "variable_schedule": [{"offset_us": 1_000_000, "span_us": 1_000_000, "packets": 60}]}))
        (jdir / "lapis" / "manifest.json").write_text(json.dumps({"host_stats": {"before": {"wall_ns": 999_000_000_000}}}))
        evs = [{"abi": 8, "t": 0.1, "ev": "start", "out": "ens18", "in": "ens20", "enforce": 0, "cpus": 2,
                "counter_scope": "attachment_all_ingress", "xdp": ["native", "native"]}]
        udp_pkt = suite.frame_for(suite.schedule("udp", seed=1001)[0], {"profile": "udp", "size": 60, "seed": 1001}, 0, TPL, frames.checksum)
        pcap_hdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        # Epoch 1 (sec 999): 1 pkt anchor; Epoch 2 (sec 1002): 60 pps udpslow -> y=1; Epoch 3 (sec 1003): 0 pps gap -> skipped
        recs = b"".join(struct.pack("<IIII", 1002, i * 10000, len(udp_pkt), len(udp_pkt)) + udp_pkt for i in range(60))
        recs = struct.pack("<IIII", 999, 0, len(udp_pkt), len(udp_pkt)) + udp_pkt + recs
        (jdir / "lapis" / "ingress.pcap").write_bytes(pcap_hdr + recs)
        for ep, sec, pkts in [(1, 999, 1), (2, 1002, 60), (3, 1003, 0)]:
            ws, we = sec * 1_000_000_000, (sec + 1) * 1_000_000_000
            evs.append({
                "t": float(ep), "ev": "verdict", "epoch": ep,
                "rx": ep * 100, "pass": ep * 100, "drop": 0, "tx": 0, "aborted": 0, "redirect": 0,
                "d_pass": 100, "d_drop": 0, "d_tx": 0, "d_redirect": 0, "challenge_tx": 0, "challenge_ok": 0,
            })
            raw = [100] * 14 if pkts else [0] * 14
            enc = [max(0, min(64, r >> 3)) for r in raw[:13]] + [0, 0, 0]
            for k in range(5):
                evs.append({
                    "abi": 8, "t": float(ep), "ev": "window", "valid": 1, "cls": k, "mode": 0, "prev_mode": 0,
                    "enforce": 0, "epoch": ep, "start_ns": ws, "end_ns": we, "off_pkts": pkts if k == 3 else 0,
                    "would_drop": 0, "raw": raw if (k == 3 and pkts) else [0] * 14,
                    "enc": enc if (k == 3 and pkts) else [0] * 16,
                    "off_unver": 0, "model_sel": 0, "cb_ns": 1000, "cand_over": 0,
                })
        evs.append({"t": 4.0, "ev": "verdict", "epoch": 0, "rx": 300, "pass": 300, "drop": 0, "tx": 0, "aborted": 0,
                    "redirect": 0, "d_pass": 0, "d_drop": 0, "d_tx": 0, "d_redirect": 0, "challenge_tx": 0, "challenge_ok": 0})
        evs.append({"t": 4.0, "ev": "health", "state": "OK", "enforce": 0, "window_events": 15, "invalid": 0,
                    "event_drops": 0, "state_update_failures": 0})
        evs.append({"t": 4.1, "ev": "stop", "window_events": 15, "invalid": 0, "blocks": 0,
                    "verdict_read_errors": 0, "runtime_error": 0, "active_tail_excluded": True})
        (jdir / "lapis-events.jsonl").write_text("\n".join(json.dumps(x) for x in evs) + "\n")
        e_rows, manifest_runs = e13.extract_campaign_runs([cdir])
        udp_rows = [r for r in e_rows if r["cls"] == 3]
        assert any(r["epoch"] == 2 and r["y"] == 1 for r in udp_rows), f"udpslow 60pps should stay y=1: {udp_rows}"
        assert any(r["epoch"] == 3 and r["y"] == 0 for r in udp_rows), f"Scheduled quiet window should be benign: {udp_rows}"

        # The manifest-based extractor uses the same schedule labels.
        ds = lapis_campaign.extract_dataset_from_runs(manifest_runs, tmp / "out.csv", out_json=tmp / "out.json")
        out_rows = json.loads((tmp / "out.json").read_text())["rows"]
        udp_ds = [r for r in out_rows if r["cls"] == 3]
        assert any(r["epoch"] == 2 and r["label"] == 1 for r in udp_ds), f"udpslow epoch 2 missing in extract_dataset: {udp_ds}"
        assert any(r["epoch"] == 3 and r["label"] == 0 for r in udp_ds), f"Quiet window absent in extract_dataset: {udp_ds}"
        assert ds["samples"] == len(out_rows)

        # A scheduled trough remains benign even if it contains background traffic.
        dns_evs = list(evs)
        for item in dns_evs:
            if item.get("ev") == "window" and item.get("epoch") == 3 and item.get("cls") == 4:
                item["off_pkts"] = 10
                item["raw"] = [10] * 14
        dns_j = jdir / "dns-events.jsonl"
        dns_j.write_text("\n".join(json.dumps(x) for x in dns_evs) + "\n")
        lapis_campaign.extract_dataset_from_runs(
            [{"jsonl": str(dns_j), "profile": "dns-amp", "seed": 1001,
              "attack_start_ns": 1001_000_000_000, "attack_end_ns": 1005_000_000_000,
              "attack_intervals_ns": [[1001_000_000_000, 1002_000_000_000], [1004_000_000_000, 1005_000_000_000]],
              "run_id": "dnspulse-1"}],
            tmp / "dns_out.csv", out_json=tmp / "dns_out.json",
        )
        dns_ds = [r for r in json.loads((tmp / "dns_out.json").read_text())["rows"] if r["cls"] == 4]
        assert any(r["epoch"] == 3 and r["label"] == 0 for r in dns_ds), f"Quiet window absent from DNS dataset: {dns_ds}"


    # 7. Varied MAC cardinality in ARP attacks (arpsteady/arpreply cover 1, 2, and 4 MACs per second; smac == sha)
    for arp_arm in ("arpsteady", "arpreply"):
        arp_sched = suite.schedule(arp_arm, 1001)
        by_sec_macs = {}
        for idx, it in enumerate(arp_sched):
            fr = suite.frame_for(it, {"profile": "arp", "seed": 1001}, idx, TPL, frames.checksum)
            assert fr[6:12] == fr[22:28] and len(fr) == 60
            by_sec_macs.setdefault(it["second"], set()).add(fr[6:12])
        assert {len(m) for m in by_sec_macs.values()} == {1, 2, 4}, f"{arp_arm} MAC counts: {by_sec_macs}"


class LapisGeneratorTests(unittest.TestCase):
    def test_e13_cv_rejects_one_arm_per_label_and_absent_classes(self):
        from ml_lapis.train_and_export import evaluate_cv_and_holdout

        rows = [{"run_id": f"{cls}-{label}", "cls": cls, "seed": 1001, "y": label,
                 "arm": f"arm-{label}", "enc": [0] * 13}
                for cls in range(5) for label in (0, 1)]
        with self.assertRaisesRegex(ValueError, "independent arms per label"):
            evaluate_cv_and_holdout(rows, ablate=True)
        with self.assertRaisesRegex(ValueError, "ARP is absent"):
            evaluate_cv_and_holdout(rows[2:], ablate=True)

    def test_all_seven_fixes_and_abi8_extensions(self):
        test_arp_unique_macs_and_spoof()
        test_tcpack_and_extended_arms()
        test_pcap_check_observe_vs_enforce()
        test_lapis_campaign_log_and_dataset()
        test_node3_edns0_and_tcp_stats()
        test_rfc_tcp_ip_len_and_burst_checksums()
        test_offline_extractors_kernel_parity()
        test_mixed_filter_and_dns_probe_regressions()
        test_corrupt_capture_and_schedule_isolation()
        test_benign_dns_and_udpslow_diversity()

    def test_probe_late_reply_does_not_desync_or_abort(self):
        """One late/timed-out reply in the UDP buffer must fail only that query, not poison subsequent TXIDs."""
        from unittest import mock
        import reflector
        buf = []
        delayed = []

        class DelayedSock:
            def __init__(self, *a, **kw): pass
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def setsockopt(self, *a): pass
            def bind(self, addr): self.bound = addr
            def settimeout(self, t): self.timeout = t
            def sendto(self, data, addr):
                txid = struct.unpack_from("!H", data, 0)[0]
                _, reply = reflector.answer(data)
                if txid == 2:
                    # Query 2 times out; its late reply arrives in buffer before query 3's reply.
                    delayed.append((reply, addr))
                else:
                    if delayed:
                        buf.append(delayed.pop(0))
                    buf.append((reply, addr))
                return len(data)
            def recvfrom(self, n):
                if not buf:
                    raise TimeoutError("simulated timeout")
                return buf.pop(0)

        with mock.patch("reflector.socket.socket", DelayedSock), mock.patch("reflector.time.sleep"):
            rows = reflector.probe(3, rate=10, seed=1001)
        self.assertEqual(len(rows), 30)
        self.assertEqual(rows[2]["outcome"], "error")
        self.assertEqual(sum(1 for r in rows if r["outcome"] == "success"), 29)


def main():
    test_arp_unique_macs_and_spoof()
    test_tcpack_and_extended_arms()
    test_pcap_check_observe_vs_enforce()
    test_lapis_campaign_log_and_dataset()
    test_node3_edns0_and_tcp_stats()
    test_rfc_tcp_ip_len_and_burst_checksums()
    test_offline_extractors_kernel_parity()
    test_mixed_filter_and_dns_probe_regressions()
    test_corrupt_capture_and_schedule_isolation()
    test_benign_dns_and_udpslow_diversity()
    print("PASS: All 11 generator/extractor/controller regression & RFC tests succeeded")


if __name__ == "__main__":
    main()
