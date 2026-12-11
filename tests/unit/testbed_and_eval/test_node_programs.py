"""Offline tests for node1_gen, node2_recorder and node3_service. No LAPIS, no NIC, no TRex."""
from pathlib import Path as _Path
import sys as _sys

_sys.path.insert(0, str(_Path(__file__).resolve().parents[3] / "experiments" / "testbed" / "common"))
import env as _env  # noqa: E402
import asyncio
from collections import Counter
import json
from pathlib import Path
import socket
import struct
import sys
import tempfile
import types
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import env as _env_ok  # noqa: F401
import frames
import lapis_campaign
import attack_profiles as suite
import node1_gen as n1
import node2_recorder as n2
import node3_service as n3
from verify_arrivals import verify

SRC, DST = b"\x02\x00\x00\x00\x00\x01", b"\x02\x00\x00\x00\x00\x02"
TPL = frames.make_template(SRC, DST)


def jobs():
    return {j["arm"]: j for j in lapis_campaign.build_lapis_jobs(seed=1001)}


def pcap_bytes(records):
    out = [struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)]
    for ts_ns, data in records:      # join once: repeated bytes += is quadratic
        out.append(struct.pack("<IIII", ts_ns // 10**9, ts_ns % 10**9, len(data), len(data)))
        out.append(data)
    return b"".join(out)


def l4_ok(f):
    ihl = (f[14] & 15) * 4
    if frames.checksum(f[14:14 + ihl]) != 0:
        return False
    proto, end = f[23], 14 + struct.unpack_from("!H", f, 16)[0]
    if proto not in (6, 17):
        return True
    pseudo = f[26:34] + struct.pack("!BBH", 0, proto, end - 34)
    if proto == 17 and struct.unpack_from("!H", f, 40)[0] == 0:
        return True
    return frames.checksum(pseudo + f[34:end]) == 0


class Node1(unittest.TestCase):
    def test_every_arm_matches_schedule_and_checksums(self):
        for arm, job in jobs().items():
            if job["profile"] in ("control", "dns-amp"):
                continue
            items, events = n1.build_events(job, TPL)
            got = Counter()
            for n, (rel, frame, src) in enumerate(events):
                got[src] += 1
                if n % 97 == 0 and frame[12:14] == b"\x08\x00":
                    self.assertTrue(l4_ok(frame), (arm, n))
            want = Counter()
            for it in items:
                want[it["ip"]] += it["packets"]
            self.assertEqual(got, want, arm)

    def test_events_are_time_ordered(self):
        _, events = n1.build_events(jobs()["ramp"], TPL)
        last = -1
        for rel, _, _ in events:
            self.assertGreaterEqual(rel, last)
            last = rel

    def test_virtual_clock_sends_on_grid(self):
        clock = [0]
        sent = []
        def mono(): return clock[0]
        def sleep(s): clock[0] += max(int(s * 1e9), 1)
        events = [(i * 1_000_000, b"x" * 60, "192.168.10.120") for i in range(50)]
        res = n1.run_events(iter(events), lambda f: (sent.append(clock[0]), len(f))[1],
                            mono=mono, wall=lambda: 10**18, sleep=sleep, lead_ns=1_000_000)
        self.assertEqual((res["tx_packets"], res["send_errors"]), (50, 0))
        self.assertTrue(res["timing_ok"])
        self.assertEqual(sent[1] - sent[0], 1_000_000)

    def test_send_error_counts_and_short_send(self):
        res = n1.run_events(iter([(0, b"x" * 60, "a"), (0, b"x" * 60, "a")]),
                            lambda f: len(f) - 1, lead_ns=1000)
        self.assertEqual((res["tx_packets"], res["send_errors"]), (0, 2))

    def test_refuses_bad_jobs_and_sources(self):
        j = dict(jobs()["syn"], pps=99999)
        with self.assertRaises(ValueError):
            n1.validate_job(j)
        with self.assertRaises(ValueError):
            n1.plan_items(dict(jobs()["dns"]))
        with self.assertRaises(ValueError):
            n1.plan_items(dict(jobs()["control"]))
        with self.assertRaises(ValueError):
            n1.validate_job(dict(jobs()["udp"], profile="icmp"))

    def test_arp_reply_is_unicast_to_gateway_mac(self):
        job = jobs()["arpreply"]
        items, events = n1.build_events(job, TPL)
        _, frame, _ = next(iter(events))
        self.assertEqual(frame[:6], DST)
        self.assertEqual(frame[32:38], DST)

    def test_generated_pcap_verifies_and_loss_is_detected(self):
        for arm in ("udp", "arp", "icmp", "syn", "udpfrag", "ipproto", "arpspoof"):
            job = jobs()[arm]
            items, events = n1.build_events(job, TPL)
            base = 10**18
            recs = [(base + rel, f) for rel, f, _ in events]
            prof = job["profile"]
            ok = verify(_frames(recs), prof, items, base, 0)
            self.assertEqual(ok["status"], "PASS", (arm, ok["mismatches"][:2]))
            bad = verify(_frames(recs[:-1]), prof, items, base, 0)
            self.assertEqual(bad["status"], "FAIL", arm)

    def test_phase_symmetry_and_flash_benign_rates(self):
        j_map = jobs()
        self.assertEqual(j_map["flash"].get("benign_rates"), {"icmp": 16.0, "arp": 10.0})
        b_cfg = n1.build_benign_cfg(j_map["flash"])
        self.assertEqual(b_cfg["rates"]["icmp"], 16.0)
        self.assertEqual(b_cfg["rates"]["arp"], 10.0)
        self.assertEqual(b_cfg["rates"]["udp"], 80.0)
        # RFC 2544 2s baseline + 24s active (2..25) + 4s cooldown across udp/syn/dns
        udp_secs = {it["second"] for it in suite.schedule("udp", 1001)}
        self.assertTrue(udp_secs.issubset(set(range(2, 26))))
        self.assertGreater(max(udp_secs), 20)
        self.assertEqual(n1.dns_segment_plan("dns", 320, 30), [(2, 320, 24)])
        self.assertEqual(n1.dns_segment_plan("dnspulse", 800, 30), [(2, 800, 4), (12, 800, 4), (22, 800, 4)])


def _frames(recs):
    with tempfile.NamedTemporaryFile(suffix=".pcap") as t:
        t.write(pcap_bytes(recs)); t.flush()
        from verify_arrivals import frames as rd
        return list(rd(Path(t.name)))


class Node2(unittest.TestCase):
    def _manifest(self, d, recs_in, recs_out, attached, drops=0):
        d.mkdir()
        caps = {}
        for role, recs in (("ingress", recs_in), ("egress", recs_out)):
            p = d / f"{role}.pcap"; p.write_bytes(pcap_bytes(recs))
            caps[role] = dict(path=str(p), kernel_drops=drops, sha256=n2.sha256_file(p), bytes=p.stat().st_size)
        (d / "manifest.json").write_text(json.dumps(dict(
            phase="x", profile="udp", complete=True, xdp_attached={"a": attached, "b": attached}, captures=caps)))

    def test_xdp_attached_detection(self):
        mk = lambda out: (lambda argv: types.SimpleNamespace(stdout=json.dumps(out)))
        self.assertTrue(n2.xdp_attached("a", mk([{"xdp": {"mode": 1, "prog": {"id": 7}}}])))
        self.assertFalse(n2.xdp_attached("a", mk([{"ifname": "a"}])))

    def test_record_rules(self):
        runner = lambda out: (lambda argv: types.SimpleNamespace(stdout=json.dumps(out)))
        args = types.SimpleNamespace(ingress="a", egress="b", profile="udp", seconds=1,
                                     phase="calibrate", run_dir="")
        with tempfile.TemporaryDirectory() as t:
            args.run_dir = str(Path(t) / "r1")
            with self.assertRaises(ValueError):
                n2.record(args, runner=runner([{"xdp": {"prog": {"id": 1}}}]))
            args.run_dir = str(Path(t) / "r2"); args.phase = "lapis"
            with self.assertRaises(ValueError):
                n2.record(args, runner=runner([{}]))
            args.run_dir = str(Path(t) / "r3"); args.phase = "calibrate"
            started = []
            def starter(iface, out, bpf, extra_args):
                started.append((iface, extra_args)); Path(out).write_bytes(pcap_bytes([])); return out
            stopper = lambda h: dict(path=h, kernel_drops=0)
            self.assertEqual(n2.record(args, runner=runner([{}]), starter=starter, stopper=stopper), 0)
            self.assertTrue(all("nano" in e for _, e in started))
            m = json.loads((Path(t) / "r3/manifest.json").read_text())
            self.assertTrue(m["complete"])
            args.run_dir = str(Path(t) / "r4")
            self.assertEqual(n2.record(args, runner=runner([{}]), starter=starter,
                                       stopper=lambda h: dict(path=h, kernel_drops=3)), 1)

    def test_compare_and_verify_guards(self):
        job = jobs()["udp"]
        items, events = n1.build_events(job, TPL)
        evs = list(events)
        base = 10**18
        recs = [(base + rel, f) for rel, f, _ in evs]
        keep = [r for i, r in enumerate(recs) if i % 4]            # LAPIS removes 25%
        client = dict(job=job, variable_schedule=items, start_ns=base)
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            self._manifest(t / "cal", recs, recs, False)
            self._manifest(t / "lap", keep, keep, True)
            rep = n2.compare_runs(t / "cal", t / "lap", client)
            self.assertEqual(rep["status"], "PASS")
            self.assertEqual(rep["offered"], len(recs))
            self.assertAlmostEqual(rep["xdp_removed_ratio"], 1 - len(keep) / len(recs))
            with self.assertRaises(ValueError):      # swapped roles must be refused
                n2.compare_runs(t / "lap", t / "cal", client)
            args = types.SimpleNamespace(run_dir=str(t / "lap"), client_json="", offset_ns=0, bound_ns=0)
            (t / "c.json").write_text(json.dumps(client)); args.client_json = str(t / "c.json")
            with self.assertRaises(ValueError):      # post-XDP capture is not arrival evidence
                n2.verify_run(args)
            args.run_dir = str(t / "cal")
            self.assertEqual(n2.verify_run(args), 0)
            # tampering after recording is detected
            Path(json.loads((t / "cal/manifest.json").read_text())["captures"]["ingress"]["path"]).write_bytes(b"x")
            with self.assertRaises(ValueError):
                n2.verify_run(args)

    def test_clock_offset(self):
        import time as _t
        def runner(argv):
            return types.SimpleNamespace(stdout=str(_t.time_ns() + 5_000_000))
        r = n2.estimate_offset("fxz@10.0.0.101", samples=3, runner=runner)
        self.assertAlmostEqual(r["offset_ns"], 5_000_000, delta=r["bound_ns"] + 1_000_000)
        with self.assertRaises(ValueError):
            n2.estimate_offset("a; rm -rf /")


class Node3(unittest.TestCase):
    def test_dns_matches_probe_expectation(self):
        q = struct.pack("!6H", 7, 0x100, 1, 0, 0, 0) + b"\x03web\x03lab\x04test\0" + struct.pack("!HH", 1, 1)
        r = n3.dns_reply(q, "192.168.20.3")
        question = b"\x03web\x03lab\x04test\0" + struct.pack("!HH", 1, 1)
        expected = (struct.pack("!6H", 7, 0x8500, 1, 1, 0, 0) + question + b"\xc0\x0c" +
                    struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton("192.168.20.3"))
        self.assertEqual(r, expected)
        self.assertIsNone(n3.dns_reply(q[:-1], "1.1.1.1"))
        self.assertIsNone(n3.dns_reply(q.replace(b"test", b"nope"), "1.1.1.1"))
        self.assertIsNone(n3.dns_reply(b"\0" * 5, "1.1.1.1"))

    def test_live_services_and_counters(self):
        async def scenario(state):
            stopping = asyncio.Event()
            info = {}
            args = types.SimpleNamespace(bind="127.0.0.1", state=state, echo_ports=[0], dns_port=0,
                                         http_port=0, https_port=0, cert=None, key=None)
            task = asyncio.create_task(n3.serve(args, ready=info.update, stopping=stopping))
            while not info:
                await asyncio.sleep(0.01)
            echo, dns = info["udp_ports"]
            loop = asyncio.get_running_loop()
            def udp(port, payload):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(2); s.sendto(payload, ("127.0.0.1", port)); return s.recv(4096)
            self.assertEqual(await loop.run_in_executor(None, udp, echo, b"B" * 32), b"B" * 32)
            q = struct.pack("!6H", 1, 0x100, 1, 0, 0, 0) + b"\x03web\x03lab\x04test\0" + struct.pack("!HH", 1, 1)
            self.assertEqual((await loop.run_in_executor(None, udp, dns, q))[:2], b"\x00\x01")
            port = info["tcp_ports"][0]
            for path, size in (("/small.bin", 1024), ("/large.bin", 65536), ("/nope", 0)):
                r, w = await asyncio.open_connection("127.0.0.1", port)
                w.write(f"GET {path} HTTP/1.1\r\nHost: lab\r\nConnection: close\r\n\r\n".encode()); await w.drain()
                data = await r.read(-1); w.close()
                head, _, body = data.partition(b"\r\n\r\n")
                self.assertEqual(len(body), size)
                self.assertEqual(head.split()[1], b"200" if size else b"404")
            await asyncio.sleep(0.2)
            stopping.set(); await task
        with tempfile.TemporaryDirectory() as t:
            state = str(Path(t) / "s.json")
            asyncio.run(scenario(state))
            d = json.loads(Path(state).read_text())
            self.assertTrue(d["final"])
            self.assertEqual(d["services"]["http"]["127.0.0.1"]["served"], 2)
            self.assertEqual(d["services"]["http"]["127.0.0.1"]["rejected"], 1)
            self.assertEqual(sum(v["received"] for k, v in d["services"].items() if k.startswith("udp/"))
                             if False else d["services"]["dns"]["127.0.0.1"]["replied"], 1)
            self.assertIn("kernel_udp_drops", d)


if __name__ == "__main__":
    unittest.main(verbosity=2)
