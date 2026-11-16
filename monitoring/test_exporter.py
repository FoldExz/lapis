#!/usr/bin/env python3
"""Unit tests for LAPIS Prometheus exporter and Grafana dashboard template."""
import json
import pathlib
import sys
import tempfile
import threading
import unittest
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import lapis_exporter as exp


SAMPLE_LINES = [
    '{"t":10.0,"ev":"verdict","epoch":5,"rx":5000,"pass":200,"drop":4800,"tx":10,"aborted":0,"redirect":0,"d_pass":100,"d_drop":4700,"d_tx":5,"d_redirect":0,"challenge_tx":12,"challenge_ok":2}',
    '{"abi":8,"t":10.0,"ev":"window","cls":3,"valid":1,"mode":2,"prev_mode":0,"enforce":1,"epoch":5,"start_ns":0,"end_ns":0,"off_pkts":4800,"would_drop":4700,"raw":[4800,4750,989,10,8,8,150,990,512,900,1000,4000,980,979],"enc":[0],"off_unver":4750,"model_sel":2,"cb_ns":51234,"cand_over":0}',
    '{"abi":8,"t":10.0,"ev":"mode","cls":3,"valid":1,"mode":2,"prev_mode":0,"enforce":1,"epoch":5,"start_ns":0,"end_ns":0,"off_pkts":0,"would_drop":0}',
    '{"abi":8,"t":10.0,"ev":"block","cls":3,"valid":0,"mode":0,"prev_mode":0,"enforce":1,"epoch":0,"start_ns":0,"end_ns":0,"off_pkts":0,"would_drop":0,"ip":"192.168.10.192"}',
    '{"abi":8,"t":10.0,"ev":"block","cls":0,"valid":0,"mode":0,"prev_mode":0,"enforce":1,"epoch":0,"start_ns":0,"end_ns":0,"off_pkts":0,"would_drop":0,"mac":"02:24:11:0a:0a:c0"}',
    '{"t":10.5,"ev":"health","state":"OK","enforce":1,"window_events":25,"invalid":0,"blocks":2,"mode_changes":1,"last_window_age_s":0.5,"ts_windows":5,"invalid_run":0,"event_drops":0,"state_update_failures":0}',
]


class LapisExporterTests(unittest.TestCase):
    def test_ingest_and_prometheus_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = exp.LapisMetricsState(ifaces=("lo",), watch_dir=tmp)
            state.reset_run_stream(pathlib.Path(tmp) / "lapis-1001-udp-r1" / "lapis-events.jsonl")
            for line in SAMPLE_LINES:
                state.ingest_line(line)
            # Simulate a second run resetting raw verdict counters -> totals must remain monotonic
            state.reset_run_stream(pathlib.Path(tmp) / "lapis-1001-syn-r1" / "lapis-events.jsonl")
            state.ingest_line(SAMPLE_LINES[0])
            text = state.render_prometheus()
            self.assertIn('lapis_verdict_packets_total{action="drop"} 9600', text)
            self.assertIn('lapis_verdict_window_delta_packets{action="drop"} 4700', text)
            self.assertIn('lapis_class_mode{class="udp"} 2', text)
            self.assertIn('lapis_class_timer_cb_ns{class="udp"} 51234', text)
            self.assertIn('lapis_blocked_entity_info{class="udp",entity="192.168.10.192"} 1', text)
            self.assertIn('lapis_blocked_entity_info{class="arp",entity="02:24:11:0a:0a:c0"} 1', text)
            self.assertIn('lapis_health_ok 1', text)

    def test_http_endpoints_and_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            jpath = pathlib.Path(tmp) / "lapis-events.jsonl"
            jpath.write_text("\n".join(SAMPLE_LINES) + "\n")
            state = exp.LapisMetricsState(ifaces=("lo",))
            stop = threading.Event()
            worker = threading.Thread(
                target=exp.replay_worker,
                args=(state, stop, str(jpath)),
                kwargs={"speed": 20.0, "loop": False},
                daemon=True,
            )
            worker.start()
            worker.join(timeout=3.0)
            srv = exp.ReusableThreadingHTTPServer(("127.0.0.1", 0), exp.make_handler(state))
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=3) as r:
                    self.assertEqual(r.status, 200)
                    body = r.read().decode("utf-8")
                    self.assertIn("lapis_enforce 1", body)
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=3) as r:
                    self.assertEqual(r.status, 200)
                    info = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(info["status"], "ok")
                    self.assertEqual(info["epoch"], 5)
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/dashboard.json", timeout=3) as r:
                    self.assertEqual(r.status, 200)
                    dash = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(dash["uid"], "lapis-xdp-console")
            finally:
                stop.set()
                srv.shutdown()
                srv.server_close()

    def test_grafana_dashboard_json_is_valid(self):
        dash = json.loads((pathlib.Path(__file__).resolve().parent / "grafana-lapis-dashboard.json").read_text())
        self.assertGreaterEqual(len(dash["panels"]), 10)
        self.assertEqual(dash["uid"], "lapis-xdp-console")


if __name__ == "__main__":
    unittest.main()
