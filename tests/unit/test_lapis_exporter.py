#!/usr/bin/env python3
"""Unit tests for LAPIS Prometheus exporter and Grafana dashboard template."""
import json
import os
import pathlib
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "deploy" / "monitoring"))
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
    @unittest.skipUnless(shutil.which("openssl"), "openssl is required for test certificates")
    def test_mutual_tls_rejects_unauthenticated_scrapes(self):
        with tempfile.TemporaryDirectory() as directory:
            cert = pathlib.Path(directory) / "cert.pem"
            key = pathlib.Path(directory) / "key.pem"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-days", "1", "-subj", "/CN=localhost",
                 "-addext", "subjectAltName=DNS:localhost",
                 "-keyout", key, "-out", cert],
                check=True, capture_output=True,
            )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.verify_mode = ssl.CERT_REQUIRED
            context.load_cert_chain(cert, key)
            context.load_verify_locations(cafile=cert)
            state = exp.LapisMetricsState(ifaces=["lo"])
            with exp.ReusableThreadingHTTPServer(
                ("127.0.0.1", 0), exp.make_handler(state), tls_context=context
            ) as server:
                thread = threading.Thread(target=server.serve_forever)
                thread.start()
                try:
                    url = f"https://localhost:{server.server_port}/metrics"
                    client = ssl.create_default_context(cafile=cert)
                    with self.assertRaises((OSError, urllib.error.URLError)):
                        urllib.request.urlopen(url, context=client, timeout=2)
                    client.load_cert_chain(cert, key)
                    with urllib.request.urlopen(url, context=client, timeout=2) as response:
                        self.assertEqual(response.status, 200)
                        self.assertIn(b"lapis_", response.read())
                finally:
                    server.shutdown()
                    thread.join(timeout=2)

    def test_http_worker_limit_and_request_deadline(self):
        handler = exp.make_handler(exp.LapisMetricsState(ifaces=("lo",)))
        with exp.ReusableThreadingHTTPServer(("127.0.0.1", 0), handler,
                                               bind_and_activate=False) as server:
            server.max_workers = 1
            address = ("127.0.0.1", 12345)
            accepted, rejected, replacement = (mock.Mock() for _ in range(3))
            mixin = exp.socketserver.ThreadingMixIn
            with mock.patch.object(mixin, "process_request") as spawn, \
                 mock.patch.object(mixin, "process_request_thread"), \
                 mock.patch.object(exp.time, "monotonic", return_value=100.0) as clock:
                server.process_request(accepted, address)
                accepted.settimeout.assert_called_once_with(server.request_timeout)
                server.process_request(rejected, address)
                rejected.close.assert_called_once_with()
                spawn.assert_called_once_with(accepted, address)

                clock.return_value += server.request_timeout - 0.1
                server.service_actions()
                accepted.shutdown.assert_not_called()
                clock.return_value = 100.0 + server.request_timeout
                server.service_actions()
                server.service_actions()
                accepted.shutdown.assert_called_once_with(socket.SHUT_RDWR)

                server.process_request(rejected, address)
                spawn.assert_called_once_with(accepted, address)
                server.process_request_thread(accepted, address)
                server.process_request(replacement, address)
                self.assertEqual(spawn.call_args_list, [mock.call(accepted, address),
                                                        mock.call(replacement, address)])

    def test_watch_pattern_selects_new_live_telemetry(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            older = root / "telemetry-old.jsonl"
            current = root / "telemetry-current.jsonl"
            lab = root / "lapis-events.jsonl"
            production = root / "lapis.jsonl"
            for when, path in enumerate((older, current, lab, production), start=1):
                path.write_text("{}\n")
                os.utime(path, (when, when))
            self.assertEqual(exp._find_latest_jsonl(root), production)
            self.assertEqual(exp._find_latest_jsonl(root, "telemetry-*.jsonl"), current)

    def test_ingest_and_prometheus_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = exp.LapisMetricsState(ifaces=("lo",), watch_dir=tmp)
            state.reset_run_stream(pathlib.Path(tmp) / "lapis-1001-udp-r1" / "lapis-events.jsonl")
            for line in SAMPLE_LINES:
                state.ingest_line(line)
            text1 = state.render_prometheus()
            self.assertIn('lapis_class_mode{class="udp"} 2', text1)
            self.assertIn('lapis_class_timer_cb_ns{class="udp"} 51234', text1)
            self.assertIn('lapis_blocks_total{class="udp"} 1', text1)
            self.assertIn('lapis_blocks_total{class="arp"} 1', text1)
            self.assertNotIn("lapis_blocked_entity_info", text1)
            self.assertNotIn("192.168.10.192", text1)
            self.assertNotIn("02:24:11:0a:0a:c0", text1)
            self.assertIn('lapis_health_ok 1', text1)
            # Simulate a second run resetting raw verdict counters -> totals must remain monotonic
            state.reset_run_stream(pathlib.Path(tmp) / "lapis-1001-syn-r1" / "lapis-events.jsonl")
            state.ingest_line(SAMPLE_LINES[0])
            text = state.render_prometheus()
            self.assertIn('lapis_verdict_packets_total{action="drop"} 9600', text)
            self.assertIn('lapis_verdict_window_delta_packets{action="drop"} 4700', text)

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
                    self.assertIn(dash["uid"], ("lapis-console", "lapis-xdp-console"))
            finally:
                stop.set()
                srv.shutdown()
                srv.server_close()

    def test_grafana_dashboard_json_is_valid(self):
        dash = json.loads((pathlib.Path(__file__).resolve().parents[2] / "deploy" / "monitoring" / "grafana_lapis_dashboard.json").read_text())
        self.assertGreaterEqual(len(dash["panels"]), 10)
        self.assertIn(dash["uid"], ("lapis-console", "lapis-xdp-console"))
        model_panel = next(p for p in dash["panels"] if p.get("id") == 2)
        mappings = model_panel["fieldConfig"]["defaults"]["mappings"][0]["options"]
        self.assertEqual([mappings[str(i)]["text"] for i in range(7)], list(exp.MODEL_NAMES))
        variables = {var["name"]: var for var in dash["templating"]["list"]}
        self.assertIn('job="$source"', variables["instance"]["definition"])
        self.assertIn('instance="$instance"', variables["iface"]["definition"])
        for panel in dash["panels"]:
            for target in panel.get("targets", []):
                self.assertIn('instance="$instance"', target["expr"])
                self.assertNotRegex(target["expr"], r"ens18|ens20")
                self.assertNotRegex(target["expr"], r"lapis_host_(cpu|mem)_|node1|node3")
        throughput = next(p for p in dash["panels"] if p.get("id") == 8)
        self.assertIn('iface=~"$iface"', throughput["targets"][0]["expr"])

    def test_reset_stream_clears_stale_gauges(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = exp.LapisMetricsState(ifaces=("lo",), watch_dir=tmp)
            state.reset_run_stream(pathlib.Path(tmp) / "run1" / "lapis-events.jsonl")
            for line in SAMPLE_LINES:
                state.ingest_line(line)
            self.assertEqual(state.model_id, 2)
            self.assertEqual(sum(state.blocks_total.values()), 2)
            state.reset_run_stream(pathlib.Path(tmp) / "run2" / "lapis-events.jsonl")
            self.assertEqual(state.model_id, 0)
            self.assertEqual(state.enforce, 0)
            self.assertEqual(state.class_state["udp"]["mode"], 0)
            self.assertEqual(sum(state.blocks_total.values()), 2)
            # Monotonic counters remain preserved across stream switch
            self.assertEqual(state.verdict_totals["drop"], 4800)

    def test_multi_node_cpu_and_memory_export(self):
        state = exp.LapisMetricsState(ifaces=("lo",))
        state.update_host_sample("node1", (1000, 600), 0.45)
        state.update_host_sample("node1", (1200, 700), 0.50)  # active=(200-100)/200 = 0.5000
        state.update_host_sample("node3", (2000, 1800), 0.25)
        state.update_host_sample("node3", (2200, 1980), 0.25)  # active=(200-180)/200 = 0.1000
        text = state.render_prometheus()
        self.assertIn('lapis_host_cpu_util_ratio{node="node1",role="Generator"} 0.5000', text)
        self.assertIn('lapis_host_cpu_util_ratio{node="node2",role="LAPIS NIPS"}', text)
        self.assertIn('lapis_host_cpu_util_ratio{node="node3",role="Server"} 0.1000', text)
        self.assertIn('lapis_host_mem_used_ratio{node="node1",role="Generator"} 0.5000', text)
        self.assertIn('lapis_host_mem_used_ratio{node="node3",role="Server"} 0.2500', text)

    def test_eval_summaries_and_breaking_point_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cdir = root / "compare_v2"
            cdir.mkdir()
            (cdir / "comparison_summary.json").write_text(json.dumps({
                "runs": [{
                    "run_id": "lapis-4004-syn-r1",
                    "arm": "syn",
                    "profile": "syn",
                    "engine": "lapis-rf",
                    "status": "PASS",
                    "xdp_removed_ratio": 0.9912,
                    "forwarded_ratio": 0.0088,
                    "target_cpu_util_pct": 5.4,
                    "node1_host_target": {"cpu_util_pct": 12.1},
                    "node3_host_target": {"cpu_util_pct": 1.3},
                    "engine_proc": {"rss_mb": 11.2},
                    "lapis_events": {"cb_ns_p95": 42000.0, "ttm_ms": 1250.0},
                    "benign_impact": {
                        "min_target_success_rate": 0.985,
                        "mean_p95_delta_ms": 0.45,
                        "protocols": {"http": {"p95_delta_ms": 1.2, "target_p95_ms": 5.2}},
                    },
                }]
            }))
            bdir = root / "breaking_point"
            bdir.mkdir()
            (bdir / "breaking_summary.json").write_text(json.dumps([{
                "run_id": "bp-syn-max-lapis-prop-rf",
                "profile": "syn",
                "engine": "lapis-prop-rf",
                "target_pps": 0,
                "tx_achieved_pps": 661527.1,
                "n2_rx_pps_avg": 650449.1,
                "n2_fwd_pps_avg": 108.6,
                "n2_rx_drop_tot": 39000000,
                "n2_softnet_drop_tot": 0,
                "n2_cpu_avg": 27.71,
                "n2_cpu_peak": 41.2,
                "n3_cpu_pct": 2.5,
                "eng_rss_mb": 11.4,
                "lapis": {"cb_ns_p95": 55000},
                "benign": {"min_sr_pct": 95.0, "max_p95_ms": 612.0},
            }]))
            state = exp.LapisMetricsState(ifaces=("lo",), eval_dir=str(root))
            text = state.render_prometheus()
            self.assertIn('lapis_eval_runs_total{suite="compare_v2",step="step1_compare"} 1', text)
            self.assertIn('lapis_eval_runs_total{suite="breaking_point",step="step5_breaking_point"} 1', text)
            self.assertIn('model="PC-RF"', text)
            self.assertIn('model="WM-RF"', text)
            self.assertIn('target_pps="max"', text)
            self.assertIn('lapis_eval_mitigation_ratio{', text)
            self.assertIn('lapis_eval_node2_cpu_pct{', text)
            self.assertIn('lapis_eval_benign_min_sr{', text)
            rdir = cdir / "lapis-4004-syn-r1"
            (rdir / "lapis").mkdir(parents=True)
            (rdir / "lapis" / "ingress.pcap").write_bytes(b"pcap-in")
            (rdir / "compare.json").write_text(json.dumps({
                "per_source": {"192.168.10.10": {"offered": 100, "forwarded": 2}},
                "lapis_kernel_drops": {"ingress": 0, "egress": 0},
                "calibrate_kernel_drops": {"ingress": 0, "egress": 0},
                "lapis_class_totals": {"tcp": {"off_pkts": 100, "would_drop": 98}},
            }))
            ds, rows = exp.collect_eval_dataset(root, include_compare_detail=True)
            self.assertEqual(ds["total_runs"], 2)
            self.assertEqual(len(rows), 2)
            cmp_run = ds["steps"]["step1_compare"]["runs"][0]
            self.assertEqual(cmp_run["compare_detail"]["per_source"]["192.168.10.10"]["forwarded"], 2)
            self.assertEqual(cmp_run["pcap_files"][0]["rel_path"], "lapis/ingress.pcap")

            srv = exp.ReusableThreadingHTTPServer(("127.0.0.1", 0), exp.make_handler(state))
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/all_steps_eval_complete.json", timeout=3) as r:
                    self.assertEqual(r.status, 200)
                    body = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(body["total_runs"], 2)
                    self.assertIn("compare_detail", body["steps"]["step1_compare"]["runs"][0])
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/metrics",
                    headers={"Accept-Encoding": "gzip"},
                )
                with urllib.request.urlopen(req, timeout=3) as r:
                    import gzip as _gzip
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.headers.get("Content-Encoding"), "gzip")
                    plain = _gzip.decompress(r.read()).decode("utf-8")
                    self.assertIn("lapis_eval_runs_total", plain)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_ingest_tolerates_malformed_fields_and_non_dicts(self):
        state = exp.LapisMetricsState(ifaces=("lo",))
        state.ingest_line("[]")
        state.ingest_line('{"ev":"verdict","epoch":"bad","rx":null,"pass":"x","d_drop":"bad"}')
        state.ingest_line('{"ev":"window","cls":"bad","raw":"not-a-list"}')
        state.ingest_line('{"ev":"window","cls":3,"raw":["bad",2],"mode":"x"}')
        state.ingest_line('{"ev":"mode","cls":2,"prev_mode":"weird","mode":"x"}')
        state.ingest_line('{"ev":"health","state":"OK","event_drops":"bad","invalid":null}')
        self.assertEqual(state.events_processed, 5)
        self.assertEqual(state.health_ok, 1)

    def test_ingest_and_replay_skip_invalid_json_numbers(self):
        invalid = (
            '{"ev":"verdict","drop":Infinity}',
            '{"ev":"verdict","drop":1e400}',
            '{"ev":"verdict","drop":NaN}',
        )
        state = exp.LapisMetricsState(ifaces=("lo",))
        for line in invalid:
            self.assertIsNone(state.ingest_line(line))
        self.assertEqual(state.events_processed, 0)
        with tempfile.TemporaryDirectory() as tmp:
            log = pathlib.Path(tmp) / "telemetry.jsonl"
            log.write_text("\n".join((*invalid, SAMPLE_LINES[0])) + "\n")
            exp.replay_worker(state, threading.Event(), log, loop=False)
        self.assertEqual(state.events_processed, 1)
        self.assertEqual(state.verdict_totals["drop"], 4800)

    def test_ingest_tolerates_json_decoder_limits(self):
        state = exp.LapisMetricsState(ifaces=("lo",))
        for error in (ValueError, RecursionError):
            with mock.patch.object(exp.json, "loads", side_effect=error):
                self.assertIsNone(state.ingest_line(SAMPLE_LINES[0]))
        self.assertEqual(state.events_processed, 0)

    def test_tail_worker_handles_truncation(self):
        with tempfile.TemporaryDirectory() as tmp:
            jpath = pathlib.Path(tmp) / "lapis-events.jsonl"
            jpath.write_text(SAMPLE_LINES[0] + "\n" + SAMPLE_LINES[1] + "\n")
            state = exp.LapisMetricsState(ifaces=("lo",))
            stop = threading.Event()
            t = threading.Thread(
                target=exp.tail_worker,
                args=(state, stop),
                kwargs={"jsonl_path": str(jpath), "poll_s": 0.05},
                daemon=True,
            )
            t.start()
            try:
                deadline = os.times().elapsed + 3.0
                while os.times().elapsed < deadline and state.verdict_totals["rx"] < 5000:
                    stop.wait(0.05)
                self.assertEqual(state.verdict_totals["rx"], 5000)
                # Truncate and write smaller new run
                jpath.write_text('{"t":1.0,"ev":"verdict","epoch":1,"rx":25,"pass":20,"drop":5,"tx":0,"aborted":0,"redirect":0}\n')
                deadline = os.times().elapsed + 3.0
                while os.times().elapsed < deadline and state.verdict_totals["rx"] < 5025:
                    stop.wait(0.05)
                self.assertEqual(state.verdict_totals["rx"], 5025)
            finally:
                stop.set()
                t.join(timeout=2.0)

    def test_tail_worker_waits_for_complete_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "lapis-events.jsonl"
            line = SAMPLE_LINES[0]
            path.write_text(line[:40])
            state = exp.LapisMetricsState(ifaces=("lo",))
            stop = mock.Mock(wraps=threading.Event())

            def finish_record(_):
                self.assertEqual(state.events_processed, 0)
                with path.open("a") as stream:
                    stream.write(line[40:] + "\n")
                stop.wait.side_effect = lambda _: stop.set()

            stop.wait.side_effect = finish_record
            exp.tail_worker(state, stop, jsonl_path=path)
            self.assertEqual(state.events_processed, 1)
            self.assertEqual(state.verdict_totals["rx"], 5000)

    def test_tail_worker_preserves_cursor_after_read_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "lapis-events.jsonl"
            line = (SAMPLE_LINES[0] + "\n").encode()
            path.write_bytes(line + b'{"ev":"verdict","epoch":6,"rx":5001}\n')
            state = exp.LapisMetricsState(ifaces=("lo",))
            stop = mock.Mock(wraps=threading.Event())
            cycles = 0

            def wait_for_retry(_):
                nonlocal cycles
                cycles += 1
                if cycles == 2:
                    stop.set()

            stop.wait.side_effect = wait_for_retry
            with path.open("rb") as initial, path.open("rb") as reopened:
                failed = mock.Mock(wraps=initial)
                failed.readline.side_effect = [line, OSError("Temporary read error")]
                with mock.patch.object(exp, "open", side_effect=[failed, reopened], create=True), \
                     mock.patch.object(exp.sys, "stderr"):
                    exp.tail_worker(state, stop, jsonl_path=path)
            self.assertEqual(state.events_processed, 2)
            self.assertEqual(state.verdict_totals["rx"], 5001)

    def test_tail_checkpoint_resumes_and_rejects_rotated_or_rewritten_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "lapis.jsonl"
            checkpoint = pathlib.Path(tmp) / "offset.json"
            first = '{"ev":"verdict","epoch":1,"rx":25}\n'
            second = '{"ev":"verdict","epoch":2,"rx":30}\n'

            def run_once():
                state = exp.LapisMetricsState(ifaces=("lo",))
                stop = mock.Mock(wraps=threading.Event())
                stop.wait.side_effect = lambda _: stop.set()
                exp.tail_worker(state, stop, jsonl_path=path, state_file=checkpoint)
                self.assertEqual(state.active_source, str(path))
                return state.events_processed, state.verdict_totals["rx"]

            path.write_text(first + second[:20])
            self.assertEqual(run_once(), (1, 25))
            self.assertEqual(json.loads(checkpoint.read_text())["offset"], len(first))
            with path.open("a") as stream:
                stream.write(second[20:])
            self.assertEqual(run_once(), (1, 5))
            self.assertEqual(run_once(), (0, 0))

            # Copytruncate can regrow beyond the old offset before the next poll.
            rewritten = first.replace("25", "12") + second.replace("30", "19")
            path.write_text(rewritten + " " * 80)
            self.assertEqual(run_once(), (2, 19))

            path.rename(path.with_suffix(".old"))
            path.write_text(first + second)
            self.assertEqual(run_once(), (2, 11))

    def test_poll_remote_node_rejects_flag_injection(self):
        self.assertEqual(exp._poll_remote_node("-oProxyCommand=id"), (None, None))
        self.assertEqual(exp._poll_remote_node(""), (None, None))

    def test_compare_detail_blocks_path_traversal_and_status_respects_zero_tx(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            outside = root / "outside"
            outside.mkdir()
            (outside / "compare.json").write_text('{"secret": 1}')
            suite_dir = root / "compare_v2"
            suite_dir.mkdir()
            cmp_res, pcaps = exp._load_run_compare_detail(suite_dir, {"run_id": "../outside", "run_dir": str(outside)})
            self.assertIsNone(cmp_res)
            self.assertEqual(pcaps, [])

            norm_fail = exp._normalize_eval_run("breaking_point", {
                "run_id": "bp-zero", "engine": "lapis-r", "tx_achieved_pps": 0.0,
                "engine_proc": {"rss_mb": 8.0, "hwm_mb": 12.5},
            })
            self.assertEqual(norm_fail["status"], "FAIL")
            self.assertEqual(norm_fail["engine_rss_mb"], 12.5)

    def test_abi15_macro_engine_maps_to_model_id(self):
        state = exp.LapisMetricsState(ifaces=["lo"])
        state.ingest_line('{"abi":15,"ev":"window","cls":2,"valid":1,"mode":0,"prev_mode":0,"enforce":1,"epoch":7,"macro_engine":"hst"}')
        self.assertEqual((state.model_id, state.model_name), (4, "HST"))
        self.assertIn('model="HST"', state.render_prometheus())
        state.ingest_line('{"abi":15,"ev":"window","cls":2,"valid":1,"mode":0,"prev_mode":0,"enforce":1,"epoch":8,"macro_engine":"loda"}')
        self.assertEqual((state.model_id, state.model_name), (5, "LODA"))
        self.assertIn('model="LODA"', state.render_prometheus())
        state.ingest_line('{"abi":15,"ev":"window","cls":2,"valid":1,"mode":0,"prev_mode":0,"enforce":1,"epoch":9,"macro_engine":"r-plus"}')
        self.assertEqual((state.model_id, state.model_name), (0, "Rule"))


if __name__ == "__main__":
    unittest.main()
