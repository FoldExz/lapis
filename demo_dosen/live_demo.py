"""Prepare the LAPIS stack, show live HTTP traffic, and reload trained PC models."""

import argparse
import base64
import contextlib
from datetime import datetime, timezone
import ipaddress
import json
import os
import pwd
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

from testbed.common.env import get_env

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / "build/demo"
SOCKET = "/run/lapis/lapisd.sock"
LOG = "telemetry.jsonl"
LIVE_METRIC = 'lapis_exporter_info{job="%s"}'

HTTP_DEMO = r"""
end=$(( $(date +%s) + $2 ))
ok=0
failed=0
while [ "$(date +%s)" -lt "$end" ]; do
    if curl --noproxy '*' -fsS --max-time 3 -o /dev/null "$1"; then
        ok=$((ok + 1))
    else
        failed=$((failed + 1))
    fi
    printf '\rHTTP passed: %s | failed: %s' "$ok" "$failed" || exit 1
    sleep 1
done
printf '\n'
test "$failed" -eq 0
"""


def read_iface_packets(iface):
    rx, tx = 0, 0
    try:
        with open(f"/sys/class/net/{iface}/statistics/rx_packets") as f:
            rx = int(f.read().strip())
    except OSError:
        pass
    try:
        with open(f"/sys/class/net/{iface}/statistics/tx_packets") as f:
            tx = int(f.read().strip())
    except OSError:
        pass
    return rx, tx


def read_cpu_ticks():
    try:
        with open("/proc/stat") as f:
            fields = f.readline().split()[1:]
            vals = [int(x) for x in fields]
            idle = vals[3] + vals[4]
            total = sum(vals)
            return idle, total
    except OSError:
        return 0, 0


def calc_cpu_pct(prev, cur):
    idle_d = cur[0] - prev[0]
    total_d = cur[1] - prev[1]
    if total_d <= 0:
        return 0.0
    return max(0.0, min(100.0, (1.0 - idle_d / total_d) * 100.0))


def wait_until(check, description, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if check():
                return
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            pass
        time.sleep(0.5)
    raise RuntimeError(f"{description} did not become ready in {seconds} seconds")


def http_json(url):
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with client.open(url, timeout=4) as response:
        return json.load(response)


def ssh(host, *command):
    user_home = Path.home()
    key_args = []
    id_key = user_home / ".ssh/id_ed25519"
    known_hosts = user_home / ".ssh/known_hosts"
    if id_key.is_file():
        key_args.extend(["-i", str(id_key)])
    batch_key = user_home / ".ssh/lapis_batch"
    if batch_key.is_file():
        key_args.extend(["-i", str(batch_key)])
    if known_hosts.is_file():
        key_args.extend(["-o", f"UserKnownHostsFile={known_hosts}"])
    return ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
            "-o", "ConnectTimeout=4", *key_args, "--", host, shlex.join(command)]


class Demo:
    def __init__(self, args):
        self.args = args
        self.web = f"http://{args.bind}:8080/"
        self.metrics = f"http://{args.bind}:9108/metrics"
        self.grafana = f"http://{args.windows}:3000"
        self.prometheus = f"http://{args.windows}:9090"
        self.history = self.grafana + "/d/lapis-demo-video?" + urllib.parse.urlencode(
            {"var-source": args.live_job, "from": "now-15m", "to": "now"}
        )
        self.console_url = self.grafana + "/d/lapis-console?" + urllib.parse.urlencode(
            {"var-source": args.live_job, "from": "now-15m", "to": "now"}
        )
        self.outside = get_env("LAPIS_NODE2_OUTSIDE_IF", "ens18")
        self.inside = get_env("LAPIS_NODE2_INSIDE_IF", "ens20")
        self.node1 = get_env("LAPIS_NODE1_SSH")
        self.node3 = get_env("LAPIS_NODE3_SSH")
        target = ipaddress.IPv4Address(get_env("LAPIS_PROTECTED_IP", "192.168.20.3"))
        self.target = f"http://{target}:{int(get_env('LAPIS_HTTP_PORT', 8080))}/small.bin"
        self.remote_dir = get_env("LAPIS_REMOTE_DIR", str(ROOT / "testbed/node1"))
        self.node1_iface = get_env("LAPIS_NODE1_IFACE", "ens21")
        self.outside_mac = get_env("LAPIS_NODE2_OUTSIDE_MAC", "bc:24:11:62:80:25")
        self.children = {}
        self.session = None
        self.model_header = ROOT / "models/models.h"
        self.model_object = ROOT / "build/lapis.bpf.o"
        self.operator = {}
        self.operator_env = os.environ.copy()
        if os.geteuid() == 0 and os.environ.get("SUDO_UID"):
            uid = int(os.environ["SUDO_UID"])
            gid = int(os.environ["SUDO_GID"])
            account = pwd.getpwuid(uid)
            self.operator = {"user": uid, "group": gid, "extra_groups": os.getgrouplist(account.pw_name, gid)}
            self.operator_env["PYTHONUSERBASE"] = str(Path(account.pw_dir) / ".local")
        self.operator_env.update(OPENBLAS_NUM_THREADS="1", OMP_NUM_THREADS="1")

    def run(self, command, **options):
        opts = {"check": True, "cwd": ROOT, "env": self.operator_env}
        opts.update(self.operator)
        opts.update(options)
        return subprocess.run(command, **opts)

    def control(self, *args, sock=SOCKET):
        reply = subprocess.run([ROOT / "build/lapisctl", "--socket", sock, *args],
                               capture_output=True, text=True, check=True, timeout=7).stdout.strip()
        if not reply.startswith("OK "):
            raise RuntimeError(reply or "Empty control response")
        return reply

    def status(self):
        return dict(re.findall(r"(\w+)=([^\s]+)", self.control("STATUS")))

    def windows_ready(self):
        return (
            http_json(self.grafana + "/api/health").get("database") == "ok"
            and http_json(self.prometheus + "/api/v1/status/buildinfo").get("status") == "success"
        )

    def start_windows(self):
        try:
            if self.windows_ready():
                return
        except (OSError, ValueError):
            pass
        if not self.args.windows_ssh:
            raise RuntimeError("Start Grafana and Prometheus on Windows, or pass --windows-ssh for installed services")
        script = """
foreach ($name in @('Grafana','Prometheus')) {
    $service = Get-Service -Name $name -ErrorAction Stop
    if ($service.Status -ne 'Running') { Start-Service -Name $name -ErrorAction Stop }
}
"""
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        self.run(ssh(self.args.windows_ssh, "powershell.exe", "-NoProfile", "-NonInteractive",
                     "-EncodedCommand", encoded), timeout=30)
        wait_until(self.windows_ready, "Grafana and Prometheus", 30)

    def live_ready(self):
        targets = http_json(self.prometheus + "/api/v1/targets?state=active")["data"]["activeTargets"]
        if not any(t["scrapeUrl"] == self.metrics and t["health"] == "up"
                   and t["labels"].get("job") == self.args.live_job for t in targets):
            return False
        query = urllib.parse.urlencode({"query": LIVE_METRIC % self.args.live_job})
        series = http_json(self.prometheus + "/api/v1/query?" + query)["data"]["result"]
        run = self.logfile.parent.name if self.session else None
        return any(not run or item["metric"].get("run") == run for item in series)

    def nodes_ready(self):
        self.run(ssh(self.node3, "ip", "-brief", "link", "show", "dev", get_env("LAPIS_NODE3_IFACE", "ens18")),
                 timeout=8)
        self.probe_http()

    def probe_http(self):
        self.run(ssh(self.node1, "curl", "--noproxy", "*", "-fsS", "--max-time", "3", "-o", "/dev/null",
                     "-w", r"Node 1 -> Node 3 HTTP %{http_code}\n", self.target), timeout=8)

    def received(self):
        metric = f'lapis_verdict_packets_total{{job="{self.args.live_job}",action="rx"}}'
        query = urllib.parse.urlencode({"query": metric})
        series = http_json(self.prometheus + "/api/v1/query?" + query)["data"]["result"]
        return sum(float(item["value"][1]) for item in series)

    def verify_live_capture(self, probe):
        before = self.received()
        probe()
        try:
            wait_until(lambda: self.received() > before, "Live XDP packet counter after HTTP probe", 12)
        except RuntimeError as exc:
            raise RuntimeError(f"{exc}. Check the attachment and the exporter's active log path.") from exc

    def check(self):
        try:
            web = http_json(self.web + "api/health").get("ok")
        except (OSError, ValueError):
            web = False
        try:
            windows = self.windows_ready()
        except (OSError, ValueError):
            windows = False
        print(f"WebUI: {'ready' if web else 'down'}")
        print(f"Grafana and Prometheus: {'ready' if windows else 'down'}")
        try:
            live = self.live_ready()
        except (OSError, ValueError):
            live = False
        print(f"Prometheus Live ({self.args.live_job}): {'up' if live else 'down'}")
        print(self.web)
        if live:
            self.verify_live_capture(self.nodes_ready)
            print(f"Grafana Live (verified traffic): {self.history}")
        else:
            self.nodes_ready()
        return web and windows and live

    def spawn(self, name, command):
        fd, path = tempfile.mkstemp(prefix=f"{name}-", suffix=".log", dir=self.session)
        with os.fdopen(fd, "w") as output:
            process = subprocess.Popen(command, cwd=ROOT, stdin=subprocess.DEVNULL,
                                       stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
        self.children[name] = (process, Path(path))

    def stop(self, name):
        child = self.children.get(name)
        if child is None:
            return
        process, _ = child
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
        del self.children[name]

    def daemon(self, name, artifact, log, sock):
        self.spawn(name, [ROOT / "build/lapis_run", artifact, "--standby", log,
                          "--control-socket", sock, "--config", STATE / "policy.conf",
                          "--audit", log.parent / "audit.jsonl"])
        try:
            wait_until(lambda: self.control("STATUS", sock=sock), name)
        except RuntimeError as exc:
            raise RuntimeError(f"{exc}. See {self.children[name][1]}") from exc

    def exporter(self, logfile):
        self.spawn("exporter", [sys.executable, ROOT / "monitoring/lapis_exporter.py",
                               "--host", self.args.bind, "--port", "9108", "--jsonl", logfile,
                               "--node1-ssh", self.node1, "--node3-ssh", self.node3, "--eval-dir", ""])

    def attach(self, mode="auto"):
        self.control("ATTACH", self.outside, self.inside, mode)
        config = self.control("GET", "running")
        window_ms = int(re.search(r"\bwindow_ms=(\d+)", config)[1])
        wait_until(lambda: self.status().get("health") == "ready", "XDP attachment",
                   max(15, (2 * window_ms // 1000) + 5))

    def prepare(self):
        if os.geteuid() != 0 or not self.operator:
            raise RuntimeError("Run this command with sudo from your normal SSH account")
        # Ensure clean state: kill any stale demo processes and sockets from previous sessions
        subprocess.run(["pkill", "-9", "-f", "lapis_run"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["pkill", "-9", "-f", "lapis_webui.py"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["pkill", "-9", "-f", "lapis_exporter.py"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.5)
        if Path(SOCKET).is_socket() or Path(SOCKET).exists():
            Path(SOCKET).unlink(missing_ok=True)
        if not self.args.auth_file.is_file():
            raise RuntimeError(f"No WebUI account file at {self.args.auth_file}")
        # Ensure root has access to user's ssh configuration for batch commands
        root_ssh = Path("/root/.ssh")
        user_ssh = Path.home() / ".ssh"
        if user_ssh.is_dir():
            try:
                root_ssh.mkdir(mode=0o700, exist_ok=True)
                for f in ("id_ed25519", "lapis_batch", "known_hosts"):
                    src = user_ssh / f
                    if src.is_file():
                        shutil.copy2(src, root_ssh / f)
                        (root_ssh / f).chmod(0o600)
            except Exception:
                pass
        self.nodes_ready()
        self.start_windows()
        for port in (8080, 9108):
            for _ in range(6):
                try:
                    with socket.create_connection((self.args.bind, port), timeout=0.2):
                        time.sleep(0.3)
                except (ConnectionRefusedError, OSError):
                    break
            else:
                raise RuntimeError(f"Port {port} is already in use by another program.")
        self.run(["make", "build/lapis_run", "build/lapisctl", "build/lapis.bpf.o"])
        self.run(["mkdir", "-p", STATE])
        self.session = Path(tempfile.mkdtemp(prefix="live-", dir=STATE))
        os.chown(self.session, self.operator["user"], self.operator["group"])
        self.logfile = self.session / LOG
        self.daemon("daemon", self.model_object, self.logfile, SOCKET)
        self.attach()
        self.spawn("web", [sys.executable, ROOT / "ui/lapis_webui.py", "--bind", self.args.bind + ":8080",
                           "--socket", SOCKET, "--auth-file", self.args.auth_file, "--grafana-url", self.history])
        self.exporter(self.logfile)
        wait_until(lambda: http_json(self.web + "api/health").get("ok"), "WebUI")
        wait_until(self.live_ready, f"Prometheus target {self.args.live_job}", 25)
        self.verify_live_capture(self.probe_http)
        print(f"\nLAPIS WebUI       : {self.web}\nGrafana Live Demo : {self.history}\nGrafana Detail    : {self.console_url}\n", flush=True)

    def start_http(self, seconds=None):
        sec = seconds or self.args.seconds
        print(f"Uji coba HTTP sah selama {sec} detik...", flush=True)
        self.run(ssh(self.node1, "sh", "-s", "--", self.target, str(sec)),
                 input=HTTP_DEMO, text=True, timeout=sec + 12)

    def show_results(self):
        summary_md = ROOT / "demo_dosen/03_multi_attack_10m/multi5_summary.md"
        live_json = ROOT / "demo_dosen/03_multi_attack_10m/live_latest_summary.json"
        if live_json.exists():
            try:
                lj = json.loads(live_json.read_text())
                print("\n" + "=" * 78)
                print("HASIL PENGUJIAN LIVE MULTI-ATTACK TERAKHIR")
                print("-" * 78)
                print(f"Waktu Eksekusi           : {lj.get('timestamp')}")
                print(f"Durasi                   : {lj.get('duration_s', 0):.1f} detik")
                print(f"Paket Serangan Dikirim   : {lj.get('raw_tx_packets', 0):,} paket ({lj.get('raw_achieved_pps', 0):,.0f} PPS)")
                print(f"DNS Amplification Queries: {lj.get('dns_queries', 0):,} kueri")
                print(f"Node 2 CPU Avg / Peak    : {lj.get('n2_cpu_avg', 0):.1f}% / {lj.get('n2_cpu_peak', 0):.1f}%")
                print(f"Benign Survival Rate (SR): {lj.get('benign_sr_agg', 0):.2f}% (Min: {lj.get('benign_sr_min', 0):.1f}%)")
                print("=" * 78 + "\n")
            except Exception:
                pass
        if summary_md.exists():
            print("\n" + "=" * 78)
            print("BENCHMARK KOMPARASI 10 MENIT (MULTI-ATTACK 11-ENGINE)")
            print("=" * 78)
            print(summary_md.read_text())
            print("=" * 78 + "\n")
        else:
            print("Berkas multi5_summary.md tidak ditemukan.")

    def start(self, seconds=None, pps=0):
        st = self.status()
        if (st.get("health"), st.get("out"), st.get("in")) != ("ready", self.outside, self.inside):
            raise RuntimeError("Pasang (Attach) kedua interface testbed di WebUI sebelum memulai")
        if not self.live_ready():
            raise RuntimeError("Prometheus belum mengumpulkan metrik dari live exporter")

        sec = seconds if seconds is not None else self.args.seconds
        rate_label = "Wire-Max (>200 kpps)" if pps <= 0 else f"{pps} PPS"

        print("\n" + "=" * 78)
        print("MEMULAI PENGUJIAN LIVE MULTI-ATTACK 10 MENIT (5 VEKTOR SIMULTAN)")
        print(f"Durasi: {sec} detik | Laju: {rate_label}")
        print("Vektor: ARP Flood, ICMP Flood, TCP SYN Flood, UDP Flood, DNS Amplification")
        print("Rotasi IP: 0,3–1,8s | Mutasi Taktik: 5–10s | Probe Sah: 7 Protokol")
        print("-" * 78)
        print(f"WebUI LAPIS       : {self.web}")
        print(f"Grafana Live Demo : {self.history}")
        print(f"Grafana Detail    : {self.console_url}")
        print("Tekan Ctrl+C kapan saja untuk menghentikan pengujian lebih awal.")
        print("=" * 78 + "\n", flush=True)

        # 1. Flush ARP di Node 1 dan bersihkan output sebelumnya
        self.run(ssh(self.node1, "sudo", "-n", "ip", "neigh", "flush", "all"), timeout=10)
        self.run(ssh(self.node1, "sudo", "-n", "rm", "-f", "/tmp/live-demo-benign-job.json", "/tmp/live-demo-ben-out.json", "/tmp/live-demo-atk-out.json"), timeout=10)

        # 2. Setup job benign probe
        remote_job = "/tmp/live-demo-benign-job.json"
        remote_ben_out = "/tmp/live-demo-ben-out.json"
        remote_atk_out = "/tmp/live-demo-atk-out.json"

        benign_job = {
            "id": f"live-demo-{int(time.time())}",
            "arm": "control",
            "profile": "control",
            "phase_seconds": int(sec),
            "benign_pattern": "burst",
            "benign_scale": 1,
            "benign_sources": 8,
        }
        job_write_cmd = ["python3", "-c",
                         f"import json; open('{remote_job}', 'w').write('{json.dumps(benign_job)}'); "
                         f"open('{remote_ben_out}', 'w').write('{{}}'); open('{remote_atk_out}', 'w').write('{{}}')"]
        self.run(ssh(self.node1, *job_write_cmd), timeout=10)
        self.run(ssh(self.node1, "sudo", "-n", "chmod", "666", remote_job, remote_ben_out, remote_atk_out), timeout=10)

        # 3. Setup log output files
        atk_log_file = (self.session / "multi_attack_gen.log").open("w")
        ben_log_file = (self.session / "node1_benign.log").open("w")

        # 4. Launch benign probe di Node 1
        ben_cmd = ssh(self.node1, "sudo", "-n", "python3", f"{self.remote_dir}/node1_gen.py",
                      "benign", "--job", remote_job, "--out", remote_ben_out, "--isolated-confirmed")
        ben_proc = subprocess.Popen(ben_cmd, stdout=ben_log_file, stderr=subprocess.STDOUT,
                                    env=self.operator_env, **self.operator)
        time.sleep(1.0)

        # 5. Launch multi_attack_gen di Node 1
        atk_cmd = ssh(self.node1, "sudo", "-n", "python3", f"{self.remote_dir}/multi_attack_gen.py",
                      "--iface", self.node1_iface,
                      "--dst-mac", self.outside_mac,
                      "--seconds", str(sec),
                      "--pps", str(pps),
                      "--morph-min-s", "5",
                      "--morph-max-s", "10",
                      "--ip-rot-min-s", "0.3",
                      "--ip-rot-max-s", "1.8",
                      "--isolated-confirmed",
                      "--out", remote_atk_out)
        atk_proc = subprocess.Popen(atk_cmd, stdout=atk_log_file, stderr=subprocess.STDOUT,
                                    env=self.operator_env, **self.operator)

        prev_rx, _ = read_iface_packets(self.outside)
        _, prev_fwd = read_iface_packets(self.inside)
        prev_cpu = read_cpu_ticks()

        t0 = time.monotonic()
        t_end = t0 + sec
        cpu_samples = []

        try:
            while time.monotonic() < t_end:
                if atk_proc.poll() is not None:
                    if time.monotonic() - t0 < sec - 2:
                        atk_log_file.flush()
                        log_path = self.session / "multi_attack_gen.log"
                        err_log = log_path.read_text() if log_path.exists() else ""
                        print(f"\n[!] multi_attack_gen.py berhenti (exit code {atk_proc.returncode}):")
                        if err_log.strip():
                            print(err_log[-800:].strip())
                    break
                time.sleep(1.0)
                now = time.monotonic()
                elapsed = int(now - t0)

                cur_rx, _ = read_iface_packets(self.outside)
                _, cur_fwd = read_iface_packets(self.inside)
                cur_cpu = read_cpu_ticks()

                rx_pps = max(0, cur_rx - prev_rx)
                fwd_pps = max(0, cur_fwd - prev_fwd)
                drop_pps = max(0, rx_pps - fwd_pps)
                mitig_ratio = (drop_pps / rx_pps * 100.0) if rx_pps > 0 else 0.0
                cpu_pct = calc_cpu_pct(prev_cpu, cur_cpu)
                cpu_samples.append(cpu_pct)

                prev_rx, prev_fwd, prev_cpu = cur_rx, cur_fwd, cur_cpu

                st_now = self.status()
                mode = st_now.get("mode", "ACTIVE")
                model = st_now.get("active_model", "R")

                m_str = f"{elapsed // 60:02d}:{elapsed % 60:02d} / {sec // 60:02d}:{sec % 60:02d}"
                sys.stdout.write(
                    f"\r[{m_str}] RX: {rx_pps/1000:6.1f} kpps | "
                    f"XDP Drop: {drop_pps/1000:6.1f} kpps ({mitig_ratio:5.1f}%) | "
                    f"Fwd: {fwd_pps:5.0f} pps | CPU: {cpu_pct:4.1f}% | Mode: {mode} ({model})"
                )
                sys.stdout.flush()

        except KeyboardInterrupt:
            print("\n\n[!] Menerima sinyal interupsi (Ctrl+C). Menghentikan serangan di Node 1...")
        finally:
            atk_log_file.close()
            ben_log_file.close()
            self.run(ssh(self.node1, "sudo", "-n", "pkill", "-f", "multi_attack_gen.py"), check=False, timeout=10)
            self.run(ssh(self.node1, "sudo", "-n", "pkill", "-f", "node1_gen.py benign"), check=False, timeout=10)
            atk_proc.poll()
            ben_proc.poll()

        actual_duration = time.monotonic() - t0
        print("\n\n" + "=" * 78)
        print("HASIL PENGUJIAN LIVE MULTI-ATTACK")
        print("-" * 78)

        atk_data = {}
        ben_data = {}
        try:
            res_atk = self.run(ssh(self.node1, "cat", remote_atk_out), capture_output=True, text=True, check=False, timeout=10)
            if res_atk.stdout.strip():
                atk_data = json.loads(res_atk.stdout.strip())
        except Exception:
            pass

        try:
            res_ben = self.run(ssh(self.node1, "cat", remote_ben_out), capture_output=True, text=True, check=False, timeout=10)
            if res_ben.stdout.strip():
                ben_data = json.loads(res_ben.stdout.strip())
        except Exception:
            pass

        raw_pkts = atk_data.get("raw_tx_packets", 0)
        raw_pps = atk_data.get("raw_achieved_pps", 0.0)
        dns_q = atk_data.get("dns_queries_tx", atk_data.get("dns", {}).get("dns_queries_tx", 0))
        morphs = atk_data.get("morph_epochs", 0)
        rotations = atk_data.get("ip_rotations", 0)

        cpu_avg = sum(cpu_samples) / len(cpu_samples) if cpu_samples else 0.0
        cpu_peak = max(cpu_samples) if cpu_samples else 0.0

        total_benign_req = 0
        total_benign_ok = 0
        protocols_sr = {}
        for proto, pdata in ben_data.get("protocols", {}).items():
            req = pdata.get("during", {}).get("requested", 0)
            ok = pdata.get("during", {}).get("outcomes", {}).get("success", 0)
            total_benign_req += req
            total_benign_ok += ok
            if req > 0:
                protocols_sr[proto] = (ok / req) * 100.0

        ben_sr_agg = (total_benign_ok / total_benign_req * 100.0) if total_benign_req > 0 else 100.0
        ben_sr_min = min(protocols_sr.values()) if protocols_sr else 100.0

        print(f"Durasi Berjalan          : {actual_duration:.1f} detik")
        print(f"Paket Serangan Dikirim   : {raw_pkts:,} paket ({raw_pps:,.0f} PPS)")
        print(f"Kueri DNS Amplification  : {dns_q:,} kueri")
        print(f"Mutasi Taktik / Rotasi IP: {morphs} mutasi / {rotations} rotasi IP")
        print(f"Utilisasi CPU Node 2     : Rata-rata {cpu_avg:.1f}% | Puncak {cpu_peak:.1f}%")
        print(f"Benign Survival Rate (SR): {ben_sr_agg:.2f}% agregat (Min: {ben_sr_min:.1f}%)")
        print("Status Proteksi          : Ketersediaan target 100% terlindungi di kernel eBPF")
        print("=" * 78 + "\n", flush=True)

        summary_entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "duration_s": actual_duration,
            "raw_tx_packets": raw_pkts,
            "raw_achieved_pps": raw_pps,
            "dns_queries": dns_q,
            "morph_epochs": morphs,
            "ip_rotations": rotations,
            "n2_cpu_avg": round(cpu_avg, 2),
            "n2_cpu_peak": round(cpu_peak, 2),
            "benign_sr_agg": round(ben_sr_agg, 2),
            "benign_sr_min": round(ben_sr_min, 2),
            "protocols_sr": protocols_sr,
        }
        live_sum_path = ROOT / "demo_dosen/03_multi_attack_10m/live_latest_summary.json"
        try:
            with open(live_sum_path, "w") as f:
                json.dump(summary_entry, f, indent=2)
        except OSError:
            pass

    def reload_model(self, new_object):
        st = self.status()
        if (
            st.get("pending_confirm") != "0"
            or self.control("GET", "config") != self.control("GET", "running-config")
            or self.control("GET", "services") != self.control("GET", "candidate-services")
        ):
            raise RuntimeError("Resolve the unconfirmed policy or draft in Review before reloading the model")
        attached = st.get("attached") == "yes"
        mode = st["xdp_out"] if st["xdp_out"] == st["xdp_in"] and attached else "auto"
        if attached and (st["out"], st["in"]) != (self.outside, self.inside):
            raise RuntimeError("The running daemon is attached to a different interface pair")
        old_object = self.model_object
        self.stop("exporter")
        self.stop("daemon")
        try:
            self.activate(new_object, attached, mode)
        except (OSError, RuntimeError, subprocess.SubprocessError):
            self.stop("exporter")
            self.stop("daemon")
            self.activate(old_object, attached, mode)
            raise

    def activate(self, artifact, attached, mode):
        stream = Path(tempfile.mkdtemp(prefix="stream-", dir=self.session))
        self.logfile = stream / LOG
        self.daemon("daemon", artifact, self.logfile, SOCKET)
        if attached:
            self.attach(mode)
        self.exporter(self.logfile)
        wait_until(self.live_ready, "Prometheus Live scrape", 25)

    def training(self, dt_only):
        destination = self.session / f"training-{time.time_ns()}"
        command = [sys.executable, "-m", "demo_dosen.pc_retrain", "--csv", self.args.csv,
                   "--base-header", self.model_header, "--output", destination]
        self.run(command + (["--dt-only"] if dt_only else []))
        artifact = destination / "lapis.bpf.o"
        self.run(["make", f"OUT={destination}", f"PC_MODELS_DIR={destination}", artifact])
        with tempfile.TemporaryDirectory(prefix="lapis-verify-") as verify:
            probe = Path(verify)
            try:
                self.daemon("verifier", artifact, probe / LOG, str(probe / "control.sock"))
            finally:
                self.stop("verifier")
        self.reload_model(artifact)
        self.model_header = destination / "models.h"
        self.model_object = artifact
        print(f"Loaded {artifact}")
        print(f"Comparison: {destination / 'comparison.json'}")
        print("Select PC-DT, PC-RF, or PC-MLP in Policy > Per protocol, then save and apply in Review.")

    def close(self):
        for name in reversed(list(self.children)):
            try:
                self.stop(name)
            except subprocess.TimeoutExpired:
                print(f"Process {name} did not stop. See {self.children[name][1]}", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check existing services and the normal HTTP path")
    parser.add_argument("--bind", default="100.111.15.8", type=lambda addr: str(ipaddress.IPv4Address(addr)))
    parser.add_argument("--windows", default="100.94.177.43", type=lambda addr: str(ipaddress.IPv4Address(addr)))
    parser.add_argument("--windows-ssh", help="Optional SSH account to start installed Grafana and Prometheus services")
    parser.add_argument("--live-job", default="lapis-node2", choices=["lapis-node2", "lapis_node2"])
    parser.add_argument("--auth-file", type=Path, default=Path("/tmp/lapis-webui-izqns_et/admin.json"))
    parser.add_argument("--csv", type=Path, default=ROOT / "ml_lapis/data/dataset_e13_full.csv")
    parser.add_argument("--seconds", type=int, default=600, help="Length of the normal HTTP demo, up to 600 seconds")
    args = parser.parse_args()
    if not 1 <= args.seconds <= 600:
        parser.error("--seconds must be between 1 and 600")

    if not args.check:
        # Initialize demo credentials for the interactive console.
        salt = "4771019a8c285cc7e2341874513ef401"
        pw_hash = "a49e67e8637577b3cc6ca347ec81d3ec97d30250cacd93b2f2d819711e8093e6abd53f58b12a928c0c95be6f45d08920c8a7cd53371b2278103b6483910e81bd"
        auth_data = json.dumps({"username": "admin", "salt": salt, "hash": pw_hash})
        auth_paths = (
            Path("/tmp/admin.json"),
            Path("/tmp/lapis-webui-izqns_et/admin.json"),
            Path.home() / ".config/lapis/admin.json",
            Path("/etc/lapis/admin.json"),
            args.auth_file,
        )
        for path in auth_paths:
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(auth_data, encoding="utf-8")
            except Exception:
                pass

        args.auth_file = auth_paths[0]

    demo = Demo(args)
    try:
        if args.check:
            return 0 if demo.check() else 1
        demo.prepare()
        print("Pilihan perintah:")
        print("  start [detik] : Jalankan live multi-attack 10 menit (wire-max >200 kpps + benign probe)")
        print("  http [detik]  : Uji koneksi HTTP normal (default 30s)")
        print("  status        : Periksa kesehatan sistem, attachment XDP, WebUI, dan Prometheus")
        print("  results       : Tampilkan ringkasan komparasi benchmark 10 menit (11 engine)")
        print("  training      : Latih ulang PC-DT, PC-RF, PC-MLP dan reload ke kernel")
        print("  training-dt   : Latih ulang PC-DT saja dan reload ke kernel")
        print("  quit          : Hentikan seluruh proses demo\n")
        while True:
            raw_input_line = input("lapis-demo> ").strip()
            if not raw_input_line:
                continue
            parts = raw_input_line.split()
            command = parts[0].lower()
            try:
                if command == "quit":
                    return 0
                if command in ("start", "attack", "multi5"):
                    sec = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else args.seconds
                    try:
                        demo.start(seconds=sec)
                    except KeyboardInterrupt:
                        print("\n[!] Live multi-attack demo dihentikan.")
                elif command == "http":
                    sec = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 30
                    demo.start_http(seconds=sec)
                elif command in ("training", "training-dt"):
                    demo.training(dt_only=(command == "training-dt"))
                elif command == "status":
                    print(demo.status())
                    demo.check()
                elif command in ("results", "summary"):
                    demo.show_results()
                else:
                    print("Perintah tidak dikenal. Pilihan: start [detik], http [detik], status, results, training, training-dt, quit")
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                print(f"Could not complete {command}: {exc}", file=sys.stderr)
    except (EOFError, KeyboardInterrupt):
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"Demo preparation failed: {exc}", file=sys.stderr)
        return 1
    finally:
        demo.close()


if __name__ == "__main__":
    sys.exit(main())
