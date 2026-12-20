"""Unit and mock-socket integration tests for hierarchical lapisctl (Fase 1B)."""

import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import tempfile
import threading
import time
import unittest

REPO = Path(__file__).resolve().parents[2]
OUT = REPO / os.environ.get("LAPIS_TEST_OUT", "build")
BIN = OUT / "lapisctl"


class MockCtlServer:
    """Minimal AF_UNIX server recording wire lines and returning scripted replies."""

    def __init__(self, sock_path: Path, handler):
        self.sock_path = sock_path
        self.handler = handler
        self.received = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(sock_path))
        self._sock.listen(16)
        self._sock.settimeout(0.1)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                data = b""
                while not data.endswith(b"\n"):
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                line = data.decode("utf-8", errors="replace").rstrip("\n")
                self.received.append(line)
                reply = self.handler(line)
                if reply is not None:
                    try:
                        conn.sendall(reply.encode("utf-8", errors="surrogateescape"))
                    except OSError:
                        pass

    def close(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


class LapisctlTests(unittest.TestCase):
    def test_bash_and_zsh_completion(self):
        bash_script = self.run_cli("--completion", "bash")
        zsh_script = self.run_cli("--completion", "zsh")
        for script in (bash_script, zsh_script):
            self.assertEqual(script.returncode, 0, script.stderr)
            self.assertEqual(script.stderr, b"")
        self.assertEqual(self.run_cli("--completion", "fish").returncode, 2)
        self.assertEqual(self.run_cli("--completion").returncode, 2)
        cases = [
            ([], "ins", "inspect"),
            (["--socket", "/tmp/unused.sock", "tx"], "dele", "delete-revision"),
            (["acl", "rule"], "ad", "add"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            bash_path, zsh_path = (Path(tmp) / name for name in ("bash", "zsh"))
            bash_path.write_bytes(bash_script.stdout)
            zsh_path.write_bytes(zsh_script.stdout)
            for words, prefix, expected in cases:
                with self.subTest(shell="bash", words=words, prefix=prefix):
                    result = subprocess.run(
                        ["bash", "--noprofile", "--norc", "-c", '''
                         source "$1"
                         shift
                         COMP_WORDS=(lapisctl "$@")
                         COMP_CWORD=$#
                         _lapisctl_complete
                         printf '%s\\n' "${COMPREPLY[@]}"
                         ''', "bash", str(bash_path), *words, prefix],
                        capture_output=True, text=True, check=True, timeout=5,
                    )
                    self.assertEqual(result.stdout.splitlines(), [expected])
            zsh = shutil.which("zsh")
            if not zsh:
                self.skipTest("Bash completion passed; Zsh interpreter is unavailable")
            for words, prefix, expected in cases:
                with self.subTest(shell="zsh", words=words, prefix=prefix):
                    result = subprocess.run(
                        [zsh, "-f", "-c", '''
                         compdef() { [[ "$*" = "_lapisctl_complete lapisctl" ]]; }
                         compadd() { shift; printf '%s\\n' "$@"; }
                         source "$1" || exit
                         shift
                         words=(lapisctl "$@")
                         CURRENT=$#words
                         _lapisctl_complete
                         ''', "zsh", str(zsh_path), *words, prefix],
                        capture_output=True, text=True, check=True, timeout=5,
                    )
                    self.assertEqual([word for word in result.stdout.splitlines() if word.startswith(prefix)],
                                     [expected])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="lapisctl-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def run_cli(self, *args, stdin_bytes=None, env_extra=None):
        env = dict(os.environ)
        env.pop("LAPIS_INSTANCE", None)
        env["NO_COLOR"] = "1"
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [str(BIN), *args],
            input=stdin_bytes,
            capture_output=True,
            env=env,
            timeout=5,
        )

    def test_help_json_registry_metadata(self):
        res = self.run_cli("--help-json")
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        doc = json.loads(res.stdout.decode())
        self.assertEqual(set(doc["exit_codes"].keys()), {"0", "1", "2", "3", "4", "5"})
        cmds = {(c["group"], c["verb"]): c for c in doc["commands"]}
        for grp in ("inspect", "ddos", "acl", "net", "block", "tx", "help", "shell"):
            self.assertTrue(any(g == grp for g, _ in cmds), f"missing group {grp}")

        self.assertEqual(cmds[("inspect", "status")]["lifecycle"], "read-only")
        self.assertEqual(cmds[("inspect", "status")]["auth_tier"], "RO")
        self.assertEqual(cmds[("ddos", "macro-engine")]["lifecycle"], "staged")
        self.assertEqual(cmds[("ddos", "management")]["auth_tier"], "ADMIN")
        self.assertTrue(cmds[("ddos", "management")]["sensitive"])
        self.assertTrue(cmds[("inspect", "config")]["sensitive"])
        self.assertEqual(cmds[("acl", "ep-session")]["lifecycle"], "live-runtime")
        self.assertEqual(cmds[("acl", "sched-mask")]["lifecycle"], "live-runtime")
        self.assertEqual(cmds[("net", "detach")]["auth_tier"], "ADMIN")
        self.assertEqual(cmds[("tx", "restore")]["auth_tier"], "ADMIN")

    def test_dry_run_translations_and_phase1a_acl_keys(self):
        cases = [
            (["inspect", "status"], "DRY-RUN STATUS\n"),
            (["inspect", "config", "candidate"], "DRY-RUN GET config\n"),
            (["inspect", "diff", "--source", "running", "--target", "candidate"], "DRY-RUN GET diff json\n"),
            (["inspect", "traffic", "directional"], "DRY-RUN GET directional-traffic\n"),
            (["inspect", "ddos", "status"], "DRY-RUN GET ddos-status\n"),
            (["inspect", "ddos", "sources"], "DRY-RUN GET ddos-sources\n"),
            (["inspect", "revisions", "show", "7"], "DRY-RUN GET revision 7\n"),
            (["inspect", "acl", "policy", "--effective"], "DRY-RUN GET acl-policy effective json\n"),
            (["inspect", "acl", "analyze", "candidate"], "DRY-RUN GET acl-analyze candidate\n"),
            (["inspect", "acl", "logs", "after-seq=5", "limit=10"], "DRY-RUN GET acl-logs after_seq=5 limit=10\n"),
            (["inspect", "confirm-probe"], "DRY-RUN GET confirm-probe\n"),
            (["ddos", "macro-engine", "r-plus"], "DRY-RUN SET macro-engine r-plus\n"),
            (["ddos", "macro-engine", "hst"], "DRY-RUN SET macro-engine hst\n"),
            (["ddos", "macro-engine", "loda"], "DRY-RUN SET macro-engine loda\n"),
            (["ddos", "rebaseline"], "DRY-RUN SET rebaseline\n"),
            (
                [
                    "acl", "rule", "add", "seq=10", "act=drop", "dir=ingress", "stage=pre",
                    "src-pfx-set=1", "dst-pfx-set=2", "sport-set=3", "dport-set=4",
                    "proto-set=5", "icmp-set=6", "smac=aa:bb:cc:dd:ee:ff",
                    "src4-mask=10.0.0.1/255.0.0.255", "ipv6-flow=0x123/0xfff",
                    "icmp-rest=0x1/0xff", "mpls-tc=3", "mpls-bos=1", "mpls-ttl=1-64",
                ],
                "DRY-RUN SET acl rule add seq=10 act=drop dir=ingress stage=pre "
                "src-pfx-set=1 dst-pfx-set=2 sport-set=3 dport-set=4 proto-set=5 "
                "icmp-set=6 smac=aa:bb:cc:dd:ee:ff src4-mask=10.0.0.1/255.0.0.255 "
                "ipv6-flow=0x123/0xfff icmp-rest=0x1/0xff mpls-tc=3 mpls-bos=1 "
                "mpls-ttl=1-64\n",
            ),
            (["acl", "static-block", "add", "any", "tcp", "192.0.2.10", "80,443"], "DRY-RUN SET block add any tcp 192.0.2.10 80,443\n"),
            (["acl", "static-block", "del", "any", "tcp", "192.0.2.10", "80,443"], "DRY-RUN SET block delete any tcp 192.0.2.10 80,443\n"),
            (["acl", "set", "pfx4", "clear", "1", "--cascade"], "DRY-RUN SET acl set pfx4 clear 1 --cascade\n"),
            (["acl", "aux", "mac-set", "add", "2", "mac=00:11:22:33:44:55"], "DRY-RUN SET acl aux mac-set add 2 mac=00:11:22:33:44:55\n"),
            (["acl", "fqdn", "add", "api.example.com", "pfx-set=1", "--allow-private"], "DRY-RUN SET acl fqdn add api.example.com pfx-set=1 --allow-private\n"),
            (["acl", "ep-session", "revoke", "192.0.2.5"], "DRY-RUN SET acl ep-session revoke 192.0.2.5\n"),
            (["acl", "sched-mask", "0x5"], "DRY-RUN SET acl sched-mask 0x5\n"),
            (["net", "attach", "eth0", "eth1", "--xdp-mode", "native"], "DRY-RUN ATTACH eth0 eth1 native\n"),
            (["net", "service", "del", "192.0.2.10", "443", "tcp"], "DRY-RUN SET service delete 192.0.2.10 443 tcp\n"),
            (["block", "add", "198.51.100.7", "udp", "--ttl", "120"], "DRY-RUN BLOCK 198.51.100.7 udp 120\n"),
            (["block", "multi-add", "any", "tcp", "192.0.2.10", "80,443", "--ttl", "60"], "DRY-RUN BLOCK-MULTI any tcp 192.0.2.10 80,443 60\n"),
            (["block", "v6-add", "2001:db8::/64", "--ttl", "60"], "DRY-RUN BLOCK-IPV6 2001:db8::/64 60\n"),
            (["tx", "lock", "--ttl", "120"], "DRY-RUN LOCK ttl=120\n"),
            (["tx", "unlock", "--discard-dirty"], "DRY-RUN UNLOCK --discard-dirty\n"),
            (["tx", "commit", "--timeout", "45", "--persist", "pid-1", "--label", "ae-run"], "DRY-RUN COMMIT 45 PERSIST pid-1 LABEL ae-run\n"),
            (["tx", "confirm", "--persist-id", "pid-1"], "DRY-RUN CONFIRM persist-id=pid-1\n"),
            (["tx", "delete-revision", "3", "9"], "DRY-RUN DELETE-REVISION 3 IF 9\n"),
        ]
        for args, expected in cases:
            with self.subTest(args=args):
                res = self.run_cli("--dry-run", *args)
                self.assertEqual(res.returncode, 0, res.stderr.decode())
                self.assertEqual(res.stdout.decode(), expected)

    def test_dry_run_redact_and_validation_errors(self):
        res = self.run_cli("--dry-run", "--redact", "ddos", "management",
                           "10.0.0.1", "10.0.0.2", "22", "100", "200")
        self.assertEqual(res.returncode, 0)
        self.assertIn("[REDACTED_SENSITIVE_WIRE]", res.stdout.decode())

        bad_cases = [
            ["ddos", "macro-engine", "dt"],
            ["acl", "rule", "add", "seq=10", "act=drop", "bogus=1"],
            ["acl", "rule", "add", "seq=10", "act=drop", "log-rate=50"],
            ["acl", "rule", "add", "seq=10", "act=drop", "log-sample=10"],
            ["acl", "parse-err-action", "ingress", "pre", "global", "drop"],
            ["net", "attach", "eth0", "--xdp-mode", "offload"],
            ["block", "multi-add", "any", "tcp", "192.0.2.10", "80", "--permanent"],
            ["block", "multi-del", "any", "tcp", "192.0.2.10", "80", "--permanent"],
            ["block", "multi-add", "any", "tcp", "192.0.2.10", "80", "30", "--ttl", "60"],
            ["block", "v4-add", "198.51.100.0/24", "30", "--ttl", "60"],
            ["inspect", "diff", "--source", "candidate", "--target", "running"],
            ["inspect", "acl", "stats", "offset=4097"],
            ["inspect", "acl", "logs", "limit=513"],
            ["tx", "confirm", "--persist-id", "a" * 33],
            ["--instance", "../escape", "inspect", "status"],
            ["--timeout", "999999", "inspect", "status"],
            ["--format", "xml", "inspect", "status"],
            ["inspect", "unknown-verb"],
            ["help", "acl", "rule", "bogus"],
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                r = self.run_cli(*bad)
                self.assertEqual(r.returncode, 2, (bad, r.stdout, r.stderr))

        # F-09: depth-3 help and trailing --help parity
        r_h3 = self.run_cli("help", "acl", "rule", "add")
        self.assertEqual(r_h3.returncode, 0, r_h3.stderr.decode())
        self.assertIn("Sub-action: add", r_h3.stdout.decode())
        r_th = self.run_cli("acl", "rule", "add", "--help")
        self.assertEqual(r_th.returncode, 0, r_th.stderr.decode())
        self.assertIn("Sub-action: add", r_th.stdout.decode())

    def test_anti_smuggling_and_dashdash(self):
        sock = self.root / "ctl.sock"
        srv = MockCtlServer(sock, lambda _: "OK\n")
        self.addCleanup(srv.close)

        for smuggle in ("foo\nSET mode enforce", "foo\rbar"):
            r = self.run_cli("--socket", str(sock), "SET", "label", smuggle)
            self.assertEqual(r.returncode, 2)
        self.assertEqual(srv.received, [])

        # '--' prevents trailing flags from being consumed as global flags
        r2 = self.run_cli("--socket", str(sock), "--dry-run", "--", "SET", "label", "--json")
        self.assertEqual(r2.returncode, 0)
        self.assertEqual(r2.stdout.decode(), "DRY-RUN SET label --json\n")

    def test_exit_codes_0_to_5_and_ansi_escaping(self):
        sock = self.root / "ctl.sock"

        def handler(line):
            if line == "STATUS":
                return "OK health=ready\x1b[31m\x07\u009b\n"
            if line == "VALIDATE":
                return "ERR RFC 9899 cross-field: invalid\n"
            if line == "LOCK":
                return "ERR candidate already locked by uid:0\n"
            if line == "DETACH":
                return "ERR root privileges required\n"
            if line == "GET config":
                return "OK revision=1 mgmt_src=192.0.2.1 mgmt_dst=192.0.2.2 mgmt_port=22 mgmt_gcra=10,20 mode=observe\n"
            if line == "GET acl-logs":
                return 'OK {"after_seq":"0","next_seq":"2","gap_detected":false,"acl_log_dropped":"0","count":2,"logs":[{"seq":"1","act":"drop"},{"seq":"2","act":"permit"}]}\n'
            if line.startswith("GET running"):
                return "OK running_revision=1 candidate_generation=7 mode=observe\n"
            if line.startswith("STAGE "):
                return "OK generation=8\n"
            if line == "GET sleep":
                time.sleep(0.35)
                return "OK late\n"
            return "ERR unknown command\n"

        srv = MockCtlServer(sock, handler)
        self.addCleanup(srv.close)

        # 0 + C0/C1 ANSI escaping
        r0 = self.run_cli("--socket", str(sock), "inspect", "status")
        self.assertEqual(r0.returncode, 0)
        self.assertEqual(r0.stdout.decode(), "OK health=ready\\x1b[31m\\x07\\xc2\\x9b\n")

        # 1 daemon error
        r1 = self.run_cli("--socket", str(sock), "GET", "nonexistent")
        self.assertEqual(r1.returncode, 1)

        # 3 tx conflict / validate fail
        self.assertEqual(self.run_cli("--socket", str(sock), "tx", "validate").returncode, 3)
        self.assertEqual(self.run_cli("--socket", str(sock), "tx", "lock").returncode, 3)

        # 4 connect failure and recv timeout
        self.assertEqual(
            self.run_cli("--socket", str(self.root / "missing.sock"), "inspect", "status").returncode,
            4,
        )
        self.assertEqual(
            self.run_cli("--socket", str(sock), "--timeout", "100", "GET", "sleep").returncode,
            4,
        )

        # 5 permission denied
        self.assertEqual(self.run_cli("--socket", str(sock), "net", "detach").returncode, 5)

        # --redact on inspect config (text & json)
        rr = self.run_cli("--socket", str(sock), "inspect", "config", "candidate", "--redact")
        self.assertEqual(rr.returncode, 0)
        out_r = rr.stdout.decode()
        self.assertIn("mgmt_src=[REDACTED]", out_r)
        self.assertIn("mgmt_port=[REDACTED]", out_r)
        self.assertNotIn("192.0.2.1", out_r)

        rr_json = self.run_cli("--socket", str(sock), "--json", "--redact", "inspect", "config", "candidate")
        self.assertEqual(rr_json.returncode, 0)
        jdoc = json.loads(rr_json.stdout.decode())
        self.assertTrue(jdoc["ok"])
        self.assertEqual(jdoc["mgmt_src"], "[REDACTED]")

        # --format jsonl on inspect acl logs
        rjsonl = self.run_cli("--socket", str(sock), "--format", "jsonl", "inspect", "acl", "logs")
        self.assertEqual(rjsonl.returncode, 0)
        lines = [json.loads(x) for x in rjsonl.stdout.decode().strip().splitlines()]
        self.assertEqual(lines, [{"seq": "1", "act": "drop"}, {"seq": "2", "act": "permit"}])

        # legacy flat pass-through
        r_leg = self.run_cli("--socket", str(sock), "GET", "running")
        self.assertEqual(r_leg.returncode, 0)
        self.assertIn("candidate_generation=7", r_leg.stdout.decode())

        # tx batch - atomic staging
        batch_script = (
            "# stage policy atomically\n"
            "\n"
            "ddos mode enforce\n"
            "acl rule add seq=10 act=drop src=198.51.100.0/24\n"
            "net service add 192.0.2.10 80 tcp server\n"
        ).encode()
        rb = self.run_cli("--socket", str(sock), "tx", "batch", "-", stdin_bytes=batch_script)
        self.assertEqual(rb.returncode, 0, rb.stderr.decode())
        self.assertEqual(
            srv.received[-1],
            "STAGE 7 SET mode enforce|SET acl rule add seq=10 act=drop src=198.51.100.0/24|SET service add 192.0.2.10 80 tcp server",
        )

        # tx batch - rejects live runtime & smuggling
        rb_bad = self.run_cli(
            "--socket", str(sock), "tx", "batch", "-",
            stdin_bytes=b"acl ep-session add 192.0.2.1 ugrp=1\n",
        )
        self.assertEqual(rb_bad.returncode, 2)

        rb_cr = self.run_cli(
            "--socket", str(sock), "tx", "batch", "-",
            stdin_bytes=b"ddos mode enforce\r\n",
        )
        self.assertEqual(rb_cr.returncode, 2)

    def test_shell_repl_history_permissions_and_dev_null(self):
        hist = self.root / "lapis_hist"
        script = b"acl\nrule add seq=1 act=drop\n..\nhelp inspect\nquit\n"
        r = self.run_cli(
            "--dry-run", "shell",
            stdin_bytes=script,
            env_extra={"LAPIS_HISTFILE": str(hist)},
        )
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        out = r.stdout.decode()
        self.assertIn("DRY-RUN SET acl rule add seq=1 act=drop", out)
        self.assertIn("Group: inspect", out)
        self.assertTrue(hist.exists())
        self.assertEqual(stat.S_IMODE(hist.stat().st_mode), 0o600)

        r_null = self.run_cli(
            "--dry-run", "shell",
            stdin_bytes=b"inspect status\nquit\n",
            env_extra={"LAPIS_HISTFILE": "//dev/null"},
        )
        self.assertEqual(r_null.returncode, 0)
        self.assertIn("DRY-RUN STATUS", r_null.stdout.decode())

        # F-15: sensitive commands must not be saved to REPL history
        hist_sens = self.root / "lapis_hist_sens"
        r_sens = self.run_cli(
            "--dry-run", "shell",
            stdin_bytes=b"ddos management 10.0.0.1 10.0.0.2 22 100 200\ninspect status\nquit\n",
            env_extra={"LAPIS_HISTFILE": str(hist_sens)},
        )
        self.assertEqual(r_sens.returncode, 0, r_sens.stderr.decode())
        hist_txt = hist_sens.read_text(encoding="utf-8")
        self.assertIn("inspect status", hist_txt)
        self.assertNotIn("ddos management", hist_txt)

    def test_shell_repl_topology_prefixes(self):
        script = (
            b"net t set inline ens18 ens20 --xdp-mode auto --restart\n"
            b"n t se in e18 e20 --x a --r\n"
            b"net\nt set inline ens18 ens20 --x a --r\n"
            b"quit\n"
        )
        r = self.run_cli("--dry-run", "shell", stdin_bytes=script,
                         env_extra={"LAPIS_HISTFILE": "//dev/null"})
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertEqual(
            r.stdout.decode().splitlines(),
            [
                "DRY-RUN STARTUP-CONFIG topology=inline out=ens18 in=ens20 xdp_mode=auto restart=yes",
                "DRY-RUN STARTUP-CONFIG topology=inline out=e18 in=e20 xdp_mode=auto restart=yes",
                "DRY-RUN STARTUP-CONFIG topology=inline out=ens18 in=ens20 xdp_mode=auto restart=yes",
            ],
        )

    def test_phase25_kernel_strict_offload_and_canonical_jcs(self):
        r_kern = self.run_cli("--dry-run", "inspect", "kernel")
        self.assertEqual(r_kern.returncode, 0, r_kern.stderr.decode())
        self.assertEqual(r_kern.stdout.decode(), "DRY-RUN GET kernel json\n")

        r_off = self.run_cli("--dry-run", "net", "attach", "eth0", "--xdp-mode", "native", "--strict-offload")
        self.assertEqual(r_off.returncode, 0, r_off.stderr.decode())
        self.assertEqual(r_off.stdout.decode(), "DRY-RUN ATTACH eth0 native strict-offload\n")

        r1 = self.run_cli("--canonical", "--help-json")
        r2 = self.run_cli("--canonical", "--help-json")
        self.assertEqual(r1.returncode, 0, r1.stderr.decode())
        self.assertEqual(r1.stdout, r2.stdout)
        doc = json.loads(r1.stdout.decode())
        self.assertEqual(doc["schema_version"], "lapis.v5.1")
        self.assertRegex(doc["config_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(list(doc.keys()), ["config_sha256", "payload", "schema_version"])

    def test_acl_import_json_rejects_overlong_path_and_jcs_numbers(self):
        overlong = "/" + ("a" * 5000) + ".json"
        r_long = self.run_cli("--dry-run", "acl", "import-json", overlong)
        self.assertEqual(r_long.returncode, 2)
        self.assertIn("too long", r_long.stderr.decode().lower())

        sock = self.root / "jcs.sock"
        srv = MockCtlServer(
            sock,
            lambda _line: 'OK {"z":-0.0,"y":-0e0,"x":1.0,"w":1E+2,"v":1e-07,"u":18446744073709551615}\n',
        )
        self.addCleanup(srv.close)
        r_jcs = self.run_cli("--socket", str(sock), "--canonical", "inspect", "status")
        self.assertEqual(r_jcs.returncode, 0, r_jcs.stderr.decode())
        raw = r_jcs.stdout.decode()
        self.assertIn('"payload":{"u":18446744073709551615,"v":1e-7,"w":100,"x":1,"y":0,"z":0}', raw)



    def test_net_topology_show_and_set(self):
        from importlib.util import module_from_spec, spec_from_file_location

        helper_path = REPO / "src/webui/backend/lapis_ui/startup_topology.py"
        spec = spec_from_file_location("startup_topology", helper_path)
        helper = module_from_spec(spec)
        spec.loader.exec_module(helper)
        base = self.root / "lapisd.env"
        base.write_text('LAPIS_TOPOLOGY_ARGS="--host ens18"\n')
        managed = self.root / "lapisd-topology.env"
        path = self.root / "topology.sock"
        restarts = []

        def broker_reply(command):
            return helper._handle(command, managed, base, lambda: ["ens18", "ens20"],
                                  lambda: restarts.append("restart")) + "\n"

        broker = MockCtlServer(path, broker_reply)
        self.addCleanup(broker.close)
        env = {"LAPIS_TOPOLOGY_SOCKET": str(path)}
        res = self.run_cli("--json", "net", "topology", "show", env_extra=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(res.stdout)["saved"]["topology"], "host")

        res = self.run_cli("--json", "net", "topology", "set", "inline", "ens18", "ens20",
                           "--xdp-mode", "generic", env_extra=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(json.loads(res.stdout)["saved"])
        self.assertEqual(restarts, [])
        self.assertIn('LAPIS_XDP_MODE_ARGS="--generic"', managed.read_text())
        res = self.run_cli("--json", "net", "topology", "show", env_extra=env)
        self.assertEqual(json.loads(res.stdout)["saved"]["in_if"], "ens20")

        res = self.run_cli("--json", "net", "topology", "set", "host", "ens18", "--restart", env_extra=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(json.loads(res.stdout)["restarted"])
        self.assertEqual(restarts, ["restart"])
        self.assertNotIn("LAPIS_TCP_OBSERVER_ARGS", managed.read_text())
        self.assertEqual(base.read_text(), 'LAPIS_TOPOLOGY_ARGS="--host ens18"\n')

        res = self.run_cli("net", "topology", "set", "inline", "ens18", "ens18", env_extra=env)
        self.assertEqual(res.returncode, 2)

    def test_a12_rejects_truncated_and_unframed_daemon_replies(self):
        sock = self.root / "trunc.sock"

        def handler(line):
            if line == "STATUS":
                return "OK health=ready"  # missing trailing newline -> truncated
            if line == "GET mode":
                return "GARBAGE payload\n"  # neither OK nor ERR
            return "OK\n"

        srv = MockCtlServer(sock, handler)
        self.addCleanup(srv.close)
        r_trunc = self.run_cli("--socket", str(sock), "inspect", "status")
        self.assertEqual(r_trunc.returncode, 1, r_trunc.stderr)
        self.assertIn(b"truncated", r_trunc.stderr.lower())

        r_bad = self.run_cli("--socket", str(sock), "GET", "mode")
        self.assertEqual(r_bad.returncode, 1, r_bad.stderr)


if __name__ == "__main__":
    unittest.main()
