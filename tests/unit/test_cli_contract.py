#!/usr/bin/env python3
"""Mock-free End-to-End CLI-to-Daemon wire contract test.

Exercises every `CLI_REGISTRY` entry through real `lapisctl` invocations.
Daemon commands use an AF_UNIX socket served by `cli_contract_host`, which
links the real daemon dispatcher and command handlers.
"""

import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
OUT = REPO / os.environ.get("LAPIS_TEST_OUT", "build")
CLI_BIN = OUT / "lapisctl"
DAEMON_BIN = OUT / "cli_contract_host"
LAPIS_RUN_BIN = OUT / "lapis_run"
PRIVILEGED = os.environ.get("LAPIS_CLI_CONTRACT_PRIVILEGED") == "1"

SYNTAX_ERR_RE = re.compile(
    r"ERR\s+(unknown command|.*syntax|expected\b|usage:)", re.IGNORECASE
)


class CliContractE2ETests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not CLI_BIN.exists():
            raise AssertionError(f"missing CLI binary: {CLI_BIN}")
        if not DAEMON_BIN.exists():
            raise AssertionError(f"missing daemon contract harness: {DAEMON_BIN}")
        cls.tmp = tempfile.TemporaryDirectory(prefix="lapis-e2e-contract-")
        cls.root = Path(cls.tmp.name)
        cls.sock = cls.root / "ctl.sock"
        cls.state = cls.root / "state"
        cls.state.mkdir(mode=0o700)
        if PRIVILEGED:
            if os.geteuid() != 0:
                raise AssertionError("privileged CLI contracts require root on the BPF runner")
            cls.root.chmod(0o711)

        cls.daemon = subprocess.Popen(
            [str(DAEMON_BIN), str(cls.sock), str(cls.state)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        ready = cls.daemon.stdout.readline().strip()
        if not re.fullmatch(r"READY \d+", ready):
            err = cls.daemon.stderr.read()
            cls.daemon.kill()
            cls.daemon.wait(timeout=3)
            raise AssertionError(f"cli_contract_host failed to start: ready={ready!r} err={err!r}")
        cls.multi_map_id = int(ready.split()[1])
        if PRIVILEGED != bool(cls.multi_map_id):
            raise AssertionError(f"unexpected multi_blocks_fd setup: {ready}")

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "daemon", None) is not None:
            cls.daemon.terminate()
            try:
                _, stderr = cls.daemon.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                cls.daemon.kill()
                _, stderr = cls.daemon.communicate(timeout=3)
            if "AddressSanitizer" in stderr or "runtime error:" in stderr:
                raise AssertionError(f"Sanitizer error in cli_contract_host:\n{stderr}")
        if getattr(cls, "tmp", None) is not None:
            cls.tmp.cleanup()

    def run_cli(self, *args, stdin_bytes=None):
        env = dict(os.environ)
        env.pop("LAPIS_INSTANCE", None)
        env["NO_COLOR"] = "1"
        env["LAPIS_HISTFILE"] = "/dev/null"
        env["LAPIS_TOPOLOGY_SOCKET"] = str(self.root / "topology.sock")
        res = subprocess.run(
            [str(CLI_BIN), *args],
            input=stdin_bytes,
            capture_output=True,
            env=env,
            timeout=5,
        )
        err_s = res.stderr.decode("utf-8", errors="replace")
        self.assertNotIn("AddressSanitizer", err_s)
        self.assertNotIn("runtime error:", err_s)
        return res

    def _get_candidate_gen(self) -> str:
        r = self.run_cli("--socket", str(self.sock), "inspect", "running")
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        m = re.search(r"candidate_generation=(\d+)", r.stdout.decode())
        self.assertIsNotNone(m, r.stdout.decode())
        return m.group(1)

    def test_100_percent_registry_contract_e2e(self):
        """Every (group, verb) in CLI_REGISTRY must translate and dispatch cleanly."""
        hres = self.run_cli("--help-json")
        self.assertEqual(hres.returncode, 0, hres.stderr.decode())
        doc = json.loads(hres.stdout.decode())
        registry_keys = {(c["group"], c["verb"]) for c in doc["commands"]}
        self.assertEqual(len(doc["commands"]), 80)
        multi_err = None if self.multi_map_id else ("unavailable in this build (multi_blocks map disabled)",)

        # Map every (group, verb) -> list of (args, allow_semantic_err_substr_or_None)
        # None means daemon MUST return rc==0 ("OK ...").
        # A string/tuple means parser accepted syntax and reached semantic check in daemon.
        samples = {
            # inspect
            ("inspect", "status"): [(["inspect", "status"], None)],
            ("inspect", "kernel"): [(["inspect", "kernel"], None)],
            ("inspect", "config"): [
                (["inspect", "config", "running"], None),
                (["inspect", "config", "candidate"], None),
            ],
            ("inspect", "diff"): [(["inspect", "diff", "--source", "running", "--target", "candidate"], None)],
            ("inspect", "services"): [
                (["inspect", "services", "running"], None),
                (["inspect", "services", "candidate"], None),
            ],
            ("inspect", "interfaces"): [(["inspect", "interfaces"], None)],
            ("inspect", "traffic"): [
                (["inspect", "traffic"], ("OK ", "XDP is detached")),
                (["inspect", "traffic", "directional"], ("OK ", "directional verdicts unavailable")),
            ],
            ("inspect", "latency"): [
                (["inspect", "latency"], None),
            ],
            ("inspect", "ddos"): [
                (["inspect", "ddos", "status"], None),
                (["inspect", "ddos", "sources"], None),
                (["inspect", "ddos", "mode"], None),
            ],
            ("inspect", "blocks"): [
                (["inspect", "blocks"], None),
                (["inspect", "blocks", "count"], None),
            ],
            ("inspect", "revisions"): [
                (["inspect", "revisions", "list"], None),
                (["inspect", "revisions", "show", "1"], ("not found", "no revision", "cannot read", "ERR ")),
            ],
            ("inspect", "acl"): [
                (["inspect", "acl", "policy", "running"], None),
                (["inspect", "acl", "policy", "candidate"], None),
                (["inspect", "acl", "policy", "--effective"], None),
                (["inspect", "acl", "stats", "offset=0", "limit=16"], ("no ACL", "not attached", "ERR ", "OK ")),
                (["inspect", "acl", "analyze", "candidate"], None),
                (["inspect", "acl", "logs", "after_seq=0", "limit=10"], None),
            ],
            ("inspect", "confirm-probe"): [(["inspect", "confirm-probe"], ("OK ", "no pending TCP confirmation probe"))],
            ("inspect", "running"): [(["inspect", "running"], None)],
            ("inspect", "identity"): [(["inspect", "identity"], None)],
            ("inspect", "tcp-observer"): [(["inspect", "tcp-observer"], None)],
            ("inspect", "storage"): [(["inspect", "storage"], None)],

            # ddos (staged)
            ("ddos", "mode"): [(["ddos", "mode", "observe"], None)],
            ("ddos", "detection-mode"): [(["ddos", "detection-mode", "two-tier"], None)],
            ("ddos", "macro-engine"): [
                (["ddos", "macro-engine", "rule"], None),
                (["ddos", "macro-engine", "hst"], None),
                (["ddos", "macro-engine", "loda"], None),
                (["ddos", "macro-engine", "r-plus"], None),
            ],
            ("ddos", "rebaseline"): [(["ddos", "rebaseline"], None)],
            ("ddos", "window-ms"): [(["ddos", "window-ms", "1000"], None)],
            ("ddos", "flag"): [(["ddos", "flag", "challenge", "1"], None)],
            ("ddos", "gcra"): [(["ddos", "gcra", "l2", "tcp", "1000", "2000"], None)],
            ("ddos", "floor"): [(["ddos", "floor", "tcp", "100"], None)],
            ("ddos", "reserve"): [(["ddos", "reserve", "tcp", "50"], None)],
            ("ddos", "ttl"): [(["ddos", "ttl", "verified", "60"], None)],
            ("ddos", "flow-idle"): [(["ddos", "flow-idle", "60"], None)],
            ("ddos", "settle-ms"): [(["ddos", "settle-ms", "200"], None)],
            ("ddos", "hh"): [(["ddos", "hh", "tcp", "min", "100"], None)],
            ("ddos", "escalate"): [(["ddos", "escalate", "3"], None)],
            ("ddos", "l3-scale"): [(["ddos", "l3-scale", "normal", "1000"], None)],
            ("ddos", "overload"): [(["ddos", "overload", "off"], None)],
            ("ddos", "management"): [(["ddos", "management", "off"], ("OK", "root privileges required"))],
            ("ddos", "tcp-cps"): [(["ddos", "tcp-cps", "192.168.20.3", "80", "100", "200"], None)],
            ("ddos", "ip"): [(["ddos", "ip", "protected", "192.168.20.3"], None)],
            ("ddos", "allow"): [(["ddos", "allow", "0", "10.0.0.0", "255.0.0.0"], None)],
            ("ddos", "refl-port"): [(["ddos", "refl-port", "0", "53"], None)],

            # acl
            ("acl", "set"): [
                (["acl", "set", "pfx4", "add", "0", "198.51.100.0/24"], None),
                (["acl", "set", "port", "add", "1", "80,443"], None),
                (["acl", "set", "pfx4", "clear", "0", "--cascade"], None),
            ],
            ("acl", "aux"): [
                (["acl", "aux", "mac-set", "add", "1", "00:11:22:33:44:55"], None),
                (["acl", "aux", "mac-set", "del", "1", "00:11:22:33:44:55"], None),
            ],
            ("acl", "rule"): [
                (["acl", "rule", "add", "acl=1", "seq=10", "dir=ingress", "stage=pre", "if=global", "act=drop", "proto=tcp", "dport=80"], None),
                (["acl", "rule", "del", "acl=1", "seq=10", "dir=ingress", "stage=pre", "if=global"], None),
            ],
            ("acl", "default-action"): [(["acl", "default-action", "ingress", "pre", "global", "permit-inspect"], None)],
            ("acl", "frag-miss-action"): [(["acl", "frag-miss-action", "ingress", "pre", "global", "drop"], None)],
            ("acl", "static-block"): [
                (["acl", "static-block", "add", "any", "tcp", "192.168.20.3", "8080"], None),
                (["acl", "static-block", "del", "any", "tcp", "192.168.20.3", "8080"], None),
            ],
            ("acl", "attach"): [
                (["acl", "attach", "set", "dir=ingress", "hook=xdp", "stage=pre", "if=global", "acls=1"], None),
                (["acl", "attach", "del", "dir=ingress", "hook=xdp", "stage=pre", "if=global"], None),
            ],
            ("acl", "fqdn"): [
                (["acl", "fqdn", "add", "192.168.50.1", "pfx-set=1", "--allow-private"], None),
                (["acl", "fqdn", "del", "192.168.50.1"], None),
            ],
            ("acl", "ep4"): [
                (["acl", "ep4", "add", "203.0.113.5/32", "ugrp=0x1"], None),
                (["acl", "ep4", "del", "203.0.113.5/32"], None),
            ],
            ("acl", "ep6"): [
                (["acl", "ep6", "add", "2001:db8::5/128", "ugrp=0x1"], None),
                (["acl", "ep6", "del", "2001:db8::5/128"], None),
            ],
            ("acl", "ep-session"): [
                (["acl", "ep-session", "add", "203.0.113.9", "ugrp=0x1", "ttl=60"], None),
                (["acl", "ep-session", "revoke", "203.0.113.9"], None),
            ],
            ("acl", "schedule"): [
                (["acl", "schedule", "set", "1", "days=0x7f", "start=00:00", "end=24:00", "tz=UTC"], None),
                (["acl", "schedule", "del", "1"], None),
            ],
            ("acl", "sched-mask"): [(["acl", "sched-mask", "0x1"], None)],
            ("acl", "import-json"): [
                (["acl", "import-json", str(self.root / "nonexistent.json")], ("cannot open", "open", "No such", "ERR ")),
            ],
            ("acl", "clear"): [(["acl", "clear"], None)],

            # net
            ("net", "attach"): [
                # Interface doesn't exist in host namespace, so daemon rejects semantically (NOT syntax error)
                (["net", "attach", "nonexist0", "nonexist1", "--xdp-mode", "native"], ("unknown interface", "if_nametoindex", "no such", "ERR ")),
            ],
            ("net", "detach"): [
                (["net", "detach"], ("not attached", "root privileges required")),
            ],
            ("net", "topology"): [
                # The startup broker has its own socket. Exercise offline translation.
                (["net", "topology", "set", "standby"], ("Startup topology configures only the system LAPIS service",)),
            ],
            ("net", "service"): [
                (["net", "service", "add", "192.168.20.3", "8443", "tcp", "server"], None),
                (["net", "service", "del", "192.168.20.3", "8443", "tcp"], None),
            ],
            ("net", "probe"): [
                (["net", "probe", "status"], None),
                (["net", "probe", "enable", "--interval", "2000", "--timeout", "1000"], None),
                (["net", "probe", "disable"], None),
            ],

            # block (100% live-runtime)
            ("block", "add"): [(["block", "add", "203.0.113.77", "udp", "--ttl", "60"], None)],
            ("block", "del"): [(["block", "del", "203.0.113.77", "udp"], None)],
            ("block", "multi-add"): [(["block", "multi-add", "any", "tcp", "192.168.20.3", "80,443", "--ttl", "60"], multi_err)],
            ("block", "multi-del"): [(["block", "multi-del", "any", "tcp", "192.168.20.3", "80,443"], multi_err)],
            ("block", "v4-add"): [(["block", "v4-add", "any", "udp", "192.168.20.3", "8443", "--ttl", "60"], None)],
            ("block", "v4-del"): [(["block", "v4-del", "any", "udp", "192.168.20.3", "8443"], None)],
            ("block", "v6-add"): [(["block", "v6-add", "2001:db8::/64", "--ttl", "60"], None)],
            ("block", "v6-del"): [(["block", "v6-del", "2001:db8::/64"], None)],

            # tx (tested in dedicated sequence below too; covered here for 100% map parity)
            ("tx", "discard"): [(["tx", "discard"], None)],
            ("tx", "lock"): [(["tx", "lock", "--ttl", "60"], None)],
            ("tx", "unlock"): [(["tx", "unlock"], ("not locked", "ERR "))],
            ("tx", "validate"): [(["tx", "validate"], None)],
            ("tx", "stage"): [],
            ("tx", "batch"): [],
            ("tx", "commit"): [(["tx", "commit", "--timeout", "30"], None)],
            ("tx", "confirm"): [(["tx", "confirm"], ("no pending", "ERR "))],
            ("tx", "rollback"): [(["tx", "rollback"], ("no trial", "no active", "not pending", "ERR "))],
            ("tx", "cancel"): [(["tx", "cancel"], ("no ", "not ", "ERR "))],
            ("tx", "restore"): [(["tx", "restore", "9999"], ("not found", "no ", "cannot", "ERR "))],
            ("tx", "delete-revision"): [],

            # local
            ("help", "help"): [],
            ("shell", "shell"): [],
        }

        # Run every mapped sample against both --dry-run and real daemon
        covered = set()
        for key, invocations in samples.items():
            for args, allowed_err in invocations:
                with self.subTest(cmd=key, args=args):
                    dr = self.run_cli("--dry-run", *args)
                    self.assertEqual(dr.returncode, 0, f"dry-run failed for {args}: {dr.stderr.decode()}")
                    self.assertTrue(dr.stdout.decode().startswith("DRY-RUN "), dr.stdout.decode())

                    res = self.run_cli("--socket", str(self.sock), *args)
                    out = res.stdout.decode("utf-8", errors="replace")
                    err = res.stderr.decode("utf-8", errors="replace")
                    combined = out + "\n" + err
                    self.assertIsNone(
                        SYNTAX_ERR_RE.search(combined),
                        f"Wire syntax mismatch for {args} -> {combined!r}",
                    )
                    if allowed_err is None:
                        self.assertEqual(res.returncode, 0, f"Expected OK for {args}, got rc={res.returncode} out={out!r} err={err!r}")
                        self.assertTrue(out.startswith("OK") or out.startswith("{"), f"Expected OK or JSON prefix for {args}, got {out!r}")
                    else:
                        self.assertTrue(
                            any(tok in combined for tok in allowed_err),
                            f"Unexpected response for {args}: rc={res.returncode} out={out!r} err={err!r}",
                        )
                    covered.add(key)

        # Dynamic-generation tx commands: stage, batch, delete-revision
        self.run_cli("--socket", str(self.sock), "tx", "discard")
        gen = self._get_candidate_gen()
        stage_body = "SET mode observe|SET settle-ms 200"
        r_stage = self.assert_wire_parity(("tx", "stage", gen, stage_body), f"STAGE {gen} {stage_body}")
        self.assertEqual(r_stage.returncode, 0, r_stage.stdout.decode() + r_stage.stderr.decode())
        self.assertTrue(r_stage.stdout.decode().startswith("OK"))
        covered.add(("tx", "stage"))

        gen = self._get_candidate_gen()
        batch_input = b"ddos mode observe\nddos settle-ms 250\n"
        batch_body = "SET mode observe|SET settle-ms 250"
        r_batch = self.assert_wire_parity(("tx", "batch", "-"), f"STAGE {gen} {batch_body}",
                                          stdin_bytes=batch_input, implicit_generation=True)
        self.assertEqual(r_batch.returncode, 0, r_batch.stdout.decode() + r_batch.stderr.decode())
        self.assertTrue(r_batch.stdout.decode().startswith("OK"))
        gen = self._get_candidate_gen()
        r_batch = self.assert_wire_parity(("tx", "batch", "-", "--gen", gen), f"STAGE {gen} {batch_body}",
                                          stdin_bytes=batch_input)
        self.assertEqual(r_batch.returncode, 0, r_batch.stdout + r_batch.stderr)
        covered.add(("tx", "batch"))

        gen2 = self._get_candidate_gen()
        r_delrev = self.assert_wire_parity(("tx", "delete-revision", "9999", gen2), f"DELETE-REVISION 9999 IF {gen2}")
        combined_dr = r_delrev.stdout.decode() + r_delrev.stderr.decode()
        self.assertIsNone(SYNTAX_ERR_RE.search(combined_dr), combined_dr)
        self.assertEqual(r_delrev.returncode, 1, combined_dr)
        self.assertIn("revision", combined_dr.lower())
        covered.add(("tx", "delete-revision"))

        # Local commands: help (depth 1/2/3) & shell
        offline = ("--socket", str(self.root / "missing.sock"))
        for topic in [(), ("acl",), ("acl", "rule"), ("acl", "rule", "add")]:
            with self.subTest(topic=topic):
                help_live = self.run_cli(*offline, "help", *topic)
                help_dry = self.run_cli(*offline, "--dry-run", "--trace-wire", "help", *topic)
                self.assertEqual(help_live.returncode, 0, help_live.stderr.decode())
                self.assertEqual((help_dry.returncode, help_dry.stdout, help_dry.stderr),
                                 (0, help_live.stdout, b""))
                self.assertTrue(help_dry.stdout)
        covered.add(("help", "help"))
        shell_input = b"help acl rule add\ninspect status\nquit\ninspect kernel\n"
        r_sh = self.run_cli("--socket", str(self.sock), "shell", stdin_bytes=shell_input)
        self.assertEqual(r_sh.returncode, 0, r_sh.stderr.decode())
        self.assertIn("OK ", r_sh.stdout.decode())
        r_dry = self.run_cli(*offline, "--dry-run", "shell", stdin_bytes=shell_input)
        self.assertEqual((r_dry.returncode, r_dry.stderr), (0, b""))
        self.assertEqual(r_dry.stdout, help_dry.stdout + b"DRY-RUN STATUS\n")
        covered.add(("shell", "shell"))
        self.assertSetEqual(covered, registry_keys)
        print(f"registry parity {len(covered)}/{len(registry_keys)}", flush=True)

    def assert_wire_parity(self, args, expected, stdin_bytes=None, implicit_generation=False):
        offline_wire = expected
        if implicit_generation:
            offline_wire = "STAGE 0 " + expected.split(" ", 2)[2]
        args_offline = ("--socket", str(self.root / "missing.sock"), "--dry-run", "--json")
        dry = self.run_cli(*args_offline, *args, stdin_bytes=stdin_bytes)
        self.assertEqual((dry.returncode, dry.stderr), (0, b""))
        self.assertEqual(json.loads(dry.stdout), {"ok": True, "dry_run": True, "wire": offline_wire})
        live = self.run_cli("--socket", str(self.sock), "--trace-wire", *args, stdin_bytes=stdin_bytes)
        trace = ([b"> GET running"] if implicit_generation else []) + [f"> {expected}".encode()]
        self.assertEqual([line for line in live.stderr.splitlines() if line.startswith(b"> ")], trace)
        return live

    @unittest.skipUnless(PRIVILEGED, "requires privileged CLI contract runner")
    def test_rbac_real_peer_credentials(self):
        client = """
import os, socket, sys
assert (os.getuid(), os.getgid()) == (int(sys.argv[3]), int(sys.argv[4]))
with socket.socket(socket.AF_UNIX) as peer:
    peer.settimeout(3)
    peer.connect(sys.argv[1])
    try:
        peer.sendall(sys.argv[2].encode() + b'\\n')
        with peer.makefile('rb') as response:
            sys.stdout.buffer.write(response.readline())
    except (BrokenPipeError, ConnectionResetError):
        pass
"""
        commands = ("STATUS", "SET settle-ms 200", "DISCARD")
        roles = {
            "observer": (61001, (b"OK", b"ERR permission denied: OPS", b"ERR permission denied: ADMIN")),
            "operator": (61002, (b"OK", b"OK candidate changed", b"ERR permission denied: ADMIN")),
            "admin": (61003, (b"OK", b"OK candidate changed", b"OK candidate discarded")),
            "unauthorized": (61004, (b"", b"", b"")),
        }
        for role, (uid, expected) in roles.items():
            for command, prefix in zip(commands, expected):
                with self.subTest(role=role, uid=uid, command=command):
                    result = subprocess.run(
                        [sys.executable, "-c", client, str(self.sock), command, str(uid), str(uid)],
                        user=uid, group=uid, extra_groups=[], capture_output=True, check=True, timeout=5,
                    )
                    if prefix:
                        self.assertTrue(result.stdout.startswith(prefix), result.stdout)
                    else:
                        self.assertEqual(result.stdout, b"")
        audit = [json.loads(line) for line in (self.state / "audit.jsonl").read_text().splitlines()]
        denied = [(row["uid"], row["tier"], row["result"]) for row in audit
                  if row["action"] == "control-access" and row["uid"] in {61001, 61002, 61004}]
        self.assertCountEqual(denied, [(61001, "RO", "denied-tier-ro")] * 2
                              + [(61002, "OPS", "denied-tier-ops")]
                              + [(61004, "NONE", "denied")] * 3)
        self.assertTrue(any(row["uid"] == 61003 and row["tier"] == "ADMIN"
                            and row["action"] == "discard" and row["result"] == "accepted" for row in audit))
        print("SO_PEERCRED matrix: 12 decisions, 6 permitted, 6 denied", flush=True)

    @unittest.skipUnless(PRIVILEGED, "requires privileged CLI contract runner")
    def test_multi_block_real_map(self):
        def dump_map():
            result = subprocess.run(
                ["bpftool", "-j", "map", "dump", "id", str(self.multi_map_id)],
                capture_output=True, check=True, timeout=5,
            )
            return {bytes(int(byte, 16) for byte in row["key"]):
                    int.from_bytes(bytes(int(byte, 16) for byte in row["value"]), sys.byteorder)
                    for row in json.loads(result.stdout)}

        args = ("any", "tcp", "192.168.20.3", "80,443")
        socket_opts = ("--socket", str(self.sock))

        def kernel_count():
            result = self.run_cli(*socket_opts, "--json", "inspect", "kernel")
            self.assertEqual(result.returncode, 0, result.stderr)
            return next(m["entries"] for m in json.loads(result.stdout)["bpf_maps"]
                        if m["name"] == "multi_blocks")

        self.assertEqual(dump_map(), {})
        self.assertEqual(kernel_count(), 0)
        result = self.run_cli(*socket_opts, "block", "multi-add", *args, "--ttl", "60")
        self.assertEqual((result.returncode, result.stdout), (0, b"OK block added\n"), result.stderr)
        rows = dump_map()
        self.assertEqual(len(rows), 2)
        rule = next(key for key in rows if key[16] == 6)
        gate = next(key for key in rows if key[16] == 255)
        self.assertEqual(rule[:20], b"\0" * 4 + bytes((192, 168, 20, 3)) + b"\0" * 4
                         + b"\xff" * 4 + bytes((6, 2, 0, 0)))
        self.assertEqual(struct.unpack_from("=HHHH", rule, 20), (80, 80, 443, 443))
        self.assertEqual(rows[rule], rows[gate])
        self.assertGreater(rows[rule], time.monotonic_ns())
        self.assertEqual(kernel_count(), 1)
        result = self.run_cli(*socket_opts, "inspect", "blocks")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"dst=192.168.20.3 ports=80,443 kind=multi", result.stdout)
        result = self.run_cli(*socket_opts, "block", "multi-del", *args)
        self.assertEqual((result.returncode, result.stdout), (0, b"OK block removed\n"), result.stderr)
        self.assertEqual(dump_map(), {})
        self.assertEqual(kernel_count(), 0)

    def test_macro_engine_wire_contract(self):
        for engine in ("r-plus", "rule", "rule-based", "lapis-r-plus",
                       "hst", "v4a-hst", "loda", "v4a-loda"):
            with self.subTest(engine=engine):
                r = self.run_cli("--socket", str(self.sock), "SET", "macro-engine", engine)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn(b"OK candidate changed", r.stdout)

        for engine in ("dt", "rf", "mlp", "v4-dt", "v4-rf", "v4-mlp"):
            with self.subTest(engine=engine):
                r = self.run_cli("--socket", str(self.sock), "ddos", "macro-engine", engine)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                r = self.run_cli("--socket", str(self.sock), "SET", "macro-engine", engine)
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertIn(b"ERR macro-engine must be r-plus|hst|loda", r.stdout + r.stderr)

    def test_hierarchical_macro_engine_rule_is_canonical(self):
        opts = ("--socket", str(self.sock))
        r = self.run_cli(*opts, "ddos", "macro-engine", "rule")
        self.assertEqual((r.returncode, r.stdout), (0, b"OK candidate changed\n"), r.stderr)
        r = self.run_cli(*opts, "GET", "config")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(b"macro_engine=r-plus", r.stdout)

    def test_negative_fail_closed_contracts(self):
        """F-01, F-02, F-03, F-08 must fail closed on both CLI and daemon."""
        # CLI fail-closed (exit 2)
        cli_rejected = [
            ["acl", "parse-err-action", "ingress", "pre", "global", "drop"],
            ["acl", "rule", "add", "seq=10", "act=drop", "log=ringbuf", "log-rate=50"],
            ["acl", "rule", "add", "seq=10", "act=drop", "log=ringbuf", "log-sample=10"],
            ["block", "multi-add", "any", "tcp", "192.168.20.3", "80", "--permanent"],
            ["block", "multi-del", "any", "tcp", "192.168.20.3", "80", "--permanent"],
            ["inspect", "diff", "--source", "candidate", "--target", "running"],
        ]
        for args in cli_rejected:
            with self.subTest(cli_rejected=args):
                r = self.run_cli("--socket", str(self.sock), *args)
                self.assertEqual(r.returncode, 2, (args, r.stdout, r.stderr))

        # Raw daemon wire fail-closed for F-01 (even bypassing hierarchical CLI)
        wire_rejected = [
            ["SET", "acl", "parse-err-action", "ingress", "pre", "global", "drop"],
            ["SET", "acl", "rule", "add", "seq=10", "dir=ingress", "stage=pre", "if=global", "act=drop", "log=ringbuf", "log-rate=50"],
            ["SET", "acl", "rule", "add", "seq=10", "dir=ingress", "stage=pre", "if=global", "act=drop", "log=ringbuf", "log-sample=10"],
        ]
        for args in wire_rejected:
            with self.subTest(wire_rejected=args):
                r = self.run_cli("--socket", str(self.sock), *args)
                self.assertEqual(r.returncode, 1, (args, r.stdout, r.stderr))
                self.assertIn("unsupported in dataplane", r.stdout.decode() + r.stderr.decode())


    def test_phase25_kernel_memfd_bulk_and_canonical_e2e(self):
        # 1. inspect kernel returns full Phase 2.5 JSON fields
        rk = self.run_cli("--socket", str(self.sock), "--json", "inspect", "kernel")
        self.assertEqual(rk.returncode, 0, rk.stderr.decode())
        kdoc = json.loads(rk.stdout.decode())
        for key in (
            "xdp_mode", "bpf_link_id", "prog_tag", "bpf_map_memory_bytes",
            "hook_capabilities", "map_full_errors", "ringbuf_drops",
            "counter_epoch", "counter_reset_mono_ns",
        ):
            self.assertIn(key, kdoc)

        # 2. --canonical on live inspect kernel returns RFC 8785 JCS + config_sha256 + schema_version
        rc = self.run_cli("--socket", str(self.sock), "--canonical", "inspect", "kernel")
        self.assertEqual(rc.returncode, 0, rc.stderr.decode())
        cdoc = json.loads(rc.stdout.decode())
        self.assertEqual(cdoc["schema_version"], "lapis.v5.1")
        self.assertRegex(cdoc["config_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(cdoc["payload"]["xdp_mode"], kdoc["xdp_mode"])

        # 3. --strict-offload reaches daemon ATTACH (no longer rejected at CLI with exit 2)
        ro = self.run_cli("--socket", str(self.sock), "net", "attach", "eth0", "eth1", "--xdp-mode", "native", "--strict-offload")
        self.assertNotEqual(ro.returncode, 2, ro.stderr.decode())

        # 4. Sealed SCM_RIGHTS memfd bulk transfer (> 32 KB) via acl import-json (D02 requires version=1)
        bulk_file = self.root / "bulk_policy.json"
        # Pad valid empty ACL policy JSON with whitespace > 32 KB
        pad = " " * 34000
        bulk_file.write_text('{"version":1,"acls":[]' + pad + '}')
        rb = self.run_cli("--socket", str(self.sock), "acl", "import-json", str(bulk_file))
        self.assertEqual(rb.returncode, 0, rb.stdout.decode() + rb.stderr.decode())
        self.assertIn("OK ", rb.stdout.decode())


@unittest.skipUnless(LAPIS_RUN_BIN.is_file(), "lapis_run is built by test-host")
class DaemonMacroEngineOptionsTests(unittest.TestCase):
    def test_supervised_macro_engines_require_startup_opt_in(self):
        with tempfile.TemporaryDirectory(prefix="lapis-macro-options-") as tmp:
            root = Path(tmp)
            args = [
                str(LAPIS_RUN_BIN), str(root / "missing.bpf.o"), "--standby", str(root / "events"),
                "--config", str(root / "config"), "--audit", str(root / "audit"),
                "--control-socket", str(root / "socket"), "--tc-lease", str(root / "lease"),
            ]
            for mode in ("macro-only", "two-tier"):
                for engine in ("dt", "rf", "mlp"):
                    with self.subTest(mode=mode, engine=engine):
                        opts = ["--detection-mode", mode, "--macro-engine", engine]
                        rejected = subprocess.run([*args, *opts], capture_output=True, text=True, timeout=5)
                        self.assertEqual(rejected.returncode, 2)
                        self.assertEqual(rejected.stderr, "invalid --macro-engine (expected r-plus|hst|loda)\n")

                        accepted = subprocess.run(
                            [*args, *opts, "--allow-supervised-engines"], capture_output=True, text=True, timeout=5,
                        )
                        self.assertEqual(accepted.stderr.splitlines()[-1:], ["open failed"], accepted.stderr)

            rejected_shadow = subprocess.run(
                [*args, "--allow-supervised-engines", "--macro-engine", "dt", "--detection-mode", "shadow"],
                capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(rejected_shadow.returncode, 2)
            self.assertIn("requires macro-only or two-tier", rejected_shadow.stderr)


if __name__ == "__main__":
    unittest.main()
