#!/usr/bin/env python3
"""PTY regression tests for hardened src/cli/linenoise.c (F-04/05/06/07/11/12)."""

import errno
import fcntl
import os
import pty
import select
import signal
import struct
import subprocess
import tempfile
import termios
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
BIN = REPO / os.environ.get("LAPIS_TEST_OUT", "build") / "lapisctl"


def set_pty_size(fd: int, rows: int, cols: int) -> None:
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def read_until(fd: int, needle: bytes, timeout: float = 3.0) -> bytes:
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rem = max(0.02, deadline - time.monotonic())
        r, _, _ = select.select([fd], [], [], rem)
        if not r:
            continue
        try:
            chunk = os.read(fd, 4096)
        except OSError as exc:
            if exc.errno == errno.EIO:
                break
            raise
        if not chunk:
            break
        buf.extend(chunk)
        if needle in buf:
            break
    return bytes(buf)


def drain_fd(fd: int, timeout: float = 1.5) -> bytes:
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rem = max(0.02, deadline - time.monotonic())
        r, _, _ = select.select([fd], [], [], rem)
        if not r:
            break
        try:
            chunk = os.read(fd, 4096)
        except OSError as exc:
            if exc.errno == errno.EIO:
                break
            raise
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


class LinenoisePtyTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(BIN.exists(), f"missing binary {BIN}")

    def _spawn_shell(self, cols: int = 80, rows: int = 24, histfile: str = "/dev/null",
                     no_color=None):
        master, slave = pty.openpty()
        set_pty_size(slave, rows, cols)
        env = os.environ.copy()
        env["TERM"] = "xterm-256color"
        env["LAPIS_HISTFILE"] = histfile
        if no_color is True:
            env["NO_COLOR"] = "1"
        elif no_color is False:
            env.pop("NO_COLOR", None)
        stderr_r, stderr_w = os.pipe()
        proc = subprocess.Popen(
            [str(BIN), "--dry-run", "shell"],
            stdin=slave,
            stdout=slave,
            stderr=stderr_w,
            env=env,
            close_fds=True,
        )
        os.close(stderr_w)
        return proc, master, slave, stderr_r

    def _finish(self, proc, master, slave, stderr_r, timeout: float = 4.0):
        out = drain_fd(master, timeout=timeout)
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)
            self.fail(f"lapisctl shell timed out; pty output={out!r}")
        err = drain_fd(stderr_r, timeout=0.5)
        os.close(master)
        os.close(slave)
        os.close(stderr_r)
        err_s = err.decode("utf-8", errors="replace")
        self.assertNotIn("AddressSanitizer", err_s)
        self.assertNotIn("runtime error:", err_s)
        return rc, out, err_s

    def test_f04_sigterm_restores_termios(self):
        proc, master, slave, stderr_r = self._spawn_shell()
        try:
            out = read_until(master, b"lapis> ")
            self.assertIn(b"lapis> ", out)
            # Confirm raw mode is active (ICANON and ECHO cleared)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                lflag = termios.tcgetattr(slave)[3]
                if not (lflag & termios.ICANON) and not (lflag & termios.ECHO):
                    break
                time.sleep(0.02)
            lflag_raw = termios.tcgetattr(slave)[3]
            self.assertFalse(lflag_raw & termios.ICANON)
            self.assertFalse(lflag_raw & termios.ECHO)

            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=3.0)
            self.assertEqual(rc, -signal.SIGTERM)

            lflag_after = termios.tcgetattr(slave)[3]
            self.assertTrue(lflag_after & termios.ICANON, "ICANON not restored on SIGTERM")
            self.assertTrue(lflag_after & termios.ECHO, "ECHO not restored on SIGTERM")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2.0)
            err = drain_fd(stderr_r, timeout=0.5).decode("utf-8", errors="replace")
            os.close(master)
            os.close(slave)
            os.close(stderr_r)
            self.assertNotIn("AddressSanitizer", err)
            self.assertNotIn("runtime error:", err)

    def test_f05_narrow_terminal_no_oob_or_hang(self):
        proc, master, slave, stderr_r = self._spawn_shell(cols=4, rows=10)
        out = read_until(master, b"lapis> ")
        self.assertIn(b"lapis> ", out)
        os.write(master, b"inspect status\x7f\x7f\r")
        time.sleep(0.1)
        os.write(master, b"quit\r")
        rc, tail, _ = self._finish(proc, master, slave, stderr_r)
        self.assertEqual(rc, 0, f"narrow terminal failed: {tail!r}")

    def test_f06_lone_esc_and_csi_params(self):
        proc, master, slave, stderr_r = self._spawn_shell()
        out = read_until(master, b"lapis> ")
        self.assertIn(b"lapis> ", out)
        # Lone ESC followed after timeout by a real command
        os.write(master, b"\x1b")
        time.sleep(0.12)
        # Multi-parameter CSI sequence (Ctrl+Right: ESC [ 1 ; 5 C) should be consumed cleanly
        os.write(master, b"\x1b[1;5Cinspect status\r")
        out2 = read_until(master, b"DRY-RUN STATUS")
        self.assertIn(b"DRY-RUN STATUS", out2)
        after_status = out2[out2.index(b"DRY-RUN STATUS"):]
        if b"lapis> " not in after_status:
            after_status += read_until(master, b"lapis> ")
        self.assertIn(b"lapis> ", after_status)
        os.write(master, b"quit\r")
        rc, _, _ = self._finish(proc, master, slave, stderr_r)
        self.assertEqual(rc, 0)

    def test_f07_histfile_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "secret_target"
            target.write_text("SECRET_LINE_DO_NOT_LOAD\n", encoding="utf-8")
            link = Path(td) / "hist_symlink"
            link.symlink_to(target)

            proc, master, slave, stderr_r = self._spawn_shell(histfile=str(link))
            out = read_until(master, b"lapis> ")
            self.assertIn(b"lapis> ", out)
            # Press Up arrow; symlinked history must not have been loaded
            os.write(master, b"\x1b[A\r")
            time.sleep(0.1)
            os.write(master, b"inspect status\r")
            out2 = read_until(master, b"DRY-RUN STATUS")
            self.assertIn(b"DRY-RUN STATUS", out2)
            after_status = out2[out2.index(b"DRY-RUN STATUS"):]
            if b"lapis> " not in after_status:
                after_status += read_until(master, b"lapis> ")
            self.assertIn(b"lapis> ", after_status)
            os.write(master, b"quit\r")
            rc, tail, _ = self._finish(proc, master, slave, stderr_r)
            self.assertEqual(rc, 0)
            self.assertNotIn(b"SECRET_LINE_DO_NOT_LOAD", out2 + tail)
            # Target file must remain untouched (not truncated/overwritten)
            self.assertEqual(target.read_text(encoding="utf-8"), "SECRET_LINE_DO_NOT_LOAD\n")

    def test_f11_blank_history_line_and_ctrl_d(self):
        with tempfile.TemporaryDirectory() as td:
            hf = Path(td) / "hist"
            hf.write_text("\n\ninspect status\n\n", encoding="utf-8")
            os.chmod(hf, 0o600)

            proc, master, slave, stderr_r = self._spawn_shell(histfile=str(hf))
            out = read_until(master, b"lapis> ")
            self.assertIn(b"lapis> ", out)
            # Empty enter then Ctrl-D EOF
            os.write(master, b"\r")
            time.sleep(0.08)
            os.write(master, b"\x04")
            rc, _, _ = self._finish(proc, master, slave, stderr_r)
            self.assertEqual(rc, 0)

    def test_f12_type_ahead_and_utf8_backspace(self):
        proc, master, slave, stderr_r = self._spawn_shell()
        out = read_until(master, b"lapis> ")
        self.assertIn(b"lapis> ", out)
        # UTF-8 2-byte char 'é' (0xC3 0xA9) then single Backspace must remove whole codepoint
        os.write(master, "é".encode("utf-8") + b"\x7f")
        # Type-ahead burst: two commands sent back-to-back before second prompt draws
        os.write(master, b"inspect status\rquit\r")
        rc, tail, _ = self._finish(proc, master, slave, stderr_r)
        self.assertEqual(rc, 0)
        self.assertIn(b"DRY-RUN STATUS", tail)


    def test_ux_prefix_abbreviation_and_ambiguity(self):
        proc, master, slave, stderr_r = self._spawn_shell()
        out = read_until(master, b"lapis> ")
        self.assertIn(b"lapis> ", out)

        # 1. Unambiguous group + verb prefix at root
        os.write(master, b"ins sta\r")
        out1 = read_until(master, b"DRY-RUN STATUS")
        self.assertIn(b"DRY-RUN STATUS", out1)
        tail1 = out1[out1.index(b"DRY-RUN STATUS"):]
        if b"lapis> " not in tail1:
            tail1 += read_until(master, b"lapis> ")
        self.assertIn(b"lapis> ", tail1)

        # 2. Ambiguous verb at root must not execute
        os.write(master, b"inspect st\r")
        out2 = read_until(master, b"\r\nlapis> ")
        self.assertNotIn(b"DRY-RUN", out2)

        # 3. Enter sub-context via unambiguous group prefix
        os.write(master, b"ins\r")
        out3 = read_until(master, b"lapis/inspect> ")
        self.assertIn(b"lapis/inspect> ", out3)

        # 4. Unambiguous verb prefix inside sub-context
        os.write(master, b"sta\r")
        out4 = read_until(master, b"DRY-RUN STATUS")
        self.assertIn(b"DRY-RUN STATUS", out4)
        tail4 = out4[out4.index(b"DRY-RUN STATUS"):]
        if b"lapis/inspect> " not in tail4:
            tail4 += read_until(master, b"lapis/inspect> ")
        self.assertIn(b"lapis/inspect> ", tail4)

        # 5. Ambiguous verb inside sub-context must not execute
        os.write(master, b"st\r")
        out5 = read_until(master, b"\r\nlapis/inspect> ")
        self.assertNotIn(b"DRY-RUN", out5)

        os.write(master, b"quit\r")
        rc, _, err = self._finish(proc, master, slave, stderr_r)
        self.assertEqual(rc, 0)
        self.assertIn("ambiguous verb 'st': status, storage", err)

    def test_ux_ghost_hints_concise_and_truncated(self):
        proc, master, slave, stderr_r = self._spawn_shell(cols=120, rows=24)
        out = read_until(master, b"lapis> ")
        self.assertIn(b"lapis> ", out)

        # Group prefix shows remainder of group name
        os.write(master, b"ins")
        h1 = read_until(master, b"ins\x1b[0;90;49mpect" if not os.environ.get("NO_COLOR") else b"inspect")
        if os.environ.get("NO_COLOR"):
            self.assertIn(b"inspect", h1)
            self.assertNotIn(b"\x1b[0;90;49m", h1)
        else:
            self.assertIn(b"ins\x1b[0;90;49mpect", h1)

        # Complete group + trailing space shows no verb hint
        os.write(master, b"\x15acl ")
        h2 = read_until(master, b"acl ")
        h2 += drain_fd(master, timeout=0.12)
        self.assertNotIn(b"rule", h2)

        # Verb prefix shows only verb remainder (not usage)
        os.write(master, b"\x15inspect sta")
        h3 = read_until(master, b"tus")
        self.assertIn(b"tus", h3)

        # Exact group + verb + space shows argument hint
        os.write(master, b"\x15ddos window-ms ")
        h4 = read_until(master, b"<100..60000>")
        self.assertIn(b"<100..60000>", h4)

        # Long usage hint is truncated to <=48 chars with "..."
        os.write(master, b"\x15acl rule ")
        h5 = read_until(master, b"...")
        self.assertIn(b"...", h5)
        self.assertNotIn(b"match keys...", h5)

        os.write(master, b"\x15quit\r")
        rc, _, _ = self._finish(proc, master, slave, stderr_r)
        self.assertEqual(rc, 0)

    def test_ghost_hint_color_and_no_color(self):
        for no_color in (False, True):
            with self.subTest(no_color=no_color):
                proc, master, slave, stderr_r = self._spawn_shell(no_color=no_color)
                try:
                    self.assertIn(b"lapis> ", read_until(master, b"lapis> "))
                    os.write(master, b"ins")
                    colored = b"ins\x1b[0;90;49mpect"
                    expected = b"inspect" if no_color else colored
                    out = read_until(master, expected)
                    self.assertIn(expected, out)
                    if no_color:
                        self.assertNotIn(colored, out)
                finally:
                    os.write(master, b"\x15quit\r")
                    rc, _, _ = self._finish(proc, master, slave, stderr_r)
                self.assertEqual(rc, 0)

if __name__ == "__main__":
    unittest.main()
