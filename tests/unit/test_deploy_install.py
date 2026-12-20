"""Verify permanent installation layout, file permissions, upgrade snapshot, and rollback."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[2]


class PermanentDeployTests(unittest.TestCase):
    def test_staged_install_permissions_upgrade_and_rollback(self):
        probe = subprocess.run(
            ["make", "-s", "check-tools"],
            cwd=REPO, capture_output=True, text=True,
        )
        if probe.returncode != 0:
            self.skipTest(f"BPF build toolchain unavailable: {probe.stderr.strip() or probe.stdout.strip()}")
        with tempfile.TemporaryDirectory(prefix="lapis-deploy-stage-") as tmp:
            dest = Path(tmp) / "rootfs"
            out_dir = Path(tmp) / "build"
            env = {
                **os.environ,
                "PROFILE": "production",
                "PREFIX": "/usr/local",
                "DESTDIR": str(dest),
                "OUT": str(out_dir),
            }

            # 1. Permanent install into staged DESTDIR
            subprocess.run(
                ["bash", str(REPO / "deploy/lapis_deploy.sh"), "install"],
                cwd=REPO, env=env, check=True, capture_output=True, text=True,
            )

            # Verify production-specific paths and unbraced $VAR splitting in installed lapisd.service
            unit_text = (dest / "etc/systemd/system/lapisd.service").read_text(encoding="utf-8")
            self.assertIn("--pin-dir /sys/fs/bpf/lapis ", unit_text)
            self.assertIn("/var/lib/lapis/config", unit_text)
            self.assertIn("EnvironmentFile=-/etc/lapis/lapisd.env", unit_text)
            self.assertIn(" $LAPIS_TOPOLOGY_ARGS ", unit_text)
            self.assertNotIn("${LAPIS_TOPOLOGY_ARGS}", unit_text)
            self.assertNotIn("${LAPIS_XDP_MODE_ARGS}", unit_text)
            self.assertNotIn("${LAPIS_EXTRA_ARGS}", unit_text)

            self.assertIn("LogsDirectoryMode=0751", unit_text)

            # Verify permissions
            expected_modes = {
                "etc/lapis": 0o750,
                "etc/lapis/lapisd.env": 0o640,
                "etc/lapis/lapisd.env.example": 0o640,
                "var/lib/lapis": 0o750,
                "var/log/lapis": 0o751,
                "run/lapis": 0o755,
                "usr/local/sbin/lapis_run": 0o755,
                "usr/local/sbin/lapisctl": 0o755,
                "usr/local/lib/lapis/lapis.bpf.o": 0o644,
                "usr/local/share/lapis/lapis_webui.py": 0o755,
                "usr/local/share/lapis/static/tokens.css": 0o644,
                "etc/systemd/system/lapisd.service": 0o644,
                "etc/systemd/system/lapis-webui.service": 0o644,
            }
            for rel, mode in expected_modes.items():
                p = dest / rel
                self.assertTrue(p.exists(), f"Missing {p}")
                self.assertEqual(p.stat().st_mode & 0o777, mode, f"Wrong mode on {rel}")

            # Import the installed backend, which reads all required assets at startup.
            subprocess.run(
                ["python3", str(dest / "usr/local/share/lapis/lapis_webui.py"), "--help"],
                cwd=dest, check=True, capture_output=True, text=True,
            )

            # 2. Customize /etc/lapis/lapisd.env, config-production, history, and WebUI assets before upgrade
            custom_env = 'LAPIS_TOPOLOGY_ARGS="--host eth0"\n'
            (dest / "etc/lapis/lapisd.env").write_text(custom_env, encoding="utf-8")
            (dest / "var/lib/lapis/config-production").write_text("version=10\nrevision=5\n", encoding="utf-8")
            hist_dir = dest / "var/lib/lapis/config-production.history"
            hist_dir.mkdir(parents=True)
            (hist_dir / "rev-5.conf").write_text("revision=5\n", encoding="utf-8")
            orig_bpf = (dest / "usr/local/lib/lapis/lapis.bpf.o").read_bytes()
            orig_webui = (dest / "usr/local/share/lapis/lapis_webui.py").read_bytes()
            orig_server = (dest / "usr/local/share/lapis/lapis_ui/server.py").read_bytes()

            # Seed staging records alongside active config-production before snapshot
            staging_conf = dest / "var/lib/lapis/config-production.staging-5.conf"
            staging_ml = dest / "var/lib/lapis/config-production.staging-5.ml"
            staging_conf.write_text("bundle_gen_id=5\n", encoding="utf-8")
            staging_ml.write_bytes(b"ml-rev-5")

            subprocess.run(
                ["bash", str(REPO / "deploy/lapis_deploy.sh"), "upgrade"],
                cwd=REPO, env=env, check=True, capture_output=True, text=True,
            )
            self.assertEqual((dest / "etc/lapis/lapisd.env").read_text(encoding="utf-8"), custom_env)
            latest_snap = dest / "var/lib/lapis/backups/latest"
            self.assertTrue(latest_snap.exists())
            self.assertTrue((latest_snap / "var_lib/config-production").exists())
            self.assertTrue((latest_snap / "var_lib/config-production.staging-5.conf").exists())
            self.assertTrue((latest_snap / "var_lib/config-production.staging-5.ml").exists())
            self.assertTrue((latest_snap / "share_lapis/lapis_ui/server.py").exists())

            # 3. Mutate BPF object, binaries, WebUI assets (plus stale file), config-production, staging, and history after snapshot
            (dest / "usr/local/lib/lapis/lapis.bpf.o").write_bytes(b"broken")
            (dest / "usr/local/share/lapis/lapis_webui.py").write_bytes(b"broken-webui")
            (dest / "usr/local/share/lapis/lapis_ui/server.py").write_bytes(b"broken-server")
            (dest / "usr/local/share/lapis/stale-extra.js").write_text("stale", encoding="utf-8")
            (dest / "var/lib/lapis/config-production").write_text("changed-after-snapshot\n", encoding="utf-8")
            staging_ml.unlink()
            (dest / "var/lib/lapis/config-production.staging-99.ml").write_bytes(b"post-snapshot-ml")
            (dest / "var/lib/lapis/config").write_text("post-snapshot-demo-config\n", encoding="utf-8")
            (hist_dir / "rev-5.conf").write_text("corrupted-history\n", encoding="utf-8")

            subprocess.run(
                ["bash", str(REPO / "deploy/lapis_deploy.sh"), "rollback"],
                cwd=REPO, env=env, check=True, capture_output=True, text=True,
            )
            self.assertEqual((dest / "usr/local/lib/lapis/lapis.bpf.o").read_bytes(), orig_bpf)
            self.assertEqual((dest / "usr/local/share/lapis/lapis_webui.py").read_bytes(), orig_webui)
            self.assertEqual((dest / "usr/local/share/lapis/lapis_ui/server.py").read_bytes(), orig_server)
            self.assertFalse((dest / "usr/local/share/lapis/stale-extra.js").exists())
            self.assertEqual((dest / "var/lib/lapis/config-production").read_text(encoding="utf-8"), "version=10\nrevision=5\n")
            self.assertEqual(staging_conf.read_text(encoding="utf-8"), "bundle_gen_id=5\n")
            self.assertEqual(staging_ml.read_bytes(), b"ml-rev-5")
            self.assertFalse((dest / "var/lib/lapis/config-production.staging-99.ml").exists())
            self.assertFalse((dest / "var/lib/lapis/config").exists())
            self.assertEqual((hist_dir / "rev-5.conf").read_text(encoding="utf-8"), "revision=5\n")
            shutil.rmtree(dest)


if __name__ == "__main__":
    unittest.main()
