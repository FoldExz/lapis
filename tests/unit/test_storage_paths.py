"""Black-box startup rejection must preserve every fixture file and directory."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[2]
OUT = REPO / os.environ.get("LAPIS_TEST_OUT", "build")


class StoragePathStartupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="lapis-path-start-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.paths = {name: self.root / name for name in ("events", "config", "audit", "control", "lease")}
        self.paths["config"].write_bytes(b"version=15\nmode=enforce\nwindow_ms=1000\nrevision=1\n")
        self.obj = self.root / "object.bpf.o"
        self.obj.write_bytes((OUT / "lapis.bpf.o").read_bytes())

    def inventory(self):
        result = {}
        for path in self.root.rglob("*"):
            name = str(path.relative_to(self.root))
            if path.is_symlink():
                result[name] = ("symlink", os.readlink(path))
            elif path.is_file():
                result[name] = ("file", path.read_bytes(), path.stat().st_ino)
            else:
                result[name] = ("directory",)
        return result

    def reject(self, *, pins=None, log_mode="--replace-log"):
        before = self.inventory()
        args = [OUT / "lapis_run", self.obj, "--standby", self.paths["events"], log_mode,
                "--config", self.paths["config"], "--audit", self.paths["audit"],
                "--control-socket", self.paths["control"], "--tc-lease", self.paths["lease"]]
        if pins is not None:
            args += ["--pin-dir", pins]
        result = subprocess.run(args, text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertRegex(result.stderr, r"overlap|configuration history|symbolic links|symlink")
        self.assertEqual(self.inventory(), before, result.stderr)

    def test_exact_collisions(self):
        for role in ("events", "audit", "control", "lease"):
            with self.subTest(role=role):
                old = self.paths[role]
                self.paths[role] = self.paths["config"]
                self.reject()
                self.paths[role] = old

    def test_generated_config_namespaces(self):
        for suffix in (".lock", ".tmp.Abc123", ".staging-17.ml", ".staging-17.conf",
                       ".acl.json", ".staging-17.ml.tmp.Abc123", ".history", ".history/rev-1.conf"):
            with self.subTest(suffix=suffix):
                self.paths["events"] = Path(str(self.paths["config"]) + suffix)
                if suffix.endswith("/rev-1.conf"):
                    self.paths["events"].parent.mkdir()
                self.reject()

    def test_append_mode_cannot_mix_log_and_policy(self):
        self.paths["events"] = self.paths["config"]
        self.reject(log_mode="--append-log")

    def test_log_and_archive_collisions(self):
        for suffix in ("", ".lapis-1", ".lapis-4"):
            with self.subTest(suffix=suffix):
                self.paths["audit"] = Path(str(self.paths["events"]) + suffix)
                self.reject()

    def test_object_and_lock_collisions(self):
        original = dict(self.paths)
        for target in (self.obj, Path(str(self.paths["control"]) + ".lock"),
                       Path(str(self.paths["lease"]) + ".lock")):
            with self.subTest(target=str(target)):
                self.paths["events"] = target
                self.reject()
        self.paths = original
        # Rotation must not rename the configuration or BPF object either.
        self.paths["config"] = Path(str(self.paths["events"]) + ".lapis-2")
        self.paths["config"].write_text("keep\n")
        self.reject()

    def test_object_cannot_be_a_rotation_destination(self):
        self.obj = Path(str(self.paths["events"]) + ".lapis-1")
        self.obj.write_bytes((OUT / "lapis.bpf.o").read_bytes())
        self.reject()

    def test_inode_aliases_and_parent_aliases(self):
        alias = self.root / "alias"
        alias.hardlink_to(self.paths["config"])
        self.paths["events"] = alias
        self.reject()
        alias.unlink()
        alias.symlink_to(self.paths["config"])
        self.reject()
        alias.unlink()
        alias.symlink_to(self.root, target_is_directory=True)
        self.paths["events"] = alias / "config"
        self.reject()

    def test_history_symlink_and_pin_directory(self):
        history = Path(str(self.paths["config"]) + ".history")
        foreign = self.root / "foreign"
        foreign.mkdir()
        (foreign / "rev-1.conf").write_text("foreign store\n")
        history.symlink_to(foreign, target_is_directory=True)
        self.reject()
        history.unlink()
        self.reject(pins=self.root)


if __name__ == "__main__":
    unittest.main()
