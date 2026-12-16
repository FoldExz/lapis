"""Exercise the local daemon launch branch with a harmless argv recorder."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class LocalLauncherTests(unittest.TestCase):
    def launch(self, override=None):
        with tempfile.TemporaryDirectory(prefix="lapis-launcher-") as directory:
            root = Path(directory)
            (root / "scripts" / "ops").mkdir(parents=True)
            (root / "build").mkdir()
            src = Path(__file__).resolve().parents[2] / "scripts/ops/start_local_background.sh"
            if not src.is_file():
                self.skipTest("local-only scripts/ops/start_local_background.sh not present in checkout")
            script = root / "scripts/ops/start_local_background.sh"
            shutil.copyfile(src, script)
            recorder = root / "build/lapis_run"
            recorder.write_text("#!/usr/bin/python3\nimport json,sys\nprint(json.dumps(sys.argv[1:]))\n")
            recorder.chmod(0o700)
            env = dict(os.environ)
            env.pop("LAPIS_LOCAL_PIN_DIR", None)
            if override is not None:
                env["LAPIS_LOCAL_PIN_DIR"] = override
            result = subprocess.run(["bash", str(script), "--daemon"], env=env,
                                    text=True, capture_output=True, timeout=5, check=True)
            return json.loads(result.stdout)

    def test_local_service_uses_own_recoverable_pin_namespace(self):
        args = self.launch()
        self.assertEqual(args[args.index("--pin-dir") + 1], "/sys/fs/bpf/lapis/local-abi15")
        self.assertEqual(args.count("--pin-dir"), 1)
        self.assertEqual(args[args.index("--control-socket") + 1], "/run/lapis/lapisd.sock")

    def test_override_is_one_literal_argument(self):
        value = "/tmp/test pins/$(false); untouched"
        args = self.launch(value)
        self.assertEqual(args[args.index("--pin-dir") + 1], value)


if __name__ == "__main__":
    unittest.main()
