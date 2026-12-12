"""Offline regression checks; these tests never transmit packets."""
import os
from pathlib import Path as _Path
import sys as _sys
import tempfile
from types import SimpleNamespace
_sys.path.insert(0, str(_Path(__file__).resolve().parents[3] / "experiments" / "testbed" / "common"))
import env as _env  # noqa: E402
from pathlib import Path
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "experiments" / "testbed" / "node1"))
from benign import probes


class ValidationTests(unittest.TestCase):
    def test_env_expands_home_to_invoking_sudo_user(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config.env"
            cfg.write_text("LAPIS_BENIGN_SSH_KEY=${HOME}/.ssh/xdp_lab_ed25519\n")
            with patch.dict(os.environ, {"HOME": "/root", "SUDO_USER": "bench-user"}), \
                 patch.object(_env.pwd, "getpwnam", return_value=SimpleNamespace(pw_dir="/home/bench-user")):
                loaded = _env.load_env(cfg, override=True)
            self.assertEqual(loaded["LAPIS_BENIGN_SSH_KEY"], "/home/bench-user/.ssh/xdp_lab_ed25519")

    def test_invalid_values_never_spawn(self):
        with patch.object(probes.mp, 'get_context') as context:
            for kind in probes.KINDS:
                for value in (True, '1', float('nan'), float('inf'), 0, -1, 201):
                    with self.subTest(kind=kind, value=value):
                        rates = dict(probes.RATES, **{kind: value})
                        with self.assertRaises(ValueError):
                            probes.launch({'seconds': 1, 'rates': rates})
            for seconds in (True, '1', float('nan'), float('inf'), 0, -1, 901):
                with self.subTest(seconds=seconds):
                    with self.assertRaises(ValueError):
                        probes.launch({'seconds': seconds})
            context.assert_not_called()

    def test_max_duration_900s_passes_validation(self):
        context = MagicMock()
        ready, output = MagicMock(), MagicMock()
        ready.get.side_effect = [(kind, 'READY') for kind in probes.KINDS]
        context.Queue.side_effect = [ready, output]
        with patch.object(probes.mp, 'get_context', return_value=context):
            result = probes.launch({'seconds': 900})
        self.assertEqual(result['cfg']['seconds'], 900)
        self.assertEqual(context.Process.call_count, 7)

    def test_defaults_reach_children_without_mutating_caller(self):
        context = MagicMock()
        ready, output = MagicMock(), MagicMock()
        ready.get.side_effect = [(kind, 'READY') for kind in probes.KINDS]
        context.Queue.side_effect = [ready, output]
        cfg = {'seconds': 1}
        with patch.object(probes.mp, 'get_context', return_value=context):
            result = probes.launch(cfg)
        self.assertEqual(cfg, {'seconds': 1})
        self.assertEqual(result['cfg']['rates'], probes.RATES)
        self.assertEqual(context.Process.call_count, 7)
        for call in context.Process.call_args_list:
            self.assertEqual(call.kwargs['args'][2]['rates'], probes.RATES)

    def test_icmp_and_arp_inflight_limit_scales_with_rate(self):
        from benign.policy import inflight_limit
        self.assertGreaterEqual(inflight_limit('icmp', 16.0), 12)
        self.assertGreaterEqual(inflight_limit('arp', 10.0), 10)
        self.assertEqual(inflight_limit('ssh', 0.25), 2)


if __name__ == '__main__':
    unittest.main()
