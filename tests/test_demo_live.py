import unittest
from pathlib import Path
from unittest import mock

from demo_dosen.live_demo import Demo


class ReloadModelTests(unittest.TestCase):
    def setUp(self):
        self.demo = Demo.__new__(Demo)
        self.demo.outside = "ens18"
        self.demo.inside = "ens20"
        self.demo.model_object = Path("original.bpf.o")
        self.new_object = Path("trained.bpf.o")
        self.demo.status = mock.Mock(return_value={
            "attached": "yes", "out": "ens18", "in": "ens20",
            "xdp_out": "native", "xdp_in": "native", "pending_confirm": "0",
        })
        self.demo.control = mock.Mock(return_value="OK")
        self.demo.stop = mock.Mock()
        self.demo.activate = mock.Mock()

    def test_reload_restores_pair_and_xdp_mode(self):
        self.demo.reload_model(self.new_object)
        self.demo.stop.assert_has_calls([mock.call("exporter"), mock.call("daemon")])
        self.demo.activate.assert_called_once_with(self.new_object, True, "native")

    def test_failed_reload_restarts_original(self):
        self.demo.activate.side_effect = [RuntimeError("candidate failed"), None]
        with self.assertRaisesRegex(RuntimeError, "candidate failed"):
            self.demo.reload_model(self.new_object)
        self.demo.activate.assert_has_calls([
            mock.call(self.new_object, True, "native"),
            mock.call(self.demo.model_object, True, "native"),
        ])

    def test_preserves_unconfirmed_policy(self):
        self.demo.status.return_value["pending_confirm"] = "1"
        with self.assertRaisesRegex(RuntimeError, "Review"):
            self.demo.reload_model(self.new_object)
        self.demo.stop.assert_not_called()
        self.demo.activate.assert_not_called()


if __name__ == "__main__":
    unittest.main()
