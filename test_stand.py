import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import stand


class TestStand(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cfg = stand.load("stand.toml")

    def reject(self, old, new):
        path = self.root / "bad.toml"
        path.write_text(Path("stand.toml").read_text().replace(old, new))
        with self.assertRaises(ValueError):
            stand.load(path)

    def test_conflicts(self):
        self.reject("10.77.0.3", "10.77.0.2")
        self.reject("10.77.0.3", "10.77.1.3")
        self.reject("10.77.0.2", "10.77.0.255")
        self.reject("192.0.2.1", "10.80.20.9")

    def test_routes(self):
        self.reject("10.80.20.0/24", "0.0.0.0/0")
        self.reject("10.80.20.0/24", "10.0.0.0/8")
        self.reject("10.80.20.53", "10.90.20.53")

    def test_input(self):
        self.reject("stand.test", "stand.test;false")
        self.reject("api.stand.test", "apistand.test")
        self.reject("build =", '"../bad" =')
        self.reject("1380", "9999")

    def test_native_config(self):
        dest = self.root / "output"
        stand.build(self.cfg, dest, True)
        hub = (dest / "hub/wgstand.conf").read_text()
        self.assertEqual(hub.count("[Peer]"), 2)
        for name, addr in self.cfg["clients"].items():
            file = dest / name / "wgstand.conf"
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)
            data = file.read_text()
            self.assertNotIn("0.0.0.0/0", data)
            self.assertIn("'~stand.test'", data)
            key = data.split("PrivateKey = ")[1].splitlines()[0]
            self.assertIn(stand.wg("pubkey", key + "\n"), hub)
            self.assertIn("AllowedIPs = " + addr + "/32", hub)
            self.assertNotIn(key, hub)
        with self.assertRaises(FileExistsError):
            stand.build(self.cfg, dest, False)

    def test_bad_route_stops_lookup(self):
        with (
            patch("stand.route", side_effect=["eth0", "eth0"]),
            patch("stand.resolve") as dns,
        ):
            self.assertEqual(stand.diagnose(self.cfg, "wgstand")["failed"], "route_dns")
            dns.assert_not_called()

    def test_dns_down(self):
        with (
            patch("stand.route", side_effect=["eth0", "wgstand", "wgstand"]),
            patch("stand.resolve", return_value=[]),
            patch("stand.socket.create_connection"),
            patch("stand.handshake", return_value=2),
        ):
            result = stand.diagnose(self.cfg, "wgstand")
            self.assertEqual(result["failed"], "dns")
            self.assertTrue(result["tcp"])

    def test_service_down(self):
        with (
            patch("stand.route", side_effect=["eth0", "wgstand", "wgstand"]),
            patch("stand.resolve", return_value=["10.80.20.15"]),
            patch("stand.socket.create_connection", side_effect=TimeoutError),
            patch("stand.handshake", return_value=3),
        ):
            self.assertEqual(stand.diagnose(self.cfg, "wgstand")["failed"], "tcp")
