"""Only temporary filesystem fixtures are consulted in these tests."""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import pi_preflight as pi


class PreflightTests(unittest.TestCase):
    NOW = 1800000000
    MARKER = "run/systemd/timesync/synchronized"

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.write("proc/device-tree/model", "Raspberry Pi 4 Model B Rev 1.5\0")
        self.write("etc/os-release", 'NAME="Private Fixture"\nID=debian\n')
        self.write("sys/class/net/lo/flags", "0x9")
        self.write("sys/class/net/eth0/type", "1")
        self.write("sys/class/net/eth0/carrier", "1")
        self.write("sys/class/net/eth0/operstate", "up")
        (self.root / "sys/class/net/eth0/device").mkdir()
        self.write("sys/class/net/wlan0/flags", "0x1002")
        self.write(self.MARKER, "")
        self.age(120)

    def write(self, rel, value):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")

    def age(self, seconds):
        os.utime(self.root / self.MARKER, (self.NOW, self.NOW - seconds))

    def check(self, label, expected):
        report = pi.inspect_local(self.root, self.NOW)
        self.assertEqual(report["checks"][label], expected)
        self.assertFalse(report["local_checks_passed"])

    def test_local_success_cannot_claim_isolation_or_detection(self):
        report = pi.inspect_local(self.root, self.NOW)
        self.assertTrue(report["local_checks_passed"])
        self.assertEqual(report["upstream_isolation"], "unverified")
        self.assertEqual(report["live_detection"], "untested")
        for name in ("Private Fixture", "Model B", "wlan0", str(self.root)):
            self.assertNotIn(name, json.dumps(report))

    def test_secondary_interface_up_even_if_unassociated(self):
        self.write("sys/class/net/wlan0/flags", "0x1003")
        self.check("other_interfaces_down", "fail")

    def test_extra_network_path(self):
        self.write("sys/class/net/test_private_tunnel/flags", "0x1")
        self.check("other_interfaces_down", "fail")
        self.assertNotIn("test_private_tunnel", json.dumps(pi.inspect_local(self.root, self.NOW)))

    def test_missing_and_malformed_evidence(self):
        self.write("sys/class/net/wlan0/flags", "unavailable")
        self.check("other_interfaces_down", "unknown")
        self.write("sys/class/net/eth0/carrier", "2")
        self.check("physical_eth0_link", "unknown")
        (self.root / self.MARKER).unlink()
        self.check("recent_timesyncd_marker", "unknown")
        (self.root / "etc/os-release").unlink()
        self.check("debian_family", "unknown")

    def test_stale_and_future_markers(self):
        for age in (3601, -1):
            self.age(age)
            self.check("recent_timesyncd_marker", "fail")

    def test_carrier_and_device_required(self):
        self.write("sys/class/net/eth0/carrier", "0")
        self.check("physical_eth0_link", "fail")
        self.write("sys/class/net/eth0/carrier", "1")
        (self.root / "sys/class/net/eth0/device").rmdir()
        self.check("physical_eth0_link", "fail")

    def test_wireless_renamed_eth0(self):
        (self.root / "sys/class/net/eth0/phy80211").mkdir()
        self.check("physical_eth0_link", "fail")

    def test_platform_and_os(self):
        self.write("proc/device-tree/model", "Another Board")
        self.check("raspberry_pi", "fail")
        self.write("etc/os-release", "ID=other")
        self.check("debian_family", "fail")

    def test_cli_unknown_never_passes(self):
        with patch.object(sys, "argv", ["pi_preflight.py"]), patch.object(pi, "Path", return_value=self.root), \
                patch.object(pi.time, "time", return_value=self.NOW):
            for code in (0, 1):
                buffer = io.StringIO()
                with redirect_stdout(buffer):
                    self.assertEqual(pi.main(), code)
                self.assertEqual(json.loads(buffer.getvalue())["local_checks_passed"], code == 0)
                (self.root / "proc/device-tree/model").unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
