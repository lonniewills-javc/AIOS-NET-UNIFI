"""Read a dedicated Raspberry Pi's local commissioning signals. No network I/O."""
import argparse
import json
import re
import stat
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


def result(value):
    return "pass" if value else "fail"


def text(path):
    with path.open("rb") as f:
        raw = f.read(8193)
    if not raw or len(raw) > 8192:
        raise ValueError
    return raw.decode("utf-8").rstrip("\0\n")


def os_family(root):
    fields = re.findall(r'^ID=(.+)$', text(root / "etc/os-release"), re.MULTILINE)
    if len(fields) != 1:
        return "unknown"
    return result(fields[0].strip('"\'') in {"debian", "raspbian"})


def ethernet(net):
    # A virtual adapter or Wi-Fi interface named eth0 is insufficient.
    port = net / "eth0"
    names = {child.name for child in port.iterdir()}
    if "device" not in names or names.intersection({"wireless", "phy80211"}):
        return "fail"
    (port / "device").stat()
    if text(port / "type") != "1":
        return "fail"
    carrier, state = text(port / "carrier"), text(port / "operstate")
    if carrier not in {"0", "1"} or state not in {"up", "down", "lowerlayerdown", "dormant"}:
        return "unknown"
    return result(carrier == "1" and state == "up")


def other_links(net):
    # Check IFF_UP even on an unassociated wireless adapter.
    ports = list(net.iterdir())
    if not {"eth0", "lo"}.issubset(p.name for p in ports):
        return "unknown"
    for port in ports:
        if port.name not in {"eth0", "lo"}:
            flags = text(port / "flags")
            if not re.fullmatch(r"0x[0-9a-fA-F]{1,8}", flags):
                return "unknown"
            if int(flags, 16) & 1:
                return "fail"
    return "pass"


def recent_sync(root, now):
    marker = (root / "run/systemd/timesync/synchronized").lstat()
    if not stat.S_ISREG(marker.st_mode):
        return "unknown"
    return result(0 <= now - marker.st_mtime <= 3600)


def inspect_local(root, now):
    net = root / "sys/class/net"
    probes = {
        "raspberry_pi": lambda: result(text(root / "proc/device-tree/model").startswith("Raspberry Pi ")),
        "debian_family": lambda: os_family(root),
        "python_3_11_or_newer": lambda: result(sys.version_info >= (3, 11)),
        "physical_eth0_link": lambda: ethernet(net),
        "other_interfaces_down": lambda: other_links(net),
        "recent_timesyncd_marker": lambda: recent_sync(root, now),
    }
    checks = {}
    for label, probe in probes.items():
        try:
            checks[label] = probe()
        except (OSError, ValueError):
            checks[label] = "unknown"
    return {
        "observed_utc": datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "checks": checks,
        "local_checks_passed": all(value == "pass" for value in checks.values()),
        "upstream_isolation": "unverified",
        "live_detection": "untested",
    }


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    report = inspect_local(Path("/"), time.time())
    print(json.dumps(report, indent=2))
    return 0 if report["local_checks_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
