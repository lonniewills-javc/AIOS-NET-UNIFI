#!/usr/bin/env python3
"""On-demand local network measurements; ARP collection never captures IP payload."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import socket
import struct
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

def run(args, timeout=10):
    try:
        p = subprocess.run(args, text=True, capture_output=True, timeout=timeout,
                           env={**os.environ, "LC_ALL": "C"})
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, "", type(e).__name__ + ": " + str(e).split("\n")[0]

def ip_json(*args):
    code, out, err = run(["ip", "-j", *args])
    if code != 0:
        raise RuntimeError(err or out)
    return json.loads(out)

def sysctl(name, field):
    try:
        return int(Path("/proc/sys/net/ipv4/conf", name, field).read_text().strip())
    except (OSError, ValueError):
        return None

def wifi(name):
    code, out, err = run(["nmcli", "-t", "--escape", "yes", "-f", "IN-USE,SSID,CHAN,SIGNAL",
                         "device", "wifi", "list", "ifname", name, "--rescan", "no"])
    if code != 0:
        return {"available": False, "error": err or out}
    for row in out.splitlines():
        fields, escaped = [""], False
        for char in row:
            if escaped:
                fields[-1] += char
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == ":":
                fields.append("")
            else:
                fields[-1] += char
        if len(fields) == 4 and fields[0] == "*":
            return {"associatedSSID": fields[1],
                    "channel": int(fields[2]) if fields[2].isdigit() else None,
                    "signalPercent": int(fields[3]) if fields[3].isdigit() else None}
    return {"associatedSSID": None}

def ping(task):
    interface, kind, target = task
    code, out, err = run(["ping", "-n", "-I", interface, "-c", "20", "-i", "0.2", "-W", "2", target], 35)
    result = {"interface": interface, "kind": kind, "target": target, "exitCode": code,
              "rawSummary": "\n".join(out.splitlines()[-4:]), "error": err or None}
    m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received,.*?([\d.]+)% packet loss", out)
    if m:
        result.update(sent=int(m[1]), received=int(m[2]), lossPercent=float(m[3]))
    m = re.search(r"(?:rtt|round-trip) min/avg/max/(?:mdev|stddev) = ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)", out)
    if m:
        result["rttMs"] = dict(zip(("min", "avg", "max", "variation"), map(float, m.groups())))
    return result

def arp_scan(interface, interfaces):
    source = next(x for x in interfaces if x["name"] == interface)
    address = next(ipaddress.ip_interface(x) for x in source["ipv4"])
    network = address.network
    if network.prefixlen < 24:
        raise ValueError("ARP scan is limited to a directly connected subnet of /24 or smaller")
    local_ips = {str(ipaddress.ip_interface(a).ip) for x in interfaces for a in x["ipv4"]}
    local_macs = {x["mac"].lower() for x in interfaces if x.get("mac")}
    mac = bytes.fromhex(source["mac"].replace(":", ""))
    targets = list(network.hosts())
    pending = targets * 2
    permitted = {str(x) for x in targets}
    seen = {}
    sent = 0
    start = time.monotonic()
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)) as sock:
        sock.bind((interface, 0))
        sock.setblocking(False)
        header = b"\xff" * 6 + mac + b"\x08\x06"
        arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + mac + address.ip.packed + b"\0" * 6
        next_send = start
        while time.monotonic() - start < 10:
            if pending and time.monotonic() >= next_send:
                sock.send(header + arp + pending.pop(0).packed + b"\0" * 18)
                sent += 1
                next_send = time.monotonic() + 0.005
            if select.select([sock], [], [], 0.005)[0]:
                packet = sock.recv(128)
                if (len(packet) >= 42 and packet[12:20] == b"\x08\x06\x00\x01\x08\x00\x06\x04"
                        and packet[20:22] == b"\x00\x02" and packet[38:42] == address.ip.packed):
                    ip = socket.inet_ntoa(packet[28:32])
                    if ip in permitted:
                        seen.setdefault(ip, set()).add(packet[22:28].hex(":"))
    hosts, candidates, local_multi = [], [], []
    for ip in sorted(seen, key=ipaddress.ip_address):
        macs = seen[ip]
        entry = {"ip": ip, "macs": sorted(macs)}
        hosts.append(entry)
        if ip in local_ips and macs <= local_macs:
            if len(macs) > 1:
                local_multi.append(entry)
        elif len(macs) > 1 or (ip in local_ips and not macs <= local_macs):
            candidates.append({**entry, "confirmed": False,
                               "reason": "Foreign responder for local IP" if ip in local_ips else "Multiple MAC responders"})
    return {"interface": interface, "subnet": str(network), "durationSeconds": round(time.monotonic()-start, 2),
            "requestsSent": sent, "hosts": hosts, "duplicateCandidates": candidates,
            "knownLocalMultiInterface": local_multi,
            "note": "ARP observations cover this broadcast domain and time window; absence does not prove no duplicate IP."}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", action="append", help="Interface to measure; repeat for separate paths")
    parser.add_argument("--controller", help="Controller IP or hostname to ping")
    parser.add_argument("--wan-target", help="Optional explicit WAN IP or hostname to ping")
    parser.add_argument("--arp-scan", metavar="INTERFACE", help="Optional ARP-only scan; requires CAP_NET_RAW/root")
    args = parser.parse_args()
    addresses, routes = ip_json("address", "show"), ip_json("route", "show", "default")
    interfaces = [{"name": x["ifname"], "state": x.get("operstate"), "mac": x.get("address"),
                   "mtu": x.get("mtu"), "ipv4": [a["local"]+"/"+str(a["prefixlen"])
                   for a in x.get("addr_info", []) if a["family"] == "inet"]} for x in addresses]
    selected = args.interface or list(dict.fromkeys(r["dev"] for r in routes if r.get("gateway") and r.get("dev")))
    if not set(selected + ([args.arp_scan] if args.arp_scan else [])) <= {x["name"] for x in interfaces}:
        parser.error("Unknown interface")
    result = {"observedAt": datetime.now(timezone.utc).isoformat(), "host": socket.gethostname(),
              "interfaces": interfaces, "defaultRoutes": routes, "wifi": {},
              "ipv4Policy": {n: {f: sysctl(n, f) for f in ("rp_filter", "arp_ignore")}
                             for n in ["all", *selected]}, "dualHomedSameSubnet": [], "tests": []}
    networks = {}
    for x in interfaces:
        try:
            x["linkSpeedMbps"] = int(Path("/sys/class/net", x["name"], "speed").read_text().strip())
        except (OSError, ValueError):
            pass
        for a in x["ipv4"]:
            if x["state"] == "UP":
                networks.setdefault(str(ipaddress.ip_interface(a).network), set()).add(x["name"])
        if x["name"] in selected and Path("/sys/class/net", x["name"], "wireless").exists():
            result["wifi"][x["name"]] = wifi(x["name"])
    result["dualHomedSameSubnet"] = [{"subnet": n, "interfaces": sorted(v)} for n, v in networks.items() if len(v) > 1]
    if result["dualHomedSameSubnet"]:
        result["routingCaveat"] = "Pings bind the outgoing interface; dual-homed return routing and ARP flux can affect comparisons."
    tasks = []
    for interface in selected:
        targets = [("gateway", r["gateway"]) for r in routes if r.get("dev") == interface and r.get("gateway")]
        targets += [(k, t) for k, t in (("controller", args.controller), ("wan", args.wan_target)) if t]
        tasks += [(interface, k, t) for k, t in dict.fromkeys(targets)]
    with ThreadPoolExecutor(max_workers=4) as pool:
        result["tests"] = list(pool.map(ping, tasks))
    if args.arp_scan:
        try:
            result["arpScan"] = arp_scan(args.arp_scan, interfaces)
        except (OSError, ValueError, StopIteration) as e:
            result["arpScan"] = {"interface": args.arp_scan, "error": type(e).__name__ + ": " + str(e)}
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()

