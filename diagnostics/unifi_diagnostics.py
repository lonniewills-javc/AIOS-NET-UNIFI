"""Read-only UniFi Network diagnostic CLI; credentials stay server-side."""
import argparse
import hashlib
import json
import math
import os
import re
import ssl
import sys
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler
from urllib.error import HTTPError, URLError

MAX_PAGINATION_ROWS = 10000
CLIENT_TYPES = {"WIRELESS", "WIRED", "VPN", "TELEPORT"}
CLIENT_COVERAGE = "connected clients reported by this controller"
SWITCH_MODEL = "USW Pro 24 PoE"
SWITCH_LEGACY_MODEL = "US24PRO"
MAX_SWITCH_PORTS = 26
PORT_FAILURE_CODES = {"SWITCH_IDENTITY_UNVERIFIED", "SWITCH_OFFLINE", "SWITCH_PORT_REQUEST_FAILED",
                      "SWITCH_PORT_RESPONSE_INVALID", "SWITCH_PORT_COUNTERS_UNAVAILABLE"}
PORT_PACKET_COUNTER_FIELDS = {"rxPackets": "rx_packets", "txPackets": "tx_packets",
                              "rxBroadcastPackets": "rx_broadcast", "txBroadcastPackets": "tx_broadcast",
                              "rxMulticastPackets": "rx_multicast", "txMulticastPackets": "tx_multicast"}
PORT_COUNTER_FIELDS = {"rxBytes": "rx_bytes", "txBytes": "tx_bytes", "rxErrors": "rx_errors",
                       "txErrors": "tx_errors", "rxDropped": "rx_dropped", "txDropped": "tx_dropped",
                       **PORT_PACKET_COUNTER_FIELDS}


def switch_identity():
    """Private runtime configuration pins one switch; no discovery fallback."""
    device_id, mac_hash = os.getenv("UNIFI_SWITCH_DEVICE_ID"), os.getenv("UNIFI_SWITCH_MAC_SHA256")
    if (not isinstance(device_id, str) or re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", device_id) is None or
            not isinstance(mac_hash, str) or re.fullmatch(r"[a-f0-9]{64}", mac_hash) is None):
        return None, None
    return device_id, mac_hash


def uint64_text(value):
    """Keep full unsigned hardware counter precision across JSON and Firestore."""
    if isinstance(value, str) and re.fullmatch(r"(?:0|[1-9][0-9]{0,19})", value):
        number = int(value)
    elif type(value) is int:
        number = value
    else:
        return None
    return str(number) if 0 <= number <= 2**64 - 1 else None


def switch_port_unavailable(code):
    return {"state": "unavailable", "failureCode": code, "deviceId": switch_identity()[0],
            "observedAt": datetime.now(timezone.utc).isoformat(), "switchUptimeSeconds": None, "ports": []}


def project_switch_ports(payload):
    """Project only the pinned core switch's existing counters, never raw data."""
    switch_id, mac_hash = switch_identity()
    if switch_id is None:
        return switch_port_unavailable("SWITCH_IDENTITY_UNVERIFIED")
    if (not isinstance(payload, dict) or not isinstance(payload.get("meta"), dict) or payload["meta"].get("rc") != "ok" or
            not isinstance(payload.get("data"), list) or len(payload["data"]) > 128):
        return switch_port_unavailable("SWITCH_PORT_RESPONSE_INVALID")
    matches = []
    for row in payload["data"]:
        if not isinstance(row, dict):
            return switch_port_unavailable("SWITCH_PORT_RESPONSE_INVALID")
        mac = row.get("mac")
        if (isinstance(mac, str) and re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac) and
                hashlib.sha256(mac.lower().encode()).hexdigest() == mac_hash):
            matches.append(row)
    if len(matches) != 1 or matches[0].get("type") != "usw" or matches[0].get("model") != SWITCH_LEGACY_MODEL:
        return switch_port_unavailable("SWITCH_IDENTITY_UNVERIFIED")
    switch = matches[0]
    if type(switch.get("state")) is not int or switch["state"] != 1:
        return switch_port_unavailable("SWITCH_OFFLINE")
    ports = switch.get("port_table")
    if not isinstance(ports, list) or not 1 <= len(ports) <= MAX_SWITCH_PORTS:
        return switch_port_unavailable("SWITCH_PORT_RESPONSE_INVALID")
    result, indices, incomplete = [], set(), False
    for port in ports:
        if not isinstance(port, dict):
            return switch_port_unavailable("SWITCH_PORT_RESPONSE_INVALID")
        index = port.get("port_idx")
        if isinstance(index, str) and re.fullmatch(r"[1-9][0-9]?", index):
            index = int(index)
        if type(index) is not int or not 1 <= index <= MAX_SWITCH_PORTS or index in indices:
            return switch_port_unavailable("SWITCH_PORT_RESPONSE_INVALID")
        indices.add(index)
        fields = {key: uint64_text(port.get(source)) for key, source in PORT_COUNTER_FIELDS.items()}
        fields.update({key: port.get(source) if type(port.get(source)) is bool else None
                       for key, source in (("up", "up"), ("enabled", "enable"), ("fullDuplex", "full_duplex"))})
        speed = port.get("speed")
        fields["linkSpeedMbps"] = speed if fields["up"] is True and type(speed) in (int, float) and math.isfinite(speed) and 0 < speed <= 10000 else None
        fields["portIdx"] = index
        result.append(fields)
        incomplete |= any(fields[key] is None for key in PORT_COUNTER_FIELDS)
    uptime = switch.get("uptime")
    if type(uptime) not in (int, float) or not math.isfinite(uptime) or not 0 <= uptime <= 1e15:
        uptime = None
        incomplete = True
    observed = datetime.now(timezone.utc)
    last_seen = switch.get("last_seen")
    counter_observed = None
    if type(last_seen) in (int, float) and math.isfinite(last_seen) and 0 < last_seen <= observed.timestamp() + 5:
        try:
            counter_observed = datetime.fromtimestamp(last_seen, timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            pass
    incomplete |= counter_observed is None
    incomplete |= len(result) != MAX_SWITCH_PORTS
    return {"state": "partial" if incomplete else "succeeded",
            "failureCode": "SWITCH_PORT_COUNTERS_UNAVAILABLE" if incomplete else None,
            "deviceId": switch_id, "observedAt": observed.isoformat(), "counterObservedAt": counter_observed,
            "switchUptimeSeconds": uptime, "ports": sorted(result, key=lambda row: row["portIdx"])}

def _normalized_mac(value):
    if isinstance(value, str) and re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", value):
        return value.lower()
    return None


def _add_uplink_ports(devices, controller_macs, rows, now):
    """Only attach port numbers when both APIs identify the same managed parent."""
    by_mac = {}
    for row in rows:
        mac = _normalized_mac(row.get("mac"))
        if mac:
            by_mac[mac] = None if mac in by_mac else row
    counts = Counter(controller_macs.values())
    for device in devices:
        link = device.get("reportedUplink")
        if not link:
            continue
        mac = controller_macs.get(device["id"])
        parent_mac = controller_macs.get(link["deviceId"])
        if counts[mac] != 1 or counts[parent_mac] != 1:
            continue
        row = by_mac.get(mac)
        parent = by_mac.get(parent_mac)
        if any(not entry or type(entry.get("state")) is not int or entry["state"] != 1 for entry in (row, parent)):
            continue
        last_seen = row.get("last_seen")
        if any(type(time) not in (int, float) or not 0 <= now - time <= 240
               for time in (last_seen, parent.get("last_seen"))):
            continue
        uplink = row.get("uplink")
        if not isinstance(uplink, dict) or uplink.get("type") != "wire" or _normalized_mac(uplink.get("uplink_mac")) != parent_mac:
            continue
        for target, key in (("childPort", "port_idx"), ("parentPort", "uplink_remote_port")):
            index = uplink.get(key)
            if type(index) is int and 1 <= index <= 256:
                link[target] = index
                link["portObservedAt"] = datetime.fromtimestamp(last_seen, timezone.utc).isoformat()


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

class UniFi:
    def __init__(self, base, key, ca=None, private_ca_compat=False):
        parsed = urlsplit(base)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("Configure an HTTPS API base without credentials or query parameters")
        if not base.rstrip("/").endswith("/integration/v1"):
            raise ValueError("API base must end in /integration/v1")
        self.base = base.rstrip("/")
        self.key = key
        if private_ca_compat and not ca:
            raise ValueError("Private certificate compatibility requires an explicit trust file")
        context = ssl.create_default_context(cafile=ca)
        if private_ca_compat:
            # Some CloudKey private certificates lack RFC 5280 CA extensions.
            # Preserve certificate/signature and hostname verification, using
            # the same OpenSSL compatibility behavior as Python before 3.13.
            context.verify_flags &= ~ssl.VERIFY_X509_STRICT
        self.opener = build_opener(HTTPSHandler(context=context), NoRedirect())

    def get(self, path, **params):
        return self._get_json(self.base + path + ("?" + urlencode(params) if params else ""))

    def _get_json(self, url):
        req = Request(url,
                      headers={"X-API-Key": self.key, "Accept": "application/json"}, method="GET")
        with self.opener.open(req, timeout=15) as response:
            raw = response.read(4_000_001)
            if len(raw) > 4_000_000:
                raise ValueError("API response exceeds size limit")
            return json.loads(raw)

    def switch_port_snapshot(self, devices, controller_macs=None):
        # This one fixed sibling endpoint uses the same controller, TLS, key,
        # response bound and GET-only transport. No caller-selected paths.
        switch_id, _ = switch_identity()
        if switch_id is None:
            return switch_port_unavailable("SWITCH_IDENTITY_UNVERIFIED")
        matches = [row for row in devices if row.get("id") == switch_id]
        if (len(matches) != 1 or matches[0].get("model") != SWITCH_MODEL or
                not isinstance(matches[0].get("features"), list) or "switching" not in matches[0]["features"]):
            return switch_port_unavailable("SWITCH_IDENTITY_UNVERIFIED")
        if matches[0].get("state") != "ONLINE":
            return switch_port_unavailable("SWITCH_OFFLINE")
        try:
            payload = self._get_json(self.base[:-len("/integration/v1")] + "/api/s/default/stat/device")
            projected = project_switch_ports(payload)
            if controller_macs and projected["state"] in {"partial", "succeeded"}:
                _add_uplink_ports(devices, controller_macs, payload["data"], datetime.now(timezone.utc).timestamp())
            return projected
        except (HTTPError, URLError, TimeoutError, ValueError):
            return switch_port_unavailable("SWITCH_PORT_REQUEST_FAILED")

    def pages(self, path):
        offset = 0
        expected_total = None
        seen_ids = set()
        while offset < MAX_PAGINATION_ROWS:
            result = self.get(path, offset=offset, limit=100)
            if not isinstance(result, dict):
                raise ValueError("Unexpected pagination response")
            rows = result.get("data")
            total = result.get("totalCount")
            if (not isinstance(rows, list) or len(rows) > 100
                    or type(total) is not int or total < 0
                    or (expected_total is not None and total != expected_total)
                    or ("offset" in result and (type(result["offset"]) is not int or result["offset"] != offset))
                    or ("count" in result and (type(result["count"]) is not int or result["count"] != len(rows)))
                    or offset + len(rows) > total or (not rows and offset < total)):
                raise ValueError("Incomplete or inconsistent pagination response")
            expected_total = total
            for row in rows:
                if (not isinstance(row, dict) or not isinstance(row.get("id"), str)
                        or not row["id"] or row["id"] in seen_ids):
                    raise ValueError("Invalid or repeated pagination record")
                seen_ids.add(row["id"])
                yield row
            offset += len(rows)
            if offset == total:
                return
        raise ValueError("Pagination limit reached")

    def snapshot(self, site_id, include_clients=False, inventory_only=False, include_switch_ports=False):
        site = "/sites/" + quote(site_id, safe="")
        devices = []
        # Matching identifiers exist only during the private managed-infrastructure projection.
        controller_macs = {}
        for node in self.pages(site + "/devices"):
            item = {k: node[k] for k in ("id", "name", "model", "state", "firmwareVersion", "features") if k in node}
            if not inventory_only:
                device_path = site + "/devices/" + quote(node["id"], safe="")
                try:
                    details = self.get(device_path)
                    if not isinstance(details, dict) or not isinstance(details.get("interfaces"), dict):
                        raise ValueError("Unexpected device details response")
                    item["interfaces"] = sanitize_stats(details["interfaces"])
                    parent = details.get("uplink")
                    if include_switch_ports and details.get("id") == node["id"] and isinstance(parent, dict) and valid_reference(parent.get("deviceId")):
                        item["reportedUplink"] = {"deviceId": parent["deviceId"]}
                    mac = _normalized_mac(node.get("macAddress"))
                    if mac and include_switch_ports:
                        controller_macs[node["id"]] = mac
                except HTTPError as exc:
                    item["detailsError"] = "HTTP " + str(exc.code)
                except (URLError, TimeoutError, ValueError):
                    item["detailsError"] = "Unavailable"
                try:
                    stats = self.get(device_path + "/statistics/latest")
                    item["statistics"] = sanitize_stats(stats)
                    if not has_metric_value(item["statistics"]):
                        item["statisticsError"] = "No supported statistics returned"
                except HTTPError as exc:
                    item["statisticsError"] = "HTTP " + str(exc.code)
                except (URLError, TimeoutError, ValueError):
                    item["statisticsError"] = "Unavailable"
            devices.append(item)
        client_count = None
        clients = []
        client_error = None
        devices_by_id = {device["id"]: device for device in devices}
        for device in devices:
            link = device.get("reportedUplink")
            if link:
                parent = devices_by_id.get(link["deviceId"])
                if not parent or parent is device or parent.get("state") != "ONLINE" or device.get("state") != "ONLINE":
                    del device["reportedUplink"]
        try:
            count = 0
            for row in self.pages(site + "/clients"):
                if include_clients:
                    clients.append(private_client_inventory(row, devices_by_id))
                count += 1
            # A subtotal from a failed later page must never look complete.
            client_count = count
        except HTTPError as exc:
            client_error = "HTTP " + str(exc.code)
        except (URLError, TimeoutError, ValueError):
            client_error = "Unavailable or incomplete client inventory"
        switch_ports = self.switch_port_snapshot(devices, controller_macs) if include_switch_ports and not inventory_only else None
        result = {"observedAt": datetime.now(timezone.utc).isoformat(), "siteId": site_id,
                  "devices": devices, "connectedClientCount": client_count,
                  "partial": client_count is None or any("statisticsError" in d or "detailsError" in d for d in devices)}
        if switch_ports is not None:
            result["switchPortCounters"] = switch_ports
        if inventory_only:
            result["collectionScope"] = "inventory-only"
        if include_clients:
            associations_complete = client_count is not None and all(
                row["association"]["status"] in {"resolved", "not-applicable"} for row in clients)
            result["clients"] = clients
            result["clientInventory"] = {
                "coverage": CLIENT_COVERAGE,
                "collectionComplete": client_count is not None,
                "associationsComplete": associations_complete,
                "returnedClientCount": len(clients),
            }
            if client_error:
                result["clientInventory"]["error"] = client_error
            result["partial"] = result["partial"] or not associations_complete
        return result

def private_client_inventory(row, devices_by_id):
    """Project only the explicitly requested private inventory fields.

    Network v11.0.97 OpenAPI: Wired/Wireless client overview includes
    uplinkDeviceId; an AP is identified by the adopted device's accessPoint
    feature. Never infer a relationship from a name, SSID, MAC, or BSSID.
    """
    if not isinstance(row, dict) or not valid_reference(row.get("id")):
        raise ValueError("Invalid client inventory record")
    name = row.get("name")
    kind = row.get("type")
    item = {"id": row["id"],
            "name": name[:256] if isinstance(name, str) and name.strip() else "Unnamed client",
            "type": kind if isinstance(kind, str) and kind in CLIENT_TYPES else "UNKNOWN"}
    connected_at = row.get("connectedAt")
    if isinstance(connected_at, str) and connected_at and len(connected_at) <= 64:
        item["connectedAt"] = connected_at
    upstream_id = row.get("uplinkDeviceId")
    if valid_reference(upstream_id):
        item["uplinkDeviceId"] = upstream_id
    if item["type"] in {"VPN", "TELEPORT"}:
        association = {"status": "not-applicable"}
    elif item["type"] == "UNKNOWN":
        association = {"status": "unsupported-client-type"}
    elif upstream_id is None or upstream_id == "":
        association = {"status": "not-reported"}
    elif not valid_reference(upstream_id):
        association = {"status": "invalid-uplink"}
    elif upstream_id not in devices_by_id:
        association = {"status": "unresolved"}
    else:
        device = devices_by_id[upstream_id]
        features = device.get("features")
        is_ap = isinstance(features, list) and "accessPoint" in features
        association = {"status": "resolved", "deviceId": upstream_id}
        for source, target in (("name", "deviceName"), ("state", "deviceState")):
            value = device.get(source)
            if isinstance(value, str) and value.strip():
                association[target] = value[:256]
        if item["type"] == "WIRELESS" and not is_ap:
            association["status"] = "unexpected-uplink-type"
        else:
            association["kind"] = "access-point" if item["type"] == "WIRELESS" else "wired-uplink"
    item["association"] = association
    return item

def valid_reference(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value) is not None

# Statistics remain identity-free. Private clients have a separate opt-in projection.
METRICS = {"uptimeSec", "uptime", "cpuUtilizationPct", "memoryUtilizationPct",
           "loadAverage1Min", "loadAverage5Min", "loadAverage15Min", "lastHeartbeatAt",
           "nextHeartbeatAt", "txRateBps", "rxRateBps", "txBytes", "rxBytes",
           "channel", "channelWidth", "channelWidthMHz", "wlanStandard",
           "frequencyGHz", "frequency", "band", "noise",
           "channelUtilizationPct", "interferencePct", "retryPct", "clientCount",
           "connectedClientCount", "speedMbps", "maxSpeedMbps", "idx", "state",
           "txRetries", "txRetriesPct", "signalStrengthDbm"}
CONTAINERS = {"uplink", "radios", "interfaces", "ports", "radioStatistics", "statistics", "data"}
STATISTIC_VALUES = METRICS - {"channel", "channelWidth", "channelWidthMHz", "wlanStandard",
                            "frequencyGHz", "frequency", "band", "idx", "state",
                            "maxSpeedMbps"}
def sanitize_stats(value):
    if isinstance(value, list):
        return [sanitize_stats(x) for x in value if isinstance(x, dict)]
    if not isinstance(value, dict):
        return {}
    out = {}
    for key, item in value.items():
        if key in METRICS and isinstance(item, (str, int, float, bool)):
            out[key] = item
        elif key in CONTAINERS and isinstance(item, (dict, list)):
            out[key] = sanitize_stats(item)
    return out

def has_metric_value(value):
    """Require a measurement, not only radio descriptors; a measured zero is valid."""
    if isinstance(value, dict):
        return any((key in STATISTIC_VALUES and isinstance(item, (str, int, float, bool))
                    and (not isinstance(item, str) or bool(item.strip())))
                   or (isinstance(item, (dict, list)) and has_metric_value(item))
                   for key, item in value.items())
    if isinstance(value, list):
        return any(has_metric_value(item) for item in value)
    return False

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=["sites", "snapshot"])
    parser.add_argument("--site-id")
    parser.add_argument("--include-clients", action="store_true",
                        help="Include private current client names and upstream-device associations")
    parser.add_argument("--inventory-only", action="store_true",
                        help="Collect device/client overviews without per-device details or statistics")
    args = parser.parse_args()
    if args.include_clients and args.operation != "snapshot":
        parser.error("--include-clients is only valid with snapshot")
    if args.inventory_only and args.operation != "snapshot":
        parser.error("--inventory-only is only valid with snapshot")
    try:
        client = UniFi(os.environ["UNIFI_API_BASE"], os.environ["UNIFI_API_KEY"], os.getenv("UNIFI_CA_FILE"),
                       os.getenv("UNIFI_PRIVATE_CA_COMPAT") == "1")
        if args.operation == "sites":
            result = [{k: row[k] for k in ("id", "name") if k in row} for row in client.pages("/sites")]
        else:
            if not args.site_id or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", args.site_id):
                parser.error("snapshot requires a valid --site-id")
            result = client.snapshot(args.site_id, include_clients=args.include_clients,
                                     inventory_only=args.inventory_only)
        print(json.dumps(result, indent=2))
        return 0
    except HTTPError as exc:
        print("UniFi request failed: HTTP " + str(exc.code), file=sys.stderr)
    except (KeyError, ValueError, URLError, TimeoutError):
        print("UniFi request failed: check protected configuration, TLS, reachability and API compatibility", file=sys.stderr)
    return 1

if __name__ == "__main__":
    sys.exit(main())



