"""Read-only UniFi Network diagnostic CLI; credentials stay server-side."""
import argparse
import json
import os
import re
import ssl
import sys
from datetime import datetime, timezone
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler
from urllib.error import HTTPError, URLError

MAX_PAGINATION_ROWS = 10000
CLIENT_TYPES = {"WIRELESS", "WIRED", "VPN", "TELEPORT"}
CLIENT_COVERAGE = "connected clients reported by this controller"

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
        req = Request(self.base + path + ("?" + urlencode(params) if params else ""),
                      headers={"X-API-Key": self.key, "Accept": "application/json"}, method="GET")
        with self.opener.open(req, timeout=15) as response:
            raw = response.read(4_000_001)
            if len(raw) > 4_000_000:
                raise ValueError("API response exceeds size limit")
            return json.loads(raw)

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

    def snapshot(self, site_id, include_clients=False, inventory_only=False):
        site = "/sites/" + quote(site_id, safe="")
        devices = []
        for node in self.pages(site + "/devices"):
            item = {k: node[k] for k in ("id", "name", "model", "state", "firmwareVersion", "features") if k in node}
            if not inventory_only:
                device_path = site + "/devices/" + quote(node["id"], safe="")
                try:
                    details = self.get(device_path)
                    if not isinstance(details, dict) or not isinstance(details.get("interfaces"), dict):
                        raise ValueError("Unexpected device details response")
                    item["interfaces"] = sanitize_stats(details["interfaces"])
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
        result = {"observedAt": datetime.now(timezone.utc).isoformat(), "siteId": site_id,
                  "devices": devices, "connectedClientCount": client_count,
                  "partial": client_count is None or any("statisticsError" in d or "detailsError" in d for d in devices)}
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


