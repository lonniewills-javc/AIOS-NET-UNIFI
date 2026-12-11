import io
import copy
import hashlib
import json
import unittest
import ssl
from datetime import datetime, timezone
from unittest.mock import patch
from urllib.error import HTTPError
from unifi_diagnostics import (UniFi, main, private_client_inventory, sanitize_stats, project_switch_ports,
                              SWITCH_MODEL, SWITCH_LEGACY_MODEL, uint64_text)

SWITCH_DEVICE_ID = "00000000-0000-4000-8000-000000000002"

# Relevant fields from the official Network v10.4.57 OpenAPI response shapes:
# https://developer.ui.com/network/v10.4.57/openapi.json
DEVICE_DETAILS = {
    "id": "a", "name": "AP", "ipAddress": "private", "macAddress": "private",
    "interfaces": {
        "radios": [{"frequencyGHz": 5, "channel": 36,
                    "channelWidthMHz": 80, "wlanStandard": "802.11ax"}],
        "ports": [{"idx": 1, "state": "UP", "speedMbps": 1000,
                   "maxSpeedMbps": 1000, "macAddress": "private"}],
    },
}
DEVICE_STATISTICS = {
    "uptimeSec": 100, "cpuUtilizationPct": 12, "memoryUtilizationPct": 33,
    "uplink": {"txRateBps": 100, "rxRateBps": 200},
    "interfaces": {"radios": [{"frequencyGHz": 5, "txRetriesPct": 4.5}]},
}

class DiagnosticTests(unittest.TestCase):
    def test_private_fields_excluded(self):
        self.assertEqual(sanitize_stats({"cpuUtilizationPct": 12, "macAddress": "private", "uplink": {"txRateBps": 100, "ipAddress": "private"}}),
                         {"cpuUtilizationPct": 12, "uplink": {"txRateBps": 100}})

    def test_tls_required(self):
        with self.assertRaises(ValueError):
            UniFi("http://example.com/integration/v1", "test")

    def test_private_ca_compatibility_keeps_certificate_and_hostname_checks(self):
        context = ssl.create_default_context()
        with patch('unifi_diagnostics.ssl.create_default_context', return_value=context):
            UniFi("https://unifi.local/integration/v1", "test", ca="explicit-trust.pem", private_ca_compat=True)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertFalse(context.verify_flags & ssl.VERIFY_X509_STRICT)

    def test_private_ca_compatibility_requires_explicit_trust(self):
        with self.assertRaises(ValueError):
            UniFi("https://unifi.local/integration/v1", "test", private_ca_compat=True)

    def test_pagination(self):
        client = UniFi("https://example.com/integration/v1", "test")
        with patch.object(client, "get", side_effect=[{"data":[{"id":"a"}],"totalCount":2},{"data":[{"id":"b"}],"totalCount":2}]):
            self.assertEqual(list(client.pages("/sites")), [{"id":"a"},{"id":"b"}])

    def snapshot(self, details=DEVICE_DETAILS, statistics=DEVICE_STATISTICS):
        client = UniFi("https://example.com/integration/v1", "test")
        with patch.object(client, "pages", side_effect=[[{"id":"a","name":"AP","macAddress":"private"}], [{}]]), patch.object(client, "get", side_effect=[details, statistics]) as get:
            result = client.snapshot("site")
        self.assertEqual([call.args[0] for call in get.call_args_list],
                         ["/sites/site/devices/a", "/sites/site/devices/a/statistics/latest"])
        return result

    def test_snapshot_preserves_documented_radio_fields(self):
        result = self.snapshot()
        self.assertFalse(result["partial"])
        self.assertEqual(result["connectedClientCount"], 1)
        device = result["devices"][0]
        self.assertEqual(device["statistics"], DEVICE_STATISTICS)
        self.assertEqual(device["interfaces"]["radios"][0],
                         {"frequencyGHz": 5, "channel": 36,
                          "channelWidthMHz": 80, "wlanStandard": "802.11ax"})
        self.assertEqual(device["interfaces"]["ports"][0],
                         {"idx": 1, "state": "UP", "speedMbps": 1000, "maxSpeedMbps": 1000})
        self.assertNotIn("macAddress", device)
        self.assertNotIn("ipAddress", device)

    def test_empty_or_unsupported_statistics_are_partial(self):
        for statistics in ({}, {"interfaces": {}}, {"interfaces": {"radios": [{}]}},
                           {"interfaces": {"radios": [{"frequencyGHz": 5}]}},
                           {"lastHeartbeatAt": ""}, {"newMetric": 45}, None):
            with self.subTest(statistics=statistics):
                result = self.snapshot(statistics=statistics)
                self.assertTrue(result["partial"])
                self.assertEqual(result["devices"][0]["statisticsError"],
                                 "No supported statistics returned")

    def test_zero_is_valid_statistics(self):
        result = self.snapshot(statistics={"uptimeSec": 0, "interfaces": {
            "radios": [{"frequencyGHz": 5, "txRetriesPct": 0}]}})
        self.assertFalse(result["partial"])
        self.assertEqual(result["devices"][0]["statistics"]["interfaces"]["radios"][0]["txRetriesPct"], 0)

    def test_unavailable_details_are_partial_but_statistics_survive(self):
        error = HTTPError("https://example.com", 503, "Unavailable", {}, None)
        result = self.snapshot(details=error)
        self.assertTrue(result["partial"])
        self.assertEqual(result["devices"][0]["detailsError"], "HTTP 503")
        self.assertEqual(result["devices"][0]["statistics"], DEVICE_STATISTICS)

# Synthetic values using documented Network v11.0.97 response fields:
# https://developer.ui.com/network/v11.0.97/openapi.json
# No controller export or real client identity is used in these fixtures.
AP_ID = "00000000-0000-4000-8000-000000000001"
SWITCH_ID = "00000000-0000-4000-8000-000000000002"
MISSING_ID = "00000000-0000-4000-8000-000000000003"
INVENTORY_DEVICES = [
    {"id": AP_ID, "name": "Synthetic AP", "state": "ONLINE", "features": ["accessPoint"]},
    {"id": SWITCH_ID, "name": "Synthetic switch", "state": "ONLINE", "features": ["switching"]},
]

def client_row(number=1, kind="WIRELESS", upstream=AP_ID):
    row = {"id": "10000000-0000-4000-8000-" + str(number).zfill(12),
           "name": "Synthetic client " + str(number), "type": kind,
           "connectedAt": "2026-01-01T12:00:00Z",
           "macAddress": "sensitive-mac-sentinel", "ipAddress": "sensitive-ip-sentinel",
           "access": {"type": "GUEST", "authorized": True, "token": "sensitive-token-sentinel"},
           "raw": {"password": "sensitive-password-sentinel"}}
    if upstream is not None:
        row["uplinkDeviceId"] = upstream
    return row

class ClientInventoryTests(unittest.TestCase):
    def collect(self, pages, include_clients=True, devices=None):
        devices = INVENTORY_DEVICES if devices is None else devices
        client = UniFi("https://example.com/integration/v1", "test")
        client_requests = []
        pages = iter(pages)
        def get(path, **params):
            if path == "/sites/site/devices":
                return {"data": devices, "totalCount": len(devices)}
            if path == "/sites/site/clients":
                client_requests.append(params)
                page = next(pages)
                if isinstance(page, Exception):
                    raise page
                return page
            if path.endswith("/statistics/latest"):
                return {"uptimeSec": 12}
            if path in {"/sites/site/devices/" + device["id"] for device in devices}:
                return {"interfaces": {}}
            self.fail("Unexpected API request")
        with patch.object(client, "get", side_effect=get):
            result = client.snapshot("site", include_clients=include_clients)
        return result, client_requests

    def test_default_stays_aggregate_only(self):
        result, _ = self.collect([{"data": [client_row()], "totalCount": 1}], include_clients=False)
        self.assertEqual(set(result), {"observedAt", "siteId", "devices", "connectedClientCount", "partial"})
        self.assertEqual(result["connectedClientCount"], 1)
        self.assertFalse(result["partial"])
        self.assertNotIn("Synthetic client", json.dumps(result))
        self.assertNotIn("sensitive-", json.dumps(result))

    def test_private_projection_and_exact_ap_or_wired_resolution(self):
        rows = [client_row(), client_row(2, "WIRED", SWITCH_ID)]
        result, _ = self.collect([{"data": rows, "totalCount": 2}])
        wireless, wired = result["clients"]
        self.assertEqual(set(wireless), {"id", "name", "type", "connectedAt", "uplinkDeviceId", "association"})
        self.assertEqual(wireless["association"], {
            "status": "resolved", "kind": "access-point", "deviceId": AP_ID,
            "deviceName": "Synthetic AP", "deviceState": "ONLINE"})
        self.assertEqual(wired["association"], {
            "status": "resolved", "kind": "wired-uplink", "deviceId": SWITCH_ID,
            "deviceName": "Synthetic switch", "deviceState": "ONLINE"})
        self.assertEqual(result["clientInventory"], {
            "coverage": "connected clients reported by this controller",
            "collectionComplete": True, "associationsComplete": True, "returnedClientCount": 2})
        self.assertFalse(result["partial"])
        self.assertNotIn("sensitive-", json.dumps(result))

    def test_short_pages_still_follow_total_count(self):
        result, requests = self.collect([
            {"data": [client_row()], "totalCount": 2, "offset": 0, "count": 1},
            {"data": [client_row(2)], "totalCount": 2, "offset": 1, "count": 1},
        ])
        self.assertEqual(requests, [{"offset": 0, "limit": 100}, {"offset": 1, "limit": 100}])
        self.assertEqual(result["connectedClientCount"], 2)
        self.assertTrue(result["clientInventory"]["collectionComplete"])

    def test_inventory_only_uses_overview_pages_and_preserves_associations(self):
        client = UniFi("https://example.com/integration/v1", "test")
        pages = [
            {"data": INVENTORY_DEVICES, "totalCount": 2},
            {"data": [client_row()], "totalCount": 2, "offset": 0, "count": 1},
            {"data": [client_row(2, "WIRED", SWITCH_ID)], "totalCount": 2, "offset": 1, "count": 1},
        ]
        with patch.object(client, "get", side_effect=pages) as get:
            result = client.snapshot("site", include_clients=True, inventory_only=True)
        self.assertEqual([(call.args[0], call.kwargs) for call in get.call_args_list], [
            ("/sites/site/devices", {"offset": 0, "limit": 100}),
            ("/sites/site/clients", {"offset": 0, "limit": 100}),
            ("/sites/site/clients", {"offset": 1, "limit": 100}),
        ])
        self.assertEqual(result["collectionScope"], "inventory-only")
        self.assertEqual(result["devices"], INVENTORY_DEVICES)
        self.assertEqual(result["connectedClientCount"], 2)
        self.assertEqual(result["clientInventory"]["returnedClientCount"], 2)
        self.assertTrue(result["clientInventory"]["collectionComplete"])
        self.assertTrue(result["clientInventory"]["associationsComplete"])
        self.assertFalse(result["partial"])
        self.assertEqual([row["association"]["kind"] for row in result["clients"]],
                         ["access-point", "wired-uplink"])
        self.assertEqual([row["association"]["deviceId"] for row in result["clients"]],
                         [AP_ID, SWITCH_ID])
        self.assertNotIn("sensitive-", json.dumps(result))

    def test_inventory_only_does_not_implicitly_include_client_identities(self):
        client = UniFi("https://example.com/integration/v1", "test")
        with patch.object(client, "get", side_effect=[
            {"data": INVENTORY_DEVICES, "totalCount": 2},
            {"data": [client_row()], "totalCount": 1},
        ]) as get:
            result = client.snapshot("site", inventory_only=True)
        self.assertEqual(get.call_count, 2)
        self.assertEqual(result["collectionScope"], "inventory-only")
        self.assertEqual(result["connectedClientCount"], 1)
        self.assertFalse(result["partial"])
        self.assertNotIn("clients", result)
        self.assertNotIn("clientInventory", result)
        self.assertNotIn("Synthetic client", json.dumps(result))
        self.assertNotIn("sensitive-", json.dumps(result))

    def test_later_page_failure_keeps_partial_rows_and_unknown_total(self):
        error = HTTPError("https://example.com/private-credential", 403, "private-response", {}, None)
        for include_clients in (False, True):
            with self.subTest(include_clients=include_clients):
                result, _ = self.collect([
                    {"data": [client_row()], "totalCount": 2}, error,
                ], include_clients=include_clients)
                self.assertIsNone(result["connectedClientCount"])
                self.assertTrue(result["partial"])
                self.assertNotIn("private-", json.dumps(result))
                if include_clients:
                    self.assertEqual(len(result["clients"]), 1)
                    self.assertFalse(result["clientInventory"]["collectionComplete"])
                    self.assertFalse(result["clientInventory"]["associationsComplete"])
                    self.assertEqual(result["clientInventory"]["error"], "HTTP 403")

    def test_missing_unmatched_invalid_and_non_ap_relationships_are_explicit(self):
        rows = [client_row(1, upstream=None), client_row(2, upstream=MISSING_ID),
                client_row(3, upstream={"id": AP_ID, "token": "sensitive-token-sentinel"}),
                client_row(4, upstream=SWITCH_ID)]
        result, _ = self.collect([{"data": rows, "totalCount": len(rows)}])
        self.assertEqual([row["association"]["status"] for row in result["clients"]],
                         ["not-reported", "unresolved", "invalid-uplink", "unexpected-uplink-type"])
        self.assertNotIn("uplinkDeviceId", result["clients"][2])
        self.assertNotIn("kind", result["clients"][3]["association"])
        self.assertTrue(result["clientInventory"]["collectionComplete"])
        self.assertFalse(result["clientInventory"]["associationsComplete"])
        self.assertTrue(result["partial"])
        self.assertNotIn("sensitive-", json.dumps(result))

    def test_vpn_teleport_and_unknown_type_do_not_guess_an_ap(self):
        devices = {device["id"]: device for device in INVENTORY_DEVICES}
        for kind in ("VPN", "TELEPORT", "NEW_TYPE", {"raw": "sensitive-value"}):
            row = private_client_inventory(client_row(kind=kind), devices)
            expected = "not-applicable" if isinstance(kind, str) and kind in {"VPN", "TELEPORT"} else "unsupported-client-type"
            self.assertEqual(row["association"], {"status": expected})
            self.assertNotIn("sensitive-", json.dumps(row))

    def test_ap_name_or_radio_hint_is_not_used_to_guess_membership(self):
        devices = {AP_ID: {"id": AP_ID, "name": "AP from name only", "state": "ONLINE", "features": ["switching"]}}
        row = client_row()
        row.update({"ssid": "AP from name only", "bssid": "sensitive-bssid", "signalStrengthDbm": -40})
        projected = private_client_inventory(row, devices)
        self.assertEqual(projected["association"]["status"], "unexpected-uplink-type")
        self.assertNotIn("kind", projected["association"])
        self.assertNotIn("sensitive-", json.dumps(projected))

    def test_reported_offline_ap_state_is_preserved_without_changing_relation(self):
        devices = [dict(INVENTORY_DEVICES[0], state="OFFLINE")]
        result, _ = self.collect([{"data": [client_row()], "totalCount": 1}], devices=devices)
        self.assertEqual(result["clients"][0]["association"]["deviceState"], "OFFLINE")
        self.assertEqual(result["clients"][0]["association"]["status"], "resolved")

    def test_empty_connected_inventory_is_complete_not_an_offline_roster(self):
        result, _ = self.collect([{"data": [], "totalCount": 0}])
        self.assertEqual(result["clients"], [])
        self.assertEqual(result["connectedClientCount"], 0)
        self.assertTrue(result["clientInventory"]["collectionComplete"])
        self.assertFalse(result["partial"])

    def test_repeated_page_or_changing_total_cannot_report_complete(self):
        for second_page in (
                {"data": [client_row()], "totalCount": 2},
                {"data": [], "totalCount": 2},
                {"data": [client_row(2)], "totalCount": 3},
                {"data": [client_row(2)], "totalCount": 2, "offset": 0},
                {"data": [client_row(2)], "totalCount": 2, "count": 2}):
            with self.subTest(second_page=second_page):
                result, _ = self.collect([{"data": [client_row()], "totalCount": 2}, second_page])
                self.assertIsNone(result["connectedClientCount"])
                self.assertEqual(len(result["clients"]), 1)
                self.assertFalse(result["clientInventory"]["collectionComplete"])
                self.assertTrue(result["partial"])

    def test_schema_failures_do_not_export_raw_payloads(self):
        for page in (None, {}, {"data": "sensitive-body", "totalCount": 1},
                     {"data": [client_row()], "totalCount": True},
                     {"data": [{"macAddress": "sensitive-mac"}], "totalCount": 1},
                     {"data": [dict(client_row(), id={"secret": "sensitive-id"})], "totalCount": 1}):
            with self.subTest(page=page):
                result, _ = self.collect([page])
                self.assertIsNone(result["connectedClientCount"])
                self.assertFalse(result["clientInventory"]["collectionComplete"])
                self.assertNotIn("sensitive-", json.dumps(result))

    def test_pagination_limit_is_an_incomplete_inventory(self):
        with patch("unifi_diagnostics.MAX_PAGINATION_ROWS", 2):
            result, _ = self.collect([
                {"data": [client_row()], "totalCount": 3},
                {"data": [client_row(2)], "totalCount": 3},
            ])
        self.assertIsNone(result["connectedClientCount"])
        self.assertEqual(result["clientInventory"]["returnedClientCount"], 2)
        self.assertFalse(result["clientInventory"]["collectionComplete"])

    def test_cli_opt_in_is_explicit_and_snapshot_only(self):
        with patch("sys.argv", ["unifi_diagnostics.py", "snapshot", "--site-id", "site", "--include-clients"]), \
                patch.dict("os.environ", {"UNIFI_API_BASE": "https://example.com/integration/v1", "UNIFI_API_KEY": "test"}), \
                patch("unifi_diagnostics.UniFi") as client_type, patch("sys.stdout", new_callable=io.StringIO):
            client_type.return_value.snapshot.return_value = {"partial": False}
            self.assertEqual(main(), 0)
            client_type.return_value.snapshot.assert_called_once_with("site", include_clients=True, inventory_only=False)
        with patch("sys.argv", ["unifi_diagnostics.py", "sites", "--include-clients"]), \
                patch("unifi_diagnostics.UniFi") as client_type, patch("sys.stderr", new_callable=io.StringIO), \
                self.assertRaises(SystemExit) as raised:
            main()
        self.assertEqual(raised.exception.code, 2)
        client_type.assert_not_called()

    def test_cli_inventory_only_is_explicit_and_snapshot_only(self):
        with patch("sys.argv", ["unifi_diagnostics.py", "snapshot", "--site-id", "site", "--inventory-only", "--include-clients"]), \
                patch.dict("os.environ", {"UNIFI_API_BASE": "https://example.com/integration/v1", "UNIFI_API_KEY": "test"}), \
                patch("unifi_diagnostics.UniFi") as client_type, patch("sys.stdout", new_callable=io.StringIO):
            client_type.return_value.snapshot.return_value = {"collectionScope": "inventory-only", "partial": False}
            self.assertEqual(main(), 0)
            client_type.return_value.snapshot.assert_called_once_with("site", include_clients=True, inventory_only=True)
        with patch("sys.argv", ["unifi_diagnostics.py", "sites", "--inventory-only"]), \
                patch("unifi_diagnostics.UniFi") as client_type, patch("sys.stderr", new_callable=io.StringIO), \
                self.assertRaises(SystemExit) as raised:
            main()
        self.assertEqual(raised.exception.code, 2)
        client_type.assert_not_called()

class SwitchPortTests(unittest.TestCase):
    MAC = "02:00:00:00:00:01"

    def setUp(self):
        self.pin = patch.dict("os.environ", {"UNIFI_SWITCH_DEVICE_ID": SWITCH_DEVICE_ID,
                                             "UNIFI_SWITCH_MAC_SHA256": hashlib.sha256(self.MAC.encode()).hexdigest()})
        self.pin.start()
        self.addCleanup(self.pin.stop)

    def payload(self):
        return {"meta": {"rc": "ok"}, "data": [{"mac": self.MAC, "type": "usw", "model": SWITCH_LEGACY_MODEL,
                 "state": 1, "uptime": 4000, "last_seen": int(datetime.now(timezone.utc).timestamp()),
                 "name": "PRIVATE_NAME", "ip": "PRIVATE_IP", "password": "PRIVATE_SECRET",
                 "port_table": [{"port_idx": index, "rx_bytes": index * 1000000, "tx_bytes": index * 2000000,
                                 "rx_errors": 0, "tx_errors": 0, "rx_dropped": 0, "tx_dropped": 0,
                                 "rx_packets": 1000, "tx_packets": 2000, "rx_broadcast": 0, "tx_broadcast": 10,
                                 "rx_multicast": 20, "tx_multicast": 30,
                                 "up": True, "enable": True, "full_duplex": True, "speed": 1000,
                                 "name": "PRIVATE_PORT", "mac_table": [{"name": "PRIVATE_CLIENT"}]}
                                for index in range(1, 27)]}]}

    def devices(self):
        return [{"id": SWITCH_DEVICE_ID, "model": SWITCH_MODEL, "state": "ONLINE", "features": ["switching"]}]

    def test_port_projection_is_fixed_private_and_full_precision(self):
        payload = self.payload()
        payload["data"][0]["port_table"][0]["rx_bytes"] = 2**64 - 1
        result = project_switch_ports(payload)
        self.assertEqual(result["state"], "succeeded")
        self.assertEqual(len(result["ports"]), 26)
        self.assertEqual(result["ports"][0]["rxBytes"], "18446744073709551615")
        self.assertEqual(result["ports"][0]["rxErrors"], "0")
        self.assertEqual(result["ports"][0]["linkSpeedMbps"], 1000)
        self.assertEqual(result["switchUptimeSeconds"], 4000)
        self.assertEqual(result["ports"][0]["rxPackets"], "1000")
        self.assertEqual(result["ports"][0]["rxBroadcastPackets"], "0")
        self.assertEqual(result["ports"][0]["txBroadcastPackets"], "10")
        self.assertEqual(result["ports"][0]["rxMulticastPackets"], "20")
        self.assertEqual(result["ports"][0]["txMulticastPackets"], "30")
        self.assertEqual(datetime.fromisoformat(result["counterObservedAt"]).timestamp(), payload["data"][0]["last_seen"])
        serialized = json.dumps(result)
        for private in (self.MAC, "PRIVATE_", "mac_table", "password", "port_table"):
            self.assertNotIn(private, serialized)

    def test_packet_counters_keep_uint64_precision_and_missing_is_not_zero(self):
        payload = self.payload()
        port = payload["data"][0]["port_table"][0]
        port["rx_packets"] = 2**64 - 1
        port["tx_broadcast"] = "9007199254740993"
        del port["rx_multicast"]
        port["tx_multicast"] = True
        projected = project_switch_ports(payload)
        self.assertEqual(projected["state"], "partial")
        row = projected["ports"][0]
        self.assertEqual(row["rxPackets"], "18446744073709551615")
        self.assertEqual(row["txBroadcastPackets"], "9007199254740993")
        self.assertEqual(row["rxBroadcastPackets"], "0")
        self.assertIsNone(row["rxMulticastPackets"])
        self.assertIsNone(row["txMulticastPackets"])

    def test_managed_parent_and_ports_require_two_matching_private_sources(self):
        client = UniFi("https://example.com/integration/v1", "test")
        ap_mac = "02:00:00:00:00:02"
        nodes = [{"id": "ap", "state": "ONLINE", "macAddress": ap_mac},
                 {"id": SWITCH_DEVICE_ID, "state": "ONLINE", "macAddress": self.MAC,
                  "features": ["switching"], "model": SWITCH_MODEL}]

        def collect(parent=SWITCH_DEVICE_ID, change=None, private=True):
            payload = self.payload()
            legacy = {"mac": ap_mac, "state": 1, "last_seen": payload["data"][0]["last_seen"],
                      "uplink": {"type": "wire", "uplink_mac": self.MAC, "port_idx": 1, "uplink_remote_port": 19}}
            payload["data"].append(legacy)
            if change:
                change(payload, legacy)
            details = {"id": "ap", "interfaces": {}, "uplink": {"deviceId": parent, "unsafeValue": "do-not-store"}}
            with patch.object(client, "pages", side_effect=[nodes, []]), patch.object(client, "get", side_effect=[
                details, DEVICE_STATISTICS, {"id": SWITCH_DEVICE_ID, "interfaces": {}}, DEVICE_STATISTICS
            ]), patch.object(client, "_get_json", return_value=payload):
                result = client.snapshot("site", include_switch_ports=private)
            self.assertNotIn(ap_mac, json.dumps(result))
            self.assertNotIn("do-not-store", json.dumps(result))
            return result["devices"][0].get("reportedUplink")

        link = collect()
        self.assertEqual({k:v for k,v in link.items() if k != "portObservedAt"},
                         {"deviceId": SWITCH_DEVICE_ID, "childPort": 1, "parentPort": 19})
        self.assertIsNotNone(datetime.fromisoformat(link["portObservedAt"]).tzinfo)
        self.assertIsNone(collect(private=False))
        for unknown in ("ap", "unmanaged"):
            self.assertIsNone(collect(parent=unknown))
        for change in (lambda p, row: row["uplink"].update(uplink_mac=ap_mac),
                       lambda p, row: p["data"].append(row.copy()),
                       lambda p, row: row.update(last_seen=1),
                       lambda p, row: row.update(state=True),
                       lambda p, row: row["uplink"].update(type="wireless")):
            self.assertEqual(collect(change=change), {"deviceId": SWITCH_DEVICE_ID})

    def test_missing_invalid_or_future_counter_timestamp_is_explicitly_unknown(self):
        for value in (None, True, -1, float("inf"), "1796300000", 2**64):
            payload = self.payload(); payload["data"][0]["last_seen"] = value
            result = project_switch_ports(payload)
            self.assertIsNone(result["counterObservedAt"])
            self.assertEqual(result["state"], "partial")

    def test_invalid_counter_values_are_unknown_not_coerced_or_rounded(self):
        for value in (None, True, -1, 1.0, 2**64, "01", "+1", "1.0", float("inf"), {}, []):
            self.assertIsNone(uint64_text(value))
        self.assertEqual(uint64_text("18446744073709551615"), "18446744073709551615")
        self.assertEqual(uint64_text(0), "0")
        payload = self.payload()
        row = payload["data"][0]["port_table"][0]
        row.update(rx_bytes=True, rx_errors=-1, tx_dropped=2**64, up=False, speed=10000)
        result = project_switch_ports(payload)
        self.assertEqual(result["state"], "partial")
        self.assertEqual(result["failureCode"], "SWITCH_PORT_COUNTERS_UNAVAILABLE")
        self.assertIsNone(result["ports"][0]["rxBytes"])
        self.assertIsNone(result["ports"][0]["linkSpeedMbps"])

    def test_wrong_or_ambiguous_switch_identity_never_exports_other_ports(self):
        for change in (lambda p: p["data"][0].update(mac="02:00:00:00:00:02"),
                       lambda p: p["data"][0].update(model="OTHER"),
                       lambda p: p["data"].append(copy.deepcopy(p["data"][0]))):
            payload = self.payload(); change(payload)
            result = project_switch_ports(payload)
            self.assertEqual(result["state"], "unavailable")
            self.assertEqual(result["failureCode"], "SWITCH_IDENTITY_UNVERIFIED")
            self.assertEqual(result["ports"], [])
        payload = self.payload(); payload["data"][0]["state"] = 0
        self.assertEqual(project_switch_ports(payload)["failureCode"], "SWITCH_OFFLINE")

    def test_missing_or_invalid_private_identity_fails_before_any_network_read(self):
        client = UniFi("https://example.com/proxy/network/integration/v1", "synthetic-key")
        for values in ({}, {"UNIFI_SWITCH_DEVICE_ID": "../../other", "UNIFI_SWITCH_MAC_SHA256": "a" * 64},
                       {"UNIFI_SWITCH_DEVICE_ID": SWITCH_DEVICE_ID, "UNIFI_SWITCH_MAC_SHA256": "invalid"}):
            with patch.dict("os.environ", values, clear=True), patch.object(client, "_get_json") as get:
                result = client.switch_port_snapshot(self.devices())
                self.assertEqual(result["failureCode"], "SWITCH_IDENTITY_UNVERIFIED")
                self.assertIsNone(result["deviceId"])
                get.assert_not_called()

    def test_duplicate_unknown_and_oversized_port_sets_are_rejected(self):
        for change in (lambda p: p["data"][0]["port_table"][0].update(port_idx=27),
                       lambda p: p["data"][0]["port_table"][0].update(port_idx=True),
                       lambda p: p["data"][0]["port_table"][0].update(port_idx=2),
                       lambda p: p["data"][0]["port_table"].append({"port_idx": 27}),
                       lambda p: p.update(meta=[])):
            payload = self.payload(); change(payload)
            result = project_switch_ports(payload)
            self.assertEqual(result["failureCode"], "SWITCH_PORT_RESPONSE_INVALID")
            self.assertEqual(result["ports"], [])

    def test_optional_port_read_uses_only_existing_controller_fixed_get_endpoint(self):
        client = UniFi("https://example.com/proxy/network/integration/v1", "synthetic-key")
        with patch.object(client.opener, "open", return_value=io.BytesIO(json.dumps(self.payload()).encode())) as opened:
            result = client.switch_port_snapshot(self.devices())
        request = opened.call_args.args[0]
        self.assertEqual(request.full_url, "https://example.com/proxy/network/api/s/default/stat/device")
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(opened.call_args.kwargs["timeout"], 15)
        self.assertEqual(result["state"], "succeeded")
        with patch.object(client, "_get_json") as get:
            self.assertEqual(client.switch_port_snapshot([])["failureCode"], "SWITCH_IDENTITY_UNVERIFIED")
            get.assert_not_called()

    def test_optional_port_failure_is_safe_and_does_not_replace_core_collection(self):
        client = UniFi("https://example.com/proxy/network/integration/v1", "synthetic-key")
        error = HTTPError("https://private.example/secret", 403, "PRIVATE_ERROR", {}, None)
        with patch.object(client, "pages", side_effect=[self.devices(), []]), \
                patch.object(client, "get", side_effect=[DEVICE_DETAILS, DEVICE_STATISTICS]), \
                patch.object(client, "_get_json", side_effect=error):
            result = client.snapshot("site", include_switch_ports=True)
        self.assertFalse(result["partial"])
        self.assertEqual(result["switchPortCounters"]["failureCode"], "SWITCH_PORT_REQUEST_FAILED")
        self.assertEqual(len(result["devices"]), 1)
        self.assertNotIn("PRIVATE_ERROR", json.dumps(result))
        self.assertNotIn("private.example", json.dumps(result))


if __name__ == "__main__":
    unittest.main()



