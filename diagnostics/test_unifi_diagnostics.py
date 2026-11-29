import unittest
import ssl
from unittest.mock import patch
from urllib.error import HTTPError
from unifi_diagnostics import UniFi, sanitize_stats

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

if __name__ == "__main__":
    unittest.main()

