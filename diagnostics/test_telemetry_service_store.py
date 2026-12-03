import copy
from datetime import timedelta
import hashlib
import io
import json
import unittest
from urllib.error import HTTPError, URLError
from unittest.mock import patch

from telemetry_collector import Config, Policy, collect_once, normalize_snapshot
from telemetry_service_store import (ServiceBusStore, TelemetryServiceError, POLICY, path_free_records,
                                     wire_value, COLLECTOR_ID, CONTROLLER_ID, SITE_ID)
from telemetry_service_transport import ObjectCommandTransport, OWNER_ENDPOINT, OWNER_ORIGIN
from test_telemetry_collector import NOW, Client, snapshot, switch_snapshot

CONFIG = Config(CONTROLLER_ID, SITE_ID, "source-site-test", COLLECTOR_ID)
POLICY_VALUE = Policy.from_record(POLICY)
ATTEMPT = "00000000-0000-4000-8000-000000000001"
RUN = "UNIFI-" + "a" * 32


def fixture():
    value = switch_snapshot()
    value["siteId"] = CONFIG.source_site_id
    with patch.dict("os.environ", {"UNIFI_SWITCH_DEVICE_ID": value["switchPortCounters"]["deviceId"],
                                   "UNIFI_SWITCH_MAC_SHA256": "1" * 64}):
        return normalize_snapshot(value, CONFIG, POLICY_VALUE, run_id=RUN, source_version="test", now=NOW)


class Response:
    def __init__(self, value, status=200):
        self.body = json.dumps(value).encode() if not isinstance(value, bytes) else value
        self.status = status

    def read(self, size):
        return self.body[:size]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class Opener:
    def __init__(self, result):
        self.result, self.calls = result, []

    def open(self, request, **kwargs):
        self.calls.append((request, kwargs))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class ServiceStoreTests(unittest.TestCase):
    def setUp(self):
        self.source_pin = patch.dict("os.environ", {"COLLECTOR_SOURCE_COMMIT": "a" * 40})
        self.source_pin.start()
        self.addCleanup(self.source_pin.stop)

    def test_real_normalized_observations_cross_boundary_without_paths_or_raw_client_data(self):
        value = fixture()
        records = path_free_records(value)
        encoded = json.dumps(wire_value(records))
        self.assertNotIn("domains/", encoded)
        self.assertNotIn("private-client", encoded)
        self.assertNotIn("rawSecret", encoded)
        ports = [r for r in records if r["kind"] == "portObservation"]
        self.assertEqual(len(ports), 26)
        self.assertEqual(ports[0]["data"]["rxBytes"], "18446744073709551615")

    def test_outside_scope_and_duplicate_paths_are_rejected_before_transport(self):
        for mutate in (lambda b: b["inventory"].append(b["inventory"][0]),
                       lambda b: b["inventory"].__setitem__(0, ("domains/other/records/x", b["inventory"][0][1])),
                       lambda b: b["immutable"][0][1].__setitem__("siteId", "another-site")):
            value = fixture()
            mutate(value)
            called = []
            store = ServiceBusStore(CONFIG, lambda value: called.append(value))
            with self.assertRaises(TelemetryServiceError):
                store.finish(RUN, ATTEMPT, NOW, POLICY_VALUE, bundle=value)
            self.assertEqual(called, [])

    def test_policy_is_fixed_and_disabled_or_wrong_cadence_is_not_healthy(self):
        for policy in ({**POLICY, "enabled": False}, {**POLICY, "intervalSeconds": 300}):
            with self.assertRaises(TelemetryServiceError):
                ServiceBusStore(CONFIG, lambda _: {"policy": policy}).policy()
        calls = []
        store = ServiceBusStore(CONFIG, lambda x: calls.append(x) or {"created": True})
        self.assertTrue(store.initialize_policy(POLICY))
        self.assertEqual(set(calls[0]), {"schemaVersion", "projectId", "controllerId", "siteId", "collectorId", "operation"})

    def test_delivery_across_slot_boundary_preserves_original_schedule(self):
        scheduled = NOW - timedelta(seconds=1)
        calls = []
        expected_run = "UNIFI-" + hashlib.sha256(f"{COLLECTOR_ID}:{CONTROLLER_ID}:{SITE_ID}:{int(scheduled.timestamp()) // 1800}".encode()).hexdigest()[:32]
        def send(value):
            calls.append(value)
            if value["operation"] == "read-policy":
                return {"policy": POLICY}
            if value["operation"] == "acquire":
                return {"state": "busy"}
            raise AssertionError("Busy acquisition must not collect or write")
        client = Client()
        result = collect_once(CONFIG, ServiceBusStore(CONFIG, send), client, scheduled_at=scheduled.isoformat(), clock=lambda: NOW)
        self.assertEqual(result["runId"], expected_run)
        self.assertEqual(calls[1]["scheduledAt"], scheduled.isoformat(timespec="microseconds").replace("+00:00", "Z"))
        self.assertEqual(calls[1]["collectorSourceCommit"], "a" * 40)
        self.assertEqual(client.calls, [])

    def test_acquisition_requires_exact_source_pin_before_transport(self):
        for pin in ("", "main", "a" * 39, "A" * 40):
            calls = []
            with patch.dict("os.environ", {"COLLECTOR_SOURCE_COMMIT": pin}), self.assertRaisesRegex(TelemetryServiceError, "SOURCE_PIN_REQUIRED"):
                ServiceBusStore(CONFIG, lambda r: calls.append(r)).acquire(RUN, ATTEMPT, NOW, POLICY_VALUE)
            self.assertEqual(calls, [])

    def test_unverified_completion_cannot_be_reported_as_persisted(self):
        for result in ({"verified": False}, {"verified": True, "status": "succeeded", "observationsVerified": True},
                       {"verified": True, "status": "succeeded", "observationsVerified": 107}):
            with self.assertRaises(TelemetryServiceError):
                ServiceBusStore(CONFIG, lambda _: result).verify_completion(RUN)

    def test_owner_clock_controls_retention_cleanup(self):
        calls = []
        store = ServiceBusStore(CONFIG, lambda x: calls.append(x) or {"expiredDocumentsRemoved": 3})
        self.assertEqual(store.cleanup_expired(NOW + timedelta(days=10000)), 3)
        self.assertNotIn("now", calls[0])
        self.assertNotIn("expiresAt", calls[0])


class TransportTests(unittest.TestCase):
    def test_same_runtime_token_fixed_audience_route_and_no_human_impersonation(self):
        result = {"ok": True, "verified": True, "actionResultId": "RESULT-AR-AIOS-" + "A" * 32,
                  "result": {"policy": POLICY}}
        opener = Opener(Response(result))
        transport = ObjectCommandTransport(lambda: "synthetic.token.signature", opener)
        self.assertEqual(transport({"operation": "read-policy"}), result["result"])
        request = opener.calls[0][0]
        self.assertEqual(request.full_url, OWNER_ENDPOINT)
        headers = {k.lower(): v for k, v in request.header_items()}
        self.assertEqual(headers["authorization"], "Bearer " + headers["x-aios-runtime-token"])
        self.assertFalse(any(k.startswith("x-aios-user") for k in headers))
        self.assertNotIn("x-aios-tenant-id", headers)
        envelope = json.loads(request.data)
        self.assertEqual((envelope["action"], envelope["objectType"]), ("EXECUTE", "NetworkTelemetry"))

    def test_auth_denial_is_bounded_and_never_retried(self):
        error = HTTPError(OWNER_ENDPOINT, 403, "private token detail", {}, io.BytesIO(b"private upstream body"))
        opener = Opener(error)
        with self.assertRaisesRegex(TelemetryServiceError, "^TELEMETRY_SERVICE_ACCESS_DENIED$"):
            ObjectCommandTransport(lambda: "synthetic.token.signature", opener)({})
        self.assertEqual(len(opener.calls), 1)

    def test_unverified_ack_html_and_redirect_are_not_success(self):
        for response in (Response({"ok": True, "result": {}}), Response(b"<html>private error</html>"),
                         Response({"ok": True}, status=302)):
            with self.assertRaises(TelemetryServiceError):
                ObjectCommandTransport(lambda: "synthetic.token.signature", Opener(response))({})

    def test_lost_ack_reports_unknown_without_second_mutation(self):
        opener = Opener(URLError("private internal address"))
        with self.assertRaisesRegex(TelemetryServiceError, "^TELEMETRY_SERVICE_OUTCOME_UNKNOWN$"):
            ObjectCommandTransport(lambda: "synthetic.token.signature", opener)({})
        self.assertEqual(len(opener.calls), 1)


if __name__ == "__main__":
    unittest.main()

