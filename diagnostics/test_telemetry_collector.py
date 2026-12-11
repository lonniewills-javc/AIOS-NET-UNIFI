import copy
from datetime import datetime, timedelta, timezone
import json
import hashlib
import io
import os
import sys
import types
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from telemetry_collector import (Config, ConfiguredUniFi, BoundedUniFi, Policy, CollectorError, DOMAIN, FirestoreStore,
                                 aggregate_updates, collect_once, merge_aggregate, normalize_snapshot)
from unifi_diagnostics import UniFi, SWITCH_MODEL

SWITCH_DEVICE_ID = "00000000-0000-4000-8000-000000000002"

NOW = datetime(2026, 11, 29, 20, 0, tzinfo=timezone.utc)
CONFIG = Config("controller-test", "site-test", "source-site-test", "collector-test")
POLICY_RECORD = {"enabled": True, "intervalSeconds": 300, "rawRetentionDays": 90,
                 "hourlyRetentionMonths": 13, "dailyRetentionMonths": 36, "runRetentionDays": 30}
POLICY = Policy.from_record(POLICY_RECORD)


def snapshot():
    return {"siteId": CONFIG.source_site_id, "observedAt": NOW.isoformat(), "partial": False,
            "connectedClientCount": 10, "clients": [{"id": "private-client", "name": "Private Person"}],
            "secret": "must-not-be-stored", "devices": [
                {"id": "ap-test", "name": "Test access point", "features": ["accessPoint"], "state": "ONLINE",
                 "model": "Synthetic AP", "firmwareVersion": "test", "macAddress": "raw-mac", "ipAddress": "raw-ip",
                 "interfaces": {"radios": [{"frequencyGHz": 2.4, "channel": 6, "channelWidthMHz": 20},
                                            {"frequencyGHz": 5, "channel": 44, "channelWidthMHz": 40}]},
                 "statistics": {"cpuUtilizationPct": 0, "memoryUtilizationPct": 50, "uptimeSec": 60,
                                "lastHeartbeatAt": NOW.isoformat(), "password": "must-not-be-stored",
                                "uplink": {"rxRateBps": 0, "txRateBps": 5000},
                                "interfaces": {"radios": [{"frequencyGHz": 5, "txRetriesPct": 0},
                                                           {"frequencyGHz": 2.4, "txRetriesPct": 10}]}}}]}


def bundle(value=None, now=NOW, run_id="test-run"):
    return normalize_snapshot(value or snapshot(), CONFIG, POLICY, run_id=run_id, source_version="11.0.104", now=now)


def switch_snapshot():
    value = snapshot()
    value["devices"].append({"id": SWITCH_DEVICE_ID, "name": "Core switch", "model": SWITCH_MODEL,
                             "features": ["switching"], "state": "ONLINE", "interfaces": {"ports": []},
                             "statistics": {"uptimeSec": 3600, "cpuUtilizationPct": 4, "memoryUtilizationPct": 50}})
    value["switchPortCounters"] = {"state": "succeeded", "failureCode": None, "deviceId": SWITCH_DEVICE_ID,
        "observedAt": NOW.isoformat(), "counterObservedAt": NOW.isoformat(), "switchUptimeSeconds": 3600,
        "ports": [{"portIdx": index, "up": True, "enabled": True, "fullDuplex": True, "linkSpeedMbps": 1000,
                   "rxBytes": "18446744073709551615", "txBytes": "0", "rxErrors": "0", "txErrors": "0",
                   "rxDropped": "0", "txDropped": "0", "rxPackets": "9007199254740993", "txPackets": "2000",
                   "rxBroadcastPackets": "0", "txBroadcastPackets": "10", "rxMulticastPackets": "20", "txMulticastPackets": "30",
                   "rawSecret": "DO_NOT_PERSIST"} for index in range(1, 27)]}
    return value


class Document:
    def __init__(self, database, path):
        self.database, self.path = database, path

    def get(self, transaction=None):
        if transaction and transaction.writes:
            raise AssertionError("Firestore reads must precede all writes")
        return DocumentSnapshot(self, copy.deepcopy(self.database.data.get(self.path)))


class DocumentSnapshot:
    def __init__(self, reference, data):
        self.reference, self.data = reference, data

    def to_dict(self):
        return copy.deepcopy(self.data)


class Transaction:
    def __init__(self, database):
        self.database, self.writes = database, []

    def set(self, reference, data, merge=False):
        self.writes.append(("set", reference.path, copy.deepcopy(data), merge))

    def create(self, reference, data):
        self.writes.append(("create", reference.path, copy.deepcopy(data), False))

    def delete(self, reference):
        self.writes.append(("delete", reference.path, None, False))

    def commit(self):
        current = copy.deepcopy(self.database.data)
        if len(self.writes) > 500:
            raise AssertionError("Write batch exceeds Firestore bound")
        for mode, path, data, merge in self.writes:
            if mode == "create" and path in current:
                raise RuntimeError("Duplicate immutable document")
            if mode == "delete":
                current.pop(path, None)
            elif merge:
                current[path] = {**current.get(path, {}), **data}
            else:
                current[path] = data
        self.database.data = current
        self.database.last_write_count = len(self.writes)


class Collection:
    def __init__(self, database, path):
        self.database, self.path, self.bound, self.expiry = database, path, 20, None

    def where(self, key, operator, value):
        assert (key, operator) == ("expiresAt", "<=")
        self.expiry = value
        return self

    def limit(self, count):
        self.bound = count
        return self

    def stream(self):
        rows = []
        for path, data in self.database.data.items():
            if path.rsplit("/", 1)[0] == self.path and data.get("expiresAt", NOW + timedelta(days=365)) <= self.expiry:
                rows.append(DocumentSnapshot(Document(self.database, path), data))
        return rows[:self.bound]


class Database:
    def __init__(self):
        self.data = {f"{DOMAIN}/collectionPolicies/{CONFIG.collector_id}": POLICY_RECORD}
        self.last_write_count = 0

    def document(self, path):
        return Document(self, path)

    def transaction(self, **kwargs):
        return Transaction(self)

    def batch(self):
        return Transaction(self)

    def collection(self, path):
        return Collection(self, path)


def transactional(operation):
    def execute(transaction):
        result = operation(transaction)
        transaction.commit()
        return result
    return execute


class Client:
    def __init__(self, value=None, error=None):
        self.value, self.error, self.calls = value or snapshot(), error, []

    def get(self, path):
        self.calls.append(path)
        return {"applicationVersion": "11.0.104"}

    def snapshot(self, site_id, **kwargs):
        assert kwargs == {"include_clients": False, "inventory_only": False, "include_switch_ports": True}
        self.calls.append("snapshot")
        if self.error:
            raise self.error
        return self.value


def setup():
    database = Database()
    return database, FirestoreStore(database, CONFIG, transactional, clock=lambda: NOW), Client()


class CollectorTests(unittest.TestCase):
    def test_runtime_initialization_failure_exposes_only_safe_stage_and_class(self):
        import telemetry_collector as module
        with patch.object(module.Config, "from_environment", return_value=CONFIG), patch.object(module, "ConfiguredUniFi", return_value=Client()), patch.object(module, "create_service_bus_store", side_effect=TypeError("token=private-internal-body")), patch.object(module, "FirestoreStore") as database:
            with self.assertRaisesRegex(CollectorError, "^COLLECTOR_SERVICE_BUS_CLIENT_TYPE_ERROR$") as error:
                module.run_configured()
            database.assert_not_called()
        self.assertNotIn("private", str(error.exception))

    def test_policy_initialization_error_stage_and_owner_denial_are_preserved(self):
        import telemetry_collector as module
        from telemetry_service_store import TelemetryServiceError
        cases = [(RuntimeError("private secret"), "COLLECTOR_POLICY_INITIALIZATION_RUNTIME_ERROR"),
                 (TelemetryServiceError("TELEMETRY_SERVICE_ACCESS_DENIED"), "TELEMETRY_SERVICE_ACCESS_DENIED"),
                 (CollectorError("COLLECTION_DISABLED"), "COLLECTION_DISABLED")]
        for failure, expected in cases:
            store = SimpleNamespace(initialize_policy=lambda value: (_ for _ in ()).throw(failure))
            with patch.dict(os.environ, {"UNIFI_INITIALIZE_POLICY": "accepted-20260714"}), patch.object(module.Config, "from_environment", return_value=CONFIG), patch.object(module, "ConfiguredUniFi", return_value=Client()), patch.object(module, "create_service_bus_store", return_value=store), patch.object(module, "collect_once") as collect, patch.object(module, "FirestoreStore") as database:
                with self.assertRaisesRegex(CollectorError, "^" + expected + "$"):
                    module.run_configured()
                collect.assert_not_called()
                database.assert_not_called()

    def test_runtime_does_not_substitute_a_database_on_owner_failure(self):
        import telemetry_collector as module
        from telemetry_service_store import TelemetryServiceError
        with patch.object(module.Config, "from_environment", return_value=CONFIG), patch.object(module, "ConfiguredUniFi", return_value=Client()), patch.object(module, "create_service_bus_store", side_effect=TelemetryServiceError("TELEMETRY_SERVICE_TRANSPORT_UNAVAILABLE")), patch.object(module, "FirestoreStore") as database:
            with self.assertRaisesRegex(CollectorError, "^TELEMETRY_SERVICE_TRANSPORT_UNAVAILABLE$"):
                module.run_configured()
            database.assert_not_called()

    def test_exception_class_projection_is_bounded_and_honors_explicit_cause(self):
        import telemetry_collector as module
        wrapper = ValueError("secret")
        wrapper.__cause__ = type("NotFound", (Exception,), {})("private path")
        wrapper.__context__ = type("PermissionDenied", (Exception,), {})("unrelated suppressed context")
        self.assertEqual(module.runtime_error_code("POLICY_INITIALIZATION", wrapper), "COLLECTOR_POLICY_INITIALIZATION_NOT_FOUND")
        unknown = type("PrivateResponseToken", (Exception,), {})("secret")
        self.assertEqual(module.runtime_error_code("POLICY_INITIALIZATION", unknown), "COLLECTOR_POLICY_INITIALIZATION_UNCLASSIFIED")
        cycle = ValueError("private")
        cycle.__context__ = cycle
        self.assertEqual(module.runtime_error_code("POLICY_INITIALIZATION", cycle), "COLLECTOR_POLICY_INITIALIZATION_EXCEPTION_CHAIN_CYCLE")
        chain = [ValueError("private") for _ in range(6)]
        for outer, inner in zip(chain, chain[1:]):
            outer.__context__ = inner
        self.assertEqual(module.runtime_error_code("POLICY_INITIALIZATION", chain[0]), "COLLECTOR_POLICY_INITIALIZATION_EXCEPTION_CHAIN_LIMIT")

    def test_disabled_or_invalid_policy_stops_before_controller_access(self):
        for changes in ({"enabled": False}, {"intervalSeconds": 1}, {"intervalSeconds": 420}, {"rawRetentionDays": True}):
            database, store, client = setup()
            database.data[f"{DOMAIN}/collectionPolicies/{CONFIG.collector_id}"] = {**POLICY_RECORD, **changes}
            with self.assertRaises(CollectorError):
                collect_once(CONFIG, store, client, clock=lambda: NOW)
            self.assertEqual(client.calls, [])

    def test_private_client_rows_secrets_and_unrelated_fields_never_persist(self):
        value = bundle()
        serialized = json.dumps(value, default=str)
        for forbidden in ("Private Person", "private-client", "must-not-be-stored", "raw-mac", "raw-ip", "password"):
            self.assertNotIn(forbidden, serialized)
        self.assertEqual(value["counts"]["connectedClientCount"], 10)
        self.assertTrue(all(path.startswith(DOMAIN + "/") for path, _ in value["inventory"] + value["immutable"]))

    def test_missing_boolean_and_nonfinite_metrics_are_unknown_while_zero_is_real(self):
        value = snapshot()
        value["devices"][0]["statistics"]["memoryUtilizationPct"] = True
        value["devices"][0]["statistics"]["uptimeSec"] = float("nan")
        observation = bundle(value)["immutable"][0][1]
        self.assertIsNone(observation["memoryUtilizationPct"])
        self.assertIsNone(observation["uptimeSeconds"])
        self.assertEqual(observation["cpuUtilizationPct"], 0)
        self.assertEqual(observation["rxThroughputBps"], 0)
        self.assertIsNone(observation["uplinkSpeedMbps"])

    def test_radio_metrics_join_only_by_unambiguous_frequency(self):
        radios = {x[1]["band"]: x[1] for x in bundle()["immutable"] if "radioId" in x[1]}
        self.assertEqual(radios[5]["channel"], 44)
        self.assertEqual(radios[5]["retryRatePct"], 0)
        self.assertEqual(radios[2.4]["retryRatePct"], 10)
        self.assertIsNone(radios[5]["interferenceUtilizationPct"])
        value = snapshot()
        value["devices"][0]["statistics"]["interfaces"]["radios"].append({"frequencyGHz": 5, "txRetriesPct": 99})
        result = bundle(value)
        self.assertEqual(result["counts"]["radioObservationCount"], 0)
        self.assertIn("RADIO_IDENTITY_AMBIGUOUS", result["immutable"][0][1]["qualityFlags"])

    def test_identity_and_observation_time_must_match_the_configured_site(self):
        for mutate in (lambda x: x.update(siteId="wrong-site"),
                       lambda x: x.update(observedAt="2026-11-28T00:00:00Z"),
                       lambda x: x["devices"][0].update(id="../../other"),
                       lambda x: x["devices"].append(copy.deepcopy(x["devices"][0]))):
            value = snapshot()
            mutate(value)
            with self.assertRaises(CollectorError):
                bundle(value)

    def test_controller_offline_is_preserved_and_unavailable_statistics_are_partial(self):
        value = snapshot()
        value["devices"][0]["state"] = "OFFLINE"
        value["devices"][0].pop("statistics")
        result = bundle(value)
        self.assertTrue(result["partial"])
        self.assertEqual(result["immutable"][0][1]["status"], "OFFLINE")
        self.assertIsNone(result["immutable"][0][1]["cpuUtilizationPct"])

    def test_aggregate_missing_samples_do_not_become_zero_measurements(self):
        contribution = aggregate_updates(bundle(), POLICY)[0][1]
        first = merge_aggregate(None, contribution)
        next_contribution = copy.deepcopy(contribution)
        next_contribution["values"]["cpuUtilizationPct"] = None
        second = merge_aggregate(first, next_contribution)
        self.assertEqual(second["sampleCount"], 2)
        self.assertEqual(second["metrics"]["cpuUtilizationPct"]["count"], 1)
        self.assertEqual(second["metrics"]["cpuUtilizationPct"]["average"], 0)
        self.assertEqual(second["stateSampleCounts"], {"ONLINE": 2})
        self.assertIn("not a measured uptime SLA", second["availabilitySemantics"])

    def test_repeated_delivery_reads_the_same_run_without_collecting_again(self):
        database, store, client = setup()
        first = collect_once(CONFIG, store, client, clock=lambda: NOW)
        second = collect_once(CONFIG, store, client, clock=lambda: NOW + timedelta(seconds=20))
        self.assertEqual(first["status"], "succeeded")
        self.assertEqual(second["status"], "replayed")
        self.assertEqual(first["runId"], second["runId"])
        self.assertEqual(client.calls.count("snapshot"), 1)
        aggregates = [data for path, data in database.data.items() if "/hourlyAggregates/" in path]
        self.assertTrue(all(row["sampleCount"] == 1 for row in aggregates))

    def test_active_collector_lease_prevents_overlapping_slot_collection(self):
        database, store, client = setup()
        store.acquire("in-flight", "attempt-a", NOW, POLICY)
        result = collect_once(CONFIG, store, client, clock=lambda: NOW + timedelta(seconds=10))
        self.assertEqual(result["status"], "busy")
        self.assertEqual(client.calls, [])

    def test_expired_attempt_cannot_commit_after_new_attempt_acquires_lease(self):
        database, store, client = setup()
        store.acquire("run-a", "attempt-a", NOW, POLICY)
        later = NOW + timedelta(seconds=241)
        store.acquire("run-b", "attempt-b", later, POLICY)
        with self.assertRaisesRegex(CollectorError, "COLLECTION_LEASE_LOST"):
            store.finish("run-a", "attempt-a", later, POLICY, bundle=bundle())
        self.assertFalse(any("/observations/" in path for path in database.data))

    def test_successful_finish_replay_does_not_double_count_aggregates(self):
        database, store, client = setup()
        store.acquire("run-a", "attempt-a", NOW, POLICY)
        store.finish("run-a", "attempt-a", NOW, POLICY, bundle=bundle())
        previous = copy.deepcopy(database.data)
        result = store.finish("run-a", "attempt-a", NOW, POLICY, bundle=bundle())
        self.assertEqual(result["state"], "replayed")
        self.assertEqual(database.data, previous)

    def test_failed_collection_records_no_measurements_and_redacts_upstream_error(self):
        database, store, client = setup()
        client.error = ValueError("secret URL, key, upstream error body")
        result = collect_once(CONFIG, store, client, clock=lambda: NOW)
        self.assertEqual(result["status"], "failed")
        self.assertFalse(any("/observations/" in path for path in database.data))
        self.assertNotIn("secret URL", json.dumps(database.data, default=str))
        run = database.data[f"{DOMAIN}/collectionRuns/{result['runId']}"]
        self.assertEqual(run["errors"], ["CONTROLLER_COLLECTION_FAILED"])

    def test_immutable_conflict_rolls_back_the_complete_persistence_transaction(self):
        database, store, client = setup()
        value = bundle()
        store.acquire("run-a", "attempt-a", NOW, POLICY)
        path, record = value["immutable"][0]
        database.data[path] = record
        previous = copy.deepcopy(database.data)
        with self.assertRaisesRegex(RuntimeError, "Duplicate immutable"):
            store.finish("run-a", "attempt-a", NOW, POLICY, bundle=value)
        self.assertEqual(database.data, previous)

    def test_maximum_supported_inventory_stays_below_transaction_write_bound(self):
        database, store, client = setup()
        value = snapshot()
        value["devices"] = [copy.deepcopy(value["devices"][0]) for _ in range(16)]
        for index, row in enumerate(value["devices"]):
            row["id"] = f"ap-{index}"
            row["interfaces"]["radios"] = [{"frequencyGHz": frequency, "channelWidthMHz": 20} for frequency in (0.9, 2.4, 5, 6)]
            row["statistics"]["interfaces"]["radios"] = [{"frequencyGHz": frequency, "txRetriesPct": 0} for frequency in (0.9, 2.4, 5, 6)]
        store.acquire("run-a", "attempt-a", NOW, POLICY)
        store.finish("run-a", "attempt-a", NOW, POLICY, bundle=bundle(value))
        self.assertLessEqual(database.last_write_count, 350)

    def test_retention_removes_only_expired_records_in_the_governed_scope(self):
        database, store, client = setup()
        scoped = f"{DOMAIN}/sites/{CONFIG.site_id}/observations"
        database.data[f"{scoped}/expired"] = {"expiresAt": NOW - timedelta(seconds=1)}
        database.data[f"{scoped}/fresh"] = {"expiresAt": NOW + timedelta(days=1)}
        other = f"{DOMAIN}/sites/another-site/observations/expired"
        database.data[other] = {"expiresAt": NOW - timedelta(days=1)}
        running = f"{DOMAIN}/collectionRuns/in-flight"
        database.data[running] = {"expiresAt": NOW - timedelta(days=1), "status": "running", "leaseExpiresAt": NOW + timedelta(seconds=60)}
        self.assertEqual(store.cleanup_expired(NOW), 1)
        self.assertNotIn(f"{scoped}/expired", database.data)
        self.assertIn(f"{scoped}/fresh", database.data)
        self.assertIn(other, database.data)
        self.assertIn(running, database.data)

    def test_scheduled_retry_does_not_create_a_different_slot_from_current_clock(self):
        database, store, client = setup()
        first = collect_once(CONFIG, store, client, scheduled_at=NOW.isoformat(), clock=lambda: NOW)
        second = collect_once(CONFIG, store, client, scheduled_at=NOW.isoformat(), clock=lambda: NOW + timedelta(seconds=301))
        self.assertEqual(first["runId"], second["runId"])
        self.assertEqual(second["status"], "replayed")
        self.assertEqual(client.calls.count("snapshot"), 1)

    def test_expired_abandoned_runs_cannot_starve_terminal_record_cleanup(self):
        database, store, client = setup()
        for index in range(20):
            database.data[f"{DOMAIN}/collectionRuns/abandoned-{index}"] = {"status": "running", "expiresAt": NOW - timedelta(days=1), "leaseExpiresAt": NOW - timedelta(days=2)}
        terminal = f"{DOMAIN}/collectionRuns/expired-success"
        database.data[terminal] = {"status": "succeeded", "expiresAt": NOW - timedelta(days=1)}
        self.assertEqual(store.cleanup_expired(NOW), 21)
        self.assertNotIn(terminal, database.data)

    def test_cleanup_has_headroom_over_maximum_radio_sample_creation_rate(self):
        database, store, client = setup()
        for index in range(128):
            database.data[f"{DOMAIN}/sites/{CONFIG.site_id}/radioObservations/expired-{index}"] = {"expiresAt": NOW - timedelta(days=1)}
        self.assertEqual(store.cleanup_expired(NOW), 128)

    def test_current_transaction_clock_rejects_a_lease_that_expired_during_retry(self):
        database, store, client = setup()
        store.acquire("run-a", "attempt-a", NOW, POLICY)
        store.clock = lambda: NOW + timedelta(seconds=241)
        with self.assertRaisesRegex(CollectorError, "COLLECTION_LEASE_LOST"):
            store.finish("run-a", "attempt-a", NOW, POLICY, bundle=bundle())

    def test_independent_readback_detects_missing_or_changed_observation(self):
        database, store, client = setup()
        result = collect_once(CONFIG, store, client, clock=lambda: NOW)
        self.assertTrue(result["persistence"]["verified"])
        self.assertEqual(result["persistence"]["observationsVerified"], 3)
        path = next(path for path in database.data if "/observations/" in path)
        database.data[path]["cpuUtilizationPct"] = 99
        with self.assertRaisesRegex(CollectorError, "PERSISTENCE_NOT_VERIFIED"):
            store.verify_completion(result["runId"])

    def test_initialization_only_creates_missing_reviewed_policy_and_preserves_disabled_policy(self):
        database, store, client = setup()
        key = f"{DOMAIN}/collectionPolicies/{CONFIG.collector_id}"
        del database.data[key]
        self.assertTrue(store.initialize_policy(POLICY_RECORD))
        self.assertFalse(store.initialize_policy(POLICY_RECORD))
        database.data[key]["enabled"] = False
        with self.assertRaisesRegex(CollectorError, "COLLECTION_DISABLED"):
            store.initialize_policy(POLICY_RECORD)
        self.assertFalse(database.data[key]["enabled"])

    def test_hashed_console_selection_is_deferred_exact_and_never_uses_first_host(self):
        expected = "selected-console:synthetic"
        environment = {"UNIFI_API_KEY": "synthetic-only", "UNIFI_CONSOLE_ID_SHA256": hashlib.sha256(expected.encode()).hexdigest()}
        payload = json.dumps({"data": [{"id": "wrong-console"}, {"id": expected}]}).encode()
        with patch.dict(os.environ, environment, clear=True), patch("telemetry_collector.build_opener") as opener, patch("telemetry_collector.BoundedUniFi") as client_type:
            opener.return_value.open.return_value = io.BytesIO(payload)
            client_type.return_value.get.return_value = {"applicationVersion": "test"}
            client = ConfiguredUniFi()
            opener.assert_not_called()
            self.assertEqual(client.get("/info"), {"applicationVersion": "test"})
            self.assertIn("selected-console%3Asynthetic", client_type.call_args.args[0])
            self.assertEqual(opener.return_value.open.call_args.args[0].full_url, "https://api.ui.com/v1/hosts")
            self.assertEqual(opener.return_value.open.call_args.kwargs["timeout"], 20)

    def test_fixed_settings_gets_capture_independent_times_and_project_only_counts(self):
        client = BoundedUniFi("https://example.com/proxy/network/integration/v1", "test")
        ips = {"meta":{"rc":"ok"}, "data":[{"key":"ips", "ips_mode":"ids",
               "enabled_categories":["c1","c2"], "enabled_networks":["hidden-id"], "privateKey":"never-output"}]}
        profiles = [{"name":"Private profile", "enabled":True, "categories":["FAMILY","ADVERTISEMENT"],
                     "network_ids":["hidden-id"]},
                    {"enabled":True, "categories":["ADVERTISEMENT"], "network_ids":["hidden-id","other"]},
                    {"enabled":False, "privateKey":"never-output"}]
        with patch.object(client, "_get_json", side_effect=[ips, profiles]) as get, patch(
                "telemetry_collector.utcnow", side_effect=[NOW,NOW+timedelta(seconds=1)]):
            value = client.gateway_settings()
        self.assertEqual([c.args[0] for c in get.call_args_list],
            ["https://example.com/proxy/network/api/s/default/get/setting/ips",
             "https://example.com/proxy/network/v2/api/site/default/content-filtering"])
        self.assertEqual(value, {"intrusion":{"observedAt":NOW.isoformat(), "mode":"ids", "enabledCategoryCount":2,
                             "networkCount":1}, "filtering":{"observedAt":(NOW+timedelta(seconds=1)).isoformat(),
                             "familyNetworkCount":1, "advertisementNetworkCount":2}})
        for invalid in ({"meta":{"rc":"error"},"data":[]}, {"data":None}, {"offset":1,"data":[]}, {"totalCount":2,"data":[]}, [{"enabled":True,"categories":None}],
                        [{"enabled":True,"categories":["Family"],"network_ids":[]}]):
            with patch.object(client, "_get_json", side_effect=[ips,invalid]):
                self.assertEqual(set(client.gateway_settings()), {"intrusion"})
        with patch.object(client, "_get_json", side_effect=[TimeoutError("sensitive"),{"data":profiles}]):
            self.assertEqual(set(client.gateway_settings()), {"filtering"})
        client.requests_left = 0
        self.assertEqual(client.gateway_settings(), {})

    def test_policy_reads_require_hash_matched_site_and_default_internal_reference(self):
        for internal, expected in (("default",1), ("other",0), (None,0)):
            _, store, client = setup()
            client.pages = lambda _: [{"id": CONFIG.source_site_id, "internalReference": internal}]
            calls = []
            client.gateway_settings = lambda: calls.append(1) or {}
            config = Config(CONFIG.controller_id, CONFIG.site_id, None, CONFIG.collector_id,
                            hashlib.sha256(CONFIG.source_site_id.encode()).hexdigest())
            self.assertEqual(collect_once(config,store,client,clock=lambda:NOW)["status"],"succeeded")
            self.assertEqual(len(calls),expected)
        with patch.dict(os.environ, {"UNIFI_API_KEY":"fake","UNIFI_API_BASE":"https://example.com/integration/v1"}, clear=True):
            client=ConfiguredUniFi()
            with patch.object(client,"_client") as transport:
                self.assertEqual(client.gateway_settings(),{})
                transport.assert_not_called()

    def test_policy_observations_require_one_online_gateway_and_fresh_dates(self):
        value = snapshot()
        value["devices"][0].update(model="UXG Fiber", features=["gateway"])
        value["protectionSettings"] = {"intrusion":{"mode":"ids","enabledCategoryCount":1,"networkCount":1,
                "observedAt":(NOW-timedelta(seconds=301)).isoformat()},
            "filtering":{"familyNetworkCount":1,"advertisementNetworkCount":0,"observedAt":NOW.isoformat(),"raw":"private"}}
        def projected():
            return [d["protectionSettings"] for _,d in bundle(value)["immutable"] if "protectionSettings" in d]
        self.assertEqual(projected(),[{"filtering":{"familyNetworkCount":1,"advertisementNetworkCount":0,"observedAt":NOW}}])
        value["devices"][0]["state"] = "OFFLINE"
        self.assertEqual(projected(),[])
        value["devices"][0]["state"] = "ONLINE"
        value["devices"].append({**value["devices"][0],"id":"another-gateway"})
        self.assertEqual(projected(),[])

    def test_wrong_console_fingerprint_never_constructs_an_integration_client(self):
        environment = {"UNIFI_API_KEY": "synthetic-only", "UNIFI_CONSOLE_ID_SHA256": "a" * 64}
        with patch.dict(os.environ, environment, clear=True), patch("telemetry_collector.build_opener") as opener, patch("telemetry_collector.BoundedUniFi") as client_type:
            opener.return_value.open.return_value = io.BytesIO(json.dumps({"data": [{"id": "different"}]}).encode())
            with self.assertRaisesRegex(CollectorError, "CONFIGURED_CONTROLLER_NOT_FOUND"):
                ConfiguredUniFi().get("/info")
            client_type.assert_not_called()

    def test_hashed_site_mismatch_records_failure_without_a_snapshot_or_fallback(self):
        database, store, client = setup()
        client.pages = lambda _: [{"id": "different-site"}]
        config = Config(CONFIG.controller_id, CONFIG.site_id, None, CONFIG.collector_id, "a" * 64)
        result = collect_once(config, store, client, clock=lambda: NOW)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(client.calls, [])
        self.assertEqual(result["persistence"]["observationsVerified"], 0)


class SwitchPortPersistenceTests(unittest.TestCase):
    def setUp(self):
        self.identity = patch.dict(os.environ, {"UNIFI_SWITCH_DEVICE_ID": SWITCH_DEVICE_ID,
                                               "UNIFI_SWITCH_MAC_SHA256": "a" * 64})
        self.identity.start()
        self.addCleanup(self.identity.stop)

    def test_port_counters_are_immutable_scoped_full_precision_and_not_aggregated_as_rates(self):
        value = switch_snapshot()
        result = bundle(value)
        ports = [(path, row) for path, row in result["immutable"] if "portIdx" in row]
        self.assertEqual(len(ports), 26)
        self.assertEqual(result["counts"]["portCountersState"], "succeeded")
        self.assertEqual(result["counts"]["portObservationCount"], 26)
        self.assertEqual(result["counts"]["onlineDeviceCount"], 2)
        self.assertEqual(result["counts"]["maxRadioRetryRatePct"], 10)
        self.assertEqual(result["counts"]["missingRadioRetryRateCount"], 0)
        path, row = ports[0]
        self.assertEqual(path, f"{DOMAIN}/sites/{CONFIG.site_id}/portObservations/{SWITCH_DEVICE_ID}-port-1_test-run")
        self.assertEqual(row["rxBytes"], "18446744073709551615")
        self.assertEqual(row["txBytes"], "0")
        self.assertEqual(row["counterUnit"], "bytes")
        self.assertEqual(row["packetCounterUnit"], "packets")
        self.assertEqual(row["rxPackets"], "9007199254740993")
        self.assertEqual(row["rxBroadcastPackets"], "0")
        self.assertEqual(row["txMulticastPackets"], "30")
        self.assertEqual(row["counterObservedAt"], NOW)
        self.assertEqual(row["directionBasis"], "switch-port")
        self.assertEqual(row["switchUptimeSeconds"], 3600)
        self.assertEqual(row["sourceObservedAt"], NOW)
        self.assertEqual(row["expiresAt"], NOW + timedelta(days=90))
        self.assertNotIn("DO_NOT_PERSIST", json.dumps(result, default=str))
        no_ports = copy.deepcopy(value); no_ports.pop("switchPortCounters")
        self.assertEqual(aggregate_updates(result, POLICY), aggregate_updates(bundle(no_ports), POLICY))

    def test_missing_packet_counts_preserve_bytes_and_do_not_become_zero(self):
        value = switch_snapshot()
        del value["switchPortCounters"]["ports"][0]["rxBroadcastPackets"]
        value["switchPortCounters"]["ports"][0]["txMulticastPackets"] = -1
        result = bundle(value)
        row = next(row for _, row in result["immutable"] if row.get("portIdx") == 1)
        self.assertEqual(result["counts"]["portCountersState"], "partial")
        self.assertEqual(row["rxBytes"], "18446744073709551615")
        self.assertIsNone(row["rxBroadcastPackets"])
        self.assertIsNone(row["txMulticastPackets"])
        self.assertEqual(row["rxMulticastPackets"], "20")
        self.assertIn("PORT_PACKET_COUNTERS_UNAVAILABLE", row["qualityFlags"])

    def test_counter_timestamp_retains_staleness_and_missing_timestamp_is_not_fetch_time(self):
        for observed, flag in [(None, "PORT_COUNTER_TIME_UNAVAILABLE"),
                               ((NOW + timedelta(seconds=6)).isoformat(), "PORT_COUNTER_TIME_UNAVAILABLE"),
                               ((NOW - timedelta(seconds=241)).isoformat(), "PORT_COUNTERS_STALE")]:
            value = switch_snapshot(); value["switchPortCounters"]["counterObservedAt"] = observed
            result = bundle(value)
            row = next(row for _, row in result["immutable"] if row.get("portIdx") == 1)
            self.assertEqual(row["sourceObservedAt"], NOW)
            self.assertIn(flag, row["qualityFlags"])
            self.assertEqual(result["counts"]["portCountersState"], "partial")
            if flag == "PORT_COUNTER_TIME_UNAVAILABLE":
                self.assertIsNone(row["counterObservedAt"])
            else:
                self.assertEqual(row["counterObservedAt"], NOW - timedelta(seconds=241))

    def test_optional_invalid_port_data_keeps_core_evidence_and_explicit_failure(self):
        for change in (lambda v: v["switchPortCounters"].update(deviceId="wrong"),
                       lambda v: v["switchPortCounters"].update(observedAt=(NOW - timedelta(days=1)).isoformat()),
                       lambda v: v["switchPortCounters"]["ports"][0].update(portIdx=27),
                       lambda v: v["switchPortCounters"]["ports"][0].update(portIdx=2)):
            value = switch_snapshot(); change(value)
            result = bundle(value)
            self.assertFalse(result["partial"])
            self.assertEqual(result["counts"]["deviceCount"], 2)
            self.assertEqual(result["counts"]["portObservationCount"], 0)
            self.assertEqual(result["counts"]["portCountersState"], "unavailable")
            self.assertEqual(result["counts"]["portCountersFailureCode"], "SWITCH_PORT_RESPONSE_INVALID")

    def test_unknown_counters_link_state_and_uptime_are_not_coerced_to_zero(self):
        value = switch_snapshot()
        value["switchPortCounters"]["switchUptimeSeconds"] = None
        row = value["switchPortCounters"]["ports"][0]
        row.update(rxBytes=True, txBytes=1.5, up=False, linkSpeedMbps=10000)
        result = bundle(value)
        port = next(row for _, row in result["immutable"] if row.get("portIdx") == 1)
        self.assertIsNone(port["rxBytes"]); self.assertIsNone(port["txBytes"])
        self.assertIsNone(port["linkSpeedMbps"]); self.assertIsNone(port["switchUptimeSeconds"])
        self.assertEqual(port["rxErrors"], "0")
        self.assertIn("PORT_COUNTERS_UNAVAILABLE", port["qualityFlags"])
        self.assertEqual(result["counts"]["portCountersState"], "partial")

    def test_port_persistence_is_verified_idempotent_and_history_keeps_health_summary(self):
        database, store, _ = setup()
        client = Client(switch_snapshot())
        result = collect_once(CONFIG, store, client, clock=lambda: NOW)
        self.assertEqual(result["status"], "succeeded")
        self.assertEqual(result["counts"]["portObservationCount"], 26)
        self.assertEqual(result["persistence"]["observationsVerified"], 30)
        saved = copy.deepcopy(database.data)
        repeated = collect_once(CONFIG, store, client, clock=lambda: NOW)
        self.assertEqual(repeated["status"], "replayed")
        self.assertEqual(database.data, saved)
        run = database.data[f"{DOMAIN}/collectionRuns/{result['runId']}"]
        self.assertEqual(run["observedAt"], NOW)
        self.assertEqual(run["counts"]["onlineDeviceCount"], 2)
        path = next(path for path in database.data if "/portObservations/" in path)
        database.data[path]["rxBytes"] = "1"
        with self.assertRaisesRegex(CollectorError, "PERSISTENCE_NOT_VERIFIED"):
            store.verify_completion(result["runId"])

    def test_expired_port_samples_are_removed_only_within_this_site(self):
        database, store, _ = setup()
        path = f"{DOMAIN}/sites/{CONFIG.site_id}/portObservations/expired"
        database.data[path] = {"expiresAt": NOW - timedelta(days=1)}
        other = f"{DOMAIN}/sites/other/portObservations/expired"
        database.data[other] = {"expiresAt": NOW - timedelta(days=1)}
        self.assertEqual(store.cleanup_expired(NOW), 1)
        self.assertNotIn(path, database.data); self.assertIn(other, database.data)

    def test_optional_fixed_port_request_shares_the_existing_request_budget(self):
        client = BoundedUniFi("https://example.com/proxy/network/integration/v1", "synthetic-key")
        client.requests_left = 1
        with patch.object(UniFi, "_get_json", return_value={"applicationVersion": "test"}) as requested:
            client.get("/info")
            result = client.switch_port_snapshot(switch_snapshot()["devices"])
        self.assertEqual(result["failureCode"], "SWITCH_PORT_REQUEST_FAILED")
        self.assertEqual(requested.call_count, 1)
        self.assertEqual(client.requests_left, 0)


if __name__ == "__main__":
    unittest.main()


