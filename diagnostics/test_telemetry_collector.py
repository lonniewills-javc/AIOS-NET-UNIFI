import copy
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
import json
import hashlib
import io
import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from telemetry_collector import (Config, ConfiguredUniFi, Policy, CollectorError, DOMAIN, FirestoreStore,
                                 aggregate_updates, collect_once, failure_details, failure_stage, main,
                                 merge_aggregate, normalize_snapshot)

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
        assert kwargs == {"include_clients": False, "inventory_only": False}
        self.calls.append("snapshot")
        if self.error:
            raise self.error
        return self.value


def setup():
    database = Database()
    return database, FirestoreStore(database, CONFIG, transactional, clock=lambda: NOW), Client()


class CollectorTests(unittest.TestCase):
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

    def test_stage_preserves_original_exception_and_sdk_masked_cause_without_private_details(self):
        denied_type = type("PermissionDenied", (Exception,), {"__module__": "google.api_core.exceptions"})
        denied = denied_type("private message, resource, principal, and token")
        denied.reason = "IAM_PERMISSION_DENIED"
        denied.metadata = {"secret": "must-not-escape"}
        masked = ValueError("private rollback message")
        masked.__context__ = denied
        with self.assertRaises(ValueError) as caught:
            with failure_stage("policy_initialize"):
                raise masked
        self.assertIs(caught.exception, masked)
        self.assertEqual(failure_details(caught.exception), {
            "failureStage": "policy_initialize", "exceptionClasses": ["ValueError", "PermissionDenied"],
            "errorReasons": ["IAM_PERMISSION_DENIED"]})
        output = io.StringIO()
        with patch("sys.argv", ["collector"]), patch("telemetry_collector.run_configured", side_effect=masked), redirect_stdout(output):
            self.assertEqual(main(), 1)
        self.assertEqual(json.loads(output.getvalue()), {"status": "unknown", "errorCode": "COLLECTION_RESULT_NOT_CONFIRMED",
                                                       **failure_details(masked)})
        self.assertNotIn("private", output.getvalue())
        self.assertNotIn("must-not-escape", output.getvalue())

    def test_failure_chain_is_bounded_cycle_safe_and_handles_sdk_retry_cause(self):
        retry_type = type("RetryError", (Exception,), {"__module__": "google.api_core.exceptions"})
        deadline_type = type("DeadlineExceeded", (Exception,), {"__module__": "google.api_core.exceptions"})
        retry, deadline = retry_type("private"), deadline_type("private")
        retry.cause = deadline
        deadline.reason = "private-not-allowlisted"
        deadline.__context__ = retry
        self.assertEqual(failure_details(retry), {"failureStage": "worker", "exceptionClasses": ["RetryError", "DeadlineExceeded"]})
        chain = [ValueError("private") for _ in range(8)]
        for first, second in zip(chain, chain[1:]):
            first.__cause__ = second
        self.assertEqual(failure_details(chain[0])["exceptionClasses"], ["ValueError"] * 4)
        private_type = type("PrivateResourceName", (Exception,), {})
        self.assertEqual(failure_details(private_type("private")), {"failureStage": "worker", "exceptionClasses": ["OtherError"]})

    def test_annotation_failure_and_nested_context_never_replace_the_original_error(self):
        class ReadOnlyError(Exception):
            def __setattr__(self, key, value):
                if key == "_collector_failure_stage":
                    raise TypeError("private annotation failure")
                super().__setattr__(key, value)
        original = ReadOnlyError("private")
        with self.assertRaises(ReadOnlyError) as caught:
            with failure_stage("configuration"):
                raise original
        self.assertIs(caught.exception, original)
        with self.assertRaises(RuntimeError) as caught:
            with failure_stage("site_discovery"):
                with failure_stage("controller_discovery"):
                    raise RuntimeError("private")
        self.assertEqual(failure_details(caught.exception)["failureStage"], "controller_discovery")

    def test_policy_and_lease_failures_have_distinct_stages_without_controller_access(self):
        for operation, expected in (("policy", "policy_read"), ("initialize_policy", "policy_initialize"), ("acquire", "lease_acquire")):
            database, store, client = setup()
            with patch.object(Document, "get", side_effect=RuntimeError("private")):
                with self.assertRaises(RuntimeError) as caught:
                    if operation == "policy":
                        collect_once(CONFIG, store, client, clock=lambda: NOW)
                    elif operation == "initialize_policy":
                        store.initialize_policy(POLICY_RECORD)
                    else:
                        store.acquire("run-test", "attempt-test", NOW, POLICY)
            self.assertEqual(failure_details(caught.exception)["failureStage"], expected)
            self.assertEqual(client.calls, [])

    def test_unexpected_snapshot_failure_does_not_complete_or_recollect(self):
        database, store, client = setup()
        client.error = TypeError("private controller body")
        with patch.object(store, "finish", wraps=store.finish) as finish:
            with self.assertRaises(TypeError) as caught:
                collect_once(CONFIG, store, client, clock=lambda: NOW)
        self.assertEqual(failure_details(caught.exception), {"failureStage": "controller_snapshot", "exceptionClasses": ["TypeError"]})
        self.assertEqual(client.calls.count("snapshot"), 1)
        finish.assert_not_called()

    def test_lost_completion_acknowledgement_stays_unknown_without_another_write_or_collection(self):
        database, store, client = setup()
        original_commit, completed = Transaction.commit, []
        def commit(transaction):
            original_commit(transaction)
            if any(isinstance(data, dict) and data.get("status") == "succeeded" for _, _, data, _ in transaction.writes):
                completed.append(True)
                raise RuntimeError("private lost acknowledgement")
        with patch.object(Transaction, "commit", commit):
            with self.assertRaises(RuntimeError) as caught:
                collect_once(CONFIG, store, client, clock=lambda: NOW)
        self.assertEqual(failure_details(caught.exception)["failureStage"], "completion_transaction")
        self.assertEqual(completed, [True])
        self.assertEqual(client.calls.count("snapshot"), 1)
        self.assertTrue(any("/collectionRuns/" in path and value.get("status") == "succeeded" for path, value in database.data.items()))

    def test_lost_independent_readback_stays_unknown_without_repeating_completion(self):
        database, store, client = setup()
        original_get = Document.get
        def get(document, transaction=None):
            if transaction is None and "/collectionRuns/" in document.path and database.data.get(document.path, {}).get("status") == "succeeded":
                raise RuntimeError("private readback error")
            return original_get(document, transaction)
        with patch.object(Document, "get", get), patch.object(store, "finish", wraps=store.finish) as finish:
            with self.assertRaises(RuntimeError) as caught:
                collect_once(CONFIG, store, client, clock=lambda: NOW)
        self.assertEqual(failure_details(caught.exception)["failureStage"], "persistence_readback")
        self.assertEqual(client.calls.count("snapshot"), 1)
        self.assertEqual(finish.call_count, 1)


if __name__ == "__main__":
    unittest.main()
