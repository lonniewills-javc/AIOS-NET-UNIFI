import json
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from service import Handler, collection_event, collection_request
from telemetry_runner import run_bounded, MAX_RUNTIME_SECONDS, FAILURE_STAGES, EXCEPTION_CLASSES, ERROR_REASONS

RUN_ID = "UNIFI-" + "a" * 32
GOOD = {"runId": RUN_ID, "status": "succeeded", "counts": {"deviceCount": 7, "radioObservationCount": 12},
        "persistence": {"verified": True, "observationsVerified": 19, "status": "succeeded"}}


class RunnerTests(unittest.TestCase):
    def test_health_route_returns_only_status_and_source_without_collecting(self):
        handler = SimpleNamespace(path="/health", respond=Mock())
        with patch.dict("os.environ", {"COLLECTOR_SOURCE_COMMIT": "a" * 40, "UNIFI_API_KEY": "private-test-value"}), patch("service.probe") as cloud, patch("service.run_bounded") as collect:
            Handler.do_GET(handler)
        handler.respond.assert_called_once_with(200, {"status": "ok", "sourceCommit": "a" * 40})
        cloud.assert_not_called()
        collect.assert_not_called()

    def test_health_route_does_not_use_a_reserved_suffix(self):
        handler = SimpleNamespace(path="/healthz", respond=Mock())
        Handler.do_GET(handler)
        handler.respond.assert_called_once_with(404, {"error": "Not found"})

    def test_hard_timeout_returns_unknown_without_claiming_rollback_or_cancellation(self):
        calls = []
        def execute(command, **kwargs):
            calls.append((command, kwargs))
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])
        result = run_bounded("2026-11-29T20:00:00Z", execute)
        self.assertEqual(result, {"status": "unknown", "errorCode": "COLLECTION_DEADLINE_EXCEEDED"})
        self.assertEqual(calls[0][1]["timeout"], 210)
        self.assertLess(MAX_RUNTIME_SECONDS, 240)
        self.assertEqual(calls[0][1]["stderr"], subprocess.DEVNULL)

    def test_success_requires_verified_persistence_and_confirmed_zero_exit(self):
        for value, code in (({**GOOD, "persistence": None}, 0), (GOOD, 1)):
            result = run_bounded(run_process=lambda *args, **kwargs: SimpleNamespace(stdout=json.dumps(value), returncode=code))
            self.assertEqual(result["status"], "unknown")
        result = run_bounded(run_process=lambda *args, **kwargs: SimpleNamespace(stdout=json.dumps({**GOOD, "secret": "removed"}), returncode=0))
        self.assertEqual(result, GOOD)

    def test_invalid_schedule_never_starts_a_worker(self):
        def execute(*args, **kwargs):
            self.fail("Invalid request launched a worker")
        for value in ("--help", "2026-11-29T20:00:00", {}, "x" * 65):
            with self.assertRaises((ValueError, TypeError)):
                run_bounded(value, execute)

    def test_private_collection_route_accepts_only_the_original_schedule_time(self):
        calls = []
        def runner(value):
            calls.append(value)
            return GOOD
        self.assertEqual(collection_request({"command": "arbitrary"}, runner=runner)[0], 400)
        self.assertEqual(collection_request({"scheduledAt": "other"}, "2026-11-29T20:00:00Z", runner)[0], 400)
        self.assertEqual(calls, [])
        self.assertEqual(collection_request({}, "2026-11-29T20:00:00Z", runner), (200, GOOD))
        self.assertEqual(calls, ["2026-11-29T20:00:00Z"])

    def test_replayed_failure_remains_a_failed_endpoint_outcome(self):
        failure = {"runId": RUN_ID, "status": "replayed", "outcome": "failed", "persistence": {"verified": True, "observationsVerified": 0, "status": "failed"}}
        self.assertEqual(collection_request({}, runner=lambda _: failure), (503, failure))
        result = run_bounded(run_process=lambda *args, **kwargs: SimpleNamespace(stdout=json.dumps(failure), returncode=1))
        self.assertEqual(result, failure)

    def test_operational_event_is_bounded_proof_without_raw_payloads(self):
        with patch.dict("os.environ", {"COLLECTOR_SOURCE_COMMIT": "a" * 40}):
            event = collection_event({**GOOD, "apiKey": "must-not-escape", "raw": {"clients": ["private"]}})
        self.assertEqual(event, {"event": "unifi_collection_completed", "sourceCommit": "a" * 40, **GOOD})

    def test_operational_event_rejects_unverified_success(self):
        with self.assertRaises(ValueError):
            collection_event({"status": "succeeded", "runId": RUN_ID})

    def test_unknown_failure_enums_survive_worker_http_and_event_without_private_fields(self):
        expected = {"status": "unknown", "errorCode": "COLLECTION_RESULT_NOT_CONFIRMED", "failureStage": "policy_initialize",
                    "exceptionClasses": ["ValueError", "PermissionDenied"], "errorReasons": ["IAM_PERMISSION_DENIED"]}
        payload = {**expected, "message": "private response body", "metadata": {"principal": "private"}, "token": "private"}
        def worker(_):
            return run_bounded(run_process=lambda *args, **kwargs: SimpleNamespace(stdout=json.dumps(payload), returncode=1))
        self.assertEqual(collection_request({}, runner=worker), (503, expected))
        with patch.dict("os.environ", {"COLLECTOR_SOURCE_COMMIT": "a" * 40}):
            self.assertEqual(collection_event(worker(None)), {"event": "unifi_collection_completed", "sourceCommit": "a" * 40, **expected})

    def test_failure_diagnostics_reject_non_enums_oversized_chains_and_changed_outcomes(self):
        base = {"status": "unknown", "errorCode": "COLLECTION_RESULT_NOT_CONFIRMED", "failureStage": "worker", "exceptionClasses": ["ValueError"]}
        for changes in ({"failureStage": "private resource"}, {"failureStage": []}, {"exceptionClasses": []},
                        {"exceptionClasses": ["ValueError"] * 5}, {"exceptionClasses": ["PrivateClass"]},
                        {"exceptionClasses": [{}]}, {"errorReasons": ["private details"]}, {"errorReasons": [{}]},
                        {"errorReasons": ["IAM_PERMISSION_DENIED"] * 2}, {"status": "failed"},
                        {"errorCode": "OTHER_CODE"}):
            payload = {**base, **changes}
            result = run_bounded(run_process=lambda *args, **kwargs: SimpleNamespace(stdout=json.dumps(payload), returncode=1))
            self.assertEqual(result, {"status": "unknown", "errorCode": "COLLECTION_RESPONSE_INVALID"})

    def test_failure_projection_enums_match_worker_emitter(self):
        from telemetry_collector import FAILURE_STAGES as emitted_stages, EXCEPTION_MODULES, ERROR_REASONS as emitted_reasons
        self.assertEqual(FAILURE_STAGES, emitted_stages)
        self.assertEqual(EXCEPTION_CLASSES, set.union(*EXCEPTION_MODULES.values()) | {"OtherError"})
        self.assertEqual(ERROR_REASONS, emitted_reasons)


if __name__ == "__main__":
    unittest.main()
