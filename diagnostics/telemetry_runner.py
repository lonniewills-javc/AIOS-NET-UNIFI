"""Hard process deadline for every production collector invocation."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import re
import subprocess
import sys

MAX_RUNTIME_SECONDS = 210  # Less than the collector's 240-second fenced lease.
STATUSES = {"succeeded", "partial", "failed", "unknown", "unavailable", "busy", "replayed"}
FAILURE_STAGES = {"configuration", "firestore_client", "policy_initialize", "policy_read", "lease_acquire",
                  "controller_discovery", "site_discovery", "controller_info", "controller_snapshot",
                  "normalization", "completion_transaction", "persistence_readback", "worker"}
EXCEPTION_CLASSES = {"ValueError", "TypeError", "KeyError", "AttributeError", "RuntimeError", "TimeoutError", "OSError",
                     "ImportError", "ModuleNotFoundError", "FileNotFoundError", "PermissionError", "JSONDecodeError",
                     "HTTPError", "URLError", "SSLError", "PermissionDenied", "Unauthenticated", "Forbidden", "Unauthorized",
                     "NotFound", "InvalidArgument", "FailedPrecondition", "DeadlineExceeded", "ServiceUnavailable",
                     "InternalServerError", "Aborted", "Conflict", "AlreadyExists", "ResourceExhausted", "TooManyRequests",
                     "RetryError", "Cancelled", "Unknown", "GoogleAPICallError", "DefaultCredentialsError", "RefreshError",
                     "TransportError", "OtherError"}
ERROR_REASONS = {"IAM_PERMISSION_DENIED", "SERVICE_DISABLED", "ACCESS_TOKEN_SCOPE_INSUFFICIENT"}


def _safe_result(value):
    if not isinstance(value, dict) or value.get("status") not in STATUSES:
        raise ValueError("Invalid worker response")
    result = {"status": value["status"]}
    if "runId" in value:
        if not isinstance(value["runId"], str) or re.fullmatch(r"UNIFI-[a-f0-9]{32}", value["runId"]) is None:
            raise ValueError("Invalid worker response")
        result["runId"] = value["runId"]
    if "errorCode" in value:
        if not isinstance(value["errorCode"], str) or re.fullmatch(r"[A-Z][A-Z0-9_]{0,79}", value["errorCode"]) is None:
            raise ValueError("Invalid worker response")
        result["errorCode"] = value["errorCode"]
    if {"failureStage", "exceptionClasses", "errorReasons"} & value.keys():
        stage, classes, reasons = value.get("failureStage"), value.get("exceptionClasses"), value.get("errorReasons", [])
        if (value["status"] != "unknown" or value.get("errorCode") != "COLLECTION_RESULT_NOT_CONFIRMED" or
                not isinstance(stage, str) or stage not in FAILURE_STAGES or
                not isinstance(classes, list) or not 1 <= len(classes) <= 4 or
                any(not isinstance(item, str) or item not in EXCEPTION_CLASSES for item in classes) or
                not isinstance(reasons, list) or len(reasons) > len(ERROR_REASONS) or
                any(not isinstance(item, str) or item not in ERROR_REASONS for item in reasons) or len(set(reasons)) != len(reasons)):
            raise ValueError("Invalid worker failure diagnostics")
        result.update({"failureStage": stage, "exceptionClasses": list(classes)})
        if reasons:
            result["errorReasons"] = list(reasons)
    if value.get("outcome") in {"succeeded", "partial", "failed"}:
        result["outcome"] = value["outcome"]
    if isinstance(value.get("counts"), dict):
        allowed = {"deviceCount", "radioObservationCount", "connectedClientCount", "statisticsUnavailableCount"}
        result["counts"] = {key: amount for key, amount in value["counts"].items()
                            if key in allowed and (amount is None or type(amount) in (int, float) and 0 <= amount <= 10000)}
    if value.get("status") in {"succeeded", "partial", "failed", "replayed"}:
        persistence = value.get("persistence")
        if (not isinstance(persistence, dict) or persistence.get("verified") is not True or
                type(persistence.get("observationsVerified")) is not int or not 0 <= persistence["observationsVerified"] <= 80 or
                persistence.get("status") not in {"succeeded", "partial", "failed"}):
            raise ValueError("Persistence not verified")
        result["persistence"] = {key: persistence[key] for key in ("verified", "observationsVerified", "status")}
    if type(value.get("expiredDocumentsRemoved")) is int and 0 <= value["expiredDocumentsRemoved"] <= 640:
        result["expiredDocumentsRemoved"] = value["expiredDocumentsRemoved"]
    if value.get("retentionCleanup") == "unavailable":
        result["retentionCleanup"] = "unavailable"
    return result


def run_bounded(scheduled_at=None, run_process=subprocess.run):
    command = [sys.executable, "-u", str(Path(__file__).with_name("telemetry_collector.py"))]
    if scheduled_at is not None:
        if not isinstance(scheduled_at, str) or len(scheduled_at) > 64:
            raise ValueError("Invalid schedule time")
        value = datetime.fromisoformat(scheduled_at.replace("Z", "+00:00"))
        if value.tzinfo is None:
            raise ValueError("Invalid schedule time")
        command.extend(["--scheduled-at", scheduled_at])
    try:
        process = run_process(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                              timeout=MAX_RUNTIME_SECONDS, check=False)
    except subprocess.TimeoutExpired:
        return {"status": "unknown", "errorCode": "COLLECTION_DEADLINE_EXCEEDED"}
    if not isinstance(process.stdout, str) or len(process.stdout) > 32768:
        return {"status": "unknown", "errorCode": "COLLECTION_RESPONSE_INVALID"}
    try:
        result = _safe_result(json.loads(process.stdout))
        successful = result["status"] in {"succeeded", "partial", "busy"} or result["status"] == "replayed" and result.get("outcome") in {"succeeded", "partial"}
        if successful and process.returncode != 0:
            raise ValueError("Worker success exit was not confirmed")
        return result
    except (ValueError, TypeError):
        return {"status": "unknown", "errorCode": "COLLECTION_RESPONSE_INVALID"}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--scheduled-at")
    args = parser.parse_args()
    result = run_bounded(args.scheduled_at)
    print(json.dumps(result, allow_nan=False))
    return 0 if result["status"] in {"succeeded", "partial", "busy"} or result["status"] == "replayed" and result.get("outcome") in {"succeeded", "partial"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
