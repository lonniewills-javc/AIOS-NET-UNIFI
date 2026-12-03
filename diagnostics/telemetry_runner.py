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
PORT_STATES = {"not-collected", "succeeded", "partial", "unavailable"}
PORT_FAILURE_CODES = {"SWITCH_IDENTITY_UNVERIFIED", "SWITCH_OFFLINE", "SWITCH_PORT_REQUEST_FAILED", "SWITCH_PORT_RESPONSE_INVALID", "SWITCH_PORT_COUNTERS_UNAVAILABLE"}
PACKET_FIELDS = ("rxPackets", "txPackets", "rxBroadcastPackets", "txBroadcastPackets", "rxMulticastPackets", "txMulticastPackets")
COUNT_LIMITS = {"deviceCount": 16, "radioObservationCount": 64, "connectedClientCount": 10000,
                "statisticsUnavailableCount": 16, "portObservationCount": 26,
                "onlineDeviceCount": 16, "offlineDeviceCount": 16, "unknownDeviceCount": 16,
                "missingCpuCount": 16, "missingRadioRetryRateCount": 64}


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
    if value.get("outcome") in {"succeeded", "partial", "failed"}:
        result["outcome"] = value["outcome"]
    if isinstance(value.get("counts"), dict):
        source = value["counts"]
        counts = {key: amount for key, amount in source.items()
                  if key in COUNT_LIMITS and (amount is None or type(amount) is int and 0 <= amount <= COUNT_LIMITS[key])}
        for key in ("maxCpuUtilizationPct", "maxRadioRetryRatePct"):
            if key in source and (source[key] is None or type(source[key]) in (int, float) and 0 <= source[key] <= 100):
                counts[key] = source[key]
        if source.get("portCountersState") in PORT_STATES:
            counts["portCountersState"] = source["portCountersState"]
        if "portCountersFailureCode" in source and (source["portCountersFailureCode"] is None or source["portCountersFailureCode"] in PORT_FAILURE_CODES):
            counts["portCountersFailureCode"] = source["portCountersFailureCode"]
        result["counts"] = counts
    if value.get("status") in {"succeeded", "partial", "failed", "replayed"}:
        persistence = value.get("persistence")
        if (not isinstance(persistence, dict) or persistence.get("verified") is not True or
                type(persistence.get("observationsVerified")) is not int or not 0 <= persistence["observationsVerified"] <= 106 or
                persistence.get("status") not in {"succeeded", "partial", "failed"}):
            raise ValueError("Persistence not verified")
        result["persistence"] = {key: persistence[key] for key in ("verified", "observationsVerified", "status")}
        if "sourceCommit" in persistence:
            source = persistence["sourceCommit"]
            if source is not None and (not isinstance(source, str) or re.fullmatch(r"[a-f0-9]{40}", source) is None):
                raise ValueError("Persistence source not verified")
            result["persistence"]["sourceCommit"] = source
        if "packetCounterCoverage" in persistence:
            coverage = persistence["packetCounterCoverage"]
            keys = ("portObservations", "packetUnitObservations", "timestampedObservations", "freshTimestampObservations")
            if (not isinstance(coverage, dict) or any(type(coverage.get(key)) is not int or not 0 <= coverage[key] <= 26 for key in keys)
                    or not isinstance(coverage.get("fields"), dict)
                    or any(type(coverage["fields"].get(key)) is not int or not 0 <= coverage["fields"][key] <= coverage["packetUnitObservations"] for key in PACKET_FIELDS)
                    or coverage["packetUnitObservations"] > coverage["portObservations"]
                    or not coverage["freshTimestampObservations"] <= coverage["timestampedObservations"] <= coverage["portObservations"]):
                raise ValueError("Persistence packet coverage not verified")
            result["persistence"]["packetCounterCoverage"] = {**{key: coverage[key] for key in keys},
                "fields": {key: coverage["fields"][key] for key in PACKET_FIELDS}}
    if type(value.get("expiredDocumentsRemoved")) is int and 0 <= value["expiredDocumentsRemoved"] <= 768:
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

