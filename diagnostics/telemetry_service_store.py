"""Typed client of the existing governed network telemetry owner.

The collector sends observations, never datastore paths or generic write
operations. Authentication and the existing Service Bus envelope are supplied
by the deployment's transport; this module cannot fall back to Firestore.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import re


PROJECT_ID = "AIOS-NET-UNIFI"
CONTROLLER_ID = "controller-main"
SITE_ID = "javc-main"
COLLECTOR_ID = "javc-unifi-diagnostics"
DOMAIN = "domains/aiosNet/projects/AIOS-NET-UNIFI"
POLICY = {"enabled": True, "intervalSeconds": 1800, "rawRetentionDays": 90,
          "hourlyRetentionMonths": 13, "dailyRetentionMonths": 36, "runRetentionDays": 30}
MAX_WIRE_BYTES = 512 * 1024
RUN_ID = re.compile(r"UNIFI-[a-f0-9]{32}\Z")
ATTEMPT_ID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\Z")


class TelemetryServiceError(Exception):
    """A fixed safe code, never an upstream payload or credential."""


def wire_time(value):
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise TelemetryServiceError("TELEMETRY_SERVICE_INVALID_TIME")
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def wire_value(value):
    """Enforce JSON limits locally; owner validation remains authoritative."""
    try:
        encoded = json.dumps(value, separators=(",", ":"), default=wire_time, allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        raise TelemetryServiceError("TELEMETRY_SERVICE_INVALID_REQUEST") from None
    if len(encoded.encode()) > MAX_WIRE_BYTES:
        raise TelemetryServiceError("TELEMETRY_SERVICE_REQUEST_TOO_LARGE")
    return json.loads(encoded)


def path_free_records(bundle):
    """Translate locally generated paths into a closed set of record kinds."""
    site = f"{DOMAIN}/sites/{SITE_ID}"
    records = []
    seen = set()
    for group in ("immutable", "inventory"):
        rows = bundle.get(group)
        if not isinstance(rows, list) or len(rows) > 106:
            raise TelemetryServiceError("TELEMETRY_SERVICE_INVALID_RECORDS")
        for pair in rows:
            if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                raise TelemetryServiceError("TELEMETRY_SERVICE_INVALID_RECORDS")
            path, data = pair
            if not isinstance(path, str) or not isinstance(data, dict) or path in seen:
                raise TelemetryServiceError("TELEMETRY_SERVICE_INVALID_RECORDS")
            seen.add(path)
            if (data.get("projectId") != PROJECT_ID or data.get("domain") != "aiosNet" or
                    data.get("siteId") != SITE_ID or data.get("controllerId") != CONTROLLER_ID or
                    data.get("collectorId") != COLLECTOR_ID):
                raise TelemetryServiceError("TELEMETRY_SERVICE_SCOPE_MISMATCH")
            if group == "immutable":
                candidates = [("deviceObservation", "observations"), ("radioObservation", "radioObservations"),
                              ("portObservation", "portObservations")]
                matches = [kind for kind, collection in candidates
                           if path == f"{site}/{collection}/{data.get('observationId')}" and
                           re.fullmatch(r"[A-Za-z0-9_-]{1,256}", str(data.get("observationId", "")))]
            else:
                device_id = data.get("deviceId")
                radio_id = data.get("radioId")
                matches = []
                if path == site:
                    matches.append("site")
                if path == f"{DOMAIN}/reports/{COLLECTOR_ID}-latest" and data.get("reportId") == COLLECTOR_ID + "-latest":
                    matches.append("report")
                if isinstance(device_id, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", device_id):
                    if path == f"{site}/devices/{device_id}":
                        matches.append("device")
                    if path == f"{site}/accessPoints/{device_id}":
                        matches.append("accessPoint")
                    if (isinstance(radio_id, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,160}", radio_id) and
                            path == f"{site}/accessPoints/{device_id}/radios/{radio_id}"):
                        matches.append("radio")
            if len(matches) != 1:
                raise TelemetryServiceError("TELEMETRY_SERVICE_RECORD_KIND_MISMATCH")
            records.append({"kind": matches[0], "data": data})
    if len(records) > 212:
        raise TelemetryServiceError("TELEMETRY_SERVICE_INVALID_RECORDS")
    return records


class ServiceBusStore:
    """Persistence operations are typed owner commands, with no local database."""
    def __init__(self, config, transport):
        if (config.controller_id, config.site_id, config.collector_id) != (CONTROLLER_ID, SITE_ID, COLLECTOR_ID):
            raise TelemetryServiceError("TELEMETRY_SERVICE_SCOPE_MISMATCH")
        if not callable(transport):
            raise TelemetryServiceError("TELEMETRY_SERVICE_TRANSPORT_UNAVAILABLE")
        self.config, self.transport = config, transport

    def _call(self, operation, **fields):
        request = wire_value({"schemaVersion": 1, "projectId": PROJECT_ID, "controllerId": CONTROLLER_ID,
                              "siteId": SITE_ID, "collectorId": COLLECTOR_ID, "operation": operation, **fields})
        result = self.transport(request)
        if not isinstance(result, dict):
            raise TelemetryServiceError("TELEMETRY_SERVICE_RESPONSE_INVALID")
        return result

    def policy(self):
        from telemetry_collector import Policy
        result = self._call("read-policy").get("policy")
        if not isinstance(result, dict) or any(result.get(k) != v for k, v in POLICY.items()):
            raise TelemetryServiceError("TELEMETRY_SERVICE_POLICY_MISMATCH")
        return Policy.from_record(result)

    def initialize_policy(self, value):
        if value != POLICY:
            raise TelemetryServiceError("TELEMETRY_SERVICE_POLICY_MISMATCH")
        result = self._call("ensure-policy")
        if type(result.get("created")) is not bool:
            raise TelemetryServiceError("TELEMETRY_SERVICE_RESPONSE_INVALID")
        return result["created"]

    def acquire(self, run_id, attempt_id, now, policy, *, scheduled_at=None):
        self._identity(run_id, attempt_id)
        if policy.interval_seconds != POLICY["intervalSeconds"]:
            raise TelemetryServiceError("TELEMETRY_SERVICE_POLICY_MISMATCH")
        source_commit = os.getenv("COLLECTOR_SOURCE_COMMIT")
        if not isinstance(source_commit, str) or re.fullmatch(r"[a-f0-9]{40}", source_commit) is None:
            raise TelemetryServiceError("TELEMETRY_SERVICE_SOURCE_PIN_REQUIRED")
        result = self._call("acquire", runId=run_id, attemptId=attempt_id,
                            scheduledAt=scheduled_at if scheduled_at is not None else now, collectorSourceCommit=source_commit)
        if result.get("state") not in ("acquired", "busy", "replayed"):
            raise TelemetryServiceError("TELEMETRY_SERVICE_RESPONSE_INVALID")
        return result

    def finish(self, run_id, attempt_id, now, policy, bundle=None, failure=None):
        self._identity(run_id, attempt_id)
        if (bundle is None) == (failure is None):
            raise TelemetryServiceError("TELEMETRY_SERVICE_INVALID_COMPLETION")
        if failure is not None:
            if failure != "CONTROLLER_COLLECTION_FAILED":
                raise TelemetryServiceError("TELEMETRY_SERVICE_INVALID_COMPLETION")
            fields = {"failure": failure}
        else:
            fields = {"observedAt": bundle.get("observedAt"), "partial": bundle.get("partial"),
                      "counts": bundle.get("counts"), "records": path_free_records(bundle)}
            if "intrusionPage" in bundle:
                fields["intrusionPage"] = bundle["intrusionPage"]
        result = self._call("finish", runId=run_id, attemptId=attempt_id, **fields)
        if result.get("state") not in ("succeeded", "partial", "failed", "replayed"):
            raise TelemetryServiceError("TELEMETRY_SERVICE_RESPONSE_INVALID")
        return result

    def verify_completion(self, run_id):
        self._identity(run_id)
        result = self._call("verify", runId=run_id)
        if (result.get("verified") is not True or result.get("status") not in ("succeeded", "partial", "failed") or
                type(result.get("observationsVerified")) is not int or not 0 <= result["observationsVerified"] <= 106):
            raise TelemetryServiceError("TELEMETRY_SERVICE_PERSISTENCE_NOT_VERIFIED")
        return result

    def cleanup_expired(self, now):
        # The owner selects its own time and fixed retention collections.
        result = self._call("cleanup")
        count = result.get("expiredDocumentsRemoved")
        if type(count) is not int or not 0 <= count <= 768:
            raise TelemetryServiceError("TELEMETRY_SERVICE_RESPONSE_INVALID")
        return count

    @staticmethod
    def _identity(run_id, attempt_id=None):
        if not isinstance(run_id, str) or RUN_ID.fullmatch(run_id) is None:
            raise TelemetryServiceError("TELEMETRY_SERVICE_INVALID_RUN")
        if attempt_id is not None and (not isinstance(attempt_id, str) or ATTEMPT_ID.fullmatch(attempt_id) is None):
            raise TelemetryServiceError("TELEMETRY_SERVICE_INVALID_ATTEMPT")

