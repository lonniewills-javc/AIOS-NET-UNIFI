"""Bounded read-only UniFi collection through the existing governed owner.

No client identities, arbitrary API paths, network mutations, or raw payloads are
persisted. Configuration and collection policy must already exist; this module
does not create credentials, IAM bindings, a schedule, or an enabled policy.
"""
from __future__ import annotations

import argparse
from calendar import monthrange
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, build_opener
import uuid

from unifi_diagnostics import (UniFi, NoRedirect, SWITCH_MODEL, MAX_SWITCH_PORTS,
                               PORT_FAILURE_CODES, PORT_COUNTER_FIELDS, PORT_PACKET_COUNTER_FIELDS, uint64_text, switch_identity)
from telemetry_service_store import TelemetryServiceError
from telemetry_service_transport import create_service_bus_store

DOMAIN = "domains/aiosNet/projects/AIOS-NET-UNIFI"
VERSION = "0.1.0"
SOURCE_SCHEMA = "UNIFI_NETWORK_INTEGRATION_V1_11.0.97"
STATES = {"ONLINE", "OFFLINE", "PENDING_ADOPTION", "UPDATING", "GETTING_READY",
          "ADOPTING", "DELETING", "CONNECTION_INTERRUPTED", "ISOLATED", "U5G_INCORRECT_TOPOLOGY"}
FREQUENCIES = {0.9, 2.4, 5, 6, 60}
MAX_DEVICES = 16
MAX_RADIOS_PER_DEVICE = 4
EXPIRY_BATCH_LIMIT = 128


class CollectorError(Exception):
    """Errors contain a bounded code only, never an upstream body or URL."""


def utcnow():
    return datetime.now(timezone.utc)


def timestamp(value):
    if isinstance(value, datetime):
        result = value
    elif isinstance(value, str) and len(value) <= 64:
        try:
            result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            raise CollectorError("INVALID_TIMESTAMP") from None
    else:
        raise CollectorError("INVALID_TIMESTAMP")
    if result.tzinfo is None:
        raise CollectorError("INVALID_TIMESTAMP")
    return result.astimezone(timezone.utc)


def reference(value):
    if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value) is None:
        raise CollectorError("INVALID_REFERENCE")
    return value


def numeric(value, low=0, high=1e15):
    return value if type(value) in (int, float) and math.isfinite(value) and low <= value <= high else None


def text(value, maximum=128):
    return value[:maximum] if isinstance(value, str) else None


def add_months(value, months):
    index = value.year * 12 + value.month - 1 + months
    year, month = divmod(index, 12)
    return value.replace(year=year, month=month + 1, day=min(value.day, monthrange(year, month + 1)[1]))


def record_digest(value):
    def encode(item):
        if isinstance(item, datetime):
            return timestamp(item).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        raise TypeError("Unsupported persistence value")
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), default=encode, allow_nan=False).encode()).hexdigest()


@dataclass(frozen=True)
class Config:
    controller_id: str
    site_id: str
    source_site_id: str | None
    collector_id: str
    source_site_sha256: str | None = None

    def __post_init__(self):
        for value in (self.controller_id, self.site_id, self.collector_id):
            reference(value)
        if self.source_site_id is not None:
            reference(self.source_site_id)
        elif not isinstance(self.source_site_sha256, str) or re.fullmatch(r"[a-f0-9]{64}", self.source_site_sha256) is None:
            raise CollectorError("SOURCE_SITE_CONFIGURATION_UNAVAILABLE")

    @classmethod
    def from_environment(cls):
        try:
            return cls(os.environ["UNIFI_CONTROLLER_ID"], os.environ["UNIFI_SITE_KEY"],
                       os.getenv("UNIFI_SITE_ID"), os.environ["UNIFI_COLLECTOR_ID"], os.getenv("UNIFI_SITE_ID_SHA256"))
        except KeyError:
            raise CollectorError("COLLECTOR_CONFIGURATION_UNAVAILABLE") from None


@dataclass(frozen=True)
class Policy:
    interval_seconds: int
    raw_retention_days: int
    hourly_retention_months: int
    daily_retention_months: int
    run_retention_days: int

    @classmethod
    def from_record(cls, value):
        if not isinstance(value, dict) or value.get("enabled") is not True:
            raise CollectorError("COLLECTION_DISABLED")
        fields = (("intervalSeconds", 300, 3600), ("rawRetentionDays", 1, 365),
                  ("hourlyRetentionMonths", 1, 36), ("dailyRetentionMonths", 1, 60),
                  ("runRetentionDays", 1, 90))
        result = []
        for key, minimum, maximum in fields:
            item = value.get(key)
            if type(item) is not int or not minimum <= item <= maximum:
                raise CollectorError("INVALID_COLLECTION_POLICY")
            result.append(item)
        if result[0] % 60 or 3600 % result[0]:
            raise CollectorError("INVALID_COLLECTION_POLICY")
        return cls(*result)


def _strings(value, limit):
    if (not isinstance(value, list) or len(value) > limit or
            any(not isinstance(item, str) or not 0 < len(item) <= 128 for item in value) or
            len(set(value)) != len(value)):
        raise ValueError("Unsupported controller list")
    return set(value)


def _ids_settings(payload):
    if (not isinstance(payload, dict) or
            ("meta" in payload and (not isinstance(payload["meta"], dict) or payload["meta"].get("rc") != "ok")) or
            not isinstance(payload.get("data"), list) or len(payload["data"]) != 1):
        raise ValueError("Unsupported detection settings response")
    row = payload["data"][0]
    if not isinstance(row, dict) or row.get("key") != "ips" or row.get("ips_mode") not in ("ids", "ips", "disabled"):
        raise ValueError("Unsupported detection settings")
    return {"mode": row["ips_mode"], "enabledCategoryCount": len(_strings(row.get("enabled_categories"), 256)),
            "networkCount": len(_strings(row.get("enabled_networks"), 256))}


def _filter_settings(payload):
    if isinstance(payload, dict):
        if "meta" in payload and (not isinstance(payload["meta"], dict) or payload["meta"].get("rc") != "ok"):
            raise ValueError("Filtering source error")
        rows = payload.get("data")
        if "offset" in payload and (type(payload["offset"]) is not int or payload["offset"] != 0):
            raise ValueError("Incomplete filtering list")
        if "totalCount" in payload and (not isinstance(rows, list) or type(payload["totalCount"]) is not int or
                                        payload["totalCount"] != len(rows)):
            raise ValueError("Incomplete filtering list")
    else:
        rows = payload
    if not isinstance(rows, list) or len(rows) > 128:
        raise ValueError("Unsupported filtering response")
    family, ads = set(), set()
    for row in rows:
        if not isinstance(row, dict) or type(row.get("enabled")) is not bool:
            raise ValueError("Unsupported filtering profile")
        if not row["enabled"]:
            continue
        categories = {value.casefold() for value in _strings(row.get("categories"), 256)}
        if not {"family", "advertisement"} & categories:
            continue
        networks = _strings(row.get("network_ids"), 256)
        if not networks:
            raise ValueError("Filter network scopes unavailable")
        if "family" in categories:
            family.update(networks)
        if "advertisement" in categories:
            ads.update(networks)
    if max(len(family), len(ads)) > 256:
        raise ValueError("Unexpected filter scope count")
    return {"familyNetworkCount": len(family), "advertisementNetworkCount": len(ads)}


PROTECTION_FIELDS = {"intrusion": ("enabledCategoryCount", "networkCount"),
                     "filtering": ("familyNetworkCount", "advertisementNetworkCount")}


def _verified_settings(settings, now, observed):
    result = {}
    if not isinstance(settings, dict):
        return result
    for key, fields in PROTECTION_FIELDS.items():
        value = settings.get(key)
        if not isinstance(value, dict) or any(type(value.get(k)) is not int or not 0 <= value[k] <= 256 for k in fields):
            continue
        data = {k: value[k] for k in fields}
        if key == "intrusion":
            if value.get("mode") not in ("ids", "ips", "disabled"):
                continue
            data["mode"] = value["mode"]
        try:
            stamp = timestamp(value.get("observedAt"))
        except CollectorError:
            continue
        if (timedelta(seconds=-5) <= now - stamp <= timedelta(seconds=240) and
                abs((observed - stamp).total_seconds()) <= 240):
            result[key] = {**data, "observedAt": stamp}
    return result


class BoundedUniFi(UniFi):
    """Use the existing TLS/GET-only adapter with a deadline and request budget."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.deadline = time.monotonic() + 180
        self.requests_left = 64

    def _get_json(self, url):
        for attempt in range(2):
            if self.requests_left <= 0 or time.monotonic() >= self.deadline:
                raise TimeoutError("Collection request budget exhausted")
            self.requests_left -= 1
            try:
                return super()._get_json(url)
            except HTTPError as error:
                if attempt or error.code not in (429, 502, 503, 504):
                    raise
            except (URLError, TimeoutError):
                if attempt:
                    raise
            time.sleep(1)
        raise CollectorError("CONTROLLER_UNAVAILABLE")

    def gateway_settings(self):
        """Only the caller with a matched console, site and default internal reference uses these fixed GETs."""
        base = self.base.removesuffix("/integration/v1")
        result = {}
        for key, path, project in (("intrusion", "/api/s/default/get/setting/ips", _ids_settings),
                                   ("filtering", "/v2/api/site/default/content-filtering", _filter_settings)):
            try:
                value = project(self._get_json(base + path))
                result[key] = {**value, "observedAt": utcnow().isoformat()}
            except (HTTPError, URLError, TimeoutError, ValueError):
                continue
        return result

    def pages(self, path):
        for index, row in enumerate(super().pages(path)):
            if path.endswith("/devices") and index >= MAX_DEVICES:
                raise CollectorError("DEVICE_LIMIT_EXCEEDED")
            yield row


class ConfiguredUniFi:
    """Defer all network access until policy and the durable lease are checked."""
    def __init__(self):
        self.client = None
        self.base = os.getenv("UNIFI_API_BASE")
        self.console_sha256 = os.getenv("UNIFI_CONSOLE_ID_SHA256")
        self.key = os.environ.get("UNIFI_API_KEY", "").strip()
        if not self.key or (not self.base and (not self.console_sha256 or re.fullmatch(r"[a-f0-9]{64}", self.console_sha256) is None)):
            raise CollectorError("PROTECTED_CONTROLLER_CONFIGURATION_UNAVAILABLE")

    def _client(self):
        if self.client is not None:
            return self.client
        base = self.base
        if base is None:
            request = Request("https://api.ui.com/v1/hosts", method="GET", headers={"X-API-Key": self.key, "Accept": "application/json"})
            with build_opener(NoRedirect()).open(request, timeout=20) as response:
                raw = response.read(4_000_001)
                if len(raw) > 4_000_000:
                    raise CollectorError("CONTROLLER_DISCOVERY_SIZE_LIMIT")
            payload = json.loads(raw)
            rows = payload.get("data") if isinstance(payload, dict) else None
            if not isinstance(rows, list) or len(rows) > 1000:
                raise CollectorError("CONTROLLER_DISCOVERY_SCHEMA_MISMATCH")
            matches = [row["id"] for row in rows if isinstance(row, dict) and isinstance(row.get("id"), str)
                       and len(row["id"]) <= 512 and hashlib.sha256(row["id"].encode()).hexdigest() == self.console_sha256]
            if len(matches) != 1:
                raise CollectorError("CONFIGURED_CONTROLLER_NOT_FOUND")
            base = "https://api.ui.com/v1/connector/consoles/" + quote(matches[0], safe="") + "/proxy/network/integration/v1"
        self.client = BoundedUniFi(base, self.key, os.getenv("UNIFI_CA_FILE"), os.getenv("UNIFI_PRIVATE_CA_COMPAT") == "1")
        return self.client

    def get(self, path, **params):
        return self._client().get(path, **params)

    def pages(self, path):
        return self._client().pages(path)

    def gateway_settings(self):
        # Explicit-URL installations need a separately verified console binding.
        return self._client().gateway_settings() if self.base is None and self.console_sha256 else {}

    def snapshot(self, site_id, **kwargs):
        return self._client().snapshot(site_id, **kwargs)


def _radio_map(rows):
    if rows is None:
        return {}, []
    if not isinstance(rows, list) or len(rows) > MAX_RADIOS_PER_DEVICE:
        return {}, ["RADIO_SCHEMA_UNAVAILABLE"]
    result, ambiguous, flags = {}, set(), []
    for row in rows:
        frequency = row.get("frequencyGHz") if isinstance(row, dict) else None
        if type(frequency) not in (int, float) or frequency not in FREQUENCIES:
            flags.append("RADIO_FREQUENCY_UNAVAILABLE")
        elif frequency in result or frequency in ambiguous:
            result.pop(frequency, None)
            ambiguous.add(frequency)
            flags.append("RADIO_IDENTITY_AMBIGUOUS")
        else:
            result[frequency] = row
    return result, sorted(set(flags))


def normalize_switch_ports(value, devices, base, policy, now):
    """Optional hardware counters never erase independently collected core data."""
    def unavailable(code="SWITCH_PORT_RESPONSE_INVALID"):
        return [], "unavailable", code
    if value is None:
        return [], "not-collected", None
    switch_id, _ = switch_identity()
    if switch_id is None:
        return unavailable("SWITCH_IDENTITY_UNVERIFIED")
    if not isinstance(value, dict) or value.get("deviceId") != switch_id:
        return unavailable()
    state = value.get("state")
    if state == "unavailable":
        code = value.get("failureCode")
        return unavailable(code if isinstance(code, str) and code in PORT_FAILURE_CODES else "SWITCH_PORT_RESPONSE_INVALID")
    matches = [row for row in devices if row.get("id") == switch_id]
    if (len(matches) != 1 or matches[0].get("model") != SWITCH_MODEL or
            matches[0].get("state") != "ONLINE" or not isinstance(matches[0].get("features"), list) or
            "switching" not in matches[0]["features"]):
        return unavailable("SWITCH_IDENTITY_UNVERIFIED")
    rows = value.get("ports")
    if state not in ("succeeded", "partial") or not isinstance(rows, list) or not 1 <= len(rows) <= MAX_SWITCH_PORTS:
        return unavailable()
    try:
        source_at = timestamp(value.get("observedAt"))
    except CollectorError:
        return unavailable()
    if abs((now - source_at).total_seconds()) > 240 or source_at > base["observedAt"] + timedelta(seconds=5):
        return unavailable()
    uptime = numeric(value.get("switchUptimeSeconds"))
    try:
        counter_at = timestamp(value.get("counterObservedAt"))
        if counter_at > source_at + timedelta(seconds=5):
            counter_at = None
    except CollectorError:
        counter_at = None
    incomplete = state == "partial" or uptime is None or len(rows) != MAX_SWITCH_PORTS
    result, indices = [], set()
    for row in rows:
        if not isinstance(row, dict):
            return unavailable()
        index = row.get("portIdx")
        if type(index) is not int or not 1 <= index <= MAX_SWITCH_PORTS or index in indices:
            return unavailable()
        indices.add(index)
        counters = {key: uint64_text(row.get(key)) for key in PORT_COUNTER_FIELDS}
        flags = []
        if any(value is None for value in counters.values()):
            flags.append("PORT_COUNTERS_UNAVAILABLE")
            incomplete = True
        if any(counters[key] is None for key in PORT_PACKET_COUNTER_FIELDS):
            flags.append("PORT_PACKET_COUNTERS_UNAVAILABLE")
        if counter_at is None:
            flags.append("PORT_COUNTER_TIME_UNAVAILABLE")
            incomplete = True
        elif (source_at - counter_at).total_seconds() > 240:
            flags.append("PORT_COUNTERS_STALE")
            incomplete = True
        if uptime is None:
            flags.append("SWITCH_UPTIME_UNAVAILABLE")
        booleans = {key: row.get(key) if type(row.get(key)) is bool else None for key in ("up", "enabled", "fullDuplex")}
        if booleans["up"] is None:
            flags.append("PORT_LINK_STATE_UNAVAILABLE")
        speed = numeric(row.get("linkSpeedMbps"), 1, 10000) if booleans["up"] is True else None
        observation_id = f"{switch_id}-port-{index}_{base['runId']}"
        record = {**base, "observationId": observation_id, "deviceId": switch_id, "portIdx": index,
                  "sourceSchema": "UNIFI_NETWORK_LEGACY_STAT_DEVICE_V1", "sourceObservedAt": source_at,
                  "counterUnit": "bytes", "packetCounterUnit": "packets", "counterObservedAt": counter_at,
                  "directionBasis": "switch-port", "switchUptimeSeconds": uptime,
                  **booleans, "linkSpeedMbps": speed, **counters, "qualityFlags": flags,
                  "sampleIntervalSeconds": policy.interval_seconds,
                  "expiresAt": base["observedAt"] + timedelta(days=policy.raw_retention_days)}
        result.append((f"{DOMAIN}/sites/{base['siteId']}/portObservations/{observation_id}", record))
    return result, "partial" if incomplete else "succeeded", "SWITCH_PORT_COUNTERS_UNAVAILABLE" if incomplete else None


def normalize_snapshot(snapshot, config, policy, *, run_id, source_version, now):
    """Build typed inventory, immutable observations, and a privacy-safe report."""
    if not isinstance(snapshot, dict) or snapshot.get("siteId") != config.source_site_id:
        raise CollectorError("SOURCE_SITE_MISMATCH")
    observed = timestamp(snapshot.get("observedAt"))
    if abs((now - observed).total_seconds()) > 240:
        raise CollectorError("SOURCE_TIME_OUT_OF_RANGE")
    devices = snapshot.get("devices")
    if not isinstance(devices, list) or len(devices) > MAX_DEVICES:
        raise CollectorError("INVALID_DEVICE_INVENTORY")
    device_ids = {reference(row.get("id")) for row in devices if isinstance(row, dict)}
    if len(device_ids) != len(devices):
        raise CollectorError("INVALID_DEVICE_INVENTORY")
    online_ids = {row["id"] for row in devices if row.get("state") == "ONLINE"}
    gateways = [row["id"] for row in devices if row.get("model") == "UXG Fiber"]
    settings = _verified_settings(snapshot.get("protectionSettings"), now, observed)
    site_path = f"{DOMAIN}/sites/{config.site_id}"
    base = {"projectId": "AIOS-NET-UNIFI", "domain": "aiosNet", "controllerId": config.controller_id,
            "siteId": config.site_id, "sourceSystem": "UNIFI_NETWORK", "sourceVersion": source_version,
            "sourceSchema": SOURCE_SCHEMA, "schemaVersion": 1, "collectorVersion": VERSION,
            "collectorSourceCommit": os.getenv("COLLECTOR_SOURCE_COMMIT"),
            "collectorId": config.collector_id, "runId": run_id, "observedAt": observed,
            "sourceObservedAt": None, "ingestedAt": now, "createdAt": now, "updatedAt": now}
    immutable, inventory = [], []
    unavailable = 0
    for row in devices:
        device_id = reference(row["id"])
        features = row.get("features") if isinstance(row.get("features"), list) else []
        kind = "access-point" if "accessPoint" in features else "switch" if "switching" in features else "gateway" if "gateway" in features else "other"
        state = row.get("state") if isinstance(row.get("state"), str) and row["state"] in STATES else "UNKNOWN"
        stats = row.get("statistics") if isinstance(row.get("statistics"), dict) else {}
        details = row.get("interfaces") if isinstance(row.get("interfaces"), dict) else {}
        flags = []
        if "statisticsError" in row or not stats:
            flags.append("STATISTICS_UNAVAILABLE")
            unavailable += 1
        if "detailsError" in row or not details:
            flags.append("DETAILS_UNAVAILABLE")
        if state == "UNKNOWN":
            flags.append("STATE_UNAVAILABLE")
        uplink = stats.get("uplink") if isinstance(stats.get("uplink"), dict) else {}
        observation_id = f"{device_id}_{run_id}"
        observation = {**base, "observationId": observation_id, "deviceId": device_id,
                       "apId": device_id if kind == "access-point" else None, "status": state,
                       "uptimeSeconds": numeric(stats.get("uptimeSec")),
                       "cpuUtilizationPct": numeric(stats.get("cpuUtilizationPct"), 0, 100),
                       "memoryUtilizationPct": numeric(stats.get("memoryUtilizationPct"), 0, 100),
                       "txThroughputBps": numeric(uplink.get("txRateBps")),
                       "rxThroughputBps": numeric(uplink.get("rxRateBps")),
                       "uplinkSpeedMbps": None, "uplinkStatus": None,
                       "qualityFlags": flags + ["UPLINK_INTERFACE_NOT_IDENTIFIED"],
                       "sampleIntervalSeconds": policy.interval_seconds,
                       "expiresAt": observed + timedelta(days=policy.raw_retention_days)}
        link = row.get("reportedUplink")
        if (state == "ONLINE" and isinstance(link, dict) and isinstance(link.get("deviceId"), str) and
                link["deviceId"] in online_ids and link["deviceId"] != device_id):
            normalized = {"deviceId": link["deviceId"]}
            try:
                port_time = timestamp(link.get("portObservedAt"))
                if timedelta(seconds=-5) <= observed - port_time <= timedelta(seconds=240):
                    for field in ("childPort", "parentPort"):
                        if type(link.get(field)) is int and 1 <= link[field] <= 256:
                            normalized[field] = link[field]
                            normalized["portObservedAt"] = port_time
            except CollectorError:
                pass
            observation["reportedUplink"] = normalized
        if gateways == [device_id] and state == "ONLINE" and settings:
            observation["protectionSettings"] = settings
        try:
            heartbeat = timestamp(stats.get("lastHeartbeatAt"))
            if heartbeat <= now + timedelta(seconds=5):
                observation["sourceObservedAt"] = heartbeat
        except CollectorError:
            pass
        immutable.append((f"{site_path}/observations/{observation_id}", observation))
        device = {**base, "deviceId": device_id, "sourceDeviceId": device_id,
                  "name": text(row.get("name")), "model": text(row.get("model")),
                  "firmwareVersion": text(row.get("firmwareVersion")), "deviceType": kind,
                  "status": state, "adopted": True, "lastSeenAt": observed,
                  "capabilities": [x for x in ("accessPoint", "switching", "gateway") if x in features]}
        inventory.append((f"{site_path}/devices/{device_id}", device))
        if kind != "access-point":
            continue
        radio_details, detail_flags = _radio_map(details.get("radios"))
        stats_interfaces = stats.get("interfaces") if isinstance(stats.get("interfaces"), dict) else {}
        radio_stats, stats_flags = _radio_map(stats_interfaces.get("radios"))
        radio_ids = []
        # Ambiguous same-band identities never get joined by list order.
        if "RADIO_IDENTITY_AMBIGUOUS" in detail_flags + stats_flags:
            observation["qualityFlags"].append("RADIO_IDENTITY_AMBIGUOUS")
            radio_details, radio_stats = {}, {}
        for frequency in sorted(set(radio_details) | set(radio_stats)):
            detail, metrics = radio_details.get(frequency, {}), radio_stats.get(frequency, {})
            radio_id = f"{device_id}-band-{str(frequency).replace('.', '_')}"
            radio_ids.append(radio_id)
            radio = {**base, "radioId": radio_id, "apId": device_id, "deviceId": device_id,
                     "band": frequency, "channel": numeric(detail.get("channel"), 1, 250),
                     "channelWidthMhz": numeric(detail.get("channelWidthMHz"), 1, 320),
                     "lastConfigObservedAt": observed}
            inventory.append((f"{site_path}/accessPoints/{device_id}/radios/{radio_id}", radio))
            radio_observation_id = f"{radio_id}_{run_id}"
            radio_observation = {**radio, "observationId": radio_observation_id,
                                 "retryRatePct": numeric(metrics.get("txRetriesPct"), 0, 100),
                                 "channelUtilizationPct": None, "interferenceUtilizationPct": None,
                                 "noiseFloorDbm": None, "clientCount": None,
                                 "metricSemantics": {"retryRatePct": "controller txRetriesPct", "interferenceUtilizationPct": "not available from this adapter"},
                                 "qualityFlags": detail_flags + stats_flags + ["UTILIZATION_NOT_AVAILABLE", "INTERFERENCE_NOT_AVAILABLE", "NOISE_NOT_AVAILABLE", "CLIENT_COUNT_NOT_COLLECTED"] + ([] if numeric(metrics.get("txRetriesPct"), 0, 100) is not None else ["RETRY_RATE_NOT_REPORTED"]),
                                 "sampleIntervalSeconds": policy.interval_seconds,
                                 "expiresAt": observed + timedelta(days=policy.raw_retention_days)}
            immutable.append((f"{site_path}/radioObservations/{radio_observation_id}", radio_observation))
        inventory.append((f"{site_path}/accessPoints/{device_id}", {**device, "apId": device_id, "radioIds": radio_ids}))
    port_records, port_state, port_failure = normalize_switch_ports(snapshot.get("switchPortCounters"), devices, base, policy, now)
    immutable.extend(port_records)
    partial = snapshot.get("partial") is not False or unavailable > 0
    device_observations = [data for _, data in immutable if "radioId" not in data and "portIdx" not in data]
    radio_observations = [data for _, data in immutable if "radioId" in data]
    cpu_values = [data["cpuUtilizationPct"] for data in device_observations if data.get("cpuUtilizationPct") is not None]
    retry_values = [data["retryRatePct"] for data in radio_observations if data.get("retryRatePct") is not None]
    counts = {"deviceCount": len(devices), "radioObservationCount": sum("radioId" in data for _, data in immutable),
              "connectedClientCount": numeric(snapshot.get("connectedClientCount"), 0, 10000),
              "statisticsUnavailableCount": unavailable,
              "onlineDeviceCount": sum(data["status"] == "ONLINE" for data in device_observations),
              "offlineDeviceCount": sum(data["status"] == "OFFLINE" for data in device_observations),
              "unknownDeviceCount": sum(data["status"] not in ("ONLINE", "OFFLINE") for data in device_observations),
              "maxCpuUtilizationPct": max(cpu_values) if cpu_values else None,
              "missingCpuCount": len(device_observations) - len(cpu_values),
              "maxRadioRetryRatePct": max(retry_values) if retry_values else None,
              "missingRadioRetryRateCount": len(radio_observations) - len(retry_values),
              "portObservationCount": len(port_records), "portCountersState": port_state,
              "portCountersFailureCode": port_failure}
    report = {**base, "reportId": f"{config.collector_id}-latest", "partial": partial, **counts,
              "coverage": "controller-reported adopted infrastructure and aggregate connected-client count",
              "intrusionMonitoring": "not provided by this collector"}
    if any("protectionSettings" in data for data in device_observations):
        report["intrusionMonitoring"] = "site configuration only; intrusion events not collected"
    inventory.extend([(f"{site_path}", {**base, "siteId": config.site_id, "sourceSiteId": config.source_site_id,
                                        "status": "partial" if partial else "observed", "lastInventorySyncAt": observed}),
                      (f"{DOMAIN}/reports/{config.collector_id}-latest", report)])
    return {"immutable": immutable, "inventory": inventory, "partial": partial, "counts": counts, "observedAt": observed}


DEVICE_METRICS = ("cpuUtilizationPct", "memoryUtilizationPct", "txThroughputBps", "rxThroughputBps")
RADIO_METRICS = ("retryRatePct",)


def aggregate_updates(bundle, policy):
    """One contribution per immutable observation; counted only on atomic commit."""
    updates = []
    for _, observation in bundle["immutable"]:
        if "portIdx" in observation:
            # Never average cumulative counters or multiply device aggregates
            # by the number of switch ports. Rates require two valid samples.
            continue
        radio = "radioId" in observation
        identity = observation["radioId"] if radio else observation["deviceId"]
        prefix = "radio" if radio else "device"
        for period, collection, months in (("hour", "hourlyAggregates", policy.hourly_retention_months),
                                           ("day", "dailyAggregates", policy.daily_retention_months)):
            observed = observation["observedAt"]
            start = observed.replace(minute=0, second=0, microsecond=0, **({"hour": 0} if period == "day" else {}))
            span = 86400 if period == "day" else 3600
            record = {key: observation[key] for key in ("projectId", "domain", "siteId", "controllerId", "sourceSystem", "schemaVersion", "collectorVersion", "deviceId")}
            record.update({"aggregateId": f"{prefix}_{identity}_{start.strftime('%Y%m%dT%H')}", "bucketStart": start,
                           "bucketEnd": start + timedelta(seconds=span), "period": period,
                           "expectedSampleCountWhenClosed": span // policy.interval_seconds,
                           "expiresAt": add_months(start, months), "updatedAt": observation["ingestedAt"],
                           "values": {key: observation.get(key) for key in (RADIO_METRICS if radio else DEVICE_METRICS)},
                           "observedState": observation.get("status"), "radioId": observation.get("radioId")})
            path = f"{DOMAIN}/sites/{observation['siteId']}/{collection}/{record['aggregateId']}"
            updates.append((path, record))
    return updates


def merge_aggregate(existing, contribution):
    result = {key: value for key, value in contribution.items() if key not in ("values", "observedState")}
    result["sampleCount"] = (existing or {}).get("sampleCount", 0) + 1
    result["metrics"] = {}
    for key, value in contribution["values"].items():
        previous = (existing or {}).get("metrics", {}).get(key)
        if value is None:
            result["metrics"][key] = previous or {"count": 0, "minimum": None, "maximum": None, "sum": 0, "average": None}
            continue
        count = (previous or {}).get("count", 0) + 1
        total = (previous or {}).get("sum", 0) + value
        result["metrics"][key] = {"count": count, "minimum": min(previous["minimum"], value) if previous and previous["count"] else value,
                                  "maximum": max(previous["maximum"], value) if previous and previous["count"] else value,
                                  "sum": total, "average": total / count}
    states = dict((existing or {}).get("stateSampleCounts", {}))
    if contribution["observedState"]:
        state = contribution["observedState"]
        states[state] = states.get(state, 0) + 1
    result["stateSampleCounts"] = states
    result["availabilitySemantics"] = "sampled controller state; not a measured uptime SLA"
    return result


class FirestoreStore:
    """Durable lease, idempotency, and aggregate updates in Firestore transactions."""
    def __init__(self, client, config, transactional, clock=utcnow):
        self.client, self.config, self.transactional = client, config, transactional
        self.clock = clock
        self.health_path = f"{DOMAIN}/collectorHealth/{config.collector_id}"

    def policy(self):
        return Policy.from_record(self.client.document(f"{DOMAIN}/collectionPolicies/{self.config.collector_id}").get().to_dict())

    def _transaction(self, operation):
        return self.transactional(operation)(self.client.transaction(max_attempts=3))

    def initialize_policy(self, value):
        """Explicit release initialization; never overwrite an existing policy."""
        Policy.from_record(value)
        allowed = {"enabled", "intervalSeconds", "rawRetentionDays", "hourlyRetentionMonths", "dailyRetentionMonths", "runRetentionDays"}
        if set(value) != allowed:
            raise CollectorError("INVALID_INITIAL_COLLECTION_POLICY")
        reference = self.client.document(f"{DOMAIN}/collectionPolicies/{self.config.collector_id}")
        def operation(tx):
            if reference.get(transaction=tx).to_dict() is not None:
                return False
            tx.create(reference, {**value, "policyId": self.config.collector_id, "schemaVersion": 1,
                                  "sourcePolicy": "ADR-AIOS-NET-UNIFI-20260714-0004", "createdAt": self.clock()})
            return True
        created = self._transaction(operation)
        self.policy()  # Independent readback, including an existing disabled policy.
        return created

    def acquire(self, run_id, attempt_id, now, policy, *, scheduled_at=None):
        run_ref = self.client.document(f"{DOMAIN}/collectionRuns/{run_id}")
        health_ref = self.client.document(self.health_path)
        def operation(tx):
            current_time = max(now, self.clock())
            run = run_ref.get(transaction=tx).to_dict() or {}
            health = health_ref.get(transaction=tx).to_dict() or {}
            if run.get("status") in ("succeeded", "partial", "failed"):
                return {"state": "replayed", "run": run}
            if health.get("leaseExpiresAt") and timestamp(health["leaseExpiresAt"]) > current_time:
                return {"state": "busy"}
            lease = current_time + timedelta(seconds=240)
            tx.set(run_ref, {"runId": run_id, "collectorId": self.config.collector_id, "attemptId": attempt_id,
                             "startedAt": current_time, "status": "running", "leaseExpiresAt": lease,
                             "requestedEndpointGroups": ["inventory", "device-statistics", "radio-statistics", "aggregate-client-count", "core-switch-port-counters"],
                             "expiresAt": current_time + timedelta(days=policy.run_retention_days)})
            tx.set(health_ref, {"collectorId": self.config.collector_id, "status": "collecting", "version": VERSION,
                                "sourceCommit": os.getenv("COLLECTOR_SOURCE_COMMIT"), "intervalSeconds": policy.interval_seconds,
                                "lastHeartbeatAt": current_time, "attemptId": attempt_id, "runId": run_id, "leaseExpiresAt": lease}, merge=True)
            return {"state": "acquired"}
        return self._transaction(operation)

    def finish(self, run_id, attempt_id, now, policy, bundle=None, failure=None):
        run_ref = self.client.document(f"{DOMAIN}/collectionRuns/{run_id}")
        health_ref = self.client.document(self.health_path)
        contributions = aggregate_updates(bundle, policy) if bundle else []
        def operation(tx):
            current_time = max(now, self.clock())
            run = run_ref.get(transaction=tx).to_dict() or {}
            health = health_ref.get(transaction=tx).to_dict() or {}
            if run.get("status") in ("succeeded", "partial", "failed"):
                return {"state": "replayed", "run": run}
            if run.get("attemptId") != attempt_id or health.get("attemptId") != attempt_id or timestamp(health.get("leaseExpiresAt")) <= current_time:
                raise CollectorError("COLLECTION_LEASE_LOST")
            inventory_previous = {path: self.client.document(path).get(transaction=tx).to_dict() for path, _ in (bundle or {}).get("inventory", [])}
            aggregate_previous = {path: self.client.document(path).get(transaction=tx).to_dict() for path, _ in contributions}
            count = 0
            if bundle:
                for path, data in bundle["immutable"]:
                    tx.create(self.client.document(path), data)
                    count += 1
                for path, data in bundle["inventory"]:
                    previous = inventory_previous[path]
                    if not previous or timestamp(previous.get("observedAt")) <= data["observedAt"]:
                        tx.set(self.client.document(path), data)
                        count += 1
                for path, contribution in contributions:
                    tx.set(self.client.document(path), merge_aggregate(aggregate_previous[path], contribution))
                    count += 1
            status = "failed" if failure else "partial" if bundle["partial"] else "succeeded"
            completion = {"status": status, "completedAt": current_time, "observedAt": bundle.get("observedAt") if bundle else None, "documentsWritten": count,
                          "errors": [failure] if failure else [], "counts": bundle["counts"] if bundle else {},
                          "observationProofs": [{"path": path, "sha256": record_digest(data)} for path, data in (bundle or {}).get("immutable", [])]}
            tx.set(run_ref, {**completion, "leaseExpiresAt": current_time}, merge=True)
            tx.set(health_ref, {"status": status, "lastHeartbeatAt": current_time, "leaseExpiresAt": current_time,
                                "lastSuccessfulRunAt": current_time if not failure else health.get("lastSuccessfulRunAt"),
                                "lastSuccessfulRunId": run_id if not failure else health.get("lastSuccessfulRunId"),
                                "consecutiveFailures": health.get("consecutiveFailures", 0) + 1 if failure else 0,
                                "lastErrorCode": failure}, merge=True)
            return {"state": status, "run": {**run, **completion}}
        return self._transaction(operation)

    def verify_completion(self, run_id):
        """Read the canonical run and each immutable observation after commit."""
        run = self.client.document(f"{DOMAIN}/collectionRuns/{run_id}").get().to_dict()
        if not run or run.get("status") not in ("succeeded", "partial", "failed"):
            raise CollectorError("PERSISTENCE_NOT_VERIFIED")
        proofs = run.get("observationProofs")
        if not isinstance(proofs, list) or len(proofs) > MAX_DEVICES * (MAX_RADIOS_PER_DEVICE + 1) + MAX_SWITCH_PORTS:
            raise CollectorError("PERSISTENCE_NOT_VERIFIED")
        site = f"{DOMAIN}/sites/{self.config.site_id}"
        for proof in proofs:
            if (not isinstance(proof, dict) or not isinstance(proof.get("path"), str) or
                    proof["path"].rsplit("/", 1)[0] not in (f"{site}/observations", f"{site}/radioObservations", f"{site}/portObservations")):
                raise CollectorError("PERSISTENCE_NOT_VERIFIED")
            value = self.client.document(proof["path"]).get().to_dict()
            if value is None or record_digest(value) != proof.get("sha256"):
                raise CollectorError("PERSISTENCE_NOT_VERIFIED")
        return {"verified": True, "observationsVerified": len(proofs), "status": run["status"]}

    def cleanup_expired(self, now):
        """Bounded lifecycle cleanup in this governed site and run collection only."""
        site = f"{DOMAIN}/sites/{self.config.site_id}"
        paths = [f"{site}/{name}" for name in ("observations", "radioObservations", "portObservations", "hourlyAggregates", "dailyAggregates")]
        paths.append(f"{DOMAIN}/collectionRuns")
        removed = 0
        for collection_path in paths:
            batch = self.client.batch()
            count = 0
            for document in self.client.collection(collection_path).where("expiresAt", "<=", now).limit(EXPIRY_BATCH_LIMIT).stream():
                data = document.to_dict() or {}
                if (document.reference.path.rsplit("/", 1)[0] != collection_path or
                        timestamp(data.get("expiresAt")) > now or
                        (data.get("status") == "running" and timestamp(data.get("leaseExpiresAt", data["expiresAt"])) > now)):
                    continue
                batch.delete(document.reference)
                count += 1
            if count:
                batch.commit()
                removed += count
        return removed


def collect_once(config, store, client, *, scheduled_at=None, clock=utcnow):
    policy = store.policy()
    now = clock()
    scheduled = timestamp(scheduled_at) if scheduled_at else now
    if abs((now - scheduled).total_seconds()) > policy.interval_seconds * 2:
        raise CollectorError("SCHEDULE_TIME_OUT_OF_RANGE")
    slot = int(scheduled.timestamp()) // policy.interval_seconds
    identity = f"{config.collector_id}:{config.controller_id}:{config.site_id}:{slot}"
    run_id = "UNIFI-" + hashlib.sha256(identity.encode()).hexdigest()[:32]
    attempt_id = str(uuid.uuid4())
    lease = store.acquire(run_id, attempt_id, now, policy, scheduled_at=scheduled)
    if lease["state"] != "acquired":
        result = {"runId": run_id, "status": lease["state"], "outcome": lease.get("run", {}).get("status"),
                  "counts": lease.get("run", {}).get("counts", {})}
        if lease["state"] == "replayed":
            result["persistence"] = store.verify_completion(run_id)
        return result
    try:
        bound_default_site = False
        if config.source_site_id is None:
            matches = [row for row in client.pages("/sites") if isinstance(row, dict) and isinstance(row.get("id"), str)
                       and hashlib.sha256(row["id"].encode()).hexdigest() == config.source_site_sha256]
            if len(matches) != 1:
                raise CollectorError("CONFIGURED_SOURCE_SITE_NOT_FOUND")
            config = replace(config, source_site_id=reference(matches[0]["id"]))
            bound_default_site = matches[0].get("internalReference") == "default"
        source_version = None
        try:
            info = client.get("/info")
            source_version = text(info.get("applicationVersion"), 64) if isinstance(info, dict) else None
        except (HTTPError, URLError, TimeoutError, ValueError):
            pass
        snapshot = client.snapshot(config.source_site_id, include_clients=False, inventory_only=False, include_switch_ports=True)
        if bound_default_site and snapshot.get("siteId") == config.source_site_id:
            snapshot["protectionSettings"] = client.gateway_settings()
        intrusion_enabled = (isinstance(client, ConfiguredUniFi) and client.base is None
                             and bound_default_site and snapshot.get("siteId") == config.source_site_id
                             and os.environ.get("JAVC_INTRUSION_NOTICES") == "enabled")
        page = None
        if intrusion_enabled:
            from intrusion_projection import verified_intrusions
            try:
                page = verified_intrusions(client._client().base, client.key)
            except (OSError, ValueError, TimeoutError, KeyError, TypeError, OverflowError):
                # A failed source is never reported as a clean page.
                page = {"unavailable": True}
        bundle = normalize_snapshot(snapshot, config, policy, run_id=run_id, source_version=source_version, now=clock())
        if intrusion_enabled:
            bundle["intrusionPage"] = page
    except (HTTPError, URLError, TimeoutError, ValueError, CollectorError):
        result = store.finish(run_id, attempt_id, clock(), policy, failure="CONTROLLER_COLLECTION_FAILED")
    else:
        # A lost owner acknowledgement is not followed by another collection.
        # The next invocation resolves this same run from durable state first.
        result = store.finish(run_id, attempt_id, clock(), policy, bundle=bundle)
    summary = {"runId": run_id, "status": result["state"], "counts": result.get("run", {}).get("counts", {}),
               "persistence": store.verify_completion(run_id)}
    try:
        summary["expiredDocumentsRemoved"] = store.cleanup_expired(clock())
    except Exception:
        # Failure to remove an old record does not undo a confirmed new sample.
        summary["retentionCleanup"] = "unavailable"
    return summary


def runtime_error_code(stage, error):
    """Project at most five linked exception classes, never their messages.

    Firestore 2.34.1 may raise a rollback ValueError before a transaction has
    begun. Its original failure remains in __context__; retain that cause's
    classification without changing the SDK transaction or retry semantics.
    """
    kinds = {"TypeError": "TYPE_ERROR", "ValueError": "VALUE_ERROR", "AttributeError": "ATTRIBUTE_ERROR",
             "KeyError": "KEY_ERROR", "NameError": "NAME_ERROR", "ImportError": "IMPORT_ERROR",
             "ModuleNotFoundError": "MODULE_NOT_FOUND", "DefaultCredentialsError": "DEFAULT_CREDENTIALS",
             "InvalidArgument": "INVALID_ARGUMENT", "FailedPrecondition": "FAILED_PRECONDITION",
             "NotFound": "NOT_FOUND", "AlreadyExists": "ALREADY_EXISTS", "DeadlineExceeded": "DEADLINE_EXCEEDED",
             "ResourceExhausted": "RESOURCE_EXHAUSTED", "Aborted": "ABORTED", "Conflict": "CONFLICT",
             "RetryError": "RETRY_ERROR", "RuntimeError": "RUNTIME_ERROR", "TimeoutError": "TIMEOUT_ERROR",
             "OSError": "OS_ERROR", "FileNotFoundError": "FILE_NOT_FOUND", "PermissionError": "FILE_ACCESS_DENIED"}
    prefix = "COLLECTOR_" + stage + "_"
    seen = set()
    for _ in range(5):
        if id(error) in seen:
            return prefix + "EXCEPTION_CHAIN_CYCLE"
        seen.add(id(error))
        name = type(error).__name__
        if name in {"PermissionDenied", "Unauthenticated"}:
            return "FIRESTORE_ACCESS_DENIED"
        nested = error.__cause__ if error.__cause__ is not None else error.__context__
        if nested is None:
            return prefix + kinds.get(name, "UNCLASSIFIED")
        error = nested
    return prefix + "EXCEPTION_CHAIN_LIMIT"


def run_configured(scheduled_at=None):
    # Unexpected failures used to lose their stage and class entirely. Keep only
    # fixed codes, never exception messages, tokens, URLs or controller bodies.
    stage = "CONFIGURATION"
    try:
        config = Config.from_environment()
        if os.environ.get("GOOGLE_CLOUD_PROJECT", "aios-320e3") != "aios-320e3":
            raise CollectorError("UNEXPECTED_CLOUD_PROJECT")
        stage = "PROTECTED_CONFIGURATION"
        client = ConfiguredUniFi()
        stage = "SERVICE_BUS_CLIENT"
        store = create_service_bus_store(config)
        stage = "POLICY_INITIALIZATION"
        if os.getenv("UNIFI_INITIALIZE_POLICY") == "accepted-20260714":
            store.initialize_policy(json.loads(Path(__file__).with_name("collection-policy.json").read_text()))
        stage = "COLLECTION"
        return collect_once(config, store, client, scheduled_at=scheduled_at)
    except TelemetryServiceError as error:
        raise CollectorError(str(error)) from None
    except CollectorError:
        raise
    except Exception as error:
        raise CollectorError(runtime_error_code(stage, error)) from None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--scheduled-at", help="Original UTC schedule time; retries reuse the same time")
    args = parser.parse_args()
    try:
        result = run_configured(args.scheduled_at)
        print(json.dumps(result))
        return 1 if result["status"] == "failed" or result["status"] == "replayed" and result.get("outcome") == "failed" else 0
    except CollectorError as error:
        print(json.dumps({"status": "unavailable", "errorCode": str(error)}))
    except Exception:
        print(json.dumps({"status": "unknown", "errorCode": "COLLECTION_RESULT_NOT_CONFIRMED"}))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())


