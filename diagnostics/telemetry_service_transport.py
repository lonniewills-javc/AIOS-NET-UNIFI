"""Authenticated, fixed-route transport to the existing AIOS Service Bus owner."""
from __future__ import annotations

import json
import re
import uuid
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, build_opener, HTTPRedirectHandler, ProxyHandler

from telemetry_service_store import ServiceBusStore, TelemetryServiceError, wire_value

OWNER_ORIGIN = "https://aios-command-service-staging-lzuhjn5p3q-uw.a.run.app"
OWNER_ENDPOINT = OWNER_ORIGIN + "/v1/object-commands"
MAX_RESPONSE_BYTES = 256 * 1024
TOKEN = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\Z")
SAFE_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,79}\Z")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def metadata_id_token():
    """Use only this Cloud Run instance's existing identity, never impersonation."""
    query = urlencode({"audience": OWNER_ORIGIN, "format": "full"})
    request = Request("http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?" + query,
                      headers={"Metadata-Flavor": "Google"}, method="GET")
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=5) as response:
            data = response.read(32769)
            if response.headers.get("Metadata-Flavor") != "Google":
                raise TelemetryServiceError("TELEMETRY_SERVICE_IDENTITY_UNVERIFIED")
    except (HTTPError, URLError, TimeoutError):
        raise TelemetryServiceError("TELEMETRY_SERVICE_IDENTITY_UNAVAILABLE") from None
    try:
        token = data.decode("ascii")
    except UnicodeError:
        raise TelemetryServiceError("TELEMETRY_SERVICE_IDENTITY_UNVERIFIED") from None
    if len(data) > 32768 or TOKEN.fullmatch(token) is None:
        raise TelemetryServiceError("TELEMETRY_SERVICE_IDENTITY_UNVERIFIED")
    return token


class ObjectCommandTransport:
    """The owner verifies service identity, operation scope and durable evidence.

    A denied or ambiguous call is returned as such. There is no datastore,
    alternate identity, human-header, redirect, or automatic retry fallback.
    """
    def __init__(self, token_provider=metadata_id_token, opener=None):
        self.token_provider = token_provider
        self.opener = opener if opener is not None else build_opener(NoRedirect())
        self._token = None

    def __call__(self, record):
        if self._token is None:
            self._token = self.token_provider()
        if not isinstance(self._token, str) or len(self._token) > 32768 or TOKEN.fullmatch(self._token) is None:
            raise TelemetryServiceError("TELEMETRY_SERVICE_IDENTITY_UNVERIFIED")
        command = {"action": "EXECUTE", "objectType": "NetworkTelemetry", "record": record,
                   "correlationId": "UNIFI-OWNER-" + str(uuid.uuid4()),
                   "reason": "Persist or verify the authorized passive JAVC network telemetry through its governed owner."}
        body = json.dumps(wire_value(command), separators=(",", ":"), allow_nan=False).encode()
        request = Request(OWNER_ENDPOINT, data=body, method="POST", headers={
            "Authorization": "Bearer " + self._token, "x-aios-runtime-token": self._token,
            "Content-Type": "application/json", "Accept": "application/json"})
        try:
            with self.opener.open(request, timeout=20) as response:
                raw, status = response.read(MAX_RESPONSE_BYTES + 1), response.status
        except HTTPError as error:
            status = error.code
            raw = error.read(MAX_RESPONSE_BYTES + 1)
        except (URLError, TimeoutError):
            raise TelemetryServiceError("TELEMETRY_SERVICE_OUTCOME_UNKNOWN") from None
        if len(raw) > MAX_RESPONSE_BYTES:
            raise TelemetryServiceError("TELEMETRY_SERVICE_RESPONSE_TOO_LARGE")
        try:
            payload = json.loads(raw)
        except (ValueError, UnicodeError):
            payload = None
        if status in (401, 403):
            raise TelemetryServiceError("TELEMETRY_SERVICE_ACCESS_DENIED")
        if status not in (200, 201):
            code = payload.get("errorCode") if isinstance(payload, dict) else None
            if isinstance(code, str) and SAFE_CODE.fullmatch(code) and status in (400, 409, 422):
                raise TelemetryServiceError(code)
            raise TelemetryServiceError("TELEMETRY_SERVICE_OUTCOME_UNKNOWN" if status >= 500 else "TELEMETRY_SERVICE_REQUEST_REJECTED")
        if (not isinstance(payload, dict) or payload.get("ok") is not True or payload.get("verified") is not True or
                not isinstance(payload.get("result"), dict) or
                not isinstance(payload.get("actionResultId"), str) or
                re.fullmatch(r"RESULT-AR-AIOS-[A-Fa-f0-9-]{1,80}", payload["actionResultId"]) is None):
            raise TelemetryServiceError("TELEMETRY_SERVICE_RESULT_NOT_VERIFIED")
        return payload["result"]


def create_service_bus_store(config):
    return ServiceBusStore(config, ObjectCommandTransport())
