"""Project the same signed-site intrusion page as the JAVC dashboard. No raw labels or endpoints leave this process."""

import hashlib
import json
import re
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import quote

CLOUD = "https://api.ui.com/v1/"
CONSOLE_SHA256 = "7bb5151122b4c8f01d18af09439e2802daf4d16722cc067596b438c3df2befca"
SITE_SHA256 = "6aa98197a4a05751fe0b0981cc721df06711b8d22e49ce057819ba2e55a3a86d"
WINDOW_MS = 86_400_000
PAGE_SIZE = 25
MAX_BYTES = 2_000_000
ACTIONS = {
    "alert": "detected", "detected": "detected", "notify": "detected",
    "blocked": "blocked", "block": "blocked", "dropped": "blocked",
    "drop": "blocked", "rejected": "blocked", "reject": "blocked",
    "allowed": "allowed", "allow": "allowed",
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def require(condition):
    if not condition:
        raise ValueError("Unverified intrusion source")


def sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def pinned(rows, digest):
    require(isinstance(rows, list))
    matches = [row for row in rows if isinstance(row, dict)
               and isinstance(row.get("id"), str) and sha256(row["id"]) == digest]
    require(len(matches) == 1)
    return matches[0]


def utc(ms):
    stamp = datetime.fromtimestamp(ms / 1000, tz=timezone.utc)
    return stamp.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def project_row(row, start, end):
    require(isinstance(row, dict))
    stamp = row.get("time")
    require(type(stamp) is int and start <= stamp <= end)
    identifier = row.get("id")
    require(isinstance(identifier, str) and 1 <= len(identifier) <= 256
            or type(identifier) is int and 0 <= identifier < 2**128)
    # A generic firewall flow, deny or risk score alone cannot establish IDS.
    ips = row.get("ips")
    require(isinstance(ips, dict))
    number = ips.get("signature_id")
    has_number = (type(number) is int and 0 < number < 10**12
                  or isinstance(number, str) and re.fullmatch(r"[1-9][0-9]{0,11}", number))
    name = ips.get("signature_name") or ips.get("signature")
    # Some 10.x controllers provide just a signature ID and a free-form description.
    # The description can corroborate the record but does not enter the display.
    evidence = name or ips.get("advanced_information")
    require(has_number or isinstance(evidence, str) and bool(evidence.strip()))
    risk = str(row.get("risk", "")).lower()
    return {
        "eventId": sha256(f"{SITE_SHA256}:{identifier}:{stamp}"),
        "occurredAt": utc(stamp),
        "severity": risk if risk in ("critical", "high", "medium", "low") else "unknown",
        "action": ACTIONS.get(str(row.get("action", "")).lower(), "unknown"),
    }


def project_page(page, end):
    require(isinstance(page, dict))
    require(not page.get("error") and not page.get("errors"))
    require("meta" not in page or page["meta"].get("rc") == "ok")
    rows = page.get("data")
    require(isinstance(rows, list) and len(rows) <= PAGE_SIZE)
    total = page.get("total_element_count")
    pages = page.get("total_page_count")
    require(type(page.get("page_number")) is int and page["page_number"] == 0)
    require(type(total) is int and total >= 0 and type(pages) is int)
    require(pages == (total + PAGE_SIZE - 1) // PAGE_SIZE and len(rows) == min(total, PAGE_SIZE))
    require(page.get("has_next") is (total > PAGE_SIZE) and type(page.get("or_more")) is bool)
    require(not page["or_more"] or len(rows) == PAGE_SIZE)
    events = [project_row(row, end - WINDOW_MS, end) for row in rows]
    require(len({e["eventId"] for e in events}) == len(events))
    if page["has_next"] or page["or_more"]:
        require(all(a["time"] >= b["time"] for a, b in zip(rows, rows[1:])))
    events.sort(key=lambda event: event["occurredAt"], reverse=True)
    return {
        "schemaVersion": 1, "observedAt": utc(end), "windowStart": utc(end - WINDOW_MS),
        "truncated": page["has_next"] or page["or_more"], "events": events,
    }


def collect(configured_base, request):
    console = pinned(request(CLOUD + "hosts")["data"], CONSOLE_SHA256)
    network = CLOUD + "connector/consoles/" + quote(console["id"], safe="") + "/proxy/network"
    integration = network + "/integration/v1"
    require(configured_base == integration)
    site = pinned(request(integration + "/sites")["data"], SITE_SHA256)
    require(site.get("internalReference") == "default")
    end = time.time_ns() // 1_000_000
    query = {
        "timestampFrom": end - WINDOW_MS, "timestampTo": end, "pageNumber": 0,
        "pageSize": PAGE_SIZE, "skip_count": False, "policy_type": ["INTRUSION_PREVENTION"],
    }
    page = request(network + "/v2/api/site/default/traffic-flows", query)
    return project_page(page, end)


def verified_intrusions(configured_base, api_key):
    require(api_key and configured_base.startswith(CLOUD + "connector/consoles/"))
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()))

    def fetch(url, query=None):
        require(url.startswith(CLOUD))
        req = urllib.request.Request(url, data=json.dumps(query).encode() if query else None,
            headers={"Accept": "application/json", "X-API-Key": api_key, "Content-Type": "application/json"})
        with opener.open(req, timeout=6) as response:
            require(response.status == 200)
            raw = response.read(MAX_BYTES + 1)
        require(len(raw) <= MAX_BYTES)
        result = json.loads(raw)
        require(isinstance(result, dict) and not result.get("error") and not result.get("errors"))
        require("meta" not in result or result["meta"].get("rc") == "ok")
        return result

    return collect(configured_base, fetch)
