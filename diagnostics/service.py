"""Private Cloud Run service. Cloud Run IAM provides ingress authentication."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from cloud_probe import probe
from telemetry_runner import run_bounded, _safe_result


def collection_event(result):
    """Bounded commit evidence for release acceptance and operational logs."""
    event = {"event": "unifi_collection_completed", **_safe_result(result)}
    source_commit = os.getenv("COLLECTOR_SOURCE_COMMIT", "")
    if re.fullmatch(r"[a-f0-9]{40}", source_commit):
        event["sourceCommit"] = source_commit
    return event


def collection_request(body, schedule_header=None, runner=run_bounded):
    if not isinstance(body, dict) or set(body) - {"scheduledAt"}:
        return 400, {"errorCode": "INVALID_COLLECTION_REQUEST"}
    scheduled_at = body.get("scheduledAt", schedule_header)
    if schedule_header is not None and "scheduledAt" in body and body["scheduledAt"] != schedule_header:
        return 400, {"errorCode": "INCONSISTENT_SCHEDULE_TIME"}
    try:
        result = runner(scheduled_at)
    except (ValueError, TypeError):
        return 400, {"errorCode": "INVALID_SCHEDULE_TIME"}
    except Exception:
        return 503, {"status": "unknown", "errorCode": "COLLECTION_RESULT_NOT_CONFIRMED"}
    succeeded = result["status"] in {"succeeded", "partial"} or result["status"] == "replayed" and result.get("outcome") in {"succeeded", "partial"}
    status = 200 if succeeded else 202 if result["status"] == "busy" else 503
    return status, result


class Handler(BaseHTTPRequestHandler):
    def respond(self, status, data):
        body = json.dumps(data, allow_nan=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/healthz":
            status, data = 200, {"status": "ok", "sourceCommit": os.getenv("COLLECTOR_SOURCE_COMMIT")}
        elif self.path == "/v1/connectivity":
            try:
                status, data = 200, probe()
            except Exception:
                status, data = 502, {"authenticated": False, "error": "UniFi cloud probe failed"}
        else:
            status, data = 404, {"error": "Not found"}
        self.respond(status, data)

    def do_POST(self):
        if self.path != "/v1/collect":
            return self.respond(404, {"error": "Not found"})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if size < 0 or size > 1024 or self.headers.get("Content-Type", "application/json").split(";")[0].strip() != "application/json":
                raise ValueError("Invalid request")
            body = json.loads(self.rfile.read(size)) if size else {}
        except (ValueError, TypeError):
            return self.respond(400, {"errorCode": "INVALID_COLLECTION_REQUEST"})
        status, result = collection_request(body, self.headers.get("X-CloudScheduler-ScheduleTime"))
        if "status" in result:
            print(json.dumps(collection_event(result), allow_nan=False), flush=True)
        self.respond(status, result)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler).serve_forever()
