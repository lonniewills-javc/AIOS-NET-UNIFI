"""Create local test plans or reconcile operator-supplied evidence. No network I/O.

    python3 independent_validation.py plan ips --delivery > plan.json
    python3 independent_validation.py check plan.json receipts.json

The roles are declarations. Collect and authenticate their records independently.
A pass describes consistency of that evidence for one event only.
"""
import argparse
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID, uuid4

EXPECTED = {"firewall": "firewall_denied", "ids": "ids_detected", "ips": "ips_blocked"}
RESULTS = {
    "sender": {"sent", "error"},
    "gateway": {*EXPECTED.values(), "allowed", "unknown"},
    "endpoint": {"received", "absent_confirmed", "timeout", "unknown"},
    "notification": {"delivered", "failed", "unknown"},
}
STAMP = "%Y-%m-%dT%H:%M:%SZ"


def require(ok):
    if not ok:
        raise ValueError("Invalid plan or evidence")


def timestamp(value):
    require(isinstance(value, str) and len(value) == 20)
    parsed = datetime.strptime(value, STAMP).replace(tzinfo=timezone.utc)
    require(parsed.strftime(STAMP) == value)
    return parsed


def make_plan(control, seconds, delivery, now):
    require(isinstance(control, str) and control in EXPECTED and type(delivery) is bool)
    require(type(seconds) is int and 1 <= seconds <= 900)
    now = now.astimezone(timezone.utc)
    return {"run": str(uuid4()), "control": control, "delivery": delivery,
            "start": now.strftime(STAMP), "end": (now + timedelta(seconds=seconds)).strftime(STAMP)}


def evaluate(plan, receipts, now):
    """Match one event. Missing observations never establish a successful test."""
    require(type(plan) is dict and set(plan) == {"run", "control", "delivery", "start", "end"})
    require(type(plan["run"]) is str and str(UUID(plan["run"], version=4)) == plan["run"])
    control, delivery = plan["control"], plan["delivery"]
    require(isinstance(control, str) and control in EXPECTED and type(delivery) is bool)
    start, end = timestamp(plan["start"]), timestamp(plan["end"])
    require(0 < (end - start).total_seconds() <= 900)
    require(type(receipts) is list and len(receipts) <= 4)
    roles, times, events = {}, {}, set()
    simulated = False
    for row in receipts:
        require(type(row) is dict)
        fields = {"run", "event", "role", "at", "result", "simulated"}
        if row.get("result") == "absent_confirmed":
            # A timeout or an empty log never establishes complete coverage.
            fields.add("covered_from")
            require(row.get("covered_from") == plan["start"] and row.get("at") == plan["end"])
        require(set(row) == fields and row["run"] == plan["run"])
        role, result = row["role"], row["result"]
        require(isinstance(role, str) and role in RESULTS and role not in roles)
        require(isinstance(result, str) and result in RESULTS[role])
        require(type(row["simulated"]) is bool and (delivery or role != "notification"))
        require(isinstance(row["event"], str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", row["event"]))
        events.add(row["event"])
        require(len(events) == 1)
        times[role] = timestamp(row["at"])
        require(start <= times[role] <= end and times[role] <= now)
        roles[role] = result
        simulated |= row["simulated"]
    if "sender" in times:
        require(times["sender"] == min(times.values()))
    if "notification" in times and "gateway" in times:
        require(times["notification"] >= times["gateway"])

    primary = "inconclusive"
    alert = "inconclusive" if delivery else "not_requested"
    gateway, endpoint = roles.get("gateway"), roles.get("endpoint")
    if simulated:
        primary = "simulated"
        if delivery:
            alert = "simulated"
    elif roles.get("sender") == "sent":
        expected_endpoint = "received" if control == "ids" else "absent_confirmed"
        if gateway == EXPECTED[control]:
            if endpoint in {"received", "absent_confirmed"}:
                primary = "pass" if endpoint == expected_endpoint else "fail"
            if delivery:
                alert = {"delivered": "pass", "failed": "fail"}.get(roles.get("notification"), "inconclusive")
        elif control != "ids" and endpoint == "received":
            primary = "fail"
    return {"run": plan["run"], "control": control, "control_result": primary,
            "delivery_result": alert, "passed": primary == "pass" and alert in {"pass", "not_requested"}}


def unique_object(pairs):
    require(len(dict(pairs)) == len(pairs))
    return dict(pairs)


def read_json(path):
    with Path(path).open("rb") as source:
        raw = source.read(16385)
    require(len(raw) <= 16384)
    return json.loads(raw, object_pairs_hook=unique_object)


def main():
    parser = argparse.ArgumentParser(description="Offline reconciliation of one approved benign test event")
    actions = parser.add_subparsers(dest="action", required=True)
    plan = actions.add_parser("plan")
    plan.add_argument("control", choices=EXPECTED)
    plan.add_argument("--seconds", type=int, default=300, help="1-900 seconds")
    plan.add_argument("--delivery", action="store_true", help="require separate alert delivery evidence")
    check = actions.add_parser("check")
    check.add_argument("plan")
    check.add_argument("receipts")
    args = parser.parse_args()
    now = datetime.now(timezone.utc)
    try:
        if args.action == "plan":
            report = make_plan(args.control, args.seconds, args.delivery, now)
        else:
            report = evaluate(read_json(args.plan), read_json(args.receipts), now)
    except (ValueError, OSError, RecursionError):
        print("Invalid plan, mismatched evidence or unreadable input.", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0 if report.get("passed", True) else 1


if __name__ == "__main__":
    sys.exit(main())
