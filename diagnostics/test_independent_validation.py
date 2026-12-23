"""Synthetic fixtures for the offline checker. No traffic or notifications."""
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID

import independent_validation as iv

START = datetime(2026, 2, 5, 15, tzinfo=timezone.utc)
END = START + timedelta(seconds=300)


def at(seconds):
    return (START + timedelta(seconds=seconds)).strftime(iv.STAMP)


def example(control="ips", delivery=True):
    plan = iv.make_plan(control, 300, delivery, START)

    def receipt(role, result, offset, **extra):
        return {"run": plan["run"], "event": "opaque-id_1", "role": role, "result": result,
                "at": at(offset), "simulated": False, **extra}

    rows = [receipt("sender", "sent", 1), receipt("gateway", iv.EXPECTED[control], 2)]
    if control == "ids":
        rows.append(receipt("endpoint", "received", 3))
    else:
        rows.append(receipt("endpoint", "absent_confirmed", 300, covered_from=at(0)))
    if delivery:
        rows.append(receipt("notification", "delivered", 4))
    return plan, rows


class ValidationTests(unittest.TestCase):
    def test_plan_bounds_and_fresh_id(self):
        a = iv.make_plan("firewall", 1, True, START)
        b = iv.make_plan("firewall", 900, False, START)
        self.assertEqual(UUID(a["run"]).version, 4)
        self.assertNotEqual(a["run"], b["run"])
        self.assertEqual(a["end"], at(1))
        self.assertEqual(b["end"], at(900))
        for invalid in (0, -1, 901, True, 3.5):
            with self.assertRaises(ValueError):
                iv.make_plan("ips", invalid, False, START)

    def test_expected_control_with_and_without_delivery(self):
        for control in ("firewall", "ids", "ips"):
            for delivery in (False, True):
                plan, rows = example(control, delivery)
                result = iv.evaluate(plan, rows[::-1], END)
                self.assertEqual(result["control_result"], "pass")
                self.assertEqual(result["delivery_result"], "pass" if delivery else "not_requested")
                self.assertTrue(result["passed"])

    def test_any_simulated_role_prevents_pass(self):
        for role in range(4):
            plan, rows = example()
            rows[role]["simulated"] = True
            result = iv.evaluate(plan, rows, END)
            self.assertEqual(result["control_result"], "simulated")
            self.assertEqual(result["delivery_result"], "simulated")
            self.assertFalse(result["passed"])

    def test_missing_role_prevents_pass(self):
        plan, rows = example()
        for index in range(4):
            self.assertFalse(iv.evaluate(plan, rows[:index] + rows[index+1:], END)["passed"])
        self.assertFalse(iv.evaluate(plan, [], END)["passed"])

    def test_partial_coverage_or_timeout_is_insufficient(self):
        plan, rows = example()
        rows[2]["covered_from"] = at(1)
        with self.assertRaises(ValueError):
            iv.evaluate(plan, rows, END)
        rows[2].pop("covered_from")
        with self.assertRaises(ValueError):
            iv.evaluate(plan, rows, END)
        rows[2]["result"] = "timeout"
        result = iv.evaluate(plan, rows, END)
        self.assertEqual(result["control_result"], "inconclusive")
        self.assertFalse(result["passed"])

    def test_delivery_is_evaluated_separately(self):
        plan, rows = example()
        for notification, status in (("failed", "fail"), ("unknown", "inconclusive")):
            rows[3]["result"] = notification
            result = iv.evaluate(plan, rows, END)
            self.assertEqual(result["control_result"], "pass")
            self.assertEqual(result["delivery_result"], status)
            self.assertFalse(result["passed"])

    def test_firewall_deny_does_not_establish_ips(self):
        plan, rows = example()
        rows[1]["result"] = "firewall_denied"
        result = iv.evaluate(plan, rows, END)
        self.assertEqual(result["control_result"], "inconclusive")
        self.assertFalse(result["passed"])

    def test_received_despite_block(self):
        plan, rows = example()
        rows[2].pop("covered_from")
        rows[2]["result"] = "received"
        for outcome in ("ips_blocked", "allowed"):
            rows[1]["result"] = outcome
            result = iv.evaluate(plan, rows, END)
            self.assertEqual(result["control_result"], "fail")
            self.assertFalse(result["passed"])

    def test_reject_mismatches_duplicates_and_malformed_fields(self):
        for key, value in (("event", "other"), ("run", "other"), ("role", "sender"),
                           ("simulated", 0), ("raw", "unexpected"), ("result", []),
                           ("at", at(-1)), ("at", at(301)), ("at", at(0)), ("at", at(5)),
                           ("at", at(2).lower())):
            plan, rows = example()
            rows[1][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                iv.evaluate(plan, rows, END)
        plan, rows = example()
        with self.assertRaises(ValueError):
            iv.evaluate(plan, rows, END - timedelta(seconds=1))
        with self.assertRaises(ValueError):
            iv.evaluate({**plan, "delivery": False}, rows, END)

    def test_cli_exit_codes_and_bounded_input(self):
        command = [sys.executable, str(Path(iv.__file__))]
        run = subprocess.run(command + ["plan", "ids"], text=True, capture_output=True, check=True)
        self.assertEqual(json.loads(run.stdout)["control"], "ids")
        with tempfile.TemporaryDirectory() as temp:
            plan, rows = example()
            plan_file, records = Path(temp, "plan.json"), Path(temp, "receipts.json")
            plan_file.write_text(json.dumps(plan))
            valid = json.dumps(rows)
            duplicate = valid.replace('"simulated": false', '"simulated": true, "simulated": false', 1)
            for data, code in ((valid, 0), ("[]", 1), (duplicate, 2),
                               (" " * 16384 + "[]", 2), ("malformed", 2)):
                records.write_text(data)
                run = subprocess.run(command + ["check", plan_file, records], text=True, capture_output=True)
                self.assertEqual(run.returncode, code)
                self.assertNotIn("Traceback", run.stderr)
                if code != 2:
                    self.assertEqual(json.loads(run.stdout)["passed"], code == 0)


if __name__ == "__main__":
    unittest.main()
