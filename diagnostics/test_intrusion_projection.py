import unittest
from unittest.mock import patch
import intrusion_projection as p


class Projection(unittest.TestCase):
    def test_project_and_strip(self):
        raw = {"time": 1, "id": 42, "ips": {"signature_id": 123, "signature_name": "private"},
               "risk": "high", "action": "drop", "client": "private"}
        event = p.project_row(raw, 0, 2)
        self.assertEqual(set(event), {"eventId","occurredAt","action","severity"})
        self.assertEqual(event["action"], "blocked")
        self.assertEqual(event["eventId"], p.sha256(f"{p.SITE_SHA256}:42:1"))
        with self.assertRaises(ValueError):
            p.project_row({**raw, "ips": {}}, 0, 2)

    def test_wrong_console_site_and_duplicate_events(self):
        with self.assertRaises(ValueError):
            p.collect("https://invalid", lambda *_: {"data": [{"id": "wrong"}]})
        with self.assertRaises(ValueError):
            p.verified_intrusions("https://other.example/", "fixture")
        with patch.object(p, "CONSOLE_SHA256", p.sha256("test")):
            with self.assertRaises(ValueError):
                p.collect(p.CLOUD+"connector/consoles/test/proxy/network/integration/v1",
                          lambda *_: {"data": [{"id": "test"}]})
        row = {"time": 1, "id": 42, "ips": {"signature_id": 1}}
        with self.assertRaises(ValueError):
            p.project_page({"page_number":0,"total_element_count":2,"total_page_count":1,
                            "has_next":False,"or_more":False,"data":[row,row]}, 10)
