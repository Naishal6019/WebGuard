import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import database
from app import app


class ReviewWorkflowTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        folder = stack.enter_context(tempfile.TemporaryDirectory())
        stack.enter_context(patch.object(database, "DB_PATH", str(Path(folder) / "test.db")))
        stack.enter_context(patch("app.REPORT_DIR", folder))
        stack.enter_context(patch.dict(app.config, TESTING=True))
        database.init_db()
        self.client = app.test_client()

    def save_report(self, scan_id, timestamp, findings, url="https://review.invalid/", coverage=None):
        database.save_scan(scan_id, {
            "hostname": "review.invalid",
            "url": url,
            "scanned_at": timestamp,
            "score": 80,
            "grade": "A",
            "counts": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0},
            "findings": findings,
            "coverage": coverage or {},
        })

    def test_saved_reports_compare_and_group_repeated_findings(self):
        old = {"id": "header", "title": "Header review", "severity": "Medium"}
        self.save_report("older", "2026-11-18", [old, old], coverage={"status": "incomplete", "checks": [{"name": "TLS", "status": "failed"}]})
        self.save_report("newer", "2026-11-19", [
            old,
            {"id": "cookie", "title": "Cookie review", "severity": "Low"},
        ], coverage={"status": "complete", "checks": [{"name": "TLS", "status": "completed"}, {"name": "CORS", "status": "completed"}]})
        response = self.client.get("/history/compare?baseline=older&comparison=newer")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"2 Medium", response.data)
        self.assertIn(b"Newly reported", response.data)
        self.assertIn(b"Compare check coverage", response.data)
        self.assertIn(b"TLS", response.data)

        inventory = self.client.get("/assets")
        self.assertEqual(inventory.status_code, 200)
        self.assertIn(b"/dashboard/newer", inventory.data)
        self.assertNotIn(b"/dashboard/older", inventory.data)

    def test_reports_from_different_paths_do_not_compare(self):
        self.save_report("older", "2026-11-18", [])
        self.save_report("newer", "2026-11-19", [], url="https://review.invalid/other")
        response = self.client.get("/history/compare?baseline=older&comparison=newer")
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"same recorded target URL", response.data)

    def test_review_persists_separately_and_is_removed_with_report(self):
        self.save_report("reviewed", "2026-11-19", [{"title": "Header review", "severity": "Low"}], coverage={
            "status": "incomplete", "completed": 1, "partial": 0, "failed": 1, "skipped": 0,
            "request_failures": [], "checks": [{"name": "TLS", "status": "failed", "duration_ms": 12, "diagnostics": "best_effort", "error": "handshake failed"}],
        })
        path = "/dashboard/reviewed/findings/0/review"
        self.assertEqual(self.client.post(path, data={"status": "invalid"}).status_code, 400)
        self.assertEqual(self.client.post(path.replace("/0/", "/1/")).status_code, 404)
        response = self.client.post(path, data={
            "status": "false_positive", "owner": "QA", "notes": "<b>Reviewed</b>",
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"False positive", response.data)
        self.assertIn(b"Check-by-check coverage", response.data)
        self.assertIn(b"handshake failed", response.data)
        self.assertIn(b"&lt;b&gt;Reviewed&lt;/b&gt;", response.data)
        self.assertIn(b"This report contains no TLS data.", response.data)
        self.assertEqual(database.get_finding_reviews("reviewed")[0]["owner"], "QA")
        self.assertNotIn("status", database.get_scan_by_id("reviewed")["findings"][0])
        self.assertEqual(self.client.post("/delete/reviewed").status_code, 302)
        self.assertEqual(database.get_finding_reviews("reviewed"), {})

