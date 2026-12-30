import os
import unittest

from app import app


class ProductionReadinessTests(unittest.TestCase):
    def test_healthz_endpoint_reports_ok(self):
        res = app.test_client().get("/healthz")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["database"], "ok")
        self.assertEqual(data["rule_packs_invalid"], [])
        self.assertGreaterEqual(data["rule_packs_total"], 10)

    def test_api_404_returns_json(self):
        res = app.test_client().get("/api/does-not-exist")
        self.assertEqual(res.status_code, 404)
        self.assertEqual(res.content_type, "application/json")
        self.assertIn("error", res.get_json())

    def test_security_headers_are_set_on_responses(self):
        res = app.test_client().get("/healthz")
        self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(res.headers.get("X-Frame-Options"), "DENY")
        self.assertIn("Content-Security-Policy", res.headers)
        self.assertIn("Referrer-Policy", res.headers)

    def test_container_files_exist(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for name in ("Dockerfile", "docker-compose.yml", ".dockerignore"):
            self.assertTrue(os.path.isfile(os.path.join(root, name)), f"Missing {name}")


if __name__ == "__main__":
    unittest.main()
