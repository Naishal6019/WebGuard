import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import database
from core.http_session import ScopedSession
from core.modules.headers_scanner import scan_headers
from core.modules.bucket_checker import audit_s3_buckets_and_links
from core.modules.directory_discovery import _is_soft_404
from core.modules.vhost_scanner import discover_vhosts
from core.modules.param_miner import mine_parameters
from core.modules.port_scanner import COMMON_PORTS, EXTENDED_PORTS
from core.modules.recon_scanner import load_technology_signatures
from core.modules.crawler_scanner import JS_ENDPOINT_REGEX, WEBSOCKET_REGEX


class ReconUpgradeTests(unittest.TestCase):
    def test_hsts_includesubdomains_is_case_insensitive(self):
        findings, _, _ = scan_headers({"Strict-Transport-Security": "max-age=31536000; includesubdomains"}, is_https=True)
        self.assertFalse(any(f["id"] == "SEC-HDR-HSTS-NOSUB" for f in findings))

    def test_soft_404_filters_matching_body(self):
        import hashlib
        body = b"<html><title>Not Found</title><body>fallback</body></html>"
        baseline = {"enabled": True, "status": 200, "length": len(body), "hash": hashlib.sha256(body).hexdigest(), "title": "not found"}
        self.assertTrue(_is_soft_404(baseline, 200, body))
        self.assertFalse(_is_soft_404(baseline, 403, body))

    def test_multicloud_bucket_references_are_passive(self):
        html = (
            "https://demo.blob.core.windows.net/assets "
            "https://storage.googleapis.com/my-bucket "
            "https://my-app.firebaseio.com/data.json"
        )
        session = SimpleNamespace(get=lambda *a, **k: (_ for _ in ()).throw(AssertionError("must stay passive")))
        findings, data = audit_s3_buckets_and_links(session, html, "https://example.test/")
        self.assertEqual(findings, [])
        providers = {item["provider"] for item in data["cloud_storage_references"]}
        self.assertIn("Azure Blob", providers)
        self.assertIn("Google Cloud Storage", providers)
        self.assertIn("Firebase Realtime DB", providers)

    def test_js_endpoint_and_websocket_regexes(self):
        sample = 'fetch("/api/v2/users"); const s = new WebSocket("wss://ws.example.test/stream");'
        self.assertIn("/api/v2/users", JS_ENDPOINT_REGEX.findall(sample))
        self.assertIn("wss://ws.example.test/stream", WEBSOCKET_REGEX.findall(sample))

    def test_vhost_discovery_flags_differential_response(self):
        class FakeSession:
            rate_limited = False
            outbound_count = 0
            request_limit = 50

            def get(self, url, headers=None, **kwargs):
                self.outbound_count += 1
                host = (headers or {}).get("Host", "")
                if host.startswith("dev."):
                    return SimpleNamespace(status_code=200, content=b"dev portal" * 30, headers={})
                return SimpleNamespace(status_code=404, content=b"not found", headers={})

        findings, data = discover_vhosts(FakeSession(), "https://example.test/", hostname="example.test", prefixes=["dev", "qa"])
        self.assertEqual(len(data["discovered"]), 1)
        self.assertEqual(data["discovered"][0]["vhost"], "dev.example.test")
        self.assertEqual(findings[0]["id"], "RECON-VHOST-DISCOVERED")

    def test_param_miner_detects_reflected_parameter(self):
        class FakeSession:
            rate_limited = False
            outbound_count = 0
            request_limit = 50

            def get(self, url, **kwargs):
                self.outbound_count += 1
                if "debug=" in url:
                    val = url.split("debug=", 1)[1].split("&", 1)[0]
                    return SimpleNamespace(status_code=200, content=f"ok {val}".encode(), headers={})
                return SimpleNamespace(status_code=200, content=b"ok", headers={})

        findings, data = mine_parameters(FakeSession(), "https://example.test/", known_params=["page"], max_probes=3)
        self.assertIn("page", data["known_parameters"])
        self.assertTrue(any(p["parameter"] == "debug" for p in data["hidden_parameters_found"]))
        self.assertEqual(findings[0]["id"], "RECON-HIDDEN-PARAMS")

    def test_recon_run_persistence(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(database, "DB_PATH", str(Path(folder) / "test.db")):
            database.save_recon_run("r1", "subdomains", "example.test", {"active_count": 2}, summary_count=2)
            runs = database.get_recon_runs(kind="subdomains")
            self.assertEqual(len(runs), 1)
            loaded = database.get_recon_run_by_id("r1")
            self.assertEqual(loaded["data"]["active_count"], 2)

    def test_scoped_session_cached_get_deduplicates(self):
        session = ScopedSession("example.test")
        with patch.object(session, "get", return_value=SimpleNamespace(status_code=200)) as mock_get:
            session.cached_get("https://example.test/swagger.json")
            session.cached_get("https://example.test/swagger.json")
        self.assertEqual(mock_get.call_count, 1)

    def test_expanded_rules_and_ports_loaded(self):
        self.assertGreaterEqual(len(load_technology_signatures()), 35)
        self.assertGreater(len(EXTENDED_PORTS), len(COMMON_PORTS))

    def test_port_scanner_supports_full_and_custom_ranges(self):
        from core.modules.port_scanner import parse_port_range, _port_list_for_profile
        self.assertEqual(parse_port_range("80, 443, 8000-8002"), [80, 443, 8000, 8001, 8002])
        with self.assertRaises(ValueError):
            parse_port_range("0-10")
        with self.assertRaises(ValueError):
            parse_port_range("500-100")
        self.assertEqual(len(_port_list_for_profile("top1024")), 1024)
        self.assertEqual(len(_port_list_for_profile("full")), 65535)


if __name__ == "__main__":
    unittest.main()
