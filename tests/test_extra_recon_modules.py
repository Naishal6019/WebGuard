import unittest
from types import SimpleNamespace
from unittest.mock import patch

from app import app
from core.modules.cidr_calc import analyze_cidr
from core.modules.cms_scanner import scan_cms
from core.modules.email_harvester import harvest_emails
from core.modules.load_balancer_detector import detect_load_balancer
from core.modules.lookalike_domains import check_lookalike_domains, generate_lookalike_domains
from core.modules.template_runner import run_http_templates


class ExtraReconModulesTests(unittest.TestCase):
    def test_lookalike_domains_generator(self):
        variants = generate_lookalike_domains("example.com", max_variants=20)
        self.assertGreater(len(variants), 5)
        self.assertNotIn("example.com", variants)
        res = check_lookalike_domains("example.com", resolve=False, max_variants=10)
        self.assertEqual(res["variants_count"], 10)
        self.assertEqual(res["resolved_count"], 0)

    def test_cidr_calculator(self):
        info = analyze_cidr("192.0.2.10/24")
        self.assertEqual(info["network"], "192.0.2.0/24")
        self.assertEqual(info["usable_hosts"], 254)
        self.assertEqual(info["broadcast_address"], "192.0.2.255")
        with self.assertRaises(ValueError):
            analyze_cidr("not-a-cidr")

    def test_email_harvester_filters_assets(self):
        content = "Contact security@acme.org or icon@2x.png and ops@acme.org"
        emails = harvest_emails(content)
        self.assertEqual(emails, ["ops@acme.org", "security@acme.org"])

    def test_load_balancer_detector(self):
        class FakeSession:
            def get(self, url, **kwargs):
                return SimpleNamespace(status_code=200, headers={"Server": "nginx", "Set-Cookie": "AWSALB=xyz"})

        with patch("core.modules.load_balancer_detector.dns.resolver.Resolver") as res_cls:
            res_cls.return_value.resolve.return_value = ["1.2.3.4", "5.6.7.8"]
            out = detect_load_balancer(FakeSession(), "https://example.test/", "example.test", probes=2)
        self.assertTrue(out["load_balancer_detected"])
        self.assertIn("awsalb", out["sticky_cookie_hints"])

    def test_cms_scanner_reads_drupal_version(self):
        class FakeSession:
            rate_limited = False
            outbound_count = 0
            request_limit = 20

            def cached_get(self, url, **kwargs):
                self.outbound_count += 1
                if url.endswith("CHANGELOG.txt"):
                    return SimpleNamespace(status_code=200, text="Drupal 10.2.3, 2024-01-01")
                return SimpleNamespace(status_code=404, text="")

        findings, data = scan_cms(FakeSession(), "https://example.test/")
        self.assertIn("Drupal", data["detected_cms"])
        self.assertEqual(data["exposures"][0]["version"], "10.2.3")
        self.assertEqual(findings[0]["id"], "RECON-CMS-DRUPAL-EXPOSED")

    def test_template_runner_matches_and_checks_webdav(self):
        class FakeSession:
            rate_limited = False
            outbound_count = 0
            request_limit = 30

            def cached_get(self, url, **kwargs):
                self.outbound_count += 1
                if url.endswith("metrics"):
                    return SimpleNamespace(status_code=200, headers={"Content-Type": "text/plain"}, text="# HELP http_requests_total")
                return SimpleNamespace(status_code=404, headers={}, text="")

            def options(self, url, **kwargs):
                return SimpleNamespace(status_code=200, headers={"DAV": "1, 2"})

        findings, data = run_http_templates(FakeSession(), "https://example.test/")
        ids = {f["id"] for f in findings}
        self.assertIn("TPL-PROM-METRICS", ids)
        self.assertIn("SEC-WEBDAV-ENABLED", ids)
        self.assertTrue(data["webdav_detected"])

    def test_new_tool_api_endpoints(self):
        client = app.test_client()
        self.assertEqual(client.post("/api/tools/cidr", json={"cidr": "198.51.100.0/28"}).status_code, 200)
        self.assertEqual(client.post("/api/tools/lookalike", json={"domain": "example.com"}).status_code, 200)
        self.assertEqual(client.post("/api/tools/cidr", json={"cidr": "bad"}).status_code, 400)


if __name__ == "__main__":
    unittest.main()
