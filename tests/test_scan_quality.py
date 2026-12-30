import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.parse import urlparse

from core.check_runner import CheckRunner
from core.modules.vulnerability_scanner import check_http_enforcement
from core.modules.subdomain_scanner import resolve_dns_fast
from core.modules.crawler_scanner import crawl_and_map_endpoints
from core.modules.bucket_checker import audit_s3_buckets_and_links
from core.modules.dns_scanner import audit_dns_security
from core.http_session import ScopedSession
from core import cve_intel
from core.modules.recon_scanner import scan_recon
import requests
from bs4 import BeautifulSoup
from core.sarif_exporter import export_to_sarif
from core.scoring import should_fail_pipeline


class ScanQualityTests(unittest.TestCase):
    def test_check_runner_records_partial_request_failures(self):
        session = SimpleNamespace(failure_count=0, failures=[])
        runner = CheckRunner(session)

        def probe():
            session.failure_count += 1
            session.failures.append({"reason": "redirect crossed host boundary"})
            return []

        self.assertEqual(runner.run("redirect probe", probe, []), [])
        summary = runner.summary()
        self.assertEqual(summary["partial"], 1)
        self.assertEqual(summary["request_failures"], 1)
        self.assertEqual(runner.checks[0]["status"], "partial")

    def test_check_runner_keeps_check_errors_in_coverage(self):
        runner = CheckRunner()
        self.assertEqual(runner.run("broken check", lambda: 1 / 0, []), [])
        self.assertEqual(runner.checks[0]["status"], "failed")
        self.assertIn("division", runner.checks[0]["error"])

    def test_http_enforcement_probe_uses_the_provided_scoped_session(self):
        session = Mock()
        session.get.return_value.status_code = 301
        session.get.return_value.headers = {"Location": "https://example.test/"}
        findings = check_http_enforcement(session, urlparse("https://example.test/"))
        session.get.assert_called_once()
        self.assertEqual(session.get.call_args.args[0], "http://example.test/")
        self.assertEqual(findings, [])

    def test_http_url_that_redirected_to_https_is_not_flagged(self):
        response = SimpleNamespace(url="https://example.test/", headers={})
        findings = check_http_enforcement(Mock(), urlparse("http://example.test/"), primary_response=response)
        self.assertEqual(findings, [])

    def test_subdomain_discovery_does_not_return_private_addresses_for_probing(self):
        private_result = [(2, 1, 6, "", ("127.0.0.1", 80))]
        with patch("core.modules.subdomain_scanner.socket.getaddrinfo", return_value=private_result):
            self.assertEqual(resolve_dns_fast("internal.example.test"), ("internal.example.test", None, None))

    def test_crawler_does_not_request_external_script_hosts(self):
        class Session:
            allowed_hosts = {"example.test"}

            def __init__(self):
                self.urls = []

            def is_host_allowed(self, url):
                return urlparse(url).hostname in self.allowed_hosts

            def get(self, url, **kwargs):
                self.urls.append(url)
                return SimpleNamespace(status_code=404, headers={"Content-Type": "text/html"}, text="not found")

        session = Session()
        crawl_and_map_endpoints(session, "https://example.test/", '<script src="https://cdn.example.test/app.js"></script>')
        self.assertFalse(any("cdn.example.test" in url for url in session.urls))

    def test_s3_references_are_passive_and_do_not_expand_scope(self):
        session = Mock()
        findings, data = audit_s3_buckets_and_links(
            session, "<img src='https://webguard-demo-bucket.s3.amazonaws.com/file.png'>", "https://example.test/"
        )
        session.get.assert_not_called()
        self.assertFalse(findings)
        self.assertIn("not probed", data["buckets_referenced"][0]["status"])

    def test_scoped_session_accepts_only_explicit_exact_host_aliases(self):
        session = ScopedSession("example.test", allowed_hosts=["www.example.test"])
        self.assertTrue(session.is_host_allowed("https://www.example.test/path"))
        self.assertFalse(session.is_host_allowed("https://login.example.test/path"))

    def test_rate_limit_stops_follow_up_outbound_requests(self):
        class RateLimitedAdapter(requests.adapters.BaseAdapter):
            calls = 0

            def send(self, request, **kwargs):
                self.calls += 1
                response = requests.Response()
                response.status_code = 429
                response.headers["Retry-After"] = "30"
                response.url = request.url
                response.request = request
                response.raw = Mock()
                response.raw._original_response = None
                response.raw.read.return_value = b"slow down"
                return response

            def close(self):
                pass

        session = ScopedSession("127.0.0.1", allow_local=True, min_interval=0)
        adapter = RateLimitedAdapter()
        session.mount("http://", adapter)
        with patch("core.http_session.validate_target"):
            first = session.get("http://127.0.0.1/", allow_redirects=False)
            self.assertEqual(first.status_code, 429)
            with self.assertRaises(requests.RequestException):
                session.get("http://127.0.0.1/again", allow_redirects=False)
        self.assertEqual(adapter.calls, 1)
        self.assertTrue(session.rate_limited)
        self.assertEqual(session.retry_after, "30")

    def test_scoped_session_caps_cached_response_body(self):
        class BodyAdapter(requests.adapters.BaseAdapter):
            def send(self, request, **kwargs):
                response = requests.Response()
                response.status_code = 200
                response.url = request.url
                response.request = request
                response.raw = Mock()
                response.raw._original_response = None
                response.raw.read.return_value = b"x" * 2000
                return response

            def close(self):
                pass

        session = ScopedSession("127.0.0.1", allow_local=True, max_response_bytes=20, min_interval=0)
        session.mount("http://", BodyAdapter())
        with patch("core.http_session.validate_target"):
            response = session.get("http://127.0.0.1/", allow_redirects=False)
        self.assertEqual(len(response.content), 1024)
        self.assertTrue(response._webguard_truncated)

    def test_request_budget_prevents_extra_outbound_calls(self):
        class OkAdapter(requests.adapters.BaseAdapter):
            calls = 0

            def send(self, request, **kwargs):
                self.calls += 1
                response = requests.Response()
                response.status_code = 200
                response.url = request.url
                response.request = request
                response.raw = Mock()
                response.raw._original_response = None
                response.raw.read.return_value = b"ok"
                return response

            def close(self):
                pass

        session = ScopedSession("127.0.0.1", allow_local=True, request_limit=1, min_interval=0)
        adapter = OkAdapter()
        session.mount("http://", adapter)
        with patch("core.http_session.validate_target"):
            session.get("http://127.0.0.1/", allow_redirects=False)
            with self.assertRaises(requests.RequestException):
                session.get("http://127.0.0.1/again", allow_redirects=False)
        self.assertEqual(adapter.calls, 1)
        self.assertEqual(session.outbound_count, 1)

    def test_pipeline_thresholds_are_severity_ordered(self):
        counts = {"Critical": 0, "High": 1, "Medium": 0, "Low": 0}
        self.assertFalse(should_fail_pipeline(counts, "Critical"))
        self.assertTrue(should_fail_pipeline(counts, "High"))
        self.assertFalse(should_fail_pipeline(counts, "none"))
        with self.assertRaises(ValueError):
            should_fail_pipeline(counts, "Informational")

    def test_sarif_includes_confidence_and_coverage(self):
        report = export_to_sarif({
            "url": "https://example.test/",
            "coverage": {"status": "incomplete", "failed": 1},
            "findings": [{
                "id": "SEC-XSS-REFLECTION", "title": "Possible reflected input", "severity": "High",
                "confidence": "low", "validation": "heuristic",
            }],
        })
        run = report["runs"][0]
        self.assertEqual(run["properties"]["webguardCoverage"]["failed"], 1)
        self.assertEqual(run["results"][0]["properties"]["confidence"], "low")
        self.assertEqual(run["results"][0]["properties"]["validation"], "heuristic")


    def test_toolbox_describes_recon_enumeration_scope(self):
        from app import app
        app.jinja_env.get_template("dashboard.html")
        response = app.test_client().get("/toolbox")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Recon &amp; Enumeration", response.data)
        self.assertIn(b"Purpose-built wordlists", response.data)
        self.assertNotIn(b"API surface review", response.data)
        self.assertNotIn(b"Import a report", response.data)

    def test_external_cloud_cname_is_reported_as_observation_not_takeover(self):
        class Resolver:
            timeout = 0
            lifetime = 0

            def resolve(self, domain, record_type):
                if record_type == "CNAME":
                    return [SimpleNamespace(target="customer.github.io.")]
                raise ValueError("record unavailable")

        with patch("core.modules.dns_scanner.dns.resolver.Resolver", return_value=Resolver()):
            findings, data = audit_dns_security("example.test", timeout=0.1)
        cname_finding = next(item for item in findings if item["id"] == "RECON-DNS-CNAME-CLOUD")
        self.assertEqual(cname_finding["severity"], "Info")
        self.assertIn("does not establish", cname_finding["details"])
        self.assertEqual(data["cname_records"], ["customer.github.io"])

    def test_robots_and_sitemap_paths_seed_recon_inventory(self):
        class Response:
            def __init__(self, status, body, content_type="text/plain"):
                self.status_code = status
                self.text = body.decode() if isinstance(body, bytes) else body
                self.content = body.encode() if isinstance(body, str) else body
                self.headers = {"Content-Type": content_type}

        class Session:
            def get(self, url, **kwargs):
                if url.endswith("robots.txt"):
                    return Response(200, "User-agent: *\nDisallow: /admin/\nSitemap: https://example.test/sitemap.xml\n")
                if url.endswith("sitemap.xml"):
                    return Response(200, b'<urlset><url><loc>https://example.test/docs/api</loc></url><url><loc>https://elsewhere.test/skip</loc></url></urlset>', "application/xml")
                return Response(404, "")

        primary = Response(200, "<html><title>Demo</title></html>", "text/html")
        _, data = scan_recon(Session(), "https://example.test/", primary, BeautifulSoup(primary.text, "html.parser"))
        self.assertIn("/admin/", data["discovered_paths"])
        self.assertIn("/docs/api", data["discovered_paths"])
        self.assertNotIn("/skip", data["discovered_paths"])

    def test_exact_version_nvd_match_is_cached_and_stays_out_of_score(self):
        product = {
            "name": "nginx", "version": "1.24.0",
            "cpe_name": "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*",
            "evidence": "Server: nginx/1.24.0",
        }
        response = Mock()
        response.json.return_value = {"vulnerabilities": [{"cve": {
            "id": "CVE-2099-12345", "cisaExploitAdd": "2099-01-01", "descriptions": [{"lang": "en", "value": "Example issue."}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N"}}]},
        }}]}
        with patch.dict(cve_intel._cache, {}, clear=True), patch.object(cve_intel, "_last_request_at", 0), patch("core.cve_intel.requests.get", return_value=response) as get:
            first = cve_intel.lookup_cves_for_products([product])
            second = cve_intel.lookup_cves_for_products([product])
        self.assertEqual(first["status"], "matched")
        self.assertEqual(first["matches"][0]["cve_id"], "CVE-2099-12345")
        self.assertTrue(first["matches"][0]["cisa_kev"])
        self.assertEqual(second["status"], "cached")
        self.assertEqual(get.call_count, 1)
        self.assertEqual(get.call_args.kwargs["params"]["cpeName"], product["cpe_name"])
        self.assertNotIn("example.test", str(get.call_args.kwargs["params"]))

    def test_scan_profile_validation_is_explicit(self):
        from core.engine import run_webguard_scan
        with self.assertRaisesRegex(ValueError, "Scan profile"):
            run_webguard_scan("https://example.test", profile="aggressive")


if __name__ == "__main__":
    unittest.main()
