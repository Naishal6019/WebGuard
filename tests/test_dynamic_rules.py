import concurrent.futures
import unittest
from types import SimpleNamespace

from app import app
from core.check_runner import CheckRunner
from core.rules_loader import compile_regex_rules, list_rule_packs, load_rule_pack
from core.modules.waf_detector import detect_waf


class DynamicRulesAndConcurrencyTests(unittest.TestCase):
    def test_all_json_rule_packs_load_and_are_valid(self):
        packs = list_rule_packs()
        names = {p["file"] for p in packs}
        expected = {
            "technology_signatures.json",
            "secret_patterns.json",
            "waf_signatures.json",
            "dns_rules.json",
            "cloud_storage_patterns.json",
            "well_known_paths.json",
            "hidden_params.json",
            "vhost_prefixes.json",
            "port_profiles.json",
        }
        self.assertTrue(expected.issubset(names))
        for pack in packs:
            self.assertTrue(pack["valid"], f"Invalid rule pack: {pack['file']}")
            self.assertGreater(pack["entries"], 0, f"Empty rule pack: {pack['file']}")

    def test_missing_rule_pack_returns_default_safely(self):
        self.assertEqual(load_rule_pack("does_not_exist.json", default=["safe"]), ["safe"])

    def test_invalid_regex_rule_is_skipped_without_crashing(self):
        compiled = compile_regex_rules([
            {"name": "bad", "pattern": "[unclosed"},
            {"name": "good", "pattern": "ok_[0-9]+"},
        ])
        self.assertEqual(len(compiled), 1)
        self.assertEqual(compiled[0]["name"], "good")

    def test_waf_detector_uses_declarative_json_rules(self):
        resp = SimpleNamespace(
            headers={"CF-Ray": "12345-DEL", "Server": "cloudflare"},
            cookies=SimpleNamespace(get_dict=lambda: {}),
        )
        info = detect_waf(resp)
        self.assertTrue(info["is_behind_waf"])
        self.assertEqual(info["primary_waf"], "Cloudflare")

    def test_api_rules_endpoint_lists_packs(self):
        res = app.test_client().get("/api/rules")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertGreaterEqual(len(data["rule_packs"]), 9)

    def test_check_runner_is_thread_safe(self):
        runner = CheckRunner(total_checks=20)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(runner.run, f"check-{i}", lambda n=i: n, None) for i in range(20)]
            results = [f.result() for f in futs]
        self.assertEqual(sorted(results), list(range(20)))
        self.assertEqual(runner.summary()["completed"], 20)


if __name__ == "__main__":
    unittest.main()
