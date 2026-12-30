import io
import os
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from app import app
from core import tool_adapters, wordlist_manager


class ToolAdaptersTests(unittest.TestCase):
    def test_registry_entries_are_well_formed(self):
        registry = tool_adapters.get_registry()
        self.assertGreaterEqual(len(registry), 30)
        self.assertEqual(registry["ffuf_paths"]["parser"], "json")
        self.assertIn("-of", registry["ffuf_paths"]["base_args"])
        self.assertIn("--log-json=-", registry["whatweb"]["base_args"])

    def test_validated_options_rejects_unknown_and_out_of_range(self):
        spec = tool_adapters.get_registry()["subfinder"]
        with self.assertRaises(ValueError):
            tool_adapters._validated_options(spec, {"injected_flag": "--evil"})
        with self.assertRaises(ValueError):
            tool_adapters._validated_options(spec, {"rate": 999})
        with self.assertRaises(ValueError):
            tool_adapters._validated_options(spec, {"silent": "yes"})
        opts = tool_adapters._validated_options(spec, {"rate": 10, "all_sources": True})
        self.assertEqual(opts["rate"], 10)
        self.assertTrue(opts["all_sources"])

    def test_build_argv_katana_scope_and_amass_dir(self):
        registry = tool_adapters.get_registry()
        katana_argv = tool_adapters._build_argv(
            "katana",
            registry["katana"],
            "https://example.test:8443/",
            tool_adapters._validated_options(registry["katana"], {}),
            None,
            "/tmp/run",
        )
        self.assertIn("-cs", katana_argv)
        cs_value = katana_argv[katana_argv.index("-cs") + 1]
        self.assertIn("example\\.test", cs_value)
        self.assertIn(":8443", cs_value)

        amass_argv = tool_adapters._build_argv(
            "amass_passive",
            registry["amass_passive"],
            "example.test",
            tool_adapters._validated_options(registry["amass_passive"], {}),
            None,
            "/tmp/run",
        )
        self.assertEqual(amass_argv[amass_argv.index("-dir") + 1], "/tmp/run")

    def test_wordlist_file_accepts_uploaded_custom_wordlist(self):
        spec = tool_adapters.get_registry()["gobuster_dir"]
        with tempfile.TemporaryDirectory() as folder, patch.object(wordlist_manager, "WORDLISTS_BASE_DIR", folder), patch.object(tool_adapters, "WORDLISTS_BASE_DIR", folder):
            wordlist_manager.ensure_wordlist_dirs()
            custom_path = os.path.join(folder, "custom", "discovery", "custom_routes.txt")
            with open(custom_path, "w", encoding="utf-8") as fh:
                fh.write("healthz\nmetrics\n")

            temp_path, list_id, count = tool_adapters._wordlist_file(
                spec,
                {"wordlist_id": "custom:discovery:custom_routes.txt", "profile": "standard"},
            )
            try:
                self.assertEqual(list_id, "custom:discovery:custom_routes.txt")
                self.assertEqual(count, 2)
                with open(temp_path, "r", encoding="utf-8") as out:
                    self.assertEqual(out.read().splitlines(), ["healthz", "metrics"])
            finally:
                os.remove(temp_path)

    def test_wordlist_file_rejects_mismatched_kind(self):
        spec = tool_adapters.get_registry()["gobuster_dir"]
        with self.assertRaises(ValueError):
            tool_adapters._wordlist_file(spec, {"wordlist_id": "custom:subdomains:wrong.txt", "profile": "standard"})

    def test_resolve_binary_verifies_version_signature(self):
        spec = {"binary": "httpx", "version_check": {"args": ["-version"], "contains": "projectdiscovery"}}
        good_proc = SimpleNamespace(returncode=0, stdout="Current Version: v1.6.0 (projectdiscovery)", stderr="")
        bad_proc = SimpleNamespace(returncode=0, stdout="python httpx CLI", stderr="")
        with patch.dict(tool_adapters._binary_cache, {}, clear=True), \
             patch("core.tool_adapters.shutil.which", return_value="/usr/bin/httpx"):
            with patch("core.tool_adapters.subprocess.run", return_value=bad_proc):
                binary, note = tool_adapters._resolve_binary(spec)
                self.assertIsNone(binary)
                self.assertIn("does not identify", note)
            tool_adapters._binary_cache.clear()
            with patch("core.tool_adapters.subprocess.run", return_value=good_proc):
                binary, note = tool_adapters._resolve_binary(spec)
                self.assertEqual(binary, "/usr/bin/httpx")
                self.assertIsNone(note)

    def test_run_external_tool_uses_shell_false_and_handles_missing_binary(self):
        # Missing binary with fallback -> native_fallback
        with patch("core.tool_adapters._resolve_binary", return_value=(None, "not found")), \
             patch("core.tool_adapters._native_fallback", return_value={"domains": ["a.example.test"]}):
            res = tool_adapters.run_external_tool("subfinder", {"target": "example.test"})
        self.assertEqual(res["engine"], "native_fallback")
        self.assertEqual(res["status"], "complete")

        # Installed binary -> subprocess.Popen with shell=False
        fake_proc = MagicMock()
        fake_proc.stdout = io.BytesIO(b"api.example.test\n")
        fake_proc.stderr = io.BytesIO(b"")
        fake_proc.wait.return_value = 0
        fake_proc.poll.return_value = 0
        with patch("core.tool_adapters._resolve_binary", return_value=("/usr/bin/subfinder", None)), \
             patch("core.tool_adapters.subprocess.Popen", return_value=fake_proc) as popen:
            res = tool_adapters.run_external_tool("subfinder", {"target": "example.test", "options": {"rate": 5}})
        self.assertEqual(res["engine"], "external")
        self.assertEqual(res["status"], "complete")
        self.assertEqual(res["parsed"], ["api.example.test"])
        self.assertIs(popen.call_args.kwargs["shell"], False)
        self.assertIsInstance(popen.call_args.args[0], list)

    def test_run_external_tool_timeout_stops_process(self):
        fake_proc = MagicMock()
        fake_proc.stdout = io.BytesIO(b"")
        fake_proc.stderr = io.BytesIO(b"")
        fake_proc.wait.side_effect = [subprocess.TimeoutExpired(cmd="subfinder", timeout=5), 0]
        fake_proc.poll.side_effect = [0]
        with patch("core.tool_adapters._resolve_binary", return_value=("/usr/bin/subfinder", None)), \
             patch("core.tool_adapters.subprocess.Popen", return_value=fake_proc), \
             patch("core.tool_adapters._stop_process_tree") as stop_tree:
            res = tool_adapters.run_external_tool("subfinder", {"target": "example.test"})
        self.assertEqual(res["status"], "timeout")
        stop_tree.assert_called()

    def test_api_adapters_endpoint(self):
        res = app.test_client().get("/api/adapters")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("tools", data)
        self.assertEqual(data["total"], len(data["tools"]))
        self.assertGreaterEqual(data["total"], 30)


if __name__ == "__main__":
    unittest.main()
