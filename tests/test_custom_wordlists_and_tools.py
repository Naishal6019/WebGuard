import io
import os
import tempfile
import unittest
from unittest.mock import patch

from app import app
from core import wordlist_manager


class CustomWordlistsAndToolsTests(unittest.TestCase):
    def test_custom_wordlist_select_list_and_delete(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(wordlist_manager, "WORDLISTS_BASE_DIR", folder):
            wordlist_manager.ensure_wordlist_dirs()
            target_file = os.path.join(folder, "custom", "discovery", "my_api.txt")
            with open(target_file, "w", encoding="utf-8") as fh:
                fh.write("v1/secret\nv2/status\n")

            listed = wordlist_manager.list_custom_wordlists(kind="discovery")
            self.assertEqual(len(listed), 1)
            list_id = listed[0]["id"]
            self.assertEqual(list_id, "custom:discovery:my_api.txt")
            self.assertTrue(wordlist_manager.is_valid_wordlist_id(list_id, "discovery"))
            self.assertFalse(wordlist_manager.is_valid_wordlist_id(list_id, "subdomains"))
            self.assertTrue(wordlist_manager.wordlist_is_installed(list_id))

            # Direct selection uses ONLY the custom list entries (plus any pasted extra_entries)
            paths = wordlist_manager.get_directory_wordlist(profile="standard", list_id=list_id)
            self.assertEqual(paths, ["v1/secret", "v2/status"])

            # Catalog includes custom wordlists so dropdowns expose them automatically
            catalog_ids = {item["id"] for item in wordlist_manager.get_wordlist_catalog()}
            self.assertIn(list_id, catalog_ids)

            # Path traversal rejected
            self.assertIsNone(wordlist_manager.parse_custom_wordlist_id("custom:discovery:../escape.txt"))
            self.assertFalse(wordlist_manager.delete_custom_wordlist("discovery", "../escape.txt"))

            # Clean delete
            self.assertTrue(wordlist_manager.delete_custom_wordlist("discovery", "my_api.txt"))
            self.assertFalse(os.path.exists(target_file))

    def test_custom_wordlist_upload_and_list_api(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(wordlist_manager, "WORDLISTS_BASE_DIR", folder):
            client = app.test_client()
            res = client.get("/api/wordlists/custom")
            self.assertEqual(res.status_code, 200)
            self.assertIn("wordlists", res.get_json())

    def test_recon_tools_page_and_api_validation(self):
        client = app.test_client()
        page = client.get("/tools")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Recon", page.data)
        self.assertIn(b"DNS &amp; AXFR Inspector", page.data)
        self.assertIn(b"Upload &amp; Manage Wordlists", page.data)

        # Validation errors return 400/422 cleanly
        self.assertEqual(client.post("/api/tools/dns", json={"domain": ""}).status_code, 400)
        self.assertEqual(client.post("/api/tools/ports", json={"target": "example.com", "profile": "invalid"}).status_code, 400)
        self.assertEqual(client.post("/api/tools/ports", json={"target": "http://127.0.0.1"}).status_code, 422)


if __name__ == "__main__":
    unittest.main()
