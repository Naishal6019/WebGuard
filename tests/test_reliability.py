import os
import tempfile
import unittest
from unittest.mock import patch

import requests

from app import app
from core.http_session import ScopedSession
from core.scoring import generate_executive_summary
from core.modules.directory_scanner import DIRECTORY_INDEX_SIGNATURES
from core import wordlist_manager


class ReliabilityTests(unittest.TestCase):
    def test_wordlists_merge_custom_sources_and_filter_unsafe_entries(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(wordlist_manager, 'WORDLISTS_BASE_DIR', folder):
            wordlist_manager.ensure_wordlist_dirs()
            path = os.path.join(folder, 'custom', 'discovery', 'custom.txt')
            with open(path, 'w', encoding='utf-8') as f:
                f.write('special-page\nhttps://outside.example/\n../secret\n')
            paths = wordlist_manager.get_directory_wordlist()
            self.assertIn('special-page', paths)
            self.assertNotIn('https://outside.example/', paths)
            self.assertNotIn('../secret', paths)
            self.assertLessEqual(len(paths), 100)

    def test_remote_clients_are_rejected(self):
        client = app.test_client()
        self.assertEqual(client.get('/', environ_base={'REMOTE_ADDR': '192.0.2.1'}).status_code, 403)
        self.assertEqual(client.get('/', environ_base={'REMOTE_ADDR': '127.0.0.1'}).status_code, 200)

    def test_scoped_session_blocks_other_hosts(self):
        session = ScopedSession('example.com')
        with self.assertRaises(requests.RequestException):
            session.get('https://example.com.attacker.invalid/path')
        self.assertEqual(len(session.failures), 1)

    def test_rejects_cross_site_writes_and_untrusted_hosts(self):
        client = app.test_client()
        self.assertEqual(client.post('/delete/abcdef12', headers={'Origin': 'https://other.example'}).status_code, 403)
        self.assertEqual(client.get('/', headers={'Host': 'attacker.example'}).status_code, 403)

    def test_scoped_session_revalidates_each_request(self):
        session = ScopedSession('example.com')
        with patch('core.http_session.validate_target', side_effect=ValueError('blocked address')) as validate:
            with self.assertRaises(requests.RequestException):
                session.get('https://example.com/')
        validate.assert_called_once()
        self.assertIn('blocked address', session.failures[0]['reason'])

    def test_redirect_to_another_host_is_blocked(self):
        class RedirectAdapter(requests.adapters.BaseAdapter):
            def send(self, request, **kwargs):
                response = requests.Response()
                response.status_code = 302
                response.headers['Location'] = 'http://localhost:1/outside'
                response.url = request.url
                response.request = request
                response._content = b''
                return response

            def close(self):
                pass

        session = ScopedSession('127.0.0.1', allow_local=True)
        session.mount('http://', RedirectAdapter())
        with patch('core.http_session.validate_target'):
            with self.assertRaises(requests.RequestException):
                session.get('http://127.0.0.1/start', timeout=2)
            self.assertTrue(any('outside the scan host' in failure['reason'] for failure in session.failures), session.failures)

    def test_deletion_removes_legacy_report_copy(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, 'abcdef12.json')
            with open(path, 'w', encoding='utf-8') as report:
                report.write('{}')
            with patch('app.REPORT_DIR', folder), patch('app.delete_scan') as delete:
                response = app.test_client().post('/delete/abcdef12')
            self.assertEqual(response.status_code, 302)
            delete.assert_called_once_with('abcdef12')
            self.assertFalse(os.path.exists(path))

    def test_summary_does_not_claim_target_is_secure(self):
        counts = dict(Critical=0, High=0, Medium=0, Low=0, Info=0)
        summary = generate_executive_summary(100, 'A+', counts, 'example.com')
        self.assertIn('does not establish overall security', summary['summary'])

    def test_server_name_alone_is_not_a_directory_listing(self):
        body = '<footer>nginx/1.24</footer>'
        self.assertFalse(any(signature in body for signature in DIRECTORY_INDEX_SIGNATURES))


if __name__ == '__main__':
    unittest.main()
