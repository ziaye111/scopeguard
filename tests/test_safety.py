import math
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from scopeguard.scanner import scan, _normalise_target
from scopeguard.cli import main

class SafetyTests(unittest.TestCase):
    def test_credentials_rejected(self):
        with self.assertRaisesRegex(ValueError, 'credentials'):
            _normalise_target('https://user:password@example.test')

    def test_invalid_timeouts_make_no_request(self):
        for timeout in [0, -1, math.inf, math.nan]:
            with self.subTest(timeout=timeout), patch('scopeguard.scanner._request') as request:
                with self.assertRaises(ValueError):
                    scan('https://example.test', timeout)
                request.assert_not_called()

    def test_cli_requires_authorization(self):
        with patch('scopeguard.cli.scan') as scanner:
            self.assertEqual(main(['https://example.test']), 2)
            scanner.assert_not_called()

    def test_redirect_is_never_followed(self):
        paths = []
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                paths.append(self.path)
                self.send_response(302)
                self.send_header('Location', '/outside-approved-url')
                self.end_headers()
            def log_message(self, *args):
                pass
        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            report = scan(f'http://127.0.0.1:{server.server_port}/approved')
            self.assertEqual(paths, ['/approved'])
            self.assertTrue(any('Redirect not followed' in error for error in report.errors))
        finally:
            server.shutdown()
            server.server_close()
            worker.join()
