"""Exercise response content, scope, deployment challenge and TLS configuration."""
import io
import json
import unittest
from unittest.mock import MagicMock, patch

import server


class ServiceTests(unittest.TestCase):
    def handler(self, path):
        handler = object.__new__(server.Handler)
        handler.path = path
        handler.headers = {'X-ASOC-Deployment-Challenge': 'fresh-challenge'}
        handler.wfile = io.BytesIO()
        handler.send_response = MagicMock()
        handler.send_header = MagicMock()
        handler.end_headers = MagicMock()
        handler.send_error = MagicMock()
        return handler

    def test_health(self):
        for path in ('/', '/health'):
            handler = self.handler(path)
            handler.do_GET()
            self.assertEqual(json.loads(handler.wfile.getvalue())['status'], 'UP')
            handler.send_response.assert_called_once_with(200)
            handler.send_header.assert_any_call('X-Content-Type-Options', 'nosniff')

    def test_unknown_path(self):
        handler = self.handler('/outside-scope')
        handler.do_GET()
        handler.send_error.assert_called_once_with(404)
        self.assertEqual(handler.wfile.getvalue(), b'')

    def test_deployment(self):
        handler = self.handler('/deployment')
        with patch.object(server.Path, 'read_text', return_value='{"commit_sha":"exact-sha"}'):
            handler.do_GET()
        result = json.loads(handler.wfile.getvalue())
        self.assertEqual(result['challenge'], 'fresh-challenge')
        self.assertEqual(result['commit_sha'], 'exact-sha')

    def test_tls_configuration(self):
        with patch.object(server, 'ThreadingTCPServer') as tcp, patch.object(server.ssl, 'SSLContext') as tls:
            server.main()
        tls.assert_called_once_with(server.ssl.PROTOCOL_TLS_SERVER)
        tls.return_value.load_cert_chain.assert_called_once_with('/runtime/server.crt', '/runtime/server.key')
        self.assertEqual(tls.return_value.minimum_version, server.ssl.TLSVersion.TLSv1_2)
        tcp.return_value.serve_forever.assert_called_once()
