"""Real (non-mocked-transport) API Mode integration tests.

Every test uses a real HTTP socket bound to 127.0.0.1. No third-party
network traffic is generated. These complement the mocked unit tests
required by the module spec: unit tests pin parsing/edge cases, these
prove the actual urllib client, redirect handling, TLS verification,
report writing and CLI process work together.
"""

import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlparse

from reconx.modules.api import run_api_discovery
from reconx.modules.api.discovery.endpoint_discovery import BlackBoxDiscoverer
from reconx.modules.api.http_client import ApiHttpClient
from reconx.modules.api.scope import ApiScope

REPO_ROOT = Path(__file__).resolve().parents[1]
JWT = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
       "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
       "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")
TOKEN = "integration-token-123"

OPENAPI = {
    "openapi": "3.0.3",
    "info": {"title": "Integration API", "version": "1.0"},
    "paths": {
        "/users": {
            "get": {
                "parameters": [
                    {"name": "limit", "in": "query", "required": False,
                     "schema": {"type": "integer", "minimum": 1, "maximum": 50}},
                ],
                "responses": {"200": {"description": "ok"}},
            },
        },
        "/users/{id}": {
            "get": {
                "parameters": [
                    {"name": "id", "in": "path", "required": True,
                     "schema": {"type": "integer"}},
                ],
                "responses": {"200": {"description": "ok"}},
            },
        },
        "/secure": {
            "get": {"responses": {"401": {"description": "auth"}}},
        },
        "/removed": {
            "get": {"responses": {"200": {"description": "documented only"}}},
        },
    },
    "components": {
        "securitySchemes": {
            "BearerAuth": {"type": "http", "scheme": "bearer",
                           "bearerFormat": "JWT"},
        },
    },
    "security": [{"BearerAuth": []}],
}


class QuietThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        # TLS handshake failures are expected in the verification test.
        pass


class ApiHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, payload=None, headers=None, ctype="application/json"):
        body = b"" if payload is None else (
            payload if isinstance(payload, bytes)
            else json.dumps(payload).encode("utf-8"))
        self.send_response(code)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        self._handle()

    def do_HEAD(self):
        self._handle()

    def do_POST(self):
        self.server.requests.append(
            (self.command, self.path, dict(self.headers)))
        self._send(405, {"error": "unsafe method must not be used"})

    def _handle(self):
        self.server.requests.append(
            (self.command, self.path, dict(self.headers)))
        path = urlparse(self.path).path
        if path == "/api/v1/openapi.json":
            return self._send(200, OPENAPI)
        if path == "/api/v1/users":
            return self._send(200, {
                "data": [{"id": 1, "name": "alice",
                          "password": "hunter2",
                          "api_key": "key-abc",
                          "next_cursor": JWT,
                          "created_at": "2024-01-02T03:04:05Z"}],
                "total": 1,
            })
        if path == "/api/v1/users/42":
            return self._send(200, {"id": 42, "name": "bob"})
        if path == "/api/v1/health":
            return self._send(200, {"status": "ok"})
        if path == "/api/v1/secure":
            return self._send(401, {"error": "auth required"},
                              {"WWW-Authenticate": "Bearer realm=\"api\""})
        if path == "/api/v1/moved":
            return self._send(302, None, {"Location": "/api/v1/users"})
        if path == "/api/v1/evil":
            return self._send(
                302, None,
                {"Location": "http://169.254.169.254/latest/meta-data"})
        if path == "/api/v1/removed":
            return self._send(404, {"error": "not found"})
        return self._send(404, {"error": "not found"})


class WildcardHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        self._wildcard()

    def do_HEAD(self):
        self._wildcard()

    def _wildcard(self):
        body = b'{"message":"SPA fallback"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


def _start(handler):
    server = QuietThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.requests = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


class TestRealHttpPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = _start(ApiHandler)
        host, port = cls.server.server_address[:2]
        cls.base = f"http://{host}:{port}/api/v1"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_full_discovery_over_real_socket(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"RECONX_IT_TOKEN": TOKEN}):
                report = run_api_discovery(
                    self.base, max_requests=60, delay=0,
                    output_dir=tmp, token_env="RECONX_IT_TOKEN")
            json_path = Path(tmp) / "api_report.json"
            md_path = Path(tmp) / "api_report.md"
            self.assertTrue(json_path.exists())
            self.assertTrue(md_path.exists())
            payload = json_path.read_text(encoding="utf-8")
            markdown = md_path.read_text(encoding="utf-8")
            loaded = json.loads(payload)
            self.assertEqual(loaded["written_files"],
                             [str(json_path), str(md_path)])

        self.assertIn(report["overall_status"], ("COMPLETED", "PARTIAL"))
        self.assertEqual(report["summary"]["documentation_sources_found"], 1)
        self.assertLessEqual(report["requests_used"], 60)
        endpoints = {e["path"]: e for e in report["endpoints"]}

        users = endpoints["/api/v1/users"]
        self.assertEqual(users["status"], 200)
        self.assertTrue(users["confirmed"])
        self.assertEqual(users["verification"], "observed")
        self.assertIn("openapi", users["discovered_from"])
        self.assertEqual(users["response_schema"]["type"], "object")
        limit = [p for p in users["parameters"]
                 if p["name"] == "limit" and p["in"] == "query"]
        self.assertEqual(limit[0]["classification"], "DOCUMENTED")
        self.assertEqual(limit[0]["maximum"], 50)
        password = [p for p in users["parameters"]
                    if p["name"] == "data.password"][0]
        self.assertTrue(password["sensitive"])

        health = endpoints["/api/v1/health"]
        self.assertEqual(health["status"], 200)
        self.assertIn("common_paths", health["discovered_from"])
        self.assertEqual(health["verification"], "observed")

        removed = endpoints["/api/v1/removed"]
        self.assertFalse(removed["confirmed"])
        self.assertEqual(removed["verification"], "documented_unobserved")
        self.assertEqual(removed["probe_discrepancy"], "DOCUMENTED_BUT_404")

        secure = endpoints["/api/v1/secure"]
        self.assertEqual(secure["status"], 401)
        self.assertTrue(secure.get("authentication_required"))

        templated = endpoints["/api/v1/users/{id}"]
        self.assertEqual(templated.get("probe_skipped"), "TEMPLATED_PATH")

        auth_schemes = {a.get("scheme") for a in report["authentication"]}
        self.assertIn("bearer", auth_schemes)

        # Secrets never reach either report.
        for blob in (payload, markdown):
            self.assertNotIn("hunter2", blob)
            self.assertNotIn(JWT, blob)
            self.assertNotIn(TOKEN, blob)
            self.assertNotIn("key-abc", blob)

        # Only safe methods reached the server, and the env token was
        # actually used (without being reported).
        methods = {method for method, _, _ in self.server.requests}
        self.assertTrue(methods <= {"GET", "HEAD"}, methods)
        auth_headers = [headers.get("Authorization")
                        for _, _, headers in self.server.requests]
        self.assertIn(f"Bearer {TOKEN}", auth_headers)

    def test_real_redirect_validation(self):
        scope = ApiScope(self.base, resolve_hostnames=False)
        client = ApiHttpClient(scope, delay=0)
        followed = client.get(f"{self.base}/moved")
        self.assertEqual(followed.status, 200)
        self.assertEqual(followed.final_url, f"{self.base}/users")
        self.assertTrue(followed.redirect_chain)

        blocked = client.get(f"{self.base}/evil")
        self.assertEqual(blocked.error, "BLOCKED_REDIRECT")
        self.assertEqual(blocked.status, 302)
        self.assertIn("169.254.169.254", blocked.blocked_redirect)

    def test_real_request_budget(self):
        scope = ApiScope(self.base, resolve_hostnames=False)
        client = ApiHttpClient(scope, max_requests=2, delay=0)
        self.assertEqual(client.get(f"{self.base}/health").status, 200)
        self.assertEqual(client.get(f"{self.base}/health").status, 200)
        third = client.get(f"{self.base}/health")
        self.assertEqual(third.error, "MAX_REQUESTS_EXCEEDED")
        self.assertEqual(client.request_count, 2)

    def test_cli_process_against_real_server(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = os.environ.copy()
            env["PYTHONPATH"] = str(REPO_ROOT)
            env.pop("RECONX_IT_TOKEN", None)
            result = subprocess.run(
                [sys.executable, "-m", "reconx", "api", self.base,
                 "--delay", "0", "--max-requests", "40",
                 "--output", tmp],
                cwd=str(REPO_ROOT), env=env, capture_output=True,
                text=True, timeout=60)
            self.assertEqual(result.returncode, 0,
                             msg=result.stderr[-2000:])
            self.assertIn("API discovery:", result.stdout)
            self.assertIn("Documentation probes", result.stdout)
            self.assertIn("Black-box paths", result.stdout)
            self.assertNotIn("\x1b[", result.stdout)  # no ANSI when piped
            self.assertTrue((Path(tmp) / "api_report.json").exists())
            report = json.loads((Path(tmp) / "api_report.json").read_text())
            self.assertTrue(report["endpoints"])
            self.assertNotIn(TOKEN, json.dumps(report))


class TestWildcardServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = _start(WildcardHandler)
        host, port = cls.server.server_address[:2]
        cls.base = f"http://{host}:{port}/api/v1"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_soft_404_is_not_promoted(self):
        scope = ApiScope(self.base, resolve_hostnames=False)
        client = ApiHttpClient(scope, max_requests=20, delay=0)
        result = BlackBoxDiscoverer(client, scope.build_url).discover(
            ["/api/v1/users", "/api/v1/health", "/api/v1/admin"])
        self.assertEqual(result["endpoints"], [])
        self.assertEqual(result["baseline_status"], 200)
        results = {a.get("result") for a in result["attempts"]}
        self.assertIn("WILDCARD_MATCH", results)


@unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
class TestTlsVerificationReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cert = Path(cls.tmp.name) / "cert.pem"
        key = Path(cls.tmp.name) / "key.pem"
        generated = subprocess.run(
            ["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048",
             "-keyout", str(key), "-out", str(cert), "-days", "1",
             "-subj", "/CN=localhost",
             "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
            capture_output=True, text=True)
        if generated.returncode != 0:
            cls.tmp.cleanup()
            raise unittest.SkipTest("could not generate test certificate")
        cls.server = _start(ApiHandler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert), str(key))
        cls.server.socket = context.wrap_socket(
            cls.server.socket, server_side=True)
        host, port = cls.server.server_address[:2]
        cls.base = f"https://{host}:{port}/api/v1"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def test_self_signed_rejected_then_accepted_insecurely(self):
        scope = ApiScope(self.base, resolve_hostnames=False)
        verifying = ApiHttpClient(scope, delay=0, timeout=5)
        rejected = verifying.get(f"{self.base}/health")
        self.assertEqual(rejected.error, "TLS_ERROR")

        insecure = ApiHttpClient(scope, delay=0, timeout=5,
                                 verify_tls=False)
        accepted = insecure.get(f"{self.base}/health")
        self.assertEqual(accepted.status, 200)


if __name__ == "__main__":
    unittest.main()
