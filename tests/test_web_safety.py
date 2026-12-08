"""Web discovery safety tests: scope, SSRF, redirects, budgets, tools.

No third-party network traffic: scope checks use ``resolve_hostnames=False``
and every HTTP transport / subprocess boundary is mocked.
"""

import json
import unittest
from unittest.mock import patch

from reconx.modules.api.scope import ScopeError
from reconx.modules.web.crawl import crawl_site, run_katana
from reconx.modules.web.discovery.asset_files import run_robots_stage
from reconx.modules.web.http import WebHttpClient
from reconx.modules.web.js.jsluice import run_jsluice
from reconx.modules.web.scope import WebScope
from reconx.modules.web.security_txt import discover_security_txt
from reconx.modules.web.sitemaps import discover_sitemaps


class TestWebScope(unittest.TestCase):
    def test_bare_domain_expands_and_limits_scope(self):
        scope = WebScope("example.com", resolve_hostnames=False)
        self.assertEqual(
            scope.seed_urls,
            ["https://example.com/", "http://example.com/"],
        )
        self.assertTrue(scope.host_in_scope("example.com"))
        self.assertTrue(scope.host_in_scope("api.example.com"))
        self.assertFalse(scope.host_in_scope("example.com.evil.test"))
        self.assertFalse(scope.host_in_scope("evil.test"))
        self.assertTrue(scope.validate_url("https://api.example.com/v1"))
        self.assertFalse(scope.validate_url("https://evil.test/"))

        strict = WebScope(
            "example.com", allow_subdomains=False, resolve_hostnames=False
        )
        self.assertFalse(strict.validate_url("https://api.example.com/"))
        self.assertTrue(strict.validate_url("https://example.com/"))

    def test_rejects_credentials_ambiguous_paths_and_schemes(self):
        for target in (
            "https://user:pass@example.com/",
            "ftp://example.com/",
            "https://example.com/%2e%2e/admin",
            "https://example.com/a\\b",
            "https://example.com:notaport/",
        ):
            with self.subTest(target=target):
                with self.assertRaises(ScopeError):
                    WebScope(target, resolve_hostnames=False)

        scope = WebScope("example.com", resolve_hostnames=False)
        self.assertFalse(scope.validate_url("https://user:pass@example.com/"))
        self.assertFalse(scope.validate_url("https://example.com/%2fadmin"))
        self.assertFalse(scope.validate_url("https://example.com/a\\b"))

    def test_private_subdomain_is_refused_but_apex_stays_allowed(self):
        def private_only(host, *, allow_resolution=True):
            return host == "internal.example.com"

        with patch(
            "reconx.modules.web.scope.is_private_host",
            side_effect=private_only,
        ):
            scope = WebScope("example.com", resolve_hostnames=True)
            self.assertTrue(scope.validate_url("https://example.com/"))
            self.assertFalse(
                scope.validate_url("https://internal.example.com/")
            )

    def test_explicit_private_target_is_allowed(self):
        scope = WebScope("http://127.0.0.1:8000/")
        self.assertTrue(scope.validate_url("http://127.0.0.1:8000/admin"))
        self.assertFalse(scope.validate_url("http://127.0.0.2:8000/"))
        self.assertFalse(scope.allow_subdomains)

        local = WebScope("http://localhost:9000/")
        self.assertTrue(local.validate_url("http://localhost:9000/"))
        self.assertFalse(local.allow_subdomains)

    def test_redirect_resolution_never_leaves_scope(self):
        scope = WebScope("example.com", resolve_hostnames=False)
        self.assertEqual(
            scope.resolve_redirect(
                "https://example.com/a", "/b"
            ),
            "https://example.com/b",
        )
        self.assertIsNone(
            scope.resolve_redirect(
                "https://example.com/a", "https://evil.test/b"
            )
        )
        self.assertIsNone(
            scope.resolve_redirect(
                "https://example.com/a", "https://user:pass@example.com/b"
            )
        )
        self.assertIsNone(
            scope.resolve_redirect(
                "https://example.com/a", "https://example.com/\\evil"
            )
        )

    def test_filter_seeds_normalizes_and_deduplicates(self):
        scope = WebScope("example.com", resolve_hostnames=False)
        seeds = scope.filter_seeds([
            "https://example.com",
            "https://example.com/",
            "https://api.example.com/x#fragment",
            "https://evil.test/",
            "not a url",
        ])
        self.assertEqual(
            seeds,
            ["https://example.com/", "https://api.example.com/x"],
        )


class TestHttpClientSafety(unittest.TestCase):
    def make_client(self, transport, **kwargs):
        scope = WebScope("https://example.com", resolve_hostnames=False)
        options = {
            "max_requests": 10,
            "delay": 0.0,
            "max_response_bytes": 10,
            "transport": transport,
            "sleeper": lambda seconds: None,
        }
        options.update(kwargs)
        return WebHttpClient(scope, **options)

    def test_safe_methods_scope_and_browser_accept(self):
        calls = []

        def transport(method, url, headers, timeout, verify_tls, max_bytes):
            calls.append((method, url, headers))
            return 200, {"content-type": "text/html"}, b"ok"

        client = self.make_client(transport)
        result = client.get("https://example.com/page")
        self.assertEqual(result.status, 200)
        self.assertEqual(calls[0][0], "GET")
        headers = calls[0][2]
        self.assertIn("text/html", headers["Accept"])
        self.assertEqual(headers["User-Agent"], "reconx-web/1.0")

        blocked = client.request("POST", "https://example.com/page")
        self.assertEqual(blocked.error, "UNSAFE_METHOD_BLOCKED")
        self.assertEqual(len(calls), 1)

        outside = client.get("https://evil.test/")
        self.assertEqual(outside.error, "OUT_OF_SCOPE")
        self.assertEqual(len(calls), 1)

    def test_redirects_are_validated_and_limited_to_scope(self):
        calls = []

        def transport(method, url, headers, timeout, verify_tls, max_bytes):
            calls.append(url)
            if url.endswith("/start"):
                return 302, {"location": "/next"}, b""
            if url.endswith("/blocked"):
                return 302, {"location": "https://evil.test/x"}, b""
            if url.endswith("/private"):
                return 302, {"location": "http://127.0.0.1/admin"}, b""
            return 200, {"content-type": "text/html"}, b"done"

        client = self.make_client(transport)

        followed = client.get("https://example.com/start")
        self.assertEqual(followed.status, 200)
        self.assertEqual(followed.final_url, "https://example.com/next")
        self.assertEqual(
            followed.redirect_chain, ["https://example.com/next"]
        )

        blocked = client.get("https://example.com/blocked")
        self.assertEqual(blocked.error, "BLOCKED_REDIRECT")
        self.assertEqual(blocked.blocked_redirect, "https://evil.test/x")

        private = client.get("https://example.com/private")
        self.assertEqual(private.error, "BLOCKED_REDIRECT")

    def test_budget_and_response_cap(self):
        def transport(method, url, headers, timeout, verify_tls, max_bytes):
            return 200, {"content-type": "text/html"}, b"0123456789ABCDEF", True

        client = self.make_client(transport, max_response_bytes=10)
        result = client.get("https://example.com/big")
        self.assertEqual(result.error, "RESPONSE_TOO_LARGE")
        self.assertEqual(len(result.body), 10)

        exhausted = self.make_client(
            lambda method, url, headers, timeout, verify_tls, max_bytes:
                (200, {}, b"ok"),
            max_requests=1,
        )
        self.assertEqual(
            exhausted.get("https://example.com/one").status, 200
        )
        second = exhausted.get("https://example.com/two")
        self.assertEqual(second.error, "MAX_REQUESTS_EXCEEDED")
        self.assertEqual(exhausted.request_count, 1)

    def test_reservation_pacing_uses_sleeper(self):
        def transport(method, url, headers, timeout, verify_tls, max_bytes):
            return 200, {}, b"ok"

        sleeps = []
        client = self.make_client(
            transport, delay=0.5, max_requests=5,
            sleeper=sleeps.append,
        )
        client.get("https://example.com/one")
        client.get("https://example.com/two")
        self.assertTrue(sleeps)
        self.assertGreater(sleeps[0], 0)
        self.assertLessEqual(sleeps[0], 0.6)


class FakeBlockedClient:
    def __init__(self):
        self.scope = WebScope("https://example.com", resolve_hostnames=False)
        self.budget_exhausted = False
        self.get_calls = 0

    def get(self, url):
        self.get_calls += 1
        raise AssertionError("out-of-scope URL must never be requested")


class TestDiscoverySafety(unittest.TestCase):
    def test_sitemaps_and_security_txt_skip_out_of_scope(self):
        client = FakeBlockedClient()
        sitemaps = discover_sitemaps(
            client, ["https://evil.test"], max_sitemaps=10
        )
        self.assertEqual(sitemaps["out_of_scope"], 5)
        self.assertEqual(sitemaps["files"], [])
        self.assertEqual(client.get_calls, 0)

        security = discover_security_txt(client, ["https://evil.test"])
        self.assertEqual(
            sum(1 for attempt in security["attempts"]
                if attempt["result"] == "OUT_OF_SCOPE"),
            2,
        )
        self.assertEqual(client.get_calls, 0)

    def test_robots_stage_marks_out_of_scope_origin(self):
        events = []
        client = FakeBlockedClient()
        scope = WebScope("https://example.com", resolve_hostnames=False)
        stage = run_robots_stage(
            client, scope, ["https://evil.test"],
            lambda event, stage_name, **fields: events.append(
                (event, stage_name, fields)
            ),
        )
        self.assertEqual(client.get_calls, 0)
        self.assertEqual(stage["attempts"][0]["result"], "OUT_OF_SCOPE")
        self.assertEqual(stage["status"], "COMPLETED")


class TestExternalToolSafety(unittest.TestCase):
    def test_katana_missing_is_not_an_error_to_install(self):
        scope = WebScope("example.com", resolve_hostnames=False)
        with patch("reconx.modules.web.crawl.shutil.which",
                   return_value=None):
            result = run_katana(scope, ["https://example.com/"])
        self.assertFalse(result["available"])
        self.assertEqual(result["error"], "KATANA_NOT_FOUND")
        self.assertEqual(result["urls"], [])

    def test_katana_output_is_scope_filtered(self):
        lines = "\n".join([
            json.dumps({
                "request": {"endpoint": "https://example.com/app",
                            "method": "GET", "source": "seed"},
                "response": {"status_code": 200,
                             "headers": {"content_type": "text/html"},
                             "technologies": ["React"]},
            }),
            json.dumps({
                "request": {"endpoint": "https://evil.test/x"},
            }),
            "not json",
        ])

        class Process:
            returncode = 0

            def communicate(self, timeout=None):
                return lines, ""

        scope = WebScope("example.com", resolve_hostnames=False)
        with patch("reconx.modules.web.crawl.shutil.which",
                   return_value="/usr/bin/katana"):
            with patch("reconx.modules.web.crawl.subprocess.Popen",
                       return_value=Process()) as popen:
                result = run_katana(
                    scope, ["https://example.com/"], depth=2
                )

        command = popen.call_args.args[0]
        self.assertIn("-jsonl", command)
        self.assertIn("-silent", command)
        self.assertEqual(result["url_count"], 1)
        self.assertEqual(result["urls"][0]["url"], "https://example.com/app")
        self.assertEqual(result["dropped_out_of_scope"], 1)
        self.assertEqual(result["malformed_lines"], 1)
        self.assertFalse(result["partial"])

    def test_jsluice_missing_is_graceful(self):
        with patch("reconx.modules.web.js.jsluice.shutil.which",
                   return_value=None):
            result = run_jsluice([])
        self.assertFalse(result["available"])
        self.assertEqual(result["error"], "JSLUICE_NOT_FOUND")
        self.assertEqual(result["endpoints"], [])

    def test_jsluice_timeout_is_partial_not_fatal(self):
        resource = {
            "key": "https://example.com/app.js",
            "url": "https://example.com/app.js",
            "content": 'fetch("/api/v1/x")',
        }
        errors = {"error": "JSLUICE_TIMEOUT", "detail": "jsluice exceeded 5s"}
        with patch("reconx.modules.web.js.jsluice.shutil.which",
                   return_value="/usr/bin/jsluice"):
            with patch(
                "reconx.modules.web.js.jsluice._invoke",
                side_effect=[("", errors), ("", None)],
            ):
                result = run_jsluice([resource], timeout=5)

        self.assertTrue(result["available"])
        self.assertTrue(result["partial"])
        self.assertEqual(result["error"], "JSLUICE_TIMEOUT")
        self.assertEqual(result["endpoints"], [])

    def test_crawl_site_disables_katana_by_default_when_missing(self):
        class Result:
            status = 200
            content_type = "text/html"
            text = "<html><title>ok</title></html>"
            error = None
            error_detail = None
            final_url = "https://example.com/"
            method = "GET"

        class Client:
            timeout = 1.0
            budget_exhausted = False

            def get(self, url):
                return Result()

        scope = WebScope("example.com", resolve_hostnames=False)
        with patch("reconx.modules.web.crawl.katana_available",
                   return_value=False):
            result = crawl_site(
                Client(), scope, ["https://example.com/"],
                depth=0, max_pages=1, use_katana=True,
            )
        self.assertEqual(result["engines"], ["native"])
        self.assertFalse(result["katana"]["available"])


if __name__ == "__main__":
    unittest.main()
