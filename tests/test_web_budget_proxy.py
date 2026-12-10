"""Shared request budget + local rate-limiting proxy (real sockets)."""

import http.client
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from reconx.modules.web import crawl as crawl_mod
from reconx.modules.web.budget import (
    RateLimitProxy,
    RequestBudgetCoordinator,
)
from reconx.modules.web.discovery import crawl_stage as crawl_stage_mod
from reconx.modules.web.scope import WebScope


class _OriginHandler(BaseHTTPRequestHandler):
    hits = 0

    def do_GET(self):
        type(self).hits += 1
        body = b"origin-ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class _Origin:
    def __enter__(self):
        _OriginHandler.hits = 0
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _OriginHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    @property
    def base(self):
        return f"http://127.0.0.1:{self.port}"


def _proxied_get(proxy_url, url):
    # Speak absolute-form proxy HTTP directly: urllib would honor
    # no_proxy environment settings and bypass loopback proxies.
    proxy_port = int(proxy_url.rsplit(":", 1)[1])
    conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=5)
    try:
        conn.request("GET", url)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


class TestCoordinator(unittest.TestCase):
    def test_hard_cap_is_shared_across_engines(self):
        coordinator = RequestBudgetCoordinator(5)
        results = [coordinator.reserve("native") for _ in range(3)]
        results += [coordinator.reserve("katana") for _ in range(3)]
        self.assertEqual(results, [True, True, True, True, True, False])
        snapshot = coordinator.snapshot()
        self.assertEqual(snapshot["consumed"], 5)
        self.assertEqual(snapshot["remaining"], 0)
        self.assertEqual(
            snapshot["by_engine"], {"katana": 2, "native": 3})

    def test_concurrent_reserves_never_exceed_cap(self):
        coordinator = RequestBudgetCoordinator(50)

        def worker():
            while coordinator.reserve("katana"):
                pass

        threads = [threading.Thread(target=worker) for _ in range(10)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(coordinator.snapshot()["consumed"], 50)

    def test_token_bucket_acquire_waits_for_rate(self):
        coordinator = RequestBudgetCoordinator(
            100, proxied_rate_per_sec=20.0, proxied_burst=1)
        started = time.monotonic()
        for _ in range(4):
            self.assertTrue(coordinator.acquire("katana", timeout=5))
        elapsed = time.monotonic() - started
        # Burst of 1, then 3 more at 20/s => at least ~0.1s of waits.
        self.assertGreaterEqual(elapsed, 0.08)


class TestProxyHttp(unittest.TestCase):
    def test_http_requests_are_counted_and_capped(self):
        with _Origin() as origin:
            coordinator = RequestBudgetCoordinator(3)
            scope = WebScope(origin.base, resolve_hostnames=False)
            proxy = RateLimitProxy(coordinator, scope)
            proxy_url = proxy.start()
            try:
                for _ in range(3):
                    status, body = _proxied_get(
                        proxy_url, origin.base + "/x")
                    self.assertEqual(status, 200)
                    self.assertEqual(body, b"origin-ok")
                status, _body = _proxied_get(proxy_url, origin.base + "/x")
                self.assertEqual(status, 503)
            finally:
                proxy.stop()
            self.assertEqual(_OriginHandler.hits, 3)
            snapshot = coordinator.snapshot()
            self.assertEqual(snapshot["by_engine"], {"katana": 3})

    def test_out_of_scope_host_is_refused_before_budget(self):
        with _Origin() as origin:
            coordinator = RequestBudgetCoordinator(10)
            scope = WebScope("https://example.com",
                             resolve_hostnames=False)
            proxy = RateLimitProxy(coordinator, scope)
            proxy_url = proxy.start()
            try:
                status, _body = _proxied_get(proxy_url, origin.base + "/x")
                self.assertEqual(status, 403)
            finally:
                proxy.stop()
            self.assertEqual(coordinator.snapshot()["consumed"], 0)
            self.assertEqual(_OriginHandler.hits, 0)

    def test_native_reservations_share_the_same_cap(self):
        with _Origin() as origin:
            coordinator = RequestBudgetCoordinator(5)
            self.assertTrue(coordinator.reserve("native"))
            self.assertTrue(coordinator.reserve("native"))
            scope = WebScope(origin.base, resolve_hostnames=False)
            proxy = RateLimitProxy(coordinator, scope)
            proxy_url = proxy.start()
            try:
                for _ in range(3):
                    status, _b = _proxied_get(proxy_url, origin.base + "/x")
                    self.assertEqual(status, 200)
                status, _b = _proxied_get(proxy_url, origin.base + "/x")
                self.assertEqual(status, 503)
            finally:
                proxy.stop()
            snapshot = coordinator.snapshot()
            self.assertEqual(snapshot["consumed"], 5)
            self.assertEqual(
                snapshot["by_engine"], {"katana": 3, "native": 2})

    def test_connect_tunnel_forwards_and_counts_connection(self):
        with _Origin() as origin:
            coordinator = RequestBudgetCoordinator(10)
            scope = WebScope(origin.base, resolve_hostnames=False)
            proxy = RateLimitProxy(coordinator, scope)
            proxy_url = proxy.start()
            proxy_port = int(proxy_url.rsplit(":", 1)[1])
            try:
                with socket.create_connection(
                        ("127.0.0.1", proxy_port), timeout=5) as sock:
                    sock.sendall(
                        f"CONNECT 127.0.0.1:{origin.port} HTTP/1.1\r\n"
                        "Host: 127.0.0.1\r\n\r\n".encode())
                    response = b""
                    while b"\r\n\r\n" not in response:
                        response += sock.recv(4096)
                    self.assertIn(b"200", response.splitlines()[0])
                    sock.sendall(
                        b"GET /tunneled HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        b"Connection: close\r\n\r\n")
                    body = b""
                    while True:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        body += chunk
                    self.assertIn(b"origin-ok", body)
            finally:
                proxy.stop()
            stats = coordinator.snapshot()
            self.assertEqual(stats["consumed"], 1)
            self.assertEqual(stats["by_engine"], {"katana": 1})


class TestKatanaProxyWiring(unittest.TestCase):
    def test_run_katana_adds_proxy_flag(self):
        commands = []
        call_kwargs = []

        class Process:
            returncode = 0

            def communicate(self, timeout=None):
                return "", ""

        def fake_popen(command, **kwargs):
            commands.append(command)
            call_kwargs.append(kwargs)
            return Process()

        scope = WebScope("https://example.com", resolve_hostnames=False)
        with patch.object(crawl_mod.shutil, "which",
                          return_value="/usr/bin/katana"), \
                patch.object(crawl_mod.subprocess, "Popen",
                             side_effect=fake_popen):
            result = crawl_mod.run_katana(
                scope, ["https://example.com/"], depth=1, max_pages=5,
                proxy_url="http://127.0.0.1:18080")
        self.assertEqual(result["error"], None)
        self.assertIn("-proxy", commands[0])
        index = commands[0].index("-proxy")
        self.assertEqual(commands[0][index + 1], "http://127.0.0.1:18080")
        # NO_PROXY is cleared for the child so Go's proxy resolution
        # cannot bypass the rate-limiting proxy.
        env = call_kwargs[0].get("env") or {}
        self.assertEqual(env.get("NO_PROXY"), "")
        self.assertEqual(env.get("no_proxy"), "")

    def test_crawl_stage_starts_and_stops_proxy(self):
        captured = {}

        def fake_crawl_site(*_args, **kwargs):
            captured.update(kwargs)
            return {
                "engines": ["native", "katana"],
                "pages": [], "failures": [],
                "native": {}, "discovered_urls": [],
                "katana": {"available": True, "partial": False,
                           "error": None, "urls": []},
                "partial": False,
            }

        coordinator = RequestBudgetCoordinator(50)
        scope = WebScope("https://example.com", resolve_hostnames=False)
        client = type("C", (), {"budget_exhausted": False})()
        with patch.object(crawl_stage_mod, "crawl_site",
                          side_effect=fake_crawl_site):
            outcome = crawl_stage_mod.run_crawl_stage(
                client, scope, ["https://example.com/"],
                depth=1, max_pages=10, concurrency=2, timeout=5,
                use_katana=True, emit=lambda *a, **k: None, errors=[],
                budget_coordinator=coordinator,
            )
        self.assertTrue(
            captured["proxy_url"].startswith("http://127.0.0.1:"))
        proxy_port = int(captured["proxy_url"].rsplit(":", 1)[1])
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", proxy_port), timeout=1)
        self.assertIn("budget", outcome["result"])
        self.assertTrue(
            outcome["result"]["katana"]["proxy"]["enabled"])


if __name__ == "__main__":
    unittest.main()
