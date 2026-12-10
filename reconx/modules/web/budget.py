"""Shared request-budget coordination for web discovery.

Katana runs as a separate process and cannot share the Python HTTP
client's in-process counter, so the crawl runs behind a *local
rate-limiting egress proxy*: a loopback HTTP forward proxy owned by
this process.  Katana is pointed at it with ``-proxy``; every plain
HTTP request it makes arrives at the proxy as an absolute-form
request, and every HTTPS connection arrives as a ``CONNECT``.  Both
shapes reserve from one :class:`RequestBudgetCoordinator`, which the
native Python client also reserves from -- so the configured
``max_requests`` is a single hard cap across both engines instead of
each engine spending it independently.

Honest limits of the enforcement (documented, not claimed away):

* HTTPS inner requests are invisible inside the TLS tunnel: the
  proxy counts and rate-limits *connections* (``CONNECT``), not the
  requests inside them.  Per-request pacing inside tunnels remains
  Katana's own ``-rl`` limiter, which is set from the same allocated
  rate.  Page/crawl budgets (``-mdp`` and the native split) bound
  tunnelled volume on top of that.
* The native client's pacing stays its reservation-delay slot
  mechanism; the coordinator's token bucket rate-limits the proxied
  (Katana) side only.  The shared hard cap is the aggregate-volume
  enforcement for both.

The proxy binds loopback only, lives for one crawl, validates every
destination host against the web scope, and never originates
requests of its own beyond forwarding what an engine asked for.
"""

from __future__ import annotations

import http.client
import logging
import select
import socket
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

PROXY_ENGINE = "katana"
NATIVE_ENGINE = "native"


class RequestBudgetCoordinator:
    """One hard request cap + one proxied-traffic token bucket.

    ``reserve(engine)`` is non-blocking (used by the native client);
    ``acquire(engine, timeout)`` waits for a bucket token (used by
    the proxy threads).  Both count against the same total cap, so
    concurrent crawlers cannot independently exceed the aggregate
    budget.  Thread-safe.
    """

    def __init__(
        self,
        total_requests: int,
        *,
        proxied_rate_per_sec: Optional[float] = None,
        proxied_burst: Optional[int] = None,
    ) -> None:
        self.total_requests = max(0, int(total_requests))
        self._rate = (
            float(proxied_rate_per_sec)
            if proxied_rate_per_sec and proxied_rate_per_sec > 0
            else None
        )
        burst = proxied_burst
        if burst is None and self._rate is not None:
            burst = max(1, int(self._rate))
        self._burst = float(burst) if burst is not None else None
        self._tokens = float(burst) if burst is not None else 0.0
        self._lock = threading.Lock()
        self._consumed = 0
        self._by_engine: Counter[str] = Counter()
        self._last_refill = time.monotonic()

    # -- internals ----------------------------------------------------
    def _refill_locked(self, now: float) -> None:
        if self._rate is None or self._burst is None:
            return
        elapsed = now - self._last_refill
        if elapsed > 0:
            self._tokens = min(
                self._burst, self._tokens + elapsed * self._rate
            )
            self._last_refill = now

    def _take_locked(self, engine: str, *, use_token: bool) -> bool:
        if self._consumed >= self.total_requests:
            return False
        if use_token and self._rate is not None:
            self._refill_locked(time.monotonic())
            if self._tokens < 1.0:
                return False
            self._tokens -= 1.0
        self._consumed += 1
        self._by_engine[engine] += 1
        return True

    # -- public API ---------------------------------------------------
    def reserve(self, engine: str) -> bool:
        """Non-blocking: count one request if budget remains."""
        with self._lock:
            return self._take_locked(engine, use_token=False)

    def acquire(self, engine: str, timeout: Optional[float] = 30.0) -> bool:
        """Count one request, waiting for a proxied-rate token.

        Returns False immediately once the hard cap is exhausted;
        otherwise waits up to ``timeout`` seconds for a token (no
        waiting at all when no rate is configured).
        """
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            with self._lock:
                if self._consumed >= self.total_requests:
                    return False
                if self._take_locked(engine, use_token=True):
                    return True
                if self._rate is None:
                    return False
                self._refill_locked(time.monotonic())
                deficit = 1.0 - self._tokens
                wait = deficit / self._rate if self._rate > 0 else 0.05
            if deadline is not None and time.monotonic() >= deadline:
                return False
            time.sleep(min(max(wait, 0.001), 0.25))

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            self._refill_locked(time.monotonic())
            return {
                "total_budget": self.total_requests,
                "consumed": self._consumed,
                "remaining": max(
                    0, self.total_requests - self._consumed),
                "by_engine": dict(sorted(self._by_engine.items())),
                "proxied_rate_per_sec": self._rate,
                "proxied_burst": (
                    int(self._burst) if self._burst is not None else None),
                "proxied_tokens_available": (
                    round(self._tokens, 2)
                    if self._rate is not None else None),
            }


def _host_in_scope(scope: Any, host: str) -> bool:
    """Duck-typed scope check: WebScope.host_in_scope preferred."""
    checker = getattr(scope, "host_in_scope", None)
    if checker is not None:
        try:
            return bool(checker(host))
        except Exception:
            return False
    validator = getattr(scope, "validate_url", None)
    if validator is not None:
        try:
            return bool(validator(f"https://{host}/"))
        except Exception:
            return False
    return True


class _ProxyHandler(BaseHTTPRequestHandler):
    """Forward-proxy handler; coordinator/scope hang off the server."""

    protocol_version = "HTTP/1.1"

    # -- plumbing -----------------------------------------------------
    @property
    def _server(self) -> "_ProxyServer":  # noqa: F821 - runtime type
        return self.server  # type: ignore[return-value]

    def log_message(self, format: str, *args: Any) -> None:
        logger.debug("proxy: " + format, *args)

    def _respond_simple(self, status: int, text: str) -> None:
        body = text.encode("utf-8", errors="ignore")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except OSError:
            pass
        self.close_connection = True

    def _gate(self, host: str) -> bool:
        """Scope + budget gate. True when the request may proceed."""
        server = self._server
        if not _host_in_scope(server.scope, host):
            server.bump("denied_scope")
            self._respond_simple(403, "reconx proxy: host out of scope\n")
            return False
        if not server.coordinator.acquire(PROXY_ENGINE, timeout=30.0):
            server.bump("denied_budget")
            self._respond_simple(
                503, "reconx proxy: request budget exhausted\n")
            return False
        return True

    # -- HTTPS tunnels --------------------------------------------------
    def do_CONNECT(self) -> None:
        server = self._server
        authority = (self.path or "").strip()
        host, _, port_text = authority.rpartition(":")
        try:
            port = int(port_text) if port_text else 443
        except ValueError:
            self._respond_simple(400, "reconx proxy: bad CONNECT\n")
            return
        host = host.strip("[]")
        if not host or not self._gate(host):
            return
        server.bump("connect_tunnels")
        try:
            upstream = socket.create_connection((host, port), timeout=15)
        except OSError as error:
            self._respond_simple(
                502, f"reconx proxy: upstream connect failed: {error}\n")
            return
        try:
            self.send_response(200, "Connection Established")
            self.send_header("Proxy-Connection", "close")
            self.end_headers()
            self._tunnel(upstream)
        except OSError:
            pass
        finally:
            try:
                upstream.close()
            except OSError:
                pass
        self.close_connection = True

    def _tunnel(self, upstream: socket.socket) -> None:
        client = self.connection
        sockets = [client, upstream]
        try:
            while True:
                readable, _, _ = select.select(sockets, [], [], 120)
                if not readable:
                    return
                for sock in readable:
                    data = sock.recv(65536)
                    if not data:
                        return
                    peer = upstream if sock is client else client
                    peer.sendall(data)
                    self._server.bump_bytes(len(data))
        except (OSError, ValueError):
            return

    # -- plain-HTTP absolute-form requests -----------------------------
    def _proxy_http(self, method: str) -> None:
        server = self._server
        target = (self.path or "").strip()
        if not target.lower().startswith(("http://", "https://")):
            self._respond_simple(
                400, "reconx proxy: absolute-form URI required\n")
            return
        parsed = urlsplit(target)
        host = parsed.hostname or ""
        if parsed.scheme.lower() == "https":
            # Plain-HTTP handling cannot speak TLS to the origin;
            # HTTPS must arrive as CONNECT (which Go does).
            self._respond_simple(
                501, "reconx proxy: use CONNECT for https\n")
            return
        if not self._gate(host):
            return
        server.bump("http_requests")
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length > 0 else None
        headers = {
            key: value for key, value in self.headers.items()
            if key.lower() not in (
                "proxy-connection", "connection", "host",
                "proxy-authorization",
            )
        }
        conn = http.client.HTTPConnection(host, port, timeout=30)
        try:
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
        except (OSError, http.client.HTTPException) as error:
            self._respond_simple(
                502, f"reconx proxy: upstream request failed: {error}\n")
            conn.close()
            return
        try:
            self.send_response(response.status, response.reason)
            for key, value in response.getheaders():
                if key.lower() in (
                    "transfer-encoding", "content-length", "connection",
                ):
                    continue
                self.send_header(key, value)
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            while True:
                chunk = response.read1(65536)
                if not chunk:
                    break
                self.wfile.write(f"{len(chunk):X}\r\n".encode())
                self.wfile.write(chunk)
                self.wfile.write(b"\r\n")
                server.bump_bytes(len(chunk))
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except (OSError, http.client.HTTPException):
            pass
        finally:
            conn.close()

    def do_GET(self) -> None:
        self._proxy_http("GET")

    def do_HEAD(self) -> None:
        self._proxy_http("HEAD")

    def do_POST(self) -> None:
        self._proxy_http("POST")

    def do_PUT(self) -> None:
        self._proxy_http("PUT")

    def do_DELETE(self) -> None:
        self._proxy_http("DELETE")

    def do_OPTIONS(self) -> None:
        self._proxy_http("OPTIONS")

    def do_PATCH(self) -> None:
        self._proxy_http("PATCH")


class _ProxyServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, coordinator, scope):
        self.coordinator = coordinator
        self.scope = scope
        self._counters: Counter[str] = Counter()
        self._counter_lock = threading.Lock()
        super().__init__(address, _ProxyHandler)

    def bump(self, name: str) -> None:
        with self._counter_lock:
            self._counters[name] += 1

    def bump_bytes(self, count: int) -> None:
        with self._counter_lock:
            self._counters["bytes_forwarded"] += int(count)

    def proxy_stats(self) -> dict[str, Any]:
        with self._counter_lock:
            return dict(sorted(self._counters.items()))


class RateLimitProxy:
    """Loopback forward proxy enforcing the shared budget.

    Lifecycle is explicit (``start``/``stop`` or context manager) so
    the listening socket never outlives the crawl it serves.
    """

    def __init__(
        self,
        coordinator: RequestBudgetCoordinator,
        scope: Any = None,
        *,
        bind: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        self.coordinator = coordinator
        self.scope = scope
        self._bind = bind
        self._port = port
        self._server: Optional[_ProxyServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def url(self) -> Optional[str]:
        if self._server is None:
            return None
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    @property
    def running(self) -> bool:
        return self._server is not None

    def start(self) -> Optional[str]:
        """Bind and serve in a daemon thread; return the proxy URL."""
        if self._server is not None:
            return self.url
        server = _ProxyServer(
            (self._bind, self._port), self.coordinator, self.scope)
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="reconx-rate-limit-proxy",
            daemon=True,
        )
        thread.start()
        self._server = server
        self._thread = thread
        logger.info("Rate-limiting proxy listening at %s", self.url)
        return self.url

    def stop(self) -> None:
        if self._server is None:
            return
        server, self._server = self._server, None
        thread, self._thread = self._thread, None
        server.shutdown()
        server.server_close()
        if thread is not None:
            thread.join(timeout=5)

    def stats(self) -> dict[str, Any]:
        if self._server is None:
            return {}
        return self._server.proxy_stats()

    def __enter__(self) -> Optional[str]:
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()
