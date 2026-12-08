"""Centralized, conservative HTTP client for API Mode.

Stdlib only (matching ReconX's existing ``urllib`` usage). Manual
redirect following so every hop is scope-validated; cross-host
redirects are refused, never silently followed to unrelated hosts.
Safe methods only are used by the discovery layers -- this client
itself refuses non-GET/HEAD unless explicitly overridden by a caller
that owns that decision.
"""

from __future__ import annotations

import logging
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from reconx.modules.api.scope import ApiScope

logger = logging.getLogger(__name__)

SAFE_METHODS = ("GET", "HEAD")
_REDIRECT_STATUSES = (301, 302, 303, 307, 308)
_MAX_REDIRECTS = 5


def classify_status(status: Optional[int]) -> str:
    if status is None:
        return "NO_RESPONSE"
    if 200 <= status < 300:
        return "OK"
    if 300 <= status < 400:
        return "REDIRECT"
    if status == 401:
        return "AUTH_REQUIRED"
    if status == 403:
        return "FORBIDDEN"
    if status == 404:
        return "NOT_FOUND"
    if status == 405:
        return "METHOD_NOT_ALLOWED"
    if status == 429:
        return "RATE_LIMITED"
    if 400 <= status < 500:
        return "CLIENT_ERROR"
    if 500 <= status < 600:
        return "SERVER_ERROR"
    return "UNKNOWN"


def classify_error(error: Any) -> str:
    """Map transport exceptions/statuses to a stable error category."""
    if error is None:
        return "NONE"
    if isinstance(error, str):
        return error
    name = type(error).__name__
    text = str(error).lower()
    if isinstance(error, TimeoutError) or "timed out" in text or "timeout" in text:
        return "TIMEOUT"
    if isinstance(error, ssl.SSLError) or "ssl" in text or "certificate" in text:
        return "TLS_ERROR"
    if isinstance(error, urllib.error.URLError):
        reason = getattr(error, "reason", None)
        if isinstance(reason, ssl.SSLError):
            return "TLS_ERROR"
        if isinstance(reason, TimeoutError):
            return "TIMEOUT"
        return "CONNECTION_ERROR"
    if name in ("ConnectionError", "NewConnectionError"):
        return "CONNECTION_ERROR"
    if isinstance(error, OSError):
        return "CONNECTION_ERROR"
    return "CONNECTION_ERROR"


@dataclass
class HttpResult:
    method: str
    url: str
    status: Optional[int] = None
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    error: Optional[str] = None          # stable category, e.g. TIMEOUT
    error_detail: Optional[str] = None   # human detail (never a token)
    final_url: str = ""
    redirect_chain: list[str] = field(default_factory=list)
    blocked_redirect: Optional[str] = None

    @property
    def classification(self) -> str:
        if self.error:
            return self.error
        return classify_status(self.status)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="ignore") if self.body else ""

    @property
    def content_type(self) -> str:
        return (self.headers.get("content-type") or "").split(";")[0].strip().lower()

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "url": self.url,
            "final_url": self.final_url or self.url,
            "status": self.status,
            "classification": self.classification,
            "content_type": self.content_type or None,
            "headers": {k: v for k, v in self.headers.items()
                        if k.lower() != "authorization"},
            "error": self.error,
            "error_detail": self.error_detail,
            "redirect_chain": list(self.redirect_chain),
            "blocked_redirect": self.blocked_redirect,
            "body_size": len(self.body),
        }


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, _req, _fp, _code, _msg, _headers, _newurl
    ):
        return None  # surfaced as HTTPError; client follows manually


def _urllib_transport(method: str, url: str, headers: dict[str, str],
                      timeout: float, verify_tls: bool,
                      max_bytes: int) -> tuple[Optional[int], dict[str, str], bytes]:
    request = urllib.request.Request(url, method=method, headers=headers)
    opener = _opener_for(verify_tls)
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(max_bytes + 1) if method != "HEAD" else b""
            hdrs = {k.lower(): v for k, v in response.headers.items()}
            return response.status, hdrs, body[:max_bytes], len(body) > max_bytes
    except urllib.error.HTTPError as error:
        try:
            raw = error.read(max_bytes + 1) if method != "HEAD" else b""
        except Exception:
            raw = b""
        finally:
            error.close()  # release the socket; HTTPError holds a response
        hdrs = {k.lower(): v for k, v in (error.headers.items() if error.headers else [])}
        return error.code, hdrs, raw[:max_bytes], len(raw) > max_bytes


# TLS contexts are safe to share between threads and expensive to
# build; openers keep per-thread connection-handler state.  Both caches
# are keyed by the constructor identity so a test double (or a future
# implementation) never receives a stale object.
_CONTEXT_LOCK = threading.Lock()
_TLS_CONTEXTS: dict[tuple[object, bool], ssl.SSLContext] = {}
_OPENER_STATE = threading.local()


def _tls_context(verify_tls: bool) -> ssl.SSLContext:
    creator = ssl.create_default_context
    key = (creator, bool(verify_tls))
    with _CONTEXT_LOCK:
        context = _TLS_CONTEXTS.get(key)
        if context is None:
            context = creator()
            if not verify_tls:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            _TLS_CONTEXTS[key] = context
    return context


def _opener_for(verify_tls: bool) -> urllib.request.OpenerDirector:
    builder = urllib.request.build_opener
    context = _tls_context(verify_tls)
    cached = getattr(_OPENER_STATE, "opener", None)
    if (
        cached is not None
        and cached[0] is builder
        and cached[1] is context
    ):
        return cached[2]
    opener = builder(
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=context),
    )
    _OPENER_STATE.opener = (builder, context, opener)
    return opener


class ApiHttpClient:
    """Scope-checked, budgeted, rate-limited HTTP client.

    ``transport(method, url, headers, timeout, verify_tls, max_bytes)``
    may be injected (tests); it returns ``(status, headers, body)`` or
    ``(status, headers, body, truncated)``. The default transport uses
    urllib with redirects disabled so this client can validate hops.
    """

    def __init__(self, scope: ApiScope, *, max_requests: int = 100,
                 timeout: float = 10.0, delay: float = 0.5,
                 max_response_bytes: int = 1_000_000,
                 verify_tls: bool = True, token: Optional[str] = None,
                 transport: Optional[Callable[..., Any]] = None,
                 sleeper: Callable[[float], None] = time.sleep,
                 user_agent: str = "reconx-api/1.0"):
        if max_requests < 1:
            raise ValueError("max_requests must be >= 1")
        if timeout <= 0:
            raise ValueError("timeout must be > 0")
        if delay < 0:
            raise ValueError("delay must be >= 0")
        self.scope = scope
        self.max_requests = int(max_requests)
        self.timeout = float(timeout)
        self.delay = float(delay)
        self.max_response_bytes = int(max_response_bytes)
        self.verify_tls = bool(verify_tls)
        self._token = token  # never logged/stored in results
        self._transport = transport or _urllib_transport
        self._sleeper = sleeper
        self._user_agent = user_agent
        self.request_count = 0
        self._lock = threading.Lock()

    def _reserve_slot(self) -> bool:
        """Reserve one request slot, or return False when the budget is
        exhausted.  Subclasses may implement a different pacing policy;
        the lock keeps concurrent callers honest about the hard cap."""
        with self._lock:
            if self.request_count >= self.max_requests:
                return False
            if self.request_count > 0 and self.delay:
                self._sleeper(self.delay)
            self.request_count += 1
            return True

    @property
    def budget_exhausted(self) -> bool:
        return self.request_count >= self.max_requests

    @property
    def token_provided(self) -> bool:
        return bool(self._token)

    def _headers(self, extra: Optional[dict[str, str]]) -> dict[str, str]:
        headers = {"User-Agent": self._user_agent, "Accept": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        if extra:
            for key, value in extra.items():
                if key.lower() == "authorization" and self._token:
                    continue  # env token wins; never echo caller tokens
                headers[key] = value
        return headers

    def request(self, method: str, url: str, *,
                headers: Optional[dict[str, str]] = None,
                is_initial: bool = False,
                max_bytes: Optional[int] = None) -> HttpResult:
        method = method.upper()
        limit = (
            self.max_response_bytes
            if max_bytes is None else max(1, int(max_bytes))
        )
        result = HttpResult(method=method, url=url, final_url=url)
        if method not in SAFE_METHODS:
            result.error = "UNSAFE_METHOD_BLOCKED"
            result.error_detail = f"{method} is not a safe discovery method"
            return result
        if not self.scope.validate_url(url, is_initial=is_initial):
            result.error = "OUT_OF_SCOPE"
            result.error_detail = "URL is outside the authorized API scope"
            return result

        current_url = url
        for hop in range(_MAX_REDIRECTS + 1):
            if not self._reserve_slot():
                result.error = "MAX_REQUESTS_EXCEEDED"
                result.error_detail = "request budget exhausted"
                result.final_url = current_url
                return result
            try:
                raw = self._transport(method, current_url,
                                      self._headers(headers),
                                      self.timeout, self.verify_tls,
                                      limit)
            except Exception as error:  # transport errors are classified, not raised
                result.error = classify_error(error)
                result.error_detail = str(error)[:300]
                result.final_url = current_url
                return result

            status, resp_headers, body = raw[0], raw[1] or {}, raw[2] or b""
            truncated = bool(raw[3]) if len(raw) > 3 else len(body) > limit
            if isinstance(body, str):
                body = body.encode("utf-8", errors="ignore")
            body = body[:limit]
            norm_headers = {str(k).lower(): str(v) for k, v in dict(resp_headers).items()}
            result.status = int(status) if status is not None else None
            result.headers = norm_headers
            result.body = body if method != "HEAD" else b""
            result.final_url = current_url
            if truncated:
                result.error = "RESPONSE_TOO_LARGE"
                result.error_detail = "response exceeded size limit; body truncated"
                return result

            if result.status in _REDIRECT_STATUSES:
                location = norm_headers.get("location")
                if not location:
                    return result
                resolved = self.scope.resolve_redirect(current_url, location)
                if resolved is None:
                    result.error = "BLOCKED_REDIRECT"
                    result.blocked_redirect = location
                    result.error_detail = "redirect target is outside authorized scope"
                    result.redirect_chain.append(location)
                    return result
                if hop == _MAX_REDIRECTS:
                    result.error = "TOO_MANY_REDIRECTS"
                    result.error_detail = "redirect limit exceeded"
                    return result
                result.redirect_chain.append(resolved)
                # 303 turns any method into GET; we only send GET/HEAD.
                current_url = resolved
                continue
            return result
        result.error = "TOO_MANY_REDIRECTS"
        return result

    def get(self, url: str, **kwargs) -> HttpResult:
        return self.request("GET", url, **kwargs)

    def head(self, url: str, **kwargs) -> HttpResult:
        return self.request("HEAD", url, **kwargs)
