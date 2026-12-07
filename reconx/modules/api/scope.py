"""Strict scope validation for API Mode.

The initial target is explicitly provided by the user. Every later
request (redirects, documentation references, discovered paths) must
stay on that host/scheme and under its base path, unless the URL is
exactly the initial target. Literal private/loopback/link-local IP
hosts are only reachable when they *are* the explicit initial target.
"""

from __future__ import annotations

import functools
import ipaddress
import posixpath
import re
import socket
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

_ALLOWED_SCHEMES = ("http", "https")
# Encoded dots/slashes and raw backslashes make a path's effective
# meaning server-dependent (e.g. /api/%2e%2e/admin). Such a path can
# silently leave the authorized base path, so it is never in scope.
_AMBIGUOUS_PATH = re.compile(r"%2e|%2f|%5c", re.IGNORECASE)


def _path_is_ambiguous(path: Any) -> bool:
    if not isinstance(path, str):
        return False
    return "\\" in path or bool(_AMBIGUOUS_PATH.search(path))


def normalize_path(path: Any) -> str:
    """Normalize a URL path: leading slash, no ``//``/``.``/``..``,
    no trailing slash except root. Query/fragment are dropped.
    Case is preserved (paths are case-sensitive)."""
    if not isinstance(path, str) or not path.strip():
        return "/"
    # Strip query/fragment if a full path-ish string was passed.
    path = path.split("#", 1)[0].split("?", 1)[0]
    if "://" in path:  # tolerate a full URL
        path = urlparse(path).path or "/"
    if not path.startswith("/"):
        path = "/" + path
    normalized = posixpath.normpath(path)
    normalized = re.sub(r"/+", "/", normalized)
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    return normalized


def _is_private_literal(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


@functools.lru_cache(maxsize=128)
def host_resolves_to_private(host: str) -> bool:
    """True if a hostname resolves (best effort) to a non-public IP.

    Resolution failures are *not* treated as private -- the connection
    will fail on its own. Only a successfully resolved private address
    blocks a non-initial host, guarding against DNS-based SSRF/rebinding
    style redirects without breaking offline/fake-host unit tests.
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError, OSError):
        return False
    for info in infos:
        sockaddr = info[4]
        if sockaddr and _is_private_literal(str(sockaddr[0])):
            return True
    return False


def is_private_host(host: Optional[str], *, allow_resolution: bool = True) -> bool:
    if not host:
        return False
    lowered = host.strip().lower().rstrip(".")
    if lowered in ("localhost",) or lowered.endswith(".localhost"):
        return True
    if _is_private_literal(lowered):
        return True
    if allow_resolution:
        return host_resolves_to_private(lowered)
    return False


class ScopeError(ValueError):
    """Raised when a target/URL violates API Mode scope rules."""


class ApiScope:
    """Authorized scope derived from one explicit API base URL."""

    def __init__(self, base_url: str, *, allow_private_target: bool = False,
                 resolve_hostnames: bool = True):
        if not isinstance(base_url, str) or not base_url.strip():
            raise ScopeError("API base URL must be a non-empty string")
        parsed = urlparse(base_url.strip())
        if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
            raise ScopeError(f"unsupported URL scheme: {parsed.scheme!r}")
        if not parsed.hostname:
            raise ScopeError("API base URL must include a host")
        if parsed.username or parsed.password:
            raise ScopeError("API base URL must not embed credentials")
        if _path_is_ambiguous(parsed.path):
            raise ScopeError("API base URL path contains encoded/ambiguous "
                             "separators")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ScopeError(f"invalid port in API base URL: {exc}") from exc

        self.scheme = parsed.scheme.lower()
        self.host = parsed.hostname.lower().rstrip(".")
        self.port = port or (443 if self.scheme == "https" else 80)
        self.explicit_port = port
        self.base_path = normalize_path(parsed.path or "/")
        self.base_url = self._render(self.scheme, self.host, self.explicit_port,
                                     self.base_path)
        # An explicitly supplied private/loopback *initial* target is
        # the user's authorization for that exact host; redirects to
        # any *other* private host stay blocked.
        # The explicit target always authorizes exactly itself. A private
        # initial host is therefore usable (local dev APIs), but because
        # every URL must match this host anyway, no *other* private
        # destination can ever enter scope.
        self._initial_is_private = is_private_host(
            self.host, allow_resolution=resolve_hostnames)
        self.allow_private_target = allow_private_target or self._initial_is_private

    # -- rendering ------------------------------------------------------
    @staticmethod
    def _render(scheme: str, host: str, port: Optional[int], path: str) -> str:
        host_part = f"[{host}]" if ":" in host and not host.startswith("[") else host
        netloc = host_part + (f":{port}" if port else "")
        return f"{scheme}://{netloc}{normalize_path(path)}"

    @property
    def origin(self) -> str:
        return self._render(self.scheme, self.host, self.explicit_port, "/")

    def build_url(self, path: str) -> str:
        """Join a (possibly absolute-from-host) path under the base path.

        Paths already starting with the base path are not doubled.
        """
        p = normalize_path(path)
        base = self.base_path
        if base != "/" and not (p == base or p.startswith(base + "/")):
            p = normalize_path(base.rstrip("/") + "/" + p.lstrip("/"))
        return f"{self.scheme}://{self._netloc()}{p}"

    def _netloc(self) -> str:
        host_part = f"[{self.host}]" if ":" in self.host else self.host
        return host_part + (f":{self.explicit_port}" if self.explicit_port else "")

    def join(self, url_or_path: str) -> str:
        """Resolve a possibly-relative reference against the base URL."""
        return urljoin(self.base_url.rstrip("/") + "/", url_or_path)

    # -- validation -----------------------------------------------------
    def _parse(self, url: Any) -> Optional[Any]:
        if not isinstance(url, str) or not url.strip():
            return None
        try:
            return urlparse(url.strip())
        except ValueError:
            return None

    def validate_url(self, url: str, *, is_initial: bool = False) -> bool:
        parsed = self._parse(url)
        if parsed is None or not parsed.hostname:
            return False
        if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
            return False
        if parsed.username or parsed.password:
            return False
        if _path_is_ambiguous(parsed.path):
            return False
        host = parsed.hostname.lower().rstrip(".")
        if host != self.host:
            return False
        # Scheme and port are part of the authorized origin. Without
        # this, https://host:8443/... would pass a https://host scope.
        if parsed.scheme.lower() != self.scheme:
            return False
        try:
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        except ValueError:
            return False
        if port != self.port:
            return False
        path = normalize_path(parsed.path or "/")
        if self.base_path != "/" and not (
                path == self.base_path or path.startswith(self.base_path + "/")):
            return False
        return True

    def is_in_scope(self, url: str) -> bool:
        return self.validate_url(url)

    def validate_redirect(self, from_url: str, to_url: str) -> bool:
        """A redirect may be followed only inside scope: same host,
        allowed scheme, under the base path. Cross-host redirects are
        refused outright, however public the destination looks."""
        if not isinstance(to_url, str) or not to_url.strip():
            return False
        # Resolve relative Location headers against the current URL.
        resolved = urljoin(from_url, to_url.strip())
        parsed = self._parse(resolved)
        if parsed is None or not parsed.hostname:
            return False
        if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
            return False
        host = parsed.hostname.lower().rstrip(".")
        if host != self.host:
            return False
        if parsed.username or parsed.password:
            return False
        if _path_is_ambiguous(parsed.path):
            return False
        try:
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        except ValueError:
            return False
        if port != self.port:
            return False
        path = normalize_path(parsed.path or "/")
        if self.base_path != "/" and not (
                path == self.base_path or path.startswith(self.base_path + "/")):
            return False
        return True

    def resolve_redirect(self, from_url: str, to_url: str) -> Optional[str]:
        if not self.validate_redirect(from_url, to_url):
            return None
        return urljoin(from_url, to_url.strip())

    def assert_in_scope(self, url: str, *, is_initial: bool = False) -> str:
        if not self.validate_url(url, is_initial=is_initial):
            raise ScopeError(f"URL is outside authorized API scope: {url!r}")
        return url
