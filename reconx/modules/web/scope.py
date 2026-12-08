"""Scope enforcement for web asset discovery.

A web scope is broader than API mode: an apex domain plus its
subdomains, over ``http``/``https``, on any port.  It remains strict
about destinations: no embedded credentials, no encoded/ambiguous path
separators, no cross-registered-domain redirects, and no
private/loopback/link-local address unless that exact host was the
explicit target.

The private-address rule is what prevents a subdomain from being used
as an SSRF pivot (for example ``internal.example.com`` resolving to
``127.0.0.1``): the subdomain is in *name* scope, but its resolved
address is not public, so the request is refused.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Optional
from urllib.parse import urljoin, urlsplit

from reconx.modules.api.scope import ScopeError, is_private_host
from reconx.modules.web.urls import (
    has_ambiguous_path,
    is_ip_literal,
    normalize_host,
    normalize_url,
    origin_of,
)
from reconx.utils.validator import validate_target

_ALLOWED_SCHEMES = ("http", "https")


class WebScope:
    """Authorized scope derived from a bare domain or an explicit URL."""

    def __init__(self, target: str, *, allow_subdomains: bool = True,
                 resolve_hostnames: bool = True):
        if not isinstance(target, str) or not target.strip():
            raise ScopeError("target must be a non-empty domain or URL")
        raw = target.strip()
        self.input = raw
        self.explicit_url = "://" in raw
        self.resolve_hostnames = bool(resolve_hostnames)

        if self.explicit_url:
            parsed = _parse_url(raw)
            if parsed.scheme not in _ALLOWED_SCHEMES:
                raise ScopeError(f"unsupported URL scheme: {parsed.scheme!r}")
            if not parsed.hostname:
                raise ScopeError("target URL must include a host")
            if parsed.username or parsed.password:
                raise ScopeError("target URL must not embed credentials")
            if has_ambiguous_path(parsed.path):
                raise ScopeError("target URL path contains encoded/ambiguous "
                                 "separators")
            host = normalize_host(parsed.hostname)
            if not host:
                raise ScopeError("target URL has an invalid host")
            normalized = normalize_url(raw)
            if normalized is None:
                raise ScopeError("target URL is malformed")
            self.base_domain = host
            self.seed_urls = [normalized]
            self.seed_path = parsed.path or "/"
            self.default_scheme = parsed.scheme.lower()
        else:
            lowered = raw.lower()
            is_bare_host = (
                is_ip_literal(lowered)
                or lowered == "localhost"
                or lowered.endswith(".localhost")
            )
            if not is_bare_host and not validate_target(lowered):
                raise ScopeError(
                    "target must be a bare domain, hostname, or http(s) URL"
                )
            self.base_domain = normalize_host(lowered) or lowered
            # Try HTTPS first, then HTTP: a bare domain gives no scheme
            # hint, and plenty of subdomains only answer on one of them.
            self.seed_urls = [
                f"https://{self.base_domain}/",
                f"http://{self.base_domain}/",
            ]
            self.seed_path = "/"
            self.default_scheme = "https"

        # Subdomain expansion only makes sense for named domains.
        self.allow_subdomains = bool(
            allow_subdomains
            and not is_ip_literal(self.base_domain)
            and self.base_domain != "localhost"
            and not self.base_domain.endswith(".localhost")
        )
        self._initial_is_private = is_private_host(
            self.base_domain, allow_resolution=self.resolve_hostnames
        )

    # -- properties -----------------------------------------------------
    @property
    def base_url(self) -> str:
        return self.seed_urls[0]

    @property
    def origin(self) -> str:
        return origin_of(self.base_url) or self.base_url

    # -- scope checks ---------------------------------------------------
    def host_in_scope(self, host: Optional[str]) -> bool:
        host = normalize_host(host)
        if not host:
            return False
        if host == self.base_domain:
            return True
        if not self.allow_subdomains:
            return False
        return host.endswith("." + self.base_domain)

    def _host_is_private(self, host: str) -> bool:
        if host == self.base_domain:
            return self._initial_is_private
        return is_private_host(host, allow_resolution=self.resolve_hostnames)

    def validate_url(self, url: str, *, is_initial: bool = False) -> bool:
        if not isinstance(url, str) or not url.strip():
            return False
        if "\\" in url.split("?", 1)[0]:
            return False
        try:
            parsed = urlsplit(url.strip())
        except ValueError:
            return False
        if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
            return False
        if not parsed.hostname:
            return False
        if parsed.username or parsed.password:
            return False
        if has_ambiguous_path(parsed.path):
            return False
        host = normalize_host(parsed.hostname)
        if not self.host_in_scope(host):
            return False
        try:
            parsed.port
        except ValueError:
            return False
        if self._host_is_private(host):
            return host == self.base_domain and self._initial_is_private
        return True

    def is_in_scope(self, url: str) -> bool:
        return self.validate_url(url)

    def resolve_redirect(self, from_url: str,
                         to_url: str) -> Optional[str]:
        """Resolve a redirect target only when it stays in scope."""
        if not isinstance(to_url, str) or not to_url.strip():
            return None
        local = to_url.strip()
        if "\\" in local:
            return None
        try:
            resolved = urljoin(from_url, local)
        except ValueError:
            return None
        if not self.validate_url(resolved):
            return None
        return resolved

    # -- helpers --------------------------------------------------------
    def filter_seeds(self, urls: Any) -> list[str]:
        """Normalize and scope-filter seed URLs, preserving order."""
        seen: set[str] = set()
        seeds: list[str] = []
        for url in urls or []:
            normalized = normalize_url(str(url))
            if normalized is None or not self.validate_url(normalized):
                continue
            if normalized in seen:
                continue
            seen.add(normalized)
            seeds.append(normalized)
        return seeds

    def to_dict(self) -> dict[str, Any]:
        return {
            "input": self.input,
            "base_domain": self.base_domain,
            "base_url": self.base_url,
            "allow_subdomains": self.allow_subdomains,
            "explicit_url": self.explicit_url,
            "seed_urls": list(self.seed_urls),
        }

    @staticmethod
    def is_public_address(host: str) -> bool:
        """True when a literal IP is globally routable (best effort)."""
        try:
            ip = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            return False
        return not (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        )


def _parse_url(url: str):
    try:
        return urlsplit(url.strip())
    except ValueError as exc:
        raise ScopeError(f"malformed target URL: {exc}") from exc
