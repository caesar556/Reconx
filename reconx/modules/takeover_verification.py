"""Active verification of subdomain takeover candidates.

DNS alone cannot confirm a takeover: many providers keep the CNAME
target resolving and serve an "unclaimed resource" error page.  This
module performs a conservative, read-only HTTP(S) check against a
curated fingerprint table and reports a takeover only when the CNAME
target and the response body agree on the same provider.

Only GET requests are issued.  Nothing is claimed or registered.
"""

from __future__ import annotations

import fnmatch
import logging
import socket
import ssl
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Callable, Optional
from urllib.parse import urljoin, urlsplit

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 5.0
DEFAULT_MAX_BYTES = 256 * 1024
DEFAULT_WORKERS = 10
MAX_REDIRECTS = 2
USER_AGENT = "reconx/1.0"

CHECK_CONFIRMED = "CONFIRMED"
CHECK_NOT_CONFIRMED = "NOT_CONFIRMED"
CHECK_SKIPPED = "SKIPPED"

_TLS_CONTEXT = ssl.create_default_context()
_REDIRECT_STATUSES = (301, 302, 303, 307, 308)


@dataclass(frozen=True)
class TakeoverFingerprint:
    """Provider identity plus the markers an unclaimed page returns."""

    provider: str
    cname_patterns: tuple[str, ...]
    body_markers: tuple[str, ...]
    status_codes: tuple[int, ...] = ()
    header_markers: tuple[tuple[str, str], ...] = ()

    def matches_provider(self, cname_target: str) -> bool:
        target = (cname_target or "").lower().rstrip(".")
        if not target:
            return False
        return any(
            fnmatch.fnmatchcase(
                target,
                pattern if any(char in pattern for char in "*?")
                else f"*{pattern}",
            )
            for pattern in self.cname_patterns
        )


# Conservative, provider-suffix-gated fingerprints.  A marker alone is
# never enough: the CNAME must point at the same provider, otherwise a
# generic 404 page can masquerade as a takeover (Subzy false positives).
FINGERPRINTS: tuple[TakeoverFingerprint, ...] = (
    TakeoverFingerprint(
        provider="aws_s3",
        cname_patterns=(
            "*.s3.amazonaws.com",
            "*.s3-external-1.amazonaws.com",
            "*.s3-accelerate.amazonaws.com",
            "*.s3-*.amazonaws.com",
            "*.s3.*.amazonaws.com",
        ),
        body_markers=(
            "NoSuchBucket",
            "The specified bucket does not exist",
        ),
    ),
    TakeoverFingerprint(
        provider="github_pages",
        cname_patterns=(".github.io",),
        body_markers=(
            "There isn't a GitHub Pages site here",
            "There isn’t a GitHub Pages site here",
        ),
    ),
    TakeoverFingerprint(
        provider="gitlab_pages",
        cname_patterns=(".gitlab.io",),
        body_markers=(
            "The page you're looking for could not be found",
            "The page you’re looking for could not be found",
        ),
    ),
    TakeoverFingerprint(
        provider="heroku",
        cname_patterns=(
            ".herokuapp.com",
            ".herokussl.com",
            ".herokudns.com",
        ),
        body_markers=("No such app",),
    ),
    TakeoverFingerprint(
        provider="shopify",
        cname_patterns=(".myshopify.com",),
        body_markers=("Sorry, this shop is currently unavailable",),
    ),
    TakeoverFingerprint(
        provider="bitbucket",
        cname_patterns=(".bitbucket.io",),
        body_markers=("Repository not found",),
    ),
    TakeoverFingerprint(
        provider="fastly",
        cname_patterns=(
            ".fastly.net",
            ".global.ssl.fastly.net",
            ".fastlylb.net",
        ),
        body_markers=("Fastly error: unknown domain",),
    ),
    TakeoverFingerprint(
        provider="azure_webapp",
        cname_patterns=(
            ".azurewebsites.net",
            ".cloudapp.net",
            ".cloudapp.azure.com",
            ".trafficmanager.net",
            ".azurefd.net",
        ),
        body_markers=(
            "Error 404 - Web app not found",
            "404 Web Site not found",
        ),
    ),
    TakeoverFingerprint(
        provider="pantheon",
        cname_patterns=(".pantheonsite.io", ".pantheon.io"),
        body_markers=(
            "The gods are wise, but do not know of the site "
            "which you seek",
        ),
    ),
    TakeoverFingerprint(
        provider="tumblr",
        cname_patterns=(".tumblr.com",),
        body_markers=(
            "There's nothing here.",
            "There’s nothing here.",
            "Whatever you were looking for doesn't currently exist "
            "at this address.",
        ),
    ),
    TakeoverFingerprint(
        provider="zendesk",
        cname_patterns=(".zendesk.com",),
        body_markers=("Help Center Closed",),
    ),
    TakeoverFingerprint(
        provider="intercom",
        cname_patterns=(".intercom.help", ".intercom.io"),
        body_markers=("This page is reserved",),
    ),
    TakeoverFingerprint(
        provider="netlify",
        cname_patterns=(".netlify.app", ".netlify.com"),
        body_markers=("Not Found - Request ID",),
    ),
    TakeoverFingerprint(
        provider="surge",
        cname_patterns=(".surge.sh",),
        body_markers=("project not found",),
    ),
    TakeoverFingerprint(
        provider="cargo",
        cname_patterns=(".cargo.site", ".cargocollective.com"),
        body_markers=("If you're moving your domain away from Cargo",),
    ),
    TakeoverFingerprint(
        provider="unbounce",
        cname_patterns=(".unbouncepages.com", ".unbounce.com"),
        body_markers=(
            "The page you were looking for doesn't exist",
        ),
    ),
    TakeoverFingerprint(
        provider="readme",
        cname_patterns=(".readme.io", ".readmessl.com"),
        body_markers=("Project doesnt exist... yet!",),
    ),
    TakeoverFingerprint(
        provider="statuspage",
        cname_patterns=(".statuspage.io",),
        body_markers=("Sorry, we couldn't find that page",),
    ),
    TakeoverFingerprint(
        provider="ghost",
        cname_patterns=(".ghost.io",),
        body_markers=("Site not found",),
    ),
    TakeoverFingerprint(
        provider="tilda",
        cname_patterns=(".tilda.ws", ".tilda.cc"),
        body_markers=("Please renew your subscription",),
    ),
)

Fetcher = Callable[..., dict[str, Any]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Surface redirects as HTTPError so hops can be validated."""

    def redirect_request(
        self, _req, _fp, _code, _msg, _headers, _newurl
    ):
        return None


def _error_label(error: BaseException) -> str:
    text = str(error).lower()
    if isinstance(error, TimeoutError) or "timed out" in text:
        return "TIMEOUT"
    if isinstance(error, ssl.SSLError):
        return "TLS_ERROR"
    if isinstance(error, urllib.error.URLError):
        reason = getattr(error, "reason", None)
        if isinstance(reason, ssl.SSLError):
            return "TLS_ERROR"
        if isinstance(reason, TimeoutError):
            return "TIMEOUT"
        if isinstance(reason, socket.gaierror):
            return "DNS_ERROR"
        return "CONNECTION_ERROR"
    return "CONNECTION_ERROR"


def fetch_page(
    url: str,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict[str, Any]:
    """Fetch one URL without following redirects.

    Returns a transport-style dict instead of raising, so a single
    failing host can never abort the whole verification batch.
    """

    request = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,*/*",
        },
    )
    opener = urllib.request.build_opener(
        _NoRedirect(),
        urllib.request.HTTPSHandler(context=_TLS_CONTEXT),
    )

    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(max_bytes + 1)
            headers = {
                str(key).lower(): str(value)
                for key, value in response.headers.items()
            }
            return {
                "url": url,
                "status": response.status,
                "headers": headers,
                "body": body[:max_bytes],
                "error": None,
            }
    except urllib.error.HTTPError as error:
        try:
            body = error.read(max_bytes + 1)
        except Exception:
            body = b""
        finally:
            error.close()
        headers = {
            str(key).lower(): str(value)
            for key, value in (error.headers.items() if error.headers else [])
        }
        return {
            "url": url,
            "status": error.code,
            "headers": headers,
            "body": body[:max_bytes],
            "error": None,
        }
    except Exception as error:
        return {
            "url": url,
            "status": None,
            "headers": {},
            "body": b"",
            "error": _error_label(error),
        }


def _fetch_with_redirects(
    url: str,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
    fetch: Optional[Fetcher] = None,
) -> dict[str, Any]:
    """Follow same-host redirects only, mirroring API Mode policy."""

    fetch = fetch or fetch_page
    original_host = (urlsplit(url).hostname or "").lower()
    current = url
    last_page: dict[str, Any] = {}

    for _ in range(MAX_REDIRECTS + 1):
        page = fetch(current, timeout=timeout, max_bytes=max_bytes)
        last_page = page
        location = (page.get("headers") or {}).get("location")
        status = page.get("status")
        if status in _REDIRECT_STATUSES and location:
            resolved = urljoin(current, location)
            if (urlsplit(resolved).hostname or "").lower() != original_host:
                blocked = dict(page)
                blocked["error"] = "CROSS_HOST_REDIRECT"
                return blocked
            current = resolved
            continue
        return page

    blocked = dict(last_page)
    blocked["error"] = "TOO_MANY_REDIRECTS"
    return blocked


def _candidate_cname_names(candidate: dict[str, Any]) -> list[str]:
    """Every CNAME name available for a candidate, deduplicated."""

    names: list[str] = []

    target = candidate.get("cname_target")
    if target:
        names.append(str(target).lower().rstrip("."))

    for item in candidate.get("evidence") or []:
        if not isinstance(item, dict) or item.get("source") == "subzy":
            continue
        direct = item.get("cname_target")
        if direct:
            names.append(str(direct).lower().rstrip("."))
        for chained in item.get("target_CNAME") or []:
            names.append(str(chained).lower().rstrip("."))

    return list(dict.fromkeys(name for name in names if name))


def _target_is_nxdomain(candidate: dict[str, Any]) -> bool:
    for item in candidate.get("evidence") or []:
        if not isinstance(item, dict):
            continue
        if item.get("potential_dangling") and (
            str(item.get("target_failure_reason") or "").upper() == "NXDOMAIN"
        ):
            return True
    return False


def _fingerprints_for(
    candidate: dict[str, Any],
) -> list[TakeoverFingerprint]:
    names = _candidate_cname_names(candidate)
    return [
        fingerprint
        for fingerprint in FINGERPRINTS
        if any(
            fingerprint.matches_provider(name) for name in names
        )
    ]


def _match_page(
    page: dict[str, Any],
    fingerprints: list[TakeoverFingerprint],
) -> tuple[Optional[TakeoverFingerprint], Optional[str]]:
    body = (page.get("body") or b"").decode(
        "utf-8", errors="ignore"
    ).lower()
    headers = {
        str(key).lower(): str(value).lower()
        for key, value in (page.get("headers") or {}).items()
    }
    status = page.get("status")

    for fingerprint in fingerprints:
        if fingerprint.status_codes and status not in fingerprint.status_codes:
            continue
        for marker in fingerprint.body_markers:
            if marker.lower() in body:
                return fingerprint, marker
        for header, marker in fingerprint.header_markers:
            if marker.lower() in headers.get(header.lower(), ""):
                return fingerprint, marker

    return None, None


def _empty_check(
    result: str = CHECK_SKIPPED,
    reason: Optional[str] = None,
) -> dict[str, Any]:
    return {
        "result": result,
        "reason": reason,
        "provider": None,
        "url": None,
        "http_status": None,
        "matched": None,
    }


def verify_candidate(
    candidate: dict[str, Any],
    fetcher: Optional[Fetcher] = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict[str, Any]:
    """Actively check one candidate and return its verification record."""

    check = _empty_check()

    host = str(candidate.get("subdomain") or "").strip().lower().rstrip(".")
    if not host:
        check["reason"] = "NO_HOSTNAME"
        return check

    if _target_is_nxdomain(candidate):
        # The CNAME chain is broken, so there is no server to query.
        check["reason"] = "TARGET_NXDOMAIN"
        return check

    fingerprints = _fingerprints_for(candidate)
    if not fingerprints:
        check["reason"] = "PROVIDER_UNKNOWN"
        return check

    fetch = fetcher or fetch_page
    last_error: Optional[str] = None

    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        try:
            page = _fetch_with_redirects(
                url,
                timeout=timeout,
                max_bytes=max_bytes,
                fetch=fetch,
            )
        except Exception as error:  # injected fetchers must not abort
            logger.debug("Takeover fetch failed for %s: %s", url, error)
            last_error = "FETCH_ERROR"
            continue

        if page.get("error") or page.get("status") is None:
            last_error = page.get("error") or "NO_RESPONSE"
            continue

        matched, marker = _match_page(page, fingerprints)
        if matched is not None:
            check.update(
                {
                    "result": CHECK_CONFIRMED,
                    "reason": None,
                    "provider": matched.provider,
                    "url": page.get("url") or url,
                    "http_status": page.get("status"),
                    "matched": marker,
                }
            )
            return check

        # A successful fetch with no match is authoritative; do not
        # double the request count by retrying plain HTTP.
        last_error = None
        check["url"] = page.get("url") or url
        check["http_status"] = page.get("status")
        break

    check["result"] = CHECK_NOT_CONFIRMED
    check["reason"] = last_error or "NO_FINGERPRINT_MATCH"
    return check


def _attach_checks(
    candidates: list[dict[str, Any]],
    checks: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    enriched: list[dict[str, Any]] = []
    for candidate, check in zip(candidates, checks):
        item = dict(candidate)
        item["active_takeover"] = check["result"] == CHECK_CONFIRMED
        item["active_takeover_check"] = check
        if item["active_takeover"]:
            item["status"] = "CONFIRMED_TAKEOVER"
        enriched.append(item)
    return enriched


def verify_candidates(
    candidates: list[dict[str, Any]],
    workers: int = DEFAULT_WORKERS,
    fetcher: Optional[Fetcher] = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> list[dict[str, Any]]:
    """Verify candidates in parallel, preserving input order."""

    candidates = list(candidates or [])
    if not candidates:
        return []

    worker_count = max(1, min(int(workers), len(candidates)))

    def check(candidate: dict[str, Any]) -> dict[str, Any]:
        try:
            return verify_candidate(
                candidate,
                fetcher=fetcher,
                timeout=timeout,
                max_bytes=max_bytes,
            )
        except Exception as error:
            # A malformed candidate must not abort the whole batch.
            logger.debug(
                "Takeover verification failed for %s: %s",
                candidate.get("subdomain"),
                error,
            )
            return _empty_check(
                result=CHECK_NOT_CONFIRMED,
                reason="VERIFICATION_ERROR",
            )

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        checks = list(executor.map(check, candidates))

    return _attach_checks(candidates, checks)


def skip_verification(
    candidates: list[dict[str, Any]],
    reason: str = "DISABLED_BY_FLAG",
) -> list[dict[str, Any]]:
    """Attach a uniform SKIPPED record without issuing any request."""

    candidates = list(candidates or [])
    checks = [_empty_check(reason=reason) for _ in candidates]
    return _attach_checks(candidates, checks)
