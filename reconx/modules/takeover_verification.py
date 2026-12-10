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
import json
import logging
import os
import socket
import ssl
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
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
    # Signature certainty (how trustworthy the suffix+marker pair
    # is), NOT takeover certainty: confirmation still requires the
    # CNAME suffix and a marker on the same provider.
    confidence: str = "high"
    reference: str = ""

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


# Conservative, provider-suffix-gated fingerprints, loaded from the
# bundled data file beside this module (``takeover_providers.json``)
# so signatures can be updated without touching engine code.  A
# marker alone is never enough: the CNAME must point at the same
# provider, otherwise a generic 404 page can masquerade as a
# takeover (Subzy false positives).
#
# An external database may replace individual providers (merge by
# ``provider`` name) via the ``RECONX_TAKEOVER_PROVIDERS_FILE``
# environment variable or the ``--takeover-providers-file`` flag.
# A malformed external file logs a warning and falls back to the
# bundled table; a malformed bundled file raises loudly at import
# (caught by the test suite) instead of silently disabling checks.
PROVIDERS_ENV_VAR = "RECONX_TAKEOVER_PROVIDERS_FILE"
BUNDLED_PROVIDERS_FILE = Path(__file__).with_name("takeover_providers.json")
_CONFIDENCE_LEVELS = ("high", "medium", "low")


def _parse_provider_entry(entry: Any) -> Optional[TakeoverFingerprint]:
    """Validate one JSON provider entry; None when unusable.

    An empty body marker would match every page (``"" in body`` is
    always true), so empty markers/patterns reject the whole entry.
    """
    if not isinstance(entry, dict):
        return None
    provider = str(entry.get("provider") or "").strip()
    patterns_raw = entry.get("cname_patterns")
    markers_raw = entry.get("body_markers") or []
    headers_raw = entry.get("header_markers") or []
    if not provider or not isinstance(patterns_raw, list) or not patterns_raw:
        return None
    patterns = tuple(
        str(pattern).strip().lower().rstrip(".")
        for pattern in patterns_raw
        if str(pattern).strip()
    )
    if not patterns:
        return None
    if not isinstance(markers_raw, list) or not isinstance(headers_raw, list):
        return None
    markers = tuple(
        str(marker) for marker in markers_raw if str(marker).strip()
    )
    headers: list[tuple[str, str]] = []
    for pair in headers_raw:
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            return None
        name, marker = str(pair[0]).strip(), str(pair[1])
        if not name or not marker.strip():
            return None
        headers.append((name, marker))
    if not markers and not headers:
        return None
    status_codes: list[int] = []
    for code in entry.get("status_codes") or []:
        try:
            status_codes.append(int(code))
        except (TypeError, ValueError):
            return None
    confidence = str(entry.get("confidence") or "high").strip().lower()
    if confidence not in _CONFIDENCE_LEVELS:
        confidence = "low"
    return TakeoverFingerprint(
        provider=provider,
        cname_patterns=patterns,
        body_markers=markers,
        status_codes=tuple(status_codes),
        header_markers=tuple(headers),
        confidence=confidence,
        reference=str(entry.get("reference") or "").strip(),
    )


def _read_provider_entries(path: Path) -> list[Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = data.get("providers") if isinstance(data, dict) else data
    if not isinstance(entries, list):
        raise ValueError(f"{path}: expected a JSON list or "
                         "{'providers': [...]} object")
    return entries


def load_fingerprints_with_info(
    path: Any = None,
) -> tuple[tuple[TakeoverFingerprint, ...], dict[str, Any]]:
    """Load bundled providers, optionally merged with an external file.

    Merge is replace-by-provider: an external entry with a known
    ``provider`` replaces the bundled one in place; new providers
    append.  Returns ``(fingerprints, info)`` where info records the
    source actually used, entry counts and any external-file error
    (falling back to bundled) for reporting.
    """
    bundled_entries = _read_provider_entries(BUNDLED_PROVIDERS_FILE)
    merged: dict[str, TakeoverFingerprint] = {}
    for entry in bundled_entries:
        parsed = _parse_provider_entry(entry)
        if parsed is None:
            raise ValueError(
                f"invalid bundled provider entry: {entry!r}"
            )
        merged[parsed.provider] = parsed

    info: dict[str, Any] = {
        "source": "bundled",
        "external_used": False,
        "bundled_providers": len(merged),
        "external_providers": 0,
        "skipped_entries": 0,
        "error": None,
    }
    external_path = path or os.environ.get(PROVIDERS_ENV_VAR)
    if external_path:
        try:
            external_entries = _read_provider_entries(Path(external_path))
        except Exception as error:
            logger.warning(
                "Could not load takeover providers from %s (%s); "
                "using bundled providers", external_path, error,
            )
            info["error"] = f"{type(error).__name__}: {error}"[:300]
            info["source"] = "bundled (external file failed)"
            return tuple(merged.values()), info
        accepted = 0
        for entry in external_entries:
            parsed = _parse_provider_entry(entry)
            if parsed is None:
                info["skipped_entries"] += 1
                continue
            merged[parsed.provider] = parsed
            accepted += 1
        info.update({
            "source": str(external_path),
            "external_used": True,
            "external_providers": accepted,
        })
    info["providers"] = len(merged)
    return tuple(merged.values()), info


def load_fingerprints(
    path: Any = None,
) -> tuple[TakeoverFingerprint, ...]:
    """Provider fingerprints from the bundled/external database."""
    fingerprints, _info = load_fingerprints_with_info(path)
    return fingerprints


FINGERPRINTS, FINGERPRINTS_INFO = load_fingerprints_with_info()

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
    fingerprints: Optional[tuple[TakeoverFingerprint, ...]] = None,
) -> list[TakeoverFingerprint]:
    names = _candidate_cname_names(candidate)
    return [
        fingerprint
        for fingerprint in (fingerprints or FINGERPRINTS)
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
        "provider_confidence": None,
        "provider_reference": None,
        "url": None,
        "http_status": None,
        "matched": None,
    }


def verify_candidate(
    candidate: dict[str, Any],
    fetcher: Optional[Fetcher] = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
    fingerprints: Optional[tuple[TakeoverFingerprint, ...]] = None,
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

    matched_fingerprints = _fingerprints_for(candidate, fingerprints)
    if not matched_fingerprints:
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

        matched, marker = _match_page(page, matched_fingerprints)
        if matched is not None:
            check.update(
                {
                    "result": CHECK_CONFIRMED,
                    "reason": None,
                    "provider": matched.provider,
                    "provider_confidence": matched.confidence,
                    "provider_reference": matched.reference or None,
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
    fingerprints: Optional[tuple[TakeoverFingerprint, ...]] = None,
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
                fingerprints=fingerprints,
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
