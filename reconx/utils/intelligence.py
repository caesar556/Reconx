"""Pure per-host intelligence helpers (no I/O, no scanning).

Merges subdomain/DNS/HTTP/certificate data that ReconX already
collected into one record per normalized hostname, normalizes
httpx technology strings without discarding the raw values, and
classifies hosts as INFO/REVIEW from explicit signals only.
A REVIEW signal is never a vulnerability claim.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Optional
from urllib.parse import urlparse

# --- Centralized technology policy -----------------------------------
# A technology is flagged LEGACY_TECHNOLOGY (REVIEW signal only) when
# its explicitly detected version is below the threshold below.
# Keys are lowercase technology names; values are exclusive upper
# bounds as version tuples.  Technologies without a detected version
# are never flagged -- a version is never inferred.
LEGACY_MAX_EXCLUSIVE_VERSIONS: dict[str, tuple[int, ...]] = {
    "iis": (10, 0),
    "microsoft asp.net": (3, 0),
    "php": (7, 4),
    "apache http server": (2, 4),
}

TITLE_KEYWORDS = ("login", "admin", "dashboard", "sign in")

_VERSION_SUFFIX_RE = re.compile(r"\d[0-9A-Za-z.\-+]*")

_SOURCE_ORDER = ("subfinder", "assetfinder", "crtsh", "crt.sh", "cert_san")

# Final-resolution precedence mirrored from dns_analysis.classify_failure
# for records produced before the failure_reason field existed.
_FAILURE_PRECEDENCE = ("NXDOMAIN", "SERVFAIL", "REFUSED", "TIMEOUT", "NO_ANSWER", "OTHER")


# --- Hostnames --------------------------------------------------------
def normalize_hostname(hostname: Any) -> Optional[str]:
    """Return a lowercase, trailing-dot-stripped hostname or None."""
    if not isinstance(hostname, str):
        return None
    host = hostname.strip().lower().rstrip(".")
    if not host or " " in host or "/" in host or ":" in host:
        # Tolerate a URL-ish value by extracting its host part.
        parsed = urlparse(hostname.strip())
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            return None
    return host


def hostname_from_httpx_record(record: Any) -> Optional[str]:
    """Best-effort normalized hostname from an httpx JSON record."""
    if not isinstance(record, dict):
        return None
    for key in ("host", "input", "url"):
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            normalized = normalize_hostname(value)
            if normalized:
                return normalized
    return None


# --- Technology normalization ----------------------------------------
def parse_technology(raw: Any) -> Optional[dict[str, Any]]:
    """Split an httpx tech string into name/version, never inferring.

    ``"Microsoft ASP.NET:2.0.50727"`` -> name ``Microsoft ASP.NET``,
    version ``2.0.50727``.  ``"Windows Server"`` -> version ``None``.
    The raw string is preserved in the returned ``raw`` field.
    """
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    name, sep, suffix = text.rpartition(":")
    if sep and name.strip() and _VERSION_SUFFIX_RE.fullmatch(suffix.strip()):
        return {
            "technology": name.strip(),
            "version": suffix.strip(),
            "raw": text,
        }
    return {"technology": text, "version": None, "raw": text}


def normalize_host_technologies(
    raw_technologies: Iterable[Any],
) -> list[dict[str, Any]]:
    """Deduplicate one host's technologies without losing versions.

    Bare and versioned spellings of the same technology on one host
    (``Microsoft ASP.NET`` + ``Microsoft ASP.NET:2.0.50727``) collapse
    to the versioned entry; distinct versions are all preserved.
    """
    parsed: list[dict[str, Any]] = []
    seen: set[tuple[str, Optional[str]]] = set()
    versioned_names: set[str] = set()
    for raw in raw_technologies or []:
        entry = parse_technology(raw)
        if entry is None:
            continue
        key = (entry["technology"].lower(), entry["version"])
        if key in seen:
            continue
        seen.add(key)
        parsed.append(entry)
        if entry["version"] is not None:
            versioned_names.add(entry["technology"].lower())

    result: list[dict[str, Any]] = []
    for entry in parsed:
        if (
            entry["version"] is None
            and entry["technology"].lower() in versioned_names
        ):
            continue
        result.append(
            {
                "technology": entry["technology"],
                "version": entry["version"],
            }
        )
    return result


def normalize_technologies(
    records: Iterable[Any],
) -> list[dict[str, Any]]:
    """Aggregate httpx records into structured technology records.

    Keys are ``(name, version)``; a host counts once per distinct
    version even if httpx repeats a technology.  Raw httpx data in
    ``records`` is never mutated.
    """
    by_key: dict[tuple[str, Optional[str]], dict[str, Any]] = {}
    for record in records or []:
        if not isinstance(record, dict):
            continue
        host = hostname_from_httpx_record(record)
        if host is None:
            continue
        for entry in normalize_host_technologies(record.get("tech") or []):
            key = (entry["technology"].lower(), entry["version"])
            aggregate = by_key.setdefault(
                key,
                {
                    "technology": entry["technology"],
                    "version": entry["version"],
                    "hosts": set(),
                },
            )
            aggregate["hosts"].add(host)

    result = [
        {
            "technology": agg["technology"],
            "version": agg["version"],
            "affected_hosts": len(agg["hosts"]),
            "hosts": sorted(agg["hosts"]),
        }
        for agg in by_key.values()
    ]
    result.sort(
        key=lambda item: (item["technology"].lower(), item["version"] or "")
    )
    return result


def _version_tuple(version: str) -> Optional[tuple[int, ...]]:
    parts: list[int] = []
    for component in version.split("."):
        match = re.match(r"\d+", component)
        if match is None:
            break
        parts.append(int(match.group(0)))
    return tuple(parts) if parts else None


def is_legacy_technology(technology: Any, version: Any) -> bool:
    """True when an explicit version is below the centralized bound."""
    if not isinstance(technology, str) or not isinstance(version, str):
        return False
    threshold = LEGACY_MAX_EXCLUSIVE_VERSIONS.get(technology.strip().lower())
    if threshold is None:
        return False
    parsed = _version_tuple(version)
    if parsed is None:
        return False
    padded = parsed + (0,) * max(0, len(threshold) - len(parsed))
    return padded < threshold


# --- Certificate SAN provenance --------------------------------------
def validate_cert_san_records(
    records: Iterable[Any], domain: Optional[str] = None
) -> list[dict[str, Any]]:
    """Scope-validate and deduplicate SAN provenance records.

    Each surviving record keeps ``hostname``, ``source``,
    ``discovered_from`` and ``certificate`` metadata.  Deduplication
    is by ``(hostname, discovered_from, source)`` so the same SAN
    discovered from two hosts stays two provenance records.
    """
    scope = normalize_hostname(domain) if domain else None
    result: list[dict[str, Any]] = []
    seen: set[tuple[str, Optional[str], str]] = set()
    for record in records or []:
        if not isinstance(record, dict):
            continue
        host = normalize_hostname(record.get("hostname") or record.get("name"))
        if host is None:
            continue
        if host.startswith("*."):
            host = host[2:]
        if not host or "." not in host or "*" in host or " " in host:
            continue
        if scope and host != scope and not host.endswith("." + scope):
            continue
        discovered_from = normalize_hostname(record.get("discovered_from"))
        source = record.get("source") or "cert_san"
        if not isinstance(source, str) or not source:
            source = "cert_san"
        certificate = record.get("certificate")
        if not isinstance(certificate, dict):
            certificate = {}
        key = (host, discovered_from, source)
        if key in seen:
            continue
        seen.add(key)
        result.append(
            {
                "hostname": host,
                "source": source,
                "discovered_from": discovered_from,
                "certificate": dict(certificate),
            }
        )
    return result


# --- Signals ----------------------------------------------------------
def _http_summary(record: dict[str, Any]) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "url": record.get("url"),
        "scheme": record.get("scheme"),
        "status_code": record.get("status_code"),
        "title": record.get("title") or "",
        "webserver": record.get("webserver"),
        "host_ip": record.get("host_ip"),
    }
    for optional in ("port", "location", "redirect_to", "final_url"):
        if record.get(optional) is not None:
            summary[optional] = record.get(optional)
    return summary


def _signals_for(
    http_summaries: list[dict[str, Any]],
    technology_details: list[dict[str, Any]],
    is_new_san: bool,
) -> list[str]:
    signals: list[str] = []

    def add(signal: str) -> None:
        if signal not in signals:
            signals.append(signal)

    for summary in http_summaries:
        status = summary.get("status_code")
        if isinstance(status, bool) or not isinstance(status, int):
            continue
        if status in (401, 403) or status >= 500:
            add(f"HTTP_{status}")
        location = summary.get("location") or summary.get("redirect_to")
        final_url = summary.get("final_url")
        if (300 <= status < 400 and location) or (
            final_url and final_url != summary.get("url")
        ):
            add("INTERESTING_REDIRECT")

    for summary in http_summaries:
        title = (summary.get("title") or "").lower()
        if any(keyword in title for keyword in TITLE_KEYWORDS):
            add("AUTH_ADMIN_TITLE")
            break

    if any(
        is_legacy_technology(entry.get("technology"), entry.get("version"))
        for entry in technology_details
    ):
        add("LEGACY_TECHNOLOGY")

    if is_new_san:
        add("SSL_SAN_DISCOVERY")

    return signals


def classification_for_signals(signals: Iterable[str]) -> str:
    """REVIEW when review-worthy signals exist, otherwise INFO."""
    return "REVIEW" if list(signals) else "INFO"


# --- Per-host intelligence -------------------------------------------
def _ordered_sources(sources: set[str]) -> list[str]:
    ordered = [name for name in _SOURCE_ORDER if name in sources]
    ordered.extend(sorted(sources.difference(_SOURCE_ORDER)))
    return ordered


def build_host_intelligence(
    subdomain_sources: Optional[dict[str, Iterable[str]]] = None,
    dns_records: Optional[Iterable[dict[str, Any]]] = None,
    httpx_records: Optional[Iterable[dict[str, Any]]] = None,
    cert_san_records: Optional[Iterable[dict[str, Any]]] = None,
    domain: Optional[str] = None,
) -> list[dict[str, Any]]:
    """Merge all collected data into one record per hostname.

    Missing inputs stay ``None``/empty -- values are never invented.
    Hostnames are normalized (lowercase, no trailing dot) before
    merging.  Output is sorted by hostname.
    """
    san_records = validate_cert_san_records(cert_san_records or [], domain)
    # Index once: the per-host loop below must not rescan every SAN
    # record for every hostname (O(hosts * sans)).
    san_by_hostname: dict[str, list[dict[str, Any]]] = {}
    sans_by_discovered_from: dict[str, set[str]] = {}
    for record in san_records:
        san_by_hostname.setdefault(record["hostname"], []).append(record)
        discovered_from = record.get("discovered_from")
        if discovered_from:
            sans_by_discovered_from.setdefault(
                discovered_from, set()
            ).add(record["hostname"])
    san_hostnames = set(san_by_hostname)

    passive_hosts: set[str] = set()
    sources_by_host: dict[str, set[str]] = {}
    for host_value, sources in (subdomain_sources or {}).items():
        host = normalize_hostname(host_value)
        if host is None:
            continue
        passive_hosts.add(host)
        bucket = sources_by_host.setdefault(host, set())
        for source in sources or []:
            if isinstance(source, str) and source:
                bucket.add(source)

    for host in san_hostnames:
        sources_by_host.setdefault(host, set()).add("cert_san")

    dns_by_host: dict[str, dict[str, Any]] = {}
    for record in dns_records or []:
        if not isinstance(record, dict):
            continue
        host = normalize_hostname(record.get("subdomain") or record.get("hostname"))
        if host is None:
            continue
        merged = dns_by_host.setdefault(host, {})
        for key in ("A", "AAAA", "CNAME"):
            values = record.get(key) or []
            current = merged.setdefault(key, [])
            for value in values:
                if value not in current:
                    current.append(value)
        for key in ("status", "failure_reason", "errors", "resolver_errors"):
            if record.get(key) is not None and key not in merged:
                merged[key] = record[key]
        if "errors" in record:
            merged["errors"] = record.get("errors") or []

    http_by_host: dict[str, list[dict[str, Any]]] = {}
    for record in httpx_records or []:
        host = hostname_from_httpx_record(record)
        if host is None or not isinstance(record, dict):
            continue
        http_by_host.setdefault(host, []).append(record)

    all_hosts = sorted(
        set(sources_by_host) | set(dns_by_host) | set(http_by_host)
    )

    intelligence: list[dict[str, Any]] = []
    for host in all_hosts:
        # DNS section (None when DNS data is unavailable, e.g. skipped)
        dns_section: Optional[dict[str, Any]] = None
        dns_record = dns_by_host.get(host)
        if dns_record is not None:
            a_records = dns_record.get("A") or []
            aaaa_records = dns_record.get("AAAA") or []
            cname_records = dns_record.get("CNAME") or []
            status = dns_record.get("status")
            if status in ("DNS_RESOLVED", "CNAME_FOUND"):
                resolved = True
            elif status == "DNS_UNRESOLVED":
                resolved = False
            else:
                resolved = bool(a_records or aaaa_records or cname_records)
            failure_reason = dns_record.get("failure_reason")
            if not resolved and failure_reason is None:
                seen_errors = {
                    str(item).upper()
                    for item in (dns_record.get("errors") or [])
                }
                failure_reason = next(
                    (
                        label
                        for label in _FAILURE_PRECEDENCE
                        if label in seen_errors
                    ),
                    "OTHER",
                )
            dns_section = {
                "resolved": resolved,
                "a": list(a_records),
                "aaaa": list(aaaa_records),
                "cname": list(cname_records),
                "failure_reason": failure_reason if not resolved else None,
            }
            if status is not None:
                dns_section["status"] = status
            if dns_record.get("resolver_errors"):
                dns_section["resolver_errors"] = list(
                    dns_record["resolver_errors"]
                )

        # HTTP section(s)
        raw_records = http_by_host.get(host) or []
        summaries = [_http_summary(record) for record in raw_records]
        http_section = summaries[0] if summaries else None

        raw_technologies: list[str] = []
        for record in raw_records:
            for tech in record.get("tech") or []:
                if isinstance(tech, str) and tech.strip() and tech not in raw_technologies:
                    raw_technologies.append(tech)
        technology_details = normalize_host_technologies(raw_technologies)

        signals = _signals_for(
            summaries,
            technology_details,
            is_new_san=host in san_hostnames and host not in passive_hosts,
        )

        # SSL section: provenance as a SAN and/or SANs served by host.
        provenance = san_by_hostname.get(host, [])
        sans_from_host = sorted(sans_by_discovered_from.get(host, set()))
        ssl_section: Optional[dict[str, Any]] = None
        if provenance or sans_from_host:
            ssl_section = {}
            if sans_from_host:
                ssl_section["cert_sans"] = sans_from_host
            if provenance:
                ssl_section["provenance"] = provenance
                ssl_section["discovered_from"] = sorted(
                    {
                        r["discovered_from"]
                        for r in provenance
                        if r["discovered_from"]
                    }
                )

        intelligence.append(
            {
                "hostname": host,
                "sources": _ordered_sources(sources_by_host.get(host, set())),
                "dns": dns_section,
                "http": http_section,
                "http_records": summaries,
                "technologies": raw_technologies,
                "technology_details": technology_details,
                "ssl": ssl_section,
                "signals": signals,
                "classification": classification_for_signals(signals),
            }
        )
    return intelligence


def build_interesting_hosts(
    host_intelligence: Iterable[dict[str, Any]],
) -> list[dict[str, Any]]:
    """REVIEW-classified hosts with the reasons they were flagged."""
    entries: list[dict[str, Any]] = []
    for host in host_intelligence or []:
        if not isinstance(host, dict) or host.get("classification") != "REVIEW":
            continue
        signals = list(host.get("signals") or [])
        entries.append(
            {
                "hostname": host.get("hostname"),
                "classification": "REVIEW",
                "signals": signals,
                "reasons": list(signals),
                "sources": list(host.get("sources") or []),
                "http": host.get("http"),
                "technologies": list(host.get("technologies") or []),
            }
        )
    entries.sort(key=lambda item: item.get("hostname") or "")
    return entries


def format_interesting_line(entry: dict[str, Any]) -> str:
    """One-line text form; keeps the legacy httpx prefix, adds signals."""
    signals = ",".join(entry.get("signals") or [])
    http = entry.get("http") or {}
    url = http.get("url") if isinstance(http, dict) else None
    if url:
        status = http.get("status_code")
        title = http.get("title") or ""
        prefix = f"{url} [{status}] {title}".strip() if status is not None else f"{url} {title}".strip()
        return f"{prefix} signals={signals}".strip()
    return f"{entry.get('hostname') or ''} signals={signals}".strip()
