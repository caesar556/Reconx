"""Report payload builders and unified finding assembly.

These functions shape stage results for JSON/Markdown without making
requests or changing scan state.
"""

from __future__ import annotations

from typing import Any, Iterable, Optional

from reconx.modules.web.findings import dedupe_findings, make_finding
from reconx.modules.web.sitemaps import summarize_sitemaps
from reconx.modules.web.urls import redact_url

MAX_REPORT_PAGES = 300
MAX_REPORT_FAILURES = 200
MAX_REPORT_SITEMAP_ENTRIES = 1000
MAX_REPORT_DOMAINS = 200
MAX_FINDINGS = 2000
MAX_DISCOVERED_SAMPLE = 50


def _safe_url(value: Any) -> Any:
    """Redact credentials and sensitive query values in a URL."""
    if isinstance(value, str) and value:
        return redact_url(value)
    return value


def _safe_url_list(values: Iterable[Any]) -> list[Any]:
    return [_safe_url(value) for value in values]


def _safe_url_records(records: Iterable[Any],
                      limit: int) -> list[Any]:
    """Copy records and redact their ``url`` fields."""
    cleaned = []
    for record in list(records)[:limit]:
        if isinstance(record, dict):
            record = dict(record)
            if "url" in record:
                record["url"] = _safe_url(record.get("url"))
        cleaned.append(record)
    return cleaned


def sitemap_findings(result: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    analysis = result.get("analysis") or {}
    for item in analysis.get("interesting") or []:
        findings.append(make_finding(
            "sitemap.interesting_url",
            item.get("url"),
            discovery_method="sitemap",
            source_url=item.get("url"),
            confidence=item.get("confidence") or "low",
            context={
                "path": item.get("path"),
                "pattern": item.get("pattern"),
                "lastmod": item.get("lastmod"),
                "changefreq": item.get("changefreq"),
                "priority": item.get("priority"),
            },
            tags=item.get("tags") or [],
        ))
    for duplicate in analysis.get("duplicates") or []:
        findings.append(make_finding(
            "sitemap.duplicate_url",
            duplicate.get("url"),
            discovery_method="sitemap",
            confidence="low",
            tags=["sitemap", "diagnostic", "duplicate"],
        ))
    return findings


def javascript_findings(endpoints: list[dict[str, Any]],
                        routes: list[dict[str, Any]]
                        ) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for endpoint in endpoints:
        occurrences = endpoint.get("occurrences") or []
        first = occurrences[0] if occurrences else {}
        source_files = sorted({
            str(occurrence.get("source_file"))
            for occurrence in occurrences
            if occurrence.get("source_file")
        })
        findings.append(make_finding(
            "js.endpoint",
            endpoint.get("value"),
            discovery_method=first.get("discovery_method") or "js_static",
            source_url=first.get("source_url") or endpoint.get("source_url"),
            source_file=first.get("source_file"),
            confidence=endpoint.get("confidence") or "low",
            context={
                "path": endpoint.get("path"),
                "kind": endpoint.get("kind"),
                "category": endpoint.get("category"),
                "evidence": endpoint.get("evidence") or [],
                "methods": endpoint.get("methods") or [],
                "parameters": endpoint.get("parameters") or [],
                "dynamic": bool(endpoint.get("dynamic")),
                "resolved": bool(endpoint.get("resolved")),
                "in_scope": endpoint.get("in_scope"),
                "source_files": source_files,
            },
            tags=list(endpoint.get("tags") or []) + [
                "javascript", "endpoint", str(endpoint.get("kind") or ""),
            ],
        ))
    for route in routes:
        occurrences = route.get("occurrences") or []
        first = occurrences[0] if occurrences else {}
        findings.append(make_finding(
            "js.route",
            route.get("value"),
            discovery_method=first.get("discovery_method") or "js_static",
            source_url=first.get("source_url"),
            source_file=first.get("source_file"),
            confidence=route.get("confidence") or "low",
            context={
                "route_kind": route.get("route_kind"),
                "auth_related": bool(route.get("auth_related")),
                "admin_related": bool(route.get("admin_related")),
                "pattern": route.get("pattern"),
            },
            tags=list(route.get("tags") or []) + [
                "javascript", "route", str(route.get("route_kind") or ""),
            ],
        ))
    return findings


def collect_findings(
    *,
    robots_results: Iterable[dict[str, Any]],
    sitemap_result: dict[str, Any],
    security_files: Iterable[dict[str, Any]],
    secret_findings: Iterable[dict[str, Any]],
    endpoints: list[dict[str, Any]],
    routes: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int]:
    """Combine every finding source, dedupe, and cap the report size."""
    findings: list[dict[str, Any]] = []
    for result in robots_results:
        findings.extend(result.get("findings") or [])
    findings.extend(sitemap_findings(sitemap_result))
    for file in security_files:
        findings.extend(file.get("findings") or [])
    findings.extend(secret_findings)
    findings.extend(javascript_findings(endpoints, routes))
    findings = dedupe_findings(findings)
    truncated = max(0, len(findings) - MAX_FINDINGS)
    return findings[:MAX_FINDINGS], truncated


def build_crawl_section(crawl: dict[str, Any]) -> dict[str, Any]:
    pages = []
    for page in (crawl.get("pages") or [])[:MAX_REPORT_PAGES]:
        pages.append({
            "url": _safe_url(page.get("url")),
            "final_url": _safe_url(page.get("final_url")),
            "status": page.get("status"),
            "content_type": page.get("content_type"),
            "depth": page.get("depth"),
            "discovered_from": _safe_url(page.get("discovered_from")),
            "title": page.get("title"),
            "links": page.get("links", 0),
            "scripts": page.get("scripts", 0),
            "inline_scripts": page.get("inline_scripts", 0),
            "frameworks": page.get("frameworks") or [],
        })
    discovered = [
        item.get("url") for item in (crawl.get("discovered_urls") or [])
        if item.get("url")
    ]
    return {
        "engines": crawl.get("engines") or [],
        "pages": pages,
        "pages_truncated": max(0, len(crawl.get("pages") or [])
                               - MAX_REPORT_PAGES),
        "failures": _safe_url_records(
            crawl.get("failures") or [], MAX_REPORT_FAILURES
        ),
        "failures_truncated": max(
            0, len(crawl.get("failures") or []) - MAX_REPORT_FAILURES
        ),
        "skipped": _safe_url_records(
            crawl.get("skipped") or [], MAX_REPORT_FAILURES
        ),
        "partial": bool(crawl.get("partial")),
        "native_budget_exhausted": bool(
            (crawl.get("native") or {}).get("budget_exhausted")
        ),
        "discovered_urls": len(discovered),
        "discovered_sample": _safe_url_list(
            discovered[:MAX_DISCOVERED_SAMPLE]
        ),
        "csp_hosts": [
            {
                "host": item.get("host"),
                "source_urls": _safe_url_list(
                    item.get("source_urls") or []
                ),
            }
            for item in crawl.get("csp_hosts") or []
        ],
        "katana": {
            key: value
            for key, value in (crawl.get("katana") or {}).items()
            if key != "urls"
        },
    }


def build_sitemaps_section(result: dict[str, Any]) -> dict[str, Any]:
    analysis = result.get("analysis") or {}
    entries = analysis.get("entries") or []
    analysis_out = {
        key: value for key, value in analysis.items() if key != "entries"
    }
    analysis_out["entries"] = entries[:MAX_REPORT_SITEMAP_ENTRIES]
    analysis_out["entries_truncated"] = bool(
        analysis.get("entries_truncated")
        or len(entries) > MAX_REPORT_SITEMAP_ENTRIES
    )
    return {
        "files": result.get("files") or [],
        "attempts": result.get("attempts") or [],
        "failures": result.get("failures") or [],
        "summary": summarize_sitemaps(result),
        "analysis": analysis_out,
        "skipped_budget": result.get("skipped_budget", 0),
        "skipped_depth": result.get("skipped_depth", 0),
        "out_of_scope": result.get("out_of_scope", 0),
        "truncated": bool(result.get("truncated")),
    }


def build_javascript_section(
    collection: dict[str, Any],
    endpoints: list[dict[str, Any]],
    routes: list[dict[str, Any]],
    frameworks: dict[str, Any],
    domains: dict[str, Any],
    source_maps: list[dict[str, Any]],
    secrets: list[dict[str, Any]],
    public_identifiers: list[dict[str, Any]],
    indicators: list[dict[str, Any]],
    jsluice_summary: dict[str, Any],
    jsluice_error: Optional[str],
) -> dict[str, Any]:
    resources = []
    for resource in collection.get("resources") or []:
        resources.append({
            "key": _safe_url(resource.get("key")),
            "url": _safe_url(resource.get("url")),
            "filename": resource.get("filename"),
            "inline": bool(resource.get("inline")),
            "source_pages": _safe_url_list(
                resource.get("source_pages") or []
            ),
            "discovered_from": _safe_url(resource.get("discovered_from")),
            "discovery_methods": resource.get("discovery_methods") or [],
            "status": resource.get("status"),
            "content_type": resource.get("content_type"),
            "size": resource.get("size", 0),
            "depth": resource.get("depth", 0),
            "hashed_filename": bool(resource.get("hashed_filename")),
            "versioned_filename": bool(resource.get("versioned_filename")),
            "truncated": bool(resource.get("truncated")),
            "error": resource.get("error"),
        })
    sample = list(domains.items())[:MAX_REPORT_DOMAINS]
    return {
        "stats": collection.get("stats") or {},
        "resources": resources,
        "skipped": _safe_url_records(
            collection.get("skipped") or [], MAX_REPORT_FAILURES
        ),
        "endpoints": endpoints,
        "routes": routes,
        "frameworks": frameworks,
        "domains": dict(sample),
        "domains_truncated": max(0, len(domains) - len(sample)),
        "source_maps": [
            {
                "reference": _safe_url(item.get("reference")),
                "url": _safe_url(item.get("url")),
                "source_url": _safe_url(item.get("source_url")),
            }
            for item in source_maps[:200]
        ],
        "secrets": secrets,
        "public_identifiers": public_identifiers,
        "indicators": indicators,
        "jsluice": {**jsluice_summary, "error": jsluice_error},
    }
