"""Web Asset Discovery orchestrator.

Pipeline: robots.txt -> sitemaps -> security.txt -> crawl -> JavaScript
collection/analysis -> correlation -> reports.

Each stage lives in its own module under ``web.discovery``; this file
only wires them together, computes the overall status and builds the
report.  Every request goes through ``WebHttpClient``, which enforces
scope, SSRF rules, redirect validation, safe methods, the request
budget and size caps.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Callable, Iterable, Optional

from reconx.modules.web.discovery.asset_files import (
    run_robots_stage,
    run_security_txt_stage,
    run_sitemaps_stage,
)
from reconx.modules.web.discovery.common import (
    make_emitter,
    merge_frameworks,
    track_status,
    unique_origins,
    utcnow,
)
from reconx.modules.web.discovery.correlation_stage import (
    run_correlation_stage,
)
from reconx.modules.web.discovery.crawl_stage import (
    javascript_seed_urls,
    run_crawl_stage,
)
from reconx.modules.web.discovery.js_stage import run_javascript_stage
from reconx.modules.web.discovery.report_payloads import (
    build_crawl_section,
    build_javascript_section,
    build_sitemaps_section,
    collect_findings,
)
from reconx.modules.web.budget import RequestBudgetCoordinator
from reconx.modules.web.findings import count_by_confidence
from reconx.modules.web.http import WebHttpClient
from reconx.modules.web.reporting import build_web_report, write_web_reports
from reconx.modules.web.scope import WebScope
from reconx.modules.web.security_txt import summarize_security_txt
from reconx.modules.web.urls import normalize_url

logger = logging.getLogger(__name__)

MAX_ORIGINS = 10


def run_web_discovery(
    target: str,
    *,
    seeds: Optional[Iterable[str]] = None,
    max_requests: int = 300,
    timeout: float = 10.0,
    delay: float = 0.5,
    max_response_bytes: int = 1_000_000,
    depth: int = 2,
    max_pages: int = 100,
    concurrency: int = 5,
    max_js_files: int = 80,
    max_sitemaps: int = 30,
    allow_subdomains: bool = True,
    use_katana: bool = True,
    use_jsluice: bool = True,
    output_dir: Any = None,
    report_format: str = "both",
    verify_tls: bool = True,
    execution_tracker: Any = None,
    progress_callback: Optional[Callable[[dict[str, Any]], None]] = None,
    transport: Optional[Callable[..., Any]] = None,
    sleeper: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Run web asset discovery and return the report dict.

    ``progress_callback`` receives plain dict events; presentation
    failures never abort the scan.  Raises ``ScopeError`` for an
    invalid target.  An unreachable site is reported as FAILED/PARTIAL,
    never as a silent success.
    """
    if report_format not in ("json", "markdown", "both"):
        raise ValueError("report_format must be json, markdown or both")
    scope = WebScope(target, allow_subdomains=allow_subdomains)
    emit = make_emitter(progress_callback)
    started = utcnow()
    errors: list[dict[str, Any]] = []
    tracker = execution_tracker
    if tracker is not None:
        tracker.start("web_discovery")

    seed_urls, origins = _seed_plan(scope, seeds)
    # One shared hard budget across the native client and Katana
    # (via the rate-limiting proxy).  Allocation, deterministically:
    # earlier stages (robots/sitemaps/security.txt) draw first from
    # the native side; the crawl then splits its page budget between
    # engines (see crawl.py) while the proxy enforces the remaining
    # aggregate cap for Katana.  The proxied (Katana) rate allocation
    # is ``concurrency`` requests/second -- the same value crawl_site
    # passes as Katana's halved ``-rl`` when both engines run -- via
    # both the proxy token bucket and Katana's own limiter.  Native
    # pacing remains the client delay slots.  HTTPS inner requests
    # inside CONNECT tunnels are counted per connection, not per
    # request (see web/budget.py).
    coordinator = RequestBudgetCoordinator(
        max_requests,
        proxied_rate_per_sec=max(1, concurrency) if use_katana else None,
    )
    client = WebHttpClient(
        scope,
        max_requests=max_requests,
        timeout=timeout,
        delay=delay,
        max_response_bytes=max_response_bytes,
        verify_tls=verify_tls,
        transport=transport,
        sleeper=sleeper,
        budget_coordinator=coordinator,
    )

    robots = run_robots_stage(client, scope, origins, emit)
    track_status(tracker, "web_robots", robots["status"], robots.get("detail"))

    sitemaps = run_sitemaps_stage(
        client,
        origins,
        robots_sitemaps=(robots.get("summary") or {}).get("sitemaps") or [],
        max_sitemaps=max_sitemaps,
        progress_callback=progress_callback,
        emit=emit,
        errors=errors,
    )
    track_status(tracker, "web_sitemaps", sitemaps["status"],
                 sitemaps.get("detail"))

    security = run_security_txt_stage(client, origins, emit=emit,
                                      errors=errors)
    track_status(tracker, "web_security_txt", security["status"],
                 security.get("detail"))

    crawl = run_crawl_stage(
        client, scope, seed_urls,
        depth=depth,
        max_pages=_crawl_page_budget(client, max_pages, max_js_files),
        concurrency=concurrency,
        timeout=timeout,
        use_katana=use_katana,
        emit=emit,
        errors=errors,
        budget_coordinator=coordinator,
    )
    track_status(tracker, "web_crawl", crawl["status"], crawl.get("detail"))
    track_status(
        tracker, "katana",
        crawl.get("katana_status") or "COMPLETED",
        crawl.get("katana_error"),
        details={
            "tool": (crawl["result"].get("katana") or {}).get("tool"),
        } if crawl.get("katana_status") else None,
    )
    crawl_result = crawl["result"]
    pages = crawl_result.get("pages") or []

    sitemap_entries = (
        (sitemaps.get("result") or {}).get("analysis") or {}
    ).get("entries") or []
    extra_js = javascript_seed_urls(crawl_result, sitemap_entries)
    javascript = run_javascript_stage(
        client, scope, pages, extra_js,
        max_js_files=max_js_files,
        concurrency=concurrency,
        use_jsluice=use_jsluice,
        progress_callback=progress_callback,
        emit=emit,
        errors=errors,
    )
    track_status(tracker, "web_javascript", javascript["status"],
                 javascript.get("detail"))
    track_status(
        tracker, "jsluice",
        javascript.get("jsluice_status") or "COMPLETED",
        javascript.get("jsluice_status_error"),
        details={
            "tool": (javascript.get("jsluice_result") or {}).get("tool"),
        } if javascript.get("jsluice_status") else None,
    )

    page_frameworks: dict[str, Any] = {"names": [], "evidence": {}}
    for page in pages:
        page_frameworks = merge_frameworks(
            page_frameworks, (page.get("assets") or {}).get("frameworks") or {}
        )
    frameworks = merge_frameworks(page_frameworks,
                                  javascript.get("frameworks") or {})

    correlation = run_correlation_stage(
        pages,
        javascript.get("collection", {}).get("resources") or [],
        javascript.get("endpoints") or [],
        javascript.get("routes") or [],
        javascript.get("secret_findings") or [],
        emit=emit,
        errors=errors,
    )
    track_status(tracker, "web_correlation", correlation["status"],
                 correlation.get("detail"))

    findings, findings_truncated = collect_findings(
        robots_results=robots.get("results") or [],
        sitemap_result=sitemaps.get("result") or {},
        security_files=(security.get("result") or {}).get("files") or [],
        secret_findings=javascript.get("secret_findings") or [],
        endpoints=javascript.get("endpoints") or [],
        routes=javascript.get("routes") or [],
    )

    statuses = {
        "robots": robots["status"],
        "sitemaps": sitemaps["status"],
        "security_txt": security["status"],
        "crawl": crawl["status"],
        "javascript": javascript["status"],
        "correlation": correlation["status"],
    }
    overall = _overall_status(
        statuses, bool(javascript.get("endpoints")),
        bool(pages),
    )
    finished = utcnow()
    summary = _summary(
        client, pages, crawl_result, javascript, correlation,
        sitemaps.get("result") or {}, security.get("result") or {},
        robots, findings, findings_truncated,
    )

    overall_detail = _overall_detail(overall, statuses, {
        "robots": robots.get("detail"),
        "sitemaps": sitemaps.get("detail"),
        "security_txt": security.get("detail"),
        "crawl": crawl.get("detail"),
        "javascript": javascript.get("detail"),
        "correlation": correlation.get("detail"),
    })
    track_status(tracker, "web_discovery", overall, overall_detail)
    modules = tracker.to_dict() if tracker is not None else {}
    javascript_summary = javascript.get("jsluice_summary") or {}
    report = build_web_report(
        target={
            "input": scope.input,
            "base_url": scope.base_url,
            "base_domain": scope.base_domain,
            "origins": origins,
            "seeds": seed_urls,
        },
        scope_info=scope.to_dict(),
        status=overall,
        started_at=started.isoformat(),
        finished_at=finished.isoformat(),
        duration_seconds=(finished - started).total_seconds(),
        requests_used=client.request_count,
        budget={
            "max_requests": max_requests,
            "timeout": timeout,
            "delay": delay,
            "depth": depth,
            "max_pages": max_pages,
            "max_js_files": max_js_files,
            "max_sitemaps": max_sitemaps,
            "concurrency": concurrency,
            "verify_tls": verify_tls,
            "shared_budget": coordinator.snapshot(),
            "katana_proxy": (
                (crawl_result.get("katana") or {}).get("proxy") or {}
            ),
            "budget_model": (
                "shared hard cap across native client and Katana via "
                "local rate-limiting proxy; Katana allocated rate is "
                "concurrency req/s (proxy token bucket + katana -rl); "
                "HTTPS counted per CONNECT tunnel, not per inner "
                "request"
            ),
        },
        summary=summary,
        robots={
            "results": robots.get("results") or [],
            "attempts": robots.get("attempts") or [],
            "failures": robots.get("failures") or [],
            "summary": robots.get("summary") or {},
            "skipped_budget": robots.get("skipped_budget", 0),
        },
        sitemaps=build_sitemaps_section(sitemaps.get("result") or {}),
        security_txt={
            "files": (security.get("result") or {}).get("files") or [],
            "attempts": (security.get("result") or {}).get("attempts") or [],
            "failures": (security.get("result") or {}).get("failures") or [],
            "summary": summarize_security_txt(security.get("result") or {}),
            "stop_reason": (security.get("result") or {}).get("stop_reason"),
        },
        crawl=build_crawl_section(crawl_result),
        javascript=build_javascript_section(
            javascript.get("collection") or {},
            javascript.get("endpoints") or [],
            javascript.get("routes") or [],
            frameworks,
            javascript.get("domains") or {},
            javascript.get("source_maps") or [],
            javascript.get("secrets") or [],
            javascript.get("public_identifiers") or [],
            javascript.get("indicators") or [],
            javascript_summary,
            javascript.get("jsluice_error"),
        ),
        correlation=correlation.get("correlation") or {},
        findings=findings,
        modules=modules,
        errors=errors,
        katana=crawl_result.get("katana") or {},
        jsluice=_jsluice_payload(javascript),
    )
    report["stage_statuses"] = statuses

    emit("stage_start", "reporting")
    if output_dir is not None:
        try:
            write_web_reports(output_dir, report, report_format)
        except (OSError, ValueError) as error:
            # The tracker snapshot inside the (unwritten) report was
            # taken before this failure; re-track so run_summary and
            # any later status reads see FAILED, not the pre-write
            # COMPLETED/PARTIAL.
            track_status(tracker, "web_discovery", "FAILED",
                         str(error)[:200])
            emit("stage_end", "reporting", status="FAILED",
                 detail=str(error)[:200])
            raise
    emit("progress", "reporting", completed=1, total=1)
    emit("stage_end", "reporting", status="COMPLETED")
    logger.info(
        "Web discovery %s: %d pages, %d endpoints, %d routes (%d requests)",
        overall, len(pages), len(javascript.get("endpoints") or []),
        len(javascript.get("routes") or []), client.request_count,
    )
    return report


def _jsluice_payload(javascript: dict[str, Any]) -> dict[str, Any]:
    """Return jsluice's own results plus a truthful skip reason."""
    payload = dict(javascript.get("jsluice_result") or {})
    if not payload.get("error"):
        payload["error"] = javascript.get("jsluice_error")
    return payload


def _seed_plan(scope: WebScope,
               seeds: Optional[Iterable[str]]) -> tuple[list[str], list[str]]:
    extra_seeds = scope.filter_seeds(seeds or [])
    seed_urls: list[str] = []
    for url in scope.seed_urls + extra_seeds:
        normalized = normalize_url(url)
        if normalized and normalized not in seed_urls:
            seed_urls.append(normalized)
    return seed_urls, unique_origins(seed_urls)[:MAX_ORIGINS]


def _overall_status(statuses: dict[str, str], has_endpoints: bool,
                    has_pages: bool) -> str:
    if statuses["crawl"] == "FAILED" \
            and statuses["javascript"] in ("SKIPPED", "FAILED") \
            and not has_endpoints and not has_pages:
        return "FAILED"
    if any(status in ("PARTIAL", "FAILED") for status in statuses.values()):
        return "PARTIAL"
    return "COMPLETED"


def _overall_detail(overall: str, statuses: dict[str, str],
                    details: dict[str, Any]) -> Optional[str]:
    """Name the stages that degraded an overall PARTIAL/FAILED result."""
    if overall == "COMPLETED":
        return None
    problems = []
    for stage, status in statuses.items():
        if status not in ("PARTIAL", "FAILED"):
            continue
        detail = details.get(stage)
        label = f"{stage} [{status}]"
        problems.append(f"{label}: {detail}" if detail else label)
    prefix = "partial" if overall == "PARTIAL" else "failed"
    return f"{prefix}: " + "; ".join(problems) if problems else prefix


def _crawl_page_budget(client: Any, max_pages: int,
                       max_js_files: int) -> int:
    """Reserve request budget for JavaScript before the crawl spends it.

    JavaScript analysis is the part of the pipeline that produces
    endpoints and secrets, so a crawl must not exhaust the shared
    budget first.  Half of what is left is reserved, capped at the
    configured JS file budget.
    """
    remaining = max(0, int(client.max_requests) - int(client.request_count))
    js_reserve = min(max(0, int(max_js_files)), max(0, remaining // 2))
    return max(1, min(int(max_pages), remaining - js_reserve))


def _summary(
    client: Any,
    pages: list[dict[str, Any]],
    crawl_result: dict[str, Any],
    javascript: dict[str, Any],
    correlation: dict[str, Any],
    sitemap_result: dict[str, Any],
    security_result: dict[str, Any],
    robots: dict[str, Any],
    findings: list[dict[str, Any]],
    findings_truncated: int,
) -> dict[str, Any]:
    stats = javascript.get("collection", {}).get("stats") or {}
    endpoints = javascript.get("endpoints") or []
    actionable = [
        endpoint for endpoint in endpoints
        if (endpoint.get("category") or "api")
        not in ("content", "framework_internal", "static")
    ]
    security_summary = summarize_security_txt(security_result)
    return {
        "pages": len(pages),
        "pages_failed": len(crawl_result.get("failures") or []),
        "javascript_resources": stats.get("total", 0),
        "javascript_analyzed": stats.get("analyzed", 0),
        "javascript_failed": stats.get("failed", 0),
        "javascript_not_javascript": stats.get("not_javascript", 0),
        "javascript_budget_skipped": stats.get("budget_skipped", 0),
        "endpoints": len(actionable),
        "endpoints_all": len(endpoints),
        "endpoints_content": sum(
            1 for endpoint in endpoints
            if endpoint.get("category") == "content"
        ),
        "endpoints_framework_internal": sum(
            1 for endpoint in endpoints
            if endpoint.get("category") == "framework_internal"
        ),
        "endpoints_high_confidence": sum(
            1 for endpoint in endpoints
            if endpoint.get("confidence") == "high"
        ),
        "endpoints_dynamic": sum(
            1 for endpoint in endpoints if endpoint.get("dynamic")
        ),
        "routes": len(javascript.get("routes") or []),
        "secrets": len(javascript.get("secrets") or []),
        "public_identifiers": len(javascript.get("public_identifiers") or []),
        "indicators": len(javascript.get("indicators") or []),
        "findings": len(findings),
        "findings_truncated": findings_truncated,
        "findings_by_confidence": count_by_confidence(findings),
        "sitemap_urls": (sitemap_result.get("analysis") or {}).get(
            "total", 0
        ),
        "sitemap_files": len(sitemap_result.get("files") or []),
        "security_txt_files": len(security_result.get("files") or []),
        "security_txt_valid": security_summary.get("valid", 0),
        "security_txt_expired": security_summary.get("expired", 0),
        "robots_files": len(robots.get("results") or []),
        "shared_endpoints": (correlation.get("correlation") or {}).get(
            "summary", {}
        ).get("shared_endpoints", 0),
        "hosts": len((correlation.get("correlation") or {}).get("hosts")
                     or []),
        "katana_used": "katana" in (crawl_result.get("engines") or []),
        "jsluice_available": bool(
            (javascript.get("jsluice_result") or {}).get("available")
        ),
        "requests_used": client.request_count,
    }
