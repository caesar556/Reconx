"""Crawl stage: native crawler plus optional Katana enrichment."""

from __future__ import annotations

import logging
from typing import Any

from reconx.modules.web.budget import RateLimitProxy
from reconx.modules.web.crawl import crawl_site
from reconx.modules.web.discovery.common import record_error
from reconx.modules.web.urls import is_javascript_url
from reconx.utils.tool_probe import probe_tool_version, tool_details

logger = logging.getLogger(__name__)


def run_crawl_stage(
    client: Any,
    scope: Any,
    seed_urls: list[str],
    *,
    depth: int,
    max_pages: int,
    concurrency: int,
    timeout: float,
    use_katana: bool,
    emit: Any,
    errors: list[dict[str, Any]],
    budget_coordinator: Any = None,
) -> dict[str, Any]:
    """Run the crawl and return result plus a truthful status."""
    emit("stage_start", "crawl", total=len(seed_urls))
    result: dict[str, Any] = {
        "engines": [], "pages": [], "failures": [], "skipped": [],
        "discovered_urls": [], "partial": False,
    }
    status = "COMPLETED"
    detail: Any = None
    katana_info: tuple[str, Any] = ("FAILED", "crawl failed")

    try:
        def crawl_progress(completed: int, total: int,
                           live_count: int) -> None:
            emit("progress", "crawl", completed=completed, total=total,
                 detail=f"{live_count} page(s)", result="CRAWLING")

        # Route Katana through the local rate-limiting proxy so both
        # engines share one hard request budget (and the proxy
        # validates destinations against scope).  A proxy that fails
        # to start degrades to Katana's own -rl limiter, recorded in
        # the result instead of aborting the crawl.
        proxy: Any = None
        proxy_url = None
        proxy_error = None
        if use_katana and budget_coordinator is not None:
            try:
                proxy = RateLimitProxy(budget_coordinator, scope)
                proxy_url = proxy.start()
            except Exception as error:  # noqa: BLE001 - degrade, don't abort
                proxy_error = f"{type(error).__name__}: {error}"[:300]
                logger.warning(
                    "Rate-limiting proxy unavailable (%s); Katana "
                    "will use its own -rl limiter", proxy_error)
                proxy = None
                proxy_url = None
        try:
            result = crawl_site(
                client,
                scope,
                seed_urls,
                depth=depth,
                max_pages=max_pages,
                concurrency=concurrency,
                use_katana=use_katana,
                rate_limit=max(1, concurrency * 2),
                crawl_timeout=max(60.0, timeout * 18),
                progress_callback=crawl_progress,
                proxy_url=proxy_url,
            )
        finally:
            proxy_stats = proxy.stats() if proxy is not None else {}
            if proxy is not None:
                proxy.stop()
            if isinstance(result.get("katana"), dict):
                result["katana"]["proxy"] = {
                    "enabled": proxy_url is not None,
                    "url": proxy_url,
                    "error": proxy_error,
                    "stats": proxy_stats,
                }
            if budget_coordinator is not None:
                result["budget"] = budget_coordinator.snapshot()
        pages = result.get("pages") or []
        failures = result.get("failures") or []
        native = result.get("native") or {}
        katana_info = katana_tracker_status(result, use_katana=use_katana)
        if use_katana:
            # Diagnostic only: records the installed Katana version
            # next to its result so drift is attributable later.
            probe = probe_tool_version("katana")
            katana_dict = result.get("katana")
            if isinstance(katana_dict, dict):
                katana_dict["tool"] = tool_details(probe)
        if not pages and failures:
            status = "FAILED"
            detail = "no page could be fetched"
        elif result.get("partial") or failures:
            status = "PARTIAL"
            katana = result.get("katana") or {}
            if native.get("budget_exhausted") or client.budget_exhausted:
                detail = "request budget exhausted"
            elif katana.get("partial"):
                detail = (
                    f"Katana crawl was partial: {katana.get('url_count', 0)} "
                    f"URL(s) kept"
                )
                if katana.get("timed_out"):
                    detail += " (wall-clock limit)"
                elif katana.get("error"):
                    detail += f" ({katana.get('error')})"
            else:
                detail = f"{len(failures)} page fetch(es) failed"
        # The katana error is already part of ``failures``; recording it
        # here again would duplicate it in the report.
        for failure in failures[:50]:
            record_error(errors, "web_crawl", failure.get("error"),
                         failure.get("detail") or failure.get("url"))
    except Exception as error:
        status = "FAILED"
        detail = str(error)
        record_error(errors, "web_crawl", type(error).__name__, error)
        logger.warning("Crawl failed: %s", error)

    emit("stage_end", "crawl", status=status, detail=detail,
         total=len(result.get("pages") or []))
    return {
        "result": result,
        "status": status,
        "detail": detail,
        "katana_status": katana_info[0],
        "katana_error": katana_info[1],
    }


def katana_tracker_status(
    result: dict[str, Any], *, use_katana: bool
) -> tuple[str, Any]:
    """Execution-tracker status for the optional Katana enrichment.

    Missing Katana degrades coverage (the native crawler still ran)
    instead of reading as a clean COMPLETED crawl: DEGRADED when the
    binary is unavailable, SKIPPED when the user disabled it or it
    never ran, PARTIAL when it ran but timed out/exited nonzero.
    """
    if not use_katana:
        return "SKIPPED", "DISABLED"
    katana = result.get("katana") or {}
    if "katana" not in (result.get("engines") or []):
        if not katana.get("available"):
            return "DEGRADED", katana.get("error") or "KATANA_NOT_FOUND"
        return "SKIPPED", katana.get("error") or "NOT_RUN"
    if katana.get("partial"):
        return "PARTIAL", katana.get("error") or katana.get("detail")
    if katana.get("error"):
        return "DEGRADED", katana.get("error")
    return "COMPLETED", None


def javascript_seed_urls(crawl_result: dict[str, Any],
                         sitemap_entries: list[dict[str, Any]]) -> list[dict]:
    """Collect Katana- and sitemap-discovered JavaScript references."""
    extra: list[dict[str, Any]] = []
    for item in crawl_result.get("discovered_urls") or []:
        if is_javascript_url(item.get("url") or ""):
            extra.append({
                "url": item.get("url"),
                "discovery_method": "katana",
                # Katana records the page/script that linked the URL.
                "source_url": item.get("source"),
            })
    for entry in sitemap_entries or []:
        if entry.get("kind") == "asset" and is_javascript_url(
            entry.get("url") or ""
        ):
            extra.append({
                "url": entry.get("url"),
                "discovery_method": "sitemap",
                "source_url": entry.get("discovered_from"),
            })
    return extra
