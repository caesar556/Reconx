"""Crawl stage: native crawler plus optional Katana enrichment."""

from __future__ import annotations

import logging
from typing import Any

from reconx.modules.web.crawl import crawl_site
from reconx.modules.web.discovery.common import record_error
from reconx.modules.web.urls import is_javascript_url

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
) -> dict[str, Any]:
    """Run the crawl and return result plus a truthful status."""
    emit("stage_start", "crawl", total=len(seed_urls))
    result: dict[str, Any] = {
        "engines": [], "pages": [], "failures": [], "skipped": [],
        "discovered_urls": [], "partial": False,
    }
    status = "COMPLETED"
    detail: Any = None

    try:
        def crawl_progress(completed: int, total: int,
                           live_count: int) -> None:
            emit("progress", "crawl", completed=completed, total=total,
                 detail=f"{live_count} page(s)", result="CRAWLING")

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
        )
        pages = result.get("pages") or []
        failures = result.get("failures") or []
        native = result.get("native") or {}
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
    return {"result": result, "status": status, "detail": detail}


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
