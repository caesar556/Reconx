"""well-known asset file stages: robots.txt, sitemaps, security.txt."""

from __future__ import annotations

import logging
from typing import Any, Callable, Optional

from reconx.modules.web.discovery.common import record_error
from reconx.modules.web.robots import parse_robots, robots_url, summarize_robots
from reconx.modules.web.security_txt import discover_security_txt
from reconx.modules.web.sitemaps import discover_sitemaps

logger = logging.getLogger(__name__)


def run_robots_stage(client: Any, scope: Any, origins: list[str],
                     emit: Any) -> dict[str, Any]:
    """Fetch and parse robots.txt for every origin."""
    results: list[dict[str, Any]] = []
    attempts: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    skipped_budget = 0
    emit("stage_start", "robots", total=len(origins))

    for index, origin in enumerate(origins, start=1):
        url = robots_url(origin)
        if not scope.validate_url(url):
            attempts.append({"url": url, "result": "OUT_OF_SCOPE"})
            emit("progress", "robots", completed=index, total=len(origins),
                 detail=url, result="OUT_OF_SCOPE")
            continue
        if client.budget_exhausted:
            skipped_budget += 1
            attempts.append({"url": url, "result": "SKIPPED_BUDGET"})
            emit("progress", "robots", completed=index, total=len(origins),
                 detail=url, result="SKIPPED_BUDGET")
            continue
        result = client.get(url)
        if result.error:
            failures.append({"url": url, "error": result.error,
                             "detail": result.error_detail})
            attempts.append({"url": url, "result": result.error})
            emit("progress", "robots", completed=index, total=len(origins),
                 detail=url, result=result.error)
            continue
        if result.status in (404, 410):
            attempts.append({"url": url, "result": "NOT_FOUND"})
        elif result.status in (401, 403):
            attempts.append({"url": url, "result": "ACCESS_DENIED"})
        elif result.status is not None and 200 <= result.status < 300:
            parsed = parse_robots(result.text, url)
            parsed["status_code"] = result.status
            results.append(parsed)
            attempts.append({"url": url, "result": "FOUND"})
        else:
            failures.append({
                "url": url, "error": f"HTTP_{result.status}",
                "detail": None,
            })
            attempts.append({"url": url, "result": f"HTTP_{result.status}"})
        emit("progress", "robots", completed=index, total=len(origins),
             detail=url, result=attempts[-1]["result"])

    summary = summarize_robots(results)
    if results and failures:
        status = "PARTIAL"
        detail = f"{len(failures)} robots.txt file(s) failed"
    elif results:
        status = "COMPLETED"
        detail = None
    elif failures and not any(
        attempt["result"] in ("NOT_FOUND", "ACCESS_DENIED")
        for attempt in attempts
    ):
        status = "FAILED"
        detail = "all robots.txt requests failed"
    elif skipped_budget:
        status = "PARTIAL"
        detail = "request budget exhausted"
    else:
        status = "COMPLETED"
        detail = "no robots.txt found"
    emit("stage_end", "robots", status=status, detail=detail,
         total=len(attempts))
    return {
        "results": results,
        "attempts": attempts,
        "failures": failures,
        "summary": summary,
        "skipped_budget": skipped_budget,
        "status": status,
        "detail": detail,
    }


def run_sitemaps_stage(
    client: Any,
    origins: list[str],
    *,
    robots_sitemaps: list[str],
    max_sitemaps: int,
    progress_callback: Optional[Callable[[dict[str, Any]], None]],
    emit: Any,
    errors: list[dict[str, Any]],
) -> dict[str, Any]:
    """Discover and parse sitemaps, including nested indexes."""
    emit("stage_start", "sitemaps")
    result: dict[str, Any] = {}
    status = "COMPLETED"
    detail: Any = None
    try:
        result = discover_sitemaps(
            client,
            origins,
            robots_sitemaps=robots_sitemaps,
            max_sitemaps=max_sitemaps,
            progress_callback=progress_callback,
        )
        failures = result.get("failures") or []
        reasons = result.get("failure_reasons") or {}
        reason_text = ", ".join(
            f"{reason} x{count}" for reason, count in sorted(reasons.items())
        )
        if result.get("out_of_scope"):
            record_error(
                errors, "web_sitemaps", "OUT_OF_SCOPE",
                f"{result['out_of_scope']} sitemap URL(s) were outside scope",
            )
        if failures and not result.get("files"):
            status = "FAILED"
            detail = "all sitemap requests failed"
            if reason_text:
                detail += f": {reason_text}"
        elif failures or result.get("skipped_budget"):
            status = "PARTIAL"
            if result.get("skipped_budget"):
                detail = "request budget exhausted"
            else:
                detail = f"{len(failures)} sitemap request(s) failed"
                if reason_text:
                    detail += f": {reason_text}"
        for failure in failures:
            record_error(
                errors, "web_sitemaps", failure.get("error"),
                failure.get("detail") or failure.get("url"),
            )
    except Exception as error:  # sitemaps must not abort crawling
        status = "FAILED"
        detail = str(error)
        record_error(errors, "web_sitemaps", type(error).__name__, error)
        logger.warning("Sitemap discovery failed: %s", error)
    emit("stage_end", "sitemaps", status=status, detail=detail,
         total=len((result or {}).get("attempts") or []))
    return {"result": result, "status": status, "detail": detail}


def run_security_txt_stage(client: Any, origins: list[str], *,
                           emit: Any,
                           errors: list[dict[str, Any]]) -> dict[str, Any]:
    """Fetch and validate security.txt for each origin."""
    emit("stage_start", "security_txt", total=len(origins) * 2)
    result: dict[str, Any] = {}
    status = "COMPLETED"
    detail: Any = None
    try:
        result = discover_security_txt(
            client, origins, max_origins=10
        )
        failures = result.get("failures") or []
        if result.get("stop_reason") == "MAX_REQUESTS_EXCEEDED":
            status = "PARTIAL"
            detail = "request budget exhausted"
            record_error(
                errors, "web_security_txt", "MAX_REQUESTS_EXCEEDED",
                "security.txt discovery skipped after budget exhaustion",
            )
        elif failures and not result.get("files"):
            status = "FAILED"
            detail = "all security.txt requests failed"
        elif failures:
            status = "PARTIAL"
            detail = f"{len(failures)} security.txt request(s) failed"
        for failure in failures:
            record_error(
                errors, "web_security_txt", failure.get("error"),
                failure.get("detail") or failure.get("url"),
            )
    except Exception as error:
        status = "FAILED"
        detail = str(error)
        record_error(errors, "web_security_txt", type(error).__name__, error)
        logger.warning("security.txt discovery failed: %s", error)
    emit("stage_end", "security_txt", status=status, detail=detail,
         total=len((result or {}).get("attempts") or []))
    return {"result": result, "status": status, "detail": detail}
