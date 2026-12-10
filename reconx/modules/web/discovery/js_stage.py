"""JavaScript stage: collection, static analysis and jsluice enrichment."""

from __future__ import annotations

import logging
from typing import Any, Callable, Iterable, Optional

from reconx.modules.web.discovery.common import (
    merge_frameworks,
    record_error,
    worst_status,
)
from reconx.modules.web.js.collect import collect_javascript
from reconx.modules.web.js.extract import (
    extract_domains,
    extract_endpoints,
    extract_frameworks_from_js,
    extract_routes,
    extract_source_maps,
    merge_endpoint_sets,
)
from reconx.modules.web.js.jsluice import run_jsluice, summarize_jsluice
from reconx.modules.web.js.secrets import (
    merge_secret_findings,
    scan_secrets,
)
from reconx.utils.tool_probe import probe_tool_version, tool_details

logger = logging.getLogger(__name__)


def run_javascript_stage(
    client: Any,
    scope: Any,
    pages: list[dict[str, Any]],
    extra_urls: list[dict[str, Any]],
    *,
    max_js_files: int,
    concurrency: int,
    use_jsluice: bool,
    progress_callback: Optional[Callable[[dict[str, Any]], None]],
    emit: Any,
    errors: list[dict[str, Any]],
) -> dict[str, Any]:
    """Collect JavaScript resources and run every static analyzer."""
    collection = _collect(
        client, scope, pages, extra_urls,
        max_js_files=max_js_files,
        concurrency=concurrency,
        progress_callback=progress_callback,
        emit=emit,
        errors=errors,
    )
    analysis = _analyze(
        collection, scope,
        max_js_files=max_js_files,
        use_jsluice=use_jsluice,
        emit=emit,
        errors=errors,
    )
    status = _collection_status(collection)
    status = worst_status(
        status, "PARTIAL" if analysis["analysis_failures"] else "COMPLETED"
    )
    detail = _collection_detail(collection, analysis)
    emit("stage_end", "js_analysis", status=status, detail=detail,
         total=len(collection.get("resources") or []))
    jsluice_status, jsluice_status_error = jsluice_tracker_status(
        analysis, use_jsluice=use_jsluice
    )
    return {
        "collection": collection,
        **analysis,
        "status": status,
        "detail": detail,
        "jsluice_status": jsluice_status,
        "jsluice_status_error": jsluice_status_error,
    }


def jsluice_tracker_status(
    analysis: dict[str, Any], *, use_jsluice: bool
) -> tuple[str, Any]:
    """Execution-tracker status for the optional jsluice enrichment.

    Mirrors the Katana policy: user-disabled or no-JavaScript is
    SKIPPED, a missing/unusable binary is DEGRADED (the native
    analyzers still ran), a partial run is PARTIAL.
    """
    if not use_jsluice:
        return "SKIPPED", "DISABLED"
    result = analysis.get("jsluice_result") or {}
    # _analyze sets NO_JAVASCRIPT when nothing was analyzed, and
    # jsluice itself reports that code for an empty resource list.
    if analysis.get("jsluice_error") == "NO_JAVASCRIPT" \
            or result.get("error") == "NO_JAVASCRIPT":
        return "SKIPPED", "NO_JAVASCRIPT"
    if not result:
        return "SKIPPED", analysis.get("jsluice_error") or "NOT_RUN"
    if not result.get("available"):
        return "DEGRADED", result.get("error") or "JSLUICE_NOT_FOUND"
    if result.get("partial"):
        return "PARTIAL", result.get("error") or result.get("detail")
    if result.get("error"):
        return "DEGRADED", result.get("error")
    return "COMPLETED", None


def _collection_status(collection: dict[str, Any]) -> str:
    stats = collection.get("stats") or {}
    if not stats.get("total"):
        return "SKIPPED"
    if not stats.get("analyzed"):
        return "PARTIAL" if stats.get("budget_exhausted") else "FAILED"
    if stats.get("failed") or stats.get("budget_exhausted"):
        return "PARTIAL"
    return "COMPLETED"


def _collection_detail(collection: dict[str, Any],
                       analysis: dict[str, Any]) -> Optional[str]:
    stats = collection.get("stats") or {}
    if not stats.get("total"):
        return "no JavaScript resources discovered"
    if not stats.get("analyzed"):
        if stats.get("budget_exhausted") or stats.get("budget_skipped"):
            return ("request budget exhausted before any JavaScript "
                    "could be analyzed")
        return "no JavaScript resource could be retrieved"
    if stats.get("budget_exhausted") or stats.get("budget_skipped"):
        return (f"request budget exhausted "
                f"({stats.get('budget_skipped', 0)} resource(s) skipped)")
    if analysis["analysis_failures"]:
        return f"{analysis['analysis_failures']} JavaScript file(s) failed analysis"
    reasons = {
        reason: count
        for reason, count in (stats.get("failure_reasons") or {}).items()
        if reason not in ("NOT_JAVASCRIPT", "EMPTY_BODY")
    }
    if reasons:
        return "resource failures: " + ", ".join(
            f"{reason} x{count}" for reason, count in sorted(reasons.items())
        )
    return None


def _collect(
    client: Any,
    scope: Any,
    pages: list[dict[str, Any]],
    extra_urls: list[dict[str, Any]],
    *,
    max_js_files: int,
    concurrency: int,
    progress_callback: Optional[Callable[[dict[str, Any]], None]],
    emit: Any,
    errors: list[dict[str, Any]],
) -> dict[str, Any]:
    emit("stage_start", "js_collection")
    collection: dict[str, Any] = {
        "resources": [], "skipped": [],
        "stats": {"total": 0, "analyzed": 0, "failed": 0},
    }
    try:
        collection = collect_javascript(
            client,
            scope,
            pages,
            extra_urls,
            max_files=max_js_files,
            max_js_depth=1,
            concurrency=concurrency,
            progress_callback=progress_callback,
        )
    except Exception as error:
        record_error(errors, "web_javascript", type(error).__name__, error)
        logger.warning("JavaScript collection failed: %s", error)
    emit("stage_end", "js_collection", status=_collection_status(collection),
         detail=_collection_detail(collection, {"analysis_failures": 0}),
         total=len(collection.get("resources") or []))
    return collection


def _analyze(
    collection: dict[str, Any],
    scope: Any,
    *,
    max_js_files: int,
    use_jsluice: bool,
    emit: Any,
    errors: list[dict[str, Any]],
) -> dict[str, Any]:
    resources = collection.get("resources") or []
    emit("stage_start", "js_analysis", total=len(resources))
    endpoint_groups: list[list[dict[str, Any]]] = []
    route_groups: list[list[dict[str, Any]]] = []
    native_secrets: list[dict[str, Any]] = []
    js_frameworks: dict[str, Any] = {"names": [], "evidence": {}}
    domains: dict[str, dict[str, Any]] = {}
    source_maps: list[dict[str, Any]] = []
    analyzed_resources: list[dict[str, Any]] = []
    analysis_failures = 0

    for index, resource in enumerate(resources, start=1):
        content = resource.get("content")
        resource_key = resource.get("key") or resource.get("url")
        source_pages = resource.get("source_pages") or []
        source_url = resource.get("url") or (
            source_pages[0] if source_pages else None
        )
        label = resource.get("filename") or resource_key
        if not content:
            emit("progress", "js_analysis", completed=index,
                 total=len(resources), detail=label,
                 result=resource.get("error") or "SKIPPED")
            continue
        analyzed_resources.append(resource)
        try:
            file_endpoints = extract_endpoints(
                content, source_file=resource_key,
                source_url=source_url, scope=scope,
            )
            file_routes = extract_routes(
                content, source_file=resource_key, source_url=source_url,
            )
            for record in file_endpoints + file_routes:
                for occurrence in record.get("occurrences") or []:
                    occurrence["source_file_name"] = label
            endpoint_groups.append(file_endpoints)
            route_groups.append(file_routes)
            js_frameworks = merge_frameworks(
                js_frameworks, extract_frameworks_from_js(content)
            )
            _merge_domains(domains, extract_domains(content))
            for source_map in extract_source_maps(content, source_url):
                source_map["source_file"] = resource_key
                source_map["source_file_name"] = label
                source_maps.append(source_map)
            scanned = scan_secrets(
                content, source_file=resource_key, source_url=source_url
            )
            native_secrets.extend(scanned.get("findings") or [])
            emit("progress", "js_analysis", completed=index,
                 total=len(resources), detail=label, result="OK")
        except Exception as error:
            analysis_failures += 1
            record_error(errors, "web_js_analysis", type(error).__name__, error)
            logger.debug("JS analysis failed for %s", label, exc_info=True)
            emit("progress", "js_analysis", completed=index,
                 total=len(resources), detail=label,
                 result="ANALYSIS_ERROR")

    endpoints = merge_endpoint_sets(endpoint_groups)
    routes = _merge_routes(route_groups)
    jsluice_result: dict[str, Any] = {}
    jsluice_error: Optional[str] = None
    if use_jsluice and analyzed_resources:
        jsluice_result, jsluice_error = _run_jsluice(
            analyzed_resources, scope, max_js_files, errors
        )
        if jsluice_result.get("endpoints"):
            endpoints = merge_endpoint_sets(
                [endpoints, jsluice_result["endpoints"]]
            )
    else:
        jsluice_error = "NOT_RUN" if not use_jsluice else "NO_JAVASCRIPT"

    secret_findings = merge_secret_findings(
        native_secrets + (jsluice_result.get("secret_findings") or [])
    )
    return {
        "endpoints": endpoints,
        "routes": routes,
        "frameworks": js_frameworks,
        "domains": domains,
        "source_maps": source_maps,
        "secret_findings": secret_findings,
        "secrets": [
            finding for finding in secret_findings
            if finding.get("category") == "credential"
        ],
        "public_identifiers": [
            finding for finding in secret_findings
            if finding.get("category") == "public_identifier"
        ],
        "indicators": [
            finding for finding in secret_findings
            if finding.get("type") == "js.indicator"
        ],
        "jsluice_result": jsluice_result,
        "jsluice_summary": summarize_jsluice(jsluice_result or {}),
        "jsluice_error": jsluice_error,
        "analysis_failures": analysis_failures,
    }


def _run_jsluice(
    analyzed_resources: list[dict[str, Any]],
    scope: Any,
    max_js_files: int,
    errors: list[dict[str, Any]],
) -> tuple[dict[str, Any], Optional[str]]:
    try:
        result = run_jsluice(
            analyzed_resources, scope=scope, max_files=max_js_files
        )
        if isinstance(result, dict):
            # Diagnostic only: installed jsluice version (jsluice
            # exposes no --version output, so this usually records
            # availability with version=None).
            result["tool"] = tool_details(probe_tool_version("jsluice"))
    except Exception as error:
        record_error(errors, "web_js_analysis", type(error).__name__, error)
        logger.warning("jsluice enrichment failed: %s", error)
        return {}, type(error).__name__
    if result.get("partial"):
        record_error(errors, "web_js_analysis",
                     result.get("error") or "JSLUICE_PARTIAL",
                     result.get("detail"))
    return result, result.get("error")


def _merge_domains(
    target: dict[str, dict[str, Any]],
    incoming: dict[str, dict[str, Any]],
) -> None:
    for host, entry in incoming.items():
        merged = target.setdefault(host, {"count": 0, "schemes": []})
        merged["count"] += entry.get("count", 0)
        merged["schemes"] = sorted(
            set(merged["schemes"]) | set(entry.get("schemes") or [])
        )


def _merge_routes(
    groups: Iterable[list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    store: dict[str, dict[str, Any]] = {}
    rank = {"low": 0, "medium": 1, "high": 2}
    for group in groups:
        for route in group:
            value = route.get("value")
            if not value:
                continue
            existing = store.get(value)
            if existing is None:
                store[value] = route
                continue
            existing["occurrences"].extend(route.get("occurrences") or [])
            existing["tags"] = sorted(
                set(existing.get("tags") or []) | set(route.get("tags") or [])
            )
            if rank.get(route.get("confidence"), 0) > \
                    rank.get(existing.get("confidence"), 0):
                existing["confidence"] = route.get("confidence")
    routes = list(store.values())
    for route in routes:
        tags = set(route.get("tags") or [])
        route["route_kind"] = "api" if "api" in tags else "frontend"
        route["auth_related"] = bool(
            {"auth", "registration", "password_reset"} & tags
        )
        route["admin_related"] = "admin" in tags
    routes.sort(key=lambda item: (
        not item.get("auth_related"), item.get("value") or ""
    ))
    return routes
