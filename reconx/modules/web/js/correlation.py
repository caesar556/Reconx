"""Correlation of pages, scripts, endpoints, routes and indicators.

The point of correlation is provenance: an endpoint is far more useful
when the report shows which script and which page(s) referenced it, and
an indicator is more interesting when the same value appears in several
bundles.  Correlation is pure data transformation -- it makes no
requests and draws no vulnerability conclusions.
"""

from __future__ import annotations

from typing import Any, Iterable, Optional
from urllib.parse import urlsplit

# Link lists and shared-item lists are reported complete: no caps.
# Deduplication still applies (``_bounded``), nothing is dropped.


def _host(url: Optional[str]) -> Optional[str]:
    if not isinstance(url, str) or "://" not in url:
        return None
    try:
        return (urlsplit(url).hostname or "").lower() or None
    except ValueError:
        return None


def _bounded(values: Iterable[Any]) -> list:
    """Deduplicate values, preserving order (no truncation)."""
    return list(dict.fromkeys(value for value in values if value))


def _inline_key(page_url: str, script_id: str) -> str:
    return f"inline:{page_url}#{script_id}"


def build_correlation(
    pages: Iterable[dict[str, Any]],
    resources: Iterable[dict[str, Any]],
    endpoints: Iterable[dict[str, Any]],
    routes: Iterable[dict[str, Any]],
    findings: Iterable[dict[str, Any]],
) -> dict[str, Any]:
    """Build page/script/endpoint/route/indicator relationships."""
    pages = list(pages or [])
    resources = list(resources or [])
    endpoints = list(endpoints or [])
    routes = list(routes or [])
    findings = list(findings or [])

    resource_by_key: dict[str, dict[str, Any]] = {
        resource.get("key"): resource
        for resource in resources if resource.get("key")
    }
    page_by_url: dict[str, dict[str, Any]] = {
        page.get("url"): page for page in pages if page.get("url")
    }
    script_pages: dict[str, list[str]] = {}
    page_scripts: dict[str, list[str]] = {}

    for resource in resources:
        key = resource.get("key")
        if not key:
            continue
        for page_url in resource.get("source_pages") or []:
            script_pages.setdefault(key, [])
            if page_url not in script_pages[key]:
                script_pages[key].append(page_url)
            page_scripts.setdefault(page_url, [])
            if key not in page_scripts[page_url]:
                page_scripts[page_url].append(key)

    for page in pages:
        page_url = page.get("url")
        if not page_url:
            continue
        assets = page.get("assets") or {}
        for script in assets.get("scripts") or []:
            if script.get("inline"):
                key = _inline_key(
                    page_url,
                    str(script.get("script_id") or "inline"),
                )
            else:
                key = script.get("url")
            if not key:
                continue
            page_scripts.setdefault(page_url, [])
            if key not in page_scripts[page_url]:
                page_scripts[page_url].append(key)
            script_pages.setdefault(key, [])
            if page_url not in script_pages[key]:
                script_pages[key].append(page_url)

    def link_sources(occurrences: list[dict[str, Any]]) -> tuple[
            list[str], list[str]]:
        scripts: list[str] = []
        page_urls: list[str] = []
        for occurrence in occurrences:
            source_file = occurrence.get("source_file")
            if not source_file:
                continue
            if source_file in resource_by_key:
                if source_file not in scripts:
                    scripts.append(source_file)
                for page_url in script_pages.get(source_file) or []:
                    if page_url not in page_urls:
                        page_urls.append(page_url)
            elif isinstance(source_file, str) and source_file.startswith(
                "inline:"
            ):
                if source_file not in scripts:
                    scripts.append(source_file)
                page_url = source_file[len("inline:"):].split("#", 1)[0]
                if page_url and page_url not in page_urls:
                    page_urls.append(page_url)
            elif source_file in page_by_url:
                if source_file not in page_urls:
                    page_urls.append(source_file)
        return scripts, page_urls

    endpoint_scripts: dict[str, list[str]] = {}
    endpoint_pages: dict[str, list[str]] = {}
    for endpoint in endpoints:
        key = endpoint.get("key") or endpoint.get("path")
        if not key:
            continue
        scripts, page_urls = link_sources(endpoint.get("occurrences") or [])
        if not scripts and endpoint.get("source_file"):
            scripts, page_urls = link_sources([{
                "source_file": endpoint.get("source_file"),
            }])
        endpoint_scripts[key] = scripts
        endpoint_pages[key] = page_urls

    route_scripts: dict[str, list[str]] = {}
    route_pages: dict[str, list[str]] = {}
    for route in routes:
        value = route.get("value") or route.get("path")
        if not value:
            continue
        scripts, page_urls = link_sources(route.get("occurrences") or [])
        route_scripts[value] = scripts
        route_pages[value] = page_urls

    finding_sources: dict[str, list[str]] = {}
    finding_pages: dict[str, list[str]] = {}
    for finding in findings:
        fingerprint = finding.get("fingerprint")
        if not fingerprint:
            continue
        context = finding.get("context") or {}
        source_files = context.get("source_files") or [
            finding.get("source_file")
        ]
        scripts: list[str] = []
        page_urls: list[str] = []
        for source_file in source_files:
            if not source_file:
                continue
            if source_file in resource_by_key:
                if source_file not in scripts:
                    scripts.append(source_file)
                for page_url in script_pages.get(source_file) or []:
                    if page_url not in page_urls:
                        page_urls.append(page_url)
            elif str(source_file).startswith("inline:"):
                if source_file not in scripts:
                    scripts.append(source_file)
                page_url = str(source_file)[len("inline:"):].split("#", 1)[0]
                if page_url not in page_urls:
                    page_urls.append(page_url)
        finding_sources[str(fingerprint)] = scripts
        finding_pages[str(fingerprint)] = page_urls

    # -- per-page view -------------------------------------------------
    page_records: list[dict[str, Any]] = []
    for page in pages:
        page_url = page.get("url")
        script_keys = page_scripts.get(page_url) or []
        page_endpoints = [
            key for key in endpoint_scripts
            if page_url in endpoint_pages.get(key, [])
        ]
        page_routes = [
            value for value in route_scripts
            if page_url in route_pages.get(value, [])
        ]
        page_indicators = [
            fingerprint for fingerprint, urls in finding_pages.items()
            if page_url in urls
        ]
        page_records.append({
            "url": page_url,
            "title": page.get("title"),
            "status": page.get("status"),
            "depth": page.get("depth"),
            "frameworks": list(page.get("frameworks") or []),
            "scripts": _bounded(script_keys),
            "endpoints": _bounded(page_endpoints),
            "routes": _bounded(page_routes),
            "indicator_fingerprints": _bounded(page_indicators),
            "counts": {
                "scripts": len(script_keys),
                "endpoints": len(page_endpoints),
                "routes": len(page_routes),
                "indicators": len(page_indicators),
            },
        })
    page_records.sort(
        key=lambda item: (-item["counts"]["endpoints"], item["url"] or "")
    )

    # -- per-script view ----------------------------------------------
    script_records: list[dict[str, Any]] = []
    for key, resource in resource_by_key.items():
        script_endpoints = [
            endpoint_key for endpoint_key, scripts in endpoint_scripts.items()
            if key in scripts
        ]
        script_routes = [
            value for value, scripts in route_scripts.items() if key in scripts
        ]
        script_indicators = [
            fingerprint for fingerprint, scripts in finding_sources.items()
            if key in scripts
        ]
        script_records.append({
            "key": key,
            "url": resource.get("url"),
            "inline": bool(resource.get("inline")),
            "filename": resource.get("filename"),
            "source_pages": _bounded(script_pages.get(key) or []),
            "discovered_from": resource.get("discovered_from"),
            "endpoints": _bounded(script_endpoints),
            "routes": _bounded(script_routes),
            "indicator_fingerprints": _bounded(script_indicators),
            "error": resource.get("error"),
            "counts": {
                "endpoints": len(script_endpoints),
                "routes": len(script_routes),
                "indicators": len(script_indicators),
            },
        })
    script_records.sort(key=lambda item: (
        -item["counts"]["endpoints"], str(item["key"])
    ))

    # -- per-endpoint view --------------------------------------------
    endpoint_records: list[dict[str, Any]] = []
    for endpoint in endpoints:
        key = endpoint.get("key") or endpoint.get("path")
        if not key:
            continue
        scripts = endpoint_scripts.get(key) or []
        page_urls = endpoint_pages.get(key) or []
        shared = len(scripts) > 1 or len(page_urls) > 1
        occurrences = endpoint.get("occurrences") or []
        endpoint_records.append({
            "key": key,
            "value": endpoint.get("value"),
            "path": endpoint.get("path"),
            "methods": list(endpoint.get("methods") or []),
            "kind": endpoint.get("kind"),
            "category": endpoint.get("category"),
            "confidence": endpoint.get("confidence"),
            "tags": list(endpoint.get("tags") or []),
            "dynamic": bool(endpoint.get("dynamic")),
            "resolved": bool(endpoint.get("resolved")),
            "scripts": _bounded(scripts),
            "pages": _bounded(page_urls),
            "source_files": _bounded(
                occurrence.get("source_file")
                for occurrence in occurrences
            ),
            "source_urls": _bounded(
                occurrence.get("source_url")
                for occurrence in occurrences
            ),
            "occurrences": len(occurrences),
            "shared": shared,
        })
    endpoint_records.sort(key=lambda item: (
        {"high": 0, "medium": 1, "low": 2}.get(item["confidence"], 3),
        not item["shared"],
        item["path"] or "",
    ))

    # -- per-route view -----------------------------------------------
    route_records: list[dict[str, Any]] = []
    for route in routes:
        value = route.get("value") or route.get("path")
        if not value:
            continue
        scripts = route_scripts.get(value) or []
        page_urls = route_pages.get(value) or []
        route_records.append({
            "value": value,
            "tags": list(route.get("tags") or []),
            "route_kind": route.get("route_kind"),
            "auth_related": bool(route.get("auth_related")),
            "admin_related": bool(route.get("admin_related")),
            "confidence": route.get("confidence"),
            "scripts": _bounded(scripts),
            "pages": _bounded(page_urls),
            "shared": len(scripts) > 1 or len(page_urls) > 1,
        })
    route_records.sort(key=lambda item: (
        not item["auth_related"], not item["admin_related"], item["value"]
    ))

    shared_endpoints = [
        {
            "key": item["key"],
            "value": item["value"],
            "tags": item["tags"],
            "confidence": item["confidence"],
            "scripts": len(item["scripts"]),
            "pages": len(item["pages"]),
        }
        for item in endpoint_records if item["shared"]
    ]
    shared_routes = [
        {
            "value": item["value"],
            "tags": item["tags"],
            "scripts": len(item["scripts"]),
            "pages": len(item["pages"]),
        }
        for item in route_records if item["shared"]
    ]
    shared_indicators = []
    for finding in findings:
        fingerprint = finding.get("fingerprint")
        if not fingerprint:
            continue
        scripts = finding_sources.get(str(fingerprint)) or []
        page_urls = finding_pages.get(str(fingerprint)) or []
        if len(scripts) > 1 or len(page_urls) > 1:
            shared_indicators.append({
                "type": finding.get("type"),
                "kind": finding.get("kind"),
                "value": finding.get("value"),
                "confidence": finding.get("confidence"),
                "fingerprint": fingerprint,
                "scripts": len(scripts),
                "pages": len(page_urls),
            })
    # (shared_indicators kept complete, like the other shared lists)

    hosts = sorted({
        host for host in (
            [_host(page.get("url")) for page in pages]
            + [_host(resource.get("url")) for resource in resources]
        ) if host
    })

    return {
        "pages": page_records,
        "scripts": script_records,
        "endpoints": endpoint_records,
        "routes": route_records,
        "shared_endpoints": shared_endpoints,
        "shared_routes": shared_routes,
        "shared_indicators": shared_indicators,
        "hosts": hosts,
        "summary": {
            "pages": len(page_records),
            "scripts": len(script_records),
            "endpoints": len(endpoint_records),
            "routes": len(route_records),
            "shared_endpoints": len(shared_endpoints),
            "shared_routes": len(shared_routes),
            "shared_indicators": len(shared_indicators),
            "pages_with_scripts": sum(
                1 for page in page_records if page["scripts"]
            ),
            "scripts_without_page": sum(
                1 for script in script_records
                if not script["source_pages"]
            ),
        },
    }
