"""JavaScript collection and deduplication.

Sources: external script tags, inline scripts, modulepreload links,
Katana-discovered URLs, sitemap entries and static ``import``/
``require``/worker references inside already-fetched bundles.

The collector is deliberately lazy and bounded: each URL is fetched at
most once, concurrency is capped, and the request budget is owned by
the shared HTTP client.  Inline JavaScript is stored as untrusted text
and never executed.
"""

from __future__ import annotations

import hashlib
import logging
import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Iterable, Optional
from urllib.parse import urlsplit

from reconx.modules.web.urls import (
    is_javascript_url,
    normalize_url,
    resolve_reference,
)

logger = logging.getLogger(__name__)

_IMPORT_REFERENCE = re.compile(
    r"""(?:\bimport\s*(?:[\w*\s{},]*?\s*from\s*)?|"""
    r"""\brequire\s*\(\s*|\bimport\s*\(\s*|"""
    r"""\b(?:new\s+)?(?:Shared)?Worker\s*\(\s*|"""
    r"""\bimportScripts\s*\(\s*|"""
    r"""\bserviceWorker\s*\.\s*register\s*\(\s*)"""
    r"""["']([^"'\n]{1,512})["']""",
)
_HASHED_NAME = re.compile(
    r"(?:[.-][0-9a-f]{8,}|[.-][A-Za-z0-9_-]{16,})\.(?:m?js)$",
    re.IGNORECASE,
)
_VERSIONED_NAME = re.compile(
    r"(?:[.-]v?\d+\.\d+(?:\.\d+)?|(?:ver|version|v)=\d+(?:\.\d+)+)",
    re.IGNORECASE,
)
_HTML_TYPES = ("text/html", "application/xhtml+xml")

# Vendor/theme bundles are usually identical across hosts and rarely
# carry application endpoints; they are fetched only after real app
# bundles have been selected.
_VENDOR_PATH_HINTS = (
    "/theming_assets/", "/vendor/", "/jquery", "/bootstrap",
    "/lightbox", "/select2/", "/summernote", "/sweetalert",
    "/datatables", "/clipboard", "/cdn-cgi/",
)


def script_filename(url: str) -> str:
    path = urlsplit(url).path
    return path.rsplit("/", 1)[-1] or path or url


def is_hashed_filename(url: str) -> bool:
    return bool(_HASHED_NAME.search(script_filename(url)))


def is_versioned_filename(url: str) -> bool:
    return bool(_VERSIONED_NAME.search(url))


def extract_js_references(text: str, base_url: str,
                          scope: Any = None) -> list[str]:
    """Extract static JS->JS references, resolved against ``base_url``."""
    if not text:
        return []
    references: list[str] = []
    seen: set[str] = set()
    for match in _IMPORT_REFERENCE.finditer(text):
        reference = match.group(1).strip()
        if not reference:
            continue
        lowered = reference.lower()
        if lowered.startswith(("data:", "javascript:", "mailto:", "blob:")):
            continue
        if not (
            reference.startswith(("/", "./", "../"))
            or lowered.startswith(("http://", "https://", "//"))
        ):
            # Bare package specifier ("react", "lodash") is not a
            # fetchable in-scope resource.
            continue
        resolved = resolve_reference(base_url, reference)
        if resolved is None:
            continue
        if not is_javascript_url(resolved):
            continue
        if scope is not None and not scope.validate_url(resolved):
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        references.append(resolved)
    return references


def _inline_key(page_url: str, script_id: str) -> str:
    return f"inline:{page_url}#{script_id}"


def build_resource_registry(
    pages: Iterable[dict[str, Any]],
    extra_urls: Iterable[Any] = (),
) -> dict[str, dict[str, Any]]:
    """Build a deduplicated registry without making any requests."""
    registry: dict[str, dict[str, Any]] = {}

    for page in pages:
        page_url = page.get("url")
        assets = page.get("assets") or {}
        for script in assets.get("scripts") or []:
            if script.get("inline"):
                text = script.get("text") or ""
                if not text.strip():
                    continue
                script_id = script.get("script_id") or hashlib.sha1(
                    text.encode("utf-8", errors="ignore")
                ).hexdigest()[:12]
                key = _inline_key(page_url or "page", script_id)
                if key in registry:
                    continue
                registry[key] = {
                    "key": key,
                    "url": None,
                    "inline": True,
                    "script_id": script_id,
                    "source_pages": [page_url] if page_url else [],
                    "discovery_methods": [
                        script.get("discovery_method") or "inline_script"
                    ],
                    "content": text,
                    "size": len(text),
                    "depth": 0,
                    "status": None,
                    "content_type": None,
                    "error": None,
                    "truncated": bool(script.get("truncated")),
                    "discovered_from": page_url,
                }
                continue
            url = script.get("url")
            normalized = None
            if url:
                if page_url:
                    normalized = resolve_reference(page_url, url)
                if normalized is None:
                    normalized = normalize_url(url)
            if normalized is None:
                continue
            entry = registry.get(normalized)
            if entry is None:
                entry = {
                    "key": normalized,
                    "url": normalized,
                    "inline": False,
                    "script_id": None,
                    "source_pages": [],
                    "discovery_methods": [],
                    "content": None,
                    "size": 0,
                    "depth": 0,
                    "status": None,
                    "content_type": None,
                    "error": None,
                    "truncated": False,
                    "discovered_from": page_url,
                }
                registry[normalized] = entry
            if page_url and page_url not in entry["source_pages"]:
                entry["source_pages"].append(page_url)
            method = script.get("discovery_method") or "html_script_tag"
            if method not in entry["discovery_methods"]:
                entry["discovery_methods"].append(method)

    for item in extra_urls or []:
        if isinstance(item, str):
            raw_url, method, source_url = item, "crawl", None
        elif isinstance(item, dict):
            raw_url = item.get("url")
            method = item.get("discovery_method") or "crawl"
            source_url = item.get("source_url")
        else:
            continue
        normalized = normalize_url(raw_url) if raw_url else None
        if normalized is None or not is_javascript_url(normalized):
            continue
        entry = registry.get(normalized)
        if entry is None:
            entry = {
                "key": normalized,
                "url": normalized,
                "inline": False,
                "script_id": None,
                "source_pages": [],
                "discovery_methods": [],
                "content": None,
                "size": 0,
                "depth": 0,
                "status": None,
                "content_type": None,
                "error": None,
                "truncated": False,
                "discovered_from": None,
            }
            registry[normalized] = entry
        if method not in entry["discovery_methods"]:
            entry["discovery_methods"].append(method)
        if source_url:
            source = normalize_url(source_url) or str(source_url)
            entry["discovered_from"] = source
            if not is_javascript_url(source) \
                    and source not in entry["source_pages"]:
                entry["source_pages"].append(source)

    return registry


def _host_of(url: Optional[str]) -> str:
    try:
        return (urlsplit(url or "").hostname or "").lower()
    except ValueError:
        return ""


def resource_priority(entry: dict[str, Any],
                      base_domain: Optional[str] = None) -> int:
    """Rank a resource for the bounded fetch budget.

    Application bundles referenced by a real page outrank vendor/theme
    assets; within that group hashed bundles (the app's own chunks) and
    same-registrable-domain hosts rank higher than third-party CDNs.
    """
    url = entry.get("url") or ""
    path = urlsplit(url).path.lower()
    host = _host_of(url)
    score = 0
    if entry.get("source_pages"):
        score += 100
    if path.endswith((".js", ".mjs", ".cjs")):
        score += 30
    if entry.get("hashed_filename"):
        score += 15
    if entry.get("versioned_filename"):
        score += 5
    if base_domain:
        if host == base_domain:
            score += 20
        elif host.endswith("." + base_domain):
            score += 10
    if any(hint in path for hint in _VENDOR_PATH_HINTS):
        score -= 80
    filename = path.rsplit("/", 1)[-1]
    if "." not in filename:
        score -= 10
    return score


def _select_resources(
    ordered: list[dict[str, Any]], max_files: int
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Take the highest-priority resources, deduping repeated vendor paths.

    The same theming/vendor bundle is often linked from dozens of hosts;
    fetching it once is enough.  App bundles are never deduped by path,
    because the same path on two hosts can be two different deployments.
    """
    selected: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    seen_vendor_paths: set[str] = set()
    for entry in ordered:
        url = entry.get("url") or ""
        path = urlsplit(url).path or "/"
        # Only vendor/theme paths are deduped across hosts: the same asset
        # is linked from many subdomains.  Hashed app bundles are kept
        # per host because the same path can be a different deployment.
        vendor_like = any(
            hint in path.lower() for hint in _VENDOR_PATH_HINTS
        )
        if vendor_like and path in seen_vendor_paths:
            skipped.append({"url": url, "reason": "DUPLICATE_PATH"})
            continue
        if len(selected) >= max_files:
            skipped.append({"url": url, "reason": "MAX_FILES"})
            continue
        if vendor_like:
            seen_vendor_paths.add(path)
        selected.append(entry)
    return selected, skipped


def collect_javascript(
    client: Any,
    scope: Any,
    pages: Iterable[dict[str, Any]],
    extra_urls: Iterable[Any] = (),
    *,
    max_files: int = 80,
    max_inline: int = 200,
    max_js_depth: int = 1,
    concurrency: int = 5,
    progress_callback: Optional[Callable[..., Any]] = None,
) -> dict[str, Any]:
    """Fetch, scope-check and deduplicate JavaScript resources."""
    registry = build_resource_registry(pages, extra_urls)
    base_domain = getattr(scope, "base_domain", None)
    inline = [entry for entry in registry.values() if entry["inline"]]
    inline = inline[:max_inline]
    ordered = sorted(
        (entry for entry in registry.values() if not entry["inline"]),
        key=lambda entry: (
            -resource_priority(entry, base_domain), entry["url"] or ""
        ),
    )
    selected, skipped = _select_resources(ordered, max_files)

    fetched = 0
    counts: Counter[str] = Counter()
    failure_reasons: Counter[str] = Counter()
    pending = selected
    workers = max(1, int(concurrency))

    for current_depth in range(max(0, max_js_depth) + 1):
        if not pending:
            break
        batch = pending
        pending = []

        def fetch(entry: dict[str, Any]):
            # One upfront budget check per worker: when the shared
            # budget is gone, record a skip instead of a failed fetch.
            if client.budget_exhausted:
                return entry, None
            return entry, client.get(entry["url"])

        with ThreadPoolExecutor(max_workers=workers) as executor:
            results = list(executor.map(fetch, batch))

        discovered: list[tuple[str, dict[str, Any]]] = []
        for entry, result in results:
            fetched += 1
            if result is None:
                entry["error"] = "SKIPPED_BUDGET"
                counts["budget_skipped"] += 1
                skipped.append({
                    "url": entry["url"], "reason": "SKIPPED_BUDGET",
                })
                if progress_callback:
                    _progress(progress_callback, fetched, len(selected),
                              entry, "SKIPPED_BUDGET")
                continue
            entry["status"] = result.status
            entry["content_type"] = result.content_type or None
            if result.error and result.error != "RESPONSE_TOO_LARGE":
                if result.error == "MAX_REQUESTS_EXCEEDED":
                    entry["error"] = "SKIPPED_BUDGET"
                    counts["budget_skipped"] += 1
                    skipped.append({
                        "url": entry["url"], "reason": "SKIPPED_BUDGET",
                    })
                else:
                    entry["error"] = result.error
                    counts["transport_error"] += 1
                    failure_reasons[result.error] += 1
                if progress_callback:
                    _progress(progress_callback, fetched, len(selected),
                              entry, entry["error"])
                continue
            if result.status is not None and not (200 <= result.status < 300):
                entry["error"] = f"HTTP_{result.status}"
                counts["http_error"] += 1
                failure_reasons[entry["error"]] += 1
                if progress_callback:
                    _progress(progress_callback, fetched, len(selected),
                              entry, entry["error"])
                continue
            content_type = result.content_type or ""
            text = result.text
            if content_type in _HTML_TYPES or (
                not content_type
                and text.lstrip().lower().startswith(("<!doctype html", "<html"))
            ):
                entry["error"] = "NOT_JAVASCRIPT"
                counts["not_javascript"] += 1
                failure_reasons["NOT_JAVASCRIPT"] += 1
                continue
            if not text.strip():
                entry["error"] = "EMPTY_BODY"
                counts["empty_body"] += 1
                failure_reasons["EMPTY_BODY"] += 1
                continue
            entry["content"] = text
            entry["size"] = len(text)
            entry["truncated"] = result.error == "RESPONSE_TOO_LARGE"
            if progress_callback:
                _progress(progress_callback, fetched, len(selected),
                          entry, "OK")
            if current_depth < max_js_depth and len(selected) < max_files:
                for reference in extract_js_references(
                    text, entry["url"], scope
                ):
                    if reference in registry:
                        continue
                    child = {
                        "key": reference,
                        "url": reference,
                        "inline": False,
                        "script_id": None,
                        "source_pages": list(entry["source_pages"]),
                        "discovery_methods": ["js_import"],
                        "content": None,
                        "size": 0,
                        "depth": current_depth + 1,
                        "status": None,
                        "content_type": None,
                        "error": None,
                        "truncated": False,
                        "discovered_from": entry["url"],
                    }
                    registry[reference] = child
                    discovered.append((reference, child))

        for reference, child in discovered:
            if len(selected) >= max_files:
                skipped.append({"url": reference, "reason": "MAX_FILES"})
                continue
            selected.append(child)
            pending.append(child)

    for entry in selected:
        if entry.get("content") is None and not entry.get("error"):
            entry["error"] = "SKIPPED_BUDGET"
            counts["budget_skipped"] += 1
            skipped.append({
                "url": entry["url"],
                "reason": "SKIPPED_BUDGET",
            })

    resources = selected + inline
    for entry in resources:
        if entry["inline"]:
            entry["hashed_filename"] = False
            entry["versioned_filename"] = False
            entry["filename"] = f"inline:{entry['script_id']}"
        else:
            entry["filename"] = script_filename(entry["url"])
            entry["hashed_filename"] = is_hashed_filename(entry["url"])
            entry["versioned_filename"] = is_versioned_filename(entry["url"])

    analyzed = [entry for entry in resources if entry.get("content")]
    total_bytes = sum(entry.get("size") or 0 for entry in analyzed)
    methods: dict[str, int] = {}
    for entry in resources:
        for method in entry.get("discovery_methods") or []:
            methods[method] = methods.get(method, 0) + 1

    hard_failed = counts["transport_error"] + counts["http_error"]
    return {
        "resources": resources,
        "skipped": skipped,
        "stats": {
            "total": len(resources),
            "external": len(selected),
            "inline": len(inline),
            "analyzed": len(analyzed),
            "failed": hard_failed,
            "transport_error": counts["transport_error"],
            "http_error": counts["http_error"],
            "not_javascript": counts["not_javascript"],
            "empty_body": counts["empty_body"],
            "budget_skipped": counts["budget_skipped"],
            "failure_reasons": dict(sorted(failure_reasons.items())),
            "skipped": len(skipped),
            "skipped_reasons": dict(sorted(
                Counter(item["reason"] for item in skipped).items()
            )),
            "bytes": total_bytes,
            "hashed_filenames": sum(
                1 for entry in resources if entry.get("hashed_filename")
            ),
            "versioned_filenames": sum(
                1 for entry in resources if entry.get("versioned_filename")
            ),
            "discovery_methods": dict(sorted(methods.items())),
            "budget_exhausted": bool(client.budget_exhausted),
        },
    }


def _progress(callback: Callable[..., Any], completed: int, total: int,
              entry: dict[str, Any], result: str) -> None:
    try:
        callback({
            "event": "progress",
            "stage": "js_collection",
            "completed": completed,
            "total": total,
            "detail": entry.get("url") or entry.get("filename"),
            "result": result,
        })
    except Exception:
        pass
