"""Sitemap intelligence with secure XML parsing.

Supports ``urlset`` and ``sitemapindex`` documents, nested indexes and
gzip-compressed files.  External entities and DTDs are rejected before
parsing, and ``xml.etree`` (which does not fetch external entities) is
the only XML parser used.
"""

from __future__ import annotations

import gzip
import io
import xml.etree.ElementTree as ET
import zlib
from collections import Counter
from typing import Any, Optional
from urllib.parse import urlsplit

from reconx.modules.web.findings import make_finding
from reconx.modules.web.urls import (
    classify_path_tags,
    first_segments,
    is_javascript_url,
    is_static_asset,
    normalize_url,
    path_confidence,
    path_pattern,
    url_path,
)

MAX_ENTRIES_PER_FILE = 50000
MAX_XML_BYTES = 8_000_000
_CHANGEFREQ = {
    "always", "hourly", "daily", "weekly", "monthly", "yearly", "never",
}
_UNSAFE_XML = ("<!doctype", "<!entity")


class SitemapError(ValueError):
    """Raised for a malformed or unsafe sitemap document."""


class UnsafeXmlError(SitemapError):
    """Raised when a document contains a DTD or entity declaration."""


def conventional_sitemap_urls(origin: str) -> list[str]:
    base = origin.rstrip("/")
    return [
        f"{base}/sitemap.xml",
        f"{base}/sitemap_index.xml",
        f"{base}/sitemap-index.xml",
        f"{base}/wp-sitemap.xml",
        f"{base}/sitemap.xml.gz",
    ]


def _decode_body(body: bytes, source_url: str) -> str:
    if not isinstance(body, (bytes, bytearray)):
        raise SitemapError("empty sitemap body")
    raw = bytes(body)
    if len(raw) > MAX_XML_BYTES:
        raw = raw[:MAX_XML_BYTES]
    path = urlsplit(source_url).path.lower()
    looks_gzip = raw[:2] == b"\x1f\x8b" or path.endswith(".gz")
    if looks_gzip:
        try:
            # Bounded read: a small compressed body must not expand into
            # an unbounded allocation (gzip bomb).
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
                raw = stream.read(MAX_XML_BYTES + 1)
        except (OSError, EOFError, gzip.BadGzipFile, zlib.error) as exc:
            raise SitemapError(f"invalid gzip sitemap: {exc}") from exc
        if len(raw) > MAX_XML_BYTES:
            raw = raw[:MAX_XML_BYTES]
    return raw.decode("utf-8", errors="replace").lstrip("\ufeff")


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _child_text(element: Any, name: str) -> Optional[str]:
    for child in list(element):
        if _local_name(child.tag) == name and child.text:
            return child.text.strip()
    return None


def parse_sitemap(content: bytes, source_url: str = "sitemap.xml") -> dict:
    """Parse a sitemap or sitemap index from raw bytes."""
    text = _decode_body(content, source_url)
    lowered = text.lower()
    for marker in _UNSAFE_XML:
        if marker in lowered:
            raise UnsafeXmlError(
                "sitemap contains a DTD/entity declaration; refusing to parse"
            )
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise SitemapError(f"malformed XML: {exc}") from exc

    kind = _local_name(root.tag)
    if kind not in ("urlset", "sitemapindex"):
        raise SitemapError(f"unsupported sitemap root: {kind!r}")

    entries: list[dict[str, Any]] = []
    children: list[dict[str, Any]] = []
    errors: list[str] = []
    truncated = False

    for child in list(root):
        child_name = _local_name(child.tag)
        if kind == "urlset" and child_name != "url":
            continue
        if kind == "sitemapindex" and child_name != "sitemap":
            continue
        if len(entries) + len(children) >= MAX_ENTRIES_PER_FILE:
            truncated = True
            break
        loc = _child_text(child, "loc")
        if not loc:
            errors.append("entry without <loc>")
            continue
        normalized = normalize_url(loc)
        if normalized is None:
            errors.append(f"invalid <loc>: {loc[:120]}")
            continue
        if kind == "sitemapindex":
            children.append({
                "url": normalized,
                "lastmod": _child_text(child, "lastmod"),
            })
            continue
        lastmod = _child_text(child, "lastmod")
        changefreq = (_child_text(child, "changefreq") or "").lower() or None
        priority_raw = _child_text(child, "priority")
        priority = None
        if priority_raw is not None:
            try:
                priority = float(priority_raw)
            except ValueError:
                errors.append(f"invalid <priority>: {priority_raw[:20]}")
            else:
                if not 0.0 <= priority <= 1.0:
                    errors.append(f"priority out of range: {priority_raw[:20]}")
                    priority = None
        if changefreq and changefreq not in _CHANGEFREQ:
            errors.append(f"unknown <changefreq>: {changefreq[:20]}")
            changefreq = None
        entries.append({
            "url": normalized,
            "lastmod": lastmod,
            "changefreq": changefreq,
            "priority": priority,
        })

    return {
        "source_url": source_url,
        "kind": kind,
        "entries": entries,
        "sitemaps": children,
        "errors": errors,
        "truncated": truncated,
    }


def classify_sitemap_url(entry: dict[str, Any]) -> dict[str, Any]:
    url = entry.get("url") or ""
    path = url_path(url)
    tags = classify_path_tags(path)
    kind = (
        "asset"
        if is_static_asset(url) or is_javascript_url(url)
        else "page"
    )
    confidence = path_confidence(tags)
    return {
        "url": url,
        "kind": kind,
        "path": path,
        "pattern": path_pattern(path),
        "tags": tags,
        "confidence": confidence,
        "interesting": bool(tags),
        "lastmod": entry.get("lastmod"),
        "changefreq": entry.get("changefreq"),
        "priority": entry.get("priority"),
    }


def analyze_sitemap_entries(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Deduplicate and cluster sitemap URL entries."""
    seen: set[str] = set()
    duplicates: list[dict[str, str]] = []
    classified: list[dict[str, Any]] = []
    clusters: Counter[str] = Counter()
    patterns: Counter[str] = Counter()
    assets = 0

    for entry in entries:
        url = normalize_url(entry.get("url") or "")
        if url is None:
            continue
        if url in seen:
            duplicates.append({"url": url})
            continue
        seen.add(url)
        item = classify_sitemap_url({**entry, "url": url})
        classified.append(item)
        if item["kind"] == "asset":
            assets += 1
        clusters[first_segments(item["path"], 1)] += 1
        patterns[item["pattern"]] += 1

    interesting = [item for item in classified if item["interesting"]]
    interesting.sort(key=lambda item: (
        item["confidence"] != "high", item["path"]
    ))
    return {
        "entries": classified,
        "total": len(classified),
        "pages": len(classified) - assets,
        "assets": assets,
        "duplicates": duplicates,
        "interesting": interesting,
        "clusters": dict(clusters.most_common(50)),
        "patterns": dict(patterns.most_common(50)),
    }


def discover_sitemaps(
    client: Any,
    origins: list[str],
    robots_sitemaps: Optional[list[str]] = None,
    *,
    max_sitemaps: int = 30,
    max_depth: int = 3,
    progress_callback: Any = None,
) -> dict[str, Any]:
    """Fetch robots-declared and conventional sitemaps, including nests."""
    queue: list[tuple[str, int, Optional[str]]] = []
    queued: set[str] = set()
    for declared in robots_sitemaps or []:
        normalized = normalize_url(declared)
        if normalized and normalized not in queued:
            queue.append((normalized, 0, "robots.txt"))
            queued.add(normalized)
    for origin in origins:
        for candidate in conventional_sitemap_urls(origin):
            normalized = normalize_url(candidate)
            if normalized and normalized not in queued:
                queue.append((normalized, 0, "conventional"))
                queued.add(normalized)

    files: list[dict[str, Any]] = []
    attempts: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    entries: list[dict[str, Any]] = []
    skipped_budget = 0
    skipped_depth = 0
    out_of_scope = 0
    seen_sources: set[str] = set()

    while queue:
        url, depth, discovered_from = queue.pop(0)
        if url in seen_sources:
            continue
        if len(files) + len(failures) >= max_sitemaps:
            break
        seen_sources.add(url)
        if not client.scope.validate_url(url):
            out_of_scope += 1
            attempts.append({
                "url": url, "result": "OUT_OF_SCOPE",
                "discovered_from": discovered_from,
            })
            continue
        if client.budget_exhausted:
            skipped_budget += 1
            attempts.append({
                "url": url, "result": "SKIPPED_BUDGET",
                "discovered_from": discovered_from,
            })
            continue
        result = client.get(url)
        if result.error:
            failures.append({
                "url": url, "error": result.error,
                "detail": result.error_detail,
                "discovered_from": discovered_from,
            })
            attempts.append({
                "url": url, "result": result.error,
                "discovered_from": discovered_from,
            })
            continue
        if result.status == 404 or result.status == 410:
            attempts.append({
                "url": url, "result": "NOT_FOUND",
                "discovered_from": discovered_from,
            })
            continue
        if result.status is None or not (200 <= result.status < 300):
            failures.append({
                "url": url, "error": f"HTTP_{result.status}",
                "discovered_from": discovered_from,
            })
            attempts.append({
                "url": url, "result": f"HTTP_{result.status}",
                "discovered_from": discovered_from,
            })
            continue
        try:
            parsed = parse_sitemap(result.body, url)
        except UnsafeXmlError as exc:
            failures.append({
                "url": url, "error": "UNSAFE_XML", "detail": str(exc),
                "discovered_from": discovered_from,
            })
            attempts.append({
                "url": url, "result": "UNSAFE_XML",
                "discovered_from": discovered_from,
            })
            continue
        except SitemapError as exc:
            failures.append({
                "url": url, "error": "NOT_A_SITEMAP", "detail": str(exc),
                "discovered_from": discovered_from,
            })
            attempts.append({
                "url": url, "result": "NOT_A_SITEMAP",
                "discovered_from": discovered_from,
            })
            continue

        record = {
            "url": url,
            "kind": parsed["kind"],
            "depth": depth,
            "discovered_from": discovered_from,
            "urls": len(parsed["entries"]),
            "children": len(parsed["sitemaps"]),
            "lastmod": (
                parsed["entries"][0].get("lastmod")
                if parsed["entries"] else None
            ),
            "truncated": parsed["truncated"],
            "errors": parsed["errors"],
        }
        files.append(record)
        entries.extend(parsed["entries"])
        attempts.append({
            "url": url, "result": "FOUND", "kind": parsed["kind"],
            "children": len(parsed["sitemaps"]),
            "discovered_from": discovered_from,
        })
        if progress_callback:
            try:
                progress_callback({
                    "event": "progress", "stage": "sitemaps",
                    "completed": len(files) + len(failures),
                    "detail": url, "result": "FOUND",
                })
            except Exception:  # presentation failures are never fatal
                pass

        if parsed["kind"] == "sitemapindex":
            for child in parsed["sitemaps"]:
                child_url = child["url"]
                if child_url in queued:
                    continue
                if depth + 1 > max_depth:
                    skipped_depth += 1
                    continue
                queued.add(child_url)
                queue.append((child_url, depth + 1, url))

    analysis = analyze_sitemap_entries(entries)
    return {
        "files": files,
        "attempts": attempts,
        "failures": failures,
        "entries": entries,
        "analysis": analysis,
        "skipped_budget": skipped_budget,
        "skipped_depth": skipped_depth,
        "out_of_scope": out_of_scope,
        "truncated": any(file.get("truncated") for file in files),
    }


def summarize_sitemaps(result: dict[str, Any]) -> dict[str, Any]:
    analysis = result.get("analysis") or {}
    return {
        "files": len(result.get("files") or []),
        "failed": len(result.get("failures") or []),
        "urls": analysis.get("total", 0),
        "pages": analysis.get("pages", 0),
        "assets": analysis.get("assets", 0),
        "interesting": len(analysis.get("interesting") or []),
        "duplicates": len(analysis.get("duplicates") or []),
        "indexes": len([
            file for file in result.get("files") or []
            if file.get("kind") == "sitemapindex"
        ]),
        "skipped_budget": result.get("skipped_budget", 0),
        "skipped_depth": result.get("skipped_depth", 0),
        "out_of_scope": result.get("out_of_scope", 0),
    }
