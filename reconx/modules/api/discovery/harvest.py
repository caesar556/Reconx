"""Opt-in link harvesting for API mode.

When enabled (``--harvest-links``), the API pipeline additionally
fetches the base page, ``robots.txt``/sitemaps and a bounded number
of linked JavaScript files, and extracts candidate routes from them.
Harvested paths join the same black-box probing as the dictionary
candidates (bounded by the shared request budget, scope-checked by
the client), but are labelled with ``harvest`` provenance so they
are distinguishable from dictionary finds. Nothing harvested is
presented as an endpoint until it survives the soft-404 baseline.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

from reconx.modules.api.scope import normalize_path

logger = logging.getLogger(__name__)

MAX_CANDIDATES = 300
MAX_SITEMAPS = 3
DEFAULT_MAX_JS_FILES = 10

_HREF_RE = re.compile(r"""href\s*=\s*["']([^"']+)["']""", re.I)
_SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.I)
_SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)
_ROBOTS_SITEMAP_RE = re.compile(r"^sitemap:\s*(\S+)", re.I | re.M)
_SKIP_PREFIXES = ("javascript:", "mailto:", "data:", "tel:", "#")


class Harvester:
    """Fetch in-scope HTML/JS/sitemap resources and collect paths."""

    def __init__(self, client: Any, scope: Any):
        self.client = client
        self.scope = scope
        self._builder = scope.build_url

    # -- helpers ------------------------------------------------------
    def _fetch(self, url: str, attempts: list[dict[str, Any]],
               kind: str) -> Optional[str]:
        """GET one URL through the scoped client; return text or None."""
        if self.client.budget_exhausted:
            attempts.append({"url": url, "kind": kind,
                             "result": "SKIPPED_BUDGET"})
            return None
        result = self.client.get(url, headers={"Accept": "*/*"})
        entry: dict[str, Any] = {
            "url": url, "kind": kind,
            "status": result.status,
            "result": "FOUND" if result.status == 200 and not result.error
                      else (result.error or "NOT_FOUND"),
        }
        attempts.append(entry)
        if result.error or result.status != 200:
            return None
        return result.text

    def _candidate_path(self, raw_ref: str, current_url: str,
                        candidates: dict[str, str]) -> None:
        ref = (raw_ref or "").strip()
        if not ref or ref.lower().startswith(_SKIP_PREFIXES):
            return
        resolved = urljoin(current_url, ref)
        if not self.scope.validate_url(resolved):
            return
        path = normalize_path(urlparse(resolved).path or "/")
        if path == "/" or "{" in path or "}" in path:
            return
        if len(candidates) < MAX_CANDIDATES and path not in candidates:
            candidates[path] = resolved

    # -- main entry ---------------------------------------------------
    def harvest(self, *, max_js_files: int = DEFAULT_MAX_JS_FILES) \
            -> dict[str, Any]:
        candidates: dict[str, str] = {}
        attempts: list[dict[str, Any]] = []
        stats = {"html_refs": 0, "scripts": 0, "sitemap_urls": 0,
                 "js_endpoints": 0, "candidates": 0}

        # 1. Base page: anchors become candidates, scripts seed JS.
        base_url = self.scope.base_url
        script_refs: list[str] = []
        html = self._fetch(base_url, attempts, "base_html")
        if html:
            for href in _HREF_RE.findall(html):
                self._candidate_path(href, base_url, candidates)
            stats["html_refs"] = len(candidates)
            script_refs = [
                urljoin(base_url, src)
                for src in _SCRIPT_SRC_RE.findall(html)
                if src and not src.lower().startswith(_SKIP_PREFIXES)
            ]

        # 2. robots.txt sitemap declarations + conventional sitemap.
        sitemap_urls: list[str] = []
        robots_url = self._builder("/robots.txt")
        robots_text = self._fetch(robots_url, attempts, "robots")
        if robots_text:
            sitemap_urls.extend(_ROBOTS_SITEMAP_RE.findall(robots_text))
        sitemap_urls.append(self._builder("/sitemap.xml"))
        fetched_sitemaps = 0
        for sitemap_url in sitemap_urls:
            if fetched_sitemaps >= MAX_SITEMAPS:
                break
            if not self.scope.validate_url(sitemap_url):
                continue
            xml = self._fetch(sitemap_url, attempts, "sitemap")
            if xml is None:
                continue
            fetched_sitemaps += 1
            for loc in _SITEMAP_LOC_RE.findall(xml):
                before = len(candidates)
                self._candidate_path(loc, sitemap_url, candidates)
                if len(candidates) > before:
                    stats["sitemap_urls"] += 1

        # 3. Linked JavaScript: static endpoint/route extraction.
        js_fetched = 0
        for script_url in script_refs:
            if js_fetched >= max_js_files:
                break
            if not self.scope.validate_url(script_url):
                continue
            text = self._fetch(script_url, attempts, "script")
            if text is None:
                continue
            js_fetched += 1
            stats["scripts"] = js_fetched
            for path in _js_candidate_paths(text, script_url, self.scope):
                if len(candidates) < MAX_CANDIDATES \
                        and path not in candidates:
                    candidates[path] = script_url
                    stats["js_endpoints"] += 1

        stats["candidates"] = len(candidates)
        return {
            "candidates": candidates,   # path -> origin URL
            "attempts": attempts,
            "stats": stats,
            "budget_exhausted": bool(self.client.budget_exhausted),
        }


def _js_candidate_paths(text: str, source_url: str, scope: Any) -> list[str]:
    """Static endpoint/route paths from one JS file (dynamic skipped)."""
    try:
        from reconx.modules.web.js.endpoints import extract_endpoints
        from reconx.modules.web.js.routes import extract_routes
    except Exception:  # web extractor unavailable: harvest degrades
        logger.debug("JS extraction unavailable for harvesting",
                     exc_info=True)
        return []
    paths: list[str] = []
    try:
        records = extract_endpoints(
            text, source_file=source_url, source_url=source_url, scope=scope
        )
    except Exception:
        logger.debug("JS endpoint extraction failed", exc_info=True)
        records = []
    for record in records:
        if record.get("dynamic") or record.get("resolved") is False:
            continue
        value = record.get("path") or record.get("value") or ""
        path = _path_from_value(value, scope)
        if path:
            paths.append(path)
    try:
        routes = extract_routes(
            text, source_file=source_url, source_url=source_url
        )
    except Exception:
        logger.debug("JS route extraction failed", exc_info=True)
        routes = []
    for route in routes:
        value = route.get("value") or ""
        if "{" in value or "${" in value:
            continue
        path = _path_from_value(value, scope)
        if path:
            paths.append(path)
    return paths


def _path_from_value(value: str, scope: Any) -> Optional[str]:
    if not value or "{" in value or "${" in value:
        return None
    if "://" in value:
        if not scope.validate_url(value):
            return None
        value = urlparse(value).path
    path = normalize_path(value if value.startswith("/") else "/" + value)
    return path if path != "/" else None
