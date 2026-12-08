"""Web crawling: native stdlib crawler plus optional Katana enrichment.

The native crawler is the canonical engine because it provides the
page -> script relationship that JavaScript correlation depends on.
Katana, when installed, widens URL discovery with its own crawl; its
output is re-validated against ``WebScope`` and out-of-scope URLs are
dropped rather than trusted.

Neither engine submits forms, fills credentials or executes
JavaScript.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import signal
import subprocess
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Optional

from reconx.modules.web.assets import extract_page_assets, is_html_response
from reconx.modules.web.urls import normalize_url

logger = logging.getLogger(__name__)

_KATANA_EXTENSION_FILTER = (
    "png,jpg,jpeg,gif,svg,css,woff,woff2,ttf,eot,ico,mp4,webm,mp3,"
    "webp,avif,bmp,tif,tiff"
)


def katana_available() -> bool:
    return shutil.which("katana") is not None


def _safe_stderr(value: Any, limit: int = 240) -> str:
    text = (value or "")
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="ignore")
    return " ".join(str(text).split())[:limit]


def native_crawl(
    client: Any,
    scope: Any,
    seeds: list[str],
    *,
    depth: int = 2,
    max_pages: int = 100,
    concurrency: int = 5,
    progress_callback: Optional[Callable[..., Any]] = None,
) -> dict[str, Any]:
    """Breadth-first crawl using the shared, scope-checked HTTP client."""
    pages: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    seen: set[str] = set()
    queued: set[str] = set()
    frontier: list[tuple[str, int, Optional[str]]] = []

    for seed in seeds:
        normalized = normalize_url(seed)
        if normalized is None or not scope.validate_url(normalized):
            skipped.append({"url": seed, "reason": "OUT_OF_SCOPE"})
            continue
        if normalized in queued:
            continue
        queued.add(normalized)
        frontier.append((normalized, 0, None))

    workers = max(1, int(concurrency))
    total_planned = len(frontier)
    completed = 0

    for current_depth in range(max(0, depth) + 1):
        if not frontier or len(pages) >= max_pages:
            break
        batch: list[tuple[str, int, Optional[str]]] = []
        for item in frontier:
            if len(pages) + len(batch) >= max_pages:
                skipped.append({"url": item[0], "reason": "MAX_PAGES"})
                continue
            if item[0] in seen:
                continue
            seen.add(item[0])
            batch.append(item)
        frontier = []
        if not batch:
            break

        def fetch(item: tuple[str, int, Optional[str]]):
            url, item_depth, parent = item
            return item, client.get(url)

        with ThreadPoolExecutor(max_workers=workers) as executor:
            results = list(executor.map(fetch, batch))

        for (url, item_depth, parent), result in results:
            completed += 1
            if result.error and result.status is None:
                failures.append({
                    "url": url,
                    "error": result.error,
                    "detail": result.error_detail,
                })
            elif result.status is None:
                failures.append({
                    "url": url, "error": "NO_RESPONSE", "detail": None,
                })
            else:
                body_text = result.text if method_is_get(result) else ""
                content_type = result.content_type or ""
                record: dict[str, Any] = {
                    "url": url,
                    "final_url": result.final_url or url,
                    "status": result.status,
                    "content_type": content_type or None,
                    "depth": item_depth,
                    "discovered_from": parent,
                    "title": None,
                    "links": 0,
                    "scripts": 0,
                    "frameworks": [],
                    "next_data": None,
                    "assets": None,
                }
                if is_html_response(content_type, body_text):
                    assets = extract_page_assets(body_text, url, scope)
                    record.update({
                        "title": assets.get("title"),
                        "links": len(assets.get("links") or []),
                        "scripts": len([
                            script for script in assets.get("scripts") or []
                            if not script.get("inline")
                        ]),
                        "inline_scripts": len(
                            assets.get("inline_scripts") or []
                        ),
                        "frameworks": (
                            assets.get("frameworks") or {}
                        ).get("names") or [],
                        "next_data": assets.get("next_data"),
                        "assets": assets,
                    })
                    if current_depth < depth and item_depth == current_depth:
                        for link in assets.get("links") or []:
                            if link in queued:
                                continue
                            if not scope.validate_url(link):
                                continue
                            queued.add(link)
                            frontier.append(
                                (link, item_depth + 1, url)
                            )
                pages.append(record)
                final_url = normalize_url(result.final_url or url)
                if final_url:
                    seen.add(final_url)

            if progress_callback:
                try:
                    progress_callback(completed, total_planned, len(pages))
                except Exception:
                    pass
            total_planned = max(total_planned, completed + len(frontier))

    return {
        "engine": "native",
        "pages": pages,
        "failures": failures,
        "skipped": skipped,
        "requests": completed,
        "budget_exhausted": bool(client.budget_exhausted),
    }


def method_is_get(result: Any) -> bool:
    return str(getattr(result, "method", "GET")).upper() == "GET"


def run_katana(
    scope: Any,
    seeds: list[str],
    *,
    depth: int = 2,
    max_pages: int = 100,
    concurrency: int = 5,
    timeout: float = 10.0,
    rate_limit: int = 20,
    crawl_timeout: float = 180.0,
    binary: str = "katana",
) -> dict[str, Any]:
    """Run Katana and return scope-validated crawl records."""
    if shutil.which(binary) is None:
        return {
            "available": False,
            "urls": [],
            "partial": False,
            "error": "KATANA_NOT_FOUND",
        }

    valid_seeds = sorted({
        url for url in seeds if scope.validate_url(url)
    })
    if not valid_seeds:
        return {
            "available": True,
            "urls": [],
            "partial": False,
            "error": "NO_SEEDS",
        }

    field_scope = "fqdn" if scope.allow_subdomains is False else "rdn"
    command = [
        binary, "-silent", "-jsonl", "-nc", "-duc",
        "-d", str(max(1, depth)),
        "-timeout", str(max(1, int(timeout))),
        "-rl", str(max(1, rate_limit)),
        "-c", str(max(1, concurrency)),
        "-mdp", str(max(1, max_pages)),
        "-fs", field_scope,
        "-ef", _KATANA_EXTENSION_FILTER,
    ]
    for seed in valid_seeds:
        command.extend(["-u", seed])

    stdout = ""
    stderr = ""
    timed_out = False
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        try:
            stdout, stderr = process.communicate(timeout=crawl_timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGTERM)
                stdout, stderr = process.communicate(timeout=5)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                stdout, stderr = process.communicate()
    except FileNotFoundError:
        return {
            "available": False,
            "urls": [],
            "partial": False,
            "error": "KATANA_NOT_FOUND",
        }
    except OSError as error:
        return {
            "available": True,
            "urls": [],
            "partial": False,
            "error": "KATANA_FAILED",
            "detail": str(error)[:200],
        }

    urls: list[dict[str, Any]] = []
    seen: set[str] = set()
    dropped = 0
    malformed = 0
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            record = {"url": line}
        if not isinstance(record, dict):
            malformed += 1
            continue
        request = record.get("request") or {}
        response = record.get("response") or {}
        endpoint = (
            request.get("endpoint")
            if isinstance(request, dict) else None
        ) or record.get("url")
        normalized = normalize_url(endpoint) if endpoint else None
        if normalized is None:
            malformed += 1
            continue
        if not scope.validate_url(normalized):
            dropped += 1
            continue
        if normalized in seen:
            continue
        seen.add(normalized)
        headers = (
            response.get("headers") if isinstance(response, dict) else {}
        ) or {}
        content_type = (
            headers.get("content_type") or headers.get("Content-Type")
            if isinstance(headers, dict) else None
        )
        urls.append({
            "url": normalized,
            "status": (
                response.get("status_code")
                if isinstance(response, dict) else None
            ),
            "content_type": content_type,
            "method": (
                request.get("method") if isinstance(request, dict) else None
            ),
            "source": (
                request.get("source") if isinstance(request, dict) else None
            ),
            "technologies": (
                response.get("technologies")
                if isinstance(response, dict) else None
            ) or [],
        })

    return {
        "available": True,
        "urls": urls,
        "partial": bool(timed_out or process.returncode not in (0, None)),
        "timed_out": timed_out,
        "returncode": process.returncode,
        "dropped_out_of_scope": dropped,
        "malformed_lines": malformed,
        "error": (
            "KATANA_TIMEOUT" if timed_out
            else ("KATANA_EXIT_NONZERO"
                  if process.returncode not in (0, None) else None)
        ),
        "detail": _safe_stderr(stderr) if process.returncode not in (0, None) else None,
        "url_count": len(urls),
    }


def crawl_site(
    client: Any,
    scope: Any,
    seeds: list[str],
    *,
    depth: int = 2,
    max_pages: int = 100,
    concurrency: int = 5,
    use_katana: bool = True,
    rate_limit: int = 20,
    crawl_timeout: float = 180.0,
    progress_callback: Optional[Callable[..., Any]] = None,
) -> dict[str, Any]:
    """Run the native crawl and, when available, Katana."""
    available = bool(use_katana and katana_available())
    native_depth = min(depth, 1) if available else depth
    native = native_crawl(
        client, scope, seeds,
        depth=native_depth,
        max_pages=max_pages,
        concurrency=concurrency,
        progress_callback=progress_callback,
    )
    katana_result: dict[str, Any] = {
        "available": available, "urls": [], "partial": False,
    }
    if available:
        remaining_pages = max(1, max_pages - len(native["pages"]))
        katana_result = run_katana(
            scope, seeds,
            depth=depth,
            max_pages=remaining_pages,
            concurrency=concurrency,
            timeout=getattr(client, "timeout", 10.0),
            rate_limit=rate_limit,
            crawl_timeout=crawl_timeout,
        )

    engines = ["native"]
    if katana_result.get("available"):
        engines.append("katana")
    return {
        "engines": engines,
        "native": native,
        "katana": katana_result,
        "pages": native["pages"],
        "failures": list(native["failures"]) + (
            [{
                "url": None, "error": katana_result.get("error"),
                "detail": katana_result.get("detail"),
            }] if katana_result.get("error") else []
        ),
        "discovered_urls": katana_result.get("urls") or [],
        "partial": bool(
            native["budget_exhausted"] or katana_result.get("partial")
        ),
    }
