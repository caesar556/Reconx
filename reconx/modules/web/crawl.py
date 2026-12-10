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
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Optional

from reconx.modules.web.assets import extract_page_assets, is_html_response
from reconx.modules.web.urls import extract_csp_hosts, normalize_url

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
    csp_hosts: dict[str, list[str]] = {}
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
                for csp_host in extract_csp_hosts(
                    (getattr(result, "headers", {}) or {}).get(
                        "content-security-policy"
                    )
                ):
                    csp_hosts.setdefault(csp_host, [])
                    if url not in csp_hosts[csp_host]:
                        csp_hosts[csp_host].append(url)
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
        "csp_hosts": [
            {"host": host, "source_urls": urls}
            for host, urls in sorted(csp_hosts.items())
        ],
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
    proxy_url: Optional[str] = None,
) -> dict[str, Any]:
    """Run Katana and return scope-validated crawl records.

    ``proxy_url`` routes every Katana request through ReconX's local
    rate-limiting egress proxy (see web/budget.py), which enforces
    the shared request budget across the native and Katana engines.
    """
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
        # Parse JavaScript it already fetched for endpoints, keep
        # XHR method metadata, and collapse near-duplicate URLs
        # (/articles/123 vs /articles/124) so the page budget goes to
        # distinct content.  No form filling, no second jsluice pass.
        "-jc", "-xhr", "-fsu", "-fst", "10", "-retry", "1",
    ]
    if proxy_url:
        command.extend(["-proxy", proxy_url])
    for seed in valid_seeds:
        command.extend(["-u", seed])

    started = time.monotonic()
    stdout = ""
    stderr = ""
    timed_out = False
    terminated = False
    killed = False
    # Go's proxy resolution honors NO_PROXY from the environment,
    # which would let Katana bypass the rate-limiting proxy for
    # matching hosts.  Scoped seeds are validated before launch, so
    # clearing the bypass list for this child is safe and keeps the
    # shared budget authoritative.
    child_env = None
    if proxy_url:
        child_env = dict(os.environ)
        child_env["NO_PROXY"] = ""
        child_env["no_proxy"] = ""
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=True,
            env=child_env,
        )
        try:
            stdout, stderr = process.communicate(timeout=crawl_timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGTERM)
                terminated = True
                stdout, stderr = process.communicate(timeout=5)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                    killed = True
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
    duration = round(time.monotonic() - started, 3)

    urls: list[dict[str, Any]] = []
    seen: set[str] = set()
    dropped = 0
    malformed = 0
    lines_total = 0
    duplicates = 0
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        lines_total += 1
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
            duplicates += 1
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

    partial = bool(timed_out or process.returncode not in (0, None))
    # A timed-out crawl that still produced URLs is partial data, not a
    # failed source: keep it and never double-report it as an error.
    if timed_out:
        error = None if urls else "KATANA_TIMEOUT"
    elif process.returncode not in (0, None):
        error = "KATANA_EXIT_NONZERO"
    else:
        error = None
    detail_parts: list[str] = []
    if timed_out:
        detail_parts.append(
            f"wall-clock limit reached after {duration:g}s; "
            f"{len(urls)} URL(s) kept"
        )
    if error == "KATANA_EXIT_NONZERO":
        detail_parts.append(f"katana exited with {process.returncode}")
    stderr_tail = _safe_stderr(stderr)
    if stderr_tail:
        detail_parts.append(stderr_tail)
    return {
        "available": True,
        "urls": urls,
        "partial": partial,
        "timed_out": timed_out,
        "terminated": terminated,
        "killed": killed,
        "returncode": process.returncode,
        "duration_seconds": duration,
        "dropped_out_of_scope": dropped,
        "malformed_lines": malformed,
        "lines_total": lines_total,
        "duplicates": duplicates,
        "error": error,
        "detail": "; ".join(detail_parts)[:400] or None,
        "stderr_tail": stderr_tail or None,
        "url_count": len(urls),
        "urls_with_method": sum(
            1 for item in urls if item.get("method")
        ),
    }


def _split_page_budget(max_pages: int) -> tuple[int, int]:
    """Divide a crawl budget between native and Katana.

    The sum never exceeds ``max_pages`` so running both engines cannot
    double the crawl.  Katana gets no budget for a one-page scan; the
    native engine remains canonical.
    """
    max_pages = max(0, int(max_pages))
    if max_pages <= 1:
        return max_pages, 0
    native_budget = max(1, max_pages // 2)
    return native_budget, max(0, max_pages - native_budget)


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
    proxy_url: Optional[str] = None,
) -> dict[str, Any]:
    """Run the native crawl and, when available, Katana.

    When both engines run they overlap under an explicit two-engine
    budget: the page budget is split and Katana's own rate limit is
    halved, so the combined peak request rate stays below Katana's
    previous standalone rate.  Katana cannot share the Python client's
    token bucket (separate process), so its ``-rl`` flag is the enforced
    limiter for that side.
    """
    available = bool(use_katana and katana_available())
    native_result: dict[str, Any] = {
        "engine": "native", "pages": [], "failures": [], "skipped": [],
        "requests": 0, "budget_exhausted": False,
    }
    katana_result: dict[str, Any] = {
        "available": available, "urls": [], "partial": False,
    }
    native_error: BaseException | None = None
    katana_error: BaseException | None = None
    katana_ran = False

    if not available:
        native_result = native_crawl(
            client, scope, seeds,
            depth=depth,
            max_pages=max_pages,
            concurrency=concurrency,
            progress_callback=progress_callback,
        )
    else:
        native_budget, katana_budget = _split_page_budget(max_pages)
        native_depth = min(depth, 1)
        with ThreadPoolExecutor(max_workers=2) as executor:
            native_future = executor.submit(
                native_crawl,
                client,
                scope,
                seeds,
                depth=native_depth,
                max_pages=native_budget,
                concurrency=concurrency,
                progress_callback=progress_callback,
            )
            katana_future = None
            if katana_budget > 0:
                katana_ran = True
                katana_future = executor.submit(
                    run_katana,
                    scope,
                    seeds,
                    depth=depth,
                    max_pages=katana_budget,
                    concurrency=concurrency,
                    timeout=getattr(client, "timeout", 10.0),
                    rate_limit=max(1, rate_limit // 2),
                    crawl_timeout=crawl_timeout,
                    proxy_url=proxy_url,
                )
            else:
                katana_result["error"] = "NO_PAGE_BUDGET"

            try:
                native_result = native_future.result()
            except Exception as error:  # noqa: BLE001 - isolate one crawler
                native_error = error
                logger.warning("Native crawl failed: %s", error)
            if katana_future is not None:
                try:
                    katana_result = katana_future.result()
                except Exception as error:  # noqa: BLE001 - isolate one crawler
                    katana_error = error
                    logger.warning("Katana crawl failed: %s", error)

    engines = ["native"]
    if katana_ran:
        engines.append("katana")

    discovered: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    for item in katana_result.get("urls") or []:
        url = item.get("url")
        if not url or url in seen_urls:
            continue
        seen_urls.add(url)
        discovered.append(item)

    failures = list(native_result.get("failures") or [])
    if native_error is not None:
        failures.append({
            "url": None,
            "error": type(native_error).__name__,
            "detail": str(native_error)[:300],
        })
    if katana_error is not None:
        failures.append({
            "url": None,
            "error": type(katana_error).__name__,
            "detail": str(katana_error)[:300],
        })
    elif katana_result.get("error"):
        failures.append({
            "url": None,
            "error": katana_result.get("error"),
            "detail": katana_result.get("detail"),
        })

    return {
        "engines": engines,
        "native": native_result,
        "katana": katana_result,
        "pages": native_result.get("pages") or [],
        "failures": failures,
        "discovered_urls": discovered,
        "csp_hosts": native_result.get("csp_hosts") or [],
        "partial": bool(
            native_result.get("budget_exhausted")
            or katana_result.get("partial")
            or native_error is not None
            or katana_error is not None
        ),
    }
