"""Documentation discovery: probe common locations, parse what exists.

A missing document is recorded, never fatal. Swagger-UI HTML pages
(e.g. FastAPI ``/docs``) are noted as UI hints; the machine-readable
spec is taken from the JSON/YAML location that actually serves it.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Callable, Optional
from urllib.parse import urljoin, urlparse

from reconx.modules.api.discovery.common_paths import DOCUMENTATION_PATHS
from reconx.modules.api.discovery.openapi_parser import (
    is_openapi_document,
    parse_openapi,
)
from reconx.modules.api.discovery.postman_parser import parse_postman_collection
from reconx.modules.api.http_client import ApiHttpClient

logger = logging.getLogger(__name__)
_MAX_CONSECUTIVE_429 = 3

# Swagger-UI pages (FastAPI /docs, Spring swagger-ui) embed the spec
# URL in their config: ``url: "/openapi.json"`` or ``"url": "…"``.
_SPEC_URL_IN_HTML_RE = re.compile(
    r"""["']?url["']?\s*[:=]\s*["']([^"']+\.(?:json|yaml))["']""", re.I
)


def spec_url_from_html(text: str, current_url: str) -> Optional[str]:
    """Extract the spec URL a Swagger-UI page points at, if any.

    Returns an absolute URL resolved against ``current_url``; the
    scoped client still validates it before any request is spent.
    """
    if not text:
        return None
    match = _SPEC_URL_IN_HTML_RE.search(text)
    if not match:
        return None
    candidate = match.group(1).strip()
    if not candidate or candidate.startswith(("javascript:", "data:")):
        return None
    resolved = urljoin(current_url, candidate)
    if urlparse(resolved).scheme not in ("http", "https"):
        return None
    return resolved


def try_parse_yaml(text: str) -> Optional[dict[str, Any]]:
    try:
        import yaml  # optional dependency (requirements.txt)
    except ImportError:
        return None
    try:
        loaded = yaml.safe_load(text)
    except Exception:
        return None
    return loaded if isinstance(loaded, dict) else None


def sniff_document(text: str) -> Optional[dict[str, Any]]:
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            loaded = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            return None
        return loaded if isinstance(loaded, dict) else None
    if "openapi:" in text or "swagger:" in text:
        return try_parse_yaml(text)
    return None


def parse_spec_text(text: str, source: str, full_url_builder: Any) -> dict[str, Any]:
    doc = sniff_document(text)
    if doc is None:
        raise ValueError("document is not parseable JSON/YAML")
    if is_openapi_document(doc):
        return parse_openapi(doc, source, full_url_builder=full_url_builder)
    try:
        return parse_postman_collection(doc, source,
                                         full_url_builder=full_url_builder)
    except ValueError:
        # A Postman JSON served from the web usually lives under a
        # collection URL; treat unknown JSON as no usable spec here.
        raise ValueError("document contains neither OpenAPI paths nor Postman items")


class DocumentationDiscovery:
    def __init__(self, client: ApiHttpClient, full_url_builder: Any):
        self.client = client
        self._build = full_url_builder

    def discover(self, doc_paths: tuple[str, ...] = DOCUMENTATION_PATHS,
                 progress_callback: Optional[Callable[[dict[str, Any]], None]] = None) \
            -> dict[str, Any]:
        attempts: list[dict[str, Any]] = []
        parsed: list[dict[str, Any]] = []
        consecutive_429 = 0
        stop_reason: Optional[str] = None

        def emit_progress(index: int, path: str, entry: dict[str, Any]) -> None:
            if progress_callback is None:
                return
            try:
                progress_callback({
                    "event": "progress", "stage": "documentation",
                    "completed": index, "total": len(doc_paths),
                    "detail": path, "result": entry.get("result"),
                    "status": entry.get("status"),
                })
            except Exception:  # UI failures must never stop discovery
                logger.debug("documentation progress callback failed",
                             exc_info=True)

        for index, doc_path in enumerate(doc_paths, 1):
            url = self._build(doc_path)
            if self.client.budget_exhausted:
                attempts.append({"path": doc_path, "url": url,
                                 "status": None, "result": "SKIPPED_BUDGET"})
                emit_progress(index, doc_path,
                              {"result": "SKIPPED_BUDGET", "status": None})
                continue
            result = self.client.get(url)
            entry: dict[str, Any] = {
                "path": doc_path, "url": url, "status": result.status,
                "classification": result.classification,
                "content_type": result.content_type or None,
            }
            if result.status == 429:
                consecutive_429 += 1
            elif not result.error:
                consecutive_429 = 0
            if result.error:
                entry["result"] = "FAILED"
                entry["error"] = result.error
                attempts.append(entry)
                emit_progress(index, doc_path, entry)
                continue
            if result.status != 200:
                # Record *why* a location yielded nothing: an auth wall or
                # a rate limit is not the same as "this API has no docs".
                if result.status == 404:
                    entry["result"] = "NOT_FOUND"
                elif result.status in (401, 403):
                    entry["result"] = "AUTH_REQUIRED"
                elif result.status == 429:
                    entry["result"] = "RATE_LIMITED"
                elif 500 <= result.status < 600:
                    entry["result"] = "SERVER_ERROR"
                else:
                    entry["result"] = "SKIPPED"
                attempts.append(entry)
                emit_progress(index, doc_path, entry)
                if consecutive_429 >= _MAX_CONSECUTIVE_429:
                    stop_reason = "RATE_LIMITED"
                    break
                continue
            text = result.text
            try:
                spec = parse_spec_text(text, url, self._build)
            except ValueError as error:
                # 200 but HTML (Swagger UI) or unrelated content: a hint,
                # not a spec. Keep looking at the other locations -- but
                # first follow the spec URL the UI page itself names,
                # when it does (FastAPI /docs -> /openapi.json). The
                # follow-up goes through the same scoped, budgeted
                # client; a budget/scope refusal simply ends the hint.
                entry["result"] = "NOT_A_SPEC"
                entry["detail"] = str(error)[:200]
                attempts.append(entry)
                emit_progress(index, doc_path, entry)
                follow_url = spec_url_from_html(text, url)
                if follow_url and follow_url != url \
                        and not self.client.budget_exhausted:
                    entry["spec_url_hint"] = follow_url
                    follow = self.client.get(follow_url)
                    follow_entry: dict[str, Any] = {
                        "path": urlparse(follow_url).path,
                        "url": follow_url, "status": follow.status,
                        "classification": follow.classification,
                        "content_type": follow.content_type or None,
                        "via": url,
                    }
                    attempts.append(follow_entry)
                    if follow.status == 429:
                        consecutive_429 += 1
                    if follow.status == 200 and not follow.error:
                        try:
                            followed_spec = parse_spec_text(
                                follow.text, follow_url, self._build
                            )
                        except ValueError:
                            follow_entry["result"] = "NOT_A_SPEC"
                        else:
                            count = len(followed_spec.get("endpoints") or [])
                            follow_entry["result"] = (
                                "FOUND" if count else "EMPTY_SPEC")
                            follow_entry["kind"] = followed_spec.get("kind")
                            follow_entry["endpoints"] = count
                            if count:
                                parsed.append(followed_spec)
                                break
                    else:
                        follow_entry["result"] = "FAILED" if follow.error \
                            else "NOT_FOUND"
                        if follow.error:
                            follow_entry["error"] = follow.error
                continue
            endpoint_count = len(spec.get("endpoints") or [])
            entry["result"] = "FOUND" if endpoint_count else "EMPTY_SPEC"
            entry["kind"] = spec.get("kind")
            entry["endpoints"] = endpoint_count
            attempts.append(entry)
            emit_progress(index, doc_path, entry)
            if not endpoint_count:
                # A stub document (empty paths) must not stop the search
                # for the real spec elsewhere.
                continue
            parsed.append(spec)
            # One good spec is enough; remaining locations would only
            # burn the request budget re-finding the same document.
            break
        return {"attempts": attempts, "specs": parsed,
                "stop_reason": stop_reason}
