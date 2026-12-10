"""JSON and Markdown reporting for web asset discovery.

Secrets are already redacted by the time they reach this module; the
report builder additionally scrubs query strings and context snippets
as defense in depth.  Reports are evidence, not vulnerability claims.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable, Optional

from reconx.modules.web.js.secrets import redact_text
from reconx.modules.web.markdown_report import render_markdown
from reconx.modules.web.urls import redact_url

_SENSITIVE_QUERY = re.compile(
    r"(?i)([?&](?:token|key|secret|password|passwd|pwd|auth|session|"
    r"sig|signature|apikey|api_key)=)[^&#\s]+"
)

# Tool records (Katana URLs, jsluice endpoints/findings) are written
# in full — no caps. The ``*_truncated`` keys below are kept for schema
# compatibility and are always 0.


def _as_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _clean_text(value: Any, limit: int = 500) -> Any:
    if value is None or isinstance(value, (int, float, bool)):
        return value
    text = " ".join(str(value).split())
    text = _SENSITIVE_QUERY.sub(r"\1REDACTED", text)
    return redact_text(text)[:limit] or None


def _clean_uri(value: Any) -> Any:
    if not isinstance(value, str) or not value:
        return value
    cleaned = value
    lowered = value.lower()
    if lowered.startswith(("http://", "https://")):
        cleaned = redact_url(value)
    cleaned = _SENSITIVE_QUERY.sub(r"\1REDACTED", cleaned)
    return redact_text(cleaned)


def sanitize_endpoint(endpoint: dict[str, Any]) -> dict[str, Any]:
    cleaned = dict(endpoint)
    for key in ("key", "value", "url", "source_url"):
        if key in cleaned:
            cleaned[key] = _clean_uri(cleaned.get(key))
    if cleaned.get("context"):
        cleaned["context"] = redact_text(cleaned["context"])
    occurrences = []
    for occurrence in cleaned.get("occurrences") or []:
        item = dict(occurrence)
        for key in ("source_file", "source_url", "context"):
            if item.get(key):
                item[key] = _clean_uri(item[key])
        occurrences.append(item)
    cleaned["occurrences"] = occurrences
    return cleaned


def sanitize_finding(finding: dict[str, Any]) -> dict[str, Any]:
    cleaned = dict(finding)
    for key in ("value", "source_url", "source_file"):
        if key in cleaned:
            cleaned[key] = _clean_uri(cleaned.get(key))
    context = dict(cleaned.get("context") or {})
    for key, value in list(context.items()):
        if isinstance(value, str):
            context[key] = _clean_uri(value)
        elif isinstance(value, list):
            context[key] = [
                _clean_uri(item) if isinstance(item, str) else item
                for item in value
            ]
    cleaned["context"] = context
    return cleaned


def sanitize_urls(value: Any) -> Any:
    """Recursively redact URL credentials/query secrets in a payload."""
    if isinstance(value, dict):
        return {
            key: sanitize_urls(item) for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [sanitize_urls(item) for item in value]
    if isinstance(value, str):
        return _clean_uri(value)
    return value


def sanitize_katana(result: dict[str, Any]) -> dict[str, Any]:
    """Sanitize Katana's scope-validated URL records for JSON/Markdown."""
    raw_urls = result.get("urls") or []
    urls: list[dict[str, Any]] = []
    for item in raw_urls:
        if not isinstance(item, dict):
            continue
        technologies = [
            cleaned for cleaned in (
                _clean_text(tech, 80)
                for tech in (item.get("technologies") or [])
            ) if cleaned
        ]
        urls.append({
            "url": _clean_uri(item.get("url")),
            "status": item.get("status"),
            "method": _clean_text(item.get("method"), 32),
            "content_type": _clean_text(item.get("content_type"), 200),
            "source": _clean_uri(item.get("source")),
            "technologies": technologies,
        })
    total = result.get("url_count")
    total = total if isinstance(total, int) else len(raw_urls)
    return {
        "available": bool(result.get("available")),
        "partial": bool(result.get("partial")),
        "timed_out": bool(result.get("timed_out")),
        "returncode": result.get("returncode"),
        "error": _clean_text(result.get("error"), 120),
        "detail": _clean_text(result.get("detail"), 300),
        "dropped_out_of_scope": _as_int(
            result.get("dropped_out_of_scope")
        ),
        "malformed_lines": _as_int(result.get("malformed_lines")),
        "url_count": total,
        "urls": urls,
        "urls_truncated": 0,
    }


def sanitize_jsluice(result: dict[str, Any]) -> dict[str, Any]:
    """Sanitize jsluice's own endpoints/findings for JSON/Markdown."""
    raw_endpoints = [
        item for item in (result.get("endpoints") or [])
        if isinstance(item, dict)
    ]
    raw_findings = [
        item for item in (result.get("secret_findings") or [])
        if isinstance(item, dict)
    ]
    stats = result.get("stats") or {}
    clean_stats = {
        key: _as_int(stats.get(key))
        for key in (
            "files", "url_records", "endpoints", "secrets",
            "malformed", "out_of_scope",
        )
    }
    return {
        "available": bool(result.get("available")),
        "partial": bool(result.get("partial")),
        "error": _clean_text(result.get("error"), 120),
        "detail": _clean_text(result.get("detail"), 300),
        "stats": clean_stats,
        "endpoints": [
            sanitize_endpoint(item) for item in raw_endpoints
        ],
        "endpoints_truncated": 0,
        "secret_findings": [
            sanitize_finding(item) for item in raw_findings
        ],
        "secrets_truncated": 0,
    }


def build_web_report(
    *,
    target: dict[str, Any],
    scope_info: dict[str, Any],
    status: str,
    started_at: str,
    finished_at: str,
    duration_seconds: float,
    requests_used: int,
    budget: dict[str, Any],
    summary: dict[str, Any],
    robots: dict[str, Any],
    sitemaps: dict[str, Any],
    security_txt: dict[str, Any],
    crawl: dict[str, Any],
    javascript: dict[str, Any],
    correlation: dict[str, Any],
    findings: Iterable[dict[str, Any]],
    modules: dict[str, Any],
    errors: Iterable[dict[str, Any]],
    katana: Optional[dict[str, Any]] = None,
    jsluice: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Assemble the final report, sanitizing every free-text field."""
    endpoints = [
        sanitize_endpoint(endpoint)
        for endpoint in javascript.get("endpoints") or []
    ]
    routes = [
        sanitize_endpoint(route)
        for route in javascript.get("routes") or []
    ]
    findings = [sanitize_finding(finding) for finding in findings or []]
    # Defense in depth: secret-bearing sections get the same
    # sanitize_finding treatment as top-level findings (their
    # context snippets are scrubbed by redact_text via _clean_uri),
    # instead of passing through verbatim.
    clean_javascript = {
        key: (
            [sanitize_finding(item) for item in value]
            if key in ("secrets", "public_identifiers", "indicators")
            and isinstance(value, list)
            else value
        )
        for key, value in javascript.items()
        if key not in ("endpoints", "routes")
    }
    report = {
        "mode": "web",
        "target": target,
        "scope": scope_info,
        "overall_status": status,
        "started_at": started_at,
        "finished_at": finished_at,
        "duration_seconds": round(duration_seconds, 3),
        "requests_used": requests_used,
        "budget": budget,
        "summary": summary,
        "robots": sanitize_urls(robots),
        "sitemaps": sanitize_urls(sitemaps),
        "security_txt": sanitize_urls(security_txt),
        "crawl": crawl,
        "javascript": {
            **clean_javascript,
            "endpoints": endpoints,
            "routes": routes,
        },
        "correlation": sanitize_urls(correlation),
        "findings": findings,
        "modules": modules,
        "errors": sanitize_urls(list(errors or [])),
        "tools": {
            "katana": sanitize_katana(katana or {}),
            "jsluice": sanitize_jsluice(jsluice or {}),
        },
        "written_files": [],
        "notes": [
            "Findings are evidence collected from public resources.",
            "No vulnerability is claimed and no exploitation was attempted.",
            "No JavaScript was executed; analysis is static.",
            "Secret values are redacted in this report.",
        ],
    }
    return report


def _report_paths(output: Path, fmt: str) -> dict[str, Path]:
    suffix = output.suffix.lower()
    if suffix in (".json", ".md"):
        return {
            "json": output if suffix == ".json" else output.with_suffix(".json"),
            "markdown": output if suffix == ".md" else output.with_suffix(".md"),
        }
    return {
        "json": output / "web_report.json",
        "markdown": output / "web_report.md",
    }


# Standalone tool reports from earlier versions; Katana/jsluice results
# are sections of the main report now, so reruns remove these files.
_LEGACY_TOOL_REPORTS = ("katana_report.md", "jsluice_report.md")


def write_web_reports(output: Path, report: dict[str, Any],
                      fmt: str = "both") -> list[str]:
    """Write the enabled report formats (complete) and record paths."""
    if fmt not in ("json", "markdown", "both"):
        raise ValueError("report_format must be json, markdown or both")
    paths = _report_paths(Path(output), fmt)
    enabled = [
        name for name in ("json", "markdown")
        if fmt == "both" or fmt == name
    ]
    written = [str(paths[name]) for name in enabled]
    report["written_files"] = written
    for name in enabled:
        path = paths[name]
        path.parent.mkdir(parents=True, exist_ok=True)
        if name == "json":
            path.write_text(
                json.dumps(report, indent=2, default=str),
                encoding="utf-8",
            )
        else:
            path.write_text(render_markdown(report), encoding="utf-8")
    for legacy in _LEGACY_TOOL_REPORTS:
        (paths["markdown"].parent / legacy).unlink(missing_ok=True)
    return written


def summarize_report(report: dict[str, Any]) -> dict[str, Any]:
    return dict(report.get("summary") or {})
