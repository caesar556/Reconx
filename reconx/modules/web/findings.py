"""Shared finding model for web asset and JavaScript intelligence.

Every finding carries the same fields so JSON consumers do not need
per-module special cases and the terminal/report layers can filter
uniformly.  Findings are evidence, not vulnerability claims.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable, Optional

CONFIDENCE_LEVELS = ("high", "medium", "low")
_CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}
_MAX_VALUE = 2048
_MAX_CONTEXT_STRING = 500


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _clip(value: Any, limit: int) -> str:
    text = str(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def make_finding(
    finding_type: str,
    value: Any,
    *,
    discovery_method: str,
    source_url: Optional[str] = None,
    source_file: Optional[str] = None,
    confidence: str = "medium",
    context: Optional[dict[str, Any]] = None,
    tags: Optional[Iterable[str]] = None,
    timestamp: Optional[str] = None,
) -> dict[str, Any]:
    """Build one normalized finding."""
    if confidence not in CONFIDENCE_LEVELS:
        confidence = "low"
    safe_context: dict[str, Any] = {}
    for key, item in (context or {}).items():
        if isinstance(item, (dict, list, tuple)):
            safe_context[str(key)] = item
        elif item is not None:
            safe_context[str(key)] = _clip(item, _MAX_CONTEXT_STRING)
    return {
        "type": str(finding_type),
        "value": _clip(value, _MAX_VALUE),
        "source_url": source_url,
        "source_file": source_file,
        "discovery_method": str(discovery_method),
        "confidence": confidence,
        "timestamp": timestamp or utc_now_iso(),
        "context": safe_context,
        "tags": sorted({str(tag) for tag in (tags or []) if tag}),
    }


def finding_key(finding: dict[str, Any]) -> tuple:
    return (
        finding.get("type"),
        finding.get("value"),
        finding.get("source_url"),
        finding.get("source_file"),
        finding.get("discovery_method"),
    )


def dedupe_findings(findings: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse exact duplicates, keeping the strongest confidence."""
    merged: dict[tuple, dict[str, Any]] = {}
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        key = finding_key(finding)
        existing = merged.get(key)
        if existing is None:
            merged[key] = finding
            continue
        if _CONFIDENCE_RANK.get(finding.get("confidence"), 0) > \
                _CONFIDENCE_RANK.get(existing.get("confidence"), 0):
            existing["confidence"] = finding.get("confidence")
        existing["tags"] = sorted(
            set(existing.get("tags") or []) | set(finding.get("tags") or [])
        )
        if not existing.get("context") and finding.get("context"):
            existing["context"] = finding.get("context")
    return list(merged.values())


def limit_findings(findings: list[dict[str, Any]], limit: int) -> tuple:
    """Return ``(kept, truncated_count)`` without mutating the input."""
    if limit <= 0 or len(findings) <= limit:
        return findings, 0
    return findings[:limit], len(findings) - limit


def filter_findings(findings: Iterable[dict[str, Any]],
                    finding_type: str) -> list[dict[str, Any]]:
    return [f for f in findings if f.get("type") == finding_type]


def count_by_confidence(findings: Iterable[dict[str, Any]]) -> dict[str, int]:
    counts = {level: 0 for level in CONFIDENCE_LEVELS}
    for finding in findings:
        level = finding.get("confidence")
        if level in counts:
            counts[level] += 1
    return counts


def unique_values(findings: Iterable[dict[str, Any]],
                  finding_type: str) -> list[str]:
    values = {
        str(f.get("value"))
        for f in findings
        if f.get("type") == finding_type and f.get("value")
    }
    return sorted(values)
