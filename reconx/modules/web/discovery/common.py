"""Shared helpers for web discovery stages."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Optional

from reconx.modules.web.urls import origin_of

logger = logging.getLogger(__name__)

STATUS_ORDER = {
    "COMPLETED": 0, "SKIPPED": 1, "DEGRADED": 2, "PARTIAL": 3, "FAILED": 4,
}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def worst_status(*statuses: Optional[str]) -> str:
    return max(statuses, key=lambda status: STATUS_ORDER.get(
        str(status or ""), 0
    ))


def unique_origins(urls: Iterable[str]) -> list[str]:
    origins: list[str] = []
    for url in urls:
        origin = origin_of(url)
        if origin and origin not in origins:
            origins.append(origin)
    return origins


def make_emitter(callback: Optional[Callable[[dict[str, Any]], None]]):
    """Return a safe progress emitter bound to ``callback``."""
    def emit(event: str, stage: str, **fields: Any) -> None:
        if callback is None:
            return
        payload: dict[str, Any] = {"event": event, "stage": stage}
        payload.update(fields)
        try:
            callback(payload)
        except Exception:  # presentation failures are never fatal
            logger.debug("progress callback failed at stage %s", stage,
                         exc_info=True)

    return emit


def track_status(tracker: Any, name: str, status: str,
                 detail: Any = None, details: Any = None) -> None:
    if tracker is None:
        return
    if tracker.get(name) is None:
        tracker.start(name)

    def finish(method: str) -> None:
        fn = getattr(tracker, method)
        # COMPLETED entries historically carry no error text.
        effective = None if method == "complete" else detail
        if details is not None:
            try:
                fn(name, effective, details=details)
                return
            except TypeError:
                pass  # duck-typed trackers without details support
        fn(name, effective)

    if status == "COMPLETED":
        finish("complete")
    elif status == "FAILED":
        finish("fail")
    elif status == "PARTIAL":
        finish("partial")
    elif status == "SKIPPED":
        finish("skip")
    elif status == "DEGRADED":
        finish("degraded")


def record_error(errors: list[dict[str, Any]], stage: str, error: Any,
                 detail: Any = None) -> None:
    errors.append({
        "stage": stage,
        "error": str(error),
        "detail": str(detail)[:300] if detail else None,
    })


def merge_frameworks(
    first: dict[str, Any],
    second: dict[str, Any],
) -> dict[str, Any]:
    """Merge two framework-evidence payloads without duplicates."""
    evidence: dict[str, list[str]] = {}
    for payload in (first, second):
        for name, reasons in (payload.get("evidence") or {}).items():
            bucket = evidence.setdefault(name, [])
            for reason in reasons or []:
                if reason not in bucket:
                    bucket.append(reason)
    return {
        "names": sorted(evidence),
        "evidence": {name: sorted(items)
                     for name, items in evidence.items()},
    }
