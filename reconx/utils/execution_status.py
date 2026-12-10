"""Consistent execution-status tracking for ReconX modules.

A module entry always reports ``status``, ``started_at``,
``finished_at``, ``duration_seconds`` and ``error`` so a skipped
module can never look completed and a failed module keeps its
error for debugging.  Stdlib only; safe to share across phases.
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Any, Optional, Union

COMPLETED = "COMPLETED"
SKIPPED = "SKIPPED"
FAILED = "FAILED"
PARTIAL = "PARTIAL"
# The module's own work finished, but an optional dependency was
# unavailable or degraded (e.g. katana/jsluice not installed), so
# coverage is reduced without the phase itself failing.
DEGRADED = "DEGRADED"

SUPPORTED_STATUSES = (COMPLETED, SKIPPED, FAILED, PARTIAL, DEGRADED)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _coerce_error(error: Union[str, BaseException, None]) -> Optional[str]:
    if error is None:
        return None
    text = str(error)
    return text if text else None


class ModuleExecutionTracker:
    """Records paired start/finish lifecycle events per module name."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._modules: dict[str, dict[str, Any]] = {}

    # -- lifecycle ---------------------------------------------------
    def start(self, name: str) -> None:
        with self._lock:
            self._modules[name] = {
                "status": None,
                "started_at": _now_iso(),
                "finished_at": None,
                "duration_seconds": None,
                "error": None,
                "details": None,
            }

    def _finish(
        self,
        name: str,
        status: str,
        error: Union[str, BaseException, None] = None,
        details: Union[dict[str, Any], None] = None,
    ) -> None:
        with self._lock:
            entry = self._modules.get(name)
            if entry is None:
                entry = {
                    "status": None,
                    "started_at": None,
                    "finished_at": None,
                    "duration_seconds": None,
                    "error": None,
                    "details": None,
                }
                self._modules[name] = entry
            finished_at = _now_iso()
            entry["status"] = status
            entry["finished_at"] = finished_at
            entry["error"] = _coerce_error(error)
            entry["details"] = dict(details) if details is not None else None
            if entry["started_at"] is None:
                entry["duration_seconds"] = 0.0
            else:
                start = datetime.fromisoformat(entry["started_at"])
                finish = datetime.fromisoformat(finished_at)
                entry["duration_seconds"] = round(
                    (finish - start).total_seconds(), 4
                )

    def complete(
        self,
        name: str,
        error: Union[str, BaseException, None] = None,
        details: Union[dict[str, Any], None] = None,
    ) -> None:
        self._finish(name, COMPLETED, error=error, details=details)

    def fail(
        self,
        name: str,
        error: Union[str, BaseException, None] = None,
        details: Union[dict[str, Any], None] = None,
    ) -> None:
        self._finish(
            name, FAILED,
            error=_coerce_error(error) or "FAILED", details=details,
        )

    def partial(
        self,
        name: str,
        error: Union[str, BaseException, None] = None,
        details: Union[dict[str, Any], None] = None,
    ) -> None:
        self._finish(name, PARTIAL, error=error, details=details)

    def degraded(
        self,
        name: str,
        error: Union[str, BaseException, None] = None,
        details: Union[dict[str, Any], None] = None,
    ) -> None:
        self._finish(name, DEGRADED, error=error, details=details)

    def skip(
        self,
        name: str,
        error: Union[str, BaseException, None] = None,
        details: Union[dict[str, Any], None] = None,
    ) -> None:
        # A skip recorded for a never-started module keeps
        # started_at/finished_at as None and duration 0.0, but its
        # status is SKIPPED -- never COMPLETED.
        self._finish(name, SKIPPED, error=error, details=details)

    # -- access ------------------------------------------------------
    def get(self, name: str) -> Optional[dict[str, Any]]:
        with self._lock:
            entry = self._modules.get(name)
            if entry is None:
                return None
            copied = dict(entry)
            if isinstance(copied.get("details"), dict):
                copied["details"] = dict(copied["details"])
            return copied

    def status_of(self, name: str) -> Optional[str]:
        entry = self.get(name)
        return entry["status"] if entry is not None else None

    def has_final_status(self, name: str) -> bool:
        return self.status_of(name) in SUPPORTED_STATUSES

    def to_dict(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            result: dict[str, dict[str, Any]] = {}
            for name, entry in self._modules.items():
                copied = dict(entry)
                if isinstance(copied.get("details"), dict):
                    copied["details"] = dict(copied["details"])
                copied.setdefault("details", None)
                if copied["status"] is None:
                    # Started but never finished: report honestly as
                    # PARTIAL rather than a successful-looking status.
                    copied["status"] = PARTIAL
                    copied["error"] = (
                        copied["error"] or "module did not finish"
                    )
                    if copied["duration_seconds"] is None:
                        copied["duration_seconds"] = 0.0
                elif copied["duration_seconds"] is None:
                    copied["duration_seconds"] = 0.0
                result[name] = copied
            return result
