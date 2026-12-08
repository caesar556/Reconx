"""Correlation stage wrapper with truthful status reporting."""

from __future__ import annotations

import logging
from typing import Any

from reconx.modules.web.discovery.common import record_error
from reconx.modules.web.js.correlation import build_correlation

logger = logging.getLogger(__name__)


def run_correlation_stage(
    pages: list[dict[str, Any]],
    resources: list[dict[str, Any]],
    endpoints: list[dict[str, Any]],
    routes: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    *,
    emit: Any,
    errors: list[dict[str, Any]],
) -> dict[str, Any]:
    emit("stage_start", "correlation")
    correlation: dict[str, Any] = {}
    status = "COMPLETED"
    detail = None
    try:
        correlation = build_correlation(
            pages, resources, endpoints, routes, findings
        )
    except Exception as error:
        status = "FAILED"
        detail = str(error)
        record_error(errors, "web_correlation", type(error).__name__, error)
        logger.warning("Correlation failed: %s", error)
    emit("stage_end", "correlation", status=status, detail=detail,
         total=len((correlation.get("summary") or {})))
    return {"correlation": correlation, "status": status, "detail": detail}
