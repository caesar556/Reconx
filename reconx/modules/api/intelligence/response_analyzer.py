"""Response-based intelligence: schema, pagination, error shape."""

from __future__ import annotations

import json
from typing import Any, Optional

from reconx.modules.api.intelligence.schema_analyzer import (
    collect_response_fields,
    infer_schema,
    redact_data,
)

_PAGINATION_KEYS = {"total", "count", "page", "per_page", "perPage",
                    "limit", "offset", "next", "previous", "prev",
                    "total_pages", "totalPages", "has_next", "hasNext"}
_DATA_KEYS = ("data", "items", "results", "records", "content", "rows")
_ERROR_KEYS = {"error", "errors", "message", "detail", "code", "status",
                "error_message", "errorMessage", "description"}


def analyze_json_value(value: Any, *, status: Optional[int] = None) -> dict[str, Any]:
    field_stats: dict[str, Any] = {}
    result: dict[str, Any] = {
        "schema": infer_schema(value),
        "response_fields": collect_response_fields(value, stats=field_stats),
        "is_pagination": False,
        "is_error_response": False,
    }
    if field_stats.get("truncated"):
        result["response_fields_truncated"] = True
    if isinstance(value, dict):
        keys = set(value.keys())
        if keys & _PAGINATION_KEYS and keys & set(_DATA_KEYS):
            result["is_pagination"] = True
            result["pagination_keys"] = sorted(keys & _PAGINATION_KEYS)
            result["data_keys"] = [k for k in _DATA_KEYS if k in keys]
        elif keys & _PAGINATION_KEYS and len(keys & _PAGINATION_KEYS) >= 2:
            result["is_pagination"] = True
            result["pagination_keys"] = sorted(keys & _PAGINATION_KEYS)
        if (status is not None and status >= 400) or (
                keys & _ERROR_KEYS and len(keys - _PAGINATION_KEYS) <= 4
                and keys & {"error", "errors", "detail", "error_message"}):
            result["is_error_response"] = True
            result["error_keys"] = sorted(keys & _ERROR_KEYS)
        elif status is not None and status >= 400:
            result["is_error_response"] = True
    elif isinstance(value, list) and value and isinstance(value[0], dict):
        result["repeated_object_pattern"] = True
    return result


def analyze_response(body: bytes, *, content_type: str = "",
                     status: Optional[int] = None) -> dict[str, Any]:
    """Parse a JSON body (if any) and summarize it. Raw bodies and
    sensitive values are never retained in the result."""
    analysis: dict[str, Any] = {
        "is_json": False, "schema": None, "response_fields": [],
        "is_pagination": False, "is_error_response": False,
    }
    if not body:
        return analysis
    text = body.decode("utf-8", errors="ignore")
    is_json_type = "json" in (content_type or "").lower()
    stripped = text.lstrip()
    if not stripped or stripped[0] not in "{[":
        if not is_json_type:
            return analysis
    try:
        value = json.loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return analysis
    analysis["is_json"] = True
    try:
        analyzed = analyze_json_value(redact_data(value), status=status)
    except RecursionError:
        # Absurdly deep nesting must not take the whole scan down.
        analysis["analysis_error"] = "RESPONSE_TOO_DEEPLY_NESTED"
        return analysis
    # redact_data already replaced sensitive values; examples are safe.
    analysis.update(analyzed)
    return analysis
