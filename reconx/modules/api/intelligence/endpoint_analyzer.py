"""Endpoint deduplication/merging with provenance preserved."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable, Optional
from urllib.parse import urlparse

from reconx.modules.api.scope import normalize_path

_SOURCE_ORDER = ("openapi", "swagger", "spec_file", "postman", "postman_file",
                 "common_paths", "black_box", "observed_response")
_METHOD_ORDER = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE")
_CONFIDENCE_RANK = {"unknown": 0, "low": 1, "medium": 2, "high": 3}
# documented = authoritative spec; observed = live response; potential =
# weak/inconclusive evidence. Never present potential as confirmed.
_VERIFICATION_RANK = {"potential": 0, "documented_unobserved": 1,
                      "documented": 2, "observed": 3}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def order_sources(sources: Iterable[str]) -> list[str]:
    present = list(dict.fromkeys(s for s in sources if s))
    ordered = [s for s in _SOURCE_ORDER if s in present]
    ordered.extend(s for s in present if s not in _SOURCE_ORDER)
    return ordered


def order_methods(methods: Iterable[str]) -> list[str]:
    present = {str(m).upper() for m in methods if m}
    ordered = [m for m in _METHOD_ORDER if m in present]
    ordered.extend(sorted(present - set(_METHOD_ORDER)))
    return ordered


def make_endpoint(path: str, methods: Iterable[str], *, source: str,
                  full_url: Optional[str] = None, status: Optional[int] = None,
                  content_type: Optional[str] = None,
                  confidence: str = "unknown", confirmed: bool = False,
                  verification: Optional[str] = None,
                  evidence: Optional[list[dict[str, Any]]] = None,
                  parameters: Optional[list[dict[str, Any]]] = None,
                  request_body_schema: Any = None,
                  request_body_required: Optional[bool] = None,
                  response_schema: Any = None,
                  response_schemas: Optional[dict[str, Any]] = None,
                  authentication: Optional[list[dict[str, Any]]] = None,
                  timestamp: Optional[str] = None) -> dict[str, Any]:
    normalized = normalize_path(path)
    if verification is None:
        if confirmed and source in ("openapi", "swagger", "spec_file", "postman"):
            verification = "documented"
        elif confirmed:
            verification = "observed"
        else:
            verification = "potential"
    return {
        "path": normalized,
        "methods": order_methods(methods),
        "full_url": full_url,
        "discovered_from": [source] if source else [],
        "status": status,
        "content_type": content_type,
        "authentication": list(authentication or []),
        "parameters": list(parameters or []),
        "request_body_schema": request_body_schema,
        "request_body_required": request_body_required,
        "response_schema": response_schema,
        "response_schemas": dict(response_schemas or {}),
        "evidence": _dedupe_evidence(evidence or []),
        "confidence": confidence,
        "confirmed": bool(confirmed),
        "verification": verification,
        "timestamp": timestamp or now_iso(),
    }


def _dedupe_evidence(evidence: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple] = set()
    result: list[dict[str, Any]] = []
    for entry in evidence:
        if not isinstance(entry, dict):
            continue
        key = (entry.get("source"), entry.get("provenance"),
               entry.get("status"), entry.get("method"))
        if key in seen:
            continue
        seen.add(key)
        result.append(dict(entry))
    return result


def _max_confidence(a: str, b: str) -> str:
    return a if _CONFIDENCE_RANK.get(a, 0) >= _CONFIDENCE_RANK.get(b, 0) else b


def merge_parameters_list(existing: list[dict], incoming: list[dict]) -> list[dict]:
    from reconx.modules.api.intelligence.parameter_analyzer import merge_parameters
    return merge_parameters(existing, incoming)


def merge_endpoints(endpoints: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate by normalized path; union methods/sources/evidence;
    keep probed status and highest confidence. Documented endpoints
    stay high-confidence even if a probe disagrees."""
    merged: dict[str, dict[str, Any]] = {}
    for endpoint in endpoints or []:
        if not isinstance(endpoint, dict) or not endpoint.get("path"):
            continue
        path = normalize_path(endpoint["path"])
        current = merged.get(path)
        if current is None:
            entry = dict(endpoint)
            entry["path"] = path
            entry["methods"] = order_methods(entry.get("methods") or [])
            entry["discovered_from"] = order_sources(entry.get("discovered_from") or [])
            entry["parameters"] = list(entry.get("parameters") or [])
            entry["evidence"] = _dedupe_evidence(entry.get("evidence") or [])
            entry["authentication"] = list(entry.get("authentication") or [])
            entry["response_schemas"] = dict(entry.get("response_schemas") or {})
            entry.setdefault("verification", "potential")
            merged[path] = entry
            continue
        current["methods"] = order_methods(
            list(current.get("methods") or []) + list(endpoint.get("methods") or []))
        current["discovered_from"] = order_sources(
            list(current.get("discovered_from") or [])
            + list(endpoint.get("discovered_from") or []))
        current["evidence"] = _dedupe_evidence(
            list(current.get("evidence") or []) + list(endpoint.get("evidence") or []))
        current["authentication"] = merge_authentication(
            current.get("authentication") or [],
            endpoint.get("authentication") or [])
        current["parameters"] = merge_parameters_list(
            current.get("parameters") or [], endpoint.get("parameters") or [])
        if current.get("status") is None and endpoint.get("status") is not None:
            current["status"] = endpoint["status"]
        if endpoint.get("content_type"):
            current["content_type"] = endpoint["content_type"]
        if not current.get("full_url") and endpoint.get("full_url"):
            current["full_url"] = endpoint["full_url"]
        if current.get("request_body_schema") is None:
            current["request_body_schema"] = endpoint.get("request_body_schema")
        if current.get("request_body_required") is None:
            current["request_body_required"] = endpoint.get("request_body_required")
        if current.get("response_schema") is None:
            current["response_schema"] = endpoint.get("response_schema")
        for key, value in (endpoint.get("response_schemas") or {}).items():
            current["response_schemas"].setdefault(key, value)
        current["confidence"] = _max_confidence(
            str(current.get("confidence") or "unknown"),
            str(endpoint.get("confidence") or "unknown"))
        # Confirmed wins; verification keeps the strongest evidence class.
        current["confirmed"] = bool(current.get("confirmed") or endpoint.get("confirmed"))
        current["verification"] = max(
            (str(current.get("verification") or "potential"),
             str(endpoint.get("verification") or "potential")),
            key=lambda v: _VERIFICATION_RANK.get(v, 0))
        if endpoint.get("timestamp") and str(endpoint["timestamp"]) < str(current.get("timestamp") or "9999"):
            current["timestamp"] = endpoint["timestamp"]
    results = list(merged.values())
    results.sort(key=lambda e: e["path"])
    return results


def merge_authentication(existing: list[dict[str, Any]],
                         incoming: list[dict[str, Any]]) -> list[dict[str, Any]]:
    from reconx.modules.api.intelligence.auth_detector import merge_auth_indications
    return merge_auth_indications(existing, incoming)


def endpoint_key(endpoint: dict[str, Any]) -> tuple[str, tuple[str, ...]]:
    return (normalize_path(endpoint.get("path") or ""),
            tuple(order_methods(endpoint.get("methods") or [])))


def path_from_url(url: str) -> str:
    return normalize_path(urlparse(url).path or "/")
