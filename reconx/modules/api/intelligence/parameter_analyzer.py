"""Parameter extraction/classification with provenance.

Classifications: ``DOCUMENTED`` (OpenAPI/Postman/spec), ``OBSERVED``
(live response fields), ``INFERRED`` (template based guesses -- presence
may be documented while *type* stays inferred). A parameter is never
claimed valid from its name alone.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Optional

from reconx.modules.api.intelligence.schema_analyzer import (
    REDACTED,
    is_sensitive_key,
    looks_like_secret,
)

_TEMPLATE_RE = re.compile(r"\{([^{}]+)\}")
_CLASS_RANK = {"INFERRED": 0, "OBSERVED": 1, "DOCUMENTED": 2}
_LOCATIONS = ("path", "query", "header", "cookie", "body")
# Swagger 2.0 keeps constraints on the parameter itself, not in schema.
_INLINE_SCHEMA_KEYS = ("type", "format", "enum", "minimum", "maximum",
                       "minLength", "maxLength", "minItems", "maxItems",
                       "pattern", "default", "example")


def _schema_constraints(schema: Optional[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if not isinstance(schema, dict):
        return out
    if schema.get("type"):
        out["type"] = schema["type"]
    if schema.get("format"):
        out["format"] = schema["format"]
    if schema.get("enum") is not None:
        out["enum"] = list(schema["enum"])[:50]
    for key in ("minimum", "maximum", "minLength", "maxLength",
                "minItems", "maxItems", "pattern"):
        if schema.get(key) is not None:
            out[key] = schema[key]
    if schema.get("default") is not None:
        out["default"] = schema["default"]
    return out


def _effective_schema(param: dict[str, Any]) -> dict[str, Any]:
    """OpenAPI 3 puts constraints in ``schema``; Swagger 2.0 puts them
    directly on the parameter. Accept both without inventing values."""
    schema = param.get("schema")
    if isinstance(schema, dict):
        return schema
    return {key: param[key] for key in _INLINE_SCHEMA_KEYS if key in param}


def make_parameter(name: str, location: str, *, required: Optional[bool] = None,
                   schema: Optional[dict[str, Any]] = None,
                   example: Any = None, classification: str = "DOCUMENTED",
                   provenance: str = "openapi") -> dict[str, Any]:
    param: dict[str, Any] = {
        "name": name,
        "in": location,
        "required": required,
        "classification": classification,
        "provenance": provenance,
    }
    param.update(_schema_constraints(schema))
    if example is not None:
        param["example"] = (REDACTED
                            if is_sensitive_key(name)
                            or looks_like_secret(example)
                            else example)
    elif isinstance(schema, dict) and schema.get("example") is not None:
        example = schema["example"]
        param["example"] = (REDACTED
                            if is_sensitive_key(name)
                            or looks_like_secret(example)
                            else example)
    return param


def parameters_from_documented(params: Iterable[Any], source: str,
                               *, skip_body: bool = False) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for param in params or []:
        if not isinstance(param, dict) or not param.get("name"):
            continue
        location = str(param.get("in") or "query").lower()
        if location == "formdata":  # Swagger 2.0 form body
            location = "body"
        if location not in _LOCATIONS:
            location = "query"
        if skip_body and location == "body":
            # The body schema is expanded field-by-field instead; keeping
            # the raw Swagger 2.0 "body" parameter would duplicate it.
            continue
        example = param.get("example")
        if example is None and isinstance(param.get("examples"), dict) and param["examples"]:
            first = next(iter(param["examples"].values()))
            if isinstance(first, dict):
                example = first.get("value")
        if "required" in param:
            required: Optional[bool] = bool(param.get("required"))
        elif location == "path":
            required = True
        else:
            required = None
        out.append(make_parameter(
            str(param["name"]), location, required=required,
            schema=_effective_schema(param), example=example,
            classification="DOCUMENTED", provenance=source))
    return out


def parameters_from_schema(schema: Optional[dict[str, Any]], source: str,
                           *, location: str = "body") -> list[dict[str, Any]]:
    """Top-level JSON body fields from a documented schema -> parameters."""
    out: list[dict[str, Any]] = []
    if not isinstance(schema, dict):
        return out
    required = set(schema.get("required") or [])
    properties = schema.get("properties") or {}
    if isinstance(properties, dict):
        for name in sorted(properties):
            sub = properties[name] if isinstance(properties[name], dict) else {}
            out.append(make_parameter(
                str(name), location, required=name in required, schema=sub,
                example=sub.get("example"),
                classification="DOCUMENTED", provenance=source))
    return out


def path_template_parameters(path: str, source: str) -> list[dict[str, Any]]:
    """``{id}`` segments: presence is documented, type stays INFERRED."""
    return [
        make_parameter(name, "path", required=True, schema=None,
                       classification="INFERRED",
                       provenance=f"{source}:path_template")
        for name in _TEMPLATE_RE.findall(path or "")
    ]


def observed_response_parameters(fields: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Observed response keys are *response* fields, not request params.
    They are kept in a separate location so reports never present them
    as accepted request parameters."""
    out: list[dict[str, Any]] = []
    for field in fields or []:
        if not isinstance(field, dict) or not field.get("name"):
            continue
        out.append({
            "name": field["name"],
            "in": "response_body",
            "type": field.get("type"),
            "nullable": field.get("nullable"),
            "sensitive": bool(field.get("sensitive")),
            "classification": "OBSERVED",
            "provenance": field.get("provenance") or "observed_response",
            "example": field.get("example"),
        })
    return out


def _merge_entry(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    """Field-level merge: the stronger classification wins, but the
    weaker source still fills fields the stronger one lacks."""
    winner, loser = (incoming, existing) \
        if _CLASS_RANK.get(str(incoming.get("classification")), 0) >= \
        _CLASS_RANK.get(str(existing.get("classification")), 0) \
        else (existing, incoming)
    merged = dict(winner)
    for key, value in loser.items():
        if merged.get(key) is None and value is not None:
            merged[key] = value
    # A documented type must never be replaced by a null observed type.
    for key in ("type", "format", "enum", "minimum", "maximum",
                "minLength", "maxLength", "pattern", "default"):
        if winner.get(key) is None and loser.get(key) is not None:
            merged[key] = loser[key]
    if existing.get("required") is True or incoming.get("required") is True:
        merged["required"] = True
    if existing.get("sensitive") or incoming.get("sensitive"):
        merged["sensitive"] = True
        merged["example"] = REDACTED
    return merged


def merge_parameters(*groups: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate by (name, in); DOCUMENTED beats OBSERVED beats
    INFERRED, while provenance sources are accumulated."""
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for group in groups:
        for param in group or []:
            if not isinstance(param, dict) or not param.get("name"):
                continue
            key = (str(param["name"]), str(param.get("in") or "query"))
            existing = merged.get(key)
            if existing is None:
                entry = dict(param)
                entry["provenance_sources"] = [param.get("provenance")]
                merged[key] = entry
                continue
            sources = existing.setdefault("provenance_sources", [])
            if param.get("provenance") not in sources:
                sources.append(param.get("provenance"))
            combined = _merge_entry(existing, param)
            combined["provenance_sources"] = sources
            merged[key] = combined
    result = list(merged.values())
    result.sort(key=lambda p: (str(p.get("in")), str(p.get("name"))))
    return result
