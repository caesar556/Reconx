"""Recursive JSON schema inference + sensitive-data redaction.

Schemas are built from *observed* values only. Values that look like
credentials are redacted even when the key looks harmless (a JWT under
``next_cursor`` is still a bearer token). Raw response bodies are never
stored.
"""

from __future__ import annotations

import re
from typing import Any, Optional

REDACTED = "[REDACTED]"

# Bounds that keep a hostile/huge JSON response from blowing up memory
# or recursion while still producing useful intelligence.
_MAX_SCHEMA_PROPERTIES = 200
_MAX_RESPONSE_FIELDS = 500
_MAX_WALK_DEPTH = 12

# Exact normalized tokens that make a key sensitive. Substring matching
# is deliberately avoided ("tokenizer" is not a token; "monkey" is not
# an API key).
_SENSITIVE_TOKENS = {
    "password", "passwd", "pwd", "passphrase", "token", "secret",
    "authorization", "auth", "credential", "credentials", "cookie",
    "session", "bearer", "otp", "pin",
}
# Compound names where individual tokens are too generic to be safe.
_SENSITIVE_COMPOUNDS = (
    "api_key", "apikey", "api_secret", "client_secret", "private_key",
    "access_token", "refresh_token", "id_token", "auth_token",
    "session_id", "x_api_key",
)

_SECRET_VALUE_PATTERNS = (
    re.compile(r"^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$"),  # JWT
    re.compile(r"^Bearer\s+[A-Za-z0-9._~+/=-]{8,}$", re.IGNORECASE),
    re.compile(r"^Basic\s+[A-Za-z0-9+/=]{8,}$", re.IGNORECASE),
    re.compile(r"^AKIA[0-9A-Z]{16}$"),                     # AWS access key
    re.compile(r"^gh[pousr]_[A-Za-z0-9]{20,}$"),            # GitHub token
    re.compile(r"^xox[baprs]-[A-Za-z0-9-]{10,}$"),          # Slack token
    re.compile(r"^(sk|rk)_(live|test)_[A-Za-z0-9]{10,}$"),  # Stripe key
)

_CAMEL_BOUNDARY = re.compile(r"(?<!^)(?=[A-Z])")
_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")

_DETECTORS: list[tuple[str, re.Pattern[str]]] = [
    ("date-time", re.compile(
        r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$")),
    ("date", re.compile(r"^\d{4}-\d{2}-\d{2}$")),
    ("time", re.compile(r"^\d{2}:\d{2}:\d{2}(\.\d+)?$")),
    ("epoch-seconds", re.compile(r"^\d{10}$")),
    ("epoch-millis", re.compile(r"^\d{13}$")),
    ("uuid", re.compile(
        r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")),
]


def is_sensitive_key(name: Any) -> bool:
    if not isinstance(name, str) or not name.strip():
        return False
    normalized = _CAMEL_BOUNDARY.sub("_", name.strip())
    normalized = re.sub(r"_+", "_", normalized.lower().replace("-", "_"))
    if any(compound in normalized for compound in _SENSITIVE_COMPOUNDS):
        return True
    tokens = [t for t in _TOKEN_SPLIT.split(normalized) if t]
    return any(
        token in _SENSITIVE_TOKENS
        or (token.endswith("s") and token[:-1] in _SENSITIVE_TOKENS)
        for token in tokens)


def looks_like_secret(value: Any) -> bool:
    """True when a string's *shape* is a credential, regardless of key."""
    return isinstance(value, str) and any(
        pattern.match(value.strip()) for pattern in _SECRET_VALUE_PATTERNS)


def redact_data(value: Any) -> Any:
    """Deep-copy ``value`` redacting sensitive keys and secret-shaped
    string values."""
    if isinstance(value, dict):
        return {
            key: (REDACTED if is_sensitive_key(key) else redact_data(item))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_data(item) for item in value]
    if looks_like_secret(value):
        return REDACTED
    return value


def detect_string_format(value: str) -> Optional[str]:
    for name, pattern in _DETECTORS:
        if pattern.match(value):
            return name
    return None


def _type_of(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return "string"


def _example_for(key: Any, value: Any) -> Any:
    if is_sensitive_key(key) or looks_like_secret(value):
        return REDACTED
    if isinstance(value, str):
        return value[:64]
    if isinstance(value, (int, float, bool)):
        return value
    return None


def infer_schema(value: Any, *, depth: int = 0, max_depth: int = 12,
                 max_properties: int = _MAX_SCHEMA_PROPERTIES) -> dict[str, Any]:
    """Infer a normalized schema from an observed JSON value."""
    if depth > max_depth:
        return {"type": "unknown", "truncated": True}
    value_type = _type_of(value)
    schema: dict[str, Any] = {"type": value_type}
    if value is None:
        schema["nullable"] = True
    elif value_type == "string":
        if looks_like_secret(value):
            schema["sensitive"] = True
            schema["example"] = REDACTED
            return schema
        fmt = detect_string_format(value)
        if fmt:
            schema["format"] = fmt
    elif value_type == "array":
        if value:
            merged: Optional[dict[str, Any]] = None
            for item in value[:50]:
                item_schema = infer_schema(
                    item, depth=depth + 1, max_depth=max_depth,
                    max_properties=max_properties)
                merged = item_schema if merged is None else merge_schemas(merged, item_schema)
            schema["items"] = merged
        else:
            schema["items"] = {}
    elif value_type == "object":
        properties: dict[str, Any] = {}
        keys = sorted(value.keys(), key=str)
        for key in keys[:max_properties]:
            item = value[key]
            if is_sensitive_key(key):
                properties[str(key)] = {"type": _type_of(item),
                                        "sensitive": True, "example": REDACTED}
                continue
            child = infer_schema(item, depth=depth + 1, max_depth=max_depth,
                                 max_properties=max_properties)
            example = _example_for(key, item)
            if example is not None:
                child.setdefault("example", example)
            properties[str(key)] = child
        schema["properties"] = properties
        if len(keys) > max_properties:
            schema["truncated"] = True
            schema["omitted_properties"] = len(keys) - max_properties
        # "required" here means "present in every observation merged
        # into this schema"; merge_schemas intersects it.
        schema["required"] = sorted(properties.keys())
    return schema


def merge_schemas(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    """Merge two observed schemas. ``required`` is the intersection of
    keys present in both -- a field seen once is never promoted to
    required across observations."""
    if not a:
        return dict(b)
    if not b:
        return dict(a)
    type_a, type_b = a.get("type"), b.get("type")
    nullable = bool(a.get("nullable") or b.get("nullable")
                    or type_a == "null" or type_b == "null")
    result: dict[str, Any] = {}
    if type_a == type_b:
        result["type"] = type_a
    elif (type_a == "integer" and type_b == "number") or \
            (type_b == "integer" and type_a == "number"):
        result["type"] = "number"
    elif "null" in (type_a, type_b):
        result["type"] = type_b if type_a == "null" else type_a
    else:
        result["type"] = "unknown"
        result["observed_types"] = sorted({t for t in (type_a, type_b) if t})
    if nullable:
        result["nullable"] = True
    if a.get("format") and a.get("format") == b.get("format"):
        result["format"] = a["format"]
    if result.get("type") == "object" or (a.get("properties") and b.get("properties")):
        props: dict[str, Any] = {}
        for key in sorted(set(a.get("properties", {})) | set(b.get("properties", {}))):
            pa = a.get("properties", {}).get(key)
            pb = b.get("properties", {}).get(key)
            if pa is None:
                props[key] = dict(pb)
            elif pb is None:
                props[key] = dict(pa)
            else:
                props[key] = merge_schemas(pa, pb)
        result["type"] = "object"
        result["properties"] = props
        result["required"] = sorted(
            set(a.get("required") or []) & set(b.get("required") or []))
    if result.get("type") == "array" or (a.get("items") is not None and b.get("items") is not None):
        result["type"] = "array"
        result["items"] = merge_schemas(a.get("items") or {}, b.get("items") or {})
    # Keep an example only when both observations agree and neither is
    # sensitive; a secret value never survives a merge.
    if a.get("example") is not None and a.get("example") == b.get("example"):
        result["example"] = a["example"]
    if a.get("sensitive") or b.get("sensitive"):
        result["sensitive"] = True
        result["example"] = REDACTED
    return result


def schema_from_values(values: list[Any]) -> dict[str, Any]:
    """Build one merged schema from repeated observations."""
    merged: Optional[dict[str, Any]] = None
    for value in values or []:
        schema = infer_schema(value)
        merged = schema if merged is None else merge_schemas(merged, schema)
    return merged or {}


def collect_response_fields(value: Any, *, prefix: str = "",
                            max_depth: int = _MAX_WALK_DEPTH,
                            max_fields: int = _MAX_RESPONSE_FIELDS,
                            stats: Optional[dict[str, Any]] = None) \
        -> list[dict[str, Any]]:
    """Flatten observed response object keys (provenance: observed).

    Deduplicates repeated list-element fields by name while keeping the
    first observed type. Values are examples only, never raw storage.
    Depth/field caps protect against hostile, very large or deeply
    nested JSON; ``stats["truncated"]`` records when a cap was hit.
    """
    collected: dict[str, dict[str, Any]] = {}
    truncated = False

    def walk(node: Any, current_prefix: str, depth: int) -> None:
        nonlocal truncated
        if truncated:
            return
        if depth > max_depth:
            truncated = True
            return
        if isinstance(node, dict):
            for key, item in node.items():
                if len(collected) >= max_fields:
                    truncated = True
                    return
                name = f"{current_prefix}.{key}" if current_prefix else str(key)
                sensitive = is_sensitive_key(key) or looks_like_secret(item)
                existing = collected.get(name)
                if existing is None:
                    collected[name] = {
                        "name": name,
                        "type": _type_of(item),
                        "nullable": item is None,
                        "sensitive": sensitive,
                        "classification": "OBSERVED",
                        "provenance": "observed_response",
                        "example": _example_for(key, item),
                    }
                elif item is None:
                    existing["nullable"] = True
                elif sensitive:
                    existing["sensitive"] = True
                    existing["example"] = REDACTED
                walk(item, name, depth + 1)
        elif isinstance(node, list):
            for item in node[:20]:
                walk(item, current_prefix, depth + 1)

    walk(value, prefix, 0)
    if stats is not None:
        stats["truncated"] = truncated
        stats["field_count"] = len(collected)
    return [collected[name] for name in sorted(collected)]
