"""Authentication detection from documentation and safe responses.

Identification only -- no bypass, no credential guessing. Header
values other than the auth *scheme name* are never retained.
"""

from __future__ import annotations

import re
from typing import Any, Optional

_WWW_AUTH_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_-]*)\b")


def _norm_scheme(scheme: dict[str, Any], name: str, source: str) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "name": name,
        "type": scheme.get("type") or ("apiKey" if scheme.get("in") else None),
        "provenance": source,
        "classification": "DOCUMENTED",
    }
    if scheme.get("scheme"):
        entry["scheme"] = str(scheme["scheme"]).lower()
    if scheme.get("bearerFormat"):
        entry["bearer_format"] = scheme["bearerFormat"]
    if scheme.get("in"):
        entry["in"] = scheme["in"]
    if scheme.get("name"):
        entry["parameter_name"] = scheme["name"]
    if scheme.get("flows") is not None:
        entry["flows"] = (sorted(scheme["flows"].keys())
                          if isinstance(scheme["flows"], dict)
                          else scheme["flows"])
    if scheme.get("openIdConnectUrl"):
        entry["open_id_connect_url"] = scheme["openIdConnectUrl"]
    return entry


def detect_from_security_schemes(schemes: Any, source: str) -> list[dict[str, Any]]:
    """Normalize OpenAPI ``securitySchemes``/Swagger ``securityDefinitions``."""
    results: list[dict[str, Any]] = []
    if not isinstance(schemes, dict):
        return results
    for name, scheme in sorted(schemes.items()):
        if isinstance(scheme, dict):
            results.append(_norm_scheme(scheme, str(name), source))
    return results


def detect_from_response(status: Optional[int], headers: Optional[dict[str, Any]],
                         source: str = "observed_response") -> list[dict[str, Any]]:
    """Detect auth indications from one safe HTTP response."""
    results: list[dict[str, Any]] = []
    lowered = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    challenge = lowered.get("www-authenticate", "")
    match = _WWW_AUTH_RE.match(challenge) if challenge else None
    if status == 401:
        entry: dict[str, Any] = {
            "name": "observed_challenge",
            "type": "http",
            "provenance": source,
            "classification": "OBSERVED",
            "authentication_required": True,
        }
        if match:
            entry["scheme"] = match.group(1).lower()
        results.append(entry)
    elif status == 403:
        results.append({
            "name": "observed_forbidden",
            "type": None,
            "provenance": source,
            "classification": "OBSERVED",
            "authentication_required": True,
            "note": "403 observed; scheme not identified from this response",
        })
    if match and match.group(1).lower() not in ("bearer", "basic", "digest", "negotiate"):
        # Unknown challenge scheme: record the scheme name only.
        if not any(r.get("scheme") == match.group(1).lower() for r in results):
            results.append({
                "name": "observed_challenge",
                "type": None,
                "scheme": match.group(1).lower(),
                "provenance": source,
                "classification": "OBSERVED",
                "authentication_required": True,
            })
    return results


def merge_auth_indications(*groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate by (name, type, scheme, in, parameter_name)."""
    seen: dict[tuple, dict[str, Any]] = {}
    order: list[tuple] = []
    for group in groups:
        for entry in group or []:
            key = (entry.get("name"), entry.get("type"), entry.get("scheme"),
                   entry.get("in"), entry.get("parameter_name"))
            if key not in seen:
                seen[key] = dict(entry)
                order.append(key)
            else:
                # Keep DOCUMENTED provenance/fields when present.
                merged = dict(seen[key])
                merged.update({k: v for k, v in entry.items() if v is not None})
                seen[key] = merged
    return [seen[key] for key in order]
