"""Postman Collection v2.0/v2.1 parsing.

Only the collection's declared structure/examples are used. Auth
header *values* from the collection are never copied into reports.
"""

from __future__ import annotations

import json
import re
from typing import Any, Optional
from urllib.parse import parse_qsl, urlparse

from reconx.modules.api.intelligence.endpoint_analyzer import make_endpoint, now_iso
from reconx.modules.api.intelligence.parameter_analyzer import (
    merge_parameters,
    parameters_from_documented,
    path_template_parameters,
)
from reconx.modules.api.intelligence.schema_analyzer import infer_schema
from reconx.modules.api.scope import normalize_path

# Postman collections commonly use ``:id`` instead of ``{id}`` for path
# variables. Normalize to the OpenAPI form so templated paths are never
# probed with a guessed value and dedupe cleanly.
_COLON_VAR = re.compile(r"(?<=/):([A-Za-z_][A-Za-z0-9_]*)")


def _normalize_postman_path(path: str) -> str:
    return normalize_path(_COLON_VAR.sub(r"{\1}", path))

_SENSITIVE_HEADERS = ("authorization", "cookie", "x-api-key", "api-key")


def _request_url_path(request: dict[str, Any]) -> Optional[str]:
    url = request.get("url")
    if isinstance(url, str):
        parsed = urlparse(url)
        return _normalize_postman_path(parsed.path or "/")
    if isinstance(url, dict):
        path_parts = url.get("path")
        if isinstance(path_parts, list) and path_parts:
            return _normalize_postman_path(
                "/".join(str(part) for part in path_parts))
        raw = url.get("raw")
        if isinstance(raw, str):
            parsed = urlparse(raw)
            return _normalize_postman_path(parsed.path or "/")
    return None


def _documented_params(request: dict[str, Any], source: str) -> list[dict[str, Any]]:
    params: list[dict[str, Any]] = []
    url = request.get("url")
    if isinstance(url, dict):
        for entry in url.get("query") or []:
            if isinstance(entry, dict) and entry.get("key"):
                params.append({
                    "name": str(entry["key"]), "in": "query",
                    "required": False,
                    "schema": {"type": "string",
                               "example": entry.get("value")},
                })
    elif isinstance(url, str):
        for key, value in parse_qsl(urlparse(url).query):
            params.append({"name": key, "in": "query", "required": False,
                           "schema": {"type": "string", "example": value}})
    for header in request.get("header") or []:
        if not isinstance(header, dict) or not header.get("key"):
            continue
        key = str(header["key"])
        if key.lower() in _SENSITIVE_HEADERS:
            continue  # never copy credential header examples
        params.append({"name": key, "in": "header", "required": False,
                       "schema": {"type": "string"}})
    # Body example fields (documented examples, not valid values).
    body = request.get("body") or {}
    if isinstance(body, dict):
        raw_body = body.get("raw")
        if isinstance(raw_body, str) and raw_body.strip():
            try:
                parsed_body = json.loads(raw_body)
            except (json.JSONDecodeError, ValueError):
                parsed_body = None
            if isinstance(parsed_body, dict):
                for name in sorted(parsed_body):
                    example = parsed_body[name]
                    schema = infer_schema(example) if isinstance(
                        example, (str, int, float, bool)) else {}
                    if isinstance(example, (str, int, float, bool)):
                        schema.setdefault("example", example)
                    params.append({
                        "name": str(name), "in": "body", "required": False,
                        "schema": schema or None,
                    })
        for entry in body.get("urlencoded") or []:
            if isinstance(entry, dict) and entry.get("key"):
                params.append({"name": str(entry["key"]), "in": "body",
                               "required": False,
                               "schema": {"type": "string",
                                          "example": entry.get("value")}})
    return parameters_from_documented(params, source)


def _auth_indications(request: dict[str, Any], source: str) -> list[dict[str, Any]]:
    auth = request.get("auth")
    if not isinstance(auth, dict):
        return []
    atype = str(auth.get("type") or "").lower()
    if not atype:
        return []
    entry: dict[str, Any] = {
        "name": "postman_auth", "type": atype,
        "provenance": source, "classification": "DOCUMENTED",
    }
    if atype == "bearer":
        entry["scheme"] = "bearer"
    elif atype == "basic":
        entry["scheme"] = "basic"
    elif atype == "apikey":
        entry["type"] = "apiKey"
        for item in auth.get("apikey") or []:
            if isinstance(item, dict):
                if item.get("key") == "in":
                    entry["in"] = item.get("value")
                elif item.get("key") == "key":
                    entry["parameter_name"] = item.get("value")
    return [entry]  # token values are deliberately not copied


def _walk(items: Any, source: str, full_url_builder: Any,
          out: list[dict[str, Any]],
          inherited_auth: Optional[list[dict[str, Any]]] = None) -> None:
    if not isinstance(items, list):
        return
    for item in items:
        if not isinstance(item, dict):
            continue
        if isinstance(item.get("item"), list):  # folder
            # Folder-level auth is inherited by its requests when the
            # request itself does not declare auth.
            folder_auth = _auth_indications(item, source) or inherited_auth
            _walk(item["item"], source, full_url_builder, out, folder_auth)
            continue
        request = item.get("request")
        if isinstance(request, str):
            # Older shorthand: "request": "<url>".
            request = {"method": "GET", "url": request}
        if not isinstance(request, dict):
            continue
        path = _request_url_path(request)
        if not path:
            continue
        method = str(request.get("method") or "GET").upper()
        params = merge_parameters(
            _documented_params(request, source),
            path_template_parameters(path, source),
        )
        url = full_url_builder(path) if callable(full_url_builder) else None
        effective_path = normalize_path(urlparse(url).path) if url else path
        auth = _auth_indications(request, source) or list(inherited_auth or [])
        out.append(make_endpoint(
            effective_path, [method], source="postman",
            full_url=url, confidence="high", confirmed=True,
            verification="documented",
            evidence=[{
                "source": "postman", "provenance": source,
                "name": item.get("name"),
                "classification": "DOCUMENTED",
            }],
            parameters=params,
            authentication=auth,
            timestamp=now_iso(),
        )
        )


def parse_postman_collection(doc: Any, source: str, *,
                             full_url_builder: Any = None) -> dict[str, Any]:
    if not isinstance(doc, dict) or "item" not in doc:
        raise ValueError("not a Postman collection (missing 'item')")
    endpoints: list[dict[str, Any]] = []
    collection_auth = _auth_indications({"auth": doc.get("auth")}, source)
    _walk(doc.get("item"), source, full_url_builder, endpoints,
          inherited_auth=collection_auth)
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    auth: list[dict[str, Any]] = collection_auth
    return {
        "kind": "postman",
        "version": info.get("schema"),
        "title": info.get("name"),
        "endpoints": endpoints,
        "security_schemes": auth,
        "unresolved_refs": [],
        "source": source,
    }
