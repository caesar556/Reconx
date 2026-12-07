"""OpenAPI 3.x / Swagger 2.0 parsing with safe local ``$ref`` resolution.

External references are never fetched (no requests to arbitrary hosts
from document content); they are reported as unresolved. Cyclic refs
terminate via a visited-set + depth cap.
"""

from __future__ import annotations

import copy
from typing import Any, Optional
from urllib.parse import urlparse

from reconx.modules.api.intelligence.auth_detector import (
    detect_from_security_schemes,
    merge_auth_indications,
)
from reconx.modules.api.intelligence.endpoint_analyzer import make_endpoint, now_iso
from reconx.modules.api.intelligence.parameter_analyzer import (
    merge_parameters,
    parameters_from_documented,
    parameters_from_schema,
    path_template_parameters,
)
from reconx.modules.api.scope import normalize_path

_HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
_MAX_REF_DEPTH = 20
_SWAGGER_INLINE_KEYS = ("type", "format", "enum", "minimum", "maximum",
                        "minLength", "maxLength", "pattern", "example")


def _effective_auth(security_schemes: list[dict[str, Any]], *,
                    op_security: Any, global_security: Any) -> list[dict[str, Any]]:
    """Operation security overrides global security. An explicit empty
    array means "no auth", not "inherit the global requirement"."""
    definition = op_security if op_security is not None else global_security
    if not isinstance(definition, list) or not definition:
        return []
    named = {name for requirement in definition
             if isinstance(requirement, dict)
             for name in requirement.keys()}
    if not named:
        return merge_auth_indications(security_schemes)
    return merge_auth_indications(
        [scheme for scheme in security_schemes if scheme.get("name") in named])


class RefResolver:
    def __init__(self, root: dict[str, Any]):
        self.root = root if isinstance(root, dict) else {}
        self.unresolved: list[str] = []

    def lookup(self, ref: str) -> Optional[Any]:
        if not isinstance(ref, str) or not ref.startswith("#/"):
            return None
        node: Any = self.root
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(node, dict) or part not in node:
                return None
            node = node[part]
        return node

    def resolve(self, node: Any, *, _depth: int = 0,
                _seen: Optional[frozenset] = None) -> Any:
        """Return a copy with local ``$ref``s inlined. Cycles become a
        ``{"$ref": ..., "_cycle": True}`` marker instead of recursing."""
        seen = _seen or frozenset()
        if _depth > _MAX_REF_DEPTH:
            return {"_truncated": True}
        if isinstance(node, list):
            return [self.resolve(item, _depth=_depth + 1, _seen=seen) for item in node]
        if not isinstance(node, dict):
            return node
        if "$ref" in node:
            ref = node.get("$ref")
            if ref in seen:
                return {"$ref": ref, "_cycle": True}
            target = self.lookup(str(ref)) if isinstance(ref, str) else None
            if target is None:
                if isinstance(ref, str) and ref not in self.unresolved:
                    self.unresolved.append(ref)
                return {"$ref": ref, "unresolved": True}
            resolved = self.resolve(target, _depth=_depth + 1,
                                    _seen=seen | {str(ref)})
            if isinstance(resolved, dict):
                siblings = {k: self.resolve(v, _depth=_depth + 1, _seen=seen)
                            for k, v in node.items() if k != "$ref"}
                merged = dict(resolved)
                merged.update(siblings)  # local siblings override (3.1 style)
                return merged
            return resolved
        return {key: self.resolve(value, _depth=_depth + 1, _seen=seen)
                for key, value in node.items()}


def is_openapi_document(doc: Any) -> bool:
    if not isinstance(doc, dict):
        return False
    if "paths" not in doc:
        return False
    return (isinstance(doc.get("openapi"), str)
            and doc["openapi"].startswith("3")
            or isinstance(doc.get("swagger"), str)
            and doc["swagger"].startswith("2"))


def _server_base_path(doc: dict[str, Any]) -> str:
    servers = doc.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        url = servers[0].get("url")
        if isinstance(url, str) and url:
            path = urlparse(url).path
            # Templated server vars (https://{host}/v1) can't be used as-is.
            if "{" not in path:
                return normalize_path(path) if path not in ("", "/") else ""
    base = doc.get("basePath")  # Swagger 2.0
    if isinstance(base, str) and base and base != "/":
        return normalize_path(base)
    return ""


def _join(server_base: str, op_path: str) -> str:
    path = normalize_path(op_path)
    if server_base and not (path == server_base
                            or path.startswith(server_base + "/")):
        path = normalize_path(server_base.rstrip("/") + "/" + path.lstrip("/"))
    return path


def _pick_json_schema(content: Any) -> Optional[dict[str, Any]]:
    if not isinstance(content, dict) or not content:
        return None
    for media_type in ("application/json", "*/*"):
        entry = content.get(media_type)
        if isinstance(entry, dict) and isinstance(entry.get("schema"), dict):
            return entry["schema"]
    for entry in content.values():
        if isinstance(entry, dict) and isinstance(entry.get("schema"), dict):
            return entry["schema"]
    return None


def _response_schemas(operation: dict[str, Any]) -> dict[str, Any]:
    """OpenAPI 3: response.content[...].schema; Swagger 2.0: response.schema."""
    out: dict[str, Any] = {}
    responses = operation.get("responses") or {}
    if isinstance(responses, dict):
        for status, response in sorted(responses.items(), key=lambda kv: str(kv[0])):
            if not isinstance(response, dict):
                continue
            schema = _pick_json_schema(response.get("content"))
            if schema is None and isinstance(response.get("schema"), dict):
                schema = response["schema"]  # Swagger 2.0
            if schema is not None:
                out[str(status)] = schema
    return out


def parse_openapi(doc: dict[str, Any], source: str, *,
                  full_url_builder: Any = None) -> dict[str, Any]:
    """Parse an OpenAPI/Swagger document into endpoints + auth schemes.

    ``full_url_builder(path) -> url`` is supplied by the orchestrator so
    paths are rendered inside the authorized scope (never from
    document-supplied absolute hosts).
    """
    resolver = RefResolver(doc)
    resolved_doc = resolver.resolve(doc) if isinstance(doc, dict) else {}
    if not isinstance(resolved_doc, dict):
        resolved_doc = {}
    is_v3 = str(resolved_doc.get("openapi") or "").startswith("3")
    kind = "openapi" if is_v3 else "swagger"
    server_base = _server_base_path(resolved_doc)
    schemes_raw = resolved_doc.get("components", {}).get("securitySchemes") \
        if isinstance(resolved_doc.get("components"), dict) else None
    if schemes_raw is None:
        schemes_raw = resolved_doc.get("securityDefinitions") or {}
    security_schemes = detect_from_security_schemes(schemes_raw, source)
    global_security = resolved_doc.get("security") or []

    endpoints: list[dict[str, Any]] = []
    paths = resolved_doc.get("paths") or {}
    if isinstance(paths, dict):
        for raw_path in sorted(paths):
            path_item = paths[raw_path]
            if not isinstance(path_item, dict):
                continue
            path = _join(server_base, str(raw_path))
            path_params = path_item.get("parameters") or []
            for method in _HTTP_METHODS:
                operation = path_item.get(method)
                if not isinstance(operation, dict):
                    continue
                op_params = operation.get("parameters") or []

                request_schema: Optional[dict[str, Any]] = None
                request_required: Optional[bool] = None
                if is_v3:
                    body = operation.get("requestBody") or {}
                    if isinstance(body, dict):
                        request_schema = _pick_json_schema(body.get("content"))
                        if "required" in body:
                            request_required = bool(body.get("required"))
                else:
                    for param in op_params:
                        if isinstance(param, dict) and param.get("in") == "body" \
                                and isinstance(param.get("schema"), dict):
                            request_schema = param["schema"]
                            if "required" in param:
                                request_required = bool(param.get("required"))
                    # Swagger 2.0 also allows formData params; those are
                    # body fields, not query params.
                    form_fields = [
                        p for p in op_params if isinstance(p, dict)
                        and str(p.get("in") or "").lower() == "formdata"]
                    if request_schema is None and form_fields:
                        request_schema = {
                            "type": "object",
                            "properties": {
                                str(p.get("name")): {
                                    k: p[k] for k in _SWAGGER_INLINE_KEYS if k in p}
                                for p in form_fields if p.get("name")},
                            "required": [str(p["name"]) for p in form_fields
                                         if p.get("name") and p.get("required")],
                        }

                params: list[dict[str, Any]] = []
                params.extend(parameters_from_documented(path_params, source))
                # When the body schema is expanded field-by-field, the
                # raw Swagger 2.0 "body" parameter would duplicate it.
                params.extend(parameters_from_documented(
                    op_params, source, skip_body=request_schema is not None))
                if request_schema is not None:
                    params.extend(parameters_from_schema(request_schema, source))
                params.extend(path_template_parameters(path, source))
                merged_params = merge_parameters(params)

                auth = _effective_auth(
                    security_schemes, op_security=operation.get("security"),
                    global_security=global_security)

                url = full_url_builder(path) if callable(full_url_builder) else None
                # Effective in-scope path (builder prepends the target
                # base path) so documented and black-box finds dedupe.
                effective_path = normalize_path(urlparse(url).path) if url else path
                response_schemas = _response_schemas(operation)
                endpoints.append(make_endpoint(
                    effective_path, [method.upper()], source=kind,
                    full_url=url, confidence="high", confirmed=True,
                    verification="documented",
                    evidence=[{
                        "source": kind,
                        "provenance": source,
                        "operation_id": operation.get("operationId"),
                        "summary": operation.get("summary"),
                        "classification": "DOCUMENTED",
                    }],
                    parameters=merged_params,
                    request_body_schema=request_schema,
                    request_body_required=request_required,
                    response_schemas=response_schemas,
                    response_schema=next(iter(response_schemas.values()), None),
                    authentication=auth,
                    timestamp=now_iso(),
                ))

    info = resolved_doc.get("info") if isinstance(resolved_doc.get("info"), dict) else {}
    return {
        "kind": kind,
        "version": resolved_doc.get("openapi") or resolved_doc.get("swagger"),
        "title": info.get("title"),
        "info_description_present": bool(info.get("description")),
        "endpoints": endpoints,
        "security_schemes": security_schemes,
        "global_security_requirements": copy.deepcopy(global_security)
        if isinstance(global_security, list) else [],
        "unresolved_refs": resolver.unresolved,
        "source": source,
    }
