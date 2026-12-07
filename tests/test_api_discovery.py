"""API Mode tests -- all mocked transport, no live requests."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlparse

from reconx.modules.api import run_api_discovery
from reconx.modules.api.discovery.common_paths import DOCUMENTATION_PATHS
from reconx.modules.api.discovery.documentation import (
    DocumentationDiscovery,
    sniff_document,
)
from reconx.modules.api.discovery.endpoint_discovery import BlackBoxDiscoverer
from reconx.modules.api.discovery.openapi_parser import (
    RefResolver,
    is_openapi_document,
    parse_openapi,
)
from reconx.modules.api.discovery.postman_parser import parse_postman_collection
from reconx.modules.api.http_client import (
    ApiHttpClient,
    classify_error,
    classify_status,
)
from reconx.modules.api.intelligence.auth_detector import (
    detect_from_response,
    detect_from_security_schemes,
)
from reconx.modules.api.intelligence.endpoint_analyzer import merge_endpoints
from reconx.modules.api.intelligence.parameter_analyzer import (
    merge_parameters,
    path_template_parameters,
)
from reconx.modules.api.intelligence.schema_analyzer import (
    infer_schema,
    is_sensitive_key,
    looks_like_secret,
    merge_schemas,
    redact_data,
)
from reconx.modules.api.scope import ApiScope, ScopeError, normalize_path
from reconx.modules.api.reporting.markdown_report import render_markdown
from reconx.utils.execution_status import ModuleExecutionTracker


OPENAPI3 = {
    "openapi": "3.0.3",
    "info": {"title": "Demo", "version": "1.0"},
    "servers": [{"url": "/api/v1"}],
    "paths": {
        "/users": {
            "parameters": [
                {"name": "X-Trace", "in": "header", "required": False,
                 "schema": {"type": "string"}},
            ],
            "get": {
                "operationId": "listUsers",
                "parameters": [
                    {"name": "limit", "in": "query", "required": False,
                     "schema": {"type": "integer", "minimum": 1, "maximum": 100,
                                "example": 20}},
                    {"name": "role", "in": "query", "required": False,
                     "schema": {"type": "string", "enum": ["admin", "user"]}},
                ],
                "responses": {
                    "200": {"description": "ok",
                            "content": {"application/json": {
                                "schema": {"$ref": "#/components/schemas/UserList"}}}},
                    "401": {"description": "auth"},
                },
            },
            "post": {
                "requestBody": {"content": {"application/json": {
                    "schema": {"$ref": "#/components/schemas/UserCreate"}}}},
                "responses": {"201": {"description": "created"}},
            },
        },
        "/users/{id}": {
            "get": {
                "parameters": [
                    {"name": "id", "in": "path", "required": True,
                     "schema": {"type": "integer"}},
                ],
                "responses": {"200": {"description": "ok"}},
            },
        },
    },
    "components": {
        "securitySchemes": {
            "BearerAuth": {"type": "http", "scheme": "bearer",
                           "bearerFormat": "JWT"},
            "ApiKeyAuth": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
        },
        "schemas": {
            "User": {
                "type": "object",
                "properties": {
                    "id": {"type": "integer"},
                    "name": {"type": "string"},
                    "manager": {"$ref": "#/components/schemas/User"},
                },
                "required": ["id", "name"],
            },
            "UserList": {
                "type": "object",
                "properties": {
                    "data": {"type": "array",
                             "items": {"$ref": "#/components/schemas/User"}},
                    "total": {"type": "integer"},
                },
                "required": ["data"],
            },
            "UserCreate": {
                "type": "object",
                "properties": {"name": {"type": "string"},
                               "role": {"type": "string", "enum": ["a"]}},
                "required": ["name"],
            },
        },
    },
    "security": [{"BearerAuth": []}],
}

SWAGGER2 = {
    "swagger": "2.0",
    "info": {"title": "Legacy", "version": "1"},
    "basePath": "/api",
    "paths": {
        "/things": {
            "get": {
                "parameters": [
                    {"name": "q", "in": "query", "type": "string"},
                ],
                "responses": {"200": {"description": "ok",
                                      "schema": {"$ref": "#/definitions/Thing"}}},
            },
            "post": {
                "parameters": [
                    {"name": "body", "in": "body", "required": True,
                     "schema": {"$ref": "#/definitions/Thing"}},
                ],
                "responses": {"200": {"description": "ok"}},
            },
        },
    },
    "definitions": {
        "Thing": {"type": "object",
                  "properties": {"id": {"type": "integer"}},
                  "required": ["id"]},
    },
    "securityDefinitions": {
        "BasicAuth": {"type": "basic"},
    },
    "security": [{"BasicAuth": []}],
}

POSTMAN = {
    "info": {"name": "Demo", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
    "item": [
        {"name": "Users folder", "item": [
            {
                "name": "List users",
                "request": {
                    "method": "GET",
                    "url": {"raw": "https://api.example.com/api/v1/users?limit=5",
                            "path": ["api", "v1", "users"],
                            "query": [{"key": "limit", "value": "5"}]},
                    "header": [
                        {"key": "Authorization", "value": "Bearer SECRETTOKEN"},
                        {"key": "Accept", "value": "application/json"},
                    ],
                    "auth": {"type": "bearer",
                             "bearer": [{"key": "token", "value": "SECRETTOKEN"}]},
                },
            },
            {
                "name": "Create user",
                "request": {
                    "method": "POST",
                    "url": {"raw": "https://api.example.com/api/v1/users",
                            "path": ["api", "v1", "users"]},
                    "body": {"mode": "raw",
                             "raw": json.dumps({"name": "alice", "age": 30})},
                },
            },
        ]},
    ],
}


def fake_transport(spec_doc=None, probe_status=404, probe_body=b'{"error":"nf"}'):
    calls = []

    def transport(method, url, headers, timeout, verify_tls, max_bytes):
        calls.append((method, url))
        if spec_doc is not None and url.endswith("/openapi.json"):
            return 200, {"content-type": "application/json"}, \
                json.dumps(spec_doc).encode()
        if "__reconx_nonexistent_" in url:
            return 404, {"content-type": "application/json"}, b'{"error":"nf"}'
        if "/users" in url:
            if method == "HEAD":
                return 405, {}, b""
            body = json.dumps({
                "data": [{"id": 1, "name": "alice", "password": "hunter2",
                          "created_at": "2024-01-02T03:04:05Z"}],
                "total": 1,
            }).encode()
            return 200, {"content-type": "application/json"}, body
        if "health" in url and method == "HEAD":
            return 200, {"content-type": "application/json"}, b""
        if probe_status:
            if method == "HEAD":
                return probe_status, {"content-type": "application/json"}, b""
            return probe_status, {"content-type": "application/json"}, probe_body
        return 404, {}, b""

    transport.calls = calls
    return transport


class TestScope(unittest.TestCase):
    def test_valid_https_and_build_url(self):
        scope = ApiScope("https://api.example.com/api/v1")
        self.assertEqual(scope.base_path, "/api/v1")
        self.assertEqual(scope.build_url("/users"),
                         "https://api.example.com/api/v1/users")
        self.assertEqual(scope.build_url("/api/v1/users"),
                         "https://api.example.com/api/v1/users")
        self.assertTrue(scope.validate_url("https://api.example.com/api/v1/users"))
        self.assertFalse(scope.validate_url("https://api.example.com/other"))
        self.assertFalse(scope.validate_url("https://evil.example.com/api/v1/users"))

    def test_rejects_bad_initial_urls(self):
        for bad in ("", "ftp://api.example.com", "api.example.com",
                    "https://user:pass@api.example.com", "https://"):
            with self.assertRaises(ScopeError, msg=bad):
                ApiScope(bad, allow_private_target=True)

    def test_redirect_validation(self):
        scope = ApiScope("https://api.example.com/api")
        self.assertTrue(scope.validate_redirect(
            "https://api.example.com/api/users",
            "https://api.example.com/api/v1/users"))
        self.assertTrue(scope.validate_redirect(
            "https://api.example.com/api/users", "/api/v1/users"))
        self.assertFalse(scope.validate_redirect(
            "https://api.example.com/api/users", "https://evil.com/api/x"))
        self.assertFalse(scope.validate_redirect(
            "https://api.example.com/api/users", "http://169.254.169.254/latest"))
        self.assertFalse(scope.validate_redirect(
            "https://api.example.com/api/users", "https://api.example.com/login"))
        self.assertFalse(scope.validate_redirect(
            "https://api.example.com/api/users", "ftp://api.example.com/api/x"))
        self.assertIsNone(scope.resolve_redirect(
            "https://api.example.com/api/users", "https://evil.com/x"))

    def test_explicit_private_initial_target_allowed_redirects_stay(self):
        scope = ApiScope("http://127.0.0.1:8080/api", resolve_hostnames=False)
        self.assertTrue(scope.validate_url("http://127.0.0.1:8080/api/users"))
        self.assertFalse(scope.validate_redirect(
            "http://127.0.0.1:8080/api/users", "http://192.168.1.1/secret"))

    def test_scheme_port_and_userinfo_are_enforced(self):
        scope = ApiScope("https://api.example.com/api")
        self.assertTrue(scope.validate_url(
            "https://api.example.com:443/api/users"))
        self.assertFalse(scope.validate_url(
            "https://api.example.com:8443/api/users"))
        self.assertFalse(scope.validate_url(
            "http://api.example.com/api/users"))
        self.assertFalse(scope.validate_url(
            "https://user:pass@api.example.com/api/users"))
        self.assertFalse(scope.validate_redirect(
            "https://api.example.com/api/a",
            "https://api.example.com:8443/api/b"))
        self.assertFalse(scope.validate_redirect(
            "https://api.example.com/api/a",
            "https://user:pass@api.example.com/api/b"))

    def test_encoded_path_traversal_is_out_of_scope(self):
        scope = ApiScope("https://api.example.com/api")
        for url in ("https://api.example.com/api/%2e%2e/admin",
                    "https://api.example.com/api/%2E%2E/admin",
                    "https://api.example.com/api/a%2fb",
                    "https://api.example.com/api/a%5cb",
                    "https://api.example.com/api/..\\admin"):
            self.assertFalse(scope.validate_url(url), url)
            self.assertFalse(scope.validate_redirect(
                "https://api.example.com/api/users", url), url)
        with self.assertRaises(ScopeError):
            ApiScope("https://api.example.com/api/%2e%2e")

    def test_normalize_path(self):
        self.assertEqual(normalize_path("users/"), "/users")
        self.assertEqual(normalize_path("//api//v1/../v2/users?x=1"), "/api/v2/users")
        self.assertEqual(normalize_path(""), "/")
        self.assertEqual(normalize_path("/"), "/")


class TestHttpClient(unittest.TestCase):
    def _client(self, transport, **kw):
        scope = ApiScope("https://api.example.com/api")
        return ApiHttpClient(scope, delay=0, transport=transport, **kw)

    def test_classification(self):
        self.assertEqual(classify_status(200), "OK")
        self.assertEqual(classify_status(401), "AUTH_REQUIRED")
        self.assertEqual(classify_status(403), "FORBIDDEN")
        self.assertEqual(classify_status(404), "NOT_FOUND")
        self.assertEqual(classify_status(405), "METHOD_NOT_ALLOWED")
        self.assertEqual(classify_status(429), "RATE_LIMITED")
        self.assertEqual(classify_status(503), "SERVER_ERROR")
        self.assertEqual(classify_error(TimeoutError("timed out")), "TIMEOUT")

    def test_unsafe_method_blocked_and_out_of_scope(self):
        client = self._client(lambda *a: (200, {}, b""))
        self.assertEqual(client.request(
            "POST", "https://api.example.com/api/users").error,
            "UNSAFE_METHOD_BLOCKED")
        self.assertEqual(client.get(
            "https://evil.example.com/api/users").error, "OUT_OF_SCOPE")
        self.assertEqual(client.request_count, 0)

    def test_budget(self):
        client = self._client(lambda *a: (200, {}, b"{}"), max_requests=2)
        client.get("https://api.example.com/api/a")
        client.get("https://api.example.com/api/b")
        third = client.get("https://api.example.com/api/c")
        self.assertEqual(third.error, "MAX_REQUESTS_EXCEEDED")
        self.assertEqual(client.request_count, 2)

    def test_redirect_followed_in_scope_blocked_cross_host(self):
        def transport(method, url, headers, timeout, verify, max_bytes):
            if url.endswith("/old"):
                return 302, {"location": "/api/new"}, b""
            if url.endswith("/new"):
                return 200, {"content-type": "application/json"}, b"{}"
            if url.endswith("/evilredir"):
                return 302, {"location": "https://evil.example.com/steal"}, b""
            return 404, {}, b""
        client = self._client(transport)
        ok = client.get("https://api.example.com/api/old")
        self.assertEqual(ok.status, 200)
        self.assertEqual(ok.redirect_chain, ["https://api.example.com/api/new"])
        blocked = client.get("https://api.example.com/api/evilredir")
        self.assertEqual(blocked.error, "BLOCKED_REDIRECT")
        self.assertEqual(blocked.status, 302)

    def test_token_never_in_result(self):
        seen = {}
        def transport(method, url, headers, timeout, verify, max_bytes):
            seen.update(headers)
            return 200, {"authorization": "Bearer TOPSECRET"}, b"{}"
        client = self._client(transport, token="TOPSECRET")
        result = client.get("https://api.example.com/api/me")
        self.assertEqual(seen.get("Authorization"), "Bearer TOPSECRET")
        self.assertNotIn("TOPSECRET", json.dumps(result.to_dict()))
        self.assertNotIn("authorization", result.to_dict()["headers"])


class TestOpenApiParsing(unittest.TestCase):
    def test_openapi3_endpoints_params_schemas_auth(self):
        self.assertTrue(is_openapi_document(OPENAPI3))
        parsed = parse_openapi(OPENAPI3, "https://x/openapi.json")
        by_path = {e["path"]: e for e in parsed["endpoints"]}
        self.assertIn("/api/v1/users", by_path)
        users_methods = sorted({m for e in parsed["endpoints"]
                                if e["path"] == "/api/v1/users"
                                for m in e["methods"]})
        self.assertEqual(users_methods, ["GET", "POST"])
        get = [e for e in parsed["endpoints"]
               if e["path"] == "/api/v1/users" and "GET" in e["methods"]][0]
        params = {p["name"]: p for p in get["parameters"]}
        self.assertEqual(params["limit"]["enum"] if "enum" in params["limit"] else None, None)
        self.assertEqual(params["limit"]["minimum"], 1)
        self.assertEqual(params["limit"]["maximum"], 100)
        self.assertEqual(params["limit"]["classification"], "DOCUMENTED")
        self.assertEqual(params["role"]["enum"], ["admin", "user"])
        self.assertEqual(params["X-Trace"]["in"], "header")
        post = [e for e in parsed["endpoints"]
                if e["path"] == "/api/v1/users" and "POST" in e["methods"]][0]
        body_params = {p["name"] for p in post["parameters"] if p["in"] == "body"}
        self.assertEqual(body_params, {"name", "role"})
        schemes = {s["name"]: s for s in parsed["security_schemes"]}
        self.assertEqual(schemes["BearerAuth"]["scheme"], "bearer")
        self.assertEqual(schemes["ApiKeyAuth"]["in"], "header")
        self.assertTrue(get["authentication"])
        # $ref inlined (cyclic manager terminates, no hang)
        schema = get["response_schema"]
        self.assertEqual(schema["type"], "object")
        user_props = schema["properties"]["data"]["items"]["properties"]
        self.assertIn("manager", user_props)
        self.assertTrue(user_props["manager"].get("_cycle")
                        or "properties" in user_props["manager"])

    def test_swagger2(self):
        self.assertTrue(is_openapi_document(SWAGGER2))
        parsed = parse_openapi(SWAGGER2, "spec")
        paths = {e["path"] for e in parsed["endpoints"]}
        self.assertIn("/api/things", paths)
        post = [e for e in parsed["endpoints"] if "POST" in e["methods"]][0]
        self.assertIsNotNone(post["request_body_schema"])
        self.assertEqual(parsed["security_schemes"][0]["type"], "basic")

    def test_swagger2_constraints_formdata_and_response_schema(self):
        doc = {
            "swagger": "2.0",
            "info": {"title": "S2", "version": "1"},
            "basePath": "/api",
            "paths": {
                "/things": {
                    "get": {
                        "parameters": [
                            {"name": "q", "in": "query", "type": "string",
                             "required": True, "enum": ["a", "b"],
                             "minLength": 2},
                        ],
                        "responses": {
                            "200": {"description": "ok",
                                    "schema": {"$ref": "#/definitions/Thing"}},
                        },
                    },
                    "post": {
                        "parameters": [
                            {"name": "body", "in": "body", "required": True,
                             "schema": {"$ref": "#/definitions/Thing"}},
                        ],
                        "responses": {"200": {"description": "ok"}},
                    },
                },
                "/upload": {
                    "post": {
                        "consumes": ["multipart/form-data"],
                        "parameters": [
                            {"name": "file", "in": "formData", "type": "string",
                             "required": True},
                            {"name": "note", "in": "formData", "type": "string"},
                        ],
                        "responses": {"201": {"description": "created"}},
                    },
                },
            },
            "definitions": {
                "Thing": {"type": "object",
                          "properties": {"id": {"type": "integer"}},
                          "required": ["id"]},
            },
        }
        parsed = parse_openapi(doc, "swagger2")
        by_key = {(e["path"], method): e for e in parsed["endpoints"]
                  for method in e["methods"]}

        get = by_key[("/api/things", "GET")]
        query = {p["name"]: p for p in get["parameters"] if p["in"] == "query"}
        self.assertEqual(query["q"]["type"], "string")
        self.assertTrue(query["q"]["required"])
        self.assertEqual(query["q"]["enum"], ["a", "b"])
        self.assertEqual(query["q"]["minLength"], 2)
        self.assertEqual(
            get["response_schemas"]["200"]["properties"]["id"]["type"],
            "integer")

        post = by_key[("/api/things", "POST")]
        body_names = {p["name"] for p in post["parameters"]
                      if p["in"] == "body"}
        # The raw Swagger 2.0 "body" parameter is replaced by its schema
        # fields, never duplicated as a parameter named "body".
        self.assertEqual(body_names, {"id"})
        self.assertTrue(post["request_body_required"])

        upload = by_key[("/api/upload", "POST")]
        upload_body = {p["name"]: p for p in upload["parameters"]
                       if p["in"] == "body"}
        self.assertEqual(set(upload_body), {"file", "note"})
        self.assertTrue(upload_body["file"]["required"])
        self.assertFalse(upload_body["note"]["required"])
        self.assertFalse(any(p["in"] == "query" for p in upload["parameters"]))

    def test_operation_security_override_and_global_inheritance(self):
        doc = {
            "openapi": "3.0.3",
            "info": {"title": "Auth", "version": "1"},
            "paths": {
                "/open": {"get": {"security": [],
                                  "responses": {"200": {"description": "ok"}}}},
                "/locked": {"get": {
                    "responses": {"200": {"description": "ok"}}}},
                "/other": {"get": {
                    "security": [{"ApiKeyAuth": []}],
                    "responses": {"200": {"description": "ok"}}}},
            },
            "components": {"securitySchemes": {
                "BearerAuth": {"type": "http", "scheme": "bearer"},
                "ApiKeyAuth": {"type": "apiKey", "in": "header",
                               "name": "X-Key"},
            }},
            "security": [{"BearerAuth": []}],
        }
        parsed = parse_openapi(doc, "spec")
        by_path = {e["path"]: e for e in parsed["endpoints"]}
        self.assertEqual(by_path["/open"]["authentication"], [])
        self.assertEqual(
            {a.get("scheme") for a in by_path["/locked"]["authentication"]},
            {"bearer"})
        self.assertEqual(
            {a.get("name") for a in by_path["/other"]["authentication"]},
            {"ApiKeyAuth"})

    def test_ref_resolver_external_and_cycle(self):
        doc = {"a": {"$ref": "https://evil.example.com/x.json"},
               "b": {"$ref": "#/a"},
               "components": {"schemas": {
                   "Node": {"type": "object", "properties": {
                       "next": {"$ref": "#/components/schemas/Node"}}}}}}
        resolver = RefResolver(doc)
        out = resolver.resolve(doc)
        self.assertTrue(out["a"].get("unresolved"))
        self.assertIn("https://evil.example.com/x.json", resolver.unresolved)
        node = out["components"]["schemas"]["Node"]
        # First expansion inlines Node once; the nested recurrence
        # terminates as a _cycle marker instead of recursing forever.
        self.assertTrue(
            node["properties"]["next"]["properties"]["next"].get("_cycle"))

    def test_path_template_params_inferred_type(self):
        params = path_template_parameters("/users/{id}", "openapi")
        self.assertEqual(params[0]["name"], "id")
        self.assertEqual(params[0]["in"], "path")
        self.assertEqual(params[0]["classification"], "INFERRED")
        self.assertNotIn("type", params[0])


class TestPostmanParsing(unittest.TestCase):
    def test_parse_collection_no_token_leak(self):
        parsed = parse_postman_collection(POSTMAN, "postman_file:/tmp/c.json")
        self.assertEqual(len(parsed["endpoints"]), 2)
        listed = [e for e in parsed["endpoints"] if "GET" in e["methods"]][0]
        self.assertEqual(listed["path"], "/api/v1/users")
        self.assertNotIn("SECRETTOKEN", json.dumps(parsed["endpoints"]))
        self.assertEqual(listed["authentication"][0]["scheme"], "bearer")
        create = [e for e in parsed["endpoints"] if "POST" in e["methods"]][0]
        body = {p["name"] for p in create["parameters"] if p["in"] == "body"}
        self.assertEqual(body, {"name", "age"})


    def test_string_request_and_collection_auth(self):
        doc = {
            "info": {"name": "Legacy",
                     "schema": "https://schema.getpostman.com/json/"
                               "collection/v2.1.0/collection.json"},
            "auth": {"type": "bearer",
                     "bearer": [{"key": "token", "value": "COLLECTIONSECRET"}]},
            "item": [
                {"name": "Ping",
                 "request": "https://api.example.com/api/v1/ping"},
                {"name": "Own auth", "request": {
                    "method": "GET",
                    "url": "https://api.example.com/api/v1/me",
                    "auth": {"type": "basic",
                             "basic": [{"key": "password", "value": "p"}]},
                }},
            ],
        }
        parsed = parse_postman_collection(doc, "postman_file:/tmp/c.json")
        by_path = {e["path"]: e for e in parsed["endpoints"]}
        self.assertEqual(by_path["/api/v1/ping"]["methods"], ["GET"])
        self.assertEqual(
            by_path["/api/v1/ping"]["authentication"][0]["scheme"], "bearer")
        self.assertEqual(
            by_path["/api/v1/me"]["authentication"][0]["scheme"], "basic")
        self.assertNotIn("COLLECTIONSECRET", json.dumps(parsed))


    def test_colon_path_vars_and_folder_auth(self):
        doc = {
            "info": {"name": "Vars",
                     "schema": "https://schema.getpostman.com/json/"
                               "collection/v2.1.0/collection.json"},
            "item": [{
                "name": "Folder",
                "auth": {"type": "apikey",
                         "apikey": [{"key": "key", "value": "X-Key"},
                                    {"key": "in", "value": "header"}]},
                "item": [{
                    "name": "Get user",
                    "request": {
                        "method": "GET",
                        "url": {"raw": "https://api.example.com/api/v1/users/:id",
                                "path": ["api", "v1", "users", ":id"]},
                    },
                }],
            }],
        }
        parsed = parse_postman_collection(doc, "postman_file:/tmp/c.json")
        endpoint = parsed["endpoints"][0]
        self.assertEqual(endpoint["path"], "/api/v1/users/{id}")
        self.assertEqual(
            [p["name"] for p in endpoint["parameters"] if p["in"] == "path"],
            ["id"])
        self.assertEqual(endpoint["authentication"][0]["type"], "apiKey")
        self.assertEqual(
            endpoint["authentication"][0]["parameter_name"], "X-Key")


    def test_query_example_secret_redacted_under_safe_key(self):
        jwt = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
               "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
               "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")
        doc = {
            "info": {"name": "Example",
                     "schema": "https://schema.getpostman.com/json/"
                               "collection/v2.1.0/collection.json"},
            "item": [{
                "name": "Search",
                "request": {
                    "method": "GET",
                    "url": {
                        "raw": "https://api.example.com/api/v1/search",
                        "path": ["api", "v1", "search"],
                        "query": [{"key": "value", "value": jwt}],
                    },
                },
            }],
        }
        parsed = parse_postman_collection(doc, "postman_file:/tmp/c.json")
        param = [p for p in parsed["endpoints"][0]["parameters"]
                 if p["name"] == "value"][0]
        self.assertEqual(param["example"], "[REDACTED]")
        self.assertNotIn(jwt, json.dumps(parsed))


class TestIntelligence(unittest.TestCase):
    def test_schema_and_redaction(self):
        value = {"id": 1, "password": "hunter2", "api_key": "k",
                 "created_at": "2024-01-01T00:00:00Z",
                 "tags": ["a"], "nested": {"token": "t", "ok": True}}
        redacted = redact_data(value)
        self.assertEqual(redacted["password"], "[REDACTED]")
        self.assertEqual(redacted["nested"]["token"], "[REDACTED]")
        schema = infer_schema(redacted)
        self.assertEqual(schema["properties"]["created_at"].get("format"),
                         "date-time")
        self.assertNotIn("hunter2", json.dumps(schema))
        self.assertTrue(is_sensitive_key("X-Api-Key"))
        self.assertFalse(is_sensitive_key("name"))

    def test_secret_shaped_values_redacted_under_safe_keys(self):
        jwt = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
               "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
               "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")
        secrets = [jwt, "AKIAIOSFODNN7EXAMPLE", "ghp_" + "a" * 36,
                   "xoxb-123456789012-abcdefghij", "sk_live_" + "a" * 24]
        for secret in secrets:
            self.assertTrue(looks_like_secret(secret), secret)
            schema = infer_schema({"next_cursor": secret})
            field = schema["properties"]["next_cursor"]
            self.assertTrue(field.get("sensitive"), secret)
            self.assertEqual(field.get("example"), "[REDACTED]")
            self.assertNotIn(secret, json.dumps(schema))
            self.assertEqual(redact_data({"value": secret})["value"],
                             "[REDACTED]")

    def test_sensitive_key_tokenization_plural_and_false_positives(self):
        for key in ("password", "passwords", "api_key", "apiKey",
                    "X-Api-Key", "access_token", "tokens", "credentials",
                    "sessionId", "client_secret", "otp"):
            self.assertTrue(is_sensitive_key(key), key)
        for key in ("tokenizer", "monkey", "key", "name", "author",
                    "secretary", "pinned", "updated_at"):
            self.assertFalse(is_sensitive_key(key), key)

    def test_hostile_json_is_bounded_not_crashing(self):
        from reconx.modules.api.intelligence.response_analyzer import (
            analyze_response,
        )
        wide = {f"k{i}": i for i in range(620)}
        analysis = analyze_response(
            json.dumps(wide).encode(), content_type="application/json",
            status=200)
        self.assertTrue(analysis["is_json"])
        self.assertTrue(analysis["response_fields_truncated"])
        self.assertLessEqual(len(analysis["response_fields"]), 500)
        self.assertTrue(analysis["schema"].get("truncated"))
        self.assertLessEqual(len(analysis["schema"]["properties"]), 200)

        deep = "[" * 3000 + "0" + "]" * 3000
        result = analyze_response(deep.encode(),
                                  content_type="application/json")
        self.assertIsInstance(result, dict)
        if result["is_json"]:
            # Either analysis was depth-capped or refused explicitly --
            # never an uncaught RecursionError.
            self.assertTrue(
                result.get("analysis_error") == "RESPONSE_TOO_DEEPLY_NESTED"
                or (result.get("schema") or {}).get("truncated"))

    def test_merge_required_is_intersection(self):
        a = infer_schema({"id": 1, "name": "a"})
        b = infer_schema({"id": 2})
        merged = merge_schemas(a, b)
        self.assertEqual(merged["required"], ["id"])

    def test_endpoint_dedupe_preserves_sources(self):
        from reconx.modules.api.intelligence.endpoint_analyzer import make_endpoint
        a = make_endpoint("/api/v1/users/", ["GET"], source="openapi",
                          confidence="high", confirmed=True)
        b = make_endpoint("/api/v1/users", ["GET", "HEAD"], source="common_paths",
                          status=200, confidence="medium", confirmed=True)
        merged = merge_endpoints([a, b])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["path"], "/api/v1/users")
        self.assertEqual(set(merged[0]["discovered_from"]),
                         {"openapi", "common_paths"})
        self.assertEqual(merged[0]["confidence"], "high")

    def test_param_merge_classification_precedence(self):
        merged = merge_parameters(
            [{"name": "id", "in": "path", "classification": "INFERRED",
              "provenance": "path_template"}],
            [{"name": "id", "in": "path", "type": "integer",
              "classification": "DOCUMENTED", "provenance": "openapi"}],
        )
        self.assertEqual(merged[0]["classification"], "DOCUMENTED")
        self.assertEqual(merged[0]["type"], "integer")
        self.assertIn("openapi", merged[0]["provenance_sources"])

    def test_auth_detection_from_response(self):
        bearer = detect_from_response(401, {"WWW-Authenticate": "Bearer realm=x"})
        self.assertEqual(bearer[0]["scheme"], "bearer")
        self.assertTrue(bearer[0]["authentication_required"])
        forbidden = detect_from_response(403, {})
        self.assertTrue(forbidden[0]["authentication_required"])
        self.assertNotIn("scheme", forbidden[0])
        schemes = detect_from_security_schemes(
            {"K": {"type": "apiKey", "in": "query", "name": "api_key"}}, "openapi")
        self.assertEqual(schemes[0]["parameter_name"], "api_key")


class TestBlackBoxDiscovery(unittest.TestCase):
    def _discover(self, transport, candidates):
        scope = ApiScope("https://api.example.com/api/v1")
        client = ApiHttpClient(scope, max_requests=40, delay=0,
                               transport=transport)
        return BlackBoxDiscoverer(client, scope.build_url).discover(candidates)

    def test_get_baseline_is_used_for_get_findings(self):
        def transport(method, url, headers, timeout, verify, max_bytes):
            if "__reconx_nonexistent_" in url:
                if method == "HEAD":
                    return 404, {"content-type": "application/json"}, b""
                return 200, {"content-type": "application/json"}, b"x" * 48
            if url.endswith("/users"):
                if method == "HEAD":
                    return 405, {"content-type": "application/json"}, b""
                return 200, {"content-type": "application/json"}, b"y" * 48
            return 404, {}, b""

        result = self._discover(transport, ["/api/v1/users"])
        # The GET finding is compared to the GET baseline (200, same
        # length), not the HEAD baseline (404) -- otherwise a soft-404
        # server would be reported as a live endpoint.
        self.assertEqual(result["baseline_status"], 200)
        self.assertEqual(result["endpoints"], [])
        self.assertEqual(result["attempts"][0]["result"], "WILDCARD_MATCH")

    def test_head_success_with_get_challenge_keeps_head_method(self):
        def transport(method, url, headers, timeout, verify, max_bytes):
            if "__reconx_nonexistent_" in url:
                return 404, {"content-type": "application/json"}, b""
            if url.endswith("/users"):
                if method == "HEAD":
                    return 200, {"content-type": "application/json"}, b""
                return 401, {
                    "content-type": "application/json",
                    "www-authenticate": 'Bearer realm="api"',
                }, b'{"error":"auth"}'
            return 404, {}, b""

        result = self._discover(transport, ["/api/v1/users"])
        self.assertEqual(len(result["endpoints"]), 1)
        endpoint = result["endpoints"][0]
        self.assertEqual(endpoint["methods"], ["HEAD"])
        self.assertTrue(endpoint["confirmed"])
        self.assertEqual(endpoint["status"], 200)
        self.assertEqual(
            {a.get("scheme") for a in endpoint["authentication"]}, {"bearer"})
        evidence = {(e.get("method"), e.get("status"))
                    for e in endpoint["evidence"]}
        self.assertIn(("HEAD", 200), evidence)
        self.assertIn(("GET", 401), evidence)

    def test_three_consecutive_429_stops_scan(self):
        def transport(method, url, headers, timeout, verify, max_bytes):
            if "__reconx_nonexistent_" in url:
                return 404, {"content-type": "application/json"}, b""
            return 429, {"content-type": "application/json"}, b'{"e":"slow"}'

        result = self._discover(
            transport, ["/api/v1/a", "/api/v1/b", "/api/v1/c", "/api/v1/d"])
        self.assertEqual(result["stop_reason"], "RATE_LIMITED")
        self.assertEqual(result["endpoints"], [])
        self.assertEqual(len(result["attempts"]), 3)
        self.assertTrue(all(a["status"] == 429 for a in result["attempts"]))


class TestOrchestrator(unittest.TestCase):
    def test_hybrid_run_with_mocked_transport(self):
        tracker = ModuleExecutionTracker()
        report = run_api_discovery(
            "https://api.example.com/api/v1", max_requests=60, delay=0,
            transport=fake_transport(OPENAPI3), execution_tracker=tracker)
        self.assertIn(report["overall_status"], ("COMPLETED", "PARTIAL"))
        paths = {e["path"] for e in report["endpoints"]}
        self.assertIn("/api/v1/users", paths)
        users = [e for e in report["endpoints"] if e["path"] == "/api/v1/users"][0]
        self.assertIn("openapi", users["discovered_from"])
        self.assertEqual(users["status"], 200)
        self.assertNotIn("hunter2", json.dumps(report))
        statuses = tracker.to_dict()
        self.assertEqual(statuses["api_documentation"]["status"], "COMPLETED")
        self.assertIn("api_discovery", statuses)
        md = render_markdown(report)
        self.assertIn("API Discovery Report", md)
        self.assertNotIn("hunter2", md)

    def test_missing_docs_does_not_fail_run(self):
        report = run_api_discovery(
            "https://api.example.com/api/v1", max_requests=40, delay=0,
            transport=fake_transport(None))
        self.assertNotEqual(report["overall_status"], "FAILED")
        results = {a.get("result") for a in report["documentation"]["attempts"]}
        self.assertIn("NOT_FOUND", results)

    def test_documented_404_discrepancy_and_templated_skip(self):
        spec = {
            "openapi": "3.0.3",
            "info": {"title": "Discrepancy", "version": "1"},
            "servers": [{"url": "/api/v1"}],
            "paths": {
                "/users": {"get": {
                    "responses": {"200": {"description": "ok"}}}},
                "/removed": {"get": {
                    "responses": {"200": {"description": "documented"}}}},
                "/users/{id}": {"get": {
                    "parameters": [{"name": "id", "in": "path",
                                    "required": True,
                                    "schema": {"type": "integer"}}],
                    "responses": {"200": {"description": "ok"}}}},
            },
        }
        calls = []

        def transport(method, url, headers, timeout, verify, max_bytes):
            calls.append((method, url))
            path = urlparse(url).path
            if path == "/api/v1/openapi.json":
                return 200, {"content-type": "application/json"}, \
                    json.dumps(spec).encode()
            if path == "/api/v1/users":
                return 200, {"content-type": "application/json"}, b'{"data":[]}'
            return 404, {"content-type": "application/json"}, b'{"error":"nf"}'

        report = run_api_discovery(
            "https://api.example.com/api/v1", max_requests=120, delay=0,
            transport=transport)
        endpoints = {e["path"]: e for e in report["endpoints"]}
        removed = endpoints["/api/v1/removed"]
        self.assertFalse(removed["confirmed"])
        self.assertEqual(removed["verification"], "documented_unobserved")
        self.assertEqual(removed["probe_discrepancy"], "DOCUMENTED_BUT_404")
        templated = endpoints["/api/v1/users/{id}"]
        self.assertEqual(templated["probe_skipped"], "TEMPLATED_PATH")
        self.assertFalse(any("{id}" in url for _, url in calls))

    def test_documentation_auth_and_local_spec_failure_accounting(self):
        doc_paths = {"/api/v1" + path for path in DOCUMENTATION_PATHS}

        def transport(method, url, headers, timeout, verify, max_bytes):
            if urlparse(url).path in doc_paths:
                return 401, {"content-type": "text/plain"}, b"denied"
            return 404, {"content-type": "application/json"}, b'{"error":"nf"}'

        tracker = ModuleExecutionTracker()
        with tempfile.TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "does-not-exist.json")
            report = run_api_discovery(
                "https://api.example.com/api/v1", spec_path=missing,
                max_requests=200, delay=0, transport=transport,
                execution_tracker=tracker)
        self.assertEqual(report["overall_status"], "PARTIAL")
        self.assertEqual(
            tracker.to_dict()["api_documentation"]["status"], "PARTIAL")
        self.assertEqual(report["summary"]["sources_failed"], 1)
        self.assertGreaterEqual(
            report["summary"]["sources_unavailable"],
            len(DOCUMENTATION_PATHS))
        self.assertEqual(
            report["documentation"]["local_sources"][0]["result"], "FAILED")

    def test_documentation_rate_limit_stops_sweep(self):
        scope = ApiScope("https://api.example.com")

        def transport(method, url, headers, timeout, verify, max_bytes):
            return 429, {"content-type": "text/plain"}, b"slow down"

        client = ApiHttpClient(scope, delay=0, transport=transport)
        result = DocumentationDiscovery(client, scope.build_url).discover()
        self.assertEqual(len(result["attempts"]), 3)
        self.assertTrue(all(a["result"] == "RATE_LIMITED"
                            for a in result["attempts"]))
        self.assertEqual(result["stop_reason"], "RATE_LIMITED")

    def test_documented_probe_rate_limit_stops_after_three(self):
        spec = {
            "openapi": "3.0.3",
            "info": {"title": "Limited", "version": "1"},
            "paths": {
                f"/{name}": {"get": {
                    "responses": {"200": {"description": "ok"}}}}
                for name in ("a", "b", "c", "d")
            },
        }

        def transport(method, url, headers, timeout, verify, max_bytes):
            if urlparse(url).path == "/openapi.json":
                return 200, {"content-type": "application/json"}, \
                    json.dumps(spec).encode()
            return 429, {"content-type": "application/json"}, b'{"e":"slow"}'

        tracker = ModuleExecutionTracker()
        report = run_api_discovery(
            "https://api.example.com", max_requests=100, delay=0,
            transport=transport, execution_tracker=tracker)
        self.assertEqual(report["overall_status"], "PARTIAL")
        self.assertEqual(
            tracker.to_dict()["api_intelligence"]["status"], "PARTIAL")
        endpoints = {e["path"]: e for e in report["endpoints"]}
        statuses = [endpoints[f"/{name}"].get("status")
                    for name in ("a", "b", "c", "d")]
        self.assertEqual(statuses.count(429), 3)
        self.assertIn("RATE_LIMITED",
                      {e.get("error") for e in report["errors"]})

    def test_empty_spec_does_not_stop_documentation_search(self):
        empty = {"openapi": "3.0.3",
                 "info": {"title": "Stub", "version": "1"}, "paths": {}}
        real = {
            "openapi": "3.0.3",
            "info": {"title": "Real", "version": "1"},
            "servers": [{"url": "/api/v1"}],
            "paths": {"/users": {"get": {
                "responses": {"200": {"description": "ok"}}}}},
        }

        def transport(method, url, headers, timeout, verify, max_bytes):
            path = urlparse(url).path
            if path == "/api/v1/openapi.json":
                return 200, {"content-type": "application/json"}, \
                    json.dumps(empty).encode()
            if path == "/api/v1/swagger.json":
                return 200, {"content-type": "application/json"}, \
                    json.dumps(real).encode()
            if path == "/api/v1/users":
                return 200, {"content-type": "application/json"}, b'{"data":[]}'
            return 404, {"content-type": "application/json"}, b'{"error":"nf"}'

        report = run_api_discovery(
            "https://api.example.com/api/v1", max_requests=60, delay=0,
            transport=transport)
        results = [a["result"]
                   for a in report["documentation"]["attempts"]]
        self.assertIn("EMPTY_SPEC", results)
        self.assertIn("FOUND", results)
        self.assertLess(results.index("EMPTY_SPEC"),
                        results.index("FOUND"))
        paths = {e["path"] for e in report["endpoints"]}
        self.assertIn("/api/v1/users", paths)

    def test_local_spec_and_postman_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            spec_path = Path(tmp) / "spec.json"
            spec_path.write_text(json.dumps(OPENAPI3))
            postman_path = Path(tmp) / "col.json"
            postman_path.write_text(json.dumps(POSTMAN))
            report = run_api_discovery(
                "https://api.example.com", spec_path=str(spec_path),
                postman_path=str(postman_path), max_requests=30, delay=0,
                transport=fake_transport(None))
            paths = {e["path"] for e in report["endpoints"]}
            self.assertTrue(any(p.endswith("/users") for p in paths))
            users = [e for e in report["endpoints"] if e["path"].endswith("/users")][0]
            self.assertIn("postman", users["discovered_from"])
            self.assertNotIn("SECRETTOKEN", json.dumps(report))

    def test_output_files_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            report = run_api_discovery(
                "https://api.example.com/api/v1", max_requests=30, delay=0,
                transport=fake_transport(OPENAPI3), output_dir=str(out))
            self.assertTrue((out / "api_report.json").exists())
            self.assertTrue((out / "api_report.md").exists())
            loaded = json.loads((out / "api_report.json").read_text())
            self.assertEqual(loaded["target"]["host"], "api.example.com")

    def test_token_env_used_not_printed(self):
        seen = {}
        def transport(method, url, headers, timeout, verify, max_bytes):
            seen.update(headers)
            return 404, {"content-type": "application/json"}, b'{"error":"nf"}'
        with patch.dict(os.environ, {"MY_TOKEN": "env-secret-123"}):
            report = run_api_discovery(
                "https://api.example.com/api", max_requests=20, delay=0,
                transport=transport, token_env="MY_TOKEN")
        self.assertEqual(seen.get("Authorization"), "Bearer env-secret-123")
        self.assertNotIn("env-secret-123", json.dumps(report))
        self.assertTrue(report["summary"]["token_provided"])

    def test_yaml_sniff_without_yaml_lib_is_graceful(self):
        text = "openapi: 3.0.0\ninfo:\n  title: T\n[[[ not valid yaml :::"
        result = sniff_document(text)
        # Either a dict parsed by PyYAML or None -- never an exception.
        self.assertTrue(result is None or isinstance(result, dict))


class TestProgressEvents(unittest.TestCase):
    def test_stage_events_are_ordered_and_carry_totals(self):
        events: list[dict] = []
        report = run_api_discovery(
            "https://api.example.com/api/v1", max_requests=80, delay=0,
            transport=fake_transport(OPENAPI3), progress_callback=events.append)
        self.assertTrue(report["endpoints"])

        starts = [e["stage"] for e in events if e["event"] == "stage_start"]
        ends = [e["stage"] for e in events if e["event"] == "stage_end"]
        expected = ["documentation", "documented", "black_box", "reporting"]
        self.assertEqual(starts, expected)
        self.assertEqual(ends, expected)

        # Stages are strictly sequential: no interleaving.
        sequence = [e["stage"] for e in events]
        compressed = [stage for index, stage in enumerate(sequence)
                      if index == 0 or sequence[index - 1] != stage]
        self.assertEqual(compressed, expected)

        stages: dict[str, list[dict]] = {}
        for event in events:
            stages.setdefault(event["stage"], []).append(event)

        doc_start = stages["documentation"][0]
        self.assertEqual(doc_start["total"], len(DOCUMENTATION_PATHS))
        documented = [e for e in stages["documented"]
                      if e["event"] == "progress"]
        # Only /users is a probeable documented GET; the templated
        # /users/{id} must never appear as a progress item.
        self.assertEqual(len(documented), 1)
        self.assertEqual(documented[0]["completed"], 1)
        self.assertEqual(documented[0]["total"], 1)
        self.assertEqual(documented[0]["detail"], "/api/v1/users")
        self.assertTrue(documented[0]["result"])
        self.assertGreater(stages["black_box"][0]["total"], 0)
        for stage in expected:
            end = [e for e in stages[stage] if e["event"] == "stage_end"][0]
            self.assertIn(end["status"],
                          ("COMPLETED", "PARTIAL", "FAILED", "SKIPPED"))
        self.assertEqual(stages["reporting"][-1]["status"], "COMPLETED")

    def test_callback_exceptions_never_abort_discovery(self):
        def broken(event):
            raise RuntimeError("ui exploded")

        report = run_api_discovery(
            "https://api.example.com/api/v1", max_requests=80, delay=0,
            transport=fake_transport(OPENAPI3), progress_callback=broken)
        self.assertNotEqual(report["overall_status"], "FAILED")
        self.assertTrue(report["endpoints"])
        self.assertGreater(report["requests_used"], 0)
        self.assertTrue(report["documentation"]["black_box_attempts"])

    def test_documentation_progress_covers_every_location(self):
        scope = ApiScope("https://api.example.com", resolve_hostnames=False)
        client = ApiHttpClient(scope, delay=0, transport=fake_transport(None))
        events: list[dict] = []
        result = DocumentationDiscovery(client, scope.build_url).discover(
            progress_callback=events.append)
        self.assertFalse(result["stop_reason"])
        self.assertEqual(len(events), len(DOCUMENTATION_PATHS))
        self.assertEqual([e["completed"] for e in events],
                         list(range(1, len(DOCUMENTATION_PATHS) + 1)))
        self.assertEqual({e["event"] for e in events}, {"progress"})
        self.assertEqual({e["stage"] for e in events}, {"documentation"})
        self.assertEqual({e["total"] for e in events}, {len(DOCUMENTATION_PATHS)})

    def test_black_box_progress_events(self):
        scope = ApiScope("https://api.example.com", resolve_hostnames=False)
        client = ApiHttpClient(scope, delay=0, transport=fake_transport(None))
        events: list[dict] = []
        result = BlackBoxDiscoverer(client, scope.build_url).discover(
            ["/users", "/health"], progress_callback=events.append)
        self.assertEqual(len(events), len(result["attempts"]))
        self.assertEqual([e["completed"] for e in events], [1, 2])
        self.assertEqual({e["total"] for e in events}, {2})
        self.assertEqual({e["stage"] for e in events}, {"black_box"})


class TestRichUi(unittest.TestCase):
    def test_progress_ui_handles_events_and_ignores_junk(self):
        from io import StringIO
        from rich.console import Console
        from reconx.modules.api.cli import _ApiProgressUI

        target = Console(file=StringIO(), force_terminal=False, width=100)
        ui = _ApiProgressUI(target)
        with ui:
            ui.handle({"event": "stage_start", "stage": "documentation",
                       "total": 2})
            ui.handle({"event": "progress", "stage": "documentation",
                       "completed": 1, "total": 2,
                       "detail": "/openapi.json", "result": "NOT_FOUND"})
            ui.handle({"event": "progress", "stage": "documentation",
                       "completed": 2, "total": 2,
                       "detail": "/swagger.json", "result": "FOUND"})
            ui.handle({"event": "stage_end", "stage": "documentation",
                       "status": "PARTIAL"})
            ui.handle(None)  # junk event ignored
            ui.handle({"event": "progress"})  # missing stage tolerated
        self.assertEqual(ui.results["FOUND"], 1)
        self.assertEqual(ui.results["NOT_FOUND"], 1)
        rendered = target.file.getvalue()
        self.assertIn("Documentation probes", rendered)
        self.assertIn("PARTIAL", rendered)
        self.assertIn("2/2", rendered)


class TestCli(unittest.TestCase):
    def test_api_help_and_dispatch(self):
        from reconx.modules.api.cli import build_api_parser, run_api_cli
        parser = build_api_parser()
        args = parser.parse_args(["https://api.example.com",
                                  "--max-requests", "5", "--format", "json"])
        self.assertEqual(args.max_requests, 5)

    def test_main_dispatches_api_before_domain_parser(self):
        import reconx.__main__ as main_mod
        with patch("sys.argv", ["reconx", "api", "--help"]):
            with self.assertRaises(SystemExit) as ctx:
                main_mod.main()
        self.assertEqual(ctx.exception.code, 0)

    def test_default_output_path_sanitizes_host(self):
        from reconx.modules.api.cli import _default_output
        self.assertEqual(_default_output("https://api.example.com/x"),
                         Path("output") / "api.example.com" / "api")
        traversal = _default_output("https://../x")
        self.assertNotIn("..", traversal.parts)
        self.assertEqual(traversal, Path("output") / "target" / "api")


if __name__ == "__main__":
    unittest.main()
