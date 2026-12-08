"""JavaScript mining tests: endpoints, routes, secrets, jsluice, correlation.

No JavaScript is executed and no service is contacted; jsluice/subprocess
boundaries are mocked.
"""

import json
import unittest
from unittest.mock import patch

from reconx.modules.web.js.collect import (
    build_resource_registry,
    collect_javascript,
    extract_js_references,
    is_hashed_filename,
    is_versioned_filename,
    script_filename,
)
from reconx.modules.web.js.correlation import build_correlation
from reconx.modules.web.js.extract import (
    extract_domains,
    extract_endpoints,
    extract_frameworks_from_js,
    extract_routes,
    extract_source_maps,
    merge_endpoint_observations,
    merge_endpoint_sets,
)
from reconx.modules.web.js.jsluice import (
    parse_secret_records,
    parse_url_records,
    run_jsluice,
    summarize_jsluice,
)
from reconx.modules.web.js.secrets import (
    make_tool_finding,
    merge_secret_findings,
    redact_secret,
    redact_text,
    scan_secrets,
)
from reconx.modules.web.scope import WebScope

AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
GOOGLE_KEY = "AIza" + "A" * 35
STRIPE_KEY = "pk_live_" + "A" * 24
GITHUB_TOKEN = "ghp_" + "A" * 36
GENERIC_SECRET = "Zx8Qm2Lp9Rt4Vw7Y"


class TestEndpoints(unittest.TestCase):
    SOURCE = """
    fetch("/api/v1/users");
    axios.post("/api/v2/orders", {id: 1});
    xhr.open("GET", "/rest/items");
    $.get("/ajax/load");
    navigator.sendBeacon("/api/v1/beacon");
    const ws = new WebSocket("wss://example.com/socket");
    const cfg = {baseUrl: "/api/base"};
    fetch(`/api/v3/item/${itemId}`);
    fetch("/api/v4/search?q=" + term);
    fetch("/api/v5/options", {method: "POST", body: "x"});
    fetch("/static/app.js");
    const ns = "https://www.w3.org/2000/svg";
    """

    def test_extract_call_patterns_methods_and_dynamic_values(self):
        endpoints = extract_endpoints(self.SOURCE)
        by_key = {endpoint["key"]: endpoint for endpoint in endpoints}

        self.assertIn("/api/v1/users", by_key)
        self.assertIn("/api/v2/orders", by_key)
        self.assertIn("/rest/items", by_key)
        self.assertIn("/ajax/load", by_key)
        self.assertIn("/api/v1/beacon", by_key)
        self.assertIn("wss://example.com/socket", by_key)
        self.assertIn("/api/base", by_key)
        self.assertNotIn("/static/app.js", by_key)
        self.assertNotIn("https://www.w3.org/2000/svg", by_key)

        self.assertEqual(by_key["/api/v1/users"]["confidence"], "high")
        self.assertEqual(by_key["/api/v1/users"]["methods"], ["GET"])
        self.assertIn("POST", by_key["/api/v2/orders"]["methods"])
        self.assertIn("GET", by_key["/rest/items"]["methods"])
        self.assertIn("POST", by_key["/api/v1/beacon"]["methods"])
        self.assertIn("POST", by_key["/api/v5/options"]["methods"])
        self.assertEqual(by_key["wss://example.com/socket"]["kind"], "websocket")
        self.assertEqual(by_key["/api/base"]["confidence"], "medium")

        dynamic_items = [
            endpoint for endpoint in endpoints if endpoint["dynamic"]
        ]
        keys = {endpoint["key"] for endpoint in dynamic_items}
        self.assertTrue(any("itemId" in endpoint["parameters"]
                            for endpoint in dynamic_items))
        self.assertTrue(any(key.startswith("/api/v4/search")
                            for key in keys))
        for endpoint in dynamic_items:
            self.assertFalse(endpoint["resolved"])

    def test_scope_and_merge_helpers(self):
        scope = WebScope("https://example.com", resolve_hostnames=False)
        endpoints = extract_endpoints(
            'fetch("https://example.com/api/v1/x");'
            'fetch("https://evil.test/api/v1/y");',
            scope=scope,
        )
        by_key = {endpoint["key"]: endpoint for endpoint in endpoints}
        self.assertTrue(by_key["https://example.com/api/v1/x"]["in_scope"])

        observations = [
            {
                "value": "/api/v5/items",
                "base_kind": "rest",
                "method": "PUT",
                "confidence": "high",
                "context": "jsluice type=fetch",
                "dynamic": False,
                "parameters": ["id"],
                "source_file": "https://example.com/app.js",
                "source_url": "https://example.com/",
            },
        ]
        merged_obs = merge_endpoint_observations(observations, scope=scope)
        self.assertEqual(merged_obs[0]["key"], "/api/v5/items")
        self.assertEqual(merged_obs[0]["methods"], ["PUT"])

        first = extract_endpoints('fetch("/api/v6/shared")')
        second = extract_endpoints('axios.get("/api/v6/shared")')
        merged = merge_endpoint_sets([first, second])
        self.assertEqual(len(merged), 1)
        self.assertGreaterEqual(len(merged[0]["occurrences"]), 2)
        self.assertIn("GET", merged[0]["methods"])

    def test_merge_endpoint_sets_combines_methods_and_tags(self):
        first = [{
            "key": "/api/v7/x", "value": "/api/v7/x", "path": "/api/v7/x",
            "kind": "path", "confidence": "medium", "methods": [],
            "parameters": [], "tags": ["api"], "dynamic": False,
            "resolved": True, "versioned": True,
            "occurrences": [{"source_file": "a", "source_url": None,
                             "context": "one"}],
        }]
        second = [{
            "key": "/api/v7/x", "value": "/api/v7/x", "path": "/api/v7/x",
            "kind": "rest", "confidence": "high", "methods": ["GET"],
            "parameters": ["id"], "tags": ["identity"], "dynamic": True,
            "resolved": False, "versioned": False,
            "occurrences": [{"source_file": "b", "source_url": None,
                             "context": "two"}],
        }]
        merged = merge_endpoint_sets([first, second])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["confidence"], "high")
        self.assertEqual(merged[0]["methods"], ["GET"])
        self.assertEqual(merged[0]["parameters"], ["id"])
        self.assertTrue(merged[0]["dynamic"])
        self.assertFalse(merged[0]["resolved"])
        self.assertEqual(len(merged[0]["occurrences"]), 2)


class TestRoutesAndSignals(unittest.TestCase):
    def test_routes_and_framework_classification(self):
        routes = extract_routes(
            '<Route path="/admin/users" />'
            'const routes = [{path: "/login"}, {path: "/reset-password"}];'
            'router.push("/dashboard");'
            'navigate("/settings");'
            'redirect("/old");'
        )
        by_value = {route["value"]: route for route in routes}

        self.assertIn("/admin/users", by_value)
        self.assertIn("/login", by_value)
        self.assertIn("/reset-password", by_value)
        self.assertIn("/dashboard", by_value)
        self.assertIn("/settings", by_value)
        self.assertIn("/old", by_value)
        self.assertTrue(by_value["/admin/users"]["admin_related"])
        self.assertTrue(by_value["/login"]["auth_related"])
        self.assertTrue(by_value["/reset-password"]["auth_related"])
        self.assertEqual(by_value["/dashboard"]["route_kind"], "frontend")

    def test_js_signals(self):
        text = (
            "__NEXT_DATA__ ReactDOM.createElement Vue.createApp "
            "@angular/core https://api.example.com/v1 "
            "wss://socket.example.com https://www.w3.org/2000/svg "
            "//# sourceMappingURL=app.js.map"
        )
        frameworks = extract_frameworks_from_js(text)
        for name in ("Next.js", "React", "Vue", "Angular"):
            self.assertIn(name, frameworks["names"])
            self.assertTrue(frameworks["evidence"][name])

        domains = extract_domains(text)
        self.assertIn("api.example.com", domains)
        self.assertIn("socket.example.com", domains)
        self.assertNotIn("www.w3.org", domains)

        maps = extract_source_maps(text, "https://example.com/static/app.js")
        self.assertEqual(len(maps), 1)
        self.assertEqual(
            maps[0]["url"], "https://example.com/static/app.js.map"
        )


class TestSecrets(unittest.TestCase):
    SOURCE = f"""
    const aws = "{AWS_KEY}";
    const google = "{GOOGLE_KEY}";
    const stripe = "{STRIPE_KEY}";
    const gh = "{GITHUB_TOKEN}";
    const api_key = "{GENERIC_SECRET}";
    const placeholder = "your_api_key_here";
    const host = "http://127.0.0.1:8080/admin";
    const internal = "https://db.internal.corp";
    const dev = "https://app.staging.example.com";
    const bucket = "https://bucket.s3.us-east-1.amazonaws.com/file";
    const debug = true;
    //# sourceMappingURL=app.js.map
    """

    def test_scan_detects_redacts_and_classifies(self):
        result = scan_secrets(
            self.SOURCE,
            source_file="https://example.com/static/app.js",
            source_url="https://example.com/",
        )
        kinds = {finding.get("kind") for finding in result["findings"]}
        for kind in (
            "aws_access_key_id", "google_api_key", "stripe_publishable_key",
            "github_token", "generic_credential", "private_ip",
            "internal_hostname", "development_url", "cloud_storage",
            "debug_config", "source_map",
        ):
            self.assertIn(kind, kinds)

        categories = {
            finding["category"]
            for finding in result["findings"]
            if finding.get("category")
        }
        self.assertIn("credential", categories)
        self.assertIn("public_identifier", categories)
        self.assertGreaterEqual(result["stats"]["secrets"], 3)
        self.assertGreaterEqual(result["stats"]["public_identifiers"], 2)
        self.assertGreaterEqual(result["stats"]["indicators"], 5)

        rendered = json.dumps(result)
        for raw in (AWS_KEY, GOOGLE_KEY, STRIPE_KEY, GITHUB_TOKEN,
                    GENERIC_SECRET):
            self.assertNotIn(raw, rendered)

        aws = next(f for f in result["findings"]
                   if f.get("kind") == "aws_access_key_id")
        self.assertEqual(aws["type"], "js.secret")
        self.assertNotIn(AWS_KEY, aws["value"])
        self.assertTrue(aws["fingerprint"])
        self.assertTrue(aws["tags"])

    def test_redaction_and_tool_findings(self):
        redacted = redact_text(
            f'token = "{AWS_KEY}" api_key = "{GENERIC_SECRET}"'
        )
        self.assertNotIn(AWS_KEY, redacted)
        self.assertNotIn(GENERIC_SECRET, redacted)
        self.assertEqual(
            redact_secret("-----BEGIN PRIVATE KEY-----", "private_key"),
            "-----BEGIN PRIVATE KEY----- [redacted]",
        )
        self.assertIn("redacted", redact_secret(GENERIC_SECRET,
                                                "generic_credential"))

        tool = make_tool_finding(
            "FirebaseConfig", '{"apiKey": "abc"}', severity="high",
            source_file="app.js",
        )
        self.assertEqual(tool["category"], "public_identifier")
        self.assertEqual(tool["confidence"], "high")
        self.assertNotIn('"apiKey": "abc"', json.dumps(tool))

    def test_merge_secret_findings_keeps_sources(self):
        first = scan_secrets(
            f'const aws = "{AWS_KEY}"', source_file="a.js",
        )["findings"]
        second = scan_secrets(
            f'const aws = "{AWS_KEY}"', source_file="b.js",
        )["findings"]
        merged = merge_secret_findings(first + second)
        aws = [
            finding for finding in merged
            if finding.get("kind") == "aws_access_key_id"
        ]
        self.assertEqual(len(aws), 1)
        self.assertEqual(aws[0]["context"]["source_files"], ["a.js", "b.js"])
        self.assertNotIn(AWS_KEY, json.dumps(merged))


class TestJsluiceParsing(unittest.TestCase):
    def setUp(self):
        self.scope = WebScope("https://example.com", resolve_hostnames=False)
        self.resource_map = {
            "resource_0000.js": {
                "key": "https://example.com/static/app.js",
                "url": "https://example.com/static/app.js",
            }
        }

    def test_parse_url_records(self):
        stdout = "\n".join([
            json.dumps({
                "url": "/api/v1/users", "method": "GET", "type": "fetch",
                "filename": "resource_0000.js", "queryParams": ["id"],
            }),
            json.dumps({
                "url": "https://example.com/api/v2", "type": "xhr",
                "filename": "resource_0000.js",
            }),
            json.dumps({
                "url": "//api.example.com/graphql", "type": "fetch",
                "filename": "resource_0000.js",
            }),
            json.dumps({
                "url": "https://evil.test/x", "type": "fetch",
                "filename": "resource_0000.js",
            }),
            "not json",
        ])
        parsed = parse_url_records(
            stdout, self.resource_map, scope=self.scope
        )

        values = {item["value"] for item in parsed["observations"]}
        self.assertIn("/api/v1/users", values)
        self.assertIn("https://example.com/api/v2", values)
        self.assertIn("https://api.example.com/graphql", values)
        self.assertNotIn("https://evil.test/x", values)
        self.assertEqual(parsed["stats"]["records"], 4)
        self.assertEqual(parsed["stats"]["out_of_scope"], 1)
        self.assertEqual(parsed["stats"]["malformed"], 1)

        first = parsed["observations"][0]
        self.assertEqual(first["confidence"], "high")
        self.assertEqual(first["parameters"], ["id"])
        self.assertEqual(first["source_file"],
                         "https://example.com/static/app.js")

    def test_parse_secret_records_are_redacted(self):
        stdout = "\n".join([
            json.dumps({
                "kind": "AWSAccessKey", "severity": "high",
                "filename": "resource_0000.js",
                "data": [AWS_KEY],
                "context": {"source": "const aws = ..."},
            }),
            "not json",
        ])
        parsed = parse_secret_records(stdout, self.resource_map)
        self.assertEqual(parsed["stats"]["records"], 1)
        self.assertEqual(parsed["stats"]["malformed"], 1)
        self.assertEqual(len(parsed["findings"]), 1)
        self.assertNotIn(AWS_KEY, json.dumps(parsed["findings"]))
        self.assertEqual(parsed["findings"][0]["kind"], "AWSAccessKey")

    def test_run_jsluice_merges_both_extractors(self):
        urls_stdout = json.dumps({
            "url": "/api/v8/items", "method": "GET", "type": "fetch",
            "filename": "resource_0000.js",
        })
        secrets_stdout = json.dumps({
            "kind": "Generic", "severity": "medium",
            "filename": "resource_0000.js", "data": [AWS_KEY],
        })
        resource = {
            "key": "https://example.com/static/app.js",
            "url": "https://example.com/static/app.js",
            "content": 'fetch("/api/v8/items")',
        }

        def invoke(command, cwd, timeout):
            return (urls_stdout if "urls" in command else secrets_stdout), None

        with patch("reconx.modules.web.js.jsluice.shutil.which",
                   return_value="/usr/bin/jsluice"):
            with patch("reconx.modules.web.js.jsluice._invoke",
                       side_effect=invoke) as mocked:
                result = run_jsluice([resource], scope=self.scope)

        self.assertTrue(result["available"])
        self.assertFalse(result["partial"])
        self.assertEqual(mocked.call_count, 2)
        self.assertTrue(any("urls" in call.args[0]
                            for call in mocked.call_args_list))
        self.assertTrue(any("secrets" in call.args[0]
                            for call in mocked.call_args_list))
        self.assertEqual(result["endpoints"][0]["key"], "/api/v8/items")
        self.assertTrue(result["secret_findings"])
        self.assertNotIn(AWS_KEY, json.dumps(result["secret_findings"]))
        summary = summarize_jsluice(result)
        self.assertTrue(summary["available"])
        self.assertEqual(summary["endpoints"], 1)


class TestCollectionAndCorrelation(unittest.TestCase):
    def test_registry_and_reference_extraction(self):
        pages = [{
            "url": "https://example.com/",
            "assets": {
                "scripts": [
                    {"url": "./static/app.js",
                     "discovery_method": "html_script_tag"},
                    {"url": "./static/app.js",
                     "discovery_method": "html_script_tag"},
                    {"inline": True, "script_id": "abc",
                     "text": 'fetch("/api/v1/inline")',
                     "discovery_method": "inline_script"},
                ],
            },
        }]
        extra = [{"url": "https://example.com/static/extra.js",
                  "discovery_method": "katana"}]
        registry = build_resource_registry(pages, extra)

        self.assertIn("https://example.com/static/app.js", registry)
        self.assertEqual(
            len(registry["https://example.com/static/app.js"]
                ["discovery_methods"]),
            1,
        )
        inline_keys = [key for key in registry if key.startswith("inline:")]
        self.assertEqual(len(inline_keys), 1)
        self.assertIn("katana",
                      registry["https://example.com/static/extra.js"]
                      ["discovery_methods"])

        references = extract_js_references(
            'import x from "./chunk.js"; require("./other.js");'
            ' import("https://cdn.example.com/third.js");'
            ' import "react";',
            "https://example.com/static/app.js",
        )
        self.assertIn("https://example.com/static/chunk.js", references)
        self.assertIn("https://example.com/static/other.js", references)
        self.assertIn("https://cdn.example.com/third.js", references)
        self.assertNotIn("react", references)

        self.assertEqual(script_filename("https://x/app.abc12345.js"),
                         "app.abc12345.js")
        self.assertTrue(is_hashed_filename("https://x/app.abc12345.js"))
        self.assertTrue(is_versioned_filename("https://x/app.v1.2.3.js"))

    def test_collect_javascript_deduplicates_requests(self):
        class Result:
            status = 200
            content_type = "application/javascript"
            text = 'fetch("/api/v1/collected")'
            error = None

        class Client:
            budget_exhausted = False

            def __init__(self):
                self.calls = []

            def get(self, url):
                self.calls.append(url)
                return Result()

        scope = WebScope("https://example.com", resolve_hostnames=False)
        client = Client()
        pages = [{
            "url": "https://example.com/",
            "assets": {"scripts": [
                {"url": "https://example.com/app.js"},
                {"url": "https://example.com/app.js"},
            ]},
        }]
        collection = collect_javascript(
            client, scope, pages, max_files=5, max_js_depth=0,
            concurrency=1,
        )

        self.assertEqual(client.calls, ["https://example.com/app.js"])
        self.assertEqual(collection["stats"]["total"], 1)
        self.assertEqual(collection["stats"]["analyzed"], 1)
        self.assertEqual(collection["resources"][0]["content"],
                         Result.text)

    def test_correlation_graph(self):
        page = {
            "url": "https://example.com/", "title": "Home", "status": 200,
            "depth": 0, "frameworks": ["React"],
            "assets": {"scripts": [
                {"url": "https://example.com/app.js"},
            ]},
        }
        resource = {
            "key": "https://example.com/app.js",
            "url": "https://example.com/app.js",
            "filename": "app.js",
            "source_pages": ["https://example.com/"],
        }
        endpoint = {
            "key": "/api/v1/users", "value": "/api/v1/users",
            "path": "/api/v1/users", "methods": ["GET"],
            "kind": "rest", "confidence": "high", "tags": ["api"],
            "occurrences": [{
                "source_file": "https://example.com/app.js",
                "source_url": "https://example.com/",
            }],
        }
        route = {
            "value": "/dashboard", "tags": ["admin"],
            "route_kind": "frontend", "auth_related": False,
            "admin_related": True, "confidence": "high",
            "occurrences": [{
                "source_file": "https://example.com/app.js",
                "source_url": "https://example.com/",
            }],
        }
        finding = {
            "type": "js.secret", "kind": "aws_access_key_id",
            "value": "AKIA****", "confidence": "high",
            "fingerprint": "fp-1",
            "context": {"source_files": ["https://example.com/app.js"]},
        }
        correlation = build_correlation(
            [page], [resource], [endpoint], [route], [finding]
        )

        self.assertEqual(correlation["summary"]["pages"], 1)
        self.assertEqual(correlation["summary"]["scripts"], 1)
        self.assertEqual(correlation["summary"]["endpoints"], 1)
        self.assertEqual(correlation["summary"]["routes"], 1)
        self.assertEqual(correlation["pages"][0]["endpoints"],
                         ["/api/v1/users"])
        self.assertEqual(correlation["scripts"][0]["endpoints"],
                         ["/api/v1/users"])
        self.assertEqual(correlation["endpoints"][0]["scripts"],
                         ["https://example.com/app.js"])
        self.assertIn("example.com", correlation["hosts"])


if __name__ == "__main__":
    unittest.main()
