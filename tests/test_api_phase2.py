"""Phase 2 API discovery: categorized dictionary ordering, paths
file, Swagger-UI follow, and opt-in link harvesting (all mocked)."""

import json
import tempfile
import unittest
from pathlib import Path

from reconx.modules.api import run_api_discovery
from reconx.modules.api.discovery.common_paths import (
    COMMON_RESOURCES,
    DOCUMENTATION_PATHS,
    RESOURCE_CATEGORIES,
    build_candidate_paths,
    load_paths_file,
)
from reconx.modules.api.discovery.documentation import (
    DocumentationDiscovery,
    spec_url_from_html,
)
from reconx.modules.api.discovery.endpoint_discovery import BlackBoxDiscoverer
from reconx.modules.api.discovery.harvest import Harvester
from reconx.modules.api.http_client import HttpResult
from reconx.modules.api.scope import ApiScope


class TestCandidatePaths(unittest.TestCase):
    def test_categories_flatten_to_common_resources(self):
        flattened = tuple(
            r for _c, resources in RESOURCE_CATEGORIES for r in resources
        )
        self.assertEqual(flattened, COMMON_RESOURCES)
        self.assertEqual(len(set(COMMON_RESOURCES)), len(COMMON_RESOURCES))

    def test_legacy_resources_still_present(self):
        for resource in ("users", "me", "health", "settings", "search"):
            self.assertIn(resource, COMMON_RESOURCES)

    def test_root_base_is_resource_major(self):
        candidates = build_candidate_paths("/")
        first_resource = COMMON_RESOURCES[0]
        # First resource tried under every prefix before the second.
        self.assertEqual(
            candidates[:6],
            ["/" + first_resource, "/api/" + first_resource,
             "/api/v1/" + first_resource, "/api/v2/" + first_resource,
             "/v1/" + first_resource, "/v2/" + first_resource],
        )
        self.assertEqual(
            len(candidates), len(COMMON_RESOURCES) * 6
        )

    def test_nonroot_versioned_base_has_no_expansion(self):
        candidates = build_candidate_paths("/api/v1")
        self.assertEqual(len(candidates), len(COMMON_RESOURCES))
        self.assertTrue(all(p.startswith("/api/v1/") for p in candidates))

    def test_nonroot_base_adds_v1_v2_resource_major(self):
        candidates = build_candidate_paths("/api")
        first = COMMON_RESOURCES[0]
        self.assertEqual(
            candidates[:3],
            ["/api/" + first, "/api/v1/" + first, "/api/v2/" + first],
        )

    def test_documentation_paths_include_versioned_variants(self):
        for path in ("/api/v1/swagger.json", "/api/v2/openapi.json",
                     "/v1/openapi.json", "/swagger-ui.html",
                     "/api/v1/openapi.yaml"):
            self.assertIn(path, DOCUMENTATION_PATHS)


class TestLoadPathsFile(unittest.TestCase):
    def test_comments_blanks_urls_and_duplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "paths.txt"
            path.write_text(
                "# comment\n"
                "\n"
                "customroute\n"
                "/admin/users\n"
                "https://evil.test/x\n"
                "customroute\n"
                "has space\n",
                encoding="utf-8",
            )
            resources, stats = load_paths_file(path)
        self.assertEqual(resources, ("customroute", "admin/users"))
        self.assertEqual(stats["accepted"], 2)
        self.assertGreaterEqual(stats["skipped"], 4)

    def test_missing_file_raises_oserror(self):
        with self.assertRaises(OSError):
            load_paths_file("/definitely/not/here.txt")


class _FakeResult:
    def __init__(self, status=404, text="", content_type="text/html"):
        self.status = status
        self.text = text
        self.content_type = content_type
        self.classification = "NOT_FOUND" if status == 404 else "OK"
        self.error = None


class _FakeClient:
    def __init__(self, responses):
        self.responses = responses  # url -> _FakeResult
        self.budget_exhausted = False
        self.requested = []

    def get(self, url, **_kwargs):
        self.requested.append(url)
        return self.responses.get(url, _FakeResult(404))


class TestSwaggerUiFollow(unittest.TestCase):
    def test_extracts_spec_url_from_html_config(self):
        html = '<script>window.ui = SwaggerUI({url: "/openapi.json"})</script>'
        self.assertEqual(
            spec_url_from_html(html, "https://example.com/docs"),
            "https://example.com/openapi.json",
        )
        self.assertIsNone(spec_url_from_html(
            "<html>no config here</html>", "https://example.com/docs"))

    def test_documentation_follow_parses_spec(self):
        spec = {
            "openapi": "3.0.0",
            "info": {"title": "T", "version": "1"},
            "paths": {"/things": {"get": {"responses": {"200": {
                "description": "ok"}}}}},
        }
        client = _FakeClient({
            "https://example.com/docs": _FakeResult(
                200,
                '<html>SwaggerUI({url: "/openapi.json"})</html>'),
            "https://example.com/openapi.json": _FakeResult(
                200, json.dumps(spec), "application/json"),
        })
        builder = lambda path: "https://example.com" + path  # noqa: E731
        result = DocumentationDiscovery(client, builder).discover(
            doc_paths=("/docs",))
        self.assertEqual(len(result["specs"]), 1)
        self.assertEqual(
            result["specs"][0]["endpoints"][0]["path"], "/things")
        follow_attempt = result["attempts"][1]
        self.assertEqual(follow_attempt["result"], "FOUND")
        self.assertEqual(follow_attempt["via"], "https://example.com/docs")


class TestHarvester(unittest.TestCase):
    def test_harvests_html_sitemap_and_js_routes(self):
        base = "https://example.com"
        client = _FakeClient({
            base + "/": _FakeResult(200, (
                '<a href="/api/v1/reports">r</a>'
                '<a href="https://evil.test/off-scope">x</a>'
                '<script src="/static/app.js"></script>'
            )),
            base + "/robots.txt": _FakeResult(
                200, "Sitemap: https://example.com/sitemap.xml\n"),
            base + "/sitemap.xml": _FakeResult(200, (
                "<urlset><url><loc>https://example.com/api/v1/status-page"
                "</loc></url></urlset>")),
            base + "/static/app.js": _FakeResult(
                200, 'fetch("/api/v9/things"); axios.get("/api/v9/items")',
                "application/javascript"),
        })
        scope = ApiScope(base, resolve_hostnames=False)
        result = Harvester(client, scope).harvest()
        candidates = result["candidates"]
        self.assertIn("/api/v1/reports", candidates)
        self.assertIn("/api/v1/status-page", candidates)
        self.assertIn("/api/v9/things", candidates)
        self.assertIn("/api/v9/items", candidates)
        self.assertNotIn("https://evil.test/off-scope", candidates)
        self.assertEqual(result["stats"]["scripts"], 1)


class _ProbeClient:
    budget_exhausted = False

    def request(self, method, url, **_kwargs):
        return HttpResult(method=method, url=url, status=404,
                          final_url=url)

    def head(self, url, **_kwargs):
        status = 200 if url.endswith("/customroute") else 404
        return HttpResult(method="HEAD", url=url, status=status,
                          final_url=url)

    def get(self, url, **_kwargs):
        status = 200 if url.endswith("/customroute") else 404
        body = b'{"ok": true}' if status == 200 else b""
        return HttpResult(
            method="GET", url=url, status=status, body=body,
            headers={"content-type": "application/json"}, final_url=url)


class TestCandidateSources(unittest.TestCase):
    def test_per_candidate_source_labels(self):
        discoverer = BlackBoxDiscoverer(
            _ProbeClient(), lambda p: "https://example.com" + p)
        result = discoverer.discover(
            ["/customroute", "/other"],
            candidate_sources={"/customroute": "paths_file"},
        )
        self.assertEqual(len(result["endpoints"]), 1)
        endpoint = result["endpoints"][0]
        self.assertEqual(endpoint["path"], "/customroute")
        self.assertEqual(endpoint["discovered_from"], ["paths_file"])
        self.assertTrue(
            all(e["source"] == "paths_file" for e in endpoint["evidence"]))


class TestOrchestratorPathsFile(unittest.TestCase):
    def test_paths_file_resource_is_probed_and_labelled(self):
        def transport(method, url, headers, timeout, verify, limit):
            if url.endswith("/customroute") and method in ("HEAD", "GET"):
                return 200, {"content-type": "application/json"}, b'{"ok":1}', False
            return 404, {"content-type": "text/html"}, b"nope", False

        with tempfile.TemporaryDirectory() as tmp:
            paths_file = Path(tmp) / "extra.txt"
            paths_file.write_text("customroute\n", encoding="utf-8")
            report = run_api_discovery(
                "https://example.com",
                transport=transport, sleeper=lambda _s: None,
                delay=0, max_requests=600, output_dir=None,
                common_paths_path=paths_file,
            )
        paths = {e["path"]: e for e in report["endpoints"]}
        self.assertIn("/customroute", paths)
        self.assertEqual(
            paths["/customroute"]["discovered_from"], ["paths_file"])
        self.assertEqual(
            report["documentation"]["common_paths_file"]["accepted"], 1)


class TestOrchestratorHarvest(unittest.TestCase):
    def test_harvested_routes_are_probed_first_and_labelled(self):
        def transport(method, url, headers, timeout, verify, limit):
            if url in ("https://example.com/", "https://example.com"):
                body = (b'<html><a href="/api/v1/reports">r</a>'
                        b'<script src="/static/app.js"></script></html>')
                return 200, {"content-type": "text/html"}, body, False
            if url.endswith("/static/app.js"):
                return (200, {"content-type": "application/javascript"},
                        b'fetch("/api/v9/things");', False)
            if url.endswith(("/api/v9/things", "/api/v1/reports")):
                return (200, {"content-type": "application/json"},
                        b'{"ok":1}', False)
            return 404, {"content-type": "text/html"}, b"nope", False

        # A budget far too small for the whole dictionary still
        # reaches harvested routes because they are probed first.
        report = run_api_discovery(
            "https://example.com",
            transport=transport, sleeper=lambda _s: None,
            delay=0, max_requests=80, output_dir=None,
            harvest_links=True,
        )
        paths = {e["path"]: e for e in report["endpoints"]}
        self.assertIn("/api/v9/things", paths)
        self.assertIn("/api/v1/reports", paths)
        self.assertEqual(
            paths["/api/v9/things"]["discovered_from"], ["harvest"])


if __name__ == "__main__":
    unittest.main()
