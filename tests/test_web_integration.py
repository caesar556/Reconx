"""End-to-end web discovery integration tests.

Every request is served by a real ``ThreadingHTTPServer`` bound to
127.0.0.1. No third-party network traffic is generated, Katana/jsluice
are disabled, and all URLs stay on the local fixture.
"""

import gzip
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlparse

import reconx.__main__ as main_mod
from reconx.modules.web.cli import run_web_cli
from reconx.modules.web.js.secrets import make_tool_finding
from reconx.modules.web.orchestrator import run_web_discovery

AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
GENERIC_SECRET = "Zx8Qm2Lp9Rt4Vw7Y"
CONTACT_EMAIL = "security@example.com"


class QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


class FixtureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, status, body=b"", content_type="text/plain"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        self.server.requests.append(self.path)
        path = urlparse(self.path).path
        base = f"http://127.0.0.1:{self.server.server_port}"
        routes = self.server.routes

        if path in routes:
            content_type, body = routes[path]
            return self._send(200, body, content_type)
        return self._send(404, b"not found", "text/plain")


def make_fixture(port):
    base = f"http://127.0.0.1:{port}"
    robots = "\n".join([
        "User-agent: *",
        "Disallow: /admin",
        "Allow: /admin/public",
        "Crawl-delay: 1",
        f"Sitemap: {base}/sitemap.xml",
        "",
    ])
    sitemap_index = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        f"<sitemap><loc>{base}/sitemaps/pages.xml</loc></sitemap>"
        f"<sitemap><loc>{base}/sitemaps/assets.xml.gz</loc></sitemap>"
        "</sitemapindex>"
    )
    pages_sitemap = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        f"<url><loc>{base}/</loc></url>"
        f"<url><loc>{base}/about</loc></url>"
        f"<url><loc>{base}/about</loc></url>"
        f"<url><loc>{base}/admin/users/7</loc>"
        "<lastmod>2026-01-01</lastmod><priority>0.9</priority></url>"
        "</urlset>"
    )
    assets_sitemap = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        f"<url><loc>{base}/static/sitemap-only.js</loc></url>"
        "</urlset>"
    )
    security_txt = "\n".join([
        f"Contact: mailto:{CONTACT_EMAIL}",
        "Expires: 2030-01-01T00:00:00Z",
        f"Canonical: {base}/.well-known/security.txt",
        f"Policy: {base}/security-policy",
        "Preferred-Languages: en",
        "",
    ])
    home = f"""<!doctype html>
<html><head>
<title>ReconX Integration Home</title>
<script src="/static/app.js"></script>
<script>fetch("/api/v1/inline");</script>
</head><body>
<a href="/about">About</a>
<a href="/dashboard">Dashboard</a>
<a href="/admin/panel">Admin</a>
<a href="https://evil.test/">Out of scope</a>
</body></html>"""
    about = """<!doctype html>
<html><head><title>About</title>
<script src="/static/extra.js"></script>
</head><body><a href="/team">Team</a></body></html>"""
    simple = "<!doctype html><html><head><title>Page</title></head><body></body></html>"
    app_js = "\n".join([
        'fetch("/api/v1/users");',
        'axios.post("/api/v2/orders", {id: 1});',
        "fetch(`/api/v3/items/${itemId}`);",
        'fetch("/api/v1/shared");',
        'router.push("/dashboard");',
        f'const config = {{api_key: "{GENERIC_SECRET}"}};',
        f'const aws = "{AWS_KEY}";',
        "//# sourceMappingURL=app.js.map",
        "",
    ])
    extra_js = "\n".join([
        'fetch("/api/v1/shared");',
        'navigate("/settings");',
        "",
    ])
    sitemap_js = 'fetch("/api/v1/sitemap");\n'

    routes = {
        "/robots.txt": ("text/plain", robots),
        "/sitemap.xml": ("application/xml", sitemap_index),
        "/sitemaps/pages.xml": ("application/xml", pages_sitemap),
        "/sitemaps/assets.xml.gz": (
            "application/gzip", gzip.compress(assets_sitemap.encode("utf-8"))
        ),
        "/.well-known/security.txt": ("text/plain", security_txt),
        "/": ("text/html; charset=utf-8", home),
        "/about": ("text/html; charset=utf-8", about),
        "/dashboard": ("text/html; charset=utf-8", simple),
        "/admin/panel": ("text/html; charset=utf-8", simple),
        "/static/app.js": ("application/javascript", app_js),
        "/static/extra.js": ("application/javascript", extra_js),
        "/static/sitemap-only.js": ("application/javascript", sitemap_js),
    }
    return routes


class WebFixture:
    def __init__(self):
        self.server = QuietServer(("127.0.0.1", 0), FixtureHandler)
        self.server.routes = make_fixture(self.server.server_port)
        self.server.requests = []
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server.server_port}/"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def requested_paths(self):
        return [urlparse(path).path for path in self.server.requests]


class TestWebDiscoveryIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = WebFixture()

    @classmethod
    def tearDownClass(cls):
        cls.fixture.close()

    def run_discovery(self, output_dir, **overrides):
        events = []
        options = {
            "seeds": [self.fixture.url],
            "max_requests": 100,
            "timeout": 5.0,
            "delay": 0.0,
            "depth": 1,
            "max_pages": 10,
            "concurrency": 4,
            "max_js_files": 10,
            "use_katana": False,
            "use_jsluice": False,
            "output_dir": output_dir,
            "report_format": "both",
            "progress_callback": events.append,
        }
        options.update(overrides)
        report = run_web_discovery(self.fixture.url, **options)
        return report, events

    def test_full_pipeline_report_and_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            report, events = self.run_discovery(tmp)

            self.assertEqual(report["overall_status"], "COMPLETED")
            self.assertEqual(report["mode"], "web")
            self.assertLessEqual(report["requests_used"], 100)
            self.assertGreater(report["requests_used"], 0)

            stages = report["stage_statuses"]
            for stage in ("robots", "sitemaps", "security_txt", "crawl",
                          "javascript", "correlation"):
                self.assertEqual(stages[stage], "COMPLETED", stage)

            # robots.txt parsed, with diagnostics preserved.
            self.assertEqual(report["robots"]["summary"]["files"], 1)
            self.assertIn("/admin",
                          report["robots"]["summary"]["disallow_paths"])

            # Sitemap index -> nested urlset + gzip urlset.
            sitemap_summary = report["sitemaps"]["summary"]
            self.assertEqual(sitemap_summary["files"], 3)
            self.assertEqual(sitemap_summary["indexes"], 1)
            self.assertGreaterEqual(sitemap_summary["urls"], 4)
            sitemap_urls = {
                entry.get("url")
                for entry in report["sitemaps"]["analysis"]["entries"]
            }
            self.assertIn(f"{self.fixture.url}admin/users/7", sitemap_urls)
            self.assertIn(
                f"{self.fixture.url}static/sitemap-only.js", sitemap_urls
            )
            self.assertGreaterEqual(
                report["sitemaps"]["analysis"]["duplicates"].__len__(), 1
            )

            # security.txt valid, contact redacted everywhere.
            self.assertEqual(report["security_txt"]["summary"]["valid"], 1)
            self.assertNotIn(CONTACT_EMAIL, json.dumps(report))

            # Crawl pages and scope enforcement.
            crawled = {page["url"] for page in report["crawl"]["pages"]}
            self.assertIn(self.fixture.url, crawled)
            self.assertIn(f"{self.fixture.url}about", crawled)
            self.assertIn(f"{self.fixture.url}dashboard", crawled)
            self.assertNotIn("https://evil.test/", crawled)
            self.assertGreaterEqual(report["summary"]["pages"], 4)

            # JavaScript collection includes page scripts, inline code and
            # the sitemap-only bundle.
            self.assertEqual(report["summary"]["javascript_resources"], 4)
            self.assertEqual(report["summary"]["javascript_analyzed"], 4)
            resources = report["javascript"]["resources"]
            self.assertTrue(resources)
            for resource in resources:
                self.assertNotIn("content", resource)
            methods = {
                method
                for resource in resources
                for method in resource.get("discovery_methods") or []
            }
            self.assertIn("html_script_tag", methods)
            self.assertIn("inline_script", methods)
            self.assertIn("sitemap", methods)

            # Endpoints: methods, dynamic values, scope.
            by_value = {
                endpoint["value"]: endpoint
                for endpoint in report["javascript"]["endpoints"]
            }
            self.assertIn("/api/v1/users", by_value)
            self.assertEqual(by_value["/api/v1/users"]["methods"], ["GET"])
            self.assertIn("/api/v2/orders", by_value)
            self.assertIn("POST", by_value["/api/v2/orders"]["methods"])
            self.assertIn("/api/v1/inline", by_value)
            self.assertIn("/api/v1/sitemap", by_value)
            dynamic = [
                endpoint
                for endpoint in report["javascript"]["endpoints"]
                if endpoint.get("dynamic")
            ]
            self.assertTrue(any(
                "items" in (endpoint.get("value") or "")
                for endpoint in dynamic
            ))
            self.assertTrue(all(not item["resolved"] for item in dynamic))

            # Routes and correlation across bundles.
            routes = {
                route["value"]
                for route in report["javascript"]["routes"]
            }
            self.assertIn("/dashboard", routes)
            self.assertIn("/settings", routes)
            self.assertGreaterEqual(
                report["summary"]["shared_endpoints"], 1
            )
            shared = {
                item["value"]
                for item in report["correlation"]["shared_endpoints"]
            }
            self.assertIn("/api/v1/shared", shared)

            # Secrets are detected but never serialized raw.
            self.assertGreaterEqual(report["summary"]["secrets"], 1)
            rendered = json.dumps(report)
            self.assertNotIn(AWS_KEY, rendered)
            self.assertNotIn(GENERIC_SECRET, rendered)

            # All report files exist and record their own paths.
            json_path = Path(tmp) / "web_report.json"
            md_path = Path(tmp) / "web_report.md"
            katana_path = Path(tmp) / "katana_report.md"
            jsluice_path = Path(tmp) / "jsluice_report.md"
            for path in (json_path, md_path, katana_path, jsluice_path):
                self.assertTrue(path.is_file(), path)
            self.assertEqual(
                report["written_files"],
                [str(json_path), str(md_path),
                 str(katana_path), str(jsluice_path)],
            )
            loaded = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["written_files"], report["written_files"])
            self.assertEqual(loaded["overall_status"], "COMPLETED")
            markdown = md_path.read_text(encoding="utf-8")
            self.assertIn("## Endpoints", markdown)
            self.assertIn("/api/v1/users", markdown)
            self.assertNotIn(AWS_KEY, markdown)
            self.assertNotIn(GENERIC_SECRET, markdown)
            self.assertNotIn(CONTACT_EMAIL, markdown)
            for tool_path in (katana_path, jsluice_path):
                tool_markdown = tool_path.read_text(encoding="utf-8")
                self.assertNotIn(AWS_KEY, tool_markdown)
                self.assertNotIn(GENERIC_SECRET, tool_markdown)
                self.assertNotIn(CONTACT_EMAIL, tool_markdown)
            self.assertIn("# ReconX Katana Report",
                          katana_path.read_text(encoding="utf-8"))
            self.assertIn("# ReconX jsluice Report",
                          jsluice_path.read_text(encoding="utf-8"))

            # Progress events cover every stage and finish cleanly.
            starts = {
                event["stage"]
                for event in events if event.get("event") == "stage_start"
            }
            ends = {
                event["stage"]
                for event in events if event.get("event") == "stage_end"
            }
            for stage in ("robots", "sitemaps", "security_txt", "crawl",
                          "js_collection", "js_analysis", "correlation",
                          "reporting"):
                self.assertIn(stage, starts)
                self.assertIn(stage, ends)
            reporting_end = [
                event for event in events
                if event.get("stage") == "reporting"
                and event.get("event") == "stage_end"
            ]
            self.assertEqual(reporting_end[0]["status"], "COMPLETED")

        # Every fixture request stayed on the local server.
        for path in self.fixture.requested_paths():
            self.assertTrue(path.startswith("/"))

    def test_json_only_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            report, _events = self.run_discovery(tmp, report_format="json")
            self.assertTrue((Path(tmp) / "web_report.json").is_file())
            self.assertFalse((Path(tmp) / "web_report.md").exists())
            self.assertFalse((Path(tmp) / "katana_report.md").exists())
            self.assertFalse((Path(tmp) / "jsluice_report.md").exists())
            self.assertEqual(
                report["written_files"],
                [str(Path(tmp) / "web_report.json")],
            )

    def test_progress_callback_failure_never_aborts(self):
        def broken(_event):
            raise RuntimeError("ui exploded")

        with tempfile.TemporaryDirectory() as tmp:
            report = run_web_discovery(
                self.fixture.url,
                seeds=[self.fixture.url],
                max_requests=100, timeout=5.0, delay=0.0, depth=0,
                max_pages=2, concurrency=2, max_js_files=5,
                use_katana=False, use_jsluice=False, output_dir=tmp,
                report_format="json", progress_callback=broken,
            )
        self.assertIn(report["overall_status"], ("COMPLETED", "PARTIAL"))

    def test_tool_reports_capture_katana_and_jsluice_results(self):
        raw_secret = "jsluice-integration-raw-value"
        katana_url = f"{self.fixture.url}katana-only"
        jsluice_value = "/api/jsluice-only"

        def fake_katana(_scope, _seeds, **_kwargs):
            return {
                "available": True, "partial": False, "timed_out": False,
                "returncode": 0, "error": None, "detail": None,
                "dropped_out_of_scope": 2, "malformed_lines": 0,
                "url_count": 1,
                "urls": [{
                    "url": katana_url + "?token=katana-raw-token",
                    "status": 200, "method": "GET",
                    "content_type": "text/html",
                    "source": self.fixture.url,
                    "technologies": ["React"],
                }],
            }

        def fake_jsluice(_resources, **_kwargs):
            return {
                "available": True, "partial": False, "error": None,
                "detail": None,
                "endpoints": [{
                    "key": jsluice_value, "value": jsluice_value,
                    "path": jsluice_value, "kind": "rest",
                    "methods": ["POST"], "tags": ["api"],
                    "confidence": "high", "dynamic": False,
                    "resolved": True, "in_scope": True,
                    "parameters": [], "occurrences": [{
                        "source_file": f"{self.fixture.url}static/app.js",
                        "source_url": self.fixture.url,
                        "context": "jsluice integration",
                    }],
                }],
                "secret_findings": [make_tool_finding(
                    "generic_credential", raw_secret,
                    severity="high",
                    source_file=f"{self.fixture.url}static/app.js",
                    source_url=self.fixture.url,
                )],
                "stats": {"files": 2, "url_records": 1, "endpoints": 1,
                          "secrets": 1, "malformed": 0, "out_of_scope": 0},
            }

        with tempfile.TemporaryDirectory() as tmp:
            with patch("reconx.modules.web.crawl.katana_available",
                       return_value=True):
                with patch("reconx.modules.web.crawl.run_katana",
                           side_effect=fake_katana):
                    with patch("reconx.modules.web.discovery.js_stage."
                               "run_jsluice", side_effect=fake_jsluice):
                        report, _events = self.run_discovery(
                            tmp, use_katana=True, use_jsluice=True
                        )

            self.assertTrue(report["tools"]["katana"]["available"])
            self.assertEqual(report["tools"]["katana"]["url_count"], 1)
            self.assertTrue(report["tools"]["jsluice"]["available"])
            self.assertEqual(
                report["tools"]["jsluice"]["endpoints"][0]["value"],
                jsluice_value,
            )

            katana_md = (Path(tmp) / "katana_report.md").read_text()
            jsluice_md = (Path(tmp) / "jsluice_report.md").read_text()
            self.assertIn(katana_url, katana_md)
            self.assertIn(jsluice_value, jsluice_md)
            self.assertIn("generic_credential", jsluice_md)
            for raw in (raw_secret, "katana-raw-token"):
                self.assertNotIn(raw, json.dumps(report))
                self.assertNotIn(raw, katana_md)
                self.assertNotIn(raw, jsluice_md)


class TestWebCli(unittest.TestCase):
    def test_cli_passes_options_and_returns_success(self):
        captured = {}

        def fake_run(target, **kwargs):
            captured["target"] = target
            captured.update(kwargs)
            callback = kwargs.get("progress_callback")
            if callback:
                callback({"event": "stage_start", "stage": "robots",
                          "total": 1})
                callback({"event": "progress", "stage": "robots",
                          "completed": 1, "total": 1,
                          "detail": "http://127.0.0.1:9/robots.txt",
                          "result": "NOT_FOUND"})
                callback({"event": "stage_end", "stage": "robots",
                          "status": "COMPLETED"})
            return {
                "overall_status": "COMPLETED",
                "summary": {
                    "pages": 1, "pages_failed": 0,
                    "javascript_resources": 1, "javascript_analyzed": 1,
                    "endpoints": 2, "endpoints_high_confidence": 1,
                    "endpoints_dynamic": 1, "routes": 1,
                    "secrets": 0, "public_identifiers": 0,
                    "indicators": 1, "sitemap_urls": 0,
                    "security_txt_valid": 0, "security_txt_expired": 0,
                    "shared_endpoints": 0,
                },
                "requests_used": 3,
                "written_files": [f"{tmp}/web_report.json"],
                "errors": [],
            }

        with tempfile.TemporaryDirectory() as tmp:
            with patch("reconx.modules.web.cli.run_web_discovery",
                       side_effect=fake_run):
                with patch("reconx.modules.web.cli.katana_available",
                           return_value=False):
                    with patch("reconx.modules.web.cli.jsluice_available",
                               return_value=False):
                        code = run_web_cli([
                            "http://127.0.0.1:9/",
                            "--no-katana", "--no-jsluice",
                            "--max-requests", "7",
                            "--depth", "1",
                            "--output", tmp,
                            "--format", "json",
                        ])

        self.assertEqual(code, 0)
        self.assertEqual(captured["target"], "http://127.0.0.1:9/")
        self.assertEqual(captured["max_requests"], 7)
        self.assertEqual(captured["depth"], 1)
        self.assertFalse(captured["use_katana"])
        self.assertFalse(captured["use_jsluice"])
        self.assertEqual(captured["output_dir"], Path(tmp))
        self.assertEqual(captured["report_format"], "json")

    def test_cli_returns_nonzero_for_failed_scan(self):
        def fake_run(target, **kwargs):
            return {
                "overall_status": "FAILED",
                "summary": {}, "requests_used": 1,
                "written_files": [], "errors": [],
            }

        with tempfile.TemporaryDirectory() as tmp:
            with patch("reconx.modules.web.cli.run_web_discovery",
                       side_effect=fake_run):
                with patch("reconx.modules.web.cli.katana_available",
                           return_value=False):
                    with patch("reconx.modules.web.cli.jsluice_available",
                               return_value=False):
                        code = run_web_cli([
                            "http://127.0.0.1:9/", "--output", tmp,
                            "--no-katana", "--no-jsluice",
                        ])
        self.assertEqual(code, 1)


def fake_subdomain_enum(domain, status_callback=None, output_dir=None,
                        execution_tracker=None):
    output_dir = Path(output_dir)
    (output_dir / "subfinder.txt").write_text("a.example.com\n")
    if execution_tracker is not None:
        execution_tracker.complete("subdomain_enum")
    return {"a.example.com"}


def fake_dns_analysis(domain, subdomains, output_dir=None,
                      status_callback=None, skip_subzy=False,
                      skip_active_takeover=False,
                      execution_tracker=None):
    if execution_tracker is not None:
        execution_tracker.complete("dns_analysis")
        execution_tracker.skip("subzy", error="NO_TARGETS")
    summary = {
        "domain": domain, "total_subdomains": 1,
        "dns_resolved": 1, "dns_unresolved": 0,
        "resolution_rate": 100.0,
        "failure_reasons": {
            "NXDOMAIN": 0, "TIMEOUT": 0, "SERVFAIL": 0,
            "NO_ANSWER": 0, "REFUSED": 0, "OTHER": 0,
        },
        "cname_records": 0, "dangling_candidates": 0,
        "subzy_status": "SKIPPED", "subzy_findings": 0,
        "takeover_candidates": 0, "confirmed_takeovers": 0,
        "active_takeover_status": "SKIPPED", "wildcard_dns": False,
        "apex_records_status": "COMPLETED",
    }
    return {
        "dns_records": [{
            "subdomain": "a.example.com", "A": ["192.0.2.1"],
            "AAAA": [], "CNAME": [], "status": "DNS_RESOLVED",
            "errors": [], "failure_reason": None,
        }],
        "summary": summary,
        "apex_records": {"NS": ["ns.example.com"], "errors": []},
    }


def fake_httpx(subdomains, progress_callback=None, output_dir=None,
               domain=None, execution_tracker=None):
    if progress_callback is not None:
        progress_callback(len(subdomains), len(subdomains), 2)
    output_dir = Path(output_dir)
    records = [
        {"url": "https://a.example.com", "host": "a.example.com",
         "scheme": "https", "status_code": 200, "title": "Home",
         "webserver": "nginx", "tech": ["nginx"]},
        {"url": "http://b.example.com", "host": "b.example.com",
         "scheme": "http", "status_code": 404, "title": "Not Found",
         "webserver": "nginx", "tech": ["nginx"]},
    ]
    (output_dir / "httpx.json").write_text(json.dumps(records))
    (output_dir / "cert_sans.txt").write_text("")
    (output_dir / "cert_sans.json").write_text("[]")
    if execution_tracker is not None:
        execution_tracker.complete("http_probe")
    return ["https://a.example.com [200]", "http://b.example.com [404]"]


class TestDomainModeWebPhase(unittest.TestCase):
    def test_domain_mode_passes_clean_seeds_and_records_summary(self):
        captured = {}

        def fake_web(target, **kwargs):
            captured["target"] = target
            captured.update(kwargs)
            tracker = kwargs.get("execution_tracker")
            if tracker is not None:
                tracker.start("web_discovery")
                tracker.complete("web_discovery")
            return {
                "overall_status": "COMPLETED",
                "summary": {
                    "pages": 2, "javascript_resources": 1,
                    "endpoints": 3, "endpoints_high_confidence": 2,
                    "endpoints_dynamic": 1, "routes": 1, "secrets": 0,
                    "public_identifiers": 0, "sitemap_urls": 4,
                    "security_txt_valid": 0, "shared_endpoints": 1,
                },
                "requests_used": 9,
            }

        with tempfile.TemporaryDirectory() as tmp:
            argv = [
                "reconx", "-d", "example.com", "-o", tmp, "--web",
                "--web-no-katana", "--web-no-jsluice",
                "--web-max-requests", "11", "--web-depth", "1",
                "--web-max-pages", "5", "--web-max-js-files", "3",
                "--web-timeout", "3.5", "--web-delay", "0.1",
                "--web-concurrency", "2", "--web-max-sitemaps", "4",
            ]
            with patch.object(sys, "argv", argv):
                with patch.object(main_mod, "run_subdomain_enum",
                                  fake_subdomain_enum):
                    with patch.object(main_mod, "run_dns_analysis",
                                      fake_dns_analysis):
                        with patch.object(main_mod, "run_httpx", fake_httpx):
                            with patch(
                                "reconx.modules.web.orchestrator."
                                "run_web_discovery",
                                side_effect=fake_web,
                            ):
                                main_mod.main()

            summary_path = Path(tmp) / "example.com" / "run_summary.json"
            summary = json.loads(summary_path.read_text())

        self.assertEqual(captured["target"], "example.com")
        self.assertEqual(
            captured["seeds"],
            ["https://a.example.com", "http://b.example.com"],
        )
        self.assertEqual(captured["max_requests"], 11)
        self.assertEqual(captured["depth"], 1)
        self.assertEqual(captured["max_pages"], 5)
        self.assertEqual(captured["max_js_files"], 3)
        self.assertEqual(captured["timeout"], 3.5)
        self.assertEqual(captured["delay"], 0.1)
        self.assertEqual(captured["concurrency"], 2)
        self.assertEqual(captured["max_sitemaps"], 4)
        self.assertFalse(captured["use_katana"])
        self.assertFalse(captured["use_jsluice"])
        self.assertEqual(
            captured["output_dir"], Path(tmp) / "example.com" / "web"
        )

        web = summary["web"]
        self.assertEqual(web["status"], "COMPLETED")
        self.assertEqual(web["pages"], 2)
        self.assertEqual(web["endpoints"], 3)
        self.assertEqual(web["requests_used"], 9)
        self.assertEqual(
            web["output_dir"], str(Path(tmp) / "example.com" / "web")
        )

    def test_domain_mode_without_web_keeps_summary_null(self):
        with tempfile.TemporaryDirectory() as tmp:
            argv = ["reconx", "-d", "example.com", "-o", tmp]
            with patch.object(sys, "argv", argv):
                with patch.object(main_mod, "run_subdomain_enum",
                                  fake_subdomain_enum):
                    with patch.object(main_mod, "run_dns_analysis",
                                      fake_dns_analysis):
                        with patch.object(main_mod, "run_httpx", fake_httpx):
                            main_mod.main()
            summary = json.loads(
                (Path(tmp) / "example.com" / "run_summary.json").read_text()
            )
        self.assertIsNone(summary["web"])


if __name__ == "__main__":
    unittest.main()
