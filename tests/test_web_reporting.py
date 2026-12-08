"""Web report assembly, sanitization, serialization and Markdown tests."""

import json
import tempfile
import unittest
from pathlib import Path

from reconx.modules.web.markdown_report import (
    render_jsluice_report,
    render_katana_report,
    render_markdown,
)
from reconx.modules.web.reporting import (
    build_web_report,
    sanitize_endpoint,
    sanitize_finding,
    summarize_report,
    write_web_reports,
)

AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
GENERIC_SECRET = "Zx8Qm2Lp9Rt4Vw7Y"


def sample_kwargs(**overrides):
    values = {
        "target": {
            "input": "example.com",
            "base_url": "https://example.com/",
            "base_domain": "example.com",
            "origins": ["https://example.com"],
            "seeds": ["https://example.com/"],
        },
        "scope_info": {
            "base_domain": "example.com",
            "allow_subdomains": True,
            "origins": ["https://example.com"],
        },
        "status": "COMPLETED",
        "started_at": "2026-01-01T00:00:00+00:00",
        "finished_at": "2026-01-01T00:00:05+00:00",
        "duration_seconds": 5.0,
        "requests_used": 12,
        "budget": {
            "max_requests": 300, "timeout": 10.0, "delay": 0.5,
            "depth": 2, "max_pages": 100, "max_js_files": 80,
            "max_sitemaps": 30, "concurrency": 5, "verify_tls": True,
        },
        "summary": {
            "pages": 3, "pages_failed": 0, "javascript_resources": 2,
            "javascript_analyzed": 2, "endpoints": 4,
            "endpoints_high_confidence": 2, "endpoints_dynamic": 1,
            "routes": 2, "secrets": 1, "public_identifiers": 1,
            "indicators": 2, "findings": 5, "findings_truncated": 0,
            "findings_by_confidence": {"high": 2, "medium": 2, "low": 1},
            "sitemap_urls": 7, "sitemap_files": 2,
            "security_txt_files": 1, "security_txt_valid": 1,
            "security_txt_expired": 0, "robots_files": 1,
            "shared_endpoints": 1, "hosts": 1, "katana_used": False,
            "jsluice_available": False, "requests_used": 12,
        },
        "robots": {"results": [], "attempts": [], "failures": [],
                   "summary": {}, "skipped_budget": 0},
        "sitemaps": {"files": [], "attempts": [], "failures": [],
                     "summary": {}, "analysis": {"entries": []}},
        "security_txt": {"files": [], "attempts": [], "failures": [],
                         "summary": {}, "stop_reason": None},
        "crawl": {"engines": ["native"], "pages": [], "failures": [],
                  "skipped": [], "partial": False, "discovered_urls": 0},
        "javascript": {
            "stats": {"total": 2, "analyzed": 2, "failed": 0},
            "resources": [],
            "endpoints": [
                {
                    "key": "https://example.com/api/users?token=supersecret",
                    "value": "https://example.com/api/users?token=supersecret",
                    "path": "/api/users", "kind": "rest",
                    "methods": ["GET"], "tags": ["api"],
                    "confidence": "high", "dynamic": False,
                    "resolved": True, "in_scope": True,
                    "context": f"api_key = '{GENERIC_SECRET}'",
                    "occurrences": [{
                        "source_file": "https://example.com/app.js",
                        "source_url": "https://example.com/",
                        "context": f"const key = '{AWS_KEY}'",
                    }],
                },
                {
                    "key": "/api/orders/{id}", "value": "/api/orders/{id}",
                    "path": "/api/orders/{id}", "kind": "rest",
                    "methods": ["POST"], "tags": ["api"],
                    "confidence": "medium", "dynamic": True,
                    "resolved": False, "in_scope": None,
                    "occurrences": [],
                },
            ],
            "routes": [
                {"value": "/dashboard", "route_kind": "frontend",
                 "confidence": "high", "tags": ["admin"],
                 "auth_related": False, "admin_related": True,
                 "occurrences": []},
            ],
            "secrets": [{
                "type": "js.secret", "kind": "aws_access_key_id",
                "value": "AKIA****************",
                "confidence": "high", "category": "credential",
                "context": {"source_files": ["https://example.com/app.js"]},
            }],
            "public_identifiers": [],
            "indicators": [],
        },
        "correlation": {
            "summary": {"pages": 1, "scripts": 1, "endpoints": 4,
                        "routes": 2, "shared_endpoints": 1,
                        "shared_routes": 0, "shared_indicators": 0,
                        "pages_with_scripts": 1},
            "pages": [], "scripts": [], "endpoints": [],
            "shared_endpoints": [], "hosts": ["example.com"],
        },
        "findings": [
            {
                "type": "js.secret", "kind": "generic_credential",
                "value": AWS_KEY,
                "confidence": "high", "category": "credential",
                "context": {
                    "snippet": f"api_key = '{GENERIC_SECRET}'",
                    "source_files": ["https://example.com/app.js"],
                    "url": "https://example.com/cb?key=supersecret",
                },
                "tags": ["javascript", "secret"],
            },
            {
                "type": "js.endpoint", "value": "/api/users",
                "confidence": "medium",
                "context": {"snippet": f"token = '{GENERIC_SECRET}'"},
                "tags": ["api"],
            },
        ],
        "modules": {"web_discovery": {"status": "COMPLETED"}},
        "errors": [{"stage": "web_crawl", "error": "TIMEOUT",
                    "detail": "https://example.com/slow"}],
    }
    values.update(overrides)
    return values


class TestSanitization(unittest.TestCase):
    def test_sanitize_endpoint_redacts_query_and_context(self):
        endpoint = {
            "key": "https://example.com/api?token=abc123",
            "value": "https://example.com/api?token=abc123&page=2",
            "url": "https://example.com/api?api_key=zzz&page=3",
            "context": f"fetch with {AWS_KEY}",
            "occurrences": [{
                "source_file": "app.js",
                "context": f"const secret = '{GENERIC_SECRET}'",
            }],
        }
        cleaned = sanitize_endpoint(endpoint)

        self.assertIn("token=REDACTED", cleaned["key"])
        self.assertNotIn("abc123", cleaned["key"])
        self.assertIn("token=REDACTED", cleaned["value"])
        self.assertNotIn("abc123", cleaned["value"])
        self.assertIn("page=2", cleaned["value"])
        self.assertIn("api_key=REDACTED", cleaned["url"])
        self.assertNotIn("zzz", cleaned["url"])
        self.assertNotIn(AWS_KEY, cleaned["context"])
        self.assertNotIn(GENERIC_SECRET,
                         cleaned["occurrences"][0]["context"])
        # the original dict must not be mutated
        self.assertIn(AWS_KEY, endpoint["context"])

    def test_sanitize_finding_redacts_value_and_context(self):
        finding = {
            "type": "js.secret",
            "value": AWS_KEY,
            "context": {
                "snippet": f"key={AWS_KEY}",
                "url": "https://example.com/x?password=hunter2",
                "source_files": [
                    "https://example.com/app.js?token=abc",
                    "plain-file.js",
                ],
                "count": 3,
            },
        }
        cleaned = sanitize_finding(finding)

        self.assertNotIn(AWS_KEY, cleaned["value"])
        self.assertNotIn(AWS_KEY, cleaned["context"]["snippet"])
        self.assertNotIn("hunter2", cleaned["context"]["url"])
        self.assertIn("password=REDACTED", cleaned["context"]["url"])
        self.assertNotIn("abc", cleaned["context"]["source_files"][0])
        self.assertEqual(cleaned["context"]["source_files"][1],
                         "plain-file.js")
        self.assertEqual(cleaned["context"]["count"], 3)


class TestBuildWebReport(unittest.TestCase):
    def test_report_shape_and_sanitization(self):
        kwargs = sample_kwargs()
        kwargs["correlation"] = {
            "pages": [{
                "url": "https://example.com/page?token=correlation-secret",
                "scripts": [
                    "https://example.com/app.js"
                    "?token=correlation-script-secret",
                ],
            }],
            "scripts": [{
                "key": "https://example.com/app.js"
                       "?token=correlation-script-secret",
                "source_pages": [
                    "https://example.com/page?token=correlation-secret",
                ],
            }],
        }
        report = build_web_report(**kwargs)

        self.assertEqual(report["mode"], "web")
        self.assertEqual(report["overall_status"], "COMPLETED")
        self.assertEqual(report["target"]["base_domain"], "example.com")
        self.assertEqual(report["written_files"], [])
        self.assertTrue(report["notes"])
        self.assertEqual(report["errors"][0]["error"], "TIMEOUT")
        self.assertEqual(report["modules"]["web_discovery"]["status"],
                         "COMPLETED")

        rendered = json.dumps(report)
        for raw in (AWS_KEY, GENERIC_SECRET, "supersecret", "hunter2",
                    "correlation-secret", "correlation-script-secret"):
            self.assertNotIn(raw, rendered)

        endpoint = report["javascript"]["endpoints"][0]
        self.assertEqual(len(report["javascript"]["endpoints"]), 2)
        self.assertEqual(endpoint["methods"], ["GET"])
        self.assertTrue(endpoint["value"].endswith("token=REDACTED"))
        correlation_url = report["correlation"]["pages"][0]["url"]
        self.assertTrue(correlation_url.endswith("token=REDACTED"))
        self.assertTrue(
            report["correlation"]["scripts"][0]["key"]
            .endswith("token=REDACTED")
        )
        # routes are copied through untouched
        self.assertEqual(report["javascript"]["routes"][0]["value"],
                         "/dashboard")
        # summary is copied by reference, not rebuilt
        self.assertEqual(report["summary"]["endpoints"], 4)
        self.assertEqual(report["findings"][0]["kind"], "generic_credential")

    def test_report_keeps_top_level_sections(self):
        kwargs = sample_kwargs()
        robots = {"results": [{"source_url": "https://example.com/robots.txt"}],
                  "attempts": [], "failures": [], "summary": {},
                  "skipped_budget": 0}
        kwargs["robots"] = robots
        report = build_web_report(**kwargs)
        self.assertEqual(report["robots"], robots)
        # Sanitization returns a new payload, so the caller's dict is
        # never mutated by report assembly.
        self.assertIsNot(report["robots"], robots)

    def test_summarize_report(self):
        report = build_web_report(**sample_kwargs())
        summary = summarize_report(report)
        self.assertEqual(summary["endpoints"], 4)
        summary["endpoints"] = 99
        self.assertEqual(report["summary"]["endpoints"], 4)
        self.assertEqual(summarize_report({}), {})


class TestWriteReports(unittest.TestCase):
    def test_writes_both_formats_to_directory(self):
        report = build_web_report(**sample_kwargs())
        with tempfile.TemporaryDirectory() as tmp:
            written = write_web_reports(Path(tmp), report, "both")

            json_path = Path(tmp) / "web_report.json"
            md_path = Path(tmp) / "web_report.md"
            katana_path = Path(tmp) / "katana_report.md"
            jsluice_path = Path(tmp) / "jsluice_report.md"
            for path in (json_path, md_path, katana_path, jsluice_path):
                self.assertTrue(path.is_file(), path)
            self.assertEqual(
                written,
                [str(json_path), str(md_path),
                 str(katana_path), str(jsluice_path)],
            )
            self.assertEqual(report["written_files"], written)

            loaded = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["mode"], "web")
            self.assertEqual(loaded["written_files"], written)
            markdown = md_path.read_text(encoding="utf-8")
            self.assertIn("# ReconX Web Asset Discovery Report", markdown)
            self.assertIn("## Summary", markdown)
            self.assertIn("## Generated files", markdown)
            self.assertNotIn(GENERIC_SECRET, markdown)

            katana_report = katana_path.read_text(encoding="utf-8")
            self.assertIn("# ReconX Katana Report", katana_report)
            self.assertIn("not used", katana_report)
            jsluice_report = jsluice_path.read_text(encoding="utf-8")
            self.assertIn("# ReconX jsluice Report", jsluice_report)
            self.assertIn("not used", jsluice_report)

    def test_single_format_and_suffix_paths(self):
        report = build_web_report(**sample_kwargs())
        with tempfile.TemporaryDirectory() as tmp:
            json_target = Path(tmp) / "custom.json"
            written = write_web_reports(json_target, report, "json")
            self.assertEqual(written, [str(json_target)])
            self.assertTrue(json_target.is_file())
            self.assertFalse((Path(tmp) / "custom.md").exists())
            self.assertFalse((Path(tmp) / "katana_report.md").exists())
            self.assertFalse((Path(tmp) / "jsluice_report.md").exists())

            md_target = Path(tmp) / "other.md"
            written = write_web_reports(md_target, report, "markdown")
            self.assertEqual(
                written,
                [str(md_target), str(Path(tmp) / "other-katana.md"),
                 str(Path(tmp) / "other-jsluice.md")],
            )
            self.assertTrue(md_target.is_file())
            self.assertTrue((Path(tmp) / "other-katana.md").is_file())
            self.assertTrue((Path(tmp) / "other-jsluice.md").is_file())
            self.assertFalse((Path(tmp) / "other.json").exists())

    def test_invalid_format_is_rejected(self):
        report = build_web_report(**sample_kwargs())
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                write_web_reports(Path(tmp), report, "yaml")


class TestMarkdownRendering(unittest.TestCase):
    def test_renders_sections_and_redacted_values(self):
        report = build_web_report(**sample_kwargs())
        markdown = render_markdown(report)

        self.assertIn("# ReconX Web Asset Discovery Report", markdown)
        for title in (
            "Summary", "robots.txt", "Sitemaps", "security.txt", "Crawl",
            "JavaScript", "Correlation", "Modules", "Errors and limitations",
            "Notes",
        ):
            self.assertIn(f"## {title}", markdown)

        self.assertIn("Endpoints: **4**", markdown)
        self.assertIn("| Endpoint | Methods |", markdown)
        self.assertIn("/api/orders/{id}", markdown)
        self.assertIn("token=REDACTED", markdown)
        self.assertIn("aws_access_key_id", markdown)
        self.assertIn("TIMEOUT", markdown)
        self.assertIn("Findings are evidence", markdown)

        for raw in (AWS_KEY, GENERIC_SECRET, "supersecret", "hunter2"):
            self.assertNotIn(raw, markdown)

    def test_tool_reports_render_tool_results(self):
        katana = {
            "available": True, "partial": False, "timed_out": False,
            "returncode": 0, "error": None, "detail": None,
            "dropped_out_of_scope": 2, "malformed_lines": 1,
            "url_count": 2,
            "urls": [
                {"url": "https://example.com/app?token=katana-query-secret",
                 "status": 200, "method": "GET",
                 "content_type": "text/html",
                 "source": "https://example.com/",
                 "technologies": ["React"]},
                {"url": "https://example.com/api",
                 "status": 401, "method": "GET",
                 "content_type": "application/json",
                 "source": None, "technologies": []},
            ],
        }
        jsluice = {
            "available": True, "partial": False, "error": None,
            "detail": None,
            "stats": {"files": 2, "url_records": 3, "endpoints": 1,
                      "secrets": 1, "malformed": 0, "out_of_scope": 1},
            "endpoints": [{
                "key": "/api/jsluice",
                "value": "/api/jsluice",
                "path": "/api/jsluice",
                "kind": "rest",
                "methods": ["POST"],
                "tags": ["api"],
                "confidence": "high",
                "dynamic": False,
                "occurrences": [{
                    "source_file":
                        "https://example.com/app.js?token=js-query-secret",
                    "source_url": "https://example.com/",
                    "context": f"const key = '{AWS_KEY}'",
                }],
            }],
            "secret_findings": [{
                "type": "js.secret",
                "kind": "generic_credential",
                "value": "**** [redacted 16 chars]",
                "confidence": "high",
                "category": "credential",
                "context": {
                    "source_files": ["https://example.com/app.js"],
                },
                "tags": ["jsluice"],
            }],
        }
        report = build_web_report(
            **sample_kwargs(katana=katana, jsluice=jsluice)
        )
        katana_md = render_katana_report(report)
        jsluice_md = render_jsluice_report(report)

        self.assertIn("# ReconX Katana Report", katana_md)
        self.assertIn("URLs discovered: **2**", katana_md)
        self.assertIn("Out-of-scope URLs dropped: 2", katana_md)
        self.assertIn("https://example.com/api", katana_md)
        self.assertIn("React", katana_md)
        self.assertIn("token=REDACTED", katana_md)
        self.assertNotIn("katana-query-secret", katana_md)

        self.assertIn("# ReconX jsluice Report", jsluice_md)
        self.assertIn("/api/jsluice", jsluice_md)
        self.assertIn("POST", jsluice_md)
        self.assertIn("generic_credential", jsluice_md)
        self.assertIn("token=REDACTED", jsluice_md)
        for raw in ("js-query-secret", AWS_KEY):
            self.assertNotIn(raw, jsluice_md)
            self.assertNotIn(raw, json.dumps(report))

    def test_renders_empty_report_without_crashing(self):
        markdown = render_markdown({})
        self.assertIn("**Status:** ****", markdown)
        self.assertIn("_None._", markdown)
        self.assertIn("_No errors recorded._", markdown)

    def test_markdown_escapes_table_pipes(self):
        report = build_web_report(**sample_kwargs())
        report["javascript"]["endpoints"][1]["value"] = "/a|b`c"
        markdown = render_markdown(report)
        self.assertIn("/a\\|b'c", markdown)


if __name__ == "__main__":
    unittest.main()
