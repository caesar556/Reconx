"""Readable-output guarantees: grouped DNS report, complete web report.

Covers the consolidated dns.json/dns.md layout (no per-topic JSON
files, unresolved hosts grouped by failure reason, legacy files
cleaned on rerun) and the removal of every report-layer cap in web
reporting (Markdown row slices and JSON record caps).
"""

import tempfile
import unittest
from pathlib import Path

from reconx.modules.dns_analysis import (
    _clear_previous_dns_artifacts,
    build_dns_report,
    render_dns_markdown,
)
from reconx.modules.web.discovery.report_payloads import (
    build_crawl_section,
    collect_findings,
)
from reconx.modules.web.markdown_report import render_markdown
from reconx.modules.web.reporting import sanitize_jsluice, sanitize_katana


def _dns_report():
    records = [
        {"subdomain": "b.example.com", "A": ["192.0.2.2"], "AAAA": [],
         "CNAME": [], "status": "DNS_RESOLVED", "errors": [],
         "failure_reason": None, "resolver_errors": {}},
        {"subdomain": "a.example.com", "A": [], "AAAA": [],
         "CNAME": ["gone.example.net"], "status": "CNAME_FOUND",
         "errors": [], "failure_reason": None, "resolver_errors": {}},
        {"subdomain": "nx2.example.com", "A": [], "AAAA": [], "CNAME": [],
         "status": "DNS_UNRESOLVED", "errors": ["NXDOMAIN"],
         "failure_reason": "NXDOMAIN", "resolver_errors": {}},
        {"subdomain": "nx1.example.com", "A": [], "AAAA": [], "CNAME": [],
         "status": "DNS_UNRESOLVED", "errors": ["NXDOMAIN"],
         "failure_reason": "NXDOMAIN", "resolver_errors": {}},
        {"subdomain": "slow.example.com", "A": [], "AAAA": [], "CNAME": [],
         "status": "DNS_UNRESOLVED", "errors": ["Timeout"],
         "failure_reason": "TIMEOUT", "resolver_errors": {}},
    ]
    cname = [{
        "subdomain": "a.example.com", "cname_target": "gone.example.net",
        "target_status": "DNS_UNRESOLVED", "target_failure_reason": "NXDOMAIN",
        "target_A": [], "target_AAAA": [], "target_CNAME": [],
        "potential_dangling": True,
    }]
    candidates = [{
        "subdomain": "a.example.com", "cname_target": "gone.example.net",
        "sources": ["cname_analysis"], "status": "POTENTIAL_TAKEOVER",
        "evidence": [cname[0]], "active_takeover": False,
        "active_takeover_check": {"result": "NOT_CONFIRMED"},
    }]
    summary = {
        "domain": "example.com", "total_subdomains": 5, "dns_resolved": 2,
        "dns_unresolved": 3, "resolution_rate": 40.0,
        "failure_reasons": {"NXDOMAIN": 2, "TIMEOUT": 1},
        "cname_records": 1, "dangling_candidates": 1,
        "takeover_candidates": 1, "confirmed_takeovers": 0,
        "wildcard_dns": False,
    }
    return build_dns_report(
        "example.com", records,
        {"domain": "example.com", "NS": ["ns1.example.com"],
         "MX": [], "TXT": [], "SOA": [], "CAA": [], "errors": []},
        cname, cname, candidates, summary,
        {"status": "COMPLETED", "error": None, "results": []},
    )


class TestDnsReport(unittest.TestCase):
    def test_report_groups_resolved_and_unresolved(self):
        report = _dns_report()
        self.assertEqual(
            [r["subdomain"] for r in report["resolved"]],
            ["a.example.com", "b.example.com"],
        )
        self.assertEqual(
            [r["subdomain"] for r in report["unresolved"]],
            ["nx1.example.com", "nx2.example.com", "slow.example.com"],
        )
        # Fields from the former per-host file survive the grouping.
        self.assertEqual(
            report["unresolved"][0]["failure_reason"], "NXDOMAIN"
        )
        self.assertEqual(report["dangling"], report["cname"])

    def test_markdown_groups_unresolved_by_reason(self):
        markdown = render_dns_markdown(_dns_report())
        self.assertIn("## Resolved hosts (2)", markdown)
        self.assertIn("b.example.com", markdown)
        self.assertIn("192.0.2.2", markdown)
        self.assertIn("### NXDOMAIN (2)", markdown)
        self.assertIn("### TIMEOUT (1)", markdown)
        # NXDOMAIN group comes before TIMEOUT and lists both hosts.
        self.assertLess(
            markdown.index("### NXDOMAIN"), markdown.index("### TIMEOUT")
        )
        self.assertIn("`nx1.example.com`", markdown)
        self.assertIn("`slow.example.com`", markdown)
        self.assertIn("## Dangling candidates (1)", markdown)
        self.assertIn("gone.example.net", markdown)
        self.assertIn("POTENTIAL_TAKEOVER", markdown)

    def test_rerun_clears_legacy_and_current_dns_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            for name in (
                "dns.json", "dns.md", "subzy_raw.txt",
                "dns_records.json", "dns_summary.json",
                "takeover_candidates.json", "subzy_targets.txt",
                "unrelated.txt",
            ):
                (out / name).write_text("stale", encoding="utf-8")
            _clear_previous_dns_artifacts(out)
            for name in (
                "dns.json", "dns.md", "subzy_raw.txt",
                "dns_records.json", "dns_summary.json",
                "takeover_candidates.json", "subzy_targets.txt",
            ):
                self.assertFalse((out / name).exists(), name)
            self.assertTrue((out / "unrelated.txt").exists())


class TestWebReportCompleteness(unittest.TestCase):
    def test_markdown_renders_every_row(self):
        def endpoint(i):
            return {
                "value": f"/api/ep{i}", "methods": ["GET"],
                "confidence": "high", "category": "api", "kind": "fetch",
                "tags": [], "dynamic": False,
            }

        report = {
            "target": {}, "summary": {}, "overall_status": "COMPLETED",
            "robots": {"summary": {}},
            "sitemaps": {"summary": {}, "analysis": {}},
            "security_txt": {"summary": {}, "files": []},
            "crawl": {"pages": [
                {"url": f"https://example.com/p{i}", "status": 200,
                 "depth": 1, "scripts": 0, "frameworks": []}
                for i in range(45)
            ]},
            "javascript": {
                "stats": {},
                "endpoints": [endpoint(i) for i in range(70)],
                "routes": [
                    {"value": f"/route{i}", "route_kind": "page",
                     "confidence": "high", "tags": [],
                     "auth_related": False}
                    for i in range(65)
                ],
                "secrets": [
                    {"kind": "k", "type": "t", "confidence": "high",
                     "value": f"secret-{i}", "context": {}}
                    for i in range(45)
                ],
                "indicators": [], "public_identifiers": [], "domains": {},
            },
            "correlation": {"summary": {}, "shared_endpoints": []},
            "modules": {},
            "errors": [
                {"stage": "s", "error": f"error-{i}", "detail": ""}
                for i in range(85)
            ],
            "tools": {"katana": {}, "jsluice": {}},
            "notes": [], "written_files": [],
        }
        markdown = render_markdown(report)
        for expected in (
            "/api/ep69", "/route64", "secret-44",
            "https://example.com/p44", "error-84",
        ):
            self.assertIn(expected, markdown)
        self.assertNotIn("omitted", markdown)
        self.assertIn("## Katana", markdown)
        self.assertIn("## jsluice", markdown)

    def test_tool_sanitizers_keep_every_record(self):
        katana = sanitize_katana({
            "available": True,
            "urls": [
                {"url": f"https://example.com/u{i}"} for i in range(501)
            ],
            "url_count": 501,
        })
        self.assertEqual(len(katana["urls"]), 501)
        self.assertEqual(katana["urls_truncated"], 0)

        jsluice = sanitize_jsluice({
            "available": True,
            "endpoints": [
                {"value": f"/e{i}"} for i in range(301)
            ],
            "secret_findings": [
                {"value": f"s{i}"} for i in range(201)
            ],
            "stats": {},
        })
        self.assertEqual(len(jsluice["endpoints"]), 301)
        self.assertEqual(len(jsluice["secret_findings"]), 201)
        self.assertEqual(jsluice["endpoints_truncated"], 0)
        self.assertEqual(jsluice["secrets_truncated"], 0)

    def test_payloads_keep_every_record(self):
        pages = [{"url": f"https://example.com/p{i}"} for i in range(301)]
        section = build_crawl_section({"pages": pages})
        self.assertEqual(len(section["pages"]), 301)
        self.assertEqual(section["pages_truncated"], 0)

        endpoints = [
            {"value": f"/e{i}", "occurrences": []} for i in range(2001)
        ]
        findings, truncated = collect_findings(
            robots_results=[], sitemap_result={"analysis": {}},
            security_files=[], secret_findings=[],
            endpoints=endpoints, routes=[],
        )
        self.assertEqual(len(findings), 2001)
        self.assertEqual(truncated, 0)


if __name__ == "__main__":
    unittest.main()
