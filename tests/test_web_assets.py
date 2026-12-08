"""Web asset parsing tests: robots.txt, sitemaps, security.txt, HTML.

All requests are replaced with fakes or direct parser calls; no network
traffic is generated.
"""

import gzip
import json
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from reconx.modules.web.assets import (
    detect_frameworks,
    extract_page_assets,
    is_html_response,
    parse_html,
    parse_next_data,
)
from reconx.modules.web.robots import (
    parse_robots,
    robots_url,
    summarize_robots,
)
from reconx.modules.web.scope import WebScope
from reconx.modules.web.security_txt import (
    discover_security_txt,
    parse_security_txt,
    security_txt_urls,
    summarize_security_txt,
)
from reconx.modules.web.sitemaps import (
    SitemapError,
    UnsafeXmlError,
    analyze_sitemap_entries,
    classify_sitemap_url,
    conventional_sitemap_urls,
    parse_sitemap,
    summarize_sitemaps,
)

ROBOTS = """\ufeff# primary rules
User-agent: *
Disallow: /admin
Disallow: /admin
Allow: /admin
Disallow: /backup.sql
Crawl-delay: 2
Sitemap: /sitemap.xml
X-Custom: ignored

User-agent: Googlebot
Disallow:
"""

URLSET = b"""<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://example.com/</loc></url>
  <url>
    <loc>https://example.com/users/123</loc>
    <lastmod>2024-01-02</lastmod>
    <changefreq>daily</changefreq>
    <priority>0.8</priority>
  </url>
  <url><loc>not-a-url</loc></url>
  <url>
    <loc>https://example.com/bad</loc>
    <changefreq>sometimes</changefreq>
    <priority>2.0</priority>
  </url>
</urlset>
"""

SITEMAP_INDEX = b"""<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap>
    <loc>https://example.com/sitemap-pages.xml</loc>
    <lastmod>2024-01-01</lastmod>
  </sitemap>
  <sitemap><loc>https://example.com/sitemap-assets.xml.gz</loc></sitemap>
</sitemapindex>
"""


class FakeResponse:
    def __init__(self, status=200, text="", content_type="text/plain",
                 error=None):
        self.status = status
        self.text = text
        self.body = text.encode("utf-8")
        self.content_type = content_type
        self.error = error
        self.error_detail = None


class FakeClient:
    """Minimal client exposing the surface the discovery helpers use."""

    def __init__(self, responses, *, budget_exhausted=False):
        self.responses = dict(responses)
        self.calls = []
        self.budget_exhausted = budget_exhausted
        self.scope = WebScope("https://example.com", resolve_hostnames=False)

    def get(self, url):
        self.calls.append(url)
        return self.responses.get(url, FakeResponse(404))


class TestRobots(unittest.TestCase):
    def test_parse_groups_findings_and_diagnostics(self):
        parsed = parse_robots(
            ROBOTS,
            "https://example.com/robots.txt",
            timestamp="2026-01-01T00:00:00+00:00",
        )

        self.assertEqual(robots_url("https://example.com/"), "https://example.com/robots.txt")
        self.assertEqual(len(parsed["groups"]), 2)
        self.assertEqual(parsed["groups"][0]["crawl_delay"], 2.0)
        self.assertEqual(parsed["groups"][1]["disallow"], [""])
        self.assertEqual(parsed["stats"]["empty_disallow"], 1)
        self.assertTrue(parsed["stats"]["comments"])
        self.assertEqual(parsed["unknown_directives"][0]["directive"], "x-custom")
        self.assertEqual(
            parsed["sitemaps"][0]["url"],
            "https://example.com/sitemap.xml",
        )
        self.assertEqual(len(parsed["duplicates"]), 1)
        self.assertEqual(len(parsed["conflicts"]), 1)
        self.assertEqual(parsed["conflicts"][0]["value"], "/admin")

        types = {finding["type"] for finding in parsed["findings"]}
        self.assertIn("robots.disallow", types)
        self.assertIn("robots.allow", types)
        self.assertIn("robots.sitemap", types)
        self.assertIn("robots.duplicate_directive", types)
        self.assertIn("robots.conflict", types)
        self.assertTrue(parsed["interesting_paths"])
        self.assertTrue(all(
            finding["confidence"] in ("high", "medium")
            for finding in parsed["interesting_paths"]
        ))

    def test_summary_aggregates_paths_and_sitemaps(self):
        first = parse_robots(ROBOTS, "https://example.com/robots.txt")
        second = parse_robots(
            "User-agent: *\nDisallow: /private\nSitemap: https://example.com/s2.xml\n",
            "https://www.example.com/robots.txt",
        )
        summary = summarize_robots([first, second, {"error": "TIMEOUT"}])

        self.assertEqual(summary["files"], 3)
        self.assertEqual(summary["failed"], 1)
        self.assertIn("/admin", summary["disallow_paths"])
        self.assertIn("/private", summary["disallow_paths"])
        self.assertIn("https://example.com/s2.xml", summary["sitemaps"])
        self.assertEqual(summary["duplicates"], 1)
        self.assertEqual(summary["conflicts"], 1)


class TestSitemaps(unittest.TestCase):
    def test_parse_urlset_fields_and_errors(self):
        parsed = parse_sitemap(URLSET, "https://example.com/sitemap.xml")

        self.assertEqual(parsed["kind"], "urlset")
        self.assertEqual(len(parsed["entries"]), 3)
        entry = parsed["entries"][1]
        self.assertEqual(entry["url"], "https://example.com/users/123")
        self.assertEqual(entry["lastmod"], "2024-01-02")
        self.assertEqual(entry["changefreq"], "daily")
        self.assertEqual(entry["priority"], 0.8)
        # invalid <loc>, unknown changefreq, out-of-range priority
        self.assertEqual(len(parsed["errors"]), 3)

    def test_parse_index_nested_and_gzip(self):
        index = parse_sitemap(SITEMAP_INDEX, "https://example.com/sitemap.xml")
        self.assertEqual(index["kind"], "sitemapindex")
        self.assertEqual(len(index["sitemaps"]), 2)
        self.assertEqual(
            index["sitemaps"][0]["lastmod"], "2024-01-01"
        )

        compressed = gzip.compress(URLSET)
        parsed = parse_sitemap(
            compressed, "https://example.com/sitemap-assets.xml.gz"
        )
        self.assertEqual(len(parsed["entries"]), 3)

    def test_unsafe_xml_is_rejected(self):
        payload = (
            b'<?xml version="1.0"?>'
            b'<!DOCTYPE urlset [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            b"<urlset><url><loc>&xxe;</loc></url></urlset>"
        )
        with self.assertRaises(UnsafeXmlError):
            parse_sitemap(payload, "https://example.com/sitemap.xml")
        with self.assertRaises(SitemapError):
            parse_sitemap(b"<not-a-sitemap/>", "https://example.com/x.xml")

    def test_dtd_after_long_prolog_is_still_rejected(self):
        payload = (
            b"<!--" + b"x" * 5000 + b"-->"
            b'<!DOCTYPE urlset [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            b"<urlset><url><loc>&xxe;</loc></url></urlset>"
        )
        with self.assertRaises(UnsafeXmlError):
            parse_sitemap(payload, "https://example.com/sitemap.xml")

    def test_gzip_decompression_is_bounded(self):
        bomb = gzip.compress(b"A" * 1_000_000)
        with patch("reconx.modules.web.sitemaps.MAX_XML_BYTES", 1000):
            with self.assertRaises(SitemapError):
                parse_sitemap(bomb, "https://example.com/bomb.xml.gz")

    def test_classify_and_analyze_deduplicate(self):
        classified = classify_sitemap_url(
            {"url": "https://example.com/admin/users/42"}
        )
        self.assertTrue(classified["interesting"])
        self.assertIn("admin", classified["tags"])
        self.assertEqual(classified["pattern"], "/admin/users/{id}")

        analysis = analyze_sitemap_entries([
            {"url": "https://example.com/"},
            {"url": "https://example.com/"},
            {"url": "https://example.com/admin/panel"},
            {"url": "https://example.com/users/7"},
            {"url": "https://example.com/static/app.js"},
            {"url": "not-a-url"},
        ])
        self.assertEqual(analysis["total"], 4)
        self.assertEqual(len(analysis["duplicates"]), 1)
        self.assertEqual(analysis["assets"], 1)
        self.assertIn("/users/{id}", analysis["patterns"])
        self.assertTrue(analysis["interesting"])
        self.assertEqual(
            summarized := summarize_sitemaps({
                "files": [{"kind": "sitemapindex"}],
                "analysis": analysis,
            })["indexes"],
            1,
        )
        self.assertIsInstance(summarized, int)

    def test_conventional_urls(self):
        urls = conventional_sitemap_urls("https://example.com")
        self.assertIn("https://example.com/sitemap.xml", urls)
        self.assertIn("https://example.com/sitemap.xml.gz", urls)


class TestSecurityTxt(unittest.TestCase):
    NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)

    def test_valid_document_contacts_are_redacted(self):
        text = (
            "Contact: mailto:security@example.com\n"
            "Expires: 2030-01-01T00:00:00Z\n"
            "Canonical: https://example.com/.well-known/security.txt\n"
            "Policy: https://example.com/security-policy\n"
            "Preferred-Languages: en, ar\n"
            "X-Custom: value\n"
        )
        parsed = parse_security_txt(
            text, "https://example.com/.well-known/security.txt",
            now=self.NOW,
        )

        self.assertEqual(parsed["status"], "VALID")
        self.assertEqual(parsed["fields"]["contact"][0]["scheme"], "mailto")
        self.assertEqual(
            parsed["fields"]["contact"][0]["value"],
            "mailto:s***@example.com",
        )
        self.assertFalse(parsed["fields"]["expires"]["expired"])
        self.assertEqual(parsed["fields"]["preferred-languages"], ["en", "ar"])
        self.assertIn("x-custom", parsed["unknown_fields"])
        rendered = json.dumps(parsed["findings"])
        self.assertNotIn("security@example.com", rendered)
        self.assertNotIn("security@example.com", json.dumps(parsed["fields"]))
        types = {finding["type"] for finding in parsed["findings"]}
        self.assertIn("security_txt.contact", types)
        self.assertIn("security_txt.expires", types)
        self.assertIn("security_txt.policy", types)

    def test_expired_and_invalid_documents(self):
        expired = parse_security_txt(
            "Contact: mailto:sec@example.com\n"
            "Expires: 2020-01-01T00:00:00Z\n",
            now=self.NOW,
        )
        self.assertEqual(expired["status"], "EXPIRED")
        self.assertTrue(expired["expired"])

        invalid = parse_security_txt(
            "this line is malformed\n"
            "Policy: not-a-url\n"
            "Expires: soon\n",
            now=self.NOW,
        )
        self.assertEqual(invalid["status"], "INVALID")
        codes = {issue["code"] for issue in invalid["issues"]}
        self.assertIn("MISSING_CONTACT", codes)
        self.assertIn("MALFORMED_EXPIRES", codes)
        self.assertIn("MALFORMED_URL", codes)
        self.assertTrue(invalid["malformed_lines"])

    def test_discovery_checks_well_known_first(self):
        origin = "https://example.com"
        client = FakeClient({
            security_txt_urls(origin)[0]: FakeResponse(
                200,
                "Contact: mailto:security@example.com\n"
                "Expires: 2030-01-01T00:00:00Z\n",
            ),
        })
        result = discover_security_txt(client, [origin], now=self.NOW)

        self.assertEqual(client.calls, [security_txt_urls(origin)[0]])
        self.assertEqual(len(result["files"]), 1)
        self.assertEqual(result["files"][0]["status"], "VALID")
        summary = summarize_security_txt(result)
        self.assertEqual(summary["valid"], 1)
        self.assertEqual(summary["contacts"], 1)

    def test_discovery_falls_back_to_second_path(self):
        origin = "https://example.com"
        client = FakeClient({
            security_txt_urls(origin)[1]: FakeResponse(
                200,
                "Contact: mailto:security@example.com\n"
                "Expires: 2030-01-01T00:00:00Z\n",
            ),
        })
        result = discover_security_txt(client, [origin], now=self.NOW)

        self.assertEqual(
            client.calls,
            [security_txt_urls(origin)[0], security_txt_urls(origin)[1]],
        )
        self.assertEqual(len(result["files"]), 1)


class TestHtmlAssets(unittest.TestCase):
    HTML = """<!doctype html><html><head>
    <base href="/app/">
    <title>Demo Page</title>
    <meta name="generator" content="Next.js">
    <script src="main.js"></script>
    <script src="//cdn.example.com/lib.js"></script>
    <script src="https://evil.test/x.js"></script>
    <script>fetch("/api/v1/me")</script>
    <script>fetch("/api/v1/me")</script>
    <script type="application/json" id="__next_data__">
      {"page": "/dashboard", "query": {"tab": "x"}, "buildId": "abc"}
    </script>
    <link rel="modulepreload" href="/app/chunk.js">
    </head><body>
    <a href="about">About</a>
    <a href="https://evil.test/a">Out</a>
    <iframe src="/frame"></iframe>
    <form action="/login" method="post"></form>
    </body></html>"""

    def setUp(self):
        self.scope = WebScope("https://example.com", resolve_hostnames=False)

    def test_parse_html_and_next_data(self):
        parsed = parse_html(self.HTML)
        self.assertEqual(parsed["title"], "Demo Page")
        self.assertEqual(parsed["base_href"], "/app/")
        self.assertTrue(parsed["scripts"])
        next_data = parse_next_data(
            '{"page": "/dashboard", "query": {"tab": "x"}, '
            '"buildId": "b", "assetPrefix": "/static"}'
        )
        self.assertEqual(next_data["route"], "/dashboard")
        self.assertEqual(next_data["query_keys"], ["tab"])
        self.assertIsNone(parse_next_data("not json"))

    def test_extract_page_assets_scope_and_resolution(self):
        assets = extract_page_assets(self.HTML, "https://example.com/page", self.scope)
        script_urls = {
            script.get("url") for script in assets["scripts"] if script.get("url")
        }

        self.assertEqual(assets["title"], "Demo Page")
        self.assertIn("https://example.com/app/main.js", script_urls)
        self.assertIn("https://cdn.example.com/lib.js", script_urls)
        self.assertIn("https://example.com/app/chunk.js", script_urls)
        self.assertNotIn("https://evil.test/x.js", script_urls)
        # duplicate inline script collapsed
        self.assertEqual(len(assets["inline_scripts"]), 1)
        self.assertIn("Next.js", assets["frameworks"]["names"])
        self.assertEqual(assets["next_data"]["route"], "/dashboard")
        self.assertIn("https://example.com/app/about", assets["links"])
        self.assertIn("https://example.com/frame", assets["links"])
        self.assertIn("https://example.com/login", assets["links"])
        self.assertNotIn("https://evil.test/a", assets["links"])

    def test_frameworks_and_html_detection(self):
        frameworks = detect_frameworks(
            '<div ng-version="17"></div><div data-reactroot></div>',
            ["/static/react-dom.production.min.js"],
            {"generator": "Vue"},
        )
        self.assertIn("Angular", frameworks["names"])
        self.assertIn("React", frameworks["names"])
        self.assertIn("Vue", frameworks["names"])
        self.assertTrue(is_html_response("text/html", ""))
        self.assertTrue(is_html_response("", "<!doctype html><html>"))
        self.assertFalse(is_html_response("application/javascript", "fetch('/x')"))


if __name__ == "__main__":
    unittest.main()
