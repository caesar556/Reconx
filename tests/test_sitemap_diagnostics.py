"""Sitemap discovery: HTML sniffing, request dedupe and diagnostics."""

import unittest

from reconx.modules.web.scope import WebScope
from reconx.modules.web.sitemaps import MAX_XML_BYTES, discover_sitemaps


class _Response:
    def __init__(self, status=200, body=b"", content_type="application/xml",
                 error=None, error_detail=None):
        self.status = status
        self.body = body
        self.content_type = content_type
        self.error = error
        self.error_detail = error_detail


class _Client:
    budget_exhausted = False
    scope = WebScope("https://example.com", resolve_hostnames=False)

    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def get(self, url, max_bytes=None):
        self.calls.append((url, max_bytes))
        return self.responses.get(url, _Response(404, content_type=None))


def _html():
    return b"<!doctype html><html><body>app shell</body></html>"


class TestSitemapDiagnostics(unittest.TestCase):
    def test_html_page_is_classified_and_stops_host_probing(self):
        client = _Client({
            "https://example.com/sitemap.xml": _Response(
                200, _html(), "text/html"
            ),
        })
        result = discover_sitemaps(client, ["https://example.com"])
        self.assertEqual(len(client.calls), 1)
        self.assertEqual(
            result["failure_reasons"], {"HTML_NOT_SITEMAP": 1}
        )
        self.assertEqual(result["skipped_html_host"], 4)
        self.assertEqual(
            result["failures"][0]["error"], "HTML_NOT_SITEMAP"
        )
        self.assertEqual(
            result["failures"][0]["content_type"], "text/html"
        )

    def test_gz_url_serving_html_is_not_reported_as_gzip_error(self):
        responses = {
            f"https://example.com/{name}": _Response(404, content_type=None)
            for name in (
                "sitemap.xml", "sitemap_index.xml", "sitemap-index.xml",
                "wp-sitemap.xml",
            )
        }
        responses["https://example.com/sitemap.xml.gz"] = _Response(
            200, _html(), "text/html"
        )
        result = discover_sitemaps(_Client(responses), ["https://example.com"])
        self.assertEqual(
            result["failure_reasons"], {"HTML_NOT_SITEMAP": 1}
        )

    def test_real_dtd_is_still_unsafe_xml(self):
        body = (
            b'<?xml version="1.0"?>'
            b'<!DOCTYPE urlset [<!ENTITY x "y">]><urlset/>'
        )
        client = _Client({
            "https://example.com/sitemap.xml": _Response(200, body),
        })
        result = discover_sitemaps(client, ["https://example.com"])
        self.assertEqual(result["failure_reasons"], {"UNSAFE_XML": 1})

    def test_sitemap_requests_use_the_larger_cap(self):
        client = _Client({})
        discover_sitemaps(client, ["https://example.com"])
        self.assertTrue(client.calls)
        for _url, max_bytes in client.calls:
            self.assertEqual(max_bytes, MAX_XML_BYTES)

    def test_http_duplicate_of_https_probe_is_not_requested(self):
        client = _Client({})
        result = discover_sitemaps(
            client, ["https://example.com", "http://example.com"]
        )
        self.assertEqual(len(client.calls), 5)
        self.assertTrue(all(
            url.startswith("https://")
            for url, _max_bytes in client.calls
        ))
        self.assertEqual(
            sum(1 for attempt in result["attempts"]
                if attempt["result"] == "NOT_FOUND"),
            5,
        )

    def test_oversized_response_is_a_named_failure(self):
        client = _Client({
            "https://example.com/sitemap.xml": _Response(
                200, b"<urlset/>", "application/xml",
                error="RESPONSE_TOO_LARGE",
                error_detail="response exceeded size limit",
            ),
        })
        result = discover_sitemaps(client, ["https://example.com"])
        self.assertEqual(
            result["failure_reasons"], {"RESPONSE_TOO_LARGE": 1}
        )


if __name__ == "__main__":
    unittest.main()
