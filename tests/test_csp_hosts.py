"""CSP header host extraction as a subdomain discovery signal."""

import unittest

from reconx.modules.web.crawl import native_crawl
from reconx.modules.web.scope import WebScope
from reconx.modules.web.urls import extract_csp_hosts


class _Result:
    method = "GET"
    error = None
    status = 200
    content_type = "text/html; charset=utf-8"
    text = "<html><head><title>x</title></head><body></body></html>"
    final_url = ""
    headers = {
        "content-security-policy": (
            "default-src 'self'; connect-src api.example.com"
        ),
    }


class _Client:
    budget_exhausted = False

    def get(self, url):
        return _Result()


class TestCspHosts(unittest.TestCase):
    def test_extracts_hosts_and_ignores_keywords(self):
        header = (
            "default-src 'self'; script-src https://cdn.example.com "
            "'sha256-abc' 'nonce-123'; connect-src api.example.com "
            "wss://socket.example.com; img-src data: *.example-cdn.com; "
            "object-src 'none'"
        )
        self.assertEqual(
            extract_csp_hosts(header),
            [
                "cdn.example.com", "api.example.com", "socket.example.com",
                "example-cdn.com",
            ],
        )

    def test_empty_or_invalid_header(self):
        self.assertEqual(extract_csp_hosts(None), [])
        self.assertEqual(extract_csp_hosts(""), [])
        self.assertEqual(extract_csp_hosts("'self' data:"), [])

    def test_native_crawl_records_csp_hosts_with_page_provenance(self):
        scope = WebScope("https://example.com", resolve_hostnames=False)
        result = native_crawl(
            _Client(), scope, ["https://example.com/"],
            depth=0, max_pages=1, concurrency=1,
        )
        self.assertEqual(
            result["csp_hosts"],
            [{"host": "api.example.com",
              "source_urls": ["https://example.com/"]}],
        )


if __name__ == "__main__":
    unittest.main()
