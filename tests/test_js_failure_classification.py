"""JavaScript collection: outcome classification, prioritization, budget."""

import unittest

from reconx.modules.web.discovery.js_stage import (
    _collection_detail,
    _collection_status,
)
from reconx.modules.web.js.collect import (
    _select_resources,
    collect_javascript,
    resource_priority,
)
from reconx.modules.web.orchestrator import _crawl_page_budget
from reconx.modules.web.scope import WebScope


class _Result:
    def __init__(self, *, status=200, content_type="application/javascript",
                 text="fetch('/api/ok')", error=None):
        self.status = status
        self.content_type = content_type
        self.text = text
        self.error = error


class _Client:
    def __init__(self, results=None, *, budget_exhausted=False):
        self.results = results or {}
        self.budget_exhausted = budget_exhausted
        self.calls = []

    def get(self, url):
        self.calls.append(url)
        if callable(self.results):
            return self.results(url)
        return self.results.get(url, _Result())


def _page(*scripts):
    return [{
        "url": "https://example.com/",
        "assets": {"scripts": [{"url": url} for url in scripts]},
    }]


class TestResourcePrioritization(unittest.TestCase):
    def test_application_bundle_outranks_vendor_theme_asset(self):
        app = {
            "url": "https://app.example.com/_next/static/chunks/main-abc12345.js",
            "hashed_filename": True,
            "source_pages": ["https://app.example.com/"],
        }
        vendor = {
            "url": "https://help.example.com/hc/theming_assets/01ABC",
            "hashed_filename": False,
            "source_pages": ["https://help.example.com/"],
        }
        self.assertGreater(
            resource_priority(app, "example.com"),
            resource_priority(vendor, "example.com"),
        )

    def test_repeated_vendor_path_is_fetched_once(self):
        ordered = [
            {"url": "https://help.example.com/hc/theming_assets/01ABC"},
            {"url": "https://hub.example.com/hc/theming_assets/01ABC"},
            {"url": "https://app.example.com/_next/chunks/a.js",
             "hashed_filename": True},
            {"url": "https://admin.example.com/_next/chunks/a.js",
             "hashed_filename": True},
        ]
        selected, skipped = _select_resources(ordered, 10)
        self.assertEqual(
            [entry["url"] for entry in selected],
            [
                "https://help.example.com/hc/theming_assets/01ABC",
                "https://app.example.com/_next/chunks/a.js",
                "https://admin.example.com/_next/chunks/a.js",
            ],
        )
        self.assertEqual(skipped[0]["reason"], "DUPLICATE_PATH")

    def test_page_budget_reserves_requests_for_javascript(self):
        class Client:
            max_requests = 300
            request_count = 250

        self.assertEqual(_crawl_page_budget(Client(), 100, 80), 25)

    def test_page_budget_never_goes_negative(self):
        class Client:
            max_requests = 300
            request_count = 300

        self.assertEqual(_crawl_page_budget(Client(), 100, 80), 1)


class TestCollectionOutcomes(unittest.TestCase):
    def _collect(self, client, urls):
        scope = WebScope("https://example.com", resolve_hostnames=False)
        return collect_javascript(
            client, scope, _page(*urls), max_files=10, max_js_depth=0,
            concurrency=1,
        )

    def test_non_javascript_is_not_a_failure(self):
        client = _Client({
            "https://example.com/a.js": _Result(
                content_type="text/html", text="<html></html>"
            ),
            "https://example.com/b.js": _Result(),
        })
        collection = self._collect(
            client, ["https://example.com/a.js", "https://example.com/b.js"]
        )
        stats = collection["stats"]
        self.assertEqual(stats["failed"], 0)
        self.assertEqual(stats["not_javascript"], 1)
        self.assertEqual(stats["analyzed"], 1)
        self.assertEqual(
            stats["failure_reasons"], {"NOT_JAVASCRIPT": 1}
        )
        self.assertEqual(_collection_status(collection), "COMPLETED")

    def test_transport_error_is_classified_with_reason(self):
        client = _Client({
            "https://example.com/a.js": _Result(
                status=None, text="", error="TIMEOUT"
            ),
            "https://example.com/b.js": _Result(),
        })
        collection = self._collect(
            client, ["https://example.com/a.js", "https://example.com/b.js"]
        )
        stats = collection["stats"]
        self.assertEqual(stats["failed"], 1)
        self.assertEqual(stats["transport_error"], 1)
        self.assertEqual(stats["failure_reasons"], {"TIMEOUT": 1})
        self.assertEqual(_collection_status(collection), "PARTIAL")
        self.assertIn("TIMEOUT", _collection_detail(
            collection, {"analysis_failures": 0}
        ))

    def test_budget_exhaustion_is_skipped_not_failed(self):
        client = _Client(budget_exhausted=True)
        collection = self._collect(
            client, ["https://example.com/a.js", "https://example.com/b.js"]
        )
        stats = collection["stats"]
        self.assertEqual(client.calls, [])
        self.assertEqual(stats["failed"], 0)
        self.assertEqual(stats["budget_skipped"], 2)
        self.assertEqual(stats["analyzed"], 0)
        self.assertEqual(_collection_status(collection), "PARTIAL")
        self.assertIn("budget exhausted",
                      _collection_detail(collection, {"analysis_failures": 0}))

    def test_budget_error_mid_batch_counts_as_skip(self):
        client = _Client({
            "https://example.com/a.js": _Result(
                status=None, text="", error="MAX_REQUESTS_EXCEEDED"
            ),
        })
        collection = self._collect(client, ["https://example.com/a.js"])
        stats = collection["stats"]
        self.assertEqual(stats["failed"], 0)
        self.assertEqual(stats["budget_skipped"], 1)

    def test_priority_order_drives_which_files_are_fetched(self):
        client = _Client()
        urls = [
            "https://help.example.com/hc/theming_assets/01ABC",
            "https://app.example.com/_next/chunks/main-abc12345.js",
        ]
        self._collect(client, urls)
        self.assertEqual(client.calls[0],
                         "https://app.example.com/_next/chunks/main-abc12345.js")


if __name__ == "__main__":
    unittest.main()
