"""Provenance: seeds, resources, endpoints and findings keep sources."""

import unittest

from reconx.modules.web.discovery.crawl_stage import javascript_seed_urls
from reconx.modules.web.js.collect import build_resource_registry
from reconx.modules.web.js.correlation import build_correlation


class TestSourceAttribution(unittest.TestCase):
    def test_katana_and_sitemap_seeds_keep_their_source(self):
        crawl_result = {"discovered_urls": [
            {"url": "https://example.com/app.js",
             "source": "https://example.com/"},
            {"url": "https://example.com/not-js",
             "source": "https://example.com/"},
        ]}
        sitemap_entries = [{
            "url": "https://example.com/vendor.js",
            "kind": "asset",
            "discovered_from": "https://example.com/sitemap.xml",
        }]
        extra = javascript_seed_urls(crawl_result, sitemap_entries)
        by_url = {item["url"]: item for item in extra}
        self.assertEqual(by_url["https://example.com/app.js"]["source_url"],
                         "https://example.com/")
        self.assertEqual(
            by_url["https://example.com/vendor.js"]["source_url"],
            "https://example.com/sitemap.xml",
        )

    def test_seed_source_becomes_page_provenance(self):
        registry = build_resource_registry([], [
            {"url": "https://example.com/a.js",
             "discovery_method": "katana",
             "source_url": "https://example.com/page"},
            {"url": "https://example.com/b.js",
             "discovery_method": "katana",
             "source_url": "https://example.com/loader.js"},
        ])
        first = registry["https://example.com/a.js"]
        self.assertEqual(first["source_pages"], ["https://example.com/page"])
        self.assertEqual(first["discovered_from"],
                         "https://example.com/page")
        second = registry["https://example.com/b.js"]
        # A JavaScript source is not a page: keep it as discovered_from.
        self.assertEqual(second["source_pages"], [])
        self.assertEqual(second["discovered_from"],
                         "https://example.com/loader.js")

    def test_correlation_records_all_sources(self):
        page = {"url": "https://example.com/", "status": 200, "depth": 0}
        resource = {
            "key": "https://example.com/app.js",
            "url": "https://example.com/app.js",
            "filename": "app.js",
            "source_pages": ["https://example.com/"],
            "discovered_from": "https://example.com/",
        }
        endpoint = {
            "key": "/api/users",
            "value": "/api/users",
            "path": "/api/users",
            "category": "api",
            "methods": ["GET"],
            "kind": "rest",
            "confidence": "high",
            "occurrences": [
                {"source_file": "https://example.com/app.js",
                 "source_url": "https://example.com/"},
                {"source_file": "https://example.com/other.js",
                 "source_url": "https://example.com/other"},
            ],
        }
        correlation = build_correlation(
            [page], [resource], [endpoint], [], [],
        )
        self.assertEqual(
            correlation["scripts"][0]["discovered_from"],
            "https://example.com/",
        )
        endpoint_record = correlation["endpoints"][0]
        self.assertEqual(
            endpoint_record["source_files"],
            ["https://example.com/app.js",
             "https://example.com/other.js"],
        )
        self.assertEqual(
            endpoint_record["source_urls"],
            ["https://example.com/", "https://example.com/other"],
        )


if __name__ == "__main__":
    unittest.main()
