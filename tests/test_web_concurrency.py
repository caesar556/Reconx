"""Bounded concurrency for crawling and jsluice operations."""

import json
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from reconx.modules.web import crawl as crawl_mod
from reconx.modules.web.crawl import _split_page_budget, crawl_site
from reconx.modules.web.js.jsluice import run_jsluice

AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"


class TestCrawlConcurrency(unittest.TestCase):
    def test_page_budget_is_never_doubled(self):
        self.assertEqual(_split_page_budget(0), (0, 0))
        self.assertEqual(_split_page_budget(1), (1, 0))
        self.assertEqual(_split_page_budget(2), (1, 1))
        self.assertEqual(_split_page_budget(100), (50, 50))
        for total in (1, 2, 3, 10, 101):
            native, katana = _split_page_budget(total)
            self.assertLessEqual(native + katana, total)

    def test_engines_run_concurrently_with_conservative_limits(self):
        barrier = threading.Barrier(2, timeout=2)
        captured = {}

        def fake_native(client, scope, seeds, **kwargs):
            captured["native"] = kwargs
            barrier.wait()
            return {
                "engine": "native", "pages": [{"url": "https://example.com/"}],
                "failures": [], "skipped": [], "requests": 1,
                "budget_exhausted": False,
            }

        def fake_katana(scope, seeds, **kwargs):
            captured["katana"] = kwargs
            barrier.wait()
            return {
                "available": True,
                "urls": [
                    {"url": "https://example.com/a"},
                    {"url": "https://example.com/a"},
                ],
                "partial": False, "error": None,
            }

        client = SimpleNamespace(timeout=5.0, budget_exhausted=False)
        with patch.object(crawl_mod, "katana_available", return_value=True), \
                patch.object(crawl_mod, "native_crawl", side_effect=fake_native), \
                patch.object(crawl_mod, "run_katana", side_effect=fake_katana):
            result = crawl_site(
                client, object(), ["https://example.com/"],
                max_pages=10, rate_limit=10,
            )

        self.assertEqual(result["engines"], ["native", "katana"])
        self.assertEqual(captured["native"]["max_pages"], 5)
        self.assertEqual(captured["katana"]["max_pages"], 5)
        # Katana's own limiter is halved while the engines overlap.
        self.assertEqual(captured["katana"]["rate_limit"], 5)
        self.assertEqual(len(result["discovered_urls"]), 1)

    def test_katana_failure_keeps_native_results(self):
        def fake_katana(scope, seeds, **kwargs):
            raise RuntimeError("katana exploded")

        client = SimpleNamespace(timeout=5.0, budget_exhausted=False)
        with patch.object(crawl_mod, "katana_available", return_value=True), \
                patch.object(
                    crawl_mod, "native_crawl",
                    return_value={
                        "engine": "native",
                        "pages": [{"url": "https://example.com/"}],
                        "failures": [], "skipped": [], "requests": 1,
                        "budget_exhausted": False,
                    },
                ), \
                patch.object(crawl_mod, "run_katana", side_effect=fake_katana):
            result = crawl_site(
                client, object(), ["https://example.com/"], max_pages=10
            )

        self.assertEqual(len(result["pages"]), 1)
        self.assertTrue(result["partial"])
        self.assertTrue(
            any(
                failure.get("error") == "RuntimeError"
                for failure in result["failures"]
            )
        )


class TestJsluiceConcurrency(unittest.TestCase):
    def _resource(self):
        return {
            "key": "https://example.com/static/app.js",
            "url": "https://example.com/static/app.js",
            "content": f'fetch("/api/v9/items"); const aws = "{AWS_KEY}";',
        }

    def test_url_and_secret_extraction_run_concurrently(self):
        barrier = threading.Barrier(2, timeout=2)

        def fake_invoke(command, cwd, timeout):
            barrier.wait()
            if "urls" in command:
                return json.dumps({
                    "url": "/api/v9/items", "method": "GET",
                    "type": "fetch", "filename": "resource_0000.js",
                }), None
            return json.dumps({
                "kind": "AWSAccessKey", "severity": "high",
                "filename": "resource_0000.js", "data": [AWS_KEY],
            }), None

        with patch(
            "reconx.modules.web.js.jsluice.shutil.which",
            return_value="/usr/bin/jsluice",
        ), patch(
            "reconx.modules.web.js.jsluice._invoke",
            side_effect=fake_invoke,
        ):
            result = run_jsluice([self._resource()])

        self.assertTrue(result["available"])
        self.assertEqual(result["endpoints"][0]["key"], "/api/v9/items")
        self.assertEqual(len(result["secret_findings"]), 1)
        self.assertNotIn(AWS_KEY, json.dumps(result))

    def test_one_operation_failure_keeps_the_other_output(self):
        def fake_invoke(command, cwd, timeout):
            if "urls" in command:
                return "", {
                    "error": "JSLUICE_TIMEOUT",
                    "detail": "url extraction timed out",
                }
            return json.dumps({
                "kind": "AWSAccessKey", "severity": "high",
                "filename": "resource_0000.js", "data": [AWS_KEY],
            }), None

        with patch(
            "reconx.modules.web.js.jsluice.shutil.which",
            return_value="/usr/bin/jsluice",
        ), patch(
            "reconx.modules.web.js.jsluice._invoke",
            side_effect=fake_invoke,
        ):
            result = run_jsluice([self._resource()])

        self.assertTrue(result["partial"])
        self.assertEqual(result["error"], "JSLUICE_TIMEOUT")
        self.assertEqual(result["endpoints"], [])
        self.assertEqual(len(result["secret_findings"]), 1)


if __name__ == "__main__":
    unittest.main()
