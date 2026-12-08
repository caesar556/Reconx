"""Endpoint evidence, categorization and confidence validation."""

import unittest

from reconx.modules.web.js.extract import (
    extract_endpoints,
    merge_endpoint_observations,
    merge_endpoint_sets,
)


class TestEndpointConfidence(unittest.TestCase):
    def test_call_site_is_high_confidence_api_with_evidence(self):
        [endpoint] = extract_endpoints('fetch("/api/v1/users")')
        self.assertEqual(endpoint["confidence"], "high")
        self.assertEqual(endpoint["category"], "api")
        self.assertIn("fetch_call", endpoint["evidence"])
        self.assertGreater(endpoint["score"], 0)

    def test_framework_internal_path_is_capped_low(self):
        [endpoint] = merge_endpoint_observations([{
            "value": "/_next/development/request-insights",
            "base_kind": "path",
            "confidence": "high",
            "context": "jsluice type=path",
        }])
        self.assertEqual(endpoint["category"], "framework_internal")
        self.assertEqual(endpoint["confidence"], "low")
        self.assertIn("framework-internal path",
                      endpoint["confidence_reasons"])

    def test_content_navigation_url_is_capped_medium(self):
        [endpoint] = merge_endpoint_observations([{
            "value": "https://support.gocardless.com/hc/articles/123",
            "base_kind": "path",
            "confidence": "high",
            "context": "jsluice type=path",
        }])
        self.assertEqual(endpoint["category"], "content")
        self.assertEqual(endpoint["confidence"], "medium")

    def test_placeholder_segment_is_capped_low(self):
        [endpoint] = merge_endpoint_observations([{
            "value": "/SENTRY_OPTIONAL_PREFIX",
            "base_kind": "path",
            "confidence": "high",
            "context": "bare string",
        }])
        self.assertEqual(endpoint["confidence"], "low")
        self.assertIn("unresolved placeholder segment",
                      endpoint["confidence_reasons"])

    def test_config_base_url_stays_medium(self):
        [endpoint] = extract_endpoints('const cfg = {baseUrl: "/api/base"}')
        self.assertEqual(endpoint["confidence"], "medium")
        self.assertIn("config_base_url", endpoint["evidence"])

    def test_jsluice_evidence_is_preserved(self):
        [endpoint] = merge_endpoint_observations([{
            "value": "/api/v5/items",
            "base_kind": "rest",
            "method": "PUT",
            "confidence": "high",
            "context": "jsluice type=fetch",
            "evidence": "jsluice_strong",
        }])
        self.assertIn("jsluice_strong", endpoint["evidence"])
        self.assertEqual(endpoint["category"], "api")

    def test_merge_unions_evidence_from_independent_extractors(self):
        first = extract_endpoints('fetch("/api/v6/shared")')
        second = extract_endpoints('axios.get("/api/v6/shared")')
        [merged] = merge_endpoint_sets([first, second])
        self.assertIn("fetch_call", merged["evidence"])
        self.assertIn("axios_call", merged["evidence"])
        self.assertEqual(merged["category"], "api")


if __name__ == "__main__":
    unittest.main()
