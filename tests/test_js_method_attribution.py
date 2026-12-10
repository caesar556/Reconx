"""Regression tests: HTTP methods belong to call sites, not proximity."""

import unittest

from reconx.modules.web.js.extract import extract_endpoints


class TestJsMethodAttribution(unittest.TestCase):
    def test_unrelated_fetch_calls_do_not_share_methods(self):
        source = """
        fetch("/api/first", { method: "POST" });
        fetch("/api/second");
        const plain = "/api/third";
        fetch("/api/fourth", { method: "DELETE" });
        """
        endpoints = extract_endpoints(source)
        by_key = {endpoint["key"]: endpoint for endpoint in endpoints}

        self.assertEqual(by_key["/api/first"]["methods"], ["POST"])
        # fetch without options is GET -- not the previous call's POST.
        self.assertEqual(by_key["/api/second"]["methods"], ["GET"])
        self.assertEqual(by_key["/api/fourth"]["methods"], ["DELETE"])

        # A plain URL string carries no method evidence at all.
        third = by_key["/api/third"]
        self.assertEqual(third["methods"], [])
        self.assertTrue(
            all(
                occurrence["method"] == "UNKNOWN"
                for occurrence in third["occurrences"]
            )
        )

    def test_non_literal_method_is_unknown_not_get(self):
        endpoints = extract_endpoints(
            'fetch("/api/items", { method: httpMethod });'
        )
        by_key = {endpoint["key"]: endpoint for endpoint in endpoints}
        item = by_key["/api/items"]
        self.assertEqual(item["methods"], [])
        self.assertTrue(
            all(
                occurrence["method"] == "UNKNOWN"
                for occurrence in item["occurrences"]
            )
        )

    def test_method_in_same_config_object_is_kept(self):
        endpoints = extract_endpoints(
            'const config = { url: "/api/config", method: "PATCH" };'
        )
        by_key = {endpoint["key"]: endpoint for endpoint in endpoints}
        self.assertEqual(by_key["/api/config"]["methods"], ["PATCH"])

    def test_method_after_call_is_not_inherited(self):
        endpoints = extract_endpoints(
            'fetch("/api/before");\n'
            'fetch("/api/after", { method: "PUT" });'
        )
        by_key = {endpoint["key"]: endpoint for endpoint in endpoints}
        self.assertEqual(by_key["/api/before"]["methods"], ["GET"])
        self.assertEqual(by_key["/api/after"]["methods"], ["PUT"])

    def test_block_scope_string_does_not_inherit_nearby_fetch_method(self):
        # A function body is not a config object: the plain string must
        # stay UNKNOWN even when a later call in the same block uses POST.
        source = """
        function load() {
          const plain = "/api/plain"
          fetch("/api/save", { method: "POST" })
        }
        """
        endpoints = extract_endpoints(source)
        by_key = {endpoint["key"]: endpoint for endpoint in endpoints}

        plain = by_key["/api/plain"]
        self.assertEqual(plain["methods"], [])
        self.assertTrue(
            all(
                occurrence["method"] == "UNKNOWN"
                for occurrence in plain["occurrences"]
            )
        )
        self.assertEqual(by_key["/api/save"]["methods"], ["POST"])

    def test_arrow_function_body_is_not_a_config_object(self):
        endpoints = extract_endpoints(
            'const load = () => {\n'
            '  const plain = "/api/arrow";\n'
            '  fetch("/api/action", { method: "DELETE" });\n'
            '};'
        )
        by_key = {endpoint["key"]: endpoint for endpoint in endpoints}
        self.assertEqual(by_key["/api/arrow"]["methods"], [])
        self.assertEqual(by_key["/api/action"]["methods"], ["DELETE"])


if __name__ == "__main__":
    unittest.main()
