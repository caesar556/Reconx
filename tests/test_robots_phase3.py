"""Phase 3 robots.txt intelligence: normalization/dedup, UA rules,
evidence-only marking, scope-safety regression."""

import unittest

from reconx.modules.web.robots import (
    normalize_robots_path,
    parse_robots,
    summarize_robots,
)

SRC = "https://example.com/robots.txt"


class TestNormalizeRobotsPath(unittest.TestCase):
    def test_variants_collapse(self):
        self.assertEqual(normalize_robots_path("admin"), "/admin")
        self.assertEqual(normalize_robots_path("//admin"), "/admin")
        self.assertEqual(normalize_robots_path("/%61dmin"), "/admin")
        self.assertEqual(normalize_robots_path("/a//b/./c"), "/a/b/c")
        self.assertEqual(normalize_robots_path("/a/../b"), "/b")

    def test_wildcards_and_anchors_preserved(self):
        self.assertEqual(normalize_robots_path("/admin/*"), "/admin/*")
        self.assertEqual(normalize_robots_path("/*"), "/*")
        self.assertEqual(normalize_robots_path("/"), "/")
        self.assertEqual(normalize_robots_path("/private/$"), "/private/$")
        self.assertEqual(normalize_robots_path(""), "")

    def test_trailing_slash_is_significant(self):
        # REP matching is prefix-based: /admin/ and /admin differ.
        self.assertEqual(normalize_robots_path("/admin/"), "/admin/")


class TestParseNormalization(unittest.TestCase):
    def test_spelling_variants_dedupe_to_one_finding(self):
        result = parse_robots(
            "User-agent: *\n"
            "Disallow: admin\n"
            "Disallow: //admin\n"
            "Disallow: /%61dmin\n",
            SRC,
        )
        disallow = [
            f for f in result["findings"] if f["type"] == "robots.disallow"
        ]
        self.assertEqual(len(disallow), 1)
        self.assertEqual(disallow[0]["value"], "/admin")
        # First raw spelling is preserved as provenance.
        self.assertEqual(disallow[0]["context"]["raw_value"], "admin")

    def test_evidence_only_never_verified(self):
        result = parse_robots(
            "User-agent: *\nDisallow: /admin/\nAllow: /public/\n"
            "Sitemap: https://example.com/sitemap.xml\n",
            SRC,
        )
        for finding in result["findings"]:
            if finding["type"].startswith("robots."):
                context = finding["context"]
                # make_finding clips context scalars to strings.
                self.assertEqual(str(context.get("evidence_only")), "True")
                self.assertEqual(str(context.get("verified")), "False")

    def test_user_agent_specific_rules(self):
        result = parse_robots(
            "User-agent: GoodBot\n"
            "Disallow: /admin/\n"
            "\n"
            "User-agent: BadBot\n"
            "Disallow: /private/\n"
            "Allow: /private/public/\n",
            SRC,
        )
        by_value = {
            f["value"]: f for f in result["findings"]
            if f["type"] == "robots.disallow"
        }
        self.assertEqual(
            by_value["/admin/"]["context"]["user_agents"], ["GoodBot"])
        self.assertEqual(
            by_value["/private/"]["context"]["user_agents"], ["BadBot"])
        summary = summarize_robots([result])
        self.assertEqual(summary["user_agents"], ["BadBot", "GoodBot"])
        self.assertEqual(summary["groups"], 2)
        self.assertEqual(summary["allow_paths"], ["/private/public/"])
        self.assertEqual(
            summary["disallow_paths"], ["/admin/", "/private/"])

    def test_blocks_all_and_empty_disallow(self):
        result = parse_robots(
            "User-agent: *\nDisallow:\n", SRC)
        self.assertEqual(result["stats"]["empty_disallow"], 1)
        self.assertFalse(result["stats"]["blocks_all"])
        result = parse_robots(
            "User-agent: *\nDisallow: /\n", SRC)
        self.assertTrue(result["stats"]["blocks_all"])


if __name__ == "__main__":
    unittest.main()
