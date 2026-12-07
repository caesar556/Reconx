"""Technology normalization tests (mocked httpx records, no I/O)."""

import copy
import unittest

from reconx.utils.intelligence import (
    is_legacy_technology,
    normalize_host_technologies,
    normalize_technologies,
    parse_technology,
)


def sample_records():
    return [
        {
            "url": "http://testasp.example.com",
            "host": "testasp.example.com",
            "status_code": 500,
            "tech": ["IIS:8.5", "Microsoft ASP.NET", "Windows Server"],
        },
        {
            "url": "http://testaspnet.example.com",
            "host": "testaspnet.example.com",
            "status_code": 500,
            "tech": [
                "IIS:8.5",
                "Microsoft ASP.NET:2.0.50727",
                "Windows Server",
            ],
        },
    ]


class TestParseTechnology(unittest.TestCase):
    def test_versioned_entry(self):
        self.assertEqual(
            parse_technology("Microsoft ASP.NET:2.0.50727"),
            {
                "technology": "Microsoft ASP.NET",
                "version": "2.0.50727",
                "raw": "Microsoft ASP.NET:2.0.50727",
            },
        )

    def test_bare_entry_never_infers_version(self):
        parsed = parse_technology("Microsoft ASP.NET")
        self.assertEqual(parsed["technology"], "Microsoft ASP.NET")
        self.assertIsNone(parsed["version"])


class TestNormalizeHostTechnologies(unittest.TestCase):
    def test_duplicate_and_bare_plus_versioned_collapse(self):
        result = normalize_host_technologies(
            [
                "Microsoft ASP.NET",
                "Microsoft ASP.NET:2.0.50727",
                "Microsoft ASP.NET:2.0.50727",
                "IIS:8.5",
                "IIS:8.5",
            ]
        )
        self.assertEqual(
            result,
            [
                {"technology": "Microsoft ASP.NET", "version": "2.0.50727"},
                {"technology": "IIS", "version": "8.5"},
            ],
        )

    def test_distinct_versions_preserved(self):
        result = normalize_host_technologies(["PHP:7.1.26", "PHP:8.2.1"])
        self.assertEqual(
            result,
            [
                {"technology": "PHP", "version": "7.1.26"},
                {"technology": "PHP", "version": "8.2.1"},
            ],
        )


class TestNormalizeTechnologies(unittest.TestCase):
    def test_aggregation_separates_bare_and_versioned(self):
        result = normalize_technologies(sample_records())
        by_key = {
            (item["technology"], item["version"]): item for item in result
        }
        self.assertEqual(
            by_key[("Microsoft ASP.NET", None)],
            {
                "technology": "Microsoft ASP.NET",
                "version": None,
                "affected_hosts": 1,
                "hosts": ["testasp.example.com"],
            },
        )
        self.assertEqual(
            by_key[("Microsoft ASP.NET", "2.0.50727")]["hosts"],
            ["testaspnet.example.com"],
        )
        self.assertEqual(by_key[("IIS", "8.5")]["affected_hosts"], 2)
        self.assertEqual(
            by_key[("Windows Server", None)]["affected_hosts"], 2
        )

    def test_raw_records_unchanged(self):
        records = sample_records()
        snapshot = copy.deepcopy(records)
        normalize_technologies(records)
        self.assertEqual(records, snapshot)

    def test_duplicate_tech_per_host_counted_once(self):
        records = [
            {
                "host": "a.example.com",
                "url": "http://a.example.com",
                "tech": ["IIS:8.5", "IIS:8.5"],
            }
        ]
        result = normalize_technologies(records)
        self.assertEqual(result[0]["affected_hosts"], 1)


class TestLegacyTechnology(unittest.TestCase):
    def test_legacy_versions_flagged_review_only(self):
        self.assertTrue(is_legacy_technology("IIS", "8.5"))
        self.assertTrue(is_legacy_technology("Microsoft ASP.NET", "2.0.50727"))
        self.assertTrue(is_legacy_technology("PHP", "7.1.26"))

    def test_current_or_unknown_versions_not_flagged(self):
        self.assertFalse(is_legacy_technology("IIS", "10.0"))
        self.assertFalse(is_legacy_technology("Microsoft ASP.NET", None))
        self.assertFalse(is_legacy_technology("Windows Server", None))
        self.assertFalse(is_legacy_technology("PHP", "8.2.1"))


if __name__ == "__main__":
    unittest.main()
