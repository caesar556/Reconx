"""SAN indexing: one pass over certificate records, same relationships."""

import unittest
from unittest.mock import patch

from reconx.utils import intelligence as intel


class _CountingList(list):
    iterations = 0

    def __iter__(self):
        type(self).iterations += 1
        return super().__iter__()


class TestSanIndexing(unittest.TestCase):
    def test_san_records_are_scanned_once_not_per_host(self):
        sans = _CountingList([
            {
                "hostname": f"san{index}.example.com",
                "source": "cert_san",
                "discovered_from": f"serving{index % 5}.example.com",
                "certificate": {},
            }
            for index in range(120)
        ])
        sources = {
            f"host{index}.example.com": ["subfinder"]
            for index in range(50)
        }
        with patch.object(
            intel, "validate_cert_san_records", return_value=sans
        ):
            intel.build_host_intelligence(sources, domain="example.com")

        # Old implementation rescanned all SANs twice per host (>= 100
        # iterations).  Indexed lookup needs a single pass.
        self.assertLessEqual(_CountingList.iterations, 3)

    def test_relationships_and_attribution_are_preserved(self):
        san_records = [
            {
                "hostname": "shared.example.com",
                "source": "cert_san",
                "discovered_from": "a.example.com",
                "certificate": {"subject": "CN=a"},
            },
            {
                "hostname": "shared.example.com",
                "source": "cert_san",
                "discovered_from": "b.example.com",
                "certificate": {"subject": "CN=b"},
            },
            {
                "hostname": "only-a.example.com",
                "source": "cert_san",
                "discovered_from": "a.example.com",
                "certificate": {},
            },
        ]
        hosts = intel.build_host_intelligence(
            {
                "a.example.com": ["httpx_input"],
                "b.example.com": ["httpx_input"],
            },
            [], [], san_records, domain="example.com"
        )
        by_host = {host["hostname"]: host for host in hosts}

        self.assertEqual(
            by_host["a.example.com"]["ssl"]["cert_sans"],
            ["only-a.example.com", "shared.example.com"],
        )
        self.assertEqual(
            [
                record["discovered_from"]
                for record in by_host["shared.example.com"]["ssl"]["provenance"]
            ],
            ["a.example.com", "b.example.com"],
        )
        self.assertEqual(
            by_host["shared.example.com"]["ssl"]["discovered_from"],
            ["a.example.com", "b.example.com"],
        )


if __name__ == "__main__":
    unittest.main()
