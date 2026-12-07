"""Per-host intelligence merge tests (all data mocked fixtures)."""

import unittest

from reconx.utils.intelligence import (
    build_host_intelligence,
    build_interesting_hosts,
    validate_cert_san_records,
)


class TestBuildHostIntelligence(unittest.TestCase):
    def setUp(self):
        self.sources = {
            "TESTASP.example.com.": ["subfinder"],
            "api.example.com": ["crtsh"],
            "knownsan.example.com": ["crtsh"],
        }
        self.dns_records = [
            {
                "subdomain": "testasp.example.com",
                "A": ["192.0.2.10"],
                "AAAA": [],
                "CNAME": [],
                "status": "DNS_RESOLVED",
                "errors": [],
                "failure_reason": None,
            },
            {
                "subdomain": "api.example.com",
                "A": [],
                "AAAA": [],
                "CNAME": ["svc.example.net"],
                "status": "CNAME_FOUND",
                "errors": [],
                "failure_reason": None,
            },
            {
                # No failure_reason field: derivation from errors.
                "subdomain": "dead.example.com",
                "A": [],
                "AAAA": [],
                "CNAME": [],
                "status": "DNS_UNRESOLVED",
                "errors": ["NXDOMAIN"],
            },
        ]
        self.httpx_records = [
            {
                "url": "http://testasp.example.com",
                "host": "testasp.example.com",
                "status_code": 500,
                "title": "Internal Server Error",
                "webserver": "Microsoft-IIS/8.5",
                "host_ip": "192.0.2.10",
                "tech": ["IIS:8.5", "Microsoft ASP.NET:2.0.50727"],
            },
            {
                "url": "https://api.example.com/login",
                "host": "api.example.com",
                "status_code": 200,
                "title": "Sign in",
                "webserver": "nginx",
                "tech": ["nginx"],
            },
        ]
        self.san_records = [
            {
                "hostname": "hidden.example.com",
                "source": "cert_san",
                "discovered_from": "api.example.com",
                "certificate": {"subject": "CN=api.example.com"},
            },
            {
                "hostname": "knownsan.example.com",
                "source": "cert_san",
                "discovered_from": "api.example.com",
                "certificate": {"subject": "CN=api.example.com"},
            },
            {
                "hostname": "other.example.net",
                "source": "cert_san",
                "discovered_from": "api.example.com",
                "certificate": {},
            },
        ]
        self.hosts = build_host_intelligence(
            self.sources,
            self.dns_records,
            self.httpx_records,
            self.san_records,
            domain="example.com",
        )
        self.by_host = {h["hostname"]: h for h in self.hosts}

    def test_missing_sources_do_not_discard_or_invent_data(self):
        # DNS-only host: no HTTP invented.
        dead = self.by_host["dead.example.com"]
        self.assertIsNone(dead["http"])
        self.assertEqual(dead["dns"]["failure_reason"], "NXDOMAIN")
        self.assertEqual(dead["technologies"], [])
        self.assertEqual(dead["classification"], "INFO")

        # HTTP-only data still merged for api host without A records.
        api = self.by_host["api.example.com"]
        self.assertEqual(api["dns"]["cname"], ["svc.example.net"])
        self.assertEqual(api["http"]["status_code"], 200)
        self.assertIn("crtsh", api["sources"])

    def test_hostname_normalization_merges_records(self):
        self.assertIn("testasp.example.com", self.by_host)
        host = self.by_host["testasp.example.com"]
        self.assertEqual(host["sources"], ["subfinder"])
        self.assertEqual(host["dns"]["a"], ["192.0.2.10"])

    def test_signals_and_review_classification(self):
        host = self.by_host["testasp.example.com"]
        self.assertIn("HTTP_500", host["signals"])
        self.assertIn("LEGACY_TECHNOLOGY", host["signals"])
        self.assertEqual(host["classification"], "REVIEW")

        api = self.by_host["api.example.com"]
        self.assertIn("AUTH_ADMIN_TITLE", api["signals"])
        self.assertEqual(api["classification"], "REVIEW")

    def test_san_out_of_scope_excluded_and_provenance_kept(self):
        self.assertNotIn("other.example.net", self.by_host)
        hidden = self.by_host["hidden.example.com"]
        self.assertIn("cert_san", hidden["sources"])
        self.assertIn("SSL_SAN_DISCOVERY", hidden["signals"])
        self.assertEqual(hidden["classification"], "REVIEW")
        self.assertEqual(
            hidden["ssl"]["provenance"][0]["discovered_from"],
            "api.example.com",
        )
        self.assertEqual(
            hidden["ssl"]["provenance"][0]["certificate"],
            {"subject": "CN=api.example.com"},
        )
        # A SAN already known passively is not a new discovery.
        known = self.by_host["knownsan.example.com"]
        self.assertNotIn("SSL_SAN_DISCOVERY", known["signals"])
        self.assertEqual(known["classification"], "INFO")
        self.assertIn("cert_san", known["sources"])
        # The serving host records which SANs its certificate carries.
        api = self.by_host["api.example.com"]
        self.assertEqual(
            api["ssl"]["cert_sans"],
            ["hidden.example.com", "knownsan.example.com"],
        )

    def test_interesting_hosts_include_reasons(self):
        interesting = build_interesting_hosts(self.hosts)
        names = {entry["hostname"] for entry in interesting}
        self.assertEqual(
            names,
            {"testasp.example.com", "api.example.com", "hidden.example.com"},
        )
        for entry in interesting:
            self.assertTrue(entry["reasons"])
            self.assertEqual(entry["reasons"], entry["signals"])
            self.assertNotIn("vulnerable", str(entry).lower())


class TestValidateCertSanRecords(unittest.TestCase):
    def test_scope_dedup_and_wildcard(self):
        records = [
            {"hostname": "*.example.com", "discovered_from": "a.example.com"},
            {"hostname": "dup.example.com", "discovered_from": "a.example.com"},
            {"hostname": "dup.example.com", "discovered_from": "a.example.com"},
            {"hostname": "dup.example.com", "discovered_from": "b.example.com"},
            {"hostname": "evil.example.net", "discovered_from": "a.example.com"},
            {"hostname": "no-dot", "discovered_from": "a.example.com"},
        ]
        validated = validate_cert_san_records(records, domain="example.com")
        self.assertEqual(
            [(r["hostname"], r["discovered_from"]) for r in validated],
            [
                ("example.com", "a.example.com"),
                ("dup.example.com", "a.example.com"),
                ("dup.example.com", "b.example.com"),
            ],
        )


if __name__ == "__main__":
    unittest.main()
