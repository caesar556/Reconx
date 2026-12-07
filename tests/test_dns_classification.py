"""DNS failure classification tests.

Resolver responses are fully mocked (patched dnspython Resolver):
no network, no active scanning.  SERVFAIL/REFUSED are raised the
way dnspython really surfaces them -- as NoNameservers errors after
every configured nameserver failed.
"""

import unittest
from unittest.mock import patch

import dns.exception
import dns.resolver

from reconx.modules.dns_analysis import (
    apex_collection_status,
    classify_failure,
    dns_failure_statistics,
    inspect_cname,
    resolve_dns,
)


class FakeResponse:
    def __init__(self, rcode):
        self._rcode = rcode

    def rcode(self):
        return self._rcode


class FakeAnswers:
    def __init__(self, values=(), rcode=0, nameserver="192.0.2.53"):
        self._values = list(values)
        self.rrset = object() if values else None
        self.response = FakeResponse(rcode)
        self.nameserver = nameserver

    def __iter__(self):
        return iter(self._values)


def make_resolver_class(behavior):
    """Resolver class whose resolve() delegates to behavior(name, type)."""

    class FakeResolver:
        timeout = None
        lifetime = None

        def resolve(self, qname, rdtype, raise_on_no_answer=False):
            return behavior(qname, rdtype)

    return FakeResolver


class FakeRequest:
    question = "host.example.com. A IN"


def no_nameservers(*rcodes):
    errors = [
        (f"192.0.2.{53 + i}", False, 53, rcode, FakeResponse(rcodes[i]))
        for i, rcode in enumerate(rcodes)
    ]
    return dns.resolver.NoNameservers(
        request=FakeRequest(), errors=errors
    )


class TestResolveDnsClassification(unittest.TestCase):
    def resolve_with(self, behavior, host="host.example.com"):
        with patch(
            "reconx.modules.dns_analysis.dns.resolver.Resolver",
            make_resolver_class(behavior),
        ):
            return resolve_dns(host)

    def test_nxdomain(self):
        def behavior(name, rdtype):
            raise dns.resolver.NXDOMAIN()

        result = self.resolve_with(behavior)
        self.assertEqual(result["status"], "DNS_UNRESOLVED")
        self.assertEqual(result["failure_reason"], "NXDOMAIN")

    def test_timeout(self):
        def behavior(name, rdtype):
            raise dns.exception.Timeout()

        result = self.resolve_with(behavior)
        self.assertEqual(result["failure_reason"], "TIMEOUT")

    def test_servfail_from_all_nameservers(self):
        def behavior(name, rdtype):
            raise no_nameservers("SERVFAIL", "SERVFAIL")

        result = self.resolve_with(behavior)
        self.assertEqual(result["failure_reason"], "SERVFAIL")
        # Per-resolver detail preserved for debugging.
        servers = {
            item["nameserver"] for item in result["resolver_errors"]
        }
        self.assertEqual(servers, {"192.0.2.53", "192.0.2.54"})
        self.assertTrue(
            all(
                item.get("category") == "SERVFAIL"
                for item in result["resolver_errors"]
                if item.get("category")
            )
        )

    def test_refused(self):
        def behavior(name, rdtype):
            if rdtype == "A":
                raise no_nameservers("REFUSED")
            raise dns.resolver.NoAnswer()

        result = self.resolve_with(behavior)
        self.assertEqual(result["failure_reason"], "REFUSED")

    def test_no_answer_when_name_exists_without_records(self):
        def behavior(name, rdtype):
            return FakeAnswers([])  # rrset None, NOERROR

        result = self.resolve_with(behavior)
        self.assertEqual(result["failure_reason"], "NO_ANSWER")

    def test_other_for_generic_dnsexception(self):
        def behavior(name, rdtype):
            raise dns.exception.DNSException("something odd")

        result = self.resolve_with(behavior)
        self.assertEqual(result["failure_reason"], "OTHER")

    def test_servfail_on_a_does_not_fail_host_resolving_via_cname(self):
        # Final-outcome rule: one type/resolver failing must not
        # classify the host when another attempt succeeds.
        def behavior(name, rdtype):
            if rdtype == "A":
                raise no_nameservers("SERVFAIL")
            if rdtype == "CNAME":
                return FakeAnswers(["target.example.net."])
            return FakeAnswers([])  # AAAA no answer

        result = self.resolve_with(behavior)
        self.assertEqual(result["status"], "CNAME_FOUND")
        self.assertIsNone(result["failure_reason"])
        self.assertEqual(result["CNAME"], ["target.example.net"])

    def test_timeout_on_aaaa_does_not_fail_resolved_a(self):
        def behavior(name, rdtype):
            if rdtype == "A":
                return FakeAnswers(["192.0.2.10"])
            if rdtype == "AAAA":
                raise dns.exception.Timeout()
            return FakeAnswers([])

        result = self.resolve_with(behavior)
        self.assertEqual(result["status"], "DNS_RESOLVED")
        self.assertIsNone(result["failure_reason"])

    def test_rcode_answer_servfail(self):
        # A resolver mock that returns an Answer carrying SERVFAIL
        # instead of raising must still classify correctly.
        def behavior(name, rdtype):
            return FakeAnswers([], rcode=2)  # SERVFAIL

        result = self.resolve_with(behavior)
        self.assertEqual(result["failure_reason"], "SERVFAIL")

    def test_precedence_nxdomain_wins(self):
        self.assertEqual(
            classify_failure(["TIMEOUT", "SERVFAIL", "NXDOMAIN"]),
            "NXDOMAIN",
        )
        self.assertEqual(
            classify_failure(["TIMEOUT", "REFUSED"]), "REFUSED"
        )


class TestDnsFailureStatistics(unittest.TestCase):
    def test_invariants_and_zero_division(self):
        records = [
            {"subdomain": "a.example.com", "status": "DNS_RESOLVED",
             "A": ["192.0.2.1"], "AAAA": [], "CNAME": [], "errors": [],
             "failure_reason": None},
            {"subdomain": "b.example.com", "status": "DNS_UNRESOLVED",
             "A": [], "AAAA": [], "CNAME": [], "errors": ["NXDOMAIN"],
             "failure_reason": "NXDOMAIN"},
            {"subdomain": "c.example.com", "status": "DNS_UNRESOLVED",
             "A": [], "AAAA": [], "CNAME": [], "errors": ["TIMEOUT"],
             "failure_reason": "TIMEOUT"},
            # Duplicate host must not double-count.
            {"subdomain": "c.example.com", "status": "DNS_UNRESOLVED",
             "A": [], "AAAA": [], "CNAME": [], "errors": ["TIMEOUT"],
             "failure_reason": "TIMEOUT"},
        ]
        stats = dns_failure_statistics(records)
        self.assertEqual(stats["total_subdomains"], 3)
        self.assertEqual(
            stats["dns_resolved"] + stats["dns_unresolved"], 3
        )
        self.assertEqual(
            sum(stats["failure_reasons"].values()),
            stats["dns_unresolved"],
        )
        self.assertEqual(stats["failure_reasons"]["NXDOMAIN"], 1)
        self.assertEqual(stats["resolution_rate"], 33.33)

        empty = dns_failure_statistics([])
        self.assertEqual(empty["resolution_rate"], 0.0)
        self.assertEqual(empty["dns_resolved"], 0)
        self.assertEqual(empty["dns_unresolved"], 0)


class TestCnameDanglingNxdomainOnly(unittest.TestCase):
    def test_timeout_target_is_not_dangling(self):
        dns_records = [
            {
                "subdomain": "alias.example.com",
                "A": [], "AAAA": [], "CNAME": ["gone.example.net"],
                "status": "CNAME_FOUND", "errors": [],
                "failure_reason": None,
            },
            {
                "subdomain": "slow.example.com",
                "A": [], "AAAA": [], "CNAME": ["slow.example.net"],
                "status": "CNAME_FOUND", "errors": [],
                "failure_reason": None,
            },
        ]
        cache = {
            "gone.example.net": {
                "subdomain": "gone.example.net", "A": [], "AAAA": [],
                "CNAME": [], "status": "DNS_UNRESOLVED",
                "errors": ["NXDOMAIN"], "failure_reason": "NXDOMAIN",
            },
            "slow.example.net": {
                "subdomain": "slow.example.net", "A": [], "AAAA": [],
                "CNAME": [], "status": "DNS_UNRESOLVED",
                "errors": ["TIMEOUT"], "failure_reason": "TIMEOUT",
            },
        }

        def behavior(name, rdtype):
            # Retry path: keep both unresolved (NXDOMAIN definitive,
            # timeout still unresolved after retry).
            if name.endswith("gone.example.net"):
                raise dns.resolver.NXDOMAIN()
            raise dns.exception.Timeout()

        with patch(
            "reconx.modules.dns_analysis.dns.resolver.Resolver",
            make_resolver_class(behavior),
        ):
            results = inspect_cname(dns_records, cache=dict(cache))

        by_subdomain = {item["subdomain"]: item for item in results}
        self.assertTrue(by_subdomain["alias.example.com"]["potential_dangling"])
        self.assertEqual(
            by_subdomain["alias.example.com"]["target_failure_reason"],
            "NXDOMAIN",
        )
        self.assertFalse(by_subdomain["slow.example.com"]["potential_dangling"])
        self.assertEqual(
            by_subdomain["slow.example.com"]["target_failure_reason"],
            "TIMEOUT",
        )


class TestApexCollectionStatus(unittest.TestCase):
    def test_no_answer_only_is_completed(self):
        # A domain without a CAA record answers NO_ANSWER: that is a
        # successful collection, not a partial one.
        apex = {"NS": ["ns.example.com"], "CAA": [], "errors": ["NO_ANSWER"]}
        self.assertEqual(apex_collection_status(apex), "COMPLETED")

    def test_errors_with_records_is_partial(self):
        apex = {"NS": ["ns.example.com"], "errors": ["SERVFAIL"]}
        self.assertEqual(apex_collection_status(apex), "PARTIAL")

    def test_errors_without_records_is_failed(self):
        apex = {"NS": [], "errors": ["TIMEOUT"]}
        self.assertEqual(apex_collection_status(apex), "FAILED")


if __name__ == "__main__":
    unittest.main()
