"""Bounded DNS execution, resolver reuse and wildcard detection."""

import threading
import time
import unittest
from unittest.mock import patch

from reconx.modules import dns_analysis as dns_mod


class _Answers:
    def __init__(self, values=()):
        self._values = list(values)
        self.rrset = object() if values else None
        self.response = None
        self.nameserver = None

    def __iter__(self):
        return iter(self._values)


class TestResolverReuse(unittest.TestCase):
    def test_one_resolver_per_worker_not_per_hostname(self):
        created = []

        class CountingResolver:
            def __init__(self):
                created.append(threading.get_ident())

            def resolve(self, qname, rdtype, raise_on_no_answer=False):
                return _Answers(["192.0.2.10"])

        with patch.object(
            dns_mod.dns.resolver, "Resolver", CountingResolver
        ):
            results = dns_mod._resolve_parallel(
                [f"h{index}.example.com" for index in range(8)],
                workers=2,
                timeout=1.0,
            )

        self.assertEqual(len(results), 8)
        # Two workers => at most two resolver instances, not one per host.
        self.assertLessEqual(len(created), 2)
        self.assertGreaterEqual(len(created), 1)


class TestDnsConcurrencyLimit(unittest.TestCase):
    def test_worker_bound_is_never_exceeded(self):
        lock = threading.Lock()
        state = {"active": 0, "max": 0}

        def fake_resolve(name, timeout=None):
            with lock:
                state["active"] += 1
                state["max"] = max(state["max"], state["active"])
            time.sleep(0.02)
            with lock:
                state["active"] -= 1
            return {
                "subdomain": name, "A": [], "AAAA": [], "CNAME": [],
                "status": "DNS_UNRESOLVED", "errors": ["NXDOMAIN"],
                "failure_reason": "NXDOMAIN", "resolver_errors": [],
            }

        with patch.object(dns_mod, "resolve_dns", side_effect=fake_resolve):
            results = dns_mod._resolve_parallel(
                [f"h{index}.example.com" for index in range(12)],
                workers=3,
                timeout=1.0,
            )

        self.assertEqual(len(results), 12)
        self.assertLessEqual(state["max"], 3)
        self.assertGreaterEqual(state["max"], 2)


class TestWildcardDetection(unittest.TestCase):
    def _run(self, resolved):
        calls = []
        lock = threading.Lock()
        state = {"active": 0, "max": 0}

        def fake_resolve(name, timeout=None):
            with lock:
                calls.append(name)
                state["active"] += 1
                state["max"] = max(state["max"], state["active"])
            time.sleep(0.02)
            with lock:
                state["active"] -= 1
            return {
                "subdomain": name, "A": [], "AAAA": [], "CNAME": [],
                "status": (
                    "DNS_RESOLVED" if resolved else "DNS_UNRESOLVED"
                ),
                "errors": [] if resolved else ["NXDOMAIN"],
                "failure_reason": None if resolved else "NXDOMAIN",
                "resolver_errors": [],
            }

        with patch.object(dns_mod, "resolve_dns", side_effect=fake_resolve):
            detected = dns_mod.detect_wildcard("example.com", timeout=1.0)
        return detected, calls, state["max"]

    def test_wildcard_short_circuits_after_first_probe(self):
        detected, calls, max_active = self._run(resolved=True)
        self.assertTrue(detected)
        # A resolved probe proves the wildcard: no second query is sent.
        self.assertEqual(len(calls), 1)
        self.assertEqual(max_active, 1)

    def test_no_wildcard_when_probes_do_not_resolve(self):
        detected, calls, max_active = self._run(resolved=False)
        self.assertFalse(detected)
        self.assertEqual(len(calls), 2)
        # Probes stay sequential so target query volume never increases.
        self.assertEqual(max_active, 1)


class TestCnameCacheReuse(unittest.TestCase):
    def test_cached_target_is_not_resolved_again(self):
        dns_records = [
            {
                "subdomain": "alias.example.com",
                "A": [], "AAAA": [], "CNAME": ["target.example.net"],
                "status": "CNAME_FOUND", "errors": [],
                "failure_reason": None,
            },
        ]
        cache = {
            "target.example.net": {
                "subdomain": "target.example.net",
                "A": ["192.0.2.20"], "AAAA": [], "CNAME": [],
                "status": "DNS_RESOLVED", "errors": [],
                "failure_reason": None,
            }
        }

        with patch.object(
            dns_mod,
            "resolve_dns",
            side_effect=AssertionError("cached target was re-resolved"),
        ):
            results = dns_mod.inspect_cname(dns_records, cache=cache)

        self.assertEqual(len(results), 1)
        self.assertFalse(results[0]["potential_dangling"])
        self.assertEqual(results[0]["target_A"], ["192.0.2.20"])


if __name__ == "__main__":
    unittest.main()
