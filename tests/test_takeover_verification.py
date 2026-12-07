"""Active takeover verification tests (no network)."""

import contextlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from reconx.modules import dns_analysis
from reconx.modules.takeover_verification import (
    CHECK_CONFIRMED,
    CHECK_NOT_CONFIRMED,
    CHECK_SKIPPED,
    _fetch_with_redirects,
    skip_verification,
    verify_candidate,
    verify_candidates,
)


def candidate(
    cname_target=None,
    *,
    subdomain="foo.example.com",
    sources=None,
    evidence=None,
    status=None,
):
    if status is None:
        status = (
            "CNAME_FOUND" if cname_target else "NEEDS_MANUAL_VALIDATION"
        )
    return {
        "subdomain": subdomain,
        "cname_target": cname_target,
        "sources": list(
            sources
            or (["cname_analysis"] if cname_target else ["subzy"])
        ),
        "status": status,
        "evidence": list(evidence or []),
    }


def page(status=200, body="", headers=None, error=None):
    return {
        "status": status,
        "headers": dict(headers or {}),
        "body": body.encode("utf-8"),
        "error": error,
    }


class RecordingFetcher:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def __call__(self, url, timeout=None, max_bytes=None):
        self.calls.append(url)
        response = self.responses.get(url)
        if response is None:
            raise AssertionError(f"unexpected fetch: {url}")
        if isinstance(response, Exception):
            raise response
        result = dict(response)
        result.setdefault("url", url)
        return result


class TestFingerprintMatching(unittest.TestCase):
    def fingerprint(self, provider):
        from reconx.modules.takeover_verification import FINGERPRINTS

        return next(
            item for item in FINGERPRINTS if item.provider == provider
        )

    def test_s3_endpoint_variants_match(self):
        s3 = self.fingerprint("aws_s3")
        self.assertTrue(
            s3.matches_provider("bucket.s3.amazonaws.com")
        )
        self.assertTrue(
            s3.matches_provider(
                "bucket.s3-website-us-east-1.amazonaws.com"
            )
        )
        self.assertTrue(
            s3.matches_provider(
                "bucket.s3-website.us-east-2.amazonaws.com"
            )
        )
        self.assertTrue(
            s3.matches_provider(
                "bucket.s3.us-west-2.amazonaws.com"
            )
        )
        self.assertTrue(
            s3.matches_provider(
                "bucket.s3.dualstack.us-east-1.amazonaws.com"
            )
        )

    def test_lookalike_domains_do_not_match(self):
        s3 = self.fingerprint("aws_s3")
        github = self.fingerprint("github_pages")
        self.assertFalse(s3.matches_provider("foo.s3.evil.com"))
        self.assertFalse(
            github.matches_provider("user.github.io.evil.com")
        )


class TestVerifyCandidate(unittest.TestCase):
    def test_github_pages_fingerprint_confirms(self):
        fetcher = RecordingFetcher(
            {
                "https://foo.example.com/": page(
                    404, "There isn't a GitHub Pages site here."
                )
            }
        )

        result = verify_candidates(
            [candidate("user.github.io")], fetcher=fetcher
        )[0]

        self.assertTrue(result["active_takeover"])
        self.assertEqual(result["status"], "CONFIRMED_TAKEOVER")
        check = result["active_takeover_check"]
        self.assertEqual(check["result"], CHECK_CONFIRMED)
        self.assertEqual(check["provider"], "github_pages")
        self.assertEqual(check["http_status"], 404)
        self.assertIn("GitHub Pages site here", check["matched"])
        self.assertEqual(fetcher.calls, ["https://foo.example.com/"])

    def test_no_fingerprint_match_stays_candidate(self):
        fetcher = RecordingFetcher(
            {"https://foo.example.com/": page(200, "<html>welcome</html>")}
        )

        result = verify_candidates(
            [candidate("user.github.io")], fetcher=fetcher
        )[0]

        self.assertFalse(result["active_takeover"])
        self.assertEqual(result["status"], "CNAME_FOUND")
        check = result["active_takeover_check"]
        self.assertEqual(check["result"], CHECK_NOT_CONFIRMED)
        self.assertEqual(check["reason"], "NO_FINGERPRINT_MATCH")
        self.assertEqual(fetcher.calls, ["https://foo.example.com/"])

    def test_nxdomain_target_skips_http(self):
        evidence = [
            {
                "subdomain": "foo.example.com",
                "cname_target": "gone.example.net",
                "potential_dangling": True,
                "target_failure_reason": "NXDOMAIN",
            }
        ]
        fetcher = RecordingFetcher({})

        result = verify_candidates(
            [
                candidate(
                    "gone.example.net",
                    evidence=evidence,
                    status="POTENTIAL_TAKEOVER",
                )
            ],
            fetcher=fetcher,
        )[0]

        self.assertFalse(result["active_takeover"])
        self.assertEqual(result["status"], "POTENTIAL_TAKEOVER")
        self.assertEqual(
            result["active_takeover_check"]["reason"], "TARGET_NXDOMAIN"
        )
        self.assertEqual(fetcher.calls, [])

    def test_unknown_provider_skips_http(self):
        # Real Subzy false positive: sendgrid.net CNAME reported as
        # Cargo Collective.  The provider gate rejects the marker.
        fetcher = RecordingFetcher(
            {
                "https://foo.example.com/": page(
                    200, "If you're moving your domain away from Cargo"
                )
            }
        )

        result = verify_candidates(
            [candidate("sendgrid.net")], fetcher=fetcher
        )[0]

        self.assertFalse(result["active_takeover"])
        self.assertEqual(
            result["active_takeover_check"]["reason"], "PROVIDER_UNKNOWN"
        )
        self.assertEqual(fetcher.calls, [])

    def test_http_fallback_after_tls_error(self):
        fetcher = RecordingFetcher(
            {
                "https://foo.example.com/": page(
                    None, error="TLS_ERROR"
                ),
                "http://foo.example.com/": page(
                    404, "NoSuchBucket"
                ),
            }
        )

        result = verify_candidates(
            [candidate("bucket.s3.amazonaws.com")], fetcher=fetcher
        )[0]

        self.assertTrue(result["active_takeover"])
        check = result["active_takeover_check"]
        self.assertEqual(check["provider"], "aws_s3")
        self.assertEqual(check["url"], "http://foo.example.com/")
        self.assertEqual(
            fetcher.calls,
            ["https://foo.example.com/", "http://foo.example.com/"],
        )

    def test_timeout_reports_reason(self):
        fetcher = RecordingFetcher(
            {
                "https://foo.example.com/": page(
                    None, error="TIMEOUT"
                ),
                "http://foo.example.com/": page(
                    None, error="TIMEOUT"
                ),
            }
        )

        result = verify_candidates(
            [candidate("user.github.io")], fetcher=fetcher
        )[0]

        self.assertFalse(result["active_takeover"])
        self.assertEqual(
            result["active_takeover_check"]["reason"], "TIMEOUT"
        )

    def test_missing_hostname_is_skipped(self):
        check = verify_candidate({"subdomain": ""})

        self.assertEqual(check["result"], CHECK_SKIPPED)
        self.assertEqual(check["reason"], "NO_HOSTNAME")


class TestRedirectPolicy(unittest.TestCase):
    def test_cross_host_redirect_is_refused(self):
        fetcher = RecordingFetcher(
            {
                "https://foo.example.com/": page(
                    302,
                    headers={"location": "https://evil.example.net/"},
                )
            }
        )

        result = _fetch_with_redirects(
            "https://foo.example.com/", fetch=fetcher
        )

        self.assertEqual(result["error"], "CROSS_HOST_REDIRECT")
        self.assertEqual(fetcher.calls, ["https://foo.example.com/"])

    def test_same_host_redirect_is_followed(self):
        fetcher = RecordingFetcher(
            {
                "https://foo.example.com/": page(
                    302, headers={"location": "/landing"}
                ),
                "https://foo.example.com/landing": page(
                    200, "landed"
                ),
            }
        )

        result = _fetch_with_redirects(
            "https://foo.example.com/", fetch=fetcher
        )

        self.assertEqual(result["status"], 200)
        self.assertEqual(result["body"], b"landed")
        self.assertEqual(
            fetcher.calls,
            [
                "https://foo.example.com/",
                "https://foo.example.com/landing",
            ],
        )


class TestBatchChecks(unittest.TestCase):
    def test_order_and_fields_are_preserved(self):
        fetcher = RecordingFetcher(
            {
                "https://a.example.com/": page(
                    404, "There isn't a GitHub Pages site here"
                ),
                "https://b.example.com/": page(200, "hello"),
            }
        )
        candidates = [
            candidate(
                "a.github.io", subdomain="a.example.com",
                status="CNAME_FOUND",
            ),
            candidate(
                "b.herokuapp.com", subdomain="b.example.com",
                status="CNAME_FOUND",
            ),
        ]

        results = verify_candidates(candidates, fetcher=fetcher)

        self.assertEqual(
            [item["subdomain"] for item in results],
            ["a.example.com", "b.example.com"],
        )
        self.assertEqual(
            [item["active_takeover"] for item in results], [True, False]
        )
        for item in results:
            self.assertIn("active_takeover", item)
            self.assertIn("active_takeover_check", item)
        self.assertEqual(
            results[0]["active_takeover_check"]["result"], CHECK_CONFIRMED
        )
        self.assertEqual(
            results[1]["active_takeover_check"]["result"],
            CHECK_NOT_CONFIRMED,
        )

    def test_one_bad_candidate_does_not_abort_batch(self):
        fetcher = RecordingFetcher(
            {
                "https://a.example.com/": {
                    "status": 200,
                    "headers": {},
                    "body": "not-bytes",
                    "error": None,
                },
                "https://b.example.com/": page(
                    404, "There isn't a GitHub Pages site here"
                ),
            }
        )
        candidates = [
            candidate("a.github.io", subdomain="a.example.com"),
            candidate("b.github.io", subdomain="b.example.com"),
        ]

        results = verify_candidates(candidates, fetcher=fetcher)

        self.assertFalse(results[0]["active_takeover"])
        self.assertEqual(
            results[0]["active_takeover_check"]["reason"],
            "VERIFICATION_ERROR",
        )
        self.assertTrue(results[1]["active_takeover"])

    def test_skip_verification_issues_no_requests(self):
        results = skip_verification(
            [candidate("user.github.io")], reason="DISABLED_BY_FLAG"
        )

        self.assertFalse(results[0]["active_takeover"])
        check = results[0]["active_takeover_check"]
        self.assertEqual(check["result"], CHECK_SKIPPED)
        self.assertEqual(check["reason"], "DISABLED_BY_FLAG")
        self.assertEqual(results[0]["status"], "CNAME_FOUND")


class TestDnsAnalysisIntegration(unittest.TestCase):
    dns_record = {
        "subdomain": "foo.example.com",
        "A": ["192.0.2.1"],
        "AAAA": [],
        "CNAME": ["user.github.io"],
        "status": "CNAME_FOUND",
        "errors": [],
        "failure_reason": None,
    }
    cname_result = {
        "subdomain": "foo.example.com",
        "cname_target": "user.github.io",
        "target_status": "DNS_RESOLVED",
        "target_failure_reason": None,
        "target_A": ["192.0.2.10"],
        "target_AAAA": [],
        "target_CNAME": [],
        "potential_dangling": False,
    }

    def run_analysis(self, tmp, *, fake_fetch=None,
                     skip_active_takeover=False):
        apex = {
            "domain": "example.com",
            "NS": ["ns.example.com"],
            "MX": [],
            "TXT": [],
            "SOA": [],
            "CAA": [],
            "errors": [],
        }
        patches = [
            patch.object(
                dns_analysis, "resolve_dns",
                return_value=self.dns_record,
            ),
            patch.object(
                dns_analysis, "inspect_cname",
                return_value=[self.cname_result],
            ),
            patch.object(
                dns_analysis, "resolve_apex_records",
                return_value=apex,
            ),
            patch.object(
                dns_analysis, "detect_wildcard",
                return_value=False,
            ),
            patch.object(
                dns_analysis, "run_subzy",
                return_value={
                    "status": "SKIPPED",
                    "results": [],
                    "error": "NO_TARGETS",
                },
            ),
        ]
        if fake_fetch is not None:
            patches.append(
                patch(
                    "reconx.modules.takeover_verification.fetch_page",
                    fake_fetch,
                )
            )
        with contextlib.ExitStack() as stack:
            for item in patches:
                stack.enter_context(item)
            return dns_analysis.run_dns_analysis(
                "example.com",
                ["foo.example.com"],
                output_dir=tmp,
                skip_active_takeover=skip_active_takeover,
            )

    def test_confirmed_candidate_is_written_and_counted(self):
        def fake_fetch(url, timeout=None, max_bytes=None):
            return {
                "url": url,
                "status": 404,
                "headers": {},
                "body": b"There isn't a GitHub Pages site here",
                "error": None,
            }

        with tempfile.TemporaryDirectory() as tmp:
            data = self.run_analysis(tmp, fake_fetch=fake_fetch)
            candidates = json.loads(
                (Path(tmp) / "takeover_candidates.json").read_text()
            )
            summary = json.loads(
                (Path(tmp) / "dns_summary.json").read_text()
            )

        self.assertTrue(data["takeover_candidates"][0]["active_takeover"])
        self.assertEqual(
            data["takeover_candidates"][0]["status"],
            "CONFIRMED_TAKEOVER",
        )
        self.assertTrue(candidates[0]["active_takeover"])
        self.assertEqual(summary["confirmed_takeovers"], 1)
        self.assertEqual(summary["active_takeover_status"], "COMPLETED")

    def test_skip_flag_marks_checks_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = self.run_analysis(
                tmp, skip_active_takeover=True
            )
            summary = json.loads(
                (Path(tmp) / "dns_summary.json").read_text()
            )

        candidate = data["takeover_candidates"][0]
        self.assertFalse(candidate["active_takeover"])
        self.assertEqual(candidate["status"], "CNAME_FOUND")
        self.assertEqual(
            candidate["active_takeover_check"]["result"], CHECK_SKIPPED
        )
        self.assertEqual(
            candidate["active_takeover_check"]["reason"],
            "DISABLED_BY_FLAG",
        )
        self.assertEqual(summary["confirmed_takeovers"], 0)
        self.assertEqual(summary["active_takeover_status"], "SKIPPED")


if __name__ == "__main__":
    unittest.main()
