"""Data-driven takeover provider database: bundled integrity,
per-provider confirmation, external merge and loader failures."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from reconx.modules import takeover_verification as tv


def _example_host(fingerprint):
    pattern = fingerprint.cname_patterns[0]
    host = pattern.replace("*", "host")
    if host.startswith("."):
        host = "user" + host
    return host


def _candidate(cname_target):
    return {
        "subdomain": "app.example.com",
        "cname_target": cname_target,
        "sources": ["cname_analysis"],
        "status": "CNAME_FOUND",
        "evidence": [{
            "subdomain": "app.example.com",
            "source": "cname_analysis",
            "cname_target": cname_target,
        }],
    }


def _fetcher(body, status=404, headers=None):
    def fetch(url, timeout=None, max_bytes=None):
        return {
            "url": url, "status": status,
            "headers": headers or {},
            "body": body.encode() if isinstance(body, str) else body,
            "error": None,
        }
    return fetch


class TestBundledDatabase(unittest.TestCase):
    def test_all_providers_have_required_fields(self):
        names = [fp.provider for fp in tv.FINGERPRINTS]
        self.assertEqual(len(names), len(set(names)), "duplicate providers")
        self.assertGreaterEqual(len(names), 27)
        for fp in tv.FINGERPRINTS:
            with self.subTest(provider=fp.provider):
                self.assertTrue(fp.cname_patterns)
                self.assertTrue(fp.body_markers or fp.header_markers)
                self.assertTrue(all(fp.body_markers))
                self.assertIn(fp.confidence, ("high", "medium", "low"))
                self.assertTrue(fp.reference.startswith("http"))

    def test_upstream_verified_additions_present(self):
        names = {fp.provider for fp in tv.FINGERPRINTS}
        for expected in ("vercel", "wordpress_com", "webflow", "helpjuice",
                         "helpscout_docs", "jetbrains_youtrack", "ngrok"):
            self.assertIn(expected, names)

    def test_each_provider_matches_own_suffix_and_rejects_lookalike(self):
        for fp in tv.FINGERPRINTS:
            with self.subTest(provider=fp.provider):
                host = _example_host(fp)
                self.assertTrue(fp.matches_provider(host), host)
                self.assertFalse(
                    fp.matches_provider(host + ".evil.com"), host)

    def test_each_provider_confirms_on_its_first_marker(self):
        for fp in tv.FINGERPRINTS:
            if not fp.body_markers:
                continue
            with self.subTest(provider=fp.provider):
                check = tv.verify_candidate(
                    _candidate(_example_host(fp)),
                    fetcher=_fetcher(f"prefix {fp.body_markers[0]} suffix"),
                )
                self.assertEqual(check["result"], "CONFIRMED")
                self.assertEqual(check["provider"], fp.provider)
                self.assertEqual(check["matched"], fp.body_markers[0])

    def test_wrong_provider_marker_does_not_confirm(self):
        # Vercel CNAME + S3 marker: provider match alone (or marker
        # alone) must never confirm.
        s3 = next(fp for fp in tv.FINGERPRINTS if fp.provider == "aws_s3")
        check = tv.verify_candidate(
            _candidate("user.vercel-dns.com"),
            fetcher=_fetcher(s3.body_markers[0]),
        )
        self.assertEqual(check["result"], "NOT_CONFIRMED")


class TestLoaderMerge(unittest.TestCase):
    def _write(self, tmp, data):
        path = Path(tmp) / "providers.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def test_external_replaces_by_provider_and_appends(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, {"providers": [
                {"provider": "github_pages",
                 "cname_patterns": [".github.io"],
                 "body_markers": ["NEW MARKER"]},
                {"provider": "custom_co",
                 "cname_patterns": [".custom.example"],
                 "body_markers": ["custom gone"]},
            ]})
            fingerprints, info = tv.load_fingerprints_with_info(path)
        by_name = {fp.provider: fp for fp in fingerprints}
        self.assertEqual(by_name["github_pages"].body_markers, ("NEW MARKER",))
        self.assertIn("custom_co", by_name)
        self.assertEqual(len(fingerprints), len(tv.FINGERPRINTS) + 1)
        self.assertTrue(info["external_used"])
        self.assertEqual(info["external_providers"], 2)

    def test_malformed_external_falls_back_to_bundled(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text("{not json", encoding="utf-8")
            fingerprints, info = tv.load_fingerprints_with_info(path)
        self.assertEqual(len(fingerprints), len(tv.FINGERPRINTS))
        self.assertIsNotNone(info["error"])
        self.assertFalse(info["external_used"])

    def test_missing_external_file_falls_back(self):
        fingerprints, info = tv.load_fingerprints_with_info(
            "/definitely/not/here.json")
        self.assertEqual(len(fingerprints), len(tv.FINGERPRINTS))
        self.assertIsNotNone(info["error"])

    def test_invalid_entries_are_skipped_not_fatal(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, [
                {"provider": "", "cname_patterns": [".x.io"],
                 "body_markers": ["y"]},
                {"provider": "empty_marker",
                 "cname_patterns": [".x.io"], "body_markers": [""]},
                {"provider": "ok_co", "cname_patterns": [".ok.io"],
                 "body_markers": ["gone"]},
            ])
            fingerprints, info = tv.load_fingerprints_with_info(path)
        names = {fp.provider for fp in fingerprints}
        self.assertIn("ok_co", names)
        self.assertNotIn("empty_marker", names)
        self.assertEqual(info["skipped_entries"], 2)

    def test_env_var_selects_external_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, {"providers": [
                {"provider": "env_co", "cname_patterns": [".env.io"],
                 "body_markers": ["gone"]},
            ]})
            with patch.dict(os.environ,
                            {tv.PROVIDERS_ENV_VAR: str(path)}):
                fingerprints = tv.load_fingerprints()
        self.assertIn("env_co", {fp.provider for fp in fingerprints})


class TestStatusAndHeaderGates(unittest.TestCase):
    def test_status_code_gate(self):
        fp = tv.TakeoverFingerprint(
            provider="gated_co",
            cname_patterns=(".gated.example",),
            body_markers=("gone away",),
            status_codes=(404,),
            confidence="medium",
            reference="https://example.com/docs",
        )
        candidate = _candidate("user.gated.example")
        mismatch = tv.verify_candidate(
            candidate, fetcher=_fetcher("gone away", status=200),
            fingerprints=(fp,))
        self.assertEqual(mismatch["result"], "NOT_CONFIRMED")
        match = tv.verify_candidate(
            candidate, fetcher=_fetcher("gone away", status=404),
            fingerprints=(fp,))
        self.assertEqual(match["result"], "CONFIRMED")
        self.assertEqual(match["provider_confidence"], "medium")

    def test_header_marker_gate(self):
        fp = tv.TakeoverFingerprint(
            provider="header_co",
            cname_patterns=(".header.example",),
            body_markers=(),
            header_markers=(("x-custom-host", "not-configured"),),
        )
        candidate = _candidate("user.header.example")
        check = tv.verify_candidate(
            candidate,
            fetcher=_fetcher(
                "generic page",
                headers={"x-custom-host": "Host not-configured here"}),
            fingerprints=(fp,))
        self.assertEqual(check["result"], "CONFIRMED")
        self.assertEqual(check["matched"], "not-configured")


if __name__ == "__main__":
    unittest.main()
