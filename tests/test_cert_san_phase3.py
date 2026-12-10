"""Phase 3 certificate SANs: explicit ports, failure counting,
limit semantics preserved, coverage reporting."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from reconx.modules import http_probe
from reconx.utils.argparse_types import port_list


def _record(host, port=None):
    url = f"https://{host}" + (f":{port}" if port else "")
    record = {"url": url, "scheme": "https", "host": host}
    if port:
        record["port"] = port
    return record


class TestPortListParsing(unittest.TestCase):
    def test_parse_dedup_and_order(self):
        self.assertEqual(port_list("443, 8443,443"), (443, 8443))

    def test_invalid_rejected(self):
        import argparse
        for bad in ("", "abc", "0", "70000", "443,xyz"):
            with self.assertRaises(argparse.ArgumentTypeError):
                port_list(bad)


class TestCertTargets(unittest.TestCase):
    def test_default_port_only(self):
        records = [_record("a.example.com"), _record("b.example.com", 8443)]
        self.assertEqual(
            http_probe._cert_targets(records, (443,)),
            [("a.example.com", 443)],
        )

    def test_explicit_additional_port(self):
        records = [_record("a.example.com"), _record("b.example.com", 8443)]
        self.assertEqual(
            http_probe._cert_targets(records, (443, 8443)),
            [("a.example.com", 443), ("b.example.com", 8443)],
        )

    def test_http_records_never_targets(self):
        records = [{"url": "http://a.example.com", "scheme": "http"}]
        self.assertEqual(http_probe._cert_targets(records, (443,)), [])


class TestCertDetailsOkFlag(unittest.TestCase):
    def _run_with(self, s_client_result, x509_result=None):
        calls = []

        def fake_run(command, **kwargs):
            calls.append(command)
            if "s_client" in command:
                return s_client_result
            return x509_result

        with patch.object(http_probe.subprocess, "run",
                          side_effect=fake_run):
            return http_probe._cert_details_for_host("a.example.com", 8443), calls

    def test_success_parses_sans_and_marks_ok(self):
        pem = "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----"
        s_client = subprocess.CompletedProcess(
            ["openssl"], 0, stdout=f"subject=x\n{pem}\n")
        x509 = subprocess.CompletedProcess(
            ["openssl"], 0,
            stdout="subject=CN=a.example.com\nDNS:a.example.com, DNS:www.example.com\n")
        (names, meta, ok), calls = self._run_with(s_client, x509)
        self.assertTrue(ok)
        self.assertEqual(names, {"a.example.com", "www.example.com"})
        self.assertIn("a.example.com:8443", calls[0])

    def test_no_certificate_is_failure(self):
        s_client = subprocess.CompletedProcess(
            ["openssl"], 1, stdout="no peer certificate available\n")
        (_names, _meta, ok), _calls = self._run_with(s_client)
        self.assertFalse(ok)

    def test_timeout_is_failure(self):
        def raising(command, **_kwargs):
            raise subprocess.TimeoutExpired(command, 8)

        with patch.object(http_probe.subprocess, "run",
                          side_effect=raising):
            _names, _meta, ok = http_probe._cert_details_for_host(
                "a.example.com")
        self.assertFalse(ok)


class TestHarvestCoverageStats(unittest.TestCase):
    def test_failed_certificates_counted_separately(self):
        stats = {}

        def fake_details(host, port=443):
            if host.startswith("bad"):
                return set(), {}, False
            return {f"san.{host}"}, {}, True

        records = [
            _record("good1.example.com"), _record("bad1.example.com"),
            _record("good2.example.com"),
        ]
        with patch.object(http_probe.shutil, "which",
                          return_value="/usr/bin/openssl"), \
                patch.object(http_probe, "_cert_details_for_host",
                             side_effect=fake_details):
            names, _prov = http_probe._harvest_cert_sans_detailed(
                records, "example.com", stats=stats)
        self.assertEqual(stats["hosts"], 3)
        self.assertEqual(stats["processed"], 3)
        self.assertEqual(stats["failed"], 1)
        self.assertEqual(len(names), 2)

    def test_limit_zero_is_unlimited_and_positive_caps_certificates(self):
        def fake_details(host, port=443):
            return {f"san.{host}"}, {}, True

        records = [_record(f"h{i}.example.com") for i in range(4)]
        with patch.object(http_probe.shutil, "which",
                          return_value="/usr/bin/openssl"), \
                patch.object(http_probe, "_cert_details_for_host",
                             side_effect=fake_details):
            stats_all = {}
            http_probe._harvest_cert_sans_detailed(
                records, "example.com", limit=0, stats=stats_all)
            stats_lim = {}
            http_probe._harvest_cert_sans_detailed(
                records, "example.com", limit=2, stats=stats_lim)
        self.assertEqual(stats_all["processed"], 4)
        self.assertEqual(stats_all["skipped"], 0)
        self.assertEqual(stats_lim["processed"], 2)
        self.assertEqual(stats_lim["skipped"], 2)


class TestRunHttpxCertStatuses(unittest.TestCase):
    def _run(self, fake_details):
        import json as _json

        record = {
            "url": "https://a.example.com", "host": "a.example.com",
            "scheme": "https", "status_code": 200, "title": "ok",
            "tech": [],
        }

        class FakeProcess:
            returncode = 0
            pid = 1

            def communicate(self, input=None, timeout=None):
                return _json.dumps(record) + "\n", ""

        from reconx.utils.execution_status import ModuleExecutionTracker
        tracker = ModuleExecutionTracker()
        with tempfile.TemporaryDirectory() as tmp:
            with patch(
                "reconx.modules.http_probe.probe_tool_version",
                return_value={"binary": "httpx", "available": True,
                              "version": "v1", "error": None},
            ), patch(
                "reconx.modules.http_probe.subprocess.Popen",
                return_value=FakeProcess(),
            ), patch.object(
                http_probe.shutil, "which", return_value="/usr/bin/openssl"
            ), patch.object(
                http_probe, "_cert_details_for_host",
                side_effect=fake_details,
            ):
                http_probe.run_httpx(
                    ["a.example.com"], output_dir=Path(tmp),
                    domain="example.com", execution_tracker=tracker,
                )
        return tracker.to_dict()["cert_sans"]

    def test_partial_when_a_certificate_fails(self):
        entry = self._run(lambda host, port=443: (set(), {}, False))
        # Single processed cert, failed: phase FAILED (nothing harvested).
        self.assertEqual(entry["status"], "FAILED")
        self.assertIn("CERT_SAN_ALL_FAILED", entry["error"])
        self.assertEqual(entry["details"]["failed"], 1)
        self.assertEqual(entry["details"]["processed"], 1)

    def test_completed_with_coverage_details(self):
        entry = self._run(lambda host, port=443: ({"a.example.com"}, {}, True))
        self.assertEqual(entry["status"], "COMPLETED")
        self.assertEqual(entry["details"]["san_names"], 1)
        self.assertEqual(entry["details"]["ports"], [443])


if __name__ == "__main__":
    unittest.main()
