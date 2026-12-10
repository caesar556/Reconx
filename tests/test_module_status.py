"""Tests for execution statuses across modules (all mocked, no I/O)."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from reconx.utils.execution_status import (
    COMPLETED,
    FAILED,
    PARTIAL,
    SKIPPED,
    ModuleExecutionTracker,
)


class TestModuleExecutionTracker(unittest.TestCase):
    def test_completed_module_shape(self):
        tracker = ModuleExecutionTracker()
        tracker.start("http_probe")
        tracker.complete("http_probe")

        entry = tracker.to_dict()["http_probe"]
        self.assertEqual(entry["status"], COMPLETED)
        self.assertIsNotNone(entry["started_at"])
        self.assertIsNotNone(entry["finished_at"])
        self.assertIsInstance(entry["duration_seconds"], float)
        self.assertGreaterEqual(entry["duration_seconds"], 0.0)
        self.assertIsNone(entry["error"])

    def test_skipped_is_never_completed(self):
        tracker = ModuleExecutionTracker()
        tracker.skip("subzy")

        entry = tracker.to_dict()["subzy"]
        self.assertEqual(entry["status"], SKIPPED)
        self.assertNotEqual(entry["status"], COMPLETED)
        self.assertEqual(entry["duration_seconds"], 0.0)
        self.assertIsNone(entry["error"])

    def test_failed_preserves_error_detail(self):
        tracker = ModuleExecutionTracker()
        tracker.start("dns_analysis")
        tracker.fail("dns_analysis", RuntimeError("dnspython missing"))

        entry = tracker.to_dict()["dns_analysis"]
        self.assertEqual(entry["status"], FAILED)
        self.assertEqual(entry["error"], "dnspython missing")
        self.assertIsNotNone(entry["finished_at"])

    def test_partial_preserves_error_detail(self):
        tracker = ModuleExecutionTracker()
        tracker.start("subdomain_enum")
        tracker.partial("subdomain_enum", "assetfinder failed")

        entry = tracker.to_dict()["subdomain_enum"]
        self.assertEqual(entry["status"], PARTIAL)
        self.assertEqual(entry["error"], "assetfinder failed")

    def test_unfinished_module_is_not_reported_completed(self):
        tracker = ModuleExecutionTracker()
        tracker.start("http_probe")

        entry = tracker.to_dict()["http_probe"]
        self.assertNotEqual(entry["status"], COMPLETED)
        self.assertEqual(entry["status"], PARTIAL)
        self.assertIsNotNone(entry["error"])

    def test_has_final_status(self):
        tracker = ModuleExecutionTracker()
        self.assertFalse(tracker.has_final_status("dns_analysis"))
        tracker.skip("dns_analysis")
        self.assertTrue(tracker.has_final_status("dns_analysis"))
        self.assertEqual(tracker.status_of("dns_analysis"), SKIPPED)


class TestSubdomainEnumRollup(unittest.TestCase):
    def _run_enum(self, tracker, assetfinder_fails):
        from reconx.modules import subdomains as sub_mod

        def fake_run(cmd, **kwargs):
            tool = cmd[0]
            if tool == "sort":
                names = set()
                for path in [p for p in cmd[1:] if not p.startswith("-")]:
                    names.update(Path(path).read_text().splitlines())
                kwargs["stdout"].write("\n".join(sorted(names)))
                return subprocess.CompletedProcess(cmd, 0)
            if tool == "assetfinder" and assetfinder_fails:
                raise subprocess.CalledProcessError(1, cmd)
            return subprocess.CompletedProcess(
                cmd, 0, stdout=f"{tool}.example.com\n"
            )

        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(sub_mod.subprocess, "run", side_effect=fake_run):
                with patch.object(
                    sub_mod, "fetch_crtsh_subdomains",
                    return_value={"crt.example.com"},
                ):
                    return sub_mod.run_subdomain_enum(
                        "example.com",
                        output_dir=Path(tmp),
                        execution_tracker=tracker,
                    )

    def test_partial_when_one_source_fails(self):
        tracker = ModuleExecutionTracker()
        result = self._run_enum(tracker, assetfinder_fails=True)
        statuses = tracker.to_dict()
        self.assertEqual(statuses["subfinder"]["status"], COMPLETED)
        self.assertEqual(statuses["assetfinder"]["status"], FAILED)
        self.assertEqual(statuses["subdomain_enum"]["status"], PARTIAL)
        self.assertIn("assetfinder", statuses["subdomain_enum"]["error"])
        self.assertEqual(
            result, {"subfinder.example.com", "crt.example.com"}
        )

    def test_completed_when_all_sources_succeed(self):
        tracker = ModuleExecutionTracker()
        self._run_enum(tracker, assetfinder_fails=False)
        self.assertEqual(
            tracker.to_dict()["subdomain_enum"]["status"], COMPLETED
        )


class _FakeHttpxProcess:
    def __init__(self, stdout="", timeout=False, returncode=0):
        self._stdout = stdout
        self._timeout = timeout
        self.returncode = returncode
        self.pid = 4242

    def communicate(self, input=None, timeout=None):
        if self._timeout:
            raise subprocess.TimeoutExpired("httpx", timeout)
        return self._stdout, ""

    def wait(self, timeout=None):
        return self.returncode


class TestHttpProbeTrackerAndSans(unittest.TestCase):
    def test_missing_httpx_is_failed_not_empty_success(self):
        from reconx.modules.http_probe import run_httpx

        tracker = ModuleExecutionTracker()
        with tempfile.TemporaryDirectory() as tmp:
            with patch(
                "reconx.modules.http_probe.subprocess.Popen",
                side_effect=FileNotFoundError("httpx not found"),
            ):
                live = run_httpx(
                    ["a.example.com"],
                    output_dir=Path(tmp),
                    execution_tracker=tracker,
                )
        self.assertEqual(live, [])
        entry = tracker.to_dict()["http_probe"]
        self.assertEqual(entry["status"], FAILED)
        self.assertIn("httpx not found", entry["error"])

    def test_successful_probe_completed_and_writes_interesting_json(self):
        from reconx.modules.http_probe import run_httpx

        record = {
            "url": "http://a.example.com",
            "host": "a.example.com",
            "scheme": "http",
            "status_code": 500,
            "title": "Internal Server Error",
            "tech": ["IIS:8.5"],
        }
        tracker = ModuleExecutionTracker()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            with patch(
                "reconx.modules.http_probe.subprocess.Popen",
                return_value=_FakeHttpxProcess(
                    stdout=json.dumps(record) + "\n"
                ),
            ):
                live = run_httpx(
                    ["a.example.com"],
                    output_dir=out,
                    domain="example.com",
                    execution_tracker=tracker,
                )
            self.assertEqual(len(live), 1)
            self.assertEqual(
                tracker.to_dict()["http_probe"]["status"], COMPLETED
            )
            self.assertTrue((out / "interesting_hosts.json").exists())
            self.assertTrue((out / "cert_sans.json").exists())
            txt = (out / "interesting_hosts.txt").read_text()
            self.assertIn("signals=HTTP_500", txt)

    def test_batch_timeout_after_records_is_partial(self):
        from reconx.modules.http_probe import run_httpx

        record = {
            "url": "http://a.example.com",
            "host": "a.example.com",
            "scheme": "http",
            "status_code": 200,
            "title": "ok",
            "tech": [],
        }
        processes = iter(
            [
                _FakeHttpxProcess(stdout=json.dumps(record) + "\n"),
                _FakeHttpxProcess(timeout=True),
            ]
        )
        tracker = ModuleExecutionTracker()
        with tempfile.TemporaryDirectory() as tmp:
            with patch(
                "reconx.modules.http_probe.subprocess.Popen",
                side_effect=lambda *a, **k: next(processes),
            ), patch(
                "reconx.modules.http_probe.probe_tool_version",
                return_value={
                    "binary": "httpx", "available": True,
                    "version": "v1", "error": None,
                },
            ):
                run_httpx(
                    ["a.example.com", "b.example.com"],
                    batch_size=1,
                    output_dir=Path(tmp),
                    execution_tracker=tracker,
                )
        entry = tracker.to_dict()["http_probe"]
        self.assertEqual(entry["status"], PARTIAL)
        self.assertIn("timed out", entry["error"])

    def test_san_provenance_preserved_per_host(self):
        from reconx.modules import http_probe

        details = {
            "a.example.com": (
                {"shared.example.com", "only-a.example.com",
                 "outside.example.net"},
                {"subject": "CN=a.example.com"},
            ),
            "b.example.com": (
                {"shared.example.com"},
                {"subject": "CN=b.example.com"},
            ),
        }
        records = [
            {"url": "https://a.example.com", "scheme": "https"},
            {"url": "https://b.example.com", "scheme": "https"},
        ]
        with patch.object(
            http_probe.shutil, "which", return_value="/usr/bin/openssl"
        ):
            with patch.object(
                http_probe, "_cert_details_for_host",
                side_effect=lambda host, port=443: details[host],
            ):
                unique, provenance = http_probe._harvest_cert_sans_detailed(
                    records, "example.com"
                )
        self.assertEqual(
            unique, ["only-a.example.com", "shared.example.com"]
        )
        self.assertEqual(
            [(r["hostname"], r["discovered_from"]) for r in provenance],
            [
                ("only-a.example.com", "a.example.com"),
                ("shared.example.com", "a.example.com"),
                ("shared.example.com", "b.example.com"),
            ],
        )
        self.assertEqual(
            provenance[1]["certificate"], {"subject": "CN=a.example.com"}
        )
        self.assertTrue(
            all(r["source"] == "cert_san" for r in provenance)
        )


if __name__ == "__main__":
    unittest.main()
