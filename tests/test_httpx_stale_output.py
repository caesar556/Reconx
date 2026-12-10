"""HTTPX stale-output invalidation and partial-failure behavior."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from reconx.modules.http_probe import run_httpx
from reconx.utils.execution_status import ModuleExecutionTracker
from reconx.utils.output_manager import HTTP_ARTIFACTS


class _FakeProcess:
    returncode = 0
    pid = 4242

    def __init__(self, stdout=""):
        self._stdout = stdout

    def communicate(self, input=None, timeout=None):
        return self._stdout, ""


class _TimeoutProcess(_FakeProcess):
    def communicate(self, input=None, timeout=None):
        raise subprocess.TimeoutExpired(cmd="httpx", timeout=timeout)

    def wait(self, timeout=None):
        return 0


class TestHttpxStaleOutput(unittest.TestCase):
    def _seed_stale(self, output: Path) -> None:
        for name in HTTP_ARTIFACTS.values():
            (output / name).write_text("stale\n")

    def test_failed_phase_leaves_no_previous_results(self):
        tracker = ModuleExecutionTracker()
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "example.com" / "http"
            output.mkdir(parents=True)
            self._seed_stale(output)
            unrelated = (
                Path(tmp) / "example.com" / "dns" / "dns.json"
            )
            unrelated.parent.mkdir(parents=True, exist_ok=True)
            unrelated.write_text("{}")

            with patch(
                "reconx.modules.http_probe.subprocess.Popen",
                side_effect=FileNotFoundError("httpx not found"),
            ):
                live = run_httpx(
                    ["a.example.com"],
                    output_dir=output,
                    execution_tracker=tracker,
                )

            for name in HTTP_ARTIFACTS.values():
                self.assertFalse((output / name).exists(), name)
            # An unrelated phase's output is preserved.
            self.assertTrue(unrelated.exists())
        self.assertEqual(live, [])
        self.assertEqual(
            tracker.to_dict()["http_probe"]["status"], "FAILED"
        )

    def test_timed_out_phase_leaves_no_empty_current_artifacts(self):
        tracker = ModuleExecutionTracker()
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            self._seed_stale(output)
            with patch(
                "reconx.modules.http_probe.subprocess.Popen",
                return_value=_TimeoutProcess(),
            ), patch("reconx.modules.http_probe.os.killpg"):
                live = run_httpx(
                    ["a.example.com"],
                    output_dir=output,
                    execution_tracker=tracker,
                )

            for name in HTTP_ARTIFACTS.values():
                self.assertFalse((output / name).exists(), name)

        self.assertEqual(live, [])
        status = tracker.to_dict()["http_probe"]
        self.assertEqual(status["status"], "FAILED")
        self.assertIn("timed out", status["error"])

    def test_partial_batch_failure_preserves_successful_results(self):
        record = {
            "url": "http://a.example.com",
            "host": "a.example.com",
            "scheme": "http",
            "status_code": 200,
            "title": "ok",
            "tech": [],
        }
        tracker = ModuleExecutionTracker()
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            with patch(
                "reconx.modules.http_probe.subprocess.Popen",
                side_effect=[
                    _FakeProcess(json.dumps(record) + "\n"),
                    _TimeoutProcess(),
                ],
            ), patch("reconx.modules.http_probe.os.killpg"), patch(
                "reconx.modules.http_probe.probe_tool_version",
                return_value={
                    "binary": "httpx", "available": True,
                    "version": "v1", "error": None,
                },
            ):
                live = run_httpx(
                    ["a.example.com", "b.example.com"],
                    batch_size=1,
                    output_dir=output,
                    execution_tracker=tracker,
                )

            saved = json.loads(
                (output / HTTP_ARTIFACTS["httpx"]).read_text()
            )
            live_hosts = (output / HTTP_ARTIFACTS["live_hosts"]).read_text()

        self.assertEqual(saved, [record])
        self.assertIn("http://a.example.com [200]", live_hosts)
        self.assertNotIn("b.example.com", live_hosts)
        self.assertEqual(live, ["http://a.example.com [200]"])
        status = tracker.to_dict()["http_probe"]
        self.assertEqual(status["status"], "PARTIAL")
        self.assertIn("timed out", status["error"])

    def test_current_results_replace_stale_ones(self):
        record = {
            "url": "http://a.example.com",
            "host": "a.example.com",
            "scheme": "http",
            "status_code": 200,
            "title": "ok",
            "tech": [],
        }
        tracker = ModuleExecutionTracker()
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            self._seed_stale(output)
            with patch(
                "reconx.modules.http_probe.subprocess.Popen",
                return_value=_FakeProcess(json.dumps(record) + "\n"),
            ):
                live = run_httpx(
                    ["a.example.com"],
                    output_dir=output,
                    domain="example.com",
                    execution_tracker=tracker,
                )
            saved = json.loads(
                (output / HTTP_ARTIFACTS["httpx"]).read_text()
            )
            live_hosts = (output / HTTP_ARTIFACTS["live_hosts"]).read_text()

        self.assertEqual(len(live), 1)
        self.assertEqual(saved, [record])
        self.assertIn("http://a.example.com [200]", live_hosts)
        self.assertEqual(
            tracker.to_dict()["http_probe"]["status"], "COMPLETED"
        )


if __name__ == "__main__":
    unittest.main()
