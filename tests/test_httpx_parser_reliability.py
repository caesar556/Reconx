"""httpx output-parser reliability: malformed lines never crash or
invent hosts, stderr is surfaced, timed-out batches are salvaged."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from reconx.modules.http_probe import run_httpx
from reconx.utils.execution_status import ModuleExecutionTracker

_PROBE = {
    "binary": "httpx", "available": True, "version": "v1", "error": None,
}
_RECORD = {
    "url": "http://a.example.com", "host": "a.example.com",
    "scheme": "http", "status_code": 200, "title": "ok", "tech": [],
}


class _FakeProcess:
    pid = 4242

    def __init__(self, stdout="", stderr="", returncode=0, timeout=False,
                 timeout_stdout=b""):
        self._stdout = stdout
        self._stderr = stderr
        self.returncode = returncode
        self._timeout = timeout
        self._timeout_stdout = timeout_stdout

    def communicate(self, input=None, timeout=None):
        if self._timeout:
            raise subprocess.TimeoutExpired(
                "httpx", timeout, output=self._timeout_stdout
            )
        return self._stdout, self._stderr

    def wait(self, timeout=None):
        return self.returncode


class TestHttpxParserReliability(unittest.TestCase):
    def _run(self, processes):
        tracker = ModuleExecutionTracker()
        iterator = iter(processes)
        with tempfile.TemporaryDirectory() as tmp:
            with patch(
                "reconx.modules.http_probe.probe_tool_version",
                return_value=dict(_PROBE),
            ), patch(
                "reconx.modules.http_probe.subprocess.Popen",
                side_effect=lambda *a, **k: next(iterator),
            ), patch("reconx.modules.http_probe.os.killpg"):
                live = run_httpx(
                    ["a.example.com"],
                    output_dir=Path(tmp),
                    domain="example.com",
                    execution_tracker=tracker,
                    skip_cert_sans=True,
                )
        return live, tracker.to_dict()["http_probe"]

    def test_non_dict_json_lines_are_malformed_not_a_crash(self):
        stdout = "\n".join([
            '"just a string"',
            "123",
            "[1, 2, 3]",
            json.dumps(_RECORD),
        ])
        live, entry = self._run([_FakeProcess(stdout=stdout)])
        self.assertEqual(live, ["http://a.example.com [200]"])
        self.assertEqual(entry["status"], "PARTIAL")
        self.assertIn("MALFORMED_OUTPUT", entry["error"])
        self.assertEqual(entry["details"]["malformed_lines"], 3)
        self.assertEqual(entry["details"]["tool"]["version"], "v1")

    def test_junk_text_line_is_malformed_not_a_fake_host(self):
        stdout = "!!! not a host !!!\n" + json.dumps(_RECORD)
        live, entry = self._run([_FakeProcess(stdout=stdout)])
        self.assertEqual(live, ["http://a.example.com [200]"])
        self.assertEqual(entry["details"]["malformed_lines"], 1)

    def test_plain_url_line_fallback_still_works(self):
        live, entry = self._run([
            _FakeProcess(stdout="https://a.example.com\n")
        ])
        self.assertEqual(live, ["https://a.example.com"])
        self.assertEqual(entry["status"], "COMPLETED")

    def test_nonzero_exit_surfaces_stderr_and_keeps_records(self):
        stdout = json.dumps(_RECORD)
        live, entry = self._run([_FakeProcess(
            stdout=stdout, stderr="flag --nope is deprecated",
            returncode=2,
        )])
        self.assertEqual(live, ["http://a.example.com [200]"])
        self.assertEqual(entry["status"], "PARTIAL")
        self.assertIn("flag --nope is deprecated", entry["error"])

    def test_timeout_salvages_partial_stdout(self):
        salvaged = (json.dumps(_RECORD) + "\n").encode()
        live, entry = self._run([_FakeProcess(
            timeout=True, timeout_stdout=salvaged, returncode=-9,
        )])
        self.assertEqual(live, ["http://a.example.com [200]"])
        self.assertEqual(entry["status"], "PARTIAL")
        self.assertIn("timed out", entry["error"])


if __name__ == "__main__":
    unittest.main()
