"""Katana: effective flags, timeout semantics and crawl diagnostics."""

import json
import subprocess
import unittest
from unittest.mock import patch

from reconx.modules.web import crawl as crawl_mod
from reconx.modules.web.scope import WebScope


def _record(url, method="GET", status=200):
    return json.dumps({
        "request": {"endpoint": url, "method": method},
        "response": {"status_code": status, "headers": {
            "content_type": "text/html",
        }},
    })


class _FakeProcess:
    def __init__(self, stdout, stderr="", final_returncode=0,
                 timeout_first=False):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = None
        self._final_returncode = final_returncode
        self._timeout_first = timeout_first
        self._first = True
        self.pid = 4242

    def communicate(self, timeout=None):
        if self._first and self._timeout_first:
            self._first = False
            raise subprocess.TimeoutExpired(cmd="katana", timeout=timeout)
        if self.returncode is None:
            self.returncode = self._final_returncode
        return self.stdout, self.stderr


class TestKatanaDiagnostics(unittest.TestCase):
    def _run(self, process):
        commands = []

        def fake_popen(command, **_kwargs):
            commands.append(command)
            return process

        scope = WebScope("https://example.com", resolve_hostnames=False)
        with patch.object(crawl_mod.shutil, "which",
                          return_value="/usr/bin/katana"), \
                patch.object(crawl_mod.subprocess, "Popen",
                             side_effect=fake_popen), \
                patch.object(crawl_mod.os, "killpg", return_value=None):
            result = crawl_mod.run_katana(
                scope, ["https://example.com/"],
                depth=2, max_pages=50, concurrency=5,
                crawl_timeout=30,
            )
        return result, commands

    def test_effective_flags_are_used(self):
        _, commands = self._run(_FakeProcess(""))
        command = commands[0]
        for flag in ("-jc", "-xhr", "-fsu", "-fst", "-retry"):
            self.assertIn(flag, command)
        self.assertNotIn("-jsl", command)
        self.assertNotIn("-aff", command)

    def test_timeout_with_output_keeps_data_and_is_not_an_error(self):
        stdout = "\n".join([
            _record("https://example.com/a", method="GET"),
            _record("https://example.com/b", method="POST"),
            _record("https://example.com/a", method="GET"),
        ])
        result, _ = self._run(_FakeProcess(
            stdout, final_returncode=-15, timeout_first=True,
        ))
        self.assertTrue(result["timed_out"])
        self.assertTrue(result["partial"])
        self.assertIsNone(result["error"])
        self.assertEqual(result["url_count"], 2)
        self.assertEqual(result["duplicates"], 1)
        self.assertEqual(result["lines_total"], 3)
        self.assertEqual(result["urls_with_method"], 2)
        self.assertTrue(result["terminated"])
        self.assertEqual(result["returncode"], -15)
        self.assertIn("wall-clock limit", result["detail"])

    def test_timeout_without_output_is_an_error(self):
        result, _ = self._run(_FakeProcess(
            "", final_returncode=-15, timeout_first=True,
        ))
        self.assertEqual(result["error"], "KATANA_TIMEOUT")
        self.assertTrue(result["timed_out"])

    def test_nonzero_exit_is_reported_with_stderr(self):
        result, _ = self._run(_FakeProcess(
            _record("https://example.com/a"), stderr="boom: bad flag",
            final_returncode=2,
        ))
        self.assertEqual(result["error"], "KATANA_EXIT_NONZERO")
        self.assertTrue(result["partial"])
        self.assertEqual(result["url_count"], 1)
        self.assertIn("bad flag", result["detail"])

    def test_success_has_no_error_and_full_counters(self):
        stdout = "\n".join([
            _record("https://example.com/a"),
            _record("https://example.com/out", status=200),
        ])
        result, _ = self._run(_FakeProcess(stdout))
        self.assertIsNone(result["error"])
        self.assertFalse(result["partial"])
        self.assertEqual(result["dropped_out_of_scope"], 0)
        self.assertEqual(result["malformed_lines"], 0)
        self.assertEqual(result["url_count"], 2)


if __name__ == "__main__":
    unittest.main()
