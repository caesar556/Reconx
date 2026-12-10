"""External-tool version probing (non-fatal diagnostics)."""

import subprocess
import unittest
from unittest.mock import patch

from reconx.utils import tool_probe


class TestExtractVersion(unittest.TestCase):
    def test_projectdiscovery_banner_picks_inf_line(self):
        text = (
            "__    __  __       _  __\n"
            " |  \\/  |/ _| _ __ (_)\\/\n"
            "\x1b[34m[INF] Current Version: v1.13.0\x1b[0m\n"
        )
        self.assertEqual(
            tool_probe._extract_version(text),
            "[INF] Current Version: v1.13.0",
        )

    def test_error_line_is_not_a_version(self):
        self.assertIsNone(tool_probe._extract_version(
            "Error: unknown shorthand flag: 'v' in -version\n"
        ))

    def test_bare_version_line(self):
        self.assertEqual(
            tool_probe._extract_version("v2.17.0\n"), "v2.17.0"
        )

    def test_help_dump_without_version_line(self):
        help_text = "\n".join(f"flag {i} does things" for i in range(30))
        self.assertIsNone(tool_probe._extract_version(help_text))


class TestProbeToolVersion(unittest.TestCase):
    def test_missing_binary(self):
        with patch.object(tool_probe.shutil, "which", return_value=None):
            result = tool_probe.probe_tool_version("definitely-not-a-tool")
        self.assertFalse(result["available"])
        self.assertEqual(result["error"], "NOT_FOUND")
        self.assertIsNone(result["version"])

    def test_version_parsed_from_stdout(self):
        def fake_run(command, **_kwargs):
            return subprocess.CompletedProcess(
                command, 0, stdout="[INF] Current Version: v9.9.9\n"
            )

        with patch.object(tool_probe.shutil, "which",
                          return_value="/usr/bin/httpx"), \
                patch.object(tool_probe.subprocess, "run",
                             side_effect=fake_run) as run:
            result = tool_probe.probe_tool_version("httpx")
        self.assertTrue(result["available"])
        self.assertEqual(result["version"], "[INF] Current Version: v9.9.9")
        self.assertEqual(run.call_args.args[0], ["httpx", "-version"])

    def test_probe_failure_never_raises(self):
        with patch.object(tool_probe.shutil, "which",
                          return_value="/usr/bin/httpx"), \
                patch.object(tool_probe.subprocess, "run",
                             side_effect=RuntimeError("mock exploded")):
            result = tool_probe.probe_tool_version("httpx")
        self.assertTrue(result["available"])
        self.assertIsNone(result["version"])

    def test_subzy_uses_version_subcommand_first(self):
        with patch.object(tool_probe.shutil, "which",
                          return_value="/usr/bin/subzy"), \
                patch.object(tool_probe.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess(
                ["subzy", "version"], 0,
                stdout="subzy version: v1.2.0\n",
            )
            result = tool_probe.probe_tool_version("subzy")
        self.assertEqual(run.call_args.args[0], ["subzy", "version"])
        self.assertEqual(result["version"], "subzy version: v1.2.0")


class TestStderrTail(unittest.TestCase):
    def test_collapses_and_truncates(self):
        self.assertEqual(tool_probe.stderr_tail("a\n\n b\t c"), "a b c")
        self.assertEqual(len(tool_probe.stderr_tail("x" * 500)), 300)

    def test_bytes_input(self):
        self.assertEqual(tool_probe.stderr_tail(b"boom"), "boom")

    def test_none(self):
        self.assertEqual(tool_probe.stderr_tail(None), "")


if __name__ == "__main__":
    unittest.main()
