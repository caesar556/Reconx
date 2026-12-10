"""Subfinder/assetfinder output handling: scope filtering, malformed
counting, stderr surfacing and failure diagnostics sidecars."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from reconx.modules import subdomains as sub_mod
from reconx.utils.execution_status import ModuleExecutionTracker

_PROBE = {
    "binary": "x", "available": True, "version": "v1", "error": None,
}


class TestNormalizeSourceLines(unittest.TestCase):
    def test_scope_filter_and_counters(self):
        stats = {}
        names = sub_mod._normalize_source_lines(
            "a.example.com\n"
            "outside.example.net\n"
            "!!! junk !!!\n"
            "\n"
            "https://b.example.com/path\n",
            target="example.com", stats=stats,
        )
        self.assertEqual(names, {"a.example.com", "b.example.com"})
        self.assertEqual(stats["out_of_scope"], 1)
        self.assertEqual(stats["malformed"], 1)

    def test_no_target_keeps_legacy_behavior(self):
        names = sub_mod._normalize_source_lines("a.example.com\n")
        self.assertEqual(names, {"a.example.com"})


class TestRunEnumReliability(unittest.TestCase):
    def test_partial_parse_and_stderr_sidecar(self):
        def fake_run(command, **_kwargs):
            if "-version" in command or "--version" in command:
                return subprocess.CompletedProcess(command, 0, stdout="")
            tool = command[0]
            if tool == "assetfinder":
                raise subprocess.CalledProcessError(
                    2, command, output="partial stdout",
                    stderr="boom: bad flag",
                )
            return subprocess.CompletedProcess(
                command, 0,
                stdout=(
                    "subfinder.example.com\n"
                    "outside.example.net\n"
                    "junk line\n"
                ),
            )

        tracker = ModuleExecutionTracker()
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            with patch.object(sub_mod.subprocess, "run",
                              side_effect=fake_run), \
                    patch.object(sub_mod, "probe_tool_version",
                                 return_value=dict(_PROBE)), \
                    patch.object(sub_mod, "fetch_crtsh_subdomains",
                                 return_value=set()):
                result = sub_mod.run_subdomain_enum(
                    "example.com", output_dir=output,
                    execution_tracker=tracker,
                )
            statuses = tracker.to_dict()
            self.assertEqual(result, {"subfinder.example.com"})
            self.assertEqual(statuses["subfinder"]["status"], "PARTIAL")
            self.assertIn("PARTIAL_PARSE", statuses["subfinder"]["error"])
            self.assertEqual(
                statuses["subfinder"]["details"]["out_of_scope"], 1
            )
            self.assertEqual(statuses["assetfinder"]["status"], "FAILED")
            self.assertIn("boom: bad flag", statuses["assetfinder"]["error"])
            sidecar = output / "assetfinder_raw.txt"
            self.assertTrue(sidecar.exists())
            self.assertIn("boom: bad flag", sidecar.read_text())
            self.assertFalse((output / "assetfinder.txt").exists())


if __name__ == "__main__":
    unittest.main()
