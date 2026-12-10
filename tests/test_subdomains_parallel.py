"""Parallel subdomain sources, failure isolation and timeout cleanup."""

import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from reconx.modules import subdomains as sub_mod
from reconx.utils.execution_status import ModuleExecutionTracker


class _Barrier:
    """Require all three sources to be running at the same time."""

    def __init__(self):
        self.barrier = threading.Barrier(3, timeout=2)

    def wait(self):
        self.barrier.wait()


def _completed(command, stdout):
    return subprocess.CompletedProcess(command, 0, stdout=stdout)


class TestParallelSubdomainSources(unittest.TestCase):
    def test_independent_sources_run_concurrently_and_merge(self):
        sync = _Barrier()

        def fake_run(command, **kwargs):
            # Version probes are pre-flight diagnostics, not the
            # concurrent source execution under test.
            if any(arg in command for arg in ("-version", "--version", "version")):
                return _completed(command, "")
            sync.wait()
            return _completed(command, f"{command[0]}.example.com\n")

        def fake_crtsh(target, timeout=None):
            sync.wait()
            return {"crt.example.com"}

        tracker = ModuleExecutionTracker()
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(
                    sub_mod.subprocess, "run", side_effect=fake_run
                ), \
                patch.object(
                    sub_mod,
                    "fetch_crtsh_subdomains",
                    side_effect=fake_crtsh,
                ):
            result = sub_mod.run_subdomain_enum(
                "example.com",
                output_dir=Path(tmp),
                execution_tracker=tracker,
            )

        # A sequential implementation breaks the barrier and loses sources.
        self.assertEqual(
            result,
            {
                "subfinder.example.com",
                "assetfinder.example.com",
                "crt.example.com",
            },
        )
        statuses = tracker.to_dict()
        self.assertEqual(statuses["subdomain_enum"]["status"], "COMPLETED")
        for source in sub_mod.SOURCE_NAMES:
            self.assertEqual(statuses[source]["status"], "COMPLETED")

    def test_unexpected_source_failure_does_not_discard_others(self):
        def fake_run(command, **kwargs):
            if command[0] == "assetfinder":
                raise RuntimeError("assetfinder exploded")
            return _completed(command, f"{command[0]}.example.com\n")

        tracker = ModuleExecutionTracker()
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(
                    sub_mod.subprocess, "run", side_effect=fake_run
                ), \
                patch.object(
                    sub_mod,
                    "fetch_crtsh_subdomains",
                    return_value={"crt.example.com"},
                ):
            result = sub_mod.run_subdomain_enum(
                "example.com",
                output_dir=Path(tmp),
                execution_tracker=tracker,
            )

        self.assertEqual(
            result, {"subfinder.example.com", "crt.example.com"}
        )
        statuses = tracker.to_dict()
        self.assertEqual(statuses["assetfinder"]["status"], "FAILED")
        self.assertIn("exploded", statuses["assetfinder"]["error"])
        self.assertEqual(statuses["subdomain_enum"]["status"], "PARTIAL")
        self.assertIn("assetfinder", statuses["subdomain_enum"]["error"])

    def test_timeout_removes_stale_source_file(self):
        def fake_run(command, **kwargs):
            if command[0] == "subfinder":
                raise subprocess.TimeoutExpired(command, 300)
            return _completed(command, f"{command[0]}.example.com\n")

        tracker = ModuleExecutionTracker()
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            (output / "subfinder.txt").write_text("stale.example.com\n")
            with patch.object(sub_mod.subprocess, "run", side_effect=fake_run), \
                    patch.object(
                        sub_mod,
                        "fetch_crtsh_subdomains",
                        return_value={"crt.example.com"},
                    ):
                    result = sub_mod.run_subdomain_enum(
                        "example.com",
                        output_dir=output,
                        execution_tracker=tracker,
                    )

            self.assertFalse((output / "subfinder.txt").exists())
            merged = (output / "all_subdomains.txt").read_text()
        self.assertEqual(
            result, {"assetfinder.example.com", "crt.example.com"}
        )
        self.assertNotIn("stale.example.com", merged)
        self.assertEqual(
            tracker.to_dict()["subfinder"]["status"], "FAILED"
        )
        self.assertEqual(
            tracker.to_dict()["subdomain_enum"]["status"], "PARTIAL"
        )

    def test_source_selection_skips_unselected_and_clears_its_artifact(self):
        calls = []

        def fake_run(command, **kwargs):
            calls.append(command[0])
            return _completed(command, f"{command[0]}.example.com\n")

        tracker = ModuleExecutionTracker()
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            (output / "assetfinder.txt").write_text("stale.example.com\n")
            with patch.object(sub_mod.subprocess, "run", side_effect=fake_run), \
                    patch.object(
                        sub_mod,
                        "fetch_crtsh_subdomains",
                        return_value={"crt.example.com"},
                    ):
                    result = sub_mod.run_subdomain_enum(
                        "example.com",
                        output_dir=output,
                        execution_tracker=tracker,
                        sources=["subfinder", "crtsh"],
                    )

            self.assertFalse((output / "assetfinder.txt").exists())
        self.assertNotIn("assetfinder", calls)
        self.assertEqual(
            result, {"subfinder.example.com", "crt.example.com"}
        )
        statuses = tracker.to_dict()
        self.assertEqual(statuses["assetfinder"]["status"], "SKIPPED")
        self.assertEqual(statuses["subdomain_enum"]["status"], "COMPLETED")


if __name__ == "__main__":
    unittest.main()
