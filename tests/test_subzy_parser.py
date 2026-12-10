"""Subzy parser and runner reliability (mocked, real-format fixtures).

Fixture lines mirror Subzy v1.2.0 output verified against a local
server returning a known fingerprint body: status words carry ANSI
colour codes, the hostname follows ``-``, and DISCUSSION lines carry
reference URLs that must never become findings.
"""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from reconx.modules import dns_analysis

ANSI_VULN_LINE = (
    "[ \x1b[32mVULNERABLE\x1b[0m ]  -  app.example.com  [ Github ]"
)
ANSI_DISCUSSION_LINE = (
    "[ \x1b[34mDISCUSSION\x1b[0m ]  -  "
    "[Issue #37](https://github.com/EdOverflow/can-i-take-over-xyz/issues/37)"
)
BANNER = "\n".join([
    "[ * ] Fingerprints found; checking integrity with an upstream",
    "[ * ] Loaded 2 targets",
    "[ * ] Loaded 76 fingerprints",
    "[ No ] Save only vulnerable subdomains",
    "[ 5 ] HTTP request timeout (in seconds) (--timeout)",
    "[ Yes ] Show only potentially vulnerable subdomains (--hide_fails)",
    "-----------------",
])


class TestNormalizeSubzy(unittest.TestCase):
    def test_real_vulnerable_line_with_ansi(self):
        stats = {}
        findings = dns_analysis.normalize_subzy(
            ANSI_VULN_LINE, targets={"app.example.com"}, stats=stats
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["subdomain"], "app.example.com")
        self.assertEqual(findings[0]["status"], "NEEDS_MANUAL_VALIDATION")
        # ANSI codes stripped from stored evidence.
        self.assertNotIn("\x1b", findings[0]["evidence"])
        self.assertEqual(stats["findings"], 1)
        self.assertEqual(stats["malformed"], 0)

    def test_discussion_and_banner_lines_are_not_findings_or_errors(self):
        stats = {}
        findings = dns_analysis.normalize_subzy(
            "\n".join([BANNER, ANSI_DISCUSSION_LINE]),
            targets={"app.example.com"}, stats=stats,
        )
        self.assertEqual(findings, [])
        self.assertEqual(stats["malformed"], 0)
        self.assertEqual(stats["unrecognized"], 0)

    def test_provider_token_is_not_a_host(self):
        # "readme.io" appears as the provider; only the target host
        # (which precedes it) may be attributed.
        line = "[ POTENTIAL ]  -  docs.example.com  [ Readme.io ]"
        findings = dns_analysis.normalize_subzy(
            line, targets={"docs.example.com"}
        )
        self.assertEqual(
            [f["subdomain"] for f in findings], ["docs.example.com"]
        )

    def test_non_target_host_is_rejected_not_attributed(self):
        stats = {}
        findings = dns_analysis.normalize_subzy(
            "[ VULNERABLE ]  -  other.example.net  [ Github ]",
            targets={"app.example.com"}, stats=stats,
        )
        self.assertEqual(findings, [])
        self.assertEqual(stats["malformed"], 1)

    def test_negations_are_not_findings(self):
        lines = [
            "app.example.com is not vulnerable",
            "app.example.com no longer vulnerable",
            "app.example.com not potentially vulnerable",
            "app.example.com: no takeover possible",
            "app.example.com has no vulnerabilities",
        ]
        stats = {}
        findings = dns_analysis.normalize_subzy(
            "\n".join(lines), targets={"app.example.com"}, stats=stats
        )
        self.assertEqual(findings, [])
        self.assertEqual(stats["negatives"], 5)

    def test_case_and_trailing_dot_dedup(self):
        raw = "\n".join([
            "[ VULNERABLE ]  -  App.Example.COM  [ Github ]",
            "[ VULNERABLE ]  -  app.example.com.  [ Github ]",
        ])
        findings = dns_analysis.normalize_subzy(
            raw, targets={"app.example.com"}
        )
        self.assertEqual(
            [f["subdomain"] for f in findings], ["app.example.com"]
        )

    def test_url_form_host_without_targets_is_rejected(self):
        # Back-compat path (no target set): URL tokens contain "/"
        # and must not be treated as bare hostnames.
        findings = dns_analysis.normalize_subzy(
            "vulnerable https://app.example.com/path takeover"
        )
        self.assertEqual(findings, [])

    def test_bare_keyword_line_without_targets(self):
        findings = dns_analysis.normalize_subzy(
            "app.example.com is potentially vulnerable to takeover"
        )
        self.assertEqual(
            [f["subdomain"] for f in findings], ["app.example.com"]
        )

    def test_garbage_lines_are_unrecognized_not_findings(self):
        stats = {}
        findings = dns_analysis.normalize_subzy(
            "totally unexpected output\n???",
            targets={"app.example.com"}, stats=stats,
        )
        self.assertEqual(findings, [])
        self.assertEqual(stats["unrecognized"], 2)


class _Completed:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


class TestRunSubzy(unittest.TestCase):
    def _run(self, fake_run, subdomains=("app.example.com",)):
        seen = {}

        def recording_run(command, **kwargs):
            seen["command"] = command
            seen["kwargs"] = kwargs
            targets_path = command[command.index("--targets") + 1]
            seen["targets_text"] = Path(targets_path).read_text()
            seen["targets_path"] = targets_path
            return fake_run(command, **kwargs)

        with tempfile.TemporaryDirectory() as tmp:
            output_dir = Path(tmp)
            with patch("shutil.which",
                              return_value="/usr/bin/subzy"), \
                    patch.object(dns_analysis, "probe_tool_version",
                                 return_value={
                                     "binary": "subzy", "available": True,
                                     "version": "subzy version: v1.2.0",
                                     "error": None}), \
                    patch.object(dns_analysis.subprocess, "run",
                                 side_effect=recording_run):
                result = dns_analysis.run_subzy(
                    list(subdomains), output_dir
                )
            raw = output_dir / "subzy_raw.txt"
            seen["raw_text"] = raw.read_text() if raw.exists() else None
            seen["targets_exists_after"] = Path(
                seen.get("targets_path", "/nonexistent")
            ).exists()
            return result, seen

    def test_completed_parses_and_preserves_full_raw_output(self):
        stdout = BANNER + "\n" + ANSI_VULN_LINE + "\n" + ANSI_DISCUSSION_LINE
        result, seen = self._run(lambda c, **k: _Completed(stdout=stdout))
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(
            [f["subdomain"] for f in result["results"]], ["app.example.com"]
        )
        # Full stdout preserved verbatim, not just finding lines.
        self.assertEqual(seen["raw_text"], stdout)
        self.assertEqual(
            seen["command"][:3], ["subzy", "run", "--targets"]
        )
        self.assertIn("--hide_fails", seen["command"])
        self.assertEqual(seen["targets_text"], "app.example.com\n")
        self.assertFalse(seen["targets_exists_after"])
        self.assertEqual(seen["kwargs"]["encoding"], "utf-8")
        self.assertEqual(seen["kwargs"]["errors"], "replace")
        self.assertEqual(result["tool"]["version"], "subzy version: v1.2.0")

    def test_no_targets_skips_before_binary_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch("shutil.which",
                              return_value=None), \
                    patch.object(dns_analysis.subprocess, "run") as run:
                result = dns_analysis.run_subzy([], Path(tmp))
        self.assertEqual(result["status"], "SKIPPED")
        self.assertEqual(result["error"], "NO_TARGETS")
        run.assert_not_called()

    def test_missing_binary_is_failed(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch("shutil.which",
                              return_value=None), \
                    patch.object(dns_analysis, "probe_tool_version",
                                 return_value={
                                     "binary": "subzy", "available": False,
                                     "version": None, "error": "NOT_FOUND"}):
                result = dns_analysis.run_subzy(
                    ["app.example.com"], Path(tmp)
                )
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["error"], "SUBZY_NOT_FOUND")

    def test_nonzero_exit_keeps_findings_as_partial(self):
        stdout = BANNER + "\n" + ANSI_VULN_LINE
        result, seen = self._run(lambda c, **k: _Completed(
            stdout=stdout, stderr="upstream exploded", returncode=2
        ))
        self.assertEqual(result["status"], "PARTIAL")
        self.assertEqual(result["error"], "SUBZY_EXIT_2")
        self.assertEqual(len(result["results"]), 1)
        self.assertIn("upstream exploded", result["detail"])
        self.assertIn("VULNERABLE", seen["raw_text"])

    def test_nonzero_exit_without_findings_is_failed(self):
        result, _seen = self._run(lambda c, **k: _Completed(
            stdout=BANNER, returncode=1
        ))
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["results"], [])

    def test_timeout_salvages_partial_stdout(self):
        def fake(command, **_kwargs):
            raise subprocess.TimeoutExpired(
                command, 300, output=ANSI_VULN_LINE.encode()
            )

        result, seen = self._run(fake)
        self.assertEqual(result["status"], "PARTIAL")
        self.assertEqual(result["error"], "SUBZY_TIMEOUT")
        self.assertEqual(
            [f["subdomain"] for f in result["results"]], ["app.example.com"]
        )
        self.assertIn("VULNERABLE", seen["raw_text"])

    def test_unrecognized_output_is_partial_not_clean(self):
        result, _seen = self._run(lambda c, **k: _Completed(
            stdout="brand new format line one\nbrand new format line two"
        ))
        self.assertEqual(result["status"], "PARTIAL")
        self.assertEqual(result["error"], "SUBZY_UNPARSED_OUTPUT")
        self.assertEqual(result["stats"]["unrecognized"], 2)

    def test_clean_run_with_no_findings_is_completed(self):
        result, _seen = self._run(lambda c, **k: _Completed(stdout=BANNER))
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["results"], [])


if __name__ == "__main__":
    unittest.main()
