"""CLI aliases, version flag and numeric/source validation."""

import contextlib
import io
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from rich.console import Console

import reconx.__main__ as main_mod
from reconx.modules.api.cli import build_api_parser
from reconx.modules.web.cli import build_web_parser
from reconx.utils.validator import parse_domain_list


class TestDomainCli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "reconx", *args],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def test_version(self):
        proc = self.run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("reconx", proc.stdout)

    def test_help_lists_new_domain_options(self):
        proc = self.run_cli("--help")
        self.assertEqual(proc.returncode, 0)
        for flag in (
            "--sources", "--dns-workers", "--dns-timeout",
            "--clean", "--version", "-o", "--domain-list", "-dl",
            "--jobs", "-j",
        ):
            self.assertIn(flag, proc.stdout)

    def test_invalid_sources_rejected(self):
        proc = self.run_cli("-d", "example.com", "--sources", "nope")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("unknown source", proc.stderr)

    def test_invalid_numeric_values_rejected(self):
        for args in (
            ("--dns-workers", "0"),
            ("--dns-workers", "201"),
            ("--dns-timeout", "0"),
            ("--dns-timeout", "not-a-number"),
            ("--httpx-batch-size", "0"),
            ("--httpx-timeout", "0"),
            ("--cert-san-workers", "0"),
            ("--jobs", "0"),
            ("--jobs", "21"),
            ("--web-concurrency", "0"),
            ("--web-timeout", "0"),
        ):
            proc = self.run_cli("-d", "example.com", *args)
            self.assertEqual(proc.returncode, 2, args)

    def test_domain_options_reach_the_modules(self):
        captured = {}

        def fake_httpx(subdomains, **kwargs):
            captured.update(kwargs)
            return []

        argv = [
            "reconx", "-d", "example.com",
            "--httpx-batch-size", "7", "--httpx-timeout", "12",
            "--skip-cert-sans", "--cert-san-workers", "3",
            "--cert-san-limit", "5",
        ]
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            sys, "argv", argv + ["-o", tmp]
        ), patch.object(
            main_mod, "run_subdomain_enum", return_value=set()
        ), patch.object(
            main_mod, "run_dns_analysis", return_value=None
        ), patch.object(
            main_mod, "run_httpx", side_effect=fake_httpx
        ):
            main_mod.main()

        self.assertEqual(captured["batch_size"], 7)
        self.assertEqual(captured["timeout"], 12)
        self.assertTrue(captured["skip_cert_sans"])
        self.assertEqual(captured["cert_san_workers"], 3)
        self.assertEqual(captured["cert_san_limit"], 5)


class TestDomainListFile(unittest.TestCase):
    def run_scope(self, tmp, scope_text, *extra_args, domain_flag="-d"):
        scope = Path(tmp) / "scope.txt"
        scope.write_text(scope_text, encoding="utf-8")
        scanned = []

        def fake_enum(domain, **kwargs):
            scanned.append(domain)
            return set()

        argv = ["reconx", domain_flag, str(scope), *extra_args, "-o", tmp]
        # domain_flag (-d / --domain-list) takes the scope path;
        # extra_args are further options placed after the path.
        with patch.object(sys, "argv", argv), patch.object(
            main_mod, "run_subdomain_enum", side_effect=fake_enum
        ), patch.object(
            main_mod, "run_dns_analysis", return_value=None
        ), patch.object(
            main_mod, "run_httpx", return_value=[]
        ):
            main_mod.main()
        return scanned

    def test_parse_domain_list_normalizes_and_dedupes(self):
        domains, invalid = parse_domain_list(
            "# scope\nExample.COM\nhttps://api.example.org/path\n"
            "*.example.net\nexample.com\nbad_domain\n\n"
        )
        self.assertEqual(
            domains, ["example.com", "api.example.org", "example.net"]
        )
        self.assertEqual(invalid, ["bad_domain"])

    def test_d_accepts_scope_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            scanned = self.run_scope(
                tmp,
                "example.com\napi.example.org\n",
            )
            # A list scans concurrently by default, so completion
            # order is not guaranteed; every domain must be scanned.
            self.assertEqual(
                sorted(scanned), ["api.example.org", "example.com"]
            )
            for domain in scanned:
                self.assertTrue(
                    (Path(tmp) / domain / "run_summary.json").exists()
                )

    def test_jobs_1_preserves_sequential_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            scanned = self.run_scope(
                tmp,
                "example.com\napi.example.org\nexample.net\n",
                "--jobs", "1",
            )
            self.assertEqual(
                scanned,
                ["example.com", "api.example.org", "example.net"],
            )

    def test_jobs_runs_domains_concurrently(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Path(tmp) / "scope.txt"
            scope.write_text(
                "example.com\napi.example.org\nexample.net\n",
                encoding="utf-8",
            )
            lock = threading.Lock()
            active = 0
            max_active = 0
            scanned = []

            def fake_enum(domain, **kwargs):
                nonlocal active, max_active
                with lock:
                    active += 1
                    max_active = max(max_active, active)
                    scanned.append(domain)
                try:
                    time.sleep(0.4)
                finally:
                    with lock:
                        active -= 1
                return set()

            argv = [
                "reconx", "-d", str(scope), "--jobs", "3", "-o", tmp,
            ]
            with patch.object(sys, "argv", argv), patch.object(
                main_mod, "run_subdomain_enum", side_effect=fake_enum
            ), patch.object(
                main_mod, "run_dns_analysis", return_value=None
            ), patch.object(
                main_mod, "run_httpx", return_value=[]
            ):
                main_mod.main()

            # Sequential would cap at 1; concurrent workers overlap.
            self.assertGreaterEqual(max_active, 2)
            self.assertEqual(
                sorted(scanned),
                ["api.example.org", "example.com", "example.net"],
            )
            for domain in scanned:
                self.assertTrue(
                    (Path(tmp) / domain / "run_summary.json").exists()
                )

    def test_plain_progress_prefixes_domain_lines(self):
        buf = io.StringIO()
        target_console = Console(file=buf, width=120)
        progress = main_mod._PlainProgress("example.com", target_console)
        task = progress.add_task("[yellow]DNS: Waiting")
        progress.update(task, description="[yellow]DNS: Running")
        output = buf.getvalue()
        self.assertIn("example.com", output)
        self.assertIn("DNS: Running", output)

    def test_domain_list_flag_accepts_scope_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            scanned = self.run_scope(
                tmp, "example.net\n", domain_flag="--domain-list",
            )
            self.assertEqual(scanned, ["example.net"])

    def test_missing_scope_file_rejected(self):
        proc = TestDomainCli("test_version").run_cli(
            "-d", "definitely-missing-scope.txt"
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("Domain list file not found", proc.stderr)

    def test_empty_scope_file_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Path(tmp) / "empty.txt"
            scope.write_text("# only a comment\n\n", encoding="utf-8")
            proc = TestDomainCli("test_version").run_cli("-d", str(scope))
            self.assertEqual(proc.returncode, 2)
            self.assertIn("No valid domains", proc.stderr)

    def test_domain_and_domain_list_are_mutually_exclusive(self):
        proc = TestDomainCli("test_version").run_cli(
            "-d", "example.com", "--domain-list", "scope.txt"
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not both", proc.stderr)


class TestSubcommandCli(unittest.TestCase):
    def test_api_accepts_short_output_alias(self):
        args = build_api_parser().parse_args(
            ["https://api.example.com", "-o", "reports"]
        )
        self.assertEqual(args.output, "reports")

    def test_web_accepts_short_output_alias(self):
        args = build_web_parser().parse_args(
            ["https://example.com", "-o", "reports"]
        )
        self.assertEqual(args.output, "reports")

    def test_subcommand_numeric_validation(self):
        cases = [
            (build_api_parser(), ["https://api.example.com", "--timeout", "0"]),
            (build_api_parser(), ["https://api.example.com", "--max-requests", "0"]),
            (build_api_parser(), ["https://api.example.com", "--delay", "-1"]),
            (build_web_parser(), ["https://example.com", "--concurrency", "0"]),
            (build_web_parser(), ["https://example.com", "--depth", "-1"]),
            (build_web_parser(), ["https://example.com", "--max-pages", "0"]),
            (build_web_parser(), ["https://example.com", "--timeout", "0"]),
        ]
        for parser, argv in cases:
            with contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as raised:
                parser.parse_args(argv)
            self.assertEqual(raised.exception.code, 2, argv)


if __name__ == "__main__":
    unittest.main()
