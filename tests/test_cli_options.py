"""CLI aliases, version flag and numeric/source validation."""

import contextlib
import io
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import reconx.__main__ as main_mod
from reconx.modules.api.cli import build_api_parser
from reconx.modules.web.cli import build_web_parser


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
            "--clean", "--version", "-o",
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
