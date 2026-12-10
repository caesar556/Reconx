"""End-to-end run_summary tests with every phase mocked (no network)."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import reconx.__main__ as main_mod


def fake_subdomain_enum(domain, status_callback=None, output_dir=None,
                        execution_tracker=None):
    output_dir = Path(output_dir)
    (output_dir / "subfinder.txt").write_text("a.example.com\n")
    (output_dir / "crtsh.txt").write_text("b.example.com\n")
    if execution_tracker is not None:
        execution_tracker.complete("subdomain_enum")
    return {"a.example.com", "b.example.com"}


def fake_dns_analysis(domain, subdomains, output_dir=None,
                      status_callback=None, skip_subzy=False,
                      skip_active_takeover=False,
                      takeover_providers_file=None,
                      execution_tracker=None):
    if execution_tracker is not None:
        execution_tracker.complete("dns_analysis")
        execution_tracker.skip("subzy", error="NO_TARGETS")
    summary = {
        "domain": domain,
        "total_subdomains": 2,
        "dns_resolved": 1,
        "dns_unresolved": 1,
        "resolution_rate": 50.0,
        "failure_reasons": {
            "NXDOMAIN": 1, "TIMEOUT": 0, "SERVFAIL": 0,
            "NO_ANSWER": 0, "REFUSED": 0, "OTHER": 0,
        },
        "cname_records": 0,
        "dangling_candidates": 0,
        "subzy_status": "SKIPPED",
        "subzy_findings": 0,
        "takeover_candidates": 0,
        "confirmed_takeovers": 0,
        "active_takeover_status": "SKIPPED",
        "wildcard_dns": False,
        "apex_records_status": "COMPLETED",
    }
    return {
        "dns_records": [
            {"subdomain": "a.example.com", "A": ["192.0.2.1"],
             "AAAA": [], "CNAME": [], "status": "DNS_RESOLVED",
             "errors": [], "failure_reason": None},
            {"subdomain": "b.example.com", "A": [],
             "AAAA": [], "CNAME": [], "status": "DNS_UNRESOLVED",
             "errors": ["NXDOMAIN"], "failure_reason": "NXDOMAIN"},
        ],
        "summary": summary,
        "apex_records": {"NS": ["ns.example.com"], "errors": []},
    }


def fake_httpx(subdomains, progress_callback=None, output_dir=None,
               domain=None, execution_tracker=None):
    if progress_callback is not None:
        progress_callback(len(subdomains), len(subdomains), 1)
    output_dir = Path(output_dir)
    records = [
        {
            "url": "http://a.example.com",
            "host": "a.example.com",
            "scheme": "http",
            "status_code": 500,
            "title": "Internal Server Error",
            "webserver": "Microsoft-IIS/8.5",
            "tech": ["IIS:8.5", "Microsoft ASP.NET",
                     "Microsoft ASP.NET:2.0.50727"],
        }
    ]
    (output_dir / "httpx.json").write_text(json.dumps(records))
    (output_dir / "cert_sans.txt").write_text("hidden.example.com\n")
    (output_dir / "cert_sans.json").write_text(json.dumps([
        {
            "hostname": "hidden.example.com",
            "source": "cert_san",
            "discovered_from": "a.example.com",
            "certificate": {"subject": "CN=a.example.com"},
        }
    ]))
    if execution_tracker is not None:
        execution_tracker.complete("http_probe")
    return ["http://a.example.com [500]"]


class TestRunSummary(unittest.TestCase):
    def run_main(self, tmp, dns_side_effect=None, clean=False):
        argv = ["reconx", "-d", "example.com", "-o", tmp]
        if clean:
            argv.append("--clean")
        dns_fake = dns_side_effect or fake_dns_analysis
        with patch.object(sys, "argv", argv):
            with patch.object(
                main_mod, "run_subdomain_enum", fake_subdomain_enum
            ):
                with patch.object(
                    main_mod, "run_dns_analysis", dns_fake
                ):
                    with patch.object(main_mod, "run_httpx", fake_httpx):
                        main_mod.main()
        summary_path = Path(tmp) / "example.com" / "run_summary.json"
        return json.loads(summary_path.read_text()), Path(tmp) / "example.com"

    def test_summary_shape_and_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            summary, base = self.run_main(tmp)

        # Legacy keys preserved.
        self.assertEqual(summary["domain"], "example.com")
        self.assertEqual(summary["subdomains"], 2)
        self.assertEqual(summary["live_hosts"], 1)
        self.assertIn(
            "Microsoft ASP.NET:2.0.50727",
            summary["http"]["tech_histogram"],
        )
        self.assertEqual(summary["http"]["status_histogram"], {"500": 1})

        # New DNS statistics consistent.
        dns = summary["dns"]
        self.assertEqual(dns["resolution_rate"], 50.0)
        self.assertEqual(
            dns["dns_resolved"] + dns["dns_unresolved"],
            dns["total_subdomains"],
        )
        self.assertEqual(
            sum(dns["failure_reasons"].values()), dns["dns_unresolved"]
        )

        # Module statuses: skipped remains skipped.
        modules = summary["modules"]
        self.assertEqual(modules["subdomain_enum"]["status"], "COMPLETED")
        self.assertEqual(modules["dns_analysis"]["status"], "COMPLETED")
        self.assertEqual(modules["subzy"]["status"], "SKIPPED")
        self.assertEqual(modules["http_probe"]["status"], "COMPLETED")
        for entry in modules.values():
            self.assertIn("duration_seconds", entry)
            self.assertIn("error", entry)

        # Normalized technologies, raw histogram untouched above.
        techs = {
            (t["technology"], t["version"]): t
            for t in summary["http"]["technologies"]
        }
        self.assertEqual(
            techs[("Microsoft ASP.NET", "2.0.50727")]["hosts"],
            ["a.example.com"],
        )
        self.assertNotIn(("Microsoft ASP.NET", None), techs)

        self.assertEqual(summary["apex_records_status"], "COMPLETED")
        self.assertEqual(summary["ssl"]["cert_sans_count"], 1)
        self.assertGreaterEqual(summary["duration_seconds"], 0)

    def test_outputs_on_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            _summary, base = self.run_main(tmp)
            hosts = json.loads(
                (base / "host_intelligence.json").read_text()
            )
            interesting = json.loads(
                (base / "http" / "interesting_hosts.json").read_text()
            )
            txt = (base / "http" / "interesting_hosts.txt").read_text()
            sans = json.loads(
                (base / "http" / "cert_sans.json").read_text()
            )
        by_host = {h["hostname"]: h for h in hosts}
        self.assertIn("hidden.example.com", by_host)
        self.assertEqual(
            by_host["hidden.example.com"]["ssl"]["provenance"][0]
            ["discovered_from"],
            "a.example.com",
        )
        names = {entry["hostname"] for entry in interesting}
        self.assertEqual(names, {"a.example.com", "hidden.example.com"})
        self.assertIn("signals=", txt)
        self.assertEqual(sans[0]["hostname"], "hidden.example.com")

    def test_clean_flag_removes_only_current_target_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "example.com"
            other = Path(tmp) / "other.com"
            target.mkdir()
            other.mkdir()
            (target / "stale.txt").write_text("old")
            (other / "keep.txt").write_text("keep")

            summary, _base = self.run_main(tmp, clean=True)

            self.assertFalse((target / "stale.txt").exists())
            self.assertTrue((other / "keep.txt").exists())
            self.assertIn("artifacts", summary)
            for entry in summary["artifacts"]:
                self.assertFalse(Path(entry["path"]).is_absolute())

    def test_dns_failure_does_not_crash_pipeline(self):
        def boom(*args, **kwargs):
            raise RuntimeError("resolver exploded")

        with tempfile.TemporaryDirectory() as tmp:
            summary, _base = self.run_main(tmp, dns_side_effect=boom)

        self.assertIsNone(summary["dns"])
        self.assertEqual(summary["apex_records_status"], "FAILED")
        self.assertEqual(
            summary["modules"]["dns_analysis"]["status"], "FAILED"
        )
        self.assertIn(
            "resolver exploded", summary["modules"]["dns_analysis"]["error"]
        )
        self.assertEqual(
            summary["modules"]["http_probe"]["status"], "COMPLETED"
        )
        self.assertEqual(summary["live_hosts"], 1)


class TestCliCompatibility(unittest.TestCase):
    def test_help_lists_existing_flags(self):
        proc = subprocess.run(
            [sys.executable, "-m", "reconx", "--help"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0)
        for flag in ("-d", "--domain", "-o", "--output-dir",
                     "--skip-dns", "--skip-subzy",
                     "--skip-active-takeover"):
            self.assertIn(flag, proc.stdout)


if __name__ == "__main__":
    unittest.main()
