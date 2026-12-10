"""Certificate SAN controls: worker bound, certificate limit, opt-out."""

import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from reconx.modules import http_probe
from reconx.modules.http_probe import run_httpx
from reconx.utils.execution_status import ModuleExecutionTracker


class _FakeProcess:
    returncode = 0
    pid = 4242

    def __init__(self, stdout=""):
        self._stdout = stdout

    def communicate(self, input=None, timeout=None):
        return self._stdout, ""


def _records(count, scheme="https"):
    return [
        {"url": f"{scheme}://h{index}.example.com", "scheme": scheme}
        for index in range(count)
    ]


class TestCertSanControls(unittest.TestCase):
    def test_worker_bound_is_respected(self):
        lock = threading.Lock()
        state = {"active": 0, "max": 0}

        def fake_details(host, port=443):
            with lock:
                state["active"] += 1
                state["max"] = max(state["max"], state["active"])
            time.sleep(0.02)
            with lock:
                state["active"] -= 1
            return {f"san.{host}"}, {}

        with patch.object(
            http_probe.shutil, "which", return_value="/usr/bin/openssl"
        ), patch.object(
            http_probe, "_cert_details_for_host", side_effect=fake_details
        ):
            names, provenance = http_probe._harvest_cert_sans_detailed(
                _records(8), "example.com", workers=2
            )

        self.assertEqual(len(names), 8)
        self.assertEqual(len(provenance), 8)
        self.assertLessEqual(state["max"], 2)
        self.assertGreaterEqual(state["max"], 2)

    def test_limit_caps_certificates_not_san_entries(self):
        stats = {}

        def fake_details(host, port=443):
            return {f"one.{host}", f"two.{host}"}, {}

        with patch.object(
            http_probe.shutil, "which", return_value="/usr/bin/openssl"
        ), patch.object(
            http_probe, "_cert_details_for_host", side_effect=fake_details
        ):
            names, provenance = http_probe._harvest_cert_sans_detailed(
                _records(5), "example.com", limit=2, stats=stats
            )

        self.assertEqual(stats["hosts"], 5)
        self.assertEqual(stats["processed"], 2)
        self.assertEqual(stats["skipped"], 3)
        # Two certificates, each with two SAN entries.
        self.assertEqual(len(names), 4)
        self.assertEqual(
            {record["discovered_from"] for record in provenance},
            {"h0.example.com", "h1.example.com"},
        )

    def test_skip_cert_sans_leaves_no_certificate_artifacts(self):
        record = {
            "url": "https://a.example.com",
            "host": "a.example.com",
            "scheme": "https",
            "status_code": 200,
            "title": "ok",
            "tech": [],
        }
        tracker = ModuleExecutionTracker()
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            (output / "cert_sans.txt").write_text("stale.example.com\n")
            (output / "cert_sans.json").write_text("[]")
            with patch(
                "reconx.modules.http_probe.subprocess.Popen",
                return_value=_FakeProcess(json.dumps(record) + "\n"),
            ):
                run_httpx(
                    ["a.example.com"],
                    output_dir=output,
                    domain="example.com",
                    skip_cert_sans=True,
                    execution_tracker=tracker,
                )

            self.assertFalse((output / "cert_sans.txt").exists())
            self.assertFalse((output / "cert_sans.json").exists())
            self.assertTrue((output / "interesting_hosts.json").exists())
        statuses = tracker.to_dict()
        self.assertEqual(statuses["http_probe"]["status"], "COMPLETED")
        self.assertEqual(statuses["cert_sans"]["status"], "SKIPPED")

    def test_limit_reports_partial_certificate_phase(self):
        record = {
            "url": "https://a.example.com",
            "host": "a.example.com",
            "scheme": "https",
            "status_code": 200,
            "title": "ok",
            "tech": [],
        }
        second = dict(record, url="https://b.example.com", host="b.example.com")
        tracker = ModuleExecutionTracker()
        with tempfile.TemporaryDirectory() as tmp, patch(
            "reconx.modules.http_probe.subprocess.Popen",
            return_value=_FakeProcess(
                json.dumps(record) + "\n" + json.dumps(second) + "\n"
            ),
        ), patch.object(
            http_probe.shutil, "which", return_value="/usr/bin/openssl"
        ), patch.object(
            http_probe,
            "_cert_details_for_host",
            return_value=(set(), {}),
        ):
            run_httpx(
                ["a.example.com"],
                output_dir=Path(tmp),
                domain="example.com",
                cert_san_limit=1,
                execution_tracker=tracker,
            )
        entry = tracker.to_dict()["cert_sans"]
        self.assertEqual(entry["status"], "PARTIAL")
        self.assertIn("CERT_SAN_LIMIT_REACHED", entry["error"])


if __name__ == "__main__":
    unittest.main()
