"""OutputManager layout, artifact manifest and safe --clean behavior."""

import json
import tempfile
import unittest
from pathlib import Path

from reconx.utils.output_manager import (
    HTTP_ARTIFACTS,
    OutputManager,
    clean_target_output,
)


class TestOutputLayout(unittest.TestCase):
    def test_web_directory_is_lazy(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = OutputManager("example.com", root=tmp)
            self.assertFalse(output.web_dir.exists())
            self.assertTrue(output.subdomains_dir.is_dir())
            self.assertTrue(output.dns_dir.is_dir())
            self.assertTrue(output.http_dir.is_dir())
            output.ensure_web_dir()
            self.assertTrue(output.web_dir.is_dir())
            (output.web_dir / "web_report.json").write_text("{}")
            output.clear_web_artifacts()
            self.assertFalse((output.web_dir / "web_report.json").exists())

    def test_artifact_paths_come_from_the_layout_table(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = OutputManager("example.com", root=tmp)
            self.assertEqual(
                output.httpx_json_output,
                output.http_dir / HTTP_ARTIFACTS["httpx"],
            )
            self.assertEqual(
                output.relative_path(output.httpx_json_output),
                f"http/{HTTP_ARTIFACTS['httpx']}",
            )

    def test_json_is_written_with_two_space_indent(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = OutputManager("example.com", root=tmp)
            path = output.write_json(
                output.base_dir / "sample.json", {"a": 1, "b": [2]}
            )
            text = path.read_text()
        self.assertEqual(
            text, '{\n  "a": 1,\n  "b": [\n    2\n  ]\n}\n'
        )
        self.assertEqual(json.loads(text), {"a": 1, "b": [2]})


class TestArtifactManifest(unittest.TestCase):
    def test_statuses_distinguish_generated_failed_skipped_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = OutputManager("example.com", root=tmp)
            (output.subfinder_output).write_text("a.example.com\n")
            # A stale web file must never look current when web did not run.
            output.web_dir.mkdir(parents=True, exist_ok=True)
            (output.web_dir / "web_report.json").write_text("{}")

            manifest = output.build_artifact_manifest({
                "subfinder": {"status": "COMPLETED"},
                "assetfinder": {"status": "FAILED"},
                "crtsh": {"status": "SKIPPED"},
                "http_probe": {"status": "COMPLETED"},
            })

        by_path = {entry["path"]: entry for entry in manifest}
        self.assertEqual(
            by_path["subdomains/subfinder.txt"]["status"], "generated"
        )
        self.assertEqual(
            by_path["subdomains/assetfinder.txt"]["status"], "failed"
        )
        self.assertEqual(
            by_path["subdomains/crtsh.txt"]["status"], "skipped"
        )
        self.assertEqual(by_path["http/httpx.json"]["status"], "unavailable")
        self.assertEqual(
            by_path["web/web_report.json"]["status"], "skipped"
        )
        for entry in manifest:
            self.assertFalse(Path(entry["path"]).is_absolute())


class TestCleanSafety(unittest.TestCase):
    def test_only_the_current_target_is_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "example.com"
            other = root / "other.com"
            target.mkdir()
            other.mkdir()
            (target / "run_summary.json").write_text("{}")
            (other / "keep.txt").write_text("keep")

            removed = clean_target_output("example.com", root)

            self.assertTrue(removed)
            self.assertFalse(target.exists())
            self.assertTrue((other / "keep.txt").exists())

    def test_missing_target_is_not_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertFalse(
                clean_target_output("example.com", tmp)
            )

    def test_symlink_outside_root_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "output"
            outside = Path(tmp) / "outside"
            root.mkdir()
            outside.mkdir()
            (outside / "precious.txt").write_text("data")
            link = root / "example.com"
            link.symlink_to(outside, target_is_directory=True)

            with self.assertRaises(ValueError):
                clean_target_output("example.com", root)

            self.assertTrue((outside / "precious.txt").exists())
            self.assertTrue(link.is_symlink())

    def test_unsafe_target_names_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("", ".", "..", "../escape", "a/b"):
                with self.assertRaises(ValueError):
                    clean_target_output(name, tmp)

    def test_filesystem_root_is_refused(self):
        with self.assertRaises(ValueError):
            clean_target_output("example.com", "/")


if __name__ == "__main__":
    unittest.main()
