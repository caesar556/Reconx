"""DEGRADED status and optional-tool (katana/jsluice) tracker wiring."""

import unittest

from reconx.modules.web.discovery.crawl_stage import katana_tracker_status
from reconx.modules.web.discovery.js_stage import jsluice_tracker_status
from reconx.utils.execution_status import DEGRADED, ModuleExecutionTracker


class TestDegradedStatus(unittest.TestCase):
    def test_degraded_shape_and_final_status(self):
        tracker = ModuleExecutionTracker()
        tracker.start("katana")
        tracker.degraded(
            "katana", "KATANA_NOT_FOUND",
            details={"tool": {"binary": "katana", "available": False}},
        )
        entry = tracker.to_dict()["katana"]
        self.assertEqual(entry["status"], DEGRADED)
        self.assertEqual(entry["error"], "KATANA_NOT_FOUND")
        self.assertEqual(entry["details"]["tool"]["binary"], "katana")
        self.assertTrue(tracker.has_final_status("katana"))

    def test_details_default_none_for_legacy_callers(self):
        tracker = ModuleExecutionTracker()
        tracker.skip("subzy")
        self.assertIsNone(tracker.to_dict()["subzy"]["details"])


class TestKatanaTrackerStatus(unittest.TestCase):
    def test_disabled_by_user_is_skipped(self):
        status, error = katana_tracker_status({}, use_katana=False)
        self.assertEqual((status, error), ("SKIPPED", "DISABLED"))

    def test_missing_binary_is_degraded_not_completed(self):
        result = {
            "engines": ["native"],
            "katana": {"available": False, "error": "KATANA_NOT_FOUND"},
        }
        status, error = katana_tracker_status(result, use_katana=True)
        self.assertEqual(status, "DEGRADED")
        self.assertEqual(error, "KATANA_NOT_FOUND")

    def test_available_but_not_run_is_skipped(self):
        result = {
            "engines": ["native"],
            "katana": {"available": True, "error": None},
        }
        status, _error = katana_tracker_status(result, use_katana=True)
        self.assertEqual(status, "SKIPPED")

    def test_partial_katana_is_partial(self):
        result = {
            "engines": ["native", "katana"],
            "katana": {"available": True, "partial": True,
                       "error": "KATANA_TIMEOUT"},
        }
        status, error = katana_tracker_status(result, use_katana=True)
        self.assertEqual((status, error), ("PARTIAL", "KATANA_TIMEOUT"))

    def test_clean_katana_is_completed(self):
        result = {
            "engines": ["native", "katana"],
            "katana": {"available": True, "partial": False, "error": None},
        }
        status, _error = katana_tracker_status(result, use_katana=True)
        self.assertEqual(status, "COMPLETED")


class TestJsluiceTrackerStatus(unittest.TestCase):
    def test_disabled_by_user_is_skipped(self):
        status, error = jsluice_tracker_status({}, use_jsluice=False)
        self.assertEqual((status, error), ("SKIPPED", "DISABLED"))

    def test_missing_binary_is_degraded(self):
        analysis = {
            "jsluice_result": {"available": False,
                               "error": "JSLUICE_NOT_FOUND"},
            "jsluice_error": "JSLUICE_NOT_FOUND",
        }
        status, error = jsluice_tracker_status(analysis, use_jsluice=True)
        self.assertEqual(status, "DEGRADED")
        self.assertEqual(error, "JSLUICE_NOT_FOUND")

    def test_partial_jsluice_is_partial(self):
        analysis = {
            "jsluice_result": {"available": True, "partial": True,
                               "error": "JSLUICE_TIMEOUT"},
            "jsluice_error": "JSLUICE_TIMEOUT",
        }
        status, error = jsluice_tracker_status(analysis, use_jsluice=True)
        self.assertEqual((status, error), ("PARTIAL", "JSLUICE_TIMEOUT"))

    def test_no_javascript_is_skipped(self):
        analysis = {
            "jsluice_result": {},
            "jsluice_error": "NO_JAVASCRIPT",
        }
        status, error = jsluice_tracker_status(analysis, use_jsluice=True)
        self.assertEqual((status, error), ("SKIPPED", "NO_JAVASCRIPT"))

    def test_clean_jsluice_is_completed(self):
        analysis = {
            "jsluice_result": {"available": True, "partial": False,
                               "error": None},
            "jsluice_error": None,
        }
        status, _error = jsluice_tracker_status(analysis, use_jsluice=True)
        self.assertEqual(status, "COMPLETED")


if __name__ == "__main__":
    unittest.main()
