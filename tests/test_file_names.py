"""The saved-document extensions: the current names and the ones kept for older files."""

import json
import tempfile
import unittest
from pathlib import Path

import pytest

pytest.importorskip("PySide6", reason="需要 PySide6")

from assay.file_names import (ANALYSIS_FILTER, ANALYSIS_SUFFIX, LEGACY_ANALYSIS_SUFFIX, LEGACY_PATHS_SUFFIX,
                              LEGACY_SUITE_SUFFIX, PATHS_FILTER, PATHS_SUFFIX, SUITE_FILTER, SUITE_SUFFIX,
                              name_filter, with_suffix)
from assay.ida_regression_dialog import _read_suite


class FileNameTests(unittest.TestCase):
    def test_every_saved_document_uses_the_assay_extension(self):
        for suffix in (ANALYSIS_SUFFIX, SUITE_SUFFIX, PATHS_SUFFIX):
            self.assertTrue(suffix.startswith(".assay-") and suffix.endswith(".json"), suffix)

    def test_filters_list_the_current_extension_first_and_keep_the_old_one(self):
        for text, suffix, legacy in ((ANALYSIS_FILTER, ANALYSIS_SUFFIX, LEGACY_ANALYSIS_SUFFIX),
                                    (SUITE_FILTER, SUITE_SUFFIX, LEGACY_SUITE_SUFFIX),
                                    (PATHS_FILTER, PATHS_SUFFIX, LEGACY_PATHS_SUFFIX)):
            self.assertIn(f"*{suffix} *{legacy}", text)
            self.assertIn(";;JSON (*.json)", text)
            self.assertLess(text.index(suffix), text.index(legacy))

    def test_a_name_without_an_extension_gets_the_current_one(self):
        self.assertEqual(with_suffix("report", SUITE_SUFFIX), "report" + SUITE_SUFFIX)

    def test_a_name_the_user_typed_keeps_its_own_extension(self):
        for name in ("report.lqtest.json", "report.lqtest", "report.json", "report.assay-test.json"):
            self.assertEqual(with_suffix(name, SUITE_SUFFIX), name)

    def test_name_filter_keeps_the_json_fallback(self):
        self.assertEqual(name_filter("分析请求", ANALYSIS_SUFFIX, LEGACY_ANALYSIS_SUFFIX),
                         "分析请求 (*.assay-analysis.json *.lqanalysis.json);;JSON (*.json)")


class LegacySuiteTests(unittest.TestCase):
    def test_a_suite_saved_before_the_rename_still_opens(self):
        suite = {"version": 1, "tests": [{"name": "case", "args": [1], "expect": {"reason": "returned"}}]}
        with tempfile.TemporaryDirectory() as directory:
            for name in ("old.lqtest.json", "new.assay-test.json"):
                path = Path(directory) / name
                path.write_text(json.dumps(suite), encoding="utf-8")
                self.assertEqual(_read_suite(path)["tests"][0]["name"], "case")


if __name__ == "__main__":
    unittest.main()
