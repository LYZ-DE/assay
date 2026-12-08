"""The discovery dialog's report text, which needs no IDA window."""

import unittest

import pytest

pytest.importorskip("PySide6", reason="需要 PySide6")

from assay.ida_discover_dialog import render_discover_report


def verified_report():
    return {"status": "verified", "find": "0x1009", "scope": "all",
            "symbolized": {"chunks": 2, "bytes": 512, "skipped": []},
            "fields": [{"address": "0x2000", "size": 2, "kind": "buffer", "writable": True}],
            "candidate": [{"address": "0x2000", "size": 2, "hex": "3412"}],
            "pins": {"count": 1, "kinds": {"address": 1},
                     "events": [{"kind": "address", "value": "0x3000", "mapped": True, "pc": "0x100d"}]},
            "replay": {"status": "passed",
                       "stop": {"reason": "breakpoint", "checkpoint": {"address": "0x1009"}}},
            "differences": []}


class RenderDiscoverReportTests(unittest.TestCase):
    def test_a_verified_report_shows_the_field_candidate_pins_and_replay(self):
        text = render_discover_report(verified_report())
        self.assertIn("状态 verified", text)
        self.assertIn("目标 0x1009  范围 all", text)
        self.assertIn("符号化 2 块 / 512 字节", text)
        self.assertIn("字段 0x2000  2 字节  buffer", text)
        self.assertIn("候选 0x2000  2 字节  3412", text)
        self.assertIn("固定指针 1 次（address 1）", text)
        self.assertIn("固定 address 0x3000  指令 0x100d  已映射", text)
        self.assertIn("复跑 passed  breakpoint  检查点 0x1009", text)

    def test_a_read_only_decider_and_a_warning_are_shown(self):
        report = verified_report()
        report.update(status="discovered",
                      detail="决定目标的内存全部是只读数据，无法通过输入改变。",
                      warning="基线运行以 outside_code 提前停下，访问范围可能不完整。",
                      fields=[{"address": "0x4000", "size": 4, "kind": "data", "writable": False}],
                      replay=None)
        text = render_discover_report(report)
        self.assertIn("状态 discovered", text)
        self.assertIn("只读，无法用输入改变", text)
        self.assertIn("提示 基线运行以 outside_code", text)
        self.assertNotIn("复跑", text)

    def test_an_exhausted_search_keeps_the_advice_and_the_skipped_blocks(self):
        report = {"status": "budget_exhausted", "find": "0x1009", "scope": "accessed",
                  "detail": "搜索在预算内没有走完：可以增大 instructions 或 timeout_ms。",
                  "symbolized": {"chunks": 12, "bytes": 1440,
                                 "skipped": [{"address": "0x5000", "size": 256, "kind": "buffer"}]},
                  "fields": [], "candidate": [], "pins": {"count": 0, "kinds": {}, "events": []},
                  "baseline": {"reason": "outside_code", "pc": "0x4040a8"},
                  "replay": None, "differences": []}
        text = render_discover_report(report)
        self.assertIn("状态 budget_exhausted", text)
        self.assertIn("搜索在预算内没有走完", text)
        self.assertIn("另有 1 块未纳入", text)
        self.assertIn("基线 outside_code  0x4040a8", text)
        self.assertNotIn("固定指针", text)

    def test_a_minimal_report_does_not_fail(self):
        self.assertEqual(render_discover_report({}), "状态 None\n目标 None  范围 None")


if __name__ == "__main__":
    unittest.main()
