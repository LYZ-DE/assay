"""The fuzz dialog's report rendering and its offscreen construction, which need no IDA window."""

import os
import tempfile
import unittest
from unittest import mock

import pytest

pytest.importorskip("PySide6", reason="需要 PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6 import QtWidgets

from assay.case import Case, Span
from assay.ida_fuzz_dialog import (FuzzDialog, finding_detail, finding_rows, outcome_chips, parse_regions,
                                   return_chips, summary_tiles, unmodeled_lines)
from assay.run_config import export_config


def sample_report():
    return {"status": "completed", "runs": 5000, "runs_per_second": 341.2, "elapsed_ms": 14656,
            "outcomes": {"returned": 4321, "crash": 621, "hang": 58},
            "return_values": {"0x1": 4000, "0x2": 321},
            "coverage": {"edges": 24, "instructions": 21}, "corpus": 4,
            "findings": [{"kind": "crash", "reason": "memory_fault", "reproduced": True,
                          "stop": {"reason": "memory_fault", "instruction_pc": "0x102c", "pc": "0x102c",
                                   "memory": {"access": "read", "address": "0x4000", "size": 8},
                                   "evidence": {"kind": "unmapped_memory"}},
                          "instructions_dispatched": 12, "return_value": "0x0",
                          "changed_registers": {"rax": "0x0"}, "stubs": [], "stub_output": [],
                          "input": {"size": 80, "hex": "41" + "00" * 79, "preview_hex": "41" + "00" * 63},
                          "config_id": "0123456789abcdef0123456789abcdef"}],
            "unmodeled": [{"reason": "outside_code", "stop": {"target_pc": "0x5000", "import": "fgets"}}]}


class RenderTests(unittest.TestCase):
    def test_the_tiles_show_the_headline_numbers(self):
        self.assertEqual(summary_tiles(sample_report()),
                         [("运行次数", "5,000"), ("速度", "341 次/秒"), ("边覆盖", "24"), ("语料", "4"), ("发现", "1")])
        self.assertEqual(summary_tiles({})[1], ("速度", "—"))

    def test_outcome_and_return_chips_keep_a_stable_order(self):
        self.assertEqual(outcome_chips(sample_report()),
                         [("returned", "正常返回", 4321), ("crash", "仿真异常", 621), ("hang", "挂起", 58)])
        self.assertEqual(return_chips(sample_report()), [("0x1", 4000), ("0x2", 321)])
        many = {"return_values": {f"0x{index}": index for index in range(10)}}
        self.assertEqual(return_chips(many), [("0x9", 9), ("0x8", 8), ("0x7", 7), ("0x6", 6), ("0x5", 5), ("0x4", 4)])

    def test_a_finding_row_and_its_detail_describe_the_stop(self):
        finding = sample_report()["findings"][0]
        self.assertEqual(finding_rows(sample_report()),
                         [["仿真异常", "memory_fault", "0x102c", "41" + " 00" * 15 + " …", "01234567"]])
        detail = finding_detail(finding)
        self.assertIn("仿真异常  memory_fault  指令 0x102c", detail)
        self.assertIn("访存 read 0x4000  8 字节", detail)
        self.assertIn("证据 unmapped_memory", detail)
        self.assertIn("寄存器 rax=0x0", detail)
        self.assertIn("运行配置 0123456789abcdef0123456789abcdef", detail)

    def test_a_finding_that_did_not_reproduce_and_a_long_input_are_flagged(self):
        finding = dict(sample_report()["findings"][0], reproduced=False)
        finding["input"] = {"size": 4096, "hex": None, "preview_hex": "00" * 64}
        detail = finding_detail(finding)
        self.assertIn("复跑结果与发现时不一致", detail)
        self.assertIn("输入 4096 字节（过长，只显示前 64 字节）", detail)

    def test_an_unmodeled_import_is_explained(self):
        self.assertEqual(unmodeled_lines(sample_report()),
                         ["跳到未捕获的地址 0x5000（导入 fgets），在「外部调用桩…」里为它配置桩后重试。"])
        self.assertEqual(unmodeled_lines({}), [])

    def test_region_text_is_parsed_or_rejected(self):
        self.assertIsNone(parse_regions("  "))
        self.assertEqual(parse_regions('[{"kind": "stdin", "size": 4}]'), [{"kind": "stdin", "size": 4}])
        for text, message in (("{", "不是合法的 JSON"), ("{}", "JSON 数组"), ("[1]", "每项是一个对象")):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, message):
                parse_regions(text)


class DialogTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        environment = mock.patch.dict(os.environ, {"ASSAY_CASE_DIR": directory.name})
        environment.start()
        self.addCleanup(environment.stop)
        self.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])

    def test_the_dialog_builds_and_shows_a_report(self):
        code = bytes.fromhex("b801000000" "c3")  # mov eax, 1 ; ret
        case = Case("x86_64", "sysv64", 0x1000, 0x1000 + len(code), (Span(0x1000, code, "code"),), "tiny")
        config_id = export_config(case, buffers=(Span(0x3000, bytes(4096), "buffer"),))
        dialog = FuzzDialog(None, config_id)
        self.addCleanup(dialog.close)
        dialog.show_report(sample_report())
        self.assertEqual(dialog.table.rowCount(), 1)
        self.assertEqual(dialog.table.item(0, 0).text(), "仿真异常")
        self.assertEqual(dialog.table.item(0, 2).text(), "0x102c")
        self.assertIn("memory_fault", dialog.details.toPlainText())
        self.assertIn("跳到未捕获的地址 0x5000", dialog.unmodeled.text())
        self.assertEqual(dialog.tile_values[0].text(), "5,000")
        self.assertIn("已完成 · 用时 14.7 秒", dialog.status.text())
        dialog.show_report({})
        self.assertEqual(dialog.table.rowCount(), 0)
        self.assertEqual(dialog.details.toPlainText(), "本次未记录仿真异常或失败分支。")
        dialog.show_report({"outcomes": {"budget_exhausted": 3}, "interruptions": [
            {"kind": "budget_exhausted", "count": 3, "reason": "instruction_limit", "stop": {"pc": "0x1001"}}]})
        self.assertIn("未完成", dialog.details.toPlainText())
        self.assertIn("instruction_limit", dialog.unmodeled.text())

    def test_starting_a_search_fills_the_dialog_with_its_report(self):
        code = bytes.fromhex("b801000000" "c3")  # mov eax, 1 ; ret
        case = Case("x86_64", "sysv64", 0x1000, 0x1000 + len(code), (Span(0x1000, code, "code"),), "tiny")
        config_id = export_config(case, buffers=(Span(0x3000, bytes(4096), "buffer"),))
        dialog = FuzzDialog(None, config_id)
        self.addCleanup(dialog.close)
        dialog.max_runs.setValue(20)
        dialog._start()
        self.assertFalse(dialog.start_button.isEnabled())
        dialog.future.result(timeout=60)
        dialog._poll()
        self.assertTrue(dialog.start_button.isEnabled())
        self.assertEqual(dialog.report["runs"], 20)
        self.assertEqual(dialog.table.rowCount(), 0)
        self.assertIn("已完成", dialog.status.text())


if __name__ == "__main__":
    unittest.main()
