import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from assay.case import Case, Span
from assay.parameters import (bind_argument_buffers, list_templates, load_template, make_template,
                              parse_argument_buffers, save_template)
from assay.run_config import export_config, load_config


CASE = Case("x86_64", "win64", 0x1000, 0x1001, (Span(0x1000, b"\xc3", "code"),), "fixture")


class ParameterTests(unittest.TestCase):
    def test_template_and_run_config_roundtrip(self):
        buffers = parse_argument_buffers([{"index": 1, "size": 4, "data_hex": "41 00 42"}, {"index": 2, "size": 56}])
        template = make_template("示例", CASE.arch, CASE.abi, (None, None, 7), buffers)
        with tempfile.TemporaryDirectory() as work, patch.dict(os.environ, {"ASSAY_CASE_DIR": work}):
            template_id = save_template(template)
            self.assertEqual(load_template(template_id), template)
            self.assertEqual(list_templates(abi="win64")[0]["template_id"], template_id)
            self.assertEqual(list_templates(abi="sysv64"), [])
            self.assertNotIn("arg_buffers", list_templates()[0])
            self.assertEqual(template.describe()["arg_buffers"][1], {"index": 2, "size": 56, "data_hex": ""})
            config_id = export_config(CASE, args=(7,))
            self.assertTrue((Path(work) / "run-configs" / f"{config_id}.json").is_file())
            self.assertEqual(load_config(config_id).args, (7,))

    def test_rebind_can_allocate_after_a_collision(self):
        mapped = (Span(0x30000000, bytes(4096), "buffer"),)
        args, spans, bindings = bind_argument_buffers(CASE, (None, None, 7), {1: b"input", 2: bytes(56)}, mapped)
        self.assertEqual(args, (0x30001000, 0x30002000, 7))
        self.assertEqual(spans[1].data[:5], b"input")
        self.assertEqual(spans[2].data, bytes(4096))
        self.assertEqual(bindings[1].length, 56)

    def test_invalid_slot_and_abi_are_rejected(self):
        template = make_template("bound", CASE.arch, CASE.abi, (None,), {1: bytes(4)})
        other = Case(CASE.arch, "sysv64", CASE.start, CASE.end, CASE.spans, CASE.name)
        with self.assertRaisesRegex(ValueError, "win64"):
            template.check_target(other)
        with self.assertRaisesRegex(ValueError, "已有值"):
            bind_argument_buffers(CASE, (1,), {1: bytes(4)}, ())
        with self.assertRaisesRegex(ValueError, "每个参数"):
            make_template("missing", CASE.arch, CASE.abi, (None, None), {1: bytes(4)})


if __name__ == "__main__":
    unittest.main()
