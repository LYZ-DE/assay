import unittest
from dataclasses import replace

from assay.case import Case, Span
from assay.engine import Session
from assay.run_config import RunConfig
from assay.verification import snapshot_config, verify_fixed_input


ENTRY, IN, OUT = 0x1000, 0x2000, 0x3000
# Compare the first input byte with 'A'. Write 42 and return 7, or write 17 and return 9.
CODE = bytes.fromhex("80 39 41 75 09 c6 02 2a b8 07 00 00 00 c3 c6 02 11 b8 09 00 00 00 c3")
CASE = Case("x86_64", "win64", ENTRY, ENTRY + len(CODE), (Span(ENTRY, CODE, "code"),), "verify_record")
CHECKPOINTS = {"success": ENTRY + 5, "failure": ENTRY + 14}


def fixture(value=b"A"):
    return RunConfig(CASE, (IN, OUT), {}, (Span(IN, value, "buffer"), Span(OUT, b"\0", "buffer")),
                     signature=None, checkpoints=CHECKPOINTS)


class VerificationTests(unittest.TestCase):
    def test_success_checkpoint_stops_before_its_instruction(self):
        report = verify_fixed_input(fixture(), expect="success", outputs=[{"address": OUT, "size": 1, "expected_hex": "00"}])
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["stop"]["checkpoint"]["address"], hex(CHECKPOINTS["success"]))
        self.assertEqual(report["outputs"][0]["actual_hex"], "00")

    def test_failure_checkpoint_and_expected_rejection_are_distinct_assertions(self):
        config = fixture(b"B")
        report = verify_fixed_input(config, expect="success")
        self.assertEqual((report["status"], report["observed"]), ("failed", "failure"))
        self.assertEqual(report["differences"][0]["field"], "outcome")
        self.assertEqual(verify_fixed_input(config, expect="failure")["status"], "passed")

    def test_return_checks_skip_labels_and_report_real_differences(self):
        report = verify_fixed_input(fixture(), expect="returned", expected_return="0x7",
                                    outputs=[{"address": OUT, "size": 1, "expected_hex": "ff"}])
        self.assertEqual(report["observed"], "returned")
        self.assertEqual(report["stop"]["return_value"], "0x7")
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["differences"], [{"field": "output", "address": hex(OUT),
                                                  "expected": "ff", "actual": "2a"}])

    def test_selected_range_end_is_not_a_function_return(self):
        case = Case("x86_64", "win64", ENTRY, ENTRY + 1, (Span(ENTRY, b"\x90\xc3", "code"),),
                    "selection", selection=True)
        config = RunConfig(case, (), {}, (), signature=None)
        report = verify_fixed_input(config, expect="range_end")
        self.assertEqual((report["status"], report["observed"]), ("passed", "range_end"))
        self.assertIsNone(report["stop"]["return_value"])

    def test_blocked_and_budget_keep_raw_stop_and_no_output_assertion(self):
        for config, options, status, reason in (
            (replace(fixture(), args=(0xDEAD0000, OUT)), {}, "blocked", "memory_fault"),
            (fixture(), {"instructions": 1}, "budget_exhausted", "instruction_limit"),
        ):
            with self.subTest(status=status):
                report = verify_fixed_input(config, expect="returned", outputs=[{"address": OUT, "size": 1}], **options)
                self.assertEqual(report["status"], status)
                self.assertEqual(report["stop"]["reason"], reason)
                self.assertIsNone(report["observed"])
                self.assertEqual(report["outputs"], [])
                self.assertEqual(report["differences"], [])

    def test_reaching_an_avoided_address_fails_the_replay(self):
        report = verify_fixed_input(fixture(), expect="success", avoid=[ENTRY + 3])
        self.assertEqual((report["status"], report["observed"]), ("failed", "avoided"))
        self.assertEqual(report["differences"], [{"field": "avoid", "expected": "not reached",
                                                  "actual": hex(ENTRY + 3)}])
        # The goal itself is still reached, and an address after it is not on the way to it.
        self.assertEqual(verify_fixed_input(fixture(), expect="success")["status"], "passed")
        self.assertEqual(verify_fixed_input(fixture(), expect="success", avoid=[ENTRY + 8])["status"], "passed")
        self.assertEqual(verify_fixed_input(fixture(), expect="returned", avoid=[ENTRY + 8])["status"], "failed")
        with self.assertRaisesRegex(ValueError, "不在已捕获代码中"):
            verify_fixed_input(fixture(), expect="success", avoid=[0x9000])

    def test_snapshot_ignores_live_edits_and_preserves_source_session(self):
        config = fixture()
        source = Session(config.case, config.buffers, config.registers, args=config.args)
        source.run(1)
        source.write(OUT, b"\xff")
        source.set_registers({"rcx": "0xDEAD0000"})
        pc = source.pc
        report = verify_fixed_input(snapshot_config(source), expect="returned", expected_return=7,
                                    outputs=[{"address": OUT, "size": 1, "expected_hex": "2a"}])
        self.assertEqual(report["status"], "passed")
        self.assertEqual(source.pc, pc)
        self.assertEqual(source.read(OUT, 1), b"\xff")

    def test_validate_output_and_branch_contract_before_execution(self):
        with self.assertRaisesRegex(ValueError, "同一缓冲区"):
            verify_fixed_input(fixture(), expect="returned", outputs=[{"address": OUT, "size": 2}])
        with self.assertRaisesRegex(ValueError, "长度"):
            verify_fixed_input(fixture(), expect="returned", outputs=[{"address": OUT, "size": 1, "expected_hex": "aabb"}])
        with self.assertRaisesRegex(ValueError, "判断点"):
            verify_fixed_input(replace(fixture(), checkpoints={}), expect="success")


if __name__ == "__main__":
    unittest.main()
