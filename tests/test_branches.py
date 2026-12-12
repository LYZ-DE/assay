import unittest
from unittest import mock

from assay.branches import branch_sides, observed_branches, other_side
from assay.case import Case, Span
from assay.engine import Session
from assay.model_solver import solve_branch
from assay.models import parse_model
from assay.run_config import RunConfig


ENTRY, IN = 0x1000, 0x2000
# movzx eax, byte ptr [rcx] ; cmp al, 0x41 ; jne .fail ; .ok: mov eax,1 ; ret ; .fail: mov eax,2 ; ret
CODE = bytes.fromhex("0fb601" "3c41" "7506" "b801000000" "c3" "b802000000" "c3")
BRANCH, OK, FAIL = ENTRY + 5, ENTRY + 7, ENTRY + 0xD
CASE = Case("x86_64", "win64", ENTRY, ENTRY + len(CODE), (Span(ENTRY, CODE, "code"),), "branch_fixture")


SETTERS = {"watched_branches": "set_watched_branches", "assertions": "set_branch_assertions",
           "forced": "set_forced_branches"}


def run(buffer=b"\0", **options):
    session = Session(CASE, (Span(IN, buffer, "buffer"),), args=(IN,))
    for name, value in options.items():
        getattr(session, SETTERS[name])(value)
    return session.run(100, 250, 0)


class BranchDecoderTests(unittest.TestCase):
    def test_x86_short_and_near_conditional_jumps(self):
        sides = branch_sides(CASE, BRANCH)
        self.assertEqual(sides, {"address": hex(BRANCH), "size": 2, "fallthrough": hex(OK),
                                 "target": hex(FAIL)})
        near = Case("x86_64", "win64", ENTRY, ENTRY + 6,
                    (Span(ENTRY, bytes.fromhex("0f85") + (0x40).to_bytes(4, "little", signed=True), "code"),),
                    "near")
        self.assertEqual(branch_sides(near, ENTRY)["target"], hex(ENTRY + 6 + 0x40))

    def test_arm64_conditional_branches(self):
        for word, expected in ((0x54000800, ENTRY + 0x100),  # b.eq +0x100
                               (0x34000400, ENTRY + 0x80),   # cbz w0, +0x80
                               (0x36000200, ENTRY + 0x40)):  # tbz w0, #0, +0x40
            case = Case("arm64", "aapcs64", ENTRY, ENTRY + 8,
                        (Span(ENTRY, word.to_bytes(4, "little") + bytes(4), "code"),), "arm")
            self.assertEqual(branch_sides(case, ENTRY)["target"], hex(expected), hex(word))

    def test_undecodable_or_unmapped_addresses_return_nothing(self):
        self.assertIsNone(branch_sides(CASE, ENTRY))  # movzx is not a branch
        self.assertIsNone(branch_sides(CASE, 0x9000))
        self.assertIsNone(other_side(branch_sides(CASE, BRANCH), 0x9000))

    def test_observed_branches_come_from_a_recorded_trace(self):
        rows = [{"address": hex(ENTRY), "next_pc": hex(ENTRY + 3)},
                {"address": hex(BRANCH), "next_pc": hex(FAIL)},
                {"address": hex(BRANCH), "next_pc": hex(FAIL)},
                {"address": hex(FAIL), "next_pc": hex(FAIL + 5)}]
        self.assertEqual(observed_branches(CASE, rows), [(BRANCH, FAIL, OK)])


class EngineBranchTests(unittest.TestCase):
    def test_watched_branch_records_the_side_taken(self):
        result = run(watched_branches=[BRANCH])
        self.assertEqual(result["branches"], [{"address": hex(BRANCH), "actual": hex(FAIL),
                                              "expected": None, "matched": True}])
        self.assertEqual(result["return_value"], "0x2")

    def test_branch_assertion_stops_on_the_wrong_side(self):
        result = run(assertions={BRANCH: OK})
        self.assertEqual(result["reason"], "branch_mismatch")
        self.assertEqual(result["branches"][0]["matched"], False)
        self.assertEqual(result["detail"], {"address": hex(BRANCH), "expected": hex(OK), "actual": hex(FAIL)})

    def test_branch_assertion_passes_on_the_expected_side(self):
        result = run(b"\x41", assertions={BRANCH: OK})
        self.assertEqual(result["reason"], "returned")
        self.assertEqual(result["return_value"], "0x1")

    def test_forced_branch_takes_the_other_side_without_solving(self):
        result = run(forced={BRANCH: OK})
        self.assertEqual((result["reason"], result["return_value"]), ("returned", "0x1"))
        self.assertEqual(result["forced"], [{"address": hex(BRANCH), "target": hex(OK)}])

    def test_branch_targets_must_stay_inside_the_captured_code(self):
        session = Session(CASE)
        for name, value in (("watched_branches", [0x9000]), ("branch_assertions", {BRANCH: 0x9000}),
                            ("forced_branches", {0x9000: OK})):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "已捕获代码"):
                getattr(session, f"set_{name}")(value)


class EngineArgumentHintTests(unittest.TestCase):
    def test_a_fault_on_an_argument_value_names_the_argument(self):
        # movzx eax, byte ptr [rcx] with rcx = 4 dereferences the value 4 itself.
        code = bytes.fromhex("0fb601" "c3")
        case = Case("x86_64", "win64", ENTRY, ENTRY + len(code), (Span(ENTRY, code, "code"),), "deref")
        result = Session(case, args=(4,)).run(10, 250, 0)
        self.assertEqual(result["reason"], "memory_fault")
        self.assertEqual(result["detail"]["argument_index"], 1)
        self.assertIn("参数 1", result["detail"]["hint"])

    def test_a_fault_elsewhere_reports_no_argument(self):
        code = bytes.fromhex("0fb6042500009000" "c3")  # movzx eax, byte ptr [0x900000]
        case = Case("x86_64", "win64", ENTRY, ENTRY + len(code), (Span(ENTRY, code, "code"),), "deref")
        result = Session(case, args=(4,)).run(10, 250, 0)
        self.assertEqual(result["reason"], "memory_fault")
        self.assertNotIn("argument_index", result["detail"])


class BranchSolveTests(unittest.TestCase):
    def setUp(self):
        self.config = RunConfig(CASE, (IN,), {}, (Span(IN, b"\0", "buffer"),), signature=None)
        self.model = parse_model({"name": "flip", "fields": [{"name": "key", "address": hex(IN), "type": "u8"}],
                                 "find": hex(OK)}, case=CASE, buffers=self.config.buffers)

    def solved(self, value):
        return {"status": "candidate", "search": {"status": "candidate"},
                "diagnostics": {"fields": [{"name": "input_0", "branches": [hex(BRANCH)]}], "unused_fields": []},
                "inputs": [{"name": "key", "address": hex(IN), "size": 1, "type": "u8", "endian": "little",
                            "minimum": 0, "maximum": 255, "hex": value}]}

    def test_flip_solves_for_the_other_side_and_verifies_it(self):
        with mock.patch("assay.angr_runner.invoke_path", return_value=self.solved("41")) as invoke:
            report = solve_branch(self.config, self.model, BRANCH)
        self.assertEqual(report["status"], "verified")
        self.assertEqual(report["branch"]["taken"], hex(FAIL))
        self.assertEqual(report["branch"]["other"], hex(OK))
        request = invoke.call_args.args[1]
        self.assertEqual(request["find"], hex(OK))
        self.assertIn(hex(FAIL), request["avoid"])
        self.assertEqual(report["replay"]["observed"]["actual"], hex(OK))
        self.assertEqual(report["diagnostics"]["unused_fields"], [])

    def test_flip_keeps_a_candidate_that_still_takes_the_old_side(self):
        with mock.patch("assay.angr_runner.invoke_path", return_value=self.solved("42")):
            report = solve_branch(self.config, self.model, BRANCH)
        self.assertEqual(report["status"], "candidate_pending")
        self.assertEqual(report["differences"][0]["field"], "branch")
        self.assertEqual(report["differences"][0]["actual"], hex(FAIL))

    def test_flip_keeps_a_candidate_that_passes_an_avoided_address(self):
        model = parse_model({"name": "flip", "fields": [{"name": "key", "address": hex(IN), "type": "u8"}],
                             "find": hex(OK), "avoid": [hex(ENTRY + 3)]}, case=CASE, buffers=self.config.buffers)
        with mock.patch("assay.angr_runner.invoke_path", return_value=self.solved("41")):
            report = solve_branch(self.config, model, BRANCH)
        self.assertEqual(report["status"], "candidate_pending")
        self.assertEqual(report["differences"], [{"field": "avoid", "expected": "not reached",
                                                  "actual": hex(ENTRY + 3)}])

    def test_flip_needs_the_baseline_to_reach_the_branch(self):
        report = solve_branch(self.config, self.model, OK)
        self.assertEqual(report["status"], "blocked")
        self.assertIn("没有到达", report["detail"])


if __name__ == "__main__":
    unittest.main()
