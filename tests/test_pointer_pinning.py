"""Pointer pinning in the explicit-model path: the report shape and an end-to-end check."""

import importlib.util
import unittest
from unittest import mock

from assay.case import Case, Span
from assay.model_solver import solve_model
from assay.models import parse_model
from assay.path_solver import branch_fields
from assay.run_config import RunConfig

ENTRY, POINTER = 0x1000, 0x3000
# movabs rax, 0x3000 ; mov rcx, [rax] ; movzx eax, byte [rcx] ; mov eax, 1 ; cmp eax, 1 ;
# jne .fail ; .ok: mov eax, 1 ; ret ; .fail: mov eax, 2 ; ret
# The declared field is the pointer the code dereferences; the branch itself depends on
# constants, so a pinned pointer must not be reported as field influence.
CODE = bytes.fromhex("48b80030000000000000" "488b08" "0fb601" "b801000000" "83f801" "7506"
                     "b801000000" "c3" "b802000000" "c3")
GOAL = ENTRY + 0x1A
CASE = Case("x86_64", "win64", ENTRY, ENTRY + len(CODE), (Span(ENTRY, CODE, "code"),),
            "pointer_fixture", debugger_stack=POINTER)
CONFIG = RunConfig(CASE, (), {"rsp": POINTER},
                   (Span(POINTER, POINTER.to_bytes(8, "little"), "buffer"),), signature=None)
MODEL = parse_model({"name": "pointer",
                     "fields": [{"name": "ptr", "address": hex(POINTER), "type": "u64"}],
                     "find": hex(GOAL), "instructions": 200, "timeout_ms": 20000},
                    case=CASE, buffers=CONFIG.buffers)
SHORT_MODEL = parse_model({"name": "pointer",
                           "fields": [{"name": "ptr", "address": hex(POINTER), "type": "u64"}],
                           "find": hex(GOAL), "instructions": 1, "timeout_ms": 20000},
                          case=CASE, buffers=CONFIG.buffers)


def _angr_runtime_available():
    try:
        from assay.angr_runner import command

        command()
        return True
    except Exception:  # noqa: BLE001 - the runtime is optional
        return False


class BranchFieldTests(unittest.TestCase):
    class Constraint:
        def __init__(self, *variables):
            self.variables = frozenset(variables)

    class StructuralConstraint:
        def __init__(self, key, *variables):
            self.key = key
            self.variables = frozenset(variables)

        def hash(self):
            return self.key

    class Successor:
        def __init__(self, constraints):
            self.solver = type("Solver", (), {"constraints": constraints})()

    def test_pinned_constraints_do_not_count_as_field_influence(self):
        pin = self.Constraint("input_0_1_64")
        program = self.Constraint("input_1_1_8")
        successors = [self.Successor([pin, program])]
        self.assertEqual(branch_fields(successors, set(), ["input_0", "input_1"]), ["input_0", "input_1"])
        self.assertEqual(branch_fields(successors, set(), ["input_0", "input_1"], [{"constraints": [pin]}]),
                         ["input_1"])

    def test_a_rebuilt_pin_with_the_same_structure_is_still_ignored(self):
        pin = self.StructuralConstraint(7, "input_0_1_64")
        rebuilt = self.StructuralConstraint(7, "input_0_1_64")
        program = self.StructuralConstraint(8, "input_1_1_8")
        successors = [self.Successor([rebuilt, program])]
        self.assertEqual(branch_fields(successors, set(), ["input_0", "input_1"], [{"constraints": [pin]}]),
                         ["input_1"])

    def test_only_the_constraints_a_step_added_are_considered(self):
        old = self.Constraint("input_0")
        new = self.Constraint("input_1")
        successors = [self.Successor([old, new])]
        self.assertEqual(branch_fields(successors, {id(old)}, ["input_0", "input_1"]), ["input_1"])


class SolveModelPinReportTests(unittest.TestCase):
    def test_the_report_surfaces_the_pinned_pointers(self):
        solved = {"status": "candidate", "search": {"status": "candidate"},
                  "diagnostics": {"fields": [{"name": "input_0", "branches": []}],
                                  "unused_fields": ["input_0"]},
                  "pins": {"count": 1, "kinds": {"address": 1},
                           "events": [{"kind": "address", "value": hex(POINTER), "mapped": True,
                                       "pc": hex(ENTRY + 0xD)}]},
                  "inputs": [{"name": "ptr", "address": hex(POINTER),
                              "hex": POINTER.to_bytes(8, "little").hex()}]}
        with mock.patch("assay.angr_runner.invoke_path", return_value=solved):
            report = solve_model(CONFIG, MODEL)
        self.assertEqual(report["pins"]["count"], 1)
        self.assertEqual(report["pins"]["kinds"], {"address": 1})
        self.assertEqual(report["status"], "verified")


@unittest.skipUnless(importlib.util.find_spec("unicorn") and _angr_runtime_available(),
                     "需要 unicorn 与 angr 运行时")
class PinnedExplicitModelTests(unittest.TestCase):
    def test_a_pointer_field_is_pinned_and_the_candidate_still_replays(self):
        report = solve_model(CONFIG, MODEL)
        self.assertEqual(report["status"], "verified")
        self.assertGreaterEqual(report["pins"]["count"], 1)
        self.assertEqual(report["diagnostics"]["unused_fields"], ["input_0"])
        self.assertNotIn("partial", report["diagnostics"])
        self.assertEqual(report["replay"]["stop"]["checkpoint"]["address"], hex(GOAL))

    def test_an_unfinished_search_marks_the_influence_diagnostics_as_partial(self):
        report = solve_model(CONFIG, SHORT_MODEL)
        self.assertEqual(report["status"], "budget_exhausted")
        self.assertTrue(report["diagnostics"]["partial"])
        self.assertIn("不完整", report["diagnostics"]["partial_reason"])


if __name__ == "__main__":
    unittest.main()
