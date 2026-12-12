import unittest
from unittest import mock

from assay.case import Case, Span
from assay.field_discovery import accessed_regions, plan_chunks
from assay.model_solver import discover_fields
from assay.run_config import RunConfig


ENTRY, KEY, OUT = 0x1000, 0x2000, 0x3000
# movzx eax, byte ptr [rcx] ; cmp al, 0x41 ; jne .fail ; .ok: mov eax,1 ; ret ; .fail: mov eax,2 ; ret
CODE = bytes.fromhex("0fb601" "3c41" "7506" "b801000000" "c3" "b802000000" "c3")
OK = ENTRY + 7
CASE = Case("x86_64", "win64", ENTRY, ENTRY + len(CODE), (Span(ENTRY, CODE, "code"),), "discover_fixture")
CONFIG = RunConfig(CASE, (KEY, OUT), {}, (Span(KEY, bytes(4096), "buffer"), Span(OUT, bytes(4096), "buffer")),
                   signature=None)


def discovered(status="candidate", fields=None, candidate=None):
    return {"status": status, "find": hex(OK), "avoid": [], "search": {"status": status},
            "symbolized": {"chunks": 2, "bytes": 8192, "skipped": []},
            "fields": fields if fields is not None else [
                {"address": hex(KEY), "size": 1, "kind": "buffer", "writable": True}],
            "candidate": candidate if candidate is not None else [
                {"address": hex(KEY), "size": 1, "hex": "41"}],
            "angr_procedures": [], "missing_angr_procedures": []}


class PlanChunkTests(unittest.TestCase):
    def test_renamed_constraint_variables_map_back_to_their_field(self):
        from assay.path_solver import variable_owner

        names = {"input_0", "chunk_50000000"}
        self.assertEqual(variable_owner("input_0_1_32", names), "input_0")
        self.assertEqual(variable_owner("chunk_50000000_1_8", names), "chunk_50000000")
        self.assertEqual(variable_owner("input_0", names), "input_0")
        self.assertIsNone(variable_owner("input_1_1_32", names))
        self.assertIsNone(variable_owner("chunk_50000001_1_8", names))

    def test_non_code_spans_are_split_and_capped(self):
        case = Case("x86_64", "win64", ENTRY, ENTRY + 1,
                    (Span(ENTRY, b"\xc3", "code"), Span(0x4000, bytes(600), "data"),
                     Span(0x5000, bytes(300), "buffer")), "chunks")
        chunks, skipped = plan_chunks(case, chunk_size=256, max_chunks=8)
        self.assertEqual([(address, size, kind) for address, size, kind in chunks],
                         [(0x4000, 256, "data"), (0x4100, 256, "data"), (0x4200, 88, "data"),
                          (0x5000, 256, "buffer"), (0x5100, 44, "buffer")])
        self.assertEqual(skipped, [])
        chunks, skipped = plan_chunks(case, chunk_size=256, max_chunks=2)
        self.assertEqual(len(chunks), 2)
        self.assertEqual(len(skipped), 3)
        with self.assertRaisesRegex(ValueError, "分块大小"):
            plan_chunks(case, chunk_size=0)

    def test_given_regions_replace_the_captured_spans(self):
        case = Case("x86_64", "win64", ENTRY, ENTRY + 1,
                    (Span(ENTRY, b"\xc3", "code"), Span(0x4000, bytes(600), "data")), "regions")
        chunks, skipped = plan_chunks(case, chunk_size=256, max_chunks=8, regions=[(0x4000, 100, "data")])
        self.assertEqual([(address, size, kind) for address, size, kind in chunks], [(0x4000, 100, "data")])
        self.assertEqual(skipped, [])

    def test_accessed_chunks_are_clipped_to_the_non_code_spans(self):
        spans = (Span(ENTRY, b"\xc3", "code"), Span(0x4000, bytes(600), "data"),
                 Span(0x5000, bytes(300), "buffer"))
        self.assertEqual(accessed_regions(spans, {0x4000, 0x4100, 0x5000}, 256),
                         [(0x4000, 256, "data"), (0x4100, 256, "data"), (0x5000, 256, "buffer")])
        self.assertEqual(accessed_regions(spans, {ENTRY}, 256), [])
        self.assertEqual(accessed_regions((Span(0x4080, bytes(100), "data"),), {0x4000}, 256),
                         [(0x4080, 100, "data")])


class DecidingRangeTests(unittest.TestCase):
    class Constraint:
        def __init__(self, *variables):
            self.variables = frozenset(variables)

    class StructuralConstraint:
        def __init__(self, key, *variables):
            self.key = key
            self.variables = frozenset(variables)

        def hash(self):
            return self.key

    class Found:
        def __init__(self, constraints):
            self.solver = type("Solver", (), {"constraints": constraints})()

    def test_pinned_constraints_do_not_become_deciding_fields(self):
        from assay.field_discovery import _deciding_ranges

        pin = self.Constraint("chunk_3000_1_64")
        program = self.Constraint("chunk_2000_1_8")
        variables = {"chunk_3000": {"kind": "data", "address": 0x3000, "size": 8},
                     "chunk_2000": {"kind": "buffer", "address": 0x2000, "size": 16}}
        found = self.Found([pin, program])
        self.assertEqual(_deciding_ranges(found, variables),
                         [{"address": 0x2000, "size": 16, "kind": "buffer"},
                          {"address": 0x3000, "size": 8, "kind": "data"}])
        self.assertEqual(_deciding_ranges(found, variables, [{"constraints": [pin]}]),
                         [{"address": 0x2000, "size": 16, "kind": "buffer"}])

    def test_a_rebuilt_pin_with_the_same_structure_is_still_ignored(self):
        from assay.field_discovery import _deciding_ranges

        pin = self.StructuralConstraint(7, "chunk_3000_1_64")
        rebuilt = self.StructuralConstraint(7, "chunk_3000_1_64")
        program = self.StructuralConstraint(8, "chunk_2000_1_8")
        variables = {"chunk_3000": {"kind": "data", "address": 0x3000, "size": 8},
                     "chunk_2000": {"kind": "buffer", "address": 0x2000, "size": 16}}
        found = self.Found([rebuilt, program])
        self.assertEqual(_deciding_ranges(found, variables, [{"constraints": [pin]}]),
                         [{"address": 0x2000, "size": 16, "kind": "buffer"}])

    def test_code_ranges_are_removed_from_the_pointer_targets(self):
        from assay.angr_backend import _without

        self.assertEqual(_without([(0x1000, 0x1020), (0x2000, 0x2010)], [(0x1000, 0x1020)]),
                         [(0x2000, 0x2010)])
        self.assertEqual(_without([(0x1000, 0x2000)], [(0x1800, 0x1900)]),
                         [(0x1000, 0x1800), (0x1900, 0x2000)])
        self.assertEqual(_without([(0x1000, 0x1020)], [(0x1000, 0x1020)]), [])


class DiscoverFieldsTests(unittest.TestCase):
    def test_a_discovered_field_is_verified_by_a_fixed_input_replay(self):
        with mock.patch("assay.angr_runner.invoke_discover", return_value=discovered()):
            report = discover_fields(CONFIG, OK)
        self.assertEqual(report["status"], "verified")
        self.assertEqual(report["fields"][0]["address"], hex(KEY))
        self.assertEqual(report["replay"]["stop"]["checkpoint"]["address"], hex(OK))

    def test_a_replay_that_passes_an_avoided_address_stays_pending(self):
        with mock.patch("assay.angr_runner.invoke_discover", return_value=discovered()) as invoke:
            report = discover_fields(CONFIG, OK, avoid=[ENTRY + 3])
        self.assertEqual(invoke.call_args.args[1]["avoid"], [hex(ENTRY + 3)])
        self.assertEqual(report["status"], "candidate_pending")
        self.assertEqual(report["differences"], [{"field": "avoid", "expected": "not reached",
                                                  "actual": hex(ENTRY + 3)}])

    def test_an_avoided_address_must_be_inside_the_captured_code(self):
        with self.assertRaisesRegex(ValueError, "不在已捕获代码中"):
            discover_fields(CONFIG, OK, avoid=[0x9000])

    def test_read_only_deciders_cannot_be_changed_by_an_input(self):
        fields = [{"address": "0x4000", "size": 4, "kind": "data", "writable": False}]
        with mock.patch("assay.angr_runner.invoke_discover",
                        return_value=discovered(fields=fields, candidate=[{"address": "0x4000", "size": 4,
                                                                           "hex": "01020304"}])):
            report = discover_fields(CONFIG, OK)
        self.assertEqual(report["status"], "discovered")
        self.assertIn("只读数据", report["detail"])

    def test_a_search_that_never_reaches_the_goal_keeps_its_status(self):
        with mock.patch("assay.angr_runner.invoke_discover", return_value=discovered(status="blocked")):
            report = discover_fields(CONFIG, OK)
        self.assertEqual(report["status"], "blocked")

    def test_an_angr_timeout_is_reported_as_an_exhausted_budget(self):
        from assay.angr_runner import AngrTimeout

        with mock.patch("assay.angr_runner.invoke_discover",
                        side_effect=AngrTimeout("angr 在 180 秒内没有返回结果。")):
            report = discover_fields(CONFIG, OK)
        self.assertEqual(report["status"], "budget_exhausted")
        self.assertIn("没有返回结果", report["detail"])

    def test_the_goal_must_be_inside_the_captured_code(self):
        with self.assertRaisesRegex(ValueError, "不在已捕获代码中"):
            discover_fields(CONFIG, 0x9000)

    def test_the_report_keeps_the_pinned_pointers(self):
        found = discovered()
        found["pins"] = {"count": 1, "events": [{"kind": "address", "value": hex(KEY), "mapped": True,
                                                 "pc": hex(ENTRY + 5)}]}
        with mock.patch("assay.angr_runner.invoke_discover", return_value=found):
            report = discover_fields(CONFIG, OK)
        self.assertEqual(report["scope"], "all")
        self.assertEqual(report["pins"]["count"], 1)
        self.assertEqual(report["pins"]["events"][0]["value"], hex(KEY))

    def test_the_scope_must_be_known(self):
        with self.assertRaisesRegex(ValueError, "搜索范围"):
            discover_fields(CONFIG, OK, scope="everything")

    def test_the_accessed_scope_searches_only_what_the_baseline_touched(self):
        with mock.patch("assay.angr_runner.invoke_discover", return_value=discovered()) as invoke:
            report = discover_fields(CONFIG, OK, scope="accessed")
        self.assertEqual(invoke.call_args.args[1]["regions"], [[KEY, 256, "buffer"]])
        self.assertEqual(report["scope"], "accessed")
        self.assertIsNotNone(report["baseline"])
        self.assertNotIn("warning", report)

    def test_an_incomplete_baseline_warns_that_the_scope_may_be_too_small(self):
        stop = {"status": "blocked", "reason": "outside_code", "pc": "0x5000"}
        with mock.patch("assay.model_solver._accessed_regions", return_value=([], stop)), \
                mock.patch("assay.angr_runner.invoke_discover", return_value=discovered(status="blocked")):
            report = discover_fields(CONFIG, OK, scope="accessed")
        self.assertIn("outside_code", report["warning"])
        self.assertIn('scope="all"', report["warning"])


class RefineFailureTests(unittest.TestCase):
    """Only a refined search that ran out of paths may claim the goal is unreachable."""

    RANGE = {"kind": "buffer", "address": KEY, "size": 1}

    def _discover(self, refined_status):
        from assay.field_discovery import discover

        coarse = (object(), {"status": "candidate", "stubs": []}, {}, [], [])
        refined = (None, {"status": refined_status, "stubs": []}, {}, [], [])
        with mock.patch("assay.field_discovery._search", side_effect=[coarse, refined]), \
                mock.patch("assay.field_discovery._deciding_ranges", return_value=[dict(self.RANGE)]), \
                mock.patch("assay.field_discovery._candidate", return_value=[]):
            return discover(CASE, {"find": hex(OK), "avoid": []})

    def test_a_refined_search_without_a_path_claims_impossibility(self):
        result = self._discover("no_solution")
        self.assertEqual(result["status"], "no_solution")
        self.assertIn("只改变可写输入不够", result["detail"])

    def test_a_refined_search_that_stopped_early_keeps_the_coarse_evidence(self):
        for status in ("blocked", "budget_exhausted"):
            with self.subTest(status=status):
                result = self._discover(status)
                self.assertEqual(result["status"], "candidate")
                self.assertIn(status, result["warning"])
                self.assertEqual(result["fields"],
                                 [{"address": hex(KEY), "size": 1, "kind": "buffer", "writable": True}])


if __name__ == "__main__":
    unittest.main()
