import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from assay.case import Case, Span
from assay.trace_compare import compare_traces
from assay.trace_file import save_trace
from assay.trace_query import query_trace
from assay.trace_source import trace_source


ENTRY = 0x1000
SENTINEL = 0x700000010000
# cmp edi,5 ; jle +6 ; mov eax,1 ; ret ; mov eax,2 ; ret
CODE = bytes.fromhex("83ff05" "7e06" "b801000000" "c3" "b802000000" "c3")
CASE = Case("x86_64", "sysv64", ENTRY, ENTRY + len(CODE), (Span(ENTRY, CODE, "code"),), "compare_fixture")


def row(sequence, address, size, next_pc, status="completed"):
    return {"sequence": sequence, "address": hex(address), "size": size, "next_pc": hex(next_pc),
            "status": status, "changes": {}}


# The first argument is 7, so the branch is not taken.
TAKEN = [row(1, 0x1000, 3, 0x1003), row(2, 0x1003, 2, 0x1005),
         row(3, 0x1005, 5, 0x100A), row(4, 0x100A, 1, SENTINEL)]
# The first argument is 3, so the branch is taken.
SKIPPED = [row(1, 0x1000, 3, 0x1003), row(2, 0x1003, 2, 0x100B),
           row(3, 0x100B, 5, 0x1010), row(4, 0x1010, 1, SENTINEL)]


class TraceCompareTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        environment = mock.patch.dict(os.environ, {"ASSAY_CASE_DIR": directory.name})
        environment.start()
        self.addCleanup(environment.stop)
        self.traces = Path(directory.name) / "shared-traces"
        self.traces.mkdir()
        self.counter = 0

    def write(self, rows, status, pc=None):
        self.counter += 1
        trace_id = f"{self.counter:032x}"
        save_trace(self.traces / f"{trace_id}.trace", CASE, rows, register_names=["rax"],
                   omitted=0, status=status, pc=pc)
        return trace_id

    def returned(self, rows):
        return self.write(rows, "returned", pc=hex(SENTINEL))

    def test_identical_recordings_are_equal(self):
        left, right = self.returned(TAKEN), self.returned(TAKEN)
        report = compare_traces(left, right)
        self.assertEqual((report["status"], report["reason"], report["compared"]), ("equal", "recorded_rows_match", 4))
        self.assertEqual(report["evidence"]["control_flow"]["status"], "equal")
        self.assertEqual(report["evidence"]["code"]["status"], "equal")

    def test_folding_stops_at_gaps_incomplete_steps_and_scan_boundaries(self):
        records = [row(i, ENTRY, 2, ENTRY) for i in range(1, 4201)]
        records[2]["status"] = "unconfirmed"
        records[6]["next_pc"] = hex(ENTRY + 10)
        del records[4]
        # Leave the original final sequence in the header despite the gap.
        tid = "f" * 32
        save_trace(self.traces / f"{tid}.trace", CASE, records, register_names=[],
                   omitted=1, status="timeout")
        first = query_trace(tid, fold_loops=True)
        self.assertEqual([(r["sequence"], r.get("last_sequence")) for r in first["rows"]],
                         [(1, 2), (3, None), (4, None), (6, 7), (8, 4097)])
        self.assertEqual(first["rows"][1]["status"], "unconfirmed")
        self.assertIsNotNone(first["next_cursor"])
        second = query_trace(tid, cursor=first["next_cursor"], fold_loops=True)
        self.assertEqual(second["rows"][0]["sequence"], 4098)
        self.assertEqual(second["rows"][0]["last_sequence"], 4200)
        self.assertIsNone(second["next_cursor"])

    def test_read_source_looks_back_across_windows_and_stops_before_the_selected_read(self):
        rows = [row(i, ENTRY, 2, ENTRY) for i in range(1, 4101)]
        store = {"kind": "write", "address": "0x6000", "size": 1, "value": "0x51"}
        read = dict(store, kind="read")
        rows[0]["memory"] = [store]
        rows[-1]["memory"] = [read, dict(store, value="0x52"), dict(read, value="0x52"), store]
        tid = self.returned(rows)
        first = trace_source(tid, 4100)
        self.assertEqual(first["fragments"][0]["status"], "window_limit")
        previous = trace_source(tid, 4100, end_sequence=first["next_end_sequence"])
        self.assertEqual(previous["fragments"][0]["writer"]["sequence"], 1)
        second = trace_source(tid, 4100, read_index=2)
        self.assertEqual(second["fragments"][0]["written_hex"], "52")
        self.assertIsNone(second["next_end_sequence"])

    def test_read_source_reports_missing_and_conflicting_evidence(self):
        store = {"kind": "write", "address": "0x6000", "size": 1, "value": "0x51"}
        read = dict(store, kind="read", value="0x52")
        rows = [dict(TAKEN[0], memory=[store]), TAKEN[1], dict(TAKEN[2], memory=[read])]
        self.assertEqual(trace_source(self.returned(rows), 3)["fragments"][0]["status"], "mismatch")
        rows[1] = dict(TAKEN[1], memory_omitted=1)
        fragment = trace_source(self.returned(rows), 3)["fragments"][0]
        self.assertEqual(fragment["status"], "gap")
        self.assertIsNone(fragment["writer"])
        rows[:2] = TAKEN[:2]
        self.assertEqual(trace_source(self.returned(rows), 3)["fragments"][0]["status"], "no_write_seen")

    def test_first_divergence_reports_the_branch_and_its_evidence(self):
        report = compare_traces(self.returned(TAKEN), self.returned(SKIPPED))
        self.assertEqual((report["status"], report["reason"], report["compared"]), ("diverged", "next_pc", 1))
        self.assertEqual(report["difference"]["sequence"], 2)
        self.assertEqual(report["difference"]["left"]["next_pc"], "0x1005")
        self.assertEqual(report["difference"]["right"]["next_pc"], "0x100b")
        self.assertEqual(report["evidence"]["control_flow"], {"status": "different", "reason": "next_pc"})
        self.assertEqual(report["evidence"]["code"]["status"], "equal")

    def test_unconfirmed_row_from_a_cut_off_run_is_not_a_divergence(self):
        # A timeout leaves the last dispatched instruction unconfirmed. The shorter recording
        # shows less, so the comparison must not claim that the runs took different paths.
        cut = TAKEN[:2] + [row(3, 0x1005, 5, 0x100A, status="unconfirmed")]
        report = compare_traces(self.returned(TAKEN), self.write(cut, "timeout"))
        self.assertEqual((report["status"], report["reason"]), ("inconclusive", "unconfirmed_instruction"))
        self.assertEqual(report["difference"]["sequence"], 3)
        self.assertEqual(report["evidence"]["control_flow"]["status"], "unknown")

    def test_partially_executed_row_from_a_real_fault_still_diverges(self):
        faulted = TAKEN[:2] + [row(3, 0x1005, 5, 0x100A, status="partial")]
        report = compare_traces(self.returned(TAKEN), self.write(faulted, "memory_fault"))
        self.assertEqual((report["status"], report["reason"]), ("diverged", "instruction_status"))
        self.assertEqual(report["difference"]["sequence"], 3)

    def test_shorter_recording_that_ended_cleanly_reports_its_length(self):
        shorter = TAKEN[:3]
        report = compare_traces(self.returned(TAKEN), self.write(shorter, "range_end", pc=hex(0x100A)))
        self.assertEqual((report["status"], report["reason"]), ("diverged", "recorded_length"))
        self.assertEqual(report["difference"]["sequence"], 4)

    def test_shorter_recording_that_was_cut_off_stays_inconclusive(self):
        report = compare_traces(self.returned(TAKEN), self.write(TAKEN[:2], "timeout"))
        self.assertEqual((report["status"], report["reason"]), ("inconclusive", "shorter_trace_incomplete"))

    def test_continuation_matches_only_the_same_comparison(self):
        left, right = self.returned(TAKEN), self.returned(SKIPPED)
        report = compare_traces(left, right, max_rows=1)
        self.assertEqual(report["status"], "partial")
        resumed = compare_traces(left, right, max_rows=1, continuation=report["continuation"])
        self.assertEqual((resumed["status"], resumed["reason"]), ("diverged", "next_pc"))
        with self.assertRaisesRegex(ValueError, "Continuation"):
            compare_traces(right, left, max_rows=1, continuation=report["continuation"])


if __name__ == "__main__":
    unittest.main()
