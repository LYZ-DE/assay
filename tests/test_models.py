import os
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from assay.case import Case, Span, case_dir
from assay.model_solver import _apply_inputs, solve_model
from assay.models import list_models, load_model, parse_model, save_model
from assay.run_config import RunConfig


ENTRY, IN = 0x1000, 0x2000
# movzx eax, byte ptr [rcx] ; cmp al, 0x41 ; jne .fail ; .ok: mov eax,1 ; ret ; .fail: mov eax,2 ; ret
CODE = bytes.fromhex("0fb601" "3c41" "7506" "b801000000" "c3" "b802000000" "c3")
OK = ENTRY + 7
CASE = Case("x86_64", "win64", ENTRY, ENTRY + len(CODE), (Span(ENTRY, CODE, "code"),), "model_fixture")
CONFIG = RunConfig(CASE, (IN,), {}, (Span(IN, b"\0", "buffer"),), signature=None)
MODEL = {"name": "license", "fields": [{"name": "key", "address": hex(IN), "type": "u8"}], "find": hex(OK)}


def candidate(value: int) -> dict:
    return {"backend": "angr", "status": "candidate", "search": {"status": "candidate", "dispatched": 8},
            "inputs": [{"name": "key", "address": hex(IN), "size": 1, "type": "u8", "endian": "little",
                        "minimum": 0, "maximum": 255, "hex": f"{value:02x}"}], "replay": None}


class ModelTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        environment = mock.patch.dict(os.environ, {"ASSAY_CASE_DIR": directory.name})
        environment.start()
        self.addCleanup(environment.stop)

    def test_model_round_trips_through_local_storage(self):
        model = parse_model(MODEL, case=CASE, buffers=CONFIG.buffers)
        model_id = save_model(model)
        self.assertEqual(load_model(model_id), model)
        self.assertEqual(list_models()[0]["model_id"], model_id)
        self.assertEqual(model.request()["constraints"], [])

    def test_stored_model_uses_the_same_validation_as_a_new_model(self):
        model = parse_model(MODEL, case=CASE, buffers=CONFIG.buffers)
        model_id = save_model(model)
        path = case_dir() / "models" / f"{model_id}.json"
        document = model.describe()
        document["fields"][0]["size"] = 2
        path.write_text(json.dumps(document), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "大小与类型"):
            load_model(model_id)
        self.assertEqual(list_models(), [])

    def test_raw_requests_share_the_model_collection_limits(self):
        from assay.models import MAX_FIELDS, MAX_CONDITIONS, MAX_AVOID
        from assay.path_solver import normalize_request

        for key, limit in (("inputs", MAX_FIELDS), ("constraints", MAX_CONDITIONS), ("avoid", MAX_AVOID)):
            with self.subTest(collection=key), self.assertRaisesRegex(ValueError, key):
                normalize_request(CASE, {"find": OK, key: [None] * (limit + 1)})

    def test_conditions_become_solver_constraints(self):
        model = parse_model({**MODEL, "conditions": [{"field": "key", "relation": "eq", "value": "0x41"}]},
                            case=CASE, buffers=CONFIG.buffers)
        self.assertEqual(model.request()["constraints"], [{"field": 0, "relation": "eq", "value": "0x41"}])

    def test_fields_must_land_inside_the_target_and_not_overlap(self):
        with self.assertRaisesRegex(ValueError, "必须位于"):
            parse_model({**MODEL, "fields": [{"name": "key", "address": "0x9000", "type": "u8"}]},
                        case=CASE, buffers=CONFIG.buffers)
        with self.assertRaisesRegex(ValueError, "重叠"):
            parse_model({**MODEL, "fields": [{"name": "a", "address": hex(IN), "type": "u8"},
                                             {"name": "b", "address": hex(IN), "type": "u8"}]},
                        case=CASE, buffers=CONFIG.buffers)

    def test_declared_conditions_are_checked(self):
        for conditions, message in (
            ([{"field": "missing", "relation": "eq", "value": 1}], "未声明"),
            ([{"field": "key", "relation": "lt", "value": 1}], "比较方式"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                parse_model({**MODEL, "conditions": conditions}, case=CASE, buffers=CONFIG.buffers)
        with self.assertRaisesRegex(ValueError, "字节串"):
            parse_model({**MODEL, "fields": [{"name": "key", "address": hex(IN), "type": "bytes", "size": 1}],
                         "conditions": [{"field": "key", "relation": "eq", "value": 1}]},
                        case=CASE, buffers=CONFIG.buffers)

    def test_goal_and_avoid_addresses_must_be_in_captured_code(self):
        with self.assertRaisesRegex(ValueError, "不在已捕获代码中"):
            parse_model({**MODEL, "find": "0x9000"}, case=CASE, buffers=CONFIG.buffers)
        with self.assertRaisesRegex(ValueError, "避开地址不能包含目标地址"):
            parse_model({**MODEL, "avoid": [hex(OK)]}, case=CASE, buffers=CONFIG.buffers)

    def test_a_model_without_a_target_is_still_validated_structurally(self):
        model = parse_model({**MODEL, "fields": [{"name": "key", "address": "0x9000", "type": "u32"}]})
        self.assertEqual(model.fields[0].size, 4)
        with self.assertRaisesRegex(ValueError, "大小与类型"):
            parse_model({**MODEL, "fields": [{"name": "key", "address": "0x9000", "type": "u32", "size": 2}]})


class ModelSolverTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        environment = mock.patch.dict(os.environ, {"ASSAY_CASE_DIR": directory.name})
        environment.start()
        self.addCleanup(environment.stop)
        self.model = parse_model(MODEL, case=CASE, buffers=CONFIG.buffers)

    def solve(self, solved):
        with mock.patch("assay.angr_runner.invoke_path", return_value=solved):
            return solve_model(CONFIG, self.model)

    def test_candidate_becomes_verified_only_after_a_passing_replay(self):
        report = self.solve(candidate(0x41))
        self.assertEqual(report["status"], "verified")
        self.assertEqual(report["candidate"][0]["hex"], "41")
        self.assertEqual(report["replay"]["stop"]["checkpoint"]["address"], hex(OK))
        self.assertEqual(report["differences"], [])

    def test_replay_budget_reports_the_existing_cap(self):
        from assay.ida_present import replay_notes
        from assay.engine import MAX_STEPS, MAX_TIMEOUT_MS
        from dataclasses import replace
        model = replace(self.model, instructions=MAX_STEPS + 1, timeout_ms=MAX_TIMEOUT_MS + 1)
        with mock.patch("assay.angr_runner.invoke_path", return_value=candidate(0x41)):
            report = solve_model(CONFIG, model)
        self.assertEqual(report["replay_budget"], {
            "requested": {"instructions": MAX_STEPS + 1, "timeout_ms": MAX_TIMEOUT_MS + 1},
            "effective": {"instructions": MAX_STEPS, "timeout_ms": MAX_TIMEOUT_MS}})
        self.assertTrue(any("实际复跑上限" in note for note in replay_notes(report)))

    def test_candidate_that_misses_the_goal_stays_pending_with_differences(self):
        report = self.solve(candidate(0x42))
        self.assertEqual(report["status"], "candidate_pending")
        self.assertEqual(report["differences"][0]["field"], "outcome")

    def test_a_replay_that_passes_an_avoided_address_stays_pending(self):
        model = parse_model({**MODEL, "avoid": [hex(ENTRY + 3)]}, case=CASE, buffers=CONFIG.buffers)
        with mock.patch("assay.angr_runner.invoke_path", return_value=candidate(0x41)):
            report = solve_model(CONFIG, model)
        self.assertEqual(report["status"], "candidate_pending")
        self.assertEqual(report["differences"], [{"field": "avoid", "expected": "not reached",
                                                  "actual": hex(ENTRY + 3)}])

    def test_solver_outcomes_are_reported_separately(self):
        for status in ("no_solution", "budget_exhausted", "blocked"):
            with self.subTest(status=status):
                self.assertEqual(self.solve({"status": status, "search": {}, "inputs": []})["status"], status)

    def test_missing_state_is_not_reported_as_no_solution(self):
        with mock.patch("assay.angr_runner.invoke_path", side_effect=RuntimeError("调试快照缺少栈指针。")):
            report = solve_model(CONFIG, self.model)
        self.assertEqual(report["status"], "missing_state")
        self.assertIn("栈指针", report["detail"])

    def test_candidate_bytes_are_written_into_the_configured_buffers(self):
        patched = _apply_inputs(CONFIG, candidate(0x41)["inputs"])
        self.assertEqual(patched.buffers[0].data, b"\x41")
        self.assertEqual(CONFIG.buffers[0].data, b"\0")


if __name__ == "__main__":
    unittest.main()
