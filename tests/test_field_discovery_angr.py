"""Discovery checks that need the angr runtime; skipped when angr cannot be imported."""

import importlib.util
import unittest

from assay.case import Case, Span

ENTRY, POINTER = 0x1000, 0x3000
# movabs rax, 0x3000 ; mov rcx, [rax] ; movzx eax, byte [rcx] ; mov eax, 1 ; cmp eax, 1 ;
# jne .fail ; .ok: mov eax, 1 ; ret ; .fail: mov eax, 2 ; ret
# The pointer at 0x3000 is symbolized, the dereference is pinned, and the branch itself
# depends on nothing but constants.
CODE = bytes.fromhex("48b80030000000000000" "488b08" "0fb601" "b801000000" "83f801" "7506"
                     "b801000000" "c3" "b802000000" "c3")
GOAL = ENTRY + 0x1A
CASE = Case("x86_64", "win64", ENTRY, ENTRY + len(CODE),
            (Span(ENTRY, CODE, "code"), Span(POINTER, (POINTER + 8).to_bytes(8, "little"), "data")),
            "pin_fixture", debugger_stack=POINTER)

WORD_ENTRY, WORD_KEY = 0x2000, 0x4000
# movzx eax, word [rcx] ; cmp ax, 0x1234 ; jne .fail ; .ok: mov eax, 1 ; ret ; .fail: mov eax, 2 ; ret
WORD_CODE = bytes.fromhex("0fb701" "663d3412" "7506" "b801000000" "c3" "b802000000" "c3")
WORD_GOAL = WORD_ENTRY + 9
WORD_CASE = Case("x86_64", "win64", WORD_ENTRY, WORD_ENTRY + len(WORD_CODE),
                 (Span(WORD_ENTRY, WORD_CODE, "code"), Span(WORD_KEY, bytes(16), "buffer")),
                 "word_fixture", debugger_stack=WORD_KEY)
WORD_CONFIG_CASE = Case("x86_64", "win64", WORD_ENTRY, WORD_ENTRY + len(WORD_CODE),
                        (Span(WORD_ENTRY, WORD_CODE, "code"),), "word_fixture", debugger_stack=WORD_KEY)


STUB_ENTRY, STUB_PATH, STUB_MODE, STUB_BUFFER = 0x1000, 0x2000, 0x2010, 0x3000
FOPEN, FGETS = 0x5000, 0x5010
# movabs rdi, 0x2000 ; movabs rsi, 0x2010 ; call fopen ; movabs rdi, 0x3000 ; mov esi, 16 ;
# mov rdx, rax ; call fgets ; movzx eax, byte [0x3000] ; cmp al, 0x41 ; jne .fail ;
# .ok: mov eax, 1 ; ret ; .fail: mov eax, 2 ; ret
STUB_CODE = bytes.fromhex(
    "48bf0020000000000000" "48be1020000000000000" "e8e73f0000" "48bf0030000000000000"
    "be10000000" "4889c2" "e8e03f0000" "0fb6042500300000" "3c41" "7506"
    "b801000000" "c3" "b802000000" "c3")
STUB_GOAL = STUB_ENTRY + 0x3C
STUB_CASE = Case("x86_64", "sysv64", STUB_ENTRY, STUB_ENTRY + len(STUB_CODE),
                 (Span(STUB_ENTRY, STUB_CODE, "code"),
                  Span(STUB_PATH, b"license.txt\0", "data"),
                  Span(STUB_MODE, b"r\0", "data"),
                  Span(STUB_BUFFER, bytes(16), "buffer")),
                 "stub_input_fixture", imports={FOPEN: "fopen", FGETS: "fgets"})
STUB_REQUESTS = [{"name": "fopen", "behavior": "fopen",
                  "params": {"files": {"license.txt": b"bbbb\n".hex()}}},
                 {"name": "fgets", "behavior": "fgets"}]


MEMCMP_ENTRY, MEMCMP_INPUT, MEMCMP_KEY, MEMCMP_STUB = 0x1000, 0x3000, 0x4000, 0x5000
# mov rcx, 0x3000 ; mov rdx, 0x4000 ; mov r8, 8 ; call memcmp ; test eax, eax ; jne .fail ;
# .ok: mov eax, 1 ; ret ; .fail: mov eax, 2 ; ret
# A Win64 call passes the arguments in rcx, rdx and r8, so a procedure model that assumes
# System V would read the wrong registers.
MEMCMP_CODE = bytes.fromhex(
    "48b90030000000000000" "48ba0040000000000000" "49c7c008000000" "e8e03f0000" "85c0" "7506"
    "b801000000" "c3" "b802000000" "c3")
MEMCMP_GOAL = MEMCMP_ENTRY + 0x24
MEMCMP_CASE = Case("x86_64", "win64", MEMCMP_ENTRY, MEMCMP_ENTRY + len(MEMCMP_CODE),
                   (Span(MEMCMP_ENTRY, MEMCMP_CODE, "code"),
                    Span(MEMCMP_INPUT, bytes(8), "buffer"),
                    Span(MEMCMP_KEY, b"ASSAYKEY", "data")),
                   "memcmp_fixture", imports={MEMCMP_STUB: "memcmp"})
MEMCMP_REQUESTS = [{"name": "memcmp", "behavior": "memcmp"}]


SLOT_CALL_ENTRY, SLOT_CALL_SLOT, SLOT_CALL_TARGET = 0x1000, 0x2008, 0x5000
# call [rip+0x1002] ; mov eax, 1 ; ret, with the slot at 0x2008 holding 0x5000
SLOT_CALL_CODE = bytes.fromhex("ff1502100000" "b801000000" "c3")
SLOT_CALL_CASE = Case("x86_64", "sysv64", SLOT_CALL_ENTRY, SLOT_CALL_ENTRY + len(SLOT_CALL_CODE),
                      (Span(SLOT_CALL_ENTRY, SLOT_CALL_CODE, "code"),
                       Span(0x2000, bytes(8) + SLOT_CALL_TARGET.to_bytes(8, "little"), "data")),
                      "slot_call_fixture", imports={SLOT_CALL_SLOT: "fgets"})

INFLUENCE_ENTRY = 0x1000
# movzx eax, byte [rcx] ; cmp al, 0x41 ; jne fail ; mov eax, 1 ; ret ; fail: mov eax, 2 ; ret
# Only the first declared field is read; the second one must stay out of the influence report.
INFLUENCE_CODE = bytes.fromhex("0fb601" "3c41" "7506" "b801000000" "c3" "b802000000" "c3")
INFLUENCE_GOAL = INFLUENCE_ENTRY + 7
INFLUENCE_CASE = Case("x86_64", "win64", INFLUENCE_ENTRY, INFLUENCE_ENTRY + len(INFLUENCE_CODE),
                      (Span(INFLUENCE_ENTRY, INFLUENCE_CODE, "code"),
                       Span(0x3000, bytes(8), "buffer"), Span(0x4000, bytes(8), "buffer")),
                      "influence_fixture")


def _angr_runtime_available():
    try:
        from assay.angr_runner import command

        command()
        return True
    except Exception:  # noqa: BLE001 - the runtime is optional
        return False


@unittest.skipUnless(importlib.util.find_spec("angr"), "需要 angr 运行时")
class PinnedPointerTests(unittest.TestCase):
    def test_a_pinned_pointer_is_not_reported_as_a_deciding_field(self):
        from assay.field_discovery import discover

        result = discover(CASE, {"find": hex(GOAL), "avoid": [], "chunk_size": 256, "max_chunks": 16,
                                 "instructions": 200, "timeout_ms": 20000},
                          registers={"rsp": POINTER})
        self.assertEqual(result["status"], "candidate")
        self.assertEqual(result["fields"], [])
        self.assertGreaterEqual(result["pins"]["count"], 1)
        self.assertTrue(all(item["mapped"] for item in result["pins"]["events"]))
        self.assertTrue(all(item["kind"] == "address" for item in result["pins"]["events"]))

    def test_the_candidate_bytes_are_in_memory_order(self):
        from assay.field_discovery import discover

        result = discover(WORD_CASE, {"find": hex(WORD_GOAL), "avoid": [], "chunk_size": 256,
                                      "max_chunks": 16, "instructions": 200, "timeout_ms": 20000},
                          registers={"rcx": WORD_KEY, "rsp": WORD_KEY + 8})
        self.assertEqual(result["status"], "candidate")
        self.assertEqual(result["fields"], [{"address": hex(WORD_KEY), "size": 2, "kind": "buffer",
                                             "writable": True}])
        # 0x1234 as a little-endian word in memory is 34 12; the replay writes these bytes as is.
        self.assertEqual(result["candidate"], [{"address": hex(WORD_KEY), "size": 2,
                                             "kind": "buffer", "hex": "3412"}])


@unittest.skipUnless(importlib.util.find_spec("angr"), "需要 angr 运行时")
class StubInputDiscoveryTests(unittest.TestCase):
    def test_the_bytes_a_stub_hands_over_can_decide_the_goal(self):
        from assay.field_discovery import discover

        result = discover(STUB_CASE, {"find": hex(STUB_GOAL), "avoid": [], "chunk_size": 256,
                                      "max_chunks": 16, "instructions": 400, "timeout_ms": 20000,
                                      "stub_inputs": True}, stubs=STUB_REQUESTS)
        self.assertEqual(result["status"], "candidate")
        self.assertEqual(result["stub_inputs"], ["license.txt"])
        self.assertEqual(result["fields"], [{"source": "license.txt", "offset": 0, "size": 1,
                                             "kind": "stub_input", "writable": True}])
        self.assertEqual(result["candidate"][0]["hex"], "41")

    def test_without_the_option_the_stub_bytes_stay_concrete(self):
        from assay.field_discovery import discover

        result = discover(STUB_CASE, {"find": hex(STUB_GOAL), "avoid": [], "chunk_size": 256,
                                      "max_chunks": 16, "instructions": 400, "timeout_ms": 20000},
                          stubs=STUB_REQUESTS)
        self.assertEqual(result["stub_inputs"], [])
        self.assertFalse([item for item in result["fields"] if item["kind"] == "stub_input"])


@unittest.skipUnless(importlib.util.find_spec("angr"), "需要 angr 运行时")
class MemoryStubConventionTests(unittest.TestCase):
    def _discover(self, stubs):
        from assay.field_discovery import discover

        return discover(MEMCMP_CASE, {"find": hex(MEMCMP_GOAL), "avoid": [], "chunk_size": 256,
                                     "max_chunks": 16, "instructions": 400, "timeout_ms": 20000},
                         stubs=stubs)

    def _assert_the_key_was_found(self, result):
        self.assertEqual(result["status"], "candidate")
        self.assertIn({"address": hex(MEMCMP_INPUT), "size": 8, "kind": "buffer", "writable": True},
                      result["fields"])
        # The constant it is compared with stays read-only and is reported, never solved for.
        self.assertIn({"address": hex(MEMCMP_KEY), "size": 8, "kind": "data", "writable": False},
                      result["fields"])
        candidate = next(item for item in result["candidate"] if item["address"] == hex(MEMCMP_INPUT))
        self.assertEqual(candidate["hex"], b"ASSAYKEY".hex())

    def test_a_builtin_memcmp_stub_keeps_the_compared_bytes_symbolic(self):
        self._assert_the_key_was_found(self._discover(MEMCMP_REQUESTS))

    def test_an_explicit_angr_memcmp_reads_the_win64_argument_registers(self):
        self._assert_the_key_was_found(self._discover([{"name": "memcmp", "behavior": "angr"}]))


@unittest.skipUnless(importlib.util.find_spec("angr"), "需要 angr 运行时")
class InfluenceDiagnosticsTests(unittest.TestCase):
    def test_only_the_field_a_branch_reads_is_reported_as_influencing(self):
        from assay.path_solver import solve

        result = solve(INFLUENCE_CASE, {"find": hex(INFLUENCE_GOAL), "avoid": [],
                                        "inputs": [{"name": "a", "address": hex(0x3000), "type": "u8"},
                                                   {"name": "b", "address": hex(0x4000), "type": "u8"}],
                                        "instructions": 200, "timeout_ms": 20000},
                      registers={"rcx": 0x3000})
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["diagnostics"]["fields"],
                         [{"name": "input_0", "branches": [hex(INFLUENCE_ENTRY + 5)]},
                          {"name": "input_1", "branches": []}])
        self.assertEqual(result["diagnostics"]["unused_fields"], ["input_1"])


@unittest.skipUnless(importlib.util.find_spec("angr"), "需要 angr 运行时")
class ConcreteRunTests(unittest.TestCase):
    def test_overrides_cannot_replace_call_arguments(self):
        from assay.angr_backend import run

        code = bytes.fromhex("8bc1c3")
        case = Case("x86_64", "win64", ENTRY, ENTRY + len(code), (Span(ENTRY, code, "code"),), "identity")
        with self.assertRaisesRegex(ValueError, "conflict.*rcx"):
            run(case, [5], registers={"RCX": 9})
        self.assertEqual(run(case, [5])["return_value"], "0x5")

    def test_unresolved_memory_length_is_a_reported_stop(self):
        from angr import claripy
        from types import SimpleNamespace
        from assay.angr_backend import _guard_memory, _StateStop

        state = SimpleNamespace(inspect=SimpleNamespace(mem_read_address=0x1000,
                                                        mem_read_length=claripy.BVS("length", 64)))
        with self.assertRaises(_StateStop) as raised:
            _guard_memory(state, "read", [(0x1000, 0x2000)], pins=[])
        self.assertEqual(raised.exception.reason, "symbolic_state")
        self.assertEqual(raised.exception.detail["evidence_kind"], "unresolved_memory_size")

    def test_a_concrete_run_accepts_no_stubs(self):
        from assay.angr_backend import run

        result = run(INFLUENCE_CASE, registers={"rcx": 0x3000}, instructions=64, timeout_ms=5000, stubs=None)
        self.assertEqual(result["reason"], "returned")

    def test_a_concrete_run_applies_an_angr_procedure_stub(self):
        from assay.angr_backend import run

        result = run(MEMCMP_CASE, instructions=64, timeout_ms=5000, stubs=[{"name": "memcmp", "behavior": "angr"}])
        self.assertEqual(result["reason"], "returned")
        # The two buffers differ, so the model reports a mismatch and the code takes the failure path.
        self.assertEqual(result["return_value"], "0x2")
        self.assertEqual(result["angr_procedures"], [{"address": hex(MEMCMP_STUB), "name": "memcmp"}])
        self.assertEqual(len(result["stubs"]), 1)
        call = result["stubs"][0]
        self.assertEqual((call["address"], call["name"], call["behavior"]),
                         (hex(MEMCMP_STUB), "memcmp", "angr"))
        self.assertEqual(call["args"], [hex(MEMCMP_INPUT), hex(MEMCMP_KEY), "0x8"])
        self.assertTrue(call["return"].startswith("0x"), call)

    def test_a_concrete_run_models_a_call_through_a_named_slot(self):
        from assay.angr_backend import run

        result = run(SLOT_CALL_CASE, instructions=64, timeout_ms=5000,
                     stubs=[{"name": "fgets", "behavior": "return", "return_value": "0x2a"}])
        self.assertEqual(result["reason"], "returned")
        # The stub models the callee, so the code after the call still runs.
        self.assertEqual(result["return_value"], "0x1")
        self.assertEqual(result["stubs"], [{"address": hex(SLOT_CALL_TARGET), "name": "fgets",
                                            "behavior": "return", "args": [], "return": "0x2a"}])

    def test_an_unconfigured_call_through_a_slot_reports_the_import(self):
        from assay.angr_backend import run

        result = run(SLOT_CALL_CASE, instructions=64, timeout_ms=5000)
        self.assertEqual(result["reason"], "outside_code")
        self.assertEqual(result["stop"]["import"], "fgets")


@unittest.skipUnless(importlib.util.find_spec("unicorn") and _angr_runtime_available(),
                     "需要 unicorn 与 angr 运行时")
class VerifiedMemoryStubTests(unittest.TestCase):
    def test_a_win64_memcmp_candidate_passes_the_fixed_input_replay(self):
        from assay.model_solver import discover_fields
        from assay.run_config import RunConfig
        from assay.stubs import parse_stubs

        config = RunConfig(MEMCMP_CASE, (), {}, (), signature=None, stubs=parse_stubs(MEMCMP_REQUESTS))
        report = discover_fields(config, MEMCMP_GOAL, instructions=400, timeout_ms=20000)
        self.assertEqual(report["status"], "verified")
        self.assertIn({"address": hex(MEMCMP_INPUT), "size": 8, "kind": "buffer", "writable": True},
                      report["fields"])
        self.assertEqual(report["replay"]["stop"]["checkpoint"]["address"], hex(MEMCMP_GOAL))


@unittest.skipUnless(importlib.util.find_spec("unicorn") and _angr_runtime_available(),
                     "需要 unicorn 与 angr 运行时")
class VerifiedStubInputTests(unittest.TestCase):
    def test_a_stub_input_candidate_is_verified_by_the_fixed_input_replay(self):
        from assay.model_solver import discover_fields
        from assay.run_config import RunConfig
        from assay.stubs import parse_stubs

        config = RunConfig(STUB_CASE, (), {}, (), signature=None, stubs=parse_stubs(STUB_REQUESTS))
        report = discover_fields(config, STUB_GOAL, instructions=400, timeout_ms=20000, stub_inputs=True)
        self.assertEqual(report["status"], "verified")
        self.assertEqual(report["fields"], [{"source": "license.txt", "offset": 0, "size": 1,
                                             "kind": "stub_input", "writable": True}])
        self.assertEqual(report["candidate"][0]["hex"], "41")
        self.assertEqual(report["replay"]["stop"]["checkpoint"]["address"], hex(STUB_GOAL))


@unittest.skipUnless(importlib.util.find_spec("unicorn") and _angr_runtime_available(),
                     "需要 unicorn 与 angr 运行时")
class VerifiedDiscoveryTests(unittest.TestCase):
    def test_a_multi_byte_field_is_discovered_and_verified_by_the_fixed_input_replay(self):
        from assay.model_solver import discover_fields
        from assay.run_config import RunConfig

        config = RunConfig(WORD_CONFIG_CASE, (), {"rcx": WORD_KEY, "rsp": WORD_KEY + 8},
                           (Span(WORD_KEY, bytes(16), "buffer"),), signature=None)
        report = discover_fields(config, WORD_GOAL, instructions=200, timeout_ms=20000)
        self.assertEqual(report["status"], "verified")
        self.assertEqual(report["candidate"], [{"address": hex(WORD_KEY), "size": 2,
                                             "kind": "buffer", "hex": "3412"}])
        self.assertEqual(report["replay"]["stop"]["checkpoint"]["address"], hex(WORD_GOAL))


if __name__ == "__main__":
    unittest.main()
