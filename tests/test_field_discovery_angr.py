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
