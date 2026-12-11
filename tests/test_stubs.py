import os
import struct
import tempfile
import unittest
from unittest import mock

from assay.case import Case, Span
from assay.engine import Session
from assay.run_config import (RunConfig, describe_config, export_config, snapshot_diagnostics, snapshot_warnings,
                              with_stubs)
from assay.stubs import (BEHAVIORS, Stub, StubContext, StubState, behavior_for_import, bind_stubs, describe_imports,
                         describe_stub_bindings, parse_stubs, resolve_imports, stubs_to_json, suggested_stubs)


def build_elf_image(base=0x400000):
    """Build a minimal little-endian ELF64 image whose only import is fgets.

    The dynamic segment is used instead of section headers, exactly like a captured
    runtime image, and the single PLT stub jumps through one JUMP_SLOT GOT entry.
    """
    strtab, symtab, jmprel, got, stub, entry = base + 0x120, base + 0x130, base + 0x160, base + 0x178, base + 0x190, base + 0x180
    dynamic = base + 0xB0
    image = bytearray(0x200)
    image[0:64] = struct.pack("<4sBBBBB7sHHIQQQIHHHHHH", b"\x7fELF", 2, 1, 1, 0, 0, bytes(7), 2, 62, 1,
                              0, 0x40, 0, 0, 64, 56, 2, 0, 0, 0)  # e_phoff is a file offset
    phdr = struct.pack("<IIQQQQQQ", 2, 4, 0, dynamic, dynamic, 7 * 16, 7 * 16, 8)  # PT_DYNAMIC
    image[0x40:0x40 + 56] = phdr
    tags = [(5, strtab), (6, symtab), (11, 24), (23, jmprel), (2, 24), (20, 7), (0, 0)]
    for index, (tag, value) in enumerate(tags):
        image[0xB0 + index * 16:0xB0 + index * 16 + 16] = struct.pack("<qQ", tag, value)
    image[0x120:0x127] = b"\0fgets\0"
    image[0x148:0x160] = struct.pack("<IBBHQQ", 1, 0x12, 0, 0, 0, 0)  # symbol 1; symbol 0 stays null
    image[0x160:0x178] = struct.pack("<QQq", got, (1 << 32) | 7, 0)  # R_X86_64_JUMP_SLOT
    image[0x178:0x180] = struct.pack("<Q", 0x5000)  # unresolved target outside the image
    call = struct.pack("<B", 0xE8) + struct.pack("<i", stub - (entry + 5))
    image[0x180:0x185] = call
    image[0x185:0x189] = bytes.fromhex("83c001c3")  # add eax,1 ; ret
    jump = bytes.fromhex("ff25") + struct.pack("<i", got - (stub + 6))
    image[0x190:0x196] = jump
    spans = (Span(base, bytes(image[:0x180]), "data"), Span(entry, bytes(image[0x180:0x196]), "code"))
    return Case("x86_64", "sysv64", entry, stub + 6, spans, "elf_stub_fixture")


class StubParsingTests(unittest.TestCase):
    def test_a_stub_needs_a_name_and_a_known_behavior(self):
        stubs = parse_stubs([{"name": "fgets", "behavior": "fgets"},
                             {"name": "mystery", "address": "0x5000", "behavior": "return", "return_value": "0x2a"}])
        self.assertEqual([stub.name for stub in stubs], ["fgets", "mystery"])
        self.assertEqual(stubs[1].address, 0x5000)
        self.assertEqual(stubs_to_json(stubs)[1]["return_value"], "0x2a")
        for value, message in (([{"behavior": "return"}], "名称"),
                               ([{"name": "x", "behavior": "nope"}], "未知行为"),
                               ([{"name": "x", "behavior": "return", "params": 5}], "参数")):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                parse_stubs(value)

    def test_every_behavior_is_registered_with_an_arity(self):
        for name, (arity, behavior) in BEHAVIORS.items():
            self.assertTrue(callable(behavior), name)
            self.assertIsInstance(arity, int, name)


class BehaviorTests(unittest.TestCase):
    def context(self, behavior, args, memory=None, params=None, state=None, width=8):
        data = dict(memory or {})

        def read(address, size):
            chunk = bytes(data.get(address + offset, 0) for offset in range(size))
            return chunk

        def write(address, payload):
            for offset, byte in enumerate(payload):
                data[address + offset] = byte

        stub = Stub("test", behavior, params=params or {})
        return StubContext(stub, tuple(args), read, write, state or StubState(), width), data

    def test_string_and_memory_behaviors_read_guest_memory(self):
        context, _ = self.context("strlen", [0x1000], {0x1000: ord("a"), 0x1001: ord("b"), 0x1002: 0})
        self.assertEqual(BEHAVIORS["strlen"][1](context), 2)
        context, _ = self.context("memcmp", [0x1000, 0x2000, 2], {0x1000: 1, 0x1001: 2, 0x2000: 1, 0x2001: 3})
        self.assertEqual(BEHAVIORS["memcmp"][1](context), -1)
        context, _ = self.context("strstr", [0x1000, 0x2000], {0x1000: ord("a"), 0x1001: ord("b"), 0x1002: 0,
                                                             0x2000: ord("b"), 0x2001: 0})
        self.assertEqual(BEHAVIORS["strstr"][1](context), 0x1001)
        context, _ = self.context("strcspn", [0x1000, 0x2000], {0x1000: ord("a"), 0x1001: ord("b"), 0x1002: 0,
                                                               0x2000: ord("b"), 0x2001: 0})
        self.assertEqual(BEHAVIORS["strcspn"][1](context), 1)

    def test_strtol_parses_and_reports_the_end_pointer(self):
        context, data = self.context("strtol", [0x1000, 0x2000, 10], {0x1000: ord("4"), 0x1001: ord("2"),
                                                                     0x1002: ord("x"), 0x1003: 0})
        self.assertEqual(BEHAVIORS["strtol"][1](context), 42)
        self.assertEqual(int.from_bytes(bytes(data[0x2000 + offset] for offset in range(8)), "little"), 0x1002)

    def test_strtol_honours_base_zero_and_leading_whitespace(self):
        cases = [("  0x1f", 0, 31, 6), ("010", 0, 8, 3), ("0", 0, 0, 1), ("-42", 10, -42, 3),
                 (" 0x", 0, 0, 2), ("0x10", 10, 0, 1), ("", 10, 0, 0)]
        for text, base, value, consumed in cases:
            with self.subTest(text=text, base=base):
                memory = {0x1000 + index: byte for index, byte in enumerate(text.encode() + b"\0")}
                context, data = self.context("strtol", [0x1000, 0x2000, base], memory)
                self.assertEqual(BEHAVIORS["strtol"][1](context), value)
                self.assertEqual(int.from_bytes(bytes(data[0x2000 + offset] for offset in range(8)), "little"),
                                 0x1000 + consumed)

    def test_strtol_writes_an_end_pointer_of_the_guest_width(self):
        context, data = self.context("strtol", [0x1000, 0x2000, 10],
                                     {0x1000: ord("7"), 0x1001: ord("7"), 0x1002: 0}, width=4)
        self.assertEqual(BEHAVIORS["strtol"][1](context), 77)
        self.assertEqual(bytes(data.get(0x2000 + offset, 0) for offset in range(5)), b"\x02\x10\x00\x00\x00")

    def test_fprintf_reads_the_format_string_not_the_stream(self):
        state = StubState()
        context, _ = self.context("fprintf", [0x2, 0x1000], {0x1000: ord("o"), 0x1001: ord("k"), 0x1002: 0},
                                  state=state)
        self.assertEqual(BEHAVIORS["fprintf"][1](context), 2)
        self.assertEqual(state.output, ["ok"])
        self.assertEqual(behavior_for_import("fprintf"), "fprintf")
        self.assertEqual(BEHAVIORS["fprintf"][0], 2)

    def test_ptrace_reports_no_tracer(self):
        context, _ = self.context("ptrace", [0, 0, 0, 0])
        self.assertEqual(BEHAVIORS["ptrace"][1](context), 0)

    def test_proc_status_hides_the_debugger(self):
        state = StubState()
        path = b"/proc/self/status\0"
        memory = {0x1000 + index: byte for index, byte in enumerate(path)}
        context, _ = self.context("fopen", [0x1000, 0x2000], memory, state=state)
        handle = BEHAVIORS["fopen"][1](context)
        self.assertNotEqual(handle, 0)
        lines = []
        for _ in range(8):
            context, data = self.context("fgets", [0x3000, 64, handle], state=state)
            if BEHAVIORS["fgets"][1](context) == 0:
                break
            lines.append(bytes(data.get(0x3000 + offset, 0) for offset in range(64)).split(b"\0")[0])
        self.assertTrue(any(b"TracerPid:\t0" in line for line in lines), lines)

    def test_output_behaviors_record_the_text(self):
        state = StubState()
        context, _ = self.context("puts", [0x1000], {0x1000: ord("h"), 0x1001: ord("i"), 0x1002: 0}, state=state)
        self.assertEqual(BEHAVIORS["puts"][1](context), 3)
        self.assertEqual(state.output, ["hi"])


class StubBindingTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        environment = mock.patch.dict(os.environ, {"ASSAY_CASE_DIR": directory.name})
        environment.start()
        self.addCleanup(environment.stop)

    def test_bindings_report_matched_and_unmatched_stubs(self):
        case = build_elf_image()
        stubs = parse_stubs([{"name": "fgets", "behavior": "return", "return_value": "0x2a"},
                             {"name": "not_an_import", "behavior": "return", "return_value": "0x1"},
                             {"name": "explicit", "address": "0x5000", "behavior": "return"}])
        bindings = describe_stub_bindings(case, stubs)
        self.assertEqual([item["matched"] for item in bindings], [True, False, True])
        self.assertEqual(bindings[0]["bound"], ["0x400178", "0x400190"])
        self.assertEqual(bindings[2]["bound"], ["0x5000"])

    def test_behavior_docs_describe_arguments_and_parameters(self):
        docs = describe_imports(build_elf_image())["behavior_docs"]
        self.assertEqual(docs["ptrace"]["args"], 4)
        self.assertIn("return_value", docs["return"]["summary"])
        self.assertIn("stdin", docs["fgets"]["params"])
        self.assertEqual(sorted(docs), sorted(BEHAVIORS))

    def test_saved_stubs_can_be_replaced_for_one_run(self):
        config = with_stubs(RunConfig(build_elf_image(), (), {}, (), signature=None),
                            [{"name": "fgets", "behavior": "return", "return_value": "0x2a"}])
        replaced = with_stubs(config, [{"name": "other", "behavior": "stop"}])
        self.assertEqual([stub.name for stub in replaced.stubs], ["other"])
        self.assertEqual(with_stubs(config, None), config)
        self.assertEqual(describe_config(export_config(build_elf_image(), stubs=stubs_to_json(config.stubs)))
                         ["stub_bindings"][0]["matched"], True)

    def test_debugger_snapshot_reports_what_it_is_missing(self):
        image = build_elf_image()
        stack = Span(0x7FFFFFF00000, bytes(0x20000), "buffer")
        snapshot = Case(image.arch, image.abi, image.start, image.end, image.spans, "snap",
                        debugger_stack=0x7FFFFFF10000)
        described = describe_config(export_config(snapshot, registers={"rsp": 0x7FFFFFF10000},
                                                  buffers=(stack,)))
        self.assertIn("rax", described["snapshot"]["missing_registers"])
        self.assertEqual(described["snapshot"]["stack_page_nonzero_bytes"], 0)
        self.assertEqual(len(described["snapshot_warnings"]), 2)
        self.assertNotIn("snapshot", describe_config(export_config(image)))

    def test_a_faithful_snapshot_raises_no_warning(self):
        from assay.engine import ARCHITECTURES

        image = build_elf_image()
        registers = {name: 0 for name in ARCHITECTURES[image.arch].registers if name != "rip"}
        registers["rsp"] = 0x7FFFFFF10000
        data = bytearray(0x20000)
        data[0x10000:0x10008] = b"\x01" * 8
        diagnostics = snapshot_diagnostics(
            Case(image.arch, image.abi, image.start, image.end, image.spans, "snap",
                 debugger_stack=0x7FFFFFF10000),
            registers, (Span(0x7FFFFFF00000, bytes(data), "buffer"),))
        self.assertEqual(diagnostics["missing_registers"], [])
        self.assertEqual(diagnostics["stack_page_nonzero_bytes"], 8)
        self.assertEqual(snapshot_warnings(diagnostics), [])

    def test_import_names_recorded_by_ida_bind_a_stub(self):
        image = build_elf_image()
        named = Case(image.arch, image.abi, image.start, image.end, image.spans, image.name,
                     imports={0x400190: "fgets", 0x400178: "fgets"})
        imports = resolve_imports(named)
        self.assertEqual(imports.got, {0x400190: "fgets", 0x400178: "fgets"})
        self.assertEqual(imports.plt, {0x400190: "fgets"})
        table, _, _ = bind_stubs(named, parse_stubs([{"name": "fgets", "behavior": "return",
                                                      "return_value": "0x2a"}]))
        self.assertEqual(sorted(table), [0x400178, 0x400190])
        self.assertEqual(Case.from_json(named.to_json()).imports, {0x400190: "fgets", 0x400178: "fgets"})

    def test_ida_numeric_suffixes_still_match_a_plain_stub_name(self):
        image = build_elf_image()
        named = Case(image.arch, image.abi, image.start, image.end, image.spans, image.name,
                     imports={0x400190: "fgets_0"})
        self.assertEqual(behavior_for_import("fgets_0"), "fgets")
        table, _, _ = bind_stubs(named, parse_stubs([{"name": "fgets", "behavior": "return"}]))
        self.assertIn(0x400190, table)
        self.assertEqual(suggested_stubs(named), [{"name": "fgets_0", "behavior": "fgets"}])

    def test_angr_only_stubs_are_reported_and_not_applied_by_unicorn(self):
        case = build_elf_image()
        stubs = parse_stubs([{"name": "fgets", "behavior": "angr"}])
        self.assertEqual(describe_stub_bindings(case, stubs)[0]["engine"], "angr")
        self.assertEqual(suggested_stubs(case, engine="angr"), [{"name": "fgets", "behavior": "angr"}])
        self.assertEqual(suggested_stubs(case, engine="unicorn"), [{"name": "fgets", "behavior": "fgets"}])
        result = Session(case, stubs=stubs).run(100, 250, 8)
        self.assertEqual(result["reason"], "outside_code")
        self.assertEqual(result["stop"]["import"], "fgets")
        self.assertEqual(result["stub_warnings"], ["桩 fgets 使用 angr 过程模型，Unicorn 复跑不会应用它。"])


def _slot_span(base, slot, value, width):
    """A data span that holds one pointer slot at the given address."""
    data = bytearray(slot - base + width)
    data[slot - base:slot - base + width] = value.to_bytes(width, "little")
    return Span(base, bytes(data), "data")


class ImportSlotTests(unittest.TestCase):
    """Where a stub binds, for the way each architecture reaches an import slot."""

    def test_a_32_bit_jump_binds_at_the_instruction(self):
        code = b"\xff\x25" + (0x404058).to_bytes(4, "little") + b"\x90" * 8  # jmp [0x404058]
        case = Case("x86", "cdecl", 0x401000, 0x401000 + len(code), (Span(0x401000, code, "code"),), "x86",
                    imports={0x404058: "fgets"})
        imports = resolve_imports(case)
        self.assertEqual((imports.got, imports.plt), ({0x404058: "fgets"}, {0x401000: "fgets"}))
        table, _, _ = bind_stubs(case, parse_stubs([{"name": "fgets", "behavior": "return"}]))
        self.assertEqual(sorted(table), [0x401000, 0x404058])

    def test_a_call_through_a_slot_binds_at_the_address_the_slot_holds(self):
        code = b"\xff\x15" + (0x2008 - (0x401000 + 6)).to_bytes(4, "little", signed=True) + b"\x90" * 8
        spans = (Span(0x401000, code, "code"), _slot_span(0x2000, 0x2008, 0x5000, 8))
        case = Case("x86_64", "sysv64", 0x401000, 0x401000 + len(code), spans, "x86_64",
                    imports={0x2008: "fgets"})
        imports = resolve_imports(case)
        self.assertEqual(imports.plt, {0x5000: "fgets"})
        self.assertEqual(imports.calls, {0x401000: "fgets"})
        table, _, _ = bind_stubs(case, parse_stubs([{"name": "fgets", "behavior": "return"}]))
        self.assertEqual(sorted(table), [0x2008, 0x5000])

    def test_an_arm64_thunk_binds_at_the_branch_through_its_slot(self):
        # adrp x16, 0x404000 ; ldr x16, [x16, #0x58] ; br x16
        code = bytes.fromhex("100000f0" "102e40f9" "00021fd6") + bytes.fromhex("1f2003d5") * 4
        case = Case("arm64", "aapcs64", 0x401000, 0x401000 + len(code), (Span(0x401000, code, "code"),), "arm64",
                    imports={0x404058: "memcmp"})
        imports = resolve_imports(case)
        self.assertEqual((imports.got, imports.plt), ({0x404058: "memcmp"}, {0x401008: "memcmp"}))

    def test_an_arm64_call_through_a_loaded_slot_binds_at_the_callee(self):
        # adrp x8, 0x404000 ; ldr x8, [x8, #0x58] ; blr x8
        code = bytes.fromhex("080000f0" "082d40f9" "00013fd6") + bytes.fromhex("1f2003d5") * 4
        spans = (Span(0x401000, code, "code"), _slot_span(0x404050, 0x404058, 0x5000, 8))
        case = Case("arm64", "aapcs64", 0x401000, 0x401000 + len(code), spans, "arm64",
                    imports={0x404058: "memcmp"})
        imports = resolve_imports(case)
        self.assertEqual(imports.plt, {0x5000: "memcmp"})
        self.assertEqual(imports.calls, {0x401008: "memcmp"})
        # Without the slot in the image there is no callee address to bind; the name is still reported.
        without = Case("arm64", "aapcs64", 0x401000, 0x401000 + len(code), (Span(0x401000, code, "code"),),
                       "arm64", imports={0x404058: "memcmp"})
        self.assertEqual((resolve_imports(without).plt, resolve_imports(without).calls), ({}, {0x401008: "memcmp"}))


class EngineStubTests(unittest.TestCase):
    def test_explicit_address_stub_returns_to_the_caller(self):
        code = bytes.fromhex("e8fb3f0000" "83c001" "c3")  # call 0x5000 ; add eax,1 ; ret
        case = Case("x86_64", "sysv64", 0x1000, 0x1000 + len(code), (Span(0x1000, code, "code"),), "stub_demo")
        stubs = parse_stubs([{"name": "mystery", "address": "0x5000", "behavior": "return", "return_value": "0x2a"}])
        result = Session(case, stubs=stubs).run(100, 250, 8)
        self.assertEqual((result["reason"], result["return_value"]), ("returned", "0x2b"))
        self.assertEqual(result["stubs"], [{"address": "0x5000", "name": "mystery", "behavior": "return",
                                           "args": [], "return": "0x2a"}])

    def test_unconfigured_import_stops_and_reports_its_name(self):
        session = Session(build_elf_image())
        result = session.run(100, 250, 8)
        self.assertEqual(result["reason"], "outside_code")
        self.assertEqual(result["stop"]["import"], "fgets")
        self.assertEqual(session.imports.names, ("fgets",))

    def test_name_bound_stub_applies_at_the_plt_entry(self):
        stubs = parse_stubs([{"name": "fgets", "behavior": "return", "return_value": "0x2a"}])
        result = Session(build_elf_image(), stubs=stubs).run(100, 250, 8)
        self.assertEqual((result["reason"], result["return_value"]), ("returned", "0x2b"))
        self.assertEqual(result["stubs"][0]["name"], "fgets")

    def test_a_call_through_a_slot_returns_to_the_instruction_after_it(self):
        # call [rip+0x1002] ; mov eax,1 ; ret, with the slot at 0x2008 holding 0x5000
        code = bytes.fromhex("ff1502100000" "b801000000" "c3")
        case = Case("x86_64", "sysv64", 0x1000, 0x1000 + len(code),
                    (Span(0x1000, code, "code"), _slot_span(0x2000, 0x2008, 0x5000, 8)), "call_slot",
                    imports={0x2008: "fgets"})
        stubs = parse_stubs([{"name": "fgets", "behavior": "return", "return_value": "0x2a"}])
        result = Session(case, stubs=stubs).run(100, 250, 8)
        self.assertEqual((result["reason"], result["return_value"]), ("returned", "0x1"))
        self.assertEqual(result["stubs"], [{"address": "0x5000", "name": "fgets", "behavior": "return",
                                            "args": [], "return": "0x2a"}])

    def test_an_arm64_call_through_a_slot_returns_to_the_instruction_after_it(self):
        # stp x29, x30, [sp, #-16]! ; adrp x8, 0x2000 ; ldr x8, [x8, #8] ; blr x8 ; mov w0, #1 ;
        # ldp x29, x30, [sp], #16 ; ret
        code = bytes.fromhex("fd7bbfa9" "080000b0" "080540f9" "00013fd6" "20008052" "fd7bc1a8" "c0035fd6")
        case = Case("arm64", "aapcs64", 0x1000, 0x1000 + len(code),
                    (Span(0x1000, code, "code"), _slot_span(0x2000, 0x2008, 0x5000, 8)), "call_slot_arm",
                    imports={0x2008: "memcmp"})
        stubs = parse_stubs([{"name": "memcmp", "behavior": "return", "return_value": "0x2a"}])
        result = Session(case, stubs=stubs).run(100, 250, 8)
        self.assertEqual((result["reason"], result["return_value"]), ("returned", "0x1"))
        self.assertEqual(result["stubs"], [{"address": "0x5000", "name": "memcmp", "behavior": "return",
                                            "args": [], "return": "0x2a"}])

    def test_resolver_maps_got_slots_and_plt_entries(self):
        case = build_elf_image()
        imports = resolve_imports(case)
        self.assertEqual(imports.got, {0x400178: "fgets"})
        self.assertEqual(imports.plt, {0x400190: "fgets"})
        self.assertEqual(resolve_imports(Case("x86_64", "sysv64", 0x1000, 0x1010,
                                              (Span(0x1000, bytes(16), "code"),), "plain")).names, ())


if __name__ == "__main__":
    unittest.main()
