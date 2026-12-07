"""The debugger snapshot capture: the page plan, the diagnostics and a stubbed IDA run."""

import sys
import types
import unittest

from assay.case import Case, Span
from assay.engine import ARCHITECTURES
from assay.run_config import snapshot_diagnostics, snapshot_warnings
from assay.snapshot_capture import BlankStackError, check_stack_pages, probe_stack, stack_page

PAGE = 4096
BASE = 0x7FFFFFF10000
EXPECTED_REGISTERS = sorted(name for name in ARCHITECTURES["x86_64"].registers if name != "rip")
CODE_START, CODE_END = 0x401000, 0x401010
CODE = bytes.fromhex("4889e5c3") + bytes(CODE_END - CODE_START - 4)
REGISTER_VALUES = {name.upper(): 0x1000 + index for index, name in enumerate(EXPECTED_REGISTERS)}
REGISTER_VALUES["RIP"] = CODE_START
REGISTER_VALUES["RSP"] = BASE + 0x10


def _module(name, **attributes):
    module = types.ModuleType(name)
    for key, value in attributes.items():
        setattr(module, key, value)
    return module


class FakeIda:
    """Just enough of the IDA API for capture_debugger, backed by a page map."""

    def __init__(self, pages, registers=None):
        self.pages = dict(pages)
        self.registers = dict(REGISTER_VALUES if registers is None else registers)

    def _read(self, start, size):
        data = bytearray()
        for address in range(start, start + size):
            page = address - address % PAGE
            if page not in self.pages:
                return None
            data.append(self.pages[page][address % PAGE])
        return bytes(data)

    def modules(self):
        return {
            "ida_bytes": _module("ida_bytes", is_code_ea=lambda ea: CODE_START <= ea < CODE_END,
                                 is_loaded=lambda ea: True,
                                 get_db_byte=lambda ea: CODE[ea - CODE_START],
                                 get_item_head=lambda ea: ea, get_item_size=lambda ea: 4),
            "ida_dbg": _module("ida_dbg", DSTATE_SUSP=2, is_debugger_on=lambda: True,
                               get_process_state=lambda: 2, get_current_thread=lambda: 1,
                               get_reg_val=lambda name: self.registers[name.upper()]),
            "ida_funcs": _module("ida_funcs", get_func_start=lambda ea: CODE_START,
                                 get_func_name=lambda ea: "fixture", get_func=lambda ea: None,
                                 FUNC_THUNK=1),
            "ida_ida": _module("ida_ida", inf_get_procname=lambda: "metapc", inf_is_64bit=lambda: True,
                               inf_is_32bit_exactly=lambda: False, inf_get_filetype=lambda: 0x200,
                               inf_is_be=lambda: False, f_PE=0x100),
            "ida_idaapi": _module("ida_idaapi", BADADDR=0xFFFFFFFFFFFFFFFF),
            "ida_kernwin": _module("ida_kernwin"),
            "ida_segment": _module("ida_segment", getseg=lambda ea: None, SEGPERM_WRITE=2,
                                   SEGPERM_EXEC=1),
            "idautils": _module("idautils", Chunks=lambda start: [(CODE_START, CODE_END)],
                                Heads=lambda lower, upper: [], DataRefsFrom=lambda ea: []),
            "ida_name": _module("ida_name", get_name=lambda ea: None),
            "ida_idd": _module("ida_idd", dbg_read_memory=self._read,
                               dbg_get_registers=lambda: [(name, value)
                                                          for name, value in self.registers.items()]),
        }

    def install(self, test):
        saved = {name: sys.modules.get(name) for name in self.modules()}
        for name, module in self.modules().items():
            sys.modules[name] = module
        for name in ("assay.ida_capture", "assay.ida_debug_snapshot"):
            sys.modules.pop(name, None)
        test.addCleanup(self._restore, saved)

    @staticmethod
    def _restore(saved):
        for name, module in saved.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module
        for name in ("assay.ida_capture", "assay.ida_debug_snapshot"):
            sys.modules.pop(name, None)


def _pages(*offsets, fill=b"\x11"):
    code_page = bytearray(PAGE)
    code_page[CODE_START % PAGE:CODE_START % PAGE + len(CODE)] = CODE
    pages = {CODE_START - CODE_START % PAGE: bytes(code_page)}
    for offset in offsets:
        pages[BASE + offset * PAGE] = fill * PAGE
    return pages


class ProbeStackTests(unittest.TestCase):
    @staticmethod
    def _reader(pages):
        def read(start, size):
            if size != PAGE or start not in pages:
                raise ValueError(f"调试器无法完整读取 {start:#x}。")
            return pages[start]

        return read

    def test_it_reads_the_requested_pages_on_both_sides(self):
        pages = {BASE - PAGE: b"\x01" * PAGE, BASE: b"\x02" * PAGE, BASE + PAGE: b"\x03" * PAGE}
        start, data = probe_stack(self._reader(pages), BASE + 16, below=1, above=1)
        self.assertEqual(start, BASE - PAGE)
        self.assertEqual(len(data), 3 * PAGE)
        self.assertEqual(data[:PAGE], b"\x01" * PAGE)
        self.assertEqual(data[PAGE:2 * PAGE], b"\x02" * PAGE)
        self.assertEqual(data[2 * PAGE:], b"\x03" * PAGE)

    def test_each_direction_stops_at_the_first_unreadable_page(self):
        pages = {BASE: b"\x02" * PAGE, BASE + PAGE: b"\x03" * PAGE}
        start, data = probe_stack(self._reader(pages), BASE, below=2, above=3)
        self.assertEqual(start, BASE)
        self.assertEqual(len(data), 2 * PAGE)

    def test_the_stack_pointer_page_must_be_readable(self):
        with self.assertRaisesRegex(ValueError, "无法完整读取"):
            probe_stack(self._reader({}), BASE, below=0, above=0)

    def test_stack_page_returns_the_page_that_holds_the_pointer(self):
        data = bytes(range(256)) * 32
        self.assertEqual(stack_page(data, BASE, BASE + 5000), data[PAGE:2 * PAGE])

    def test_the_page_counts_are_limited(self):
        check_stack_pages(0, 0)
        check_stack_pages(3, 3)
        with self.assertRaisesRegex(ValueError, "0 至 3 页"):
            check_stack_pages(4, 0)
        with self.assertRaisesRegex(ValueError, "0 至 3 页"):
            check_stack_pages(0, -1)


class SnapshotDiagnosticsTests(unittest.TestCase):
    @staticmethod
    def _snapshot(registers, stack_data, pointer=BASE + 0x10):
        case = Case("x86_64", "win64", 0x1000, 0x1010, (Span(0x1000, bytes(16), "code"),), "fixture",
                    debugger_stack=BASE)
        return case, registers, (Span(BASE, stack_data, "buffer"),)

    def test_missing_registers_and_a_blank_stack_are_reported(self):
        case, registers, buffers = self._snapshot({"rsp": BASE + 0x10}, bytes(2 * PAGE))
        diagnostics = snapshot_diagnostics(case, registers, buffers)
        self.assertIn("rax", diagnostics["missing_registers"])
        self.assertNotIn("rsp", diagnostics["missing_registers"])
        self.assertEqual(diagnostics["stack_page_nonzero_bytes"], 0)
        self.assertEqual(diagnostics["stack_span_bytes"], 2 * PAGE)
        self.assertEqual(diagnostics["stack_span_nonzero_bytes"], 0)
        warnings = snapshot_warnings(diagnostics)
        self.assertTrue(any("缺少通用寄存器" in item for item in warnings))
        self.assertTrue(any("全部为零" in item for item in warnings))

    def test_a_populated_snapshot_has_no_warning(self):
        registers = {name: 0 for name in EXPECTED_REGISTERS}
        registers["rsp"] = BASE + 0x10
        case, registers, buffers = self._snapshot(registers, b"\x11" * PAGE + bytes(PAGE))
        diagnostics = snapshot_diagnostics(case, registers, buffers)
        self.assertEqual(diagnostics["missing_registers"], [])
        self.assertEqual(diagnostics["stack_page_nonzero_bytes"], PAGE)
        self.assertEqual(diagnostics["stack_span_nonzero_bytes"], PAGE)
        self.assertEqual(snapshot_warnings(diagnostics), [])


class CaptureDebuggerTests(unittest.TestCase):
    def _capture(self, fake, **options):
        fake.install(self)
        from assay.ida_debug_snapshot import capture_debugger

        return capture_debugger((1, CODE_START, BASE + 0x10), **options)

    def test_it_reads_every_general_register_and_the_probed_stack(self):
        fake = FakeIda(_pages(-1, 0, 1, 2, 3))
        case, registers, buffers = self._capture(fake)
        self.assertEqual(sorted(registers), EXPECTED_REGISTERS)
        self.assertEqual(registers["rsp"], BASE + 0x10)
        self.assertEqual(registers["rax"], REGISTER_VALUES["RAX"])
        self.assertNotIn("rip", registers)
        self.assertEqual(len(buffers), 1)
        self.assertEqual(buffers[0].start, BASE - PAGE)
        self.assertEqual(len(buffers[0].data), 5 * PAGE)
        self.assertEqual(case.debugger_stack, buffers[0].start)
        self.assertEqual((case.start, case.end), (CODE_START, CODE_END))

    def test_an_unreadable_neighbour_page_does_not_fail_the_capture(self):
        fake = FakeIda(_pages(0))
        case, registers, buffers = self._capture(fake, stack_below=3, stack_above=3)
        self.assertEqual(len(buffers), 1)
        self.assertEqual((buffers[0].start, len(buffers[0].data)), (BASE, PAGE))

    def test_an_all_zero_stack_page_is_refused_unless_it_is_allowed(self):
        fake = FakeIda(_pages(0, fill=b"\x00"))
        with self.assertRaisesRegex(BlankStackError, "全部为零"):
            self._capture(fake)
        case, registers, buffers = self._capture(fake, allow_blank_stack=True)
        self.assertEqual((buffers[0].start, len(buffers[0].data)), (BASE, PAGE))

    def test_extra_memory_is_read_as_a_buffer(self):
        pages = _pages(0)
        pages[0x500000 // PAGE * PAGE] = b"\x22" * PAGE
        fake = FakeIda(pages)
        case, registers, buffers = self._capture(fake, memory=((0x500000, 16),))
        self.assertEqual([(span.start, len(span.data), span.kind) for span in buffers],
                         [(BASE, PAGE, "buffer"), (0x500000, 16, "buffer")])
        self.assertEqual(buffers[1].data, b"\x22" * 16)

    def test_a_missing_register_is_refused(self):
        registers = {name: value for name, value in REGISTER_VALUES.items() if name != "R15"}
        fake = FakeIda(_pages(0), registers=registers)
        with self.assertRaisesRegex(ValueError, "R15"):
            self._capture(fake)


if __name__ == "__main__":
    unittest.main()
