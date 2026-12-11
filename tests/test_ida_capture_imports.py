"""The import names a capture records, exercised against a stubbed IDA API."""

import sys
import types
import unittest

from assay.case import Span

CODE_START = 0x401100
PLT = 0x4010E0
THUNK = 0x4010A0
PLAIN = 0x401200


def _module(name, **attributes):
    module = types.ModuleType(name)
    for key, value in attributes.items():
        setattr(module, key, value)
    return module


def _words(*values):
    return b"".join(value.to_bytes(4, "little") for value in values)


def _adrp(register, pc, target):
    """The ADRP that adds the page of target to the page of pc."""
    pages = (target >> 12) - (pc >> 12)
    return (1 << 31) | ((pages & 3) << 29) | (0x10 << 24) | (((pages >> 2) & 0x7FFFF) << 5) | register


def _ldr(register, base, offset):
    """The 64-bit LDR that reads [base + offset] into register."""
    return 0xF9400000 | ((offset // 8) << 10) | (base << 5) | register


def _branch(register, link=False):
    return (0xD63F0000 if link else 0xD61F0000) | (register << 5)


def _bl(pc, target):
    return 0x94000000 | ((target - pc) // 4 & 0x3FFFFFF)


def _arm64_thunk(address, slot):
    """The three instructions of a PLT entry that jumps through a GOT slot."""
    return _words(_adrp(16, address, slot), _ldr(16, 16, slot & 0xFFF), _branch(16))


class FakeIda:
    """A database with one call site, a pointer thunk, an IDA thunk and plain code."""

    def __init__(self, arch="x86_64"):
        self.arch = arch
        self.call = b"\xe8" + (PLT - (CODE_START + 5)).to_bytes(4, "little", signed=True)
        self.code = self.call + b"\x90" * 16
        self.memory = {
            CODE_START: self.code,
            PLT: b"\xff\x25\x58\x40\x40\x00",       # jmp cs:off_404058
            THUNK: b"\xff\x25\x60\x40\x40\x00",      # jmp cs:off_404060
            PLAIN: b"\x55\x48\x89\xe5\xc3\x90",      # push rbp; mov rbp, rsp; ret
        }
        self.names = {PLT: ".fopen", THUNK: "j_fgets", PLAIN: "plain_code"}
        self.functions = {THUNK: types.SimpleNamespace(flags=1)}

    def modules(self):
        return {
            "ida_bytes": _module("ida_bytes", is_loaded=lambda ea: self._page(ea) is not None,
                                 get_db_byte=self._byte, get_bytes_and_mask=self._masked,
                                 is_code_ea=lambda ea: self._page(ea) is not None,
                                 get_item_head=lambda ea: ea, get_item_size=lambda ea: 4),
            "ida_dbg": _module("ida_dbg", is_debugger_on=lambda: True),
            "ida_funcs": _module("ida_funcs", get_func=lambda ea: self.functions.get(ea), FUNC_THUNK=1,
                                 get_func_start=lambda ea: ea, get_func_name=lambda ea: "fixture"),
            "ida_ida": _module("ida_ida",
                               inf_get_procname=lambda: "arm" if self.arch == "arm64" else "metapc",
                               inf_is_64bit=lambda: self.arch != "x86",
                               inf_is_32bit_exactly=lambda: self.arch == "x86",
                               inf_get_filetype=lambda: 0x200, inf_is_be=lambda: False, f_PE=0x100),
            "ida_idaapi": _module("ida_idaapi", BADADDR=0xFFFFFFFFFFFFFFFF),
            "ida_kernwin": _module("ida_kernwin"),
            "ida_segment": _module("ida_segment", getseg=lambda ea: None, SEGPERM_WRITE=2, SEGPERM_EXEC=1),
            "idautils": _module("idautils", Chunks=lambda start: [(CODE_START, CODE_START + 32)],
                                Heads=lambda lower, upper: [], DataRefsFrom=lambda ea: []),
            "ida_name": _module("ida_name", get_name=lambda ea: self.names.get(ea)),
        }

    def _page(self, ea):
        for base, data in self.memory.items():
            if base <= ea < base + len(data):
                return (base, data)
        return None

    def _byte(self, ea):
        page = self._page(ea)
        return 0 if page is None else page[1][ea - page[0]]

    def _masked(self, start, size):
        page = self._page(start)
        if page is None or start + size > page[0] + len(page[1]):
            return None
        data = page[1][start - page[0]:start - page[0] + size]
        return data, b"\xff" * size

    def install(self, test):
        saved = {name: sys.modules.get(name) for name in self.modules()}
        for name, module in self.modules().items():
            sys.modules[name] = module
        sys.modules.pop("assay.ida_capture", None)
        test.addCleanup(self._restore, saved)

    @staticmethod
    def _restore(saved):
        for name, module in saved.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module
        sys.modules.pop("assay.ida_capture", None)


class ImportNameTests(unittest.TestCase):
    def _names(self, fake, code):
        fake.install(self)
        from assay.ida_capture import _import_names

        return _import_names([Span(CODE_START, code, "code")])

    def test_a_pointer_thunk_without_an_ida_function_is_named(self):
        fake = FakeIda()
        names = self._names(fake, fake.code)
        self.assertEqual(names.get(PLT), "fopen")

    def test_an_ida_thunk_function_is_still_named(self):
        fake = FakeIda()
        call = b"\xe8" + (THUNK - (CODE_START + 5)).to_bytes(4, "little", signed=True)
        names = self._names(fake, call + b"\x90" * 16)
        self.assertEqual(names.get(THUNK), "fgets")

    def test_plain_code_is_not_named(self):
        fake = FakeIda()
        call = b"\xe8" + (PLAIN - (CODE_START + 5)).to_bytes(4, "little", signed=True)
        names = self._names(fake, call + b"\x90" * 16)
        self.assertEqual(names, {})

    def test_an_import_slot_label_is_kept_but_a_data_label_is_not(self):
        fake = FakeIda()
        fake.names[0x404058] = "__imp_fopen"
        slot = b"\xff\x25" + (0x404058 - (CODE_START + 6)).to_bytes(4, "little", signed=True)
        names = self._names(fake, slot + b"\x90" * 16)
        self.assertEqual(names.get(0x404058), "fopen")
        fake.names[0x404058] = "off_404058"
        names = self._names(fake, slot + b"\x90" * 16)
        self.assertEqual(names, {})

    def test_a_versioned_plt_name_loses_its_suffix(self):
        fake = FakeIda()
        fake.names[PLT] = ".fopen@GLIBC_2.2.5"
        names = self._names(fake, fake.code)
        self.assertEqual(names.get(PLT), "fopen")

    def test_a_32_bit_jump_reads_its_slot_directly(self):
        fake = FakeIda("x86")
        fake.names[0x404058] = "__imp_fopen"
        jump = b"\xff\x25" + (0x404058).to_bytes(4, "little")
        self.assertEqual(self._names(fake, jump + b"\x90" * 16), {0x404058: "fopen"})
        # The same bytes are relative to the next instruction in 64-bit code, so they name nothing.
        self.assertEqual(self._names(FakeIda(), jump + b"\x90" * 16), {})

    def test_an_arm64_pointer_thunk_without_an_ida_function_is_named(self):
        fake = FakeIda("arm64")
        fake.memory[PLT] = _arm64_thunk(PLT, 0x404058)
        names = self._names(fake, _words(_bl(CODE_START, PLT)) + _words(0xD503201F) * 4)
        self.assertEqual(names, {PLT: "fopen"})

    def test_an_arm64_thunk_with_an_auto_label_is_named_after_its_slot(self):
        fake = FakeIda("arm64")
        fake.memory[PLT] = _arm64_thunk(PLT, 0x404058)
        fake.names[PLT] = "loc_4010E0"
        fake.names[0x404058] = "__imp_fopen"
        names = self._names(fake, _words(_bl(CODE_START, PLT)) + _words(0xD503201F) * 4)
        self.assertEqual(names, {PLT: "fopen"})

    def test_an_arm64_thunk_that_does_not_branch_through_its_slot_is_not_named(self):
        fake = FakeIda("arm64")
        fake.memory[PLT] = _words(_adrp(16, PLT, 0x404058), _ldr(16, 16, 0x58), _branch(17))
        names = self._names(fake, _words(_bl(CODE_START, PLT)) + _words(0xD503201F) * 4)
        self.assertEqual(names, {})

    def test_an_arm64_load_of_a_named_slot_is_recorded(self):
        fake = FakeIda("arm64")
        fake.names[0x404058] = "__imp_fopen"
        load = _words(_adrp(8, CODE_START, 0x404058), _ldr(8, 8, 0x58), _branch(8, link=True))
        self.assertEqual(self._names(fake, load + _words(0xD503201F) * 4), {0x404058: "fopen"})

    def test_an_arm64_ida_thunk_function_is_still_named(self):
        fake = FakeIda("arm64")
        names = self._names(fake, _words(_bl(CODE_START, THUNK)) + _words(0xD503201F) * 4)
        self.assertEqual(names, {THUNK: "fgets"})


if __name__ == "__main__":
    unittest.main()
