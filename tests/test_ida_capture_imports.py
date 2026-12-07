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


class FakeIda:
    """A database with one call site, a pointer thunk, an IDA thunk and plain code."""

    def __init__(self):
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
            "ida_ida": _module("ida_ida", inf_get_procname=lambda: "metapc", inf_is_64bit=lambda: True,
                               inf_is_32bit_exactly=lambda: False, inf_get_filetype=lambda: 0x200,
                               inf_is_be=lambda: False, f_PE=0x100),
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


if __name__ == "__main__":
    unittest.main()
