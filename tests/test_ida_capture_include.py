"""Including a target IDA never turned into a function, against a stubbed IDA API."""

import sys
import types
import unittest

from assay.case import Case, Span

FUNCTION = (0x1000, 0x1010)
UNDEFINED = [(0x2000, 0x2004), (0x2004, 0x2006), (0x2006, 0x200A)]
DATA_ITEM = (0x2010, 0x2014)
OTHER = (0x3000, 0x3004)
SEGMENT = (0x1000, 0x4000)
FUNCTION_CODE = bytes(range(0x10))
UNDEFINED_CODE = bytes.fromhex("554889e5" "5d" "c3909090" "90")
DATA_BYTES = bytes(4)
OTHER_CODE = b"\x90" * 4


def _module(name, **attributes):
    module = types.ModuleType(name)
    for key, value in attributes.items():
        setattr(module, key, value)
    return module


class FakeIda:
    def __init__(self):
        self.items = {start: data for start, data in
                      [(FUNCTION[0], FUNCTION_CODE), (DATA_ITEM[0], DATA_BYTES), (OTHER[0], OTHER_CODE)]
                      + [(start, UNDEFINED_CODE[start - 0x2000:end - 0x2000]) for start, end in UNDEFINED]}
        self.code = {start for start, _ in [FUNCTION, OTHER] + UNDEFINED}
        self.function = types.SimpleNamespace(start_ea=FUNCTION[0], end_ea=FUNCTION[1], flags=0)

    def _item(self, ea):
        for start, data in self.items.items():
            if start <= ea < start + len(data):
                return start, data
        return None

    def _is_code(self, ea):
        item = self._item(ea)
        return item is not None and item[0] in self.code

    def _head(self, ea):
        item = self._item(ea)
        return ea if item is None else item[0]

    def _end(self, ea):
        item = self._item(ea)
        return ea if item is None else item[0] + len(item[1])

    def _byte(self, ea):
        item = self._item(ea)
        return 0 if item is None else item[1][ea - item[0]]

    def _heads(self, start, end):
        return [item for item in sorted(self.items) if start <= item < end]

    def modules(self):
        return {
            "ida_bytes": _module("ida_bytes", is_code_ea=self._is_code, is_loaded=lambda ea: self._item(ea) is not None,
                                 get_db_byte=self._byte, get_item_head=self._head, get_item_end=self._end,
                                 get_item_size=lambda ea: self._end(ea) - self._head(ea)),
            "ida_dbg": _module("ida_dbg", is_debugger_on=lambda: True),
            "ida_funcs": _module("ida_funcs", get_func=lambda ea: self.function
                                 if FUNCTION[0] <= ea < FUNCTION[1] else None,
                                 get_func_start=lambda ea: FUNCTION[0] if FUNCTION[0] <= ea < FUNCTION[1]
                                 else 0xFFFFFFFFFFFFFFFF,
                                 get_func_name=lambda ea: "fixture", FUNC_THUNK=1),
            "ida_ida": _module("ida_ida", inf_get_procname=lambda: "metapc", inf_is_64bit=lambda: True,
                               inf_is_32bit_exactly=lambda: False, inf_get_filetype=lambda: 0x200,
                               inf_is_be=lambda: False, f_PE=0x100),
            "ida_idaapi": _module("ida_idaapi", BADADDR=0xFFFFFFFFFFFFFFFF),
            "ida_kernwin": _module("ida_kernwin"),
            "ida_segment": _module("ida_segment",
                                   getseg=lambda ea: types.SimpleNamespace(
                                       start_ea=SEGMENT[0], end_ea=SEGMENT[1], perm=5, type=0),
                                   SEGPERM_EXEC=1, SEGPERM_WRITE=2, SEG_XTRN=4),
            "idautils": _module("idautils", Chunks=lambda start: [FUNCTION], Heads=self._heads,
                                DataRefsFrom=lambda ea: []),
            "ida_name": _module("ida_name", get_name=lambda ea: None),
        }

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


def _case():
    return Case("x86_64", "sysv64", FUNCTION[0], FUNCTION[1], (Span(FUNCTION[0], FUNCTION_CODE, "code"),),
                "include_fixture")


class UndefinedCodeTests(unittest.TestCase):
    def test_the_run_covers_the_contiguous_undefined_items(self):
        FakeIda().install(self)
        from assay.ida_capture import _undefined_code_run

        self.assertEqual(_undefined_code_run(0x2004), [(0x2000, 0x200A)])

    def test_a_target_ida_left_undefined_can_be_included(self):
        FakeIda().install(self)
        from assay.ida_capture import include_target

        case = include_target(_case(), 0x2004)
        added = [span for span in case.spans if span.start == 0x2000]
        self.assertEqual([(span.start, len(span.data), span.kind) for span in added],
                         [(0x2000, 0xA, "code")])
        self.assertEqual((case.start, case.end), (FUNCTION[0], FUNCTION[1]))

    def test_an_address_that_is_not_code_is_refused(self):
        FakeIda().install(self)
        from assay.ida_capture import include_target

        with self.assertRaisesRegex(ValueError, "未在"):
            include_target(_case(), DATA_ITEM[0])

    def test_a_defined_function_is_still_included_whole(self):
        FakeIda().install(self)
        from assay.ida_capture import include_target

        case = Case("x86_64", "sysv64", OTHER[0], OTHER[1], (Span(OTHER[0], OTHER_CODE, "code"),),
                    "include_fixture")
        included = include_target(case, FUNCTION[0])
        self.assertEqual([(span.start, len(span.data)) for span in included.spans],
                         [(OTHER[0], 4), (FUNCTION[0], 0x10)])


if __name__ == "__main__":
    unittest.main()
