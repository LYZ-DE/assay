"""Per-view execution notes on generated pseudocode. No IDB comments or item colors."""

import ida_hexrays
import ida_lines

from .ida_pseudocode import mapped_lines


class F5Trace(ida_hexrays.Hexrays_Hooks):
    def __init__(self):
        super().__init__()
        self.coverage = None
        self.functions = {}
        self.locations = {}
        self.hook()

    def attach(self, view):
        function = view.cfunc
        if function is None:
            return
        if function.entry_ea in self.functions:
            # Reopening the same EA can replace the decompiler's cfunc object.
            self.functions[function.entry_ea] = function
            return
        locations = mapped_lines(function)
        if not any(self.coverage.counts.keys() & addresses for addresses in locations.values()):
            return
        self.functions[function.entry_ea] = function
        self.locations[function.entry_ea] = locations
        function.refresh_func_ctext()

    def update(self, coverage):
        self.coverage = coverage
        for function in list(self.functions.values()):
            function.refresh_func_ctext()

    def refresh_pseudocode(self, vu):
        function = vu.cfunc
        if function is not None and function.entry_ea in self.functions:
            self.functions[function.entry_ea] = function
        return 0

    def func_printed(self, cfunc):
        if cfunc.entry_ea not in self.functions:
            return 0
        lines = cfunc.get_pseudocode()
        locations = mapped_lines(cfunc)
        self.locations[cfunc.entry_ea] = locations
        for index, addresses in locations.items():
            label = self.coverage.label(addresses)
            if label:
                lines[index].line += ida_lines.COLSTR(f"  // {label}", ida_lines.SCOLOR_KEYWORD)
        return 0

    def close(self):
        self.unhook()
        self.update(None)
        self.functions.clear()
        self.locations.clear()
