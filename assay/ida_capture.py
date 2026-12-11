import json
from dataclasses import replace
from uuid import uuid4

import ida_bytes
import ida_dbg
import ida_funcs
import ida_ida
import ida_idaapi
import ida_kernwin
import ida_segment
import idautils

from .abi import arm64_branch, call_target, pointer_slot
from .case import MAX_IMAGE, MAX_SPANS, Case, Span, case_path


def _architecture() -> tuple[str, str]:
    processor = ida_ida.inf_get_procname().lower()
    is_64 = ida_ida.inf_is_64bit()
    windows = ida_ida.inf_get_filetype() == ida_ida.f_PE
    if processor == "metapc" and is_64:
        return "x86_64", "win64" if windows else "sysv64"
    if processor == "metapc" and ida_ida.inf_is_32bit_exactly():
        return "x86", "cdecl"
    if processor in {"arm", "armb"} and is_64 and not ida_ida.inf_is_be():
        return "arm64", "winarm64" if windows else "aapcs64"
    if processor == "wasm":
        raise ValueError("WASM 请使用 Assay 的导出函数窗口，或调用 assay_wasm。")
    raise ValueError("Supported databases: x86, x86-64 and little-endian ARM64")


def _image_bytes(start: int, size: int) -> bytes | None:
    if ida_dbg.is_debugger_on():
        addresses = range(start, start + size)
        if any(not ida_bytes.is_loaded(address) for address in addresses):
            return None
        return bytes(ida_bytes.get_db_byte(address) for address in addresses)
    result = ida_bytes.get_bytes_and_mask(start, size)
    if result is None:
        return None
    data, mask = result
    expected = (1 << size) - 1
    if len(data) != size or (int.from_bytes(mask, "little") & expected) != expected:
        return None
    return data


def _import_names(spans: list[Span], arch: str | None = None) -> dict[int, str]:
    """Name the import slots and thunks the captured code transfers through.

    A capture normally holds only the function's code, so the import tables of the image
    are not available. IDA does know them, and the transfer targets are what a stub binds to.
    A PLT entry IDA did not turn into a function still counts when it jumps through a
    pointer, which is how a stripped or hand-defined thunk is recognized.
    """
    import ida_name

    arch = arch or _architecture()[0]
    names: dict[int, str] = {}
    for span in spans:
        if span.kind != "code":
            continue
        data, start = span.data, span.start
        index = 0
        while index + (4 if arch == "arm64" else 5) <= len(data):
            transfer = pointer_slot(data, start, index, arch)
            if transfer is not None:
                slot, length, _ = transfer
                name = _import_label(ida_name.get_name(slot))
                if name and not _is_auto_label(name):
                    names[slot] = name
                index += length
                continue
            target = call_target(data, start, index, arch)
            if target is None:
                index += 4 if arch == "arm64" else 1
                continue
            function = ida_funcs.get_func(target)
            if function is not None and function.flags & ida_funcs.FUNC_THUNK:
                name = _import_label(ida_name.get_name(target))
            else:
                name = _pointer_thunk_name(target, arch)
            if name:
                names[target] = name
            index += 4 if arch == "arm64" else 5
    return names


def _pointer_thunk_name(address: int, arch: str) -> str:
    """Name a call target that jumps through a pointer when IDA defines no function there."""
    import ida_name

    if ida_funcs.get_func(address) is not None:
        return ""
    data = _image_bytes(address, 12 if arch == "arm64" else 6)
    transfer = None if data is None else pointer_slot(data, address, 0, arch)
    branch = None if data is None or arch != "arm64" else arm64_branch(data, 8)
    if transfer is None or (arch == "arm64" and (branch is None or branch[0] != transfer[2])):
        return ""
    name = _import_label(ida_name.get_name(address))
    if not name or _is_auto_label(name):
        # A stripped thunk carries an auto-generated label, but the slot it reads is named.
        name = _import_label(ida_name.get_name(transfer[0]))
    return "" if _is_auto_label(name) else name


def _is_auto_label(name: str) -> bool:
    """Whether a name is an auto-generated label for a data slot or undefined code, not an import."""
    return name.startswith(("off_", "unk_", "byte_", "word_", "dword_", "qword_", "flt_", "dbl_", "loc_"))


def _import_label(name: str | None) -> str:
    """Reduce an IDA location name to the import name a stub is written against."""
    if not name:
        return ""
    name = name.split("@", 1)[0]
    while True:
        for prefix in ("__imp_", "j___imp_", "j_", "imp_", "."):
            if name.startswith(prefix) and len(name) > len(prefix):
                name = name[len(prefix):]
                break
        else:
            return name


def capture(ea: int, selection: tuple[int, int] | None = None) -> Case:
    arch, abi = _architecture()
    if selection:
        start, end = selection
        intervals = [(start, end)]
        name = f"selection_{start:x}"
    else:
        start = ida_funcs.get_func_start(ea)
        if start == ida_idaapi.BADADDR:
            raise ValueError("Select instructions in the disassembly or place the cursor inside a function")
        intervals = list(idautils.Chunks(start))
        name = ida_funcs.get_func_name(start)
        # A function run terminates at the synthetic return, including paths to tail chunks.
        end = max(upper for _, upper in intervals)

    total = sum(upper - lower for lower, upper in intervals)
    if not 0 < total <= MAX_IMAGE or len(intervals) > MAX_SPANS:
        raise ValueError("Capture must contain 1 byte to 1 MiB of code in at most 512 chunks")
    spans = []
    for lower, upper in intervals:
        if not ida_bytes.is_code_ea(lower):
            raise ValueError(f"Capture must start at a defined instruction ({lower:#x})")
        if selection and ida_bytes.get_item_head(upper) != upper:
            raise ValueError("Selection ends in the middle of an item")
        data = _image_bytes(lower, upper - lower)
        if data is None:
            raise ValueError(f"IDA has missing bytes in {lower:#x}–{upper:#x}")
        spans.append(Span(lower, data, "code"))

    _append_direct_data(spans, intervals)
    return Case(arch, abi, start, end, tuple(spans), name, selection=bool(selection),
                imports=_import_names(spans, arch))


def function_flowchart(case: Case) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """Snapshot IDA's blocks and in-function edges for a captured function."""
    import ida_gdl

    function = ida_funcs.get_func(case.start)
    if case.is_selection or function is None or function.start_ea != case.start:
        raise ValueError("路径归并需要载入完整函数。")
    code = {(span.start, span.end): span.data for span in case.spans if span.kind == "code"}
    if (_architecture() != (case.arch, case.abi)
            or set(idautils.Chunks(case.start)) != code.keys()
            or any(_image_bytes(start, end - start) != data for (start, end), data in code.items())):
        raise ValueError("IDA 当前的函数范围或代码已变化。请重新载入函数。")

    chart = ida_gdl.FlowChart(function, flags=ida_gdl.FC_NOEXT)
    blocks = [(block.start_ea, block.end_ea) for block in chart if block.start_ea < block.end_ea]
    if not blocks:
        raise ValueError("IDA 未找到函数的基本块。")
    starts = {start for start, _ in blocks}
    edges = {(block.start_ea, successor.start_ea)
             for block in chart if block.start_ea in starts
             for successor in block.succs() if successor.start_ea in starts}
    return sorted(blocks), sorted(edges)


def _append_direct_data(spans: list[Span], intervals: list[tuple[int, int]]) -> None:
    seen = {span.start for span in spans if span.kind != "code"}
    code = [(span.start, span.end) for span in spans if span.kind == "code"]
    total = sum(len(span.data) for span in spans)
    for lower, upper in intervals:
        for instruction in idautils.Heads(lower, upper):
            if not ida_bytes.is_code_ea(instruction):
                continue
            for ref in idautils.DataRefsFrom(instruction):
                item = ida_bytes.get_item_head(ref)
                if item in seen or ida_bytes.is_code_ea(item) or not ida_bytes.is_loaded(item):
                    continue
                seen.add(item)
                size = min(ida_bytes.get_item_size(item), 4096)
                segment = ida_segment.getseg(item)
                if not segment or size <= 0 or item + size > segment.end_ea:
                    continue
                if any(item < code_end and code_start < item + size for code_start, code_end in code):
                    continue
                if len(spans) >= MAX_SPANS or total + size > MAX_IMAGE:
                    continue
                data = _image_bytes(item, size)
                if data is not None:
                    kind = "writable_data" if segment.perm & ida_segment.SEGPERM_WRITE else "data"
                    spans.append(Span(item, data, kind))
                    total += size


def _missing_code(start: int, data: bytes, existing: list[Span]) -> list[Span]:
    """Add only new bytes, leaving any already exported span in place."""
    end = start + len(data)
    missing = []
    cursor = start
    for span in existing:
        lower, upper = max(start, span.start), min(end, span.end)
        if lower >= upper:
            continue
        if span.kind != "code" or data[lower - start:upper - start] != span.data[lower - span.start:upper - span.start]:
            raise ValueError(f"目标代码与已加载区域冲突（{lower:#x}）。请重新加载选区或函数。")
        if cursor < lower:
            missing.append(Span(cursor, data[cursor - start:lower - start], "code"))
        cursor = max(cursor, upper)
    if cursor < end:
        missing.append(Span(cursor, data[cursor - start:], "code"))
    return missing


def _undefined_code_run(address: int) -> list[tuple[int, int]]:
    """The contiguous run of defined code around an address that IDA has not made a function.

    A target can call code IDA never turned into a function, and such a call stops the run
    just like a call into an uncaptured function does. The run is bounded by the segment and
    by the items IDA defined, so nothing outside it is pulled in.
    """
    if not ida_bytes.is_code_ea(address):
        raise ValueError(f"IDA 未在 {address:#x} 定义指令。")
    segment = ida_segment.getseg(address)
    if (segment is None or segment.type == ida_segment.SEG_XTRN
            or not segment.perm & ida_segment.SEGPERM_EXEC or segment.perm & ida_segment.SEGPERM_WRITE):
        raise ValueError(f"目标代码不在内部的只读可执行段中（{address:#x}）。")
    head = ida_bytes.get_item_head(address)
    items = [(item, ida_bytes.get_item_end(item)) for item in idautils.Heads(segment.start_ea, segment.end_ea)
             if ida_bytes.is_code_ea(item) and ida_funcs.get_func(item) is None]
    index = next((position for position, (start, end) in enumerate(items) if start <= head < end), None)
    if index is None:
        raise ValueError(f"IDA 未在 {address:#x} 定义指令。")
    low = high = index
    while low > 0 and items[low - 1][1] == items[low][0]:
        low -= 1
    while high + 1 < len(items) and items[high][1] == items[high + 1][0]:
        high += 1
    return [(items[low][0], items[high][1])]


def include_target(case: Case, address: int) -> Case:
    """Add one IDA-defined internal function, or the run of code IDA left undefined.

    The initial entry and stop are preserved.
    """
    if _architecture() != (case.arch, case.abi):
        raise ValueError("当前 IDB 与仿真案例的架构或 ABI 不一致。请重新加载选区或函数。")
    if any(span.kind == "code" and span.start <= address < span.end for span in case.spans):
        raise ValueError(f"目标 {address:#x} 已经在仿真代码范围内。")
    if not ida_bytes.is_code_ea(address):
        raise ValueError(f"IDA 未在 {address:#x} 定义指令。")
    entry = ida_funcs.get_func_start(address)
    if entry == ida_idaapi.BADADDR:
        intervals = _undefined_code_run(address)
    else:
        intervals = list(idautils.Chunks(entry))
        if not any(lower <= address < upper for lower, upper in intervals):
            raise ValueError(f"地址 {address:#x} 不在目标函数的代码块内。")
    if any(lower <= case.end < upper for lower, upper in intervals):
        raise ValueError(f"目标函数与结束地址 {case.end:#x} 重合。请扩大选区后重新运行。")
    if len(intervals) > MAX_SPANS or sum(upper - lower for lower, upper in intervals) > MAX_IMAGE:
        raise ValueError("目标函数超过可加载范围（1 MiB 或 512 个代码块）。")
    original = sorted(case.spans, key=lambda span: span.start)
    if any(_image_bytes(span.start, len(span.data)) != span.data for span in original if span.kind == "code"):
        raise ValueError("当前 IDB 的代码与案例不一致。请重新加载选区或函数。")

    additions = []
    for lower, upper in intervals:
        segment = ida_segment.getseg(lower)
        if (not segment or upper > segment.end_ea or segment.type == ida_segment.SEG_XTRN
                or not segment.perm & ida_segment.SEGPERM_EXEC or segment.perm & ida_segment.SEGPERM_WRITE):
            raise ValueError(f"目标代码不在内部的只读可执行段中（{lower:#x}）。")
        if not ida_bytes.is_code_ea(lower):
            raise ValueError(f"IDA 未在 {lower:#x} 定义目标代码块的入口指令。")
        data = _image_bytes(lower, upper - lower)
        if data is None:
            raise ValueError(f"IDA 缺少目标代码 {lower:#x}–{upper:#x} 的字节。")
        additions.extend(_missing_code(lower, data, original))
    if not additions:
        raise ValueError(f"目标 {address:#x} 没有可加入的代码。")
    spans = [*case.spans, *additions]
    if len(spans) > MAX_SPANS or sum(len(span.data) for span in spans) > MAX_IMAGE:
        raise ValueError("加入目标后超出案例容量（1 MiB 或 512 个区间）。")
    _append_direct_data(spans, intervals)
    return replace(case, spans=tuple(spans), imports={**case.imports, **_import_names(spans, case.arch)})


def capture_current() -> Case:
    widget = ida_kernwin.get_current_widget()
    selected, start, end = (False, None, None)
    widget_type = ida_kernwin.get_widget_type(widget) if widget else None
    if widget_type == ida_kernwin.BWN_DISASM:
        selected, start, end = ida_kernwin.read_range_selection(widget)
        if selected and not (start is not None and end is not None and 0 <= start < end < ida_idaapi.BADADDR):
            raise ValueError("IDA 未返回有效的指令选区。请在反汇编视图中重新选中指令。")
    ea = ida_kernwin.get_screen_ea()
    if widget_type == ida_kernwin.BWN_PSEUDOCODE:
        import ida_hexrays

        view = ida_hexrays.get_widget_vdui(widget)
        if view is not None and view.cfunc is not None:
            ea = view.cfunc.entry_ea
    if ea == ida_idaapi.BADADDR and not selected:
        raise ValueError("请在反汇编视图中选中指令，或把光标放到一个函数内。")
    return capture(ea, (start, end) if selected else None)


def export(case: Case) -> str:
    case_id = uuid4().hex
    path = case_path(case_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(case.to_json()), encoding="utf-8")
    temporary.replace(path)
    return case_id
