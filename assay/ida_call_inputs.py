"""Read direct call sites from IDA without modifying types or applying prototypes."""

from itertools import islice

import ida_bytes
import ida_funcs
import idautils

from .call_paths import MAX_PATHS, recover_paths
from .call_stack import supply_stack_bytes


MAX_SITES = 32


def supported(case):
    return case.arch == "x86_64" and not case.is_selection and case.debugger_stack is None


def direct_target(pc):
    if not ida_bytes.is_code(ida_bytes.get_flags(pc)) or ida_bytes.get_item_end(pc) != pc + 5:
        return None
    raw = ida_bytes.get_bytes(pc, 5)
    if raw and raw[0] == 0xe8:
        return pc + 5 + int.from_bytes(raw[1:], "little", signed=True)
    return None


def capture_call(pc):
    from .ida_capture import _architecture, capture

    target = direct_target(pc)
    if _architecture()[0] != "x86_64" or target is None or not ida_funcs.get_func(pc):
        raise ValueError("请选择 x64 函数内的直接 CALL 指令。")
    func = ida_funcs.get_func(target)
    if not func or func.start_ea != target:
        raise ValueError(f"调用目标 {target:#x} 不是 IDA 已识别的函数入口。")
    return capture(target)


def _incoming(func, pc):
    if pc == func.start_ea:
        return ()
    flags = ida_bytes.get_flags(pc)
    if ida_bytes.has_xref(flags) or not ida_bytes.is_flow(flags):
        # Include fallthrough and retain unrecognized edges as unknown paths.
        refs = set(islice(idautils.CodeRefsTo(pc, True), MAX_PATHS + 1))
        if ida_bytes.is_flow(flags):
            refs.add(ida_bytes.prev_head(pc, 0))
    else:
        refs = {ida_bytes.prev_head(pc, 0)}
    result = []
    for prev in sorted(refs):
        raw = None
        if ida_funcs.func_contains(func, prev) and ida_bytes.is_code(ida_bytes.get_flags(prev)):
            size = ida_bytes.get_item_end(prev) - prev
            if 0 < size <= 15:
                raw = ida_bytes.get_bytes(prev, size)
        result.append((prev, raw))
    return result


def _stack_array_size(lea):
    """Trust only an array of bytes starting at the LEA's exact frame offset."""
    import ida_frame
    import ida_idaapi
    import ida_typeinf
    import ida_ua

    insn = ida_ua.insn_t()
    frame = ida_typeinf.tinfo_t()
    if not ida_ua.decode_insn(insn, lea) or not ida_frame.get_func_frame_ea(frame, lea):
        return None
    offset = ida_frame.calc_stkvar_struc_offset_ea(lea, insn, 1)
    if offset == ida_idaapi.BADADDR:
        return None
    # In IDA 9.5 get_udm_by_offset leaves a reference to each array type.
    # Borrow members from the owned UDT vector instead.
    members = ida_typeinf.udt_type_data_t()
    if not frame.get_udt_details(members):
        return None
    for member in members:
        if member.offset == offset * 8 and member.type.is_array():
            element = member.type.get_array_element()
            if element.is_integral() and element.get_size() == 1:
                return member.type.get_size()
    return None


def describe_site(case, signature, pc, *, stack_fills=None):
    if not supported(case) or direct_target(pc) != case.start:
        raise ValueError("请选择直接调用当前 x64 函数的 CALL 指令。")
    func = ida_funcs.get_func(pc)
    if func is None:
        raise ValueError("调用点不在已识别的函数内。")
    rows, paths = recover_paths(case.abi, signature.parameters, pc, lambda ea: _incoming(func, ea),
                                stack_array=_stack_array_size)
    if any("source_address" in row for row in rows):
        from .ida_call_buffers import resolve_buffers
        resolve_buffers(rows, signature.parameters)
    for fill in stack_fills or ():
        index = fill.get("index")
        if type(index) is not int or not 1 <= index <= len(rows):
            raise ValueError("请用从 1 开始的参数编号。")
        supply_stack_bytes(rows[index - 1], fill.get("offset"), fill.get("data_hex"))
    count = sum("value" in row or "buffer" in row for row in rows)
    return {"call_site": hex(pc), "caller": ida_funcs.get_func_name(pc), "caller_entry": hex(func.start_ea),
            "arguments": rows, "setup_paths": paths, "resolved": count, "complete": count == len(rows),
            "candidates": sum("candidate_buffer" in row for row in rows)}


def list_sites(case, signature, offset=0):
    if not supported(case):
        raise ValueError("调用点识别适用于完整的 x64 函数。")
    if type(offset) is not int or offset < 0:
        raise ValueError("调用点偏移必须是非负整数。")
    calls = (pc for pc in idautils.CodeRefsTo(case.start, False)
             if direct_target(pc) == case.start and ida_funcs.get_func(pc) is not None)
    page = list(islice(calls, offset, offset + MAX_SITES + 1))
    sites = [describe_site(case, signature, pc) for pc in page[:MAX_SITES]]
    return {"sites": sites, "next_offset": offset + MAX_SITES if len(page) > MAX_SITES else None}
