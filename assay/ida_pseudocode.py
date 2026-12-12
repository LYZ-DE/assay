"""Map pseudocode lines to ctree anchors shared by rendering and trace navigation."""

import ida_kernwin
import ida_lines
import idautils

from .trace_coverage import unique_lines


def stack_variable_span(function, variable, session):
    """Convert a Hex-Rays stack location to a byte range relative to the initial SP."""
    import ida_frame
    import ida_funcs
    import ida_idaapi

    if session.case.debugger_stack is not None:
        raise ValueError("调试器快照不记录栈变量。")
    start = session.case.start
    pfn = ida_funcs.get_func(start)
    if not pfn or pfn.start_ea != function.entry_ea:
        raise ValueError("仅能定位本次仿真起点所在函数的栈变量。")
    anchor = ida_frame.frame_off_retaddr_ea(pfn.start_ea)
    if anchor == ida_idaapi.BADADDR or pfn.flags & ida_funcs.FUNC_FUZZY_SP:
        raise ValueError("IDA 未能确定此函数的栈帧。")
    delta = 0
    if start != pfn.start_ea:
        if not pfn.flags & ida_funcs.FUNC_SP_READY:
            raise ValueError("IDA 尚未确定起点处的 SP 变化。")
        delta = ida_frame.get_spd(pfn, start)
    offset = variable.get_stkoff() - function.get_stkoff_delta() - anchor - delta
    size = variable.width
    address = session.initial_sp + offset
    if size <= 0 or not session.stack.start <= address < address + size <= session.stack.end:
        raise ValueError("变量位置超出本次仿真栈。")
    return offset, size


def pseudocode_addresses(function, rows):
    """Read machine addresses from the displayed ctree anchors."""
    import ida_hexrays

    lines = function.get_pseudocode()
    items = function.treeitems
    chunks = tuple(idautils.Chunks(function.entry_ea))
    anchor = ida_hexrays.ctree_anchor_t()
    tags = ida_kernwin.tagged_line_sections_t()
    for row in rows:
        addresses = set()
        if function.hdrlines <= row < len(lines):
            text = lines[row].line
            if ida_lines.tag_remove(text).strip() not in ("", "{", "}"):
                tags.clear()
                ida_kernwin.parse_tagged_line_sections(tags, text)
                for tag in tags:
                    if tag.tag != ida_lines.COLOR_ADDR:
                        continue
                    anchor.value = tag.get_addr(text)
                    if not anchor.is_valid_anchor() or not anchor.is_citem_anchor() or anchor.is_blkcmt_anchor():
                        continue
                    index = anchor.get_index()
                    if index < len(items):
                        address = items[index].ea
                        if any(start <= address < end for start, end in chunks):
                            addresses.add(address)
        yield row, addresses


def mapped_lines(function):
    lines = function.get_pseudocode()
    # Structural tokens can reuse the conditional's anchor on a second line.
    body = (i for i in range(function.hdrlines, len(lines))
            if ida_lines.tag_remove(lines[i].line).strip() not in ("else", "do"))
    return unique_lines(pseudocode_addresses(function, body))
