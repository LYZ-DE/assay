"""Collect bounded, static disassembly for the function analysis preview."""

from dataclasses import dataclass
from itertools import islice, zip_longest

import ida_bytes
import ida_funcs
import ida_idaapi
import ida_idp
import ida_lines
import ida_ua
import idautils

from .analysis_request import MAX_CONTEXT_CHARS
from .case import Case, Span
from .ida_capture import _architecture, _image_bytes
from .ida_signature import detect_signature


MAX_CONTEXT_INSTRUCTIONS = 200
MAX_SCAN_HEADS = 8192
MAX_OMITTED_SPANS = 8
_MEMORY_OPERANDS = {ida_ua.o_mem, ida_ua.o_phrase, ida_ua.o_displ}
_COMMENT_TAGS = tuple(ida_lines.SCOLOR_ON + tag for tag in
                      (ida_lines.SCOLOR_AUTOCMT, ida_lines.SCOLOR_REGCMT, ida_lines.SCOLOR_RPTCMT))


@dataclass(frozen=True)
class _CodeRange:
    span: Span
    heads: tuple[int, ...]
    sampled: bool
    title: str = ""


def _one_line(value: str, limit: int) -> str:
    value = " ".join(value.split())
    value = "".join(character for character in value if character.isprintable())
    return value if len(value) <= limit else value[:limit - 1] + "…"


def _instruction_row(address: int) -> str:
    line = ida_lines.generate_disasm_line(address, 0)
    if not line:
        return ""
    end = min((index for tag in _COMMENT_TAGS if (index := line.find(tag)) >= 0), default=len(line))
    assembly = _one_line(ida_lines.tag_remove(line[:end]), 480)
    return f"{address:#x}  {assembly}" if assembly else ""


def _sample_heads(span: Span, limit: int) -> tuple[tuple[int, ...], bool]:
    heads = tuple(islice(idautils.Heads(span.start, span.end), limit + 1))
    sampled = len(heads) > limit
    if sampled:
        # For very large ranges, preserve entry and exit neighborhoods and try
        # two windows in the middle without walking the entire disassembly.
        window = limit // 4
        width = span.end - span.start
        middle = []
        for fraction in (1, 2):
            start = span.start + width * fraction // 3
            end = span.start + width * (fraction + 1) // 3
            middle.extend(islice(idautils.Heads(start, end), window))
        tail = []
        address = span.end
        for _ in range(window):
            address = ida_bytes.prev_head(address, span.start)
            if address == ida_idaapi.BADADDR:
                break
            tail.append(address)
        heads = tuple(sorted(set((*heads[:window], *middle, *tail))))
    return tuple(address for address in heads if ida_bytes.is_code_ea(address)), sampled


def _code_ranges(case: Case, spans: list[Span]) -> list[_CodeRange]:
    primary = [(case.start, case.end)] if case.is_selection else list(idautils.Chunks(case.start))
    result = []
    for span in spans:
        title = ""
        if primary and not any(lower <= span.start < span.end <= upper for lower, upper in primary):
            owner = ida_funcs.get_func(span.start)
            label = f"纳入代码 [{span.start:#x}, {span.end:#x})"
            if owner is not None:
                entry = owner.start_ea
                name = _one_line(ida_funcs.get_func_name(entry), 128)
                title = f"{label} · 函数 {name or hex(entry)}（入口 {entry:#x}）"
            else:
                title = label
        heads, sampled = _sample_heads(span, MAX_SCAN_HEADS // len(spans))
        result.append(_CodeRange(span, heads, sampled, title))
    return sorted(result, key=lambda part: (bool(part.title), not part.span.start <= case.start < part.span.end,
                                            part.span.start))


def _context_kinds(address: int, instruction):
    if not ida_ua.decode_insn(instruction, address):
        return
    if ida_idp.is_ret_insn(instruction, ida_idp.IRI_STRICT):
        yield "return"
    elif ida_idp.is_call_insn(instruction) or ida_idp.is_basic_block_end(instruction, False):
        yield "control"
    features = instruction.get_canon_feature()
    for index, operand in enumerate(instruction.ops):
        if operand.type == ida_ua.o_void:
            break
        if (operand.type in _MEMORY_OPERANDS and ida_idp.has_cf_chg(features, index)
                and not ida_bytes.is_stkvar(ida_bytes.get_flags(address), index)):
            yield "write"
            break


def _priority_order(parts: list[_CodeRange]):
    entry = parts[0].heads[:24]
    returns, controls, writes, included, tails, other = [], [], [], [], [], []
    buckets = {"return": returns, "control": controls, "write": writes}
    instruction = ida_ua.insn_t()
    for part in parts:
        tails.extend(part.heads[-12:])
        other.extend(part.heads)
        if part.title:
            included.extend(part.heads[:12])
        for index, address in enumerate(part.heads):
            for kind in _context_kinds(address, instruction):
                buckets[kind].append(address)
                buckets[kind].extend(part.heads[max(0, index - 2):index])
                buckets[kind].extend(part.heads[index + 1:index + 3])
    yield from entry
    for group in zip_longest(returns, writes, controls, included, tails, other):
        yield from (address for address in group if address is not None)


def _omission(start: int, end: int) -> str:
    return f"[已省略地址范围 {start:#x}–{end:#x}（不含）]"


def _render(header: list[str], parts: list[_CodeRange], rows: dict[int, tuple[int, str]], *, reduced: bool) -> str:
    lines = [*header]
    if reduced:
        lines.append("节选优先保留入口、控制流和可识别的写入。")
    omitted = []
    for part in parts:
        span = part.span
        chosen = [address for address in part.heads if address in rows]
        if not chosen:
            if reduced:
                omitted.append(span)
            continue
        if part.title:
            lines.append(part.title)
        cursor = span.start
        for address in chosen:
            if reduced and address > cursor:
                lines.append(_omission(cursor, address))
            cursor, assembly = rows[address]
            lines.append(assembly)
        if reduced and cursor < span.end:
            lines.append(_omission(cursor, span.end))
    lines.extend(_omission(span.start, span.end) for span in omitted[:MAX_OMITTED_SPANS])
    if len(omitted) > MAX_OMITTED_SPANS:
        lines.append(f"[另有 {len(omitted) - MAX_OMITTED_SPANS} 个代码范围未展开]")
    return "\n".join(lines)


def _collect_rows(addresses, *, cache=None) -> dict[int, tuple[int, str]]:
    if cache is None:
        cache = {}
    rows = {}
    for address in dict.fromkeys(addresses):
        if address not in cache:
            cache[address] = _instruction_row(address)
        if cache[address]:
            rows[address] = (ida_bytes.get_item_end(address), cache[address])
            if len(rows) == MAX_CONTEXT_INSTRUCTIONS:
                break
    return rows


def function_context(case: Case) -> str:
    """Describe the captured code spans using the matching current IDB bytes."""
    spans = [span for span in case.spans if span.kind == "code"]
    if not spans:
        raise ValueError("当前范围没有可分析的代码。")
    if _architecture() != (case.arch, case.abi) or any(
        _image_bytes(span.start, len(span.data)) != span.data for span in spans
    ):
        raise ValueError("当前 IDB 与已捕获的代码不一致。请重新打开函数或选区。")

    scope = "指令选区" if case.is_selection else "函数"
    lines = [f"{scope}  {_one_line(case.name, 256)}", f"入口  {case.start:#x}",
             f"架构  {case.arch}  调用约定  {case.abi}"]
    if case.is_selection:
        lines.append(f"选区末端（不含）  {case.end:#x}")
    signature = detect_signature(case)
    if signature.status in {"stored", "guessed"}:
        source = "IDA 记录" if signature.status == "stored" else "IDA 推测"
        parameters = ", ".join(f"{_one_line(item.type_name, 96)} {_one_line(item.name, 48)}"
                               for item in signature.parameters)
        lines.append(f"参数（{source}）  {parameters or '无'}")
    else:
        lines.append("参数签名  未确定")
    lines.append("反汇编")

    parts = _code_ranges(case, spans)
    cache = {}
    if not any(part.sampled for part in parts) and sum(len(part.heads) for part in parts) <= MAX_CONTEXT_INSTRUCTIONS:
        rows = _collect_rows((address for part in parts for address in part.heads), cache=cache)
        if rows:
            full = _render(lines, parts, rows, reduced=False)
            if len(full) <= MAX_CONTEXT_CHARS:
                return full

    rows = _collect_rows(_priority_order(parts), cache=cache)
    while rows:
        preview = _render(lines, parts, rows, reduced=True)
        if len(preview) <= MAX_CONTEXT_CHARS:
            return preview
        rows.popitem()
    raise ValueError("当前范围没有可读取的反汇编指令。")
