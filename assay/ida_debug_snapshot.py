"""Read a paused IDA thread into a local Unicorn replay setup."""

from dataclasses import replace

import ida_bytes
import ida_dbg
import ida_idd
import ida_segment

from .case import MAX_IMAGE, Span, number
from .engine import ARCHITECTURES, PAGE
from .ida_capture import _architecture, capture
from .snapshot_capture import (DEFAULT_STACK_ABOVE, DEFAULT_STACK_BELOW, BlankStackError,
                               check_stack_pages, probe_stack, stack_page)


def paused_location() -> tuple[int, int, int]:
    if ida_dbg.get_process_state() != ida_dbg.DSTATE_SUSP:
        raise ValueError("请先在 IDA 调试器暂停到要复跑的指令。")
    arch, _ = _architecture()
    if arch != "x86_64":
        raise ValueError("从调试停点创建配置当前支持 x86-64。")
    return ida_dbg.get_current_thread(), int(ida_dbg.get_reg_val("RIP")), int(ida_dbg.get_reg_val("RSP"))


def _read(start: int, size: int) -> bytes:
    data = ida_idd.dbg_read_memory(start, size)
    if data is None or len(data) != size:
        raise ValueError(f"调试器无法完整读取 {start:#x} 至 {start + size:#x}。")
    return bytes(data)


def _registers() -> dict[str, int]:
    names = {item[0].upper(): item[0] for item in ida_idd.dbg_get_registers() or ()}
    values = {}
    for register in ARCHITECTURES["x86_64"].registers:
        if register == "rip":
            continue
        variants = ("RFLAGS", "EFLAGS", "EFL") if register == "rflags" else (register.upper(),)
        actual = next((names[name] for name in variants if name in names), None)
        if actual is None:
            raise ValueError(f"当前调试器未提供通用寄存器 {register.upper()}。")
        values[register] = int(ida_dbg.get_reg_val(actual)) & ((1 << 64) - 1)
    return values


def _overlay_data(image: list[Span], live: Span) -> list[Span]:
    adjusted = []
    for span in image:
        if span.end <= live.start or span.start >= live.end:
            adjusted.append(span)
            continue
        if span.start < live.start:
            adjusted.append(Span(span.start, span.data[:live.start - span.start], span.kind))
        if live.end < span.end:
            adjusted.append(Span(live.end, span.data[live.end - span.start:], span.kind))
    return [*adjusted, live]


def _same_page(span: Span, start: int, end: int) -> bool:
    return span.start // PAGE <= (end - 1) // PAGE and start // PAGE <= (span.end - 1) // PAGE


def capture_debugger(location: tuple[int, int, int], *, end: int | None = None,
                     stack_below: int = DEFAULT_STACK_BELOW, stack_above: int = DEFAULT_STACK_ABOVE,
                     memory: tuple[tuple[int, int], ...] = (),
                     allow_blank_stack: bool = False):
    """Use IDB code and the runtime stack and data ranges read from the debugger.

    A stack pointer page that reads back as all zeros means the read did not reach the real
    stack, so the capture is refused unless the caller explicitly allows it.
    """
    if paused_location() != location:
        raise ValueError("调试停点已变化，请重新打开捕获窗口。")
    _, pc, sp = location
    check_stack_pages(stack_below, stack_above)
    if len(memory) > 8 or sum(size for _, size in memory) > 64 * 1024:
        raise ValueError("最多选 8 段额外内存，总长度最多 64 KiB。")
    case = capture(pc)
    stop = case.end if end is None else number(end)
    within_code = any(span.kind == "code" and span.start <= stop < span.end for span in case.spans)
    if not pc < stop <= case.end or (stop != case.end and not (within_code and ida_bytes.is_code_ea(stop))):
        raise ValueError("停止地址须为当前函数内位于停点之后的指令，或函数末尾。")

    for span in case.spans:
        if span.kind == "code" and _read(span.start, len(span.data)) != span.data:
            raise ValueError(f"运行中的代码与 IDB 字节不同（{span.start:#x}）。")
    registers = _registers()
    start, stack_data = probe_stack(_read, sp, below=stack_below, above=stack_above)
    if not allow_blank_stack and not any(stack_page(stack_data, start, sp)):
        raise BlankStackError("调试器读回的栈指针所在页全部为零，捕获不到真实的栈内容；"
                              "请确认调试器连接的是当前线程所在的进程后重试。")
    stack = Span(start, stack_data, "buffer")
    buffers = [stack]
    selected = [(stack.start, stack.end)]
    image = list(case.spans)
    for start, size in memory:
        start, size = number(start), number(size)
        end = start + size
        if not size or end > 1 << 64 or any(start < right and left < end for left, right in selected):
            raise ValueError(f"额外内存区间无效或与已选范围重叠（{start:#x}）。")
        selected.append((start, end))
        shared = [span for span in image if _same_page(span, start, end)]
        segment = ida_segment.getseg(start)
        if (segment and segment.perm & ida_segment.SEGPERM_EXEC) or any(span.kind == "code" for span in shared):
            raise ValueError(f"{start:#x} 位于代码页。额外内存请填写数据区间。")
        if shared:
            if not segment or end > segment.end_ea:
                raise ValueError(f"{start:#x} 的数据区间须位于同一个 IDA 段。")
            kind = "writable_data" if segment.perm & ida_segment.SEGPERM_WRITE else "data"
            image = _overlay_data(image, Span(start, _read(start, size), kind))
        else:
            buffers.append(Span(start, _read(start, size), "buffer"))
    total = sum(len(span.data) for span in image) + sum(len(span.data) for span in buffers)
    if total > MAX_IMAGE:
        raise ValueError(f"捕获内容共 {total} 字节，超过 {MAX_IMAGE} 字节上限；请减少栈页或额外内存。")
    if paused_location() != location:
        raise ValueError("调试停点在读取期间变化，请重新捕获。")
    return replace(case, start=pc, end=stop, spans=tuple(image), selection=True,
                   debugger_stack=stack.start), registers, tuple(buffers)
