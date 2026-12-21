"""Deterministic, editable examples for fixed-argument function calls."""

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .ida_signature import Parameter


TRIAL_INSTRUCTIONS = 10_000
BUFFER_SIZE = 64


@dataclass(frozen=True)
class Example:
    value: int | None
    data: bytes
    reason: str


def suggest_inputs(parameters: tuple["Parameter", ...], *, max_count: int = 4) -> tuple[Example, ...]:
    """Names are hints only. Never reinterpret a machine integer as an address."""
    examples = []
    for parameter in parameters:
        name = parameter.name.lower().strip("_")
        if parameter.is_pointer:
            spelling = parameter.type_name.lower().split("*", 1)[0].split()
            if "const" in spelling or name in {"src", "source", "input", "in", "str"}:
                text = "char" in spelling and "unsigned" not in spelling and "signed" not in spelling
                sample = b"Assay" if text else bytes(range(1, 9))
                reason = "示例字符串，末尾补零" if text else "示例输入 01 至 08，其余补零"
            else:
                sample, reason = b"", "独立的零初始化缓冲区"
            examples.append(Example(None, sample.ljust(BUFFER_SIZE, b"\0"), reason))
        elif name in {"index", "idx", "offset", "flags"}:
            examples.append(Example(0, b"", "索引、偏移或标志从 0 开始"))
        elif name in {"n", "len", "length", "count", "size", "capacity", "bytes", "num"}:
            examples.append(Example(min(4, max_count), b"", "按参数名推测为长度或数量，单位待核对"))
        else:
            examples.append(Example(1, b"", "整数样例"))
    return tuple(examples)


def open_arguments(examples: tuple[Example, ...]) -> dict:
    """Return editable arguments that can be passed directly to assay_open."""
    buffers = []
    for index, item in enumerate(examples, 1):
        if item.data:
            data = item.data.rstrip(b"\0")
            spec = {"index": index, "size": len(item.data)}
            if data:
                spec["data_hex"] = data.hex(" ")
            buffers.append(spec)
    return {"args": [None if item.data else str(item.value) for item in examples], "arg_buffers": buffers}
