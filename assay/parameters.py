"""Fixed parameters, guest buffer allocation, and portable parameter templates."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from .case import MAX_IMAGE, Case, Span, call_buffer, number
from .engine import ABIS, ARCHITECTURES, MAX_CALL_ARGS, PAGE
from .local_records import load_record, recent_record_ids, save_record


MAX_BUFFERS = 16
MAX_TEMPLATE_BYTES = 2 * MAX_BUFFERS * PAGE + 12 * 1024
_CATEGORY = "parameter-templates"


@dataclass(frozen=True)
class BufferBinding:
    index: int
    address: int
    length: int

    def describe(self) -> dict:
        return {"index": self.index, "address": hex(self.address), "size": PAGE, "buffer_size": self.length}


def parse_argument_buffers(items: list[dict] | None) -> dict[int, bytes]:
    if items is None:
        return {}
    if not isinstance(items, list) or len(items) > MAX_BUFFERS:
        raise ValueError(f"最多使用 {MAX_BUFFERS} 个参数缓冲区。")
    buffers = {}
    for item in items:
        if not isinstance(item, dict) or item.keys() - {"index", "data_hex", "size"}:
            raise ValueError("参数缓冲区需要参数编号、初始字节或大小。")
        index = item.get("index")
        if type(index) is not int or not 1 <= index <= MAX_CALL_ARGS or index in buffers:
            raise ValueError(f"参数缓冲区编号须为 1 到 {MAX_CALL_ARGS}，且不能重复。")
        try:
            buffers[index] = call_buffer(item.get("data_hex", ""), item.get("size"), PAGE)
        except ValueError as error:
            raise ValueError(f"参数 {index} 的缓冲区无效。{error}") from error
    return buffers


def normalize_arguments(args: Sequence[int | str | None], buffers: Mapping[int, bytes]) -> tuple[int | None, ...]:
    if len(args) > MAX_CALL_ARGS:
        raise ValueError(f"最多使用 {MAX_CALL_ARGS} 个机器字参数。")
    if len(buffers) > MAX_BUFFERS:
        raise ValueError(f"最多使用 {MAX_BUFFERS} 个参数缓冲区。")
    for index, data in buffers.items():
        if type(index) is not int or not 1 <= index <= MAX_CALL_ARGS:
            raise ValueError(f"参数缓冲区编号须为 1 到 {MAX_CALL_ARGS}。")
        if not isinstance(data, bytes) or not 1 <= len(data) <= PAGE:
            raise ValueError(f"参数 {index} 的缓冲区大小须为 1 到 {PAGE} 字节。")
    values = tuple(None if value is None else number(value) for value in args)
    if not values and buffers:
        values = (None,) * max(buffers)
    for index in buffers:
        if index > len(values) or values[index - 1] is not None:
            raise ValueError(f"参数 {index} 已有值或不在参数列表内。使用缓冲区时请将对应值留空。")
    if any(value is None and index not in buffers for index, value in enumerate(values, 1)):
        raise ValueError("每个参数须有一个整数值或缓冲区。")
    return values


def bind_argument_buffers(case: Case, args: Sequence[int | str | None], arg_buffers: Mapping[int, bytes],
                          mapped: Sequence[Span]) -> tuple[tuple[int, ...], tuple[Span, ...], tuple[BufferBinding, ...]]:
    """Use one allocator for the IDA form, templates, and the ordinary MCP entry."""
    values = list(normalize_arguments(args, arg_buffers))
    if (len(mapped) + len(arg_buffers) > MAX_BUFFERS
            or sum(len(span.data) for span in mapped) + len(arg_buffers) * PAGE > MAX_IMAGE):
        raise ValueError("缓冲区数量或映射容量超出上限。")
    occupied = sorted((*case.spans, *mapped), key=lambda span: span.start)
    address = 0x30000000
    word_limit = 1 << ARCHITECTURES[case.arch].bits
    allocated = []
    bindings = []
    for index, data in sorted(arg_buffers.items()):
        for span in occupied:
            if address < span.end and span.start < address + PAGE:
                address = (span.end + PAGE - 1) // PAGE * PAGE
        if address + PAGE > word_limit:
            raise ValueError(f"参数 {index} 在客体地址空间中没有可用缓冲区。")
        allocated.append(Span(address, data.ljust(PAGE, b"\0"), "buffer"))
        values[index - 1] = address
        bindings.append(BufferBinding(index, address, len(data)))
        address += PAGE
    return tuple(value for value in values if value is not None), (*mapped, *allocated), tuple(bindings)


@dataclass(frozen=True)
class ParameterTemplate:
    name: str
    arch: str
    abi: str
    args: tuple[int | None, ...]
    buffers: tuple[tuple[int, bytes], ...]

    def check_target(self, case: Case) -> None:
        if (self.arch, self.abi) != (case.arch, case.abi):
            raise ValueError(f"模板要求 {self.arch}/{self.abi}，当前目标为 {case.arch}/{case.abi}。")

    def describe(self) -> dict:
        return {"version": 1, "name": self.name, "arch": self.arch, "abi": self.abi,
                "args": [None if value is None else hex(value) for value in self.args],
                "arg_buffers": [{"index": index, "size": len(data), "data_hex": data.rstrip(b"\0").hex()}
                                for index, data in self.buffers]}


def make_template(name: str, arch: str, abi: str, args: Sequence[int | str | None],
                  buffers: Mapping[int, bytes]) -> ParameterTemplate:
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 80 or not name.strip().isprintable():
        raise ValueError("模板名称须包含 1 到 80 个可打印字符。")
    if not isinstance(arch, str) or not isinstance(abi, str) or abi not in ABIS.get(arch, ()):
        raise ValueError("模板的指令集或调用约定无效。")
    if not isinstance(args, (tuple, list)):
        raise ValueError("模板参数须按序填写。")
    values = normalize_arguments(args, buffers)
    if any(value is not None and value >= 1 << ARCHITECTURES[arch].bits for value in values):
        raise ValueError("模板的整数参数超出客体机器字大小。")
    return ParameterTemplate(name.strip(), arch, abi, values, tuple(sorted(buffers.items())))


def save_template(template: ParameterTemplate) -> str:
    return save_record(_CATEGORY, template.describe(), limit=MAX_TEMPLATE_BYTES, label="Parameter template")


def load_template(template_id: str) -> ParameterTemplate:
    raw = load_record(_CATEGORY, template_id, limit=MAX_TEMPLATE_BYTES, label="Parameter template")
    if (not isinstance(raw, dict) or raw.keys() != {"version", "name", "arch", "abi", "args", "arg_buffers"}
            or type(raw["version"]) is not int or raw["version"] != 1):
        raise ValueError("不支持此参数模板格式。")
    return make_template(raw["name"], raw["arch"], raw["abi"], raw["args"], parse_argument_buffers(raw["arg_buffers"]))


def list_templates(*, arch: str | None = None, abi: str | None = None) -> list[dict]:
    """Summaries avoid returning input bytes when browsing recent templates."""
    summaries = []
    for template_id in recent_record_ids(_CATEGORY, limit=256):
        try:
            template = load_template(template_id)
        except (ValueError, OSError):
            continue
        if (arch is None or arch == template.arch) and (abi is None or abi == template.abi):
            summaries.append({"template_id": template_id, "name": template.name, "arch": template.arch,
                              "abi": template.abi, "argument_count": len(template.args),
                              "buffer_count": len(template.buffers)})
            if len(summaries) == 64:
                break
    return summaries
