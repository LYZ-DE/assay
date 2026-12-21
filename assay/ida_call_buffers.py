"""Resolve x64 address arguments against read-only data in the current IDB."""

import ida_bytes
import ida_segment

from .engine import PAGE
from .ida_capture import _image_bytes


def _literal(address, following):
    seg = ida_segment.getseg(address)
    if not seg or not seg.perm & ida_segment.SEGPERM_READ:
        raise ValueError("地址不在可读数据段")
    if seg.perm & (ida_segment.SEGPERM_WRITE | ida_segment.SEGPERM_EXEC):
        raise ValueError("可写或可执行段，需确认运行时内容")
    if ida_bytes.get_item_head(address) != address:
        raise ValueError("地址在数据项内部，请核对边界")

    flags = ida_bytes.get_flags(address)
    size = ida_bytes.get_item_size(address)
    inferred = False
    if ida_bytes.is_strlit(flags):
        kind = "string"
    elif ida_bytes.is_byte(flags) and size > 1:
        kind = "byte_array"
    elif ida_bytes.is_unknown(flags) or ida_bytes.is_byte(flags):
        # An adjacent integer could equally be a flag, capacity or element count.
        size = int(following.get("value", "0"), 16)
        if not 1 <= size <= 256:
            raise ValueError("未定义数组边界，请核对长度")
        kind, inferred = "bytes", True
    else:
        raise ValueError("仅支持字符串或字节数组")

    if not 1 <= size <= PAGE or address + size > seg.end_ea:
        raise ValueError("数据超出单页缓冲区或段边界")
    if inferred:
        for ea in range(address + 1, address + size):
            flags = ida_bytes.get_flags(ea)
            if not ida_bytes.is_unknown(flags) or ida_bytes.has_any_name(flags) or ida_bytes.has_xref(flags):
                raise ValueError("推测范围内有其他数据项或引用")
    data = _image_bytes(address, size)
    if data is None:
        raise ValueError("数据未完整载入 IDB")
    spec = {"kind": kind, "size": size, "data_hex": data.hex(),
            "size_source": "next_argument" if inferred else "ida_item"}
    if inferred:
        spec["length_argument"] = following["index"]
    return spec


def resolve_buffers(rows, parameters):
    """Only IDA-delimited objects are eligible for automatic replay."""
    ranges = []
    for i, (row, param) in enumerate(zip(rows, parameters)):
        if not param.is_pointer or "source_address" not in row:
            continue
        start = int(row["source_address"], 16)
        following = rows[i + 1] if i + 1 < len(rows) else {}
        try:
            spec = _literal(start, following)
        except ValueError as error:
            row["reason"] = str(error)
            continue
        ranges.append((start, start + spec["size"], row))
        if spec["size_source"] == "next_argument":
            row["candidate_buffer"] = spec
            row["reason"] = f"长度按参数 {following['index']} 推测，需确认"
        else:
            row["buffer"] = spec
            row.pop("reason", None)

    for start, end, row in ranges:
        if any(other is not row and lo < end and start < hi for lo, hi, other in ranges):
            row.pop("candidate_buffer", None)
            row.pop("buffer", None)
            row["reason"] = "指针指向重叠区域，请手动配置共享内存"
