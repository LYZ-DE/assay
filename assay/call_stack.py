"""Reconstruct caller-local byte arrays from the final writes before a call."""


def _fragments(stack, start, size):
    """Group adjacent bytes with the same producer, including unknown writes."""
    parts = []
    for offset in range(size):
        value, path = stack.get(start + offset, (None, ()))
        sources = [hex(pc) for pc in path]
        if not parts or parts[-1]["sources"] != sources:
            fragment = {"offset": offset, "size": 0, "sources": sources}
            if value is None:
                fragment["reason"] = "unknown_write" if path else "no_write_seen"
            else:
                fragment["data_hex"] = ""
            parts.append(fragment)
        parts[-1]["size"] += 1
        if value is not None:
            parts[-1]["data_hex"] += f"{value:02x}"
    return parts


def _assemble(row):
    parts = row["stack_fragments"]
    size = sum(p["size"] for p in parts)
    missing = sum(p["size"] for p in parts if "data_hex" not in p and "supplied_hex" not in p)
    if missing:
        row["reason"] = f"栈上有 {missing} / {size} 字节未确认"
        return
    data = "".join(p.get("data_hex") or p["supplied_hex"] for p in parts)
    spec = {"kind": "stack_bytes", "size": size, "data_hex": data, "size_source": "ida_frame"}
    if "length_argument" in row:
        spec.update(size_source="next_argument", length_argument=row["length_argument"])
        row["candidate_buffer"] = spec
        row["reason"] = f"按参数 {row['length_argument']} 推测栈上数组长度，需确认"
    else:
        row["buffer"] = spec
        row.pop("reason", None)


def supply_stack_bytes(row, offset, data_hex):
    """Fill exactly one unknown fragment without changing its recorded evidence."""
    part = next((p for p in row.get("stack_fragments", ()) if p["offset"] == offset), None)
    if row.get("shared_stack") or not part or "data_hex" in part or type(offset) is not int:
        raise ValueError("请选择未确认的独立栈片段。")
    try:
        data = bytes.fromhex(data_hex)
    except (ValueError, TypeError) as error:
        raise ValueError("请填写十六进制字节。") from error
    if len(data) != part["size"]:
        raise ValueError(f"此片段需要 {part['size']} 个字节。")
    part["supplied_hex"] = data.hex()
    _assemble(row)


def recover_stack_buffers(rows, parameters, stack, stack_array=None):
    """RSP offsets here refer to the caller immediately before CALL."""
    pointers = [(i, row) for i, row in enumerate(rows)
                if "source_stack_offset" in row and parameters[i].is_pointer]
    for i, row in pointers:
        start = row["source_stack_offset"]
        if start < 0:
            row["reason"] = "地址在调用前 RSP 下方，无法独立复制"
            continue
        size = stack_array(int(row["sources"][0], 16)) if stack_array else None
        typed = size is not None
        if not typed:
            following = rows[i + 1] if i + 1 < len(rows) else {}
            size = int(following.get("value", "0"), 16)
        if not 1 <= size <= 256:
            row["reason"] = "需核对栈上数组长度（支持 1–256 字节）"
            continue

        row["stack_fragments"] = _fragments(stack, start, size)
        if not typed:
            row["length_argument"] = following["index"]
        _assemble(row)

    # Independent guest copies would lose aliasing, even for identical addresses.
    shared = set()
    for i, row in pointers:
        start = row["source_stack_offset"]
        size = sum(p["size"] for p in row.get("stack_fragments", ()))
        for j, other in pointers:
            if i != j and start <= other["source_stack_offset"] < start + size:
                shared.update((i, j))
    for i in shared:
        rows[i]["shared_stack"] = True
        rows[i].pop("buffer", None)
        rows[i].pop("candidate_buffer", None)
        rows[i]["reason"] = "栈上指针重叠，请手动配置共享内存"
