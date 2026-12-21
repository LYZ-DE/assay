"""Recover constants, image and stack addresses from a straight-line x64 call setup.

Instructions are supplied at known boundaries, nearest to the call first.
Only a contiguous suffix of understood instructions can contribute evidence.
"""

from dataclasses import dataclass

from .abi import argument_locations
from .call_stack import recover_stack_buffers


_REGISTERS = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
              "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")


@dataclass(frozen=True)
class _ImageAddress:
    ea: int


@dataclass(frozen=True)
class _StackAddress:
    offset: int


@dataclass(frozen=True)
class _Write:
    destination: str | int  # register or byte offset from the caller's RSP
    width: int
    source: int | str | _ImageAddress | _StackAddress | None


def _rsp_offset(data, rex):
    # [rsp], [rsp + disp8] or [rsp + disp32], with no index or extended base.
    mode, rm = divmod(data[1], 64)
    if mode == 3 or rm & 7 != 4 or rex & 3:
        return None
    if len(data) != 3 + (0, 1, 4)[mode] or data[2] != 0x24:
        return None
    return int.from_bytes(data[3:], "little", signed=True)


def decode_write(pc: int, raw: bytes) -> _Write | None:
    if not raw:
        return None
    word = raw[0] == 0x66
    data = raw[1:] if word else raw
    rex = data[0] if data and 0x40 <= data[0] <= 0x4f else 0
    if rex:
        data = data[1:]
    if len(data) < 2:
        return None
    opcode, modrm = data[:2]
    if word and (opcode not in (0x89, 0xc7) or modrm >= 0xc0 or rex & 8):
        return None
    width = 2 if word else 8 if rex & 8 else 4
    base = (rex & 1) << 3
    reg = _REGISTERS[((modrm >> 3) & 7) + ((rex & 4) << 1)]
    rm = _REGISTERS[(modrm & 7) + base]

    if 0xb8 <= opcode <= 0xbf and len(data) == 1 + width:
        return _Write(_REGISTERS[opcode - 0xb8 + base], width, int.from_bytes(data[1:], "little"))
    if modrm >= 0xc0 and len(data) == 2:
        if opcode in (0x31, 0x33) and reg == rm:
            return _Write(reg, width, 0)
        if opcode in (0x89, 0x8b):
            return _Write(rm, width, reg) if opcode == 0x89 else _Write(reg, width, rm)
    if opcode == 0x8d and modrm & 0xc7 == 5 and len(data) == 6:
        address = (pc + len(raw) + int.from_bytes(data[2:], "little", signed=True)) % (1 << 64)
        return _Write(reg, width, _ImageAddress(address) if width == 8 else None)
    if opcode == 0x8d:
        offset = _rsp_offset(data, rex)
        if offset is not None:
            return _Write(reg, width, _StackAddress(offset) if width == 8 else None)
        return None
    if opcode not in (0xc6, 0xc7, 0x88, 0x89):
        return None
    if opcode in (0xc6, 0x88):
        if modrm >= 0xc0:
            return None
        width = 1
    if opcode in (0xc6, 0xc7):
        imm_size = min(width, 4)
        if modrm & 0x38 or rex & 4 or len(data) < 2 + imm_size:
            return None
        source = int.from_bytes(data[-imm_size:], "little", signed=width == 8)
        data = data[:-imm_size]
        if modrm >= 0xc0 and len(data) == 2:
            return _Write(rm, width, source)
    else:
        # Without REX, byte registers 4..7 denote AH..BH, not SPL..DIL.
        source = None if width == 1 and not rex and modrm & 0x20 else reg
    offset = _rsp_offset(data, rex)
    return _Write(offset, width, source) if offset is not None else None


def recover_arguments(abi, parameters, call_site, preceding, *, stack_array=None):
    """Recover inputs from one contiguous instruction listing."""
    writes = []
    end = call_site
    for pc, raw in preceding:
        if pc + len(raw) != end:
            break
        end = pc
        if raw == b"\x90":
            continue
        write = decode_write(pc, raw)
        if write is None or write.destination == "rsp":
            break
        writes.append((pc, write))
    known, stack = evaluate_writes(writes)
    rows = argument_rows(abi, parameters, known)
    recover_stack_buffers(rows, parameters, stack, stack_array)
    return rows


def evaluate_writes(writes):
    """Evaluate one path's writes, supplied nearest to the CALL first."""
    known, stack = {}, {}
    for pc, write in reversed(writes):
        source = write.source
        value, path = known.get(source, (None, (), 0))[:2] if isinstance(source, str) else (source, ())
        dest = write.destination
        if isinstance(dest, int):
            for i in range(write.width):
                byte = (value >> (i * 8)) & 0xff if isinstance(value, int) else None
                stack[dest + i] = (byte, (*path, pc))
            for slot, (_, _, length) in list(known.items()):
                if isinstance(slot, int) and slot < dest + write.width and dest < slot + length:
                    del known[slot]
        if value is None or (not isinstance(value, int) and write.width != 8):
            known.pop(dest, None)
        else:
            # All supported 32-bit register writes also clear the high half.
            if isinstance(value, int):
                value &= (1 << (8 * write.width)) - 1
            known[dest] = (value, (*path, pc), 8 if isinstance(dest, str) else write.width)
    return known, stack


def call_options(rows, *, include_candidates=False):
    """Build assay_open options, allowing inferred lengths only for explicit previews."""
    buffers = []
    args = []
    for row in rows:
        spec = row.get("buffer")
        if spec is None and include_candidates:
            spec = row.get("candidate_buffer")
        if spec is not None:
            args.append(None)
            buffers.append({"index": row["index"], "size": spec["size"], "data_hex": spec["data_hex"]})
        elif "value" in row:
            args.append(row["value"])
        else:
            raise ValueError(f"参数 {row['index']} 尚未确认。")
    return {"args": args, "arg_buffers": buffers}


def argument_rows(abi, parameters, known):
    """Return one row per formal argument. A missing value never implies zero."""
    rows = []
    for index, (parameter, loc) in enumerate(zip(parameters, argument_locations("x86_64", abi, len(parameters))), 1):
        row = {"index": index, "name": parameter.name, "bits": parameter.bits}
        if isinstance(loc, str):
            row["register"] = loc
            key = loc
        else:
            row["stack_offset"] = loc
            key = loc - 8  # CALL pushes a return address before the callee sees RSP.
        rows.append(row)
        if key not in known:
            row["reason"] = "未确认指针来源" if parameter.is_pointer else "未确认常量"
            continue
        value, path, width = known[key]
        if isinstance(value, _StackAddress):
            row.update(sources=[hex(pc) for pc in path], source_stack_offset=value.offset)
            row["reason"] = "需核对栈上数据" if parameter.is_pointer else "检测到栈地址，请核对参数类型"
        elif isinstance(value, _ImageAddress):
            row.update(sources=[hex(pc) for pc in path], source_address=hex(value.ea))
            row["reason"] = "需核对静态数据" if parameter.is_pointer else "检测到地址，请核对参数类型"
        elif parameter.is_pointer:
            row["reason"] = "指针需核对地址和缓冲区"
        else:
            if width * 8 < parameter.bits:
                row["reason"] = "栈写入宽度不足"
                continue
            value &= (1 << parameter.bits) - 1
            if parameter.signed and value & (1 << (parameter.bits - 1)):
                value -= 1 << parameter.bits
            row.update(value=hex(value % (1 << 64)), sources=[hex(pc) for pc in path])
    return rows
