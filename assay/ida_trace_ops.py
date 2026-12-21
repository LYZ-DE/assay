"""Capture typed operands once per instruction, independently of IDA's display syntax."""

from functools import lru_cache


def trace_decoder(case):
    if case.arch not in ("x86", "x86_64"):
        return None
    try:
        import ida_idp
        import ida_ua
    except ImportError:
        return None
    from .ida_capture import _image_bytes

    spans = [s for s in case.spans if s.kind == "code"]

    @lru_cache(maxsize=4096)
    def decode(address, size):
        ea = int(address, 16)
        span = next((s for s in spans if s.start <= ea and ea + size <= s.end), None)
        if span is None or _image_bytes(ea, size) != span.data[ea - span.start:ea - span.start + size]:
            return None
        insn = ida_ua.insn_t()
        if ida_ua.decode_insn(insn, ea) != size:
            return None
        name = insn.get_canon_mnem().lower()
        if name == "call" and insn.ops[0].type != ida_ua.o_far:
            return "call"
        if name in ("ret", "retn"):
            return "ret"
        if name in ("cmp", "test", "nop", "endbr32", "endbr64") or name.startswith("j"):
            return "pass"
        tokens = [name]
        for op in insn.ops:
            if op.type == ida_ua.o_void:
                break
            width = ida_ua.get_dtype_size(op.dtype)
            if op.type == ida_ua.o_reg:
                reg = ida_idp.get_reg_name(op.reg, width)
                if not reg:
                    return None
                tokens.append(reg.lower())
            elif op.type == ida_ua.o_imm:
                tokens.append(hex(op.value))
            elif op.type in (ida_ua.o_displ, ida_ua.o_phrase, ida_ua.o_mem):
                tokens.append(f"m{width}")
            else:
                return None
        return " ".join(tokens)

    return decode
