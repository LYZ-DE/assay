"""Decode the two sides of a conditional branch in captured code.

Only the encodings that matter for flipping a decision are covered: x86 conditional jumps
and loops, and the AArch64 conditional branches. Anything else returns None so the caller
can ask for the other side explicitly instead of guessing.
"""

from .case import Case


def _read(case: Case, address: int, size: int) -> bytes | None:
    for span in case.spans:
        if span.kind == "code" and span.start <= address and address + size <= span.end:
            return span.data[address - span.start:address - span.start + size]
    return None


def _x86(data: bytes, start: int) -> tuple[int, int] | None:
    opcode = data[0]
    if 0x70 <= opcode <= 0x7F or opcode in (0xE0, 0xE1, 0xE2, 0xE3):
        return 2, start + 2 + int.from_bytes(data[1:2], "little", signed=True)
    if opcode == 0x0F and 0x80 <= data[1] <= 0x8F:
        return 6, start + 6 + int.from_bytes(data[2:6], "little", signed=True)
    return None


def _arm64(word: int, start: int) -> int | None:
    if (word & 0xFF000010) == 0x54000000:  # B.cond
        offset = (word >> 5) & 0x7FFFF
        return start + (offset - 0x80000 if offset & 0x40000 else offset) * 4
    if (word & 0x7E000000) in (0x34000000, 0x36000000):  # CBZ/CBNZ and TBZ/TBNZ
        if (word & 0x7E000000) == 0x34000000:
            offset = (word >> 5) & 0x7FFFF
            return start + (offset - 0x80000 if offset & 0x40000 else offset) * 4
        offset = (word >> 5) & 0x3FFF
        return start + (offset - 0x4000 if offset & 0x2000 else offset) * 4
    return None


def branch_sides(case: Case, address: int) -> dict | None:
    """Return both sides of the conditional branch at address, or None when undecodable."""
    if case.arch in ("x86", "x86_64"):
        data = _read(case, address, 6)
        decoded = _x86(data, address) if data else None
        if decoded is None:
            return None
        size, target = decoded
        return {"address": hex(address), "size": size, "fallthrough": hex(address + size),
                "target": hex(target)}
    if case.arch == "arm64":
        data = _read(case, address, 4)
        if data is None or len(data) != 4:
            return None
        target = _arm64(int.from_bytes(data, "little"), address)
        if target is None:
            return None
        return {"address": hex(address), "size": 4, "fallthrough": hex(address + 4), "target": hex(target)}
    return None


def other_side(sides: dict, taken: int) -> int | None:
    """Return the side the baseline run did not take."""
    fallthrough, target = int(sides["fallthrough"], 16), int(sides["target"], 16)
    if taken == fallthrough:
        return target
    if taken == target:
        return fallthrough
    return None


def observed_branches(case: Case, rows) -> list[tuple[int, int, int]]:
    """Return the conditional branches a recorded trace executed, with both sides."""
    found, seen = [], set()
    for row in rows:
        address = int(row["address"], 16)
        if address in seen:
            continue
        sides = branch_sides(case, address)
        if sides is None:
            continue
        taken = int(row["next_pc"], 16)
        other = other_side(sides, taken)
        if other is None:
            continue
        seen.add(address)
        found.append((address, taken, other))
    return found
