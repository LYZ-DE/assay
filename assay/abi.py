"""Calling-convention argument locations and import transfers, without a backend import.

The angr interpreter has no Unicorn, so the shared argument layout lives here instead of in
the engine module. The instructions that transfer through an import slot are decoded here as
well, so a capture and the stub binder read the same bytes the same way.
"""

MAX_CALL_ARGS = 32
ABIS = {"x86": {"cdecl"}, "x86_64": {"win64", "sysv64"}, "arm64": {"aapcs64", "winarm64"}}
_BITS = {"x86": 32, "x86_64": 64, "arm64": 64}
_ARM64_ARG_REGS = tuple(f"x{index}" for index in range(8))
_ARG_REGISTERS = {
    "cdecl": (),
    "win64": ("rcx", "rdx", "r8", "r9"),
    "sysv64": ("rdi", "rsi", "rdx", "rcx", "r8", "r9"),
    "aapcs64": _ARM64_ARG_REGS,
    "winarm64": _ARM64_ARG_REGS,
}


def argument_locations(arch: str, abi: str, count: int) -> tuple[str | int, ...]:
    """Locate scalar word arguments by register or byte offset from the entry SP."""
    if abi not in ABIS.get(arch, ()):
        raise ValueError(f"Unsupported architecture or ABI: {arch}/{abi}")
    if type(count) is not int or not 0 <= count <= MAX_CALL_ARGS:
        raise ValueError(f"Use 0–{MAX_CALL_ARGS} integer arguments")

    registers = _ARG_REGISTERS[abi][:count]
    width = _BITS[arch] // 8
    stack_start = 0 if arch == "arm64" else width
    if abi == "win64":
        stack_start += 32  # The four register home slots follow the return address.
    return registers + tuple(stack_start + width * index for index in range(count - len(registers)))


def validate_argument_registers(arch, abi, count, registers):
    """Both backends must reject overrides of explicitly prepared ABI arguments."""
    locations = argument_locations(arch, abi, count)
    if not count:
        return
    fixed = {location for location in locations if isinstance(location, str)}
    fixed.add({"x86": "esp", "x86_64": "rsp", "arm64": "sp"}[arch])
    if arch == "arm64":
        fixed.add("x30")
    conflicts = sorted(fixed.intersection(name.lower() for name in registers))
    if conflicts:
        raise ValueError(f"Initial register overrides conflict with the call frame: {', '.join(conflicts)}")


def _word(data: bytes, index: int) -> int:
    return int.from_bytes(data[index:index + 4], "little")


def _adrp(word: int, pc: int) -> int | None:
    """The page address an ADRP instruction computes."""
    if word & 0x9F000000 != 0x90000000:
        return None
    immediate = ((word >> 5) & 0x7FFFF) << 2 | (word >> 29) & 3
    return (pc & ~0xFFF) + ((immediate - (1 << 21) if immediate & (1 << 20) else immediate) << 12)


def pointer_slot(data: bytes, start: int, index: int, arch: str) -> tuple[int, int, int | None] | None:
    """The pointer slot an indirect transfer at index reads, its length and its register.

    x86-64 addresses the slot relative to the end of the instruction and 32-bit x86 addresses
    it directly. ARM64 computes it with an ADRP and a following 64-bit load, which leaves the
    pointer in a register the caller matches against a later branch.
    """
    if arch == "arm64":
        if index + 8 > len(data):
            return None
        page = _adrp(_word(data, index), start + index)
        load = _word(data, index + 4)
        if page is None or load & 0xFFC00000 != 0xF9400000 or (load >> 5) & 0x1F != _word(data, index) & 0x1F:
            return None
        return page + ((load >> 10) & 0xFFF) * 8, 8, load & 0x1F
    if index + 6 > len(data) or data[index] != 0xFF or data[index + 1] not in (0x25, 0x15):
        return None
    displacement = int.from_bytes(data[index + 2:index + 6], "little", signed=arch != "x86")
    return (displacement if arch == "x86" else start + index + 6 + displacement), 6, None


def call_target(data: bytes, start: int, index: int, arch: str) -> int | None:
    """The address a direct call at index transfers to, if the instruction is one."""
    if arch == "arm64":
        if index + 4 > len(data):
            return None
        word = _word(data, index)
        if word >> 26 != 0x25:  # BL
            return None
        offset = word & 0x3FFFFFF
        return start + index + (offset - (1 << 26) if offset & (1 << 25) else offset) * 4
    if index + 5 > len(data) or data[index] != 0xE8:
        return None
    return start + index + 5 + int.from_bytes(data[index + 1:index + 5], "little", signed=True)


def arm64_branch(data: bytes, index: int) -> tuple[int, bool] | None:
    """The register an ARM64 BR or BLR at index branches through, and whether it links."""
    if index < 0 or index + 4 > len(data):
        return None
    word = _word(data, index)
    if word & 0xFFFFFC1F == 0xD61F0000:  # BR
        return (word >> 5) & 0x1F, False
    if word & 0xFFFFFC1F == 0xD63F0000:  # BLR
        return (word >> 5) & 0x1F, True
    return None
