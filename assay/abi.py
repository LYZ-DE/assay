"""Calling-convention argument locations, free of any emulation backend import.

The angr interpreter has no Unicorn, so the shared argument layout lives here instead of in
the engine module.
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
