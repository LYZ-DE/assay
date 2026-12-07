"""A small deterministic Linux syscall model for emulated code that leaves the image.

Only the calls that decide whether an analysis can continue are modeled: reading standard
input, writing output, opening the random device, mapping memory, the heap break, random
bytes and the clock. Randomness comes from a seeded generator so a replay stays reproducible.
An unmodeled number stops the run instead of being guessed.
"""

import random


MAX_SYSCALL_BYTES = 4096
DEFAULT_SEED = 0x5EED
_RANDOM_PATHS = ("/dev/urandom", "/dev/random")


class SyscallError(Exception):
    """A modeled syscall could not run against the mapped guest memory."""


class SyscallState:
    """Deterministic randomness, open descriptors and captured output."""

    def __init__(self, *, seed: int = DEFAULT_SEED, stdin: bytes = b""):
        self.random = random.Random(seed)
        self.stdin = bytes(stdin)
        self.stdin_offset = 0
        self.brk = 0x10000000
        self.random_fds: set[int] = set()
        self.next_fd = 3
        self.output: list[str] = []

    def random_bytes(self, count: int) -> bytes:
        return bytes(self.random.getrandbits(8) for _ in range(min(count, MAX_SYSCALL_BYTES)))

    def open(self, path: str) -> int:
        if path not in _RANDOM_PATHS:
            return -2  # ENOENT
        descriptor = self.next_fd
        self.next_fd += 1
        self.random_fds.add(descriptor)
        return descriptor

    def read(self, descriptor: int, count: int) -> bytes:
        if descriptor == 0:
            chunk = self.stdin[self.stdin_offset:self.stdin_offset + count]
            self.stdin_offset += len(chunk)
            return chunk
        if descriptor in self.random_fds:
            return self.random_bytes(count)
        return b""

    def close(self, descriptor: int) -> None:
        self.random_fds.discard(descriptor)

    def write_output(self, text: str) -> None:
        if len(self.output) < 256:
            self.output.append(text)


class SyscallContext:
    """The guest state a syscall may read and write."""

    def __init__(self, number: int, args: tuple[int, ...], read, write, state: SyscallState,
                 allocate=None):
        self.number = number
        self.args = args
        self.state = state
        self._read = read
        self._write = write
        self._allocate = allocate

    def arg(self, index: int) -> int:
        return self.args[index] if index < len(self.args) else 0

    def read(self, address: int, size: int) -> bytes:
        return self._read(address, size)

    def write(self, address: int, data: bytes) -> None:
        self._write(address, data)

    def string(self, address: int) -> str:
        if not address:
            return ""
        data = bytearray()
        while len(data) < MAX_SYSCALL_BYTES:
            chunk = self._read(address + len(data), min(64, MAX_SYSCALL_BYTES - len(data)))
            end = chunk.find(b"\0")
            if end >= 0:
                return (data + chunk[:end]).decode("utf-8", "replace")
            data += chunk
            if len(chunk) < 64:
                break
        return data.decode("utf-8", "replace")

    def allocate(self, address: int, size: int) -> int:
        if self._allocate is None:
            raise SyscallError("当前会话不支持映射内存。")
        return self._allocate(address, size)


def _read(context: SyscallContext) -> int:
    descriptor, buffer, count = context.arg(0), context.arg(1), context.arg(2)
    if not buffer or not count:
        return 0
    chunk = context.state.read(descriptor, min(count, MAX_SYSCALL_BYTES))
    if chunk:
        context.write(buffer, chunk)
    return len(chunk)


def _write(context: SyscallContext) -> int:
    buffer, count = context.arg(1), context.arg(2)
    if not buffer or not count:
        return 0
    data = context.read(buffer, min(count, MAX_SYSCALL_BYTES))
    context.state.write_output(data.decode("utf-8", "replace"))
    return len(data)


def _close(context: SyscallContext) -> int:
    context.state.close(context.arg(0))
    return 0


def _openat(context: SyscallContext) -> int:
    return context.state.open(context.string(context.arg(1)))


def _open(context: SyscallContext) -> int:
    return context.state.open(context.string(context.arg(0)))


def _mmap(context: SyscallContext) -> int:
    length = max(context.arg(1), 1)
    return context.allocate(context.arg(0), length)


def _munmap(context: SyscallContext) -> int:
    return 0


def _brk(context: SyscallContext) -> int:
    address = context.arg(0)
    if address:
        context.state.brk = address
    return context.state.brk


def _getrandom(context: SyscallContext) -> int:
    buffer, length = context.arg(0), context.arg(1)
    if not buffer or not length:
        return 0
    data = context.state.random_bytes(length)
    context.write(buffer, data)
    return len(data)


def _clock_gettime(context: SyscallContext) -> int:
    timespec = context.arg(1)
    if timespec:
        context.write(timespec, bytes(16))
    return 0


LINUX_X64 = {
    0: _read, 1: _write, 2: _open, 3: _close, 9: _mmap, 11: _munmap, 12: _brk,
    228: _clock_gettime, 257: _openat, 318: _getrandom,
}
LINUX_X86 = {3: _read, 4: _write, 5: _open, 6: _close, 90: _mmap, 91: _munmap, 45: _brk,
             265: _clock_gettime, 355: _getrandom}
MODELS = {"linux_x64": LINUX_X64, "linux_x86": LINUX_X86}


def apply_syscall(model: str, context: SyscallContext) -> int | None:
    """Return the syscall result, or None when the number is not modeled."""
    handler = MODELS[model].get(context.number)
    return None if handler is None else handler(context)


def parse_syscalls(value) -> dict | None:
    """Validate the syscall option of a run configuration or a tool call."""
    if value is None:
        return None
    if not isinstance(value, dict) or value.keys() - {"model", "seed", "stdin"}:
        raise ValueError("系统调用选项只支持 model、seed 和 stdin。")
    model = value.get("model", "linux_x64")
    if model not in MODELS:
        raise ValueError(f"系统调用模型支持 {', '.join(sorted(MODELS))}。")
    seed = value.get("seed", DEFAULT_SEED)
    if type(seed) is not int or not 0 <= seed < 1 << 64:
        raise ValueError("seed 须为无符号 64 位整数。")
    stdin = value.get("stdin", "")
    if not isinstance(stdin, str) or len(stdin) > 2 * MAX_SYSCALL_BYTES:
        raise ValueError("stdin 须为十六进制字符串。")
    try:
        bytes.fromhex(stdin)
    except ValueError:
        raise ValueError("stdin 须为十六进制字符串。") from None
    return {"model": model, "seed": seed, "stdin": stdin}
