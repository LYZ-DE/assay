"""Plan and check what a debugger snapshot reads. No IDA dependency, so it can be tested."""

from .engine import PAGE


DEFAULT_STACK_BELOW = 1
DEFAULT_STACK_ABOVE = 3


class BlankStackError(ValueError):
    """The debugger returned an all-zero page for the stack pointer."""


def check_stack_pages(below: int, above: int) -> None:
    """Validate how many pages a snapshot may read on each side of the stack pointer."""
    if not (0 <= below <= 3 and 0 <= above <= 3):
        raise ValueError("可在栈指针所在页前后各选 0 至 3 页。")


def probe_stack(read, sp: int, *, below: int, above: int, page: int = PAGE) -> tuple[int, bytes]:
    """Read the pages around the stack pointer, stopping where the debugger cannot read.

    The page holding the stack pointer must be readable. Each direction then stops at the
    first page the debugger cannot return, so an uncommitted neighbour does not fail the
    whole capture. The result is the lowest page start and the contiguous bytes above it.
    """
    base = sp - sp % page
    pages = {base: read(base, page)}
    for direction, count in ((-1, below), (1, above)):
        for step in range(1, count + 1):
            start = base + direction * step * page
            try:
                pages[start] = read(start, page)
            except ValueError:
                break
    low = min(pages)
    return low, b"".join(pages[start] for start in range(low, low + len(pages) * page, page))


def stack_page(data: bytes, start: int, sp: int, *, page: int = PAGE) -> bytes:
    """The captured bytes of the page that holds the stack pointer."""
    offset = sp - sp % page - start
    return data[offset:offset + page]
