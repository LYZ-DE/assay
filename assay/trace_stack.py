"""Stack locations use signed byte offsets from SP at the start of emulation."""

import re


def stack_location(offset):
    return f"stack{offset:+#x}"


def stack_query(text):
    """Parse stack-0x14/4 or stack+8. A bare offset selects one byte."""
    match = re.fullmatch(r"stack([+-](?:0x[0-9a-f]{1,16}|[0-9]{1,20}))(?:/([1-9][0-9]{0,9}))?", text)
    if not match:
        return None
    offset, size = match.groups()
    return int(offset, 16 if "x" in offset else 10), int(size or 1)


def touches_stack(row, offset=None, size=1):
    for access in row.get("memory", ()):
        start = access.get("stack_offset")
        if start is not None and (offset is None or (start < offset + size and offset < start + access["size"])):
            return True
    return False
