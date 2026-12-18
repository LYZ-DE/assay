"""Check a loop input against the most recent recorded write to each byte."""

from .trace_source import ReadSource, reads
from .trace_values import location


def memory_offsets(context, output):
    first = context.body[0]["sequence"]
    return sorted({b["sequence"] - first + 1 for b in output.get("bindings", ()) if "sequence" in b})


def memory_source(current, previous, offset):
    """Only an exact, single, whole-value write can be the next arithmetic target."""
    event = current.body[offset - 1]
    info = {"offset": offset, "sequence": event["sequence"], "pc": event["address"]}
    accesses = reads(event)
    if len(accesses) != 1 or event.get("memory_omitted"):
        return dict(info, status="ambiguous_read")
    read = accesses[0]
    info.update(address=read["address"], size=read["size"], location=location(read), value=read.get("value"))
    if previous is None:
        return dict(info, status="group_start")
    start = previous.body[0]["sequence"]
    source = ReadSource(event, first=start)
    for row in previous.body:
        source.observe(row)
    for row in current.body[:offset]:
        source.observe(row)
    parts = source.report(event["sequence"])["fragments"]
    if len(parts) != 1:
        return dict(info, status="split_write", fragments=parts)
    part = parts[0]
    if part["status"] != "match":
        status = "no_write_seen" if part["status"] == "window_limit" else part["status"]
        return dict(info, status=status, fragments=parts)
    writer = part["writer"]
    access = writer["access"]
    if writer["sequence"] >= current.body[0]["sequence"]:
        return dict(info, status="local_write", fragments=parts)
    if access["size"] != read["size"] or int(access["address"], 16) != source.start:
        return dict(info, status="width_mismatch", fragments=parts)
    return dict(info, status="match", writer_offset=writer["sequence"] - start + 1)
