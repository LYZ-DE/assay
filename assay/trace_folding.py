"""Collapse consecutive completed instruction paths, retaining original row boundaries."""

from itertools import chain


MAX_PERIOD = 64


def _shape(row):
    return row["address"], row["size"], row.get("disassembly", "")


def _continuous(rows, start, end):
    for i in range(start, end):
        event = rows[i][1]
        if event["status"] != "completed":
            return False
        if i > start:
            previous = rows[i - 1][1]
            if previous["next_pc"] != event["address"] or previous["sequence"] + 1 != event["sequence"]:
                return False
    return True


def fold_batches(batches):
    """Yield (file offset, event) batches. Keep at most two candidate rounds between batches.

    Only consecutive repetitions of the same instruction path count. The last
    round may exit to a different PC. Never project a single round's data onto
    the group. Empty batches let the GUI yield even inside a very long loop.
    """
    pending = []
    group = None
    for batch in chain(batches, (None,)):
        if batch:
            pending.extend(batch)
        shapes = [_shape(row) for _, row in pending]
        output = []
        i = 0
        while i < len(pending) or group:
            remaining = len(pending) - i
            if group:
                width = len(body)
                if remaining < width and batch is not None:
                    break
                if (remaining >= width and group["next_pc"] == group["address"]
                        and group["last_sequence"] + 1 == pending[i][1]["sequence"]
                        and shapes[i:i + width] == body and _continuous(pending, i, i + width)):
                    i += width
                    group["iterations"] += 1
                    group["last_sequence"] = pending[i - 1][1]["sequence"]
                    group["next_pc"] = pending[i - 1][1]["next_pc"]
                    continue
                output.append((group_offset, group))
                group = None
                continue
            if remaining < 2 * MAX_PERIOD and batch is not None:
                break
            # Use the nearest return to this instruction. More complicated paths
            # with an internal visit to the same head remain available as raw rows.
            try:
                width = shapes.index(shapes[i], i + 1, i + MAX_PERIOD + 1) - i
            except ValueError:
                width = 0
            end = i + 2 * width
            if (width and end <= len(pending) and shapes[i:i + width] == shapes[i + width:end]
                    and _continuous(pending, i, end)):
                group_offset, first = pending[i]
                body = shapes[i:i + width]
                last = pending[end - 1][1]
                group = {"status": "repeated", "sequence": first["sequence"], "last_sequence": last["sequence"],
                         "address": first["address"], "next_pc": last["next_pc"],
                         "period": width, "iterations": 2}
                i = end
            else:
                output.append(pending[i])
                i += 1
        pending = pending[i:]
        if output or batch is not None:
            yield output
