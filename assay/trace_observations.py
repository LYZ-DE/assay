"""Bounded observations from one page of aligned, completed trace rows."""


def _location(access):
    if "argument" in access:
        return access["argument"], access["offset"]
    if "stack_offset" in access:
        return "stack", access["stack_offset"]
    return None, int(access["address"], 16)


def _site(row):
    return {key: row[key] for key in ("address", "disassembly")}


def register_delta(row, name):
    delta = row["changes"].get(name)
    if delta:
        return int(delta["before"], 16), int(delta["after"], 16)
    return None


class PageObservations:
    """Keep the earliest observed differences, independent of the comparison's stop criteria."""

    def __init__(self, left, right, first):
        self.items = {}
        self.common = set(left["register_names"]).intersection(right["register_names"])
        if first == 1:
            a, b = (summary.get("initial_registers", {}) for summary in (left, right))
            initial = {name: {"left": a[name], "right": b[name]} for name in sorted(self.common)
                       if name in a and name in b and int(a[name], 16) != int(b[name], 16)}
            if initial:
                self.items["initial_registers"] = initial

    def observe(self, left, right):
        if "register" not in self.items:
            names = self.common.intersection(left["changes"].keys() | right["changes"].keys())
            changes = [name for name in sorted(names) if register_delta(left, name) != register_delta(right, name)]
            if changes:
                self.items["register"] = {
                    "sequence": left["sequence"], "names": changes,
                    **{side: {**_site(row), "changes": {k: row["changes"].get(k) for k in changes}}
                       for side, row in (("left", left), ("right", right))},
                }
        if left.get("memory_omitted") or right.get("memory_omitted"):
            self.items["memory_omitted"] = True
        # Only compare the same recorded operation, location and width. Never
        # use a missing access as proof of a different read or write.
        for a, b in zip(left.get("memory", ()), right.get("memory", ())):
            kind = a["kind"]
            if (kind in self.items or kind != b["kind"] or a["size"] != b["size"]
                    or _location(a) != _location(b) or "value" not in a or "value" not in b):
                continue
            delta = int(a["value"], 16) ^ int(b["value"], 16)
            if delta:
                # Assay's memory observations are little-endian.
                self.items[kind] = {
                    "sequence": left["sequence"],
                    "byte_offsets": [i for i in range(a["size"]) if (delta >> (8 * i)) & 255],
                    "left": {**_site(left), "access": a}, "right": {**_site(right), "access": b},
                }
