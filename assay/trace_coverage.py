"""Summarize completed instructions without treating ctree anchors as source statements."""

from collections import Counter

from .trace_stack import stack_location


def unique_lines(mapped):
    """Ignore anchors reused on different lines, e.g. an if and its synthetic else."""
    mapped = list(mapped)
    uses = Counter(address for _, addresses in mapped for address in addresses)
    return {row: {address for address in addresses if uses[address] == 1} for row, addresses in mapped}


def _sample(event):
    parts = [f"#{event['sequence']}"]
    for access in event.get("memory", ()):
        if "value" in access and ("argument" in access or "stack_offset" in access):
            operation = "读" if access["kind"] == "read" else "写"
            location = (f"arg{access['argument']}+{access['offset']:#x}" if "argument" in access
                        else stack_location(access["stack_offset"]))
            parts.append(f"{operation} {location}={access['value']}")
            break
    for name, delta in event["changes"].items():
        if name not in ("eflags", "rflags", "nzcv"):
            parts.append(f"{name.upper()}={delta['after']}")
            break
    return "  ".join(parts)


class TraceCoverage:
    """One counter per visited address, plus a single explicitly selected sample."""

    def __init__(self):
        self.counts = Counter()
        self.selected = None
        self.divergence = None
        self.comparison = {}
        self.revision = 0

    def append(self, rows):
        self.counts.update(int(row["address"], 16) for row in rows if row["status"] == "completed")
        self.focus()

    def focus(self, sample=None, divergence=None, observations=None):
        self.selected = None
        self.comparison.clear()
        if sample and sample["status"] == "completed":
            self.selected = int(sample["address"], 16), _sample(sample)
        for kind, title in (("read", "读"), ("write", "写"), ("register", "")):
            site = (observations or {}).get(kind)
            if not site or site["left"]["address"] != site["right"]["address"]:
                continue
            address = int(site["right"]["address"], 16)
            if kind == "register":
                name = site["names"][0]
                changes = [site[side]["changes"][name] for side in ("left", "right")]
                if not all(changes) or changes[0]["after"] == changes[1]["after"]:
                    continue
                title = name.upper()
                values = [change["after"] for change in changes]
            else:
                values = [site[side]["access"]["value"] for side in ("left", "right")]
            self.comparison.setdefault(address, f"{title} #{site['sequence']} {values[0]}/{values[1]}")
        self.divergence = divergence
        self.revision += 1

    def label(self, addresses):
        hits = {self.counts[ea] for ea in addresses}
        if not hits or not max(hits):
            return ""
        # Multiple anchors may all execute once per iteration. Adding them would overcount.
        label = f"×{max(hits):,}" if len(hits) == 1 else f"×{min(hits):,}–{max(hits):,}"
        if self.divergence and self.divergence[0] in addresses:
            label += f"  分歧 #{self.divergence[1]}"
        if self.selected and self.selected[0] in addresses:
            label += f"  {self.selected[1]}"
        for address, detail in self.comparison.items():
            if address in addresses:
                label += f"  {detail}"
                break
        return label
