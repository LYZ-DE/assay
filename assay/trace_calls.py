"""Dynamic near-call boundaries in one contiguous x86 trace window."""


class CallFrames:
    def __init__(self, rows):
        self.frames = {}
        self.boundaries = set()
        self.gaps = set()
        self.calls = {}
        stack = []
        for i, row in enumerate(rows):
            if i and (row["sequence"] != rows[i-1]["sequence"] + 1
                      or rows[i-1]["status"] != "completed"
                      or rows[i-1].get("next_pc") != row["address"]):
                self.gaps.add(rows[i-1]["sequence"])
                stack.clear()
            seq = row["sequence"]
            if stack:
                self.frames[seq] = stack[-1]
            op = row.get("operation")
            if op not in ("call", "ret") or row["status"] != "completed":
                continue
            if i + 1 >= len(rows):
                continue
            after = rows[i+1]
            if after["sequence"] != seq + 1 or after["address"] != row.get("next_pc"):
                stack.clear()
                continue
            if op == "call":
                self.calls[seq] = dict(sequence=seq, pc=row["address"], entry_pc=after["address"],
                                       parent_call=self.frames.get(seq),
                                       resume_pc=hex(int(row["address"], 16) + row["size"]))
                stack.append(seq)
                self.boundaries.add(seq)
            elif stack:
                call = self.calls[stack[-1]]
                if int(after["address"], 16) != int(call["resume_pc"], 16):
                    self.gaps.add(seq)
                    stack.clear()
                    continue
                stack.pop()
                self.boundaries.add(seq)
                call.update(return_sequence=seq, return_pc=row["address"])

    def describe(self, nodes, operands):
        """Only expose frames involved in the slice and their ancestors."""
        used = set()
        transfers = []
        for i, node in enumerate(nodes):
            seq = node.get("sequence")
            frame = self.frames.get(seq)
            if frame is not None:
                node["call_sequence"] = frame
                while frame is not None and frame not in used:
                    used.add(frame)
                    frame = self.calls[frame]["parent_call"]
            parent = node["parent"]
            if parent is None or node["status"] not in ("computed", "zero", "initial_register", "reference"):
                continue
            consumer = nodes[parent]
            if node.get("call_sequence") == consumer.get("call_sequence"):
                continue
            if any((seq or 0) <= gap < consumer["sequence"] for gap in self.gaps):
                continue
            edge = {"from": i, "to": parent}
            if "writer_offset" in node:
                edge.update(kind="memory", read_offset=node["read_offset"], writer_offset=node["writer_offset"],
                            read_size=node["read_size"])
            elif i in operands:
                register, value = operands[i]
                edge.update(kind="register", register=register, value=hex(value))
            else:
                continue
            transfers.append(edge)
        return {"calls": [self.calls[k] for k in sorted(used)], "transfers": transfers}
