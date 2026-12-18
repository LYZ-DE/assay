"""Follow one loop-carried integer input through recorded iterations."""

from .trace_loops import LoopPage, PAGE_ROUNDS, load_window
from .trace_memory_chain import memory_offsets, memory_source
from .trace_values import last_exact_writer


def chain_window(sequence, period, iterations, end_round=None, limit=PAGE_ROUNDS):
    end = iterations if end_round is None else end_round
    if type(end) is not int or type(iterations) is not int or not 1 <= end <= iterations:
        raise ValueError("end_round must be a round in this group")
    if type(limit) is not int or not 1 <= limit <= PAGE_ROUNDS:
        raise ValueError("Choose a chain limit of 1 to 32")
    count = min(end, limit)
    return LoopPage(sequence, period, iterations, end - count + 1, count)


def chain_sources(contexts, number, output):
    regs = [b["name"] for b in output.get("bindings", ()) if "sequence" not in b]
    current = contexts[number]
    memory = [memory_source(current, contexts.get(number - 1), i) for i in memory_offsets(current, output)]
    # Keep ordinary, non-recurring buffer reads available for explicit inspection.
    options = regs + [m["offset"] for m in memory if m["status"] == "match"]
    if not options:
        options = [m["offset"] for m in memory]
    return regs, memory, options[0] if len(options) == 1 else None


def _input(output, context, register, memory_offset):
    if memory_offset is None:
        return next((b for b in output["bindings"] if b["name"] == register), None)
    sequence = context.body[memory_offset - 1]["sequence"]
    return next((b for b in output["bindings"] if b.get("sequence") == sequence), None)


def describe_chain(window, initial, arch, target_offset=None, register=None, memory_offset=None):
    if memory_offset is not None:
        if register is not None:
            raise ValueError("Choose register or memory_offset, not both")
        if type(memory_offset) is not int or not 1 <= memory_offset <= window.period:
            raise ValueError("memory_offset must identify a read instruction in the loop body")
    if register is not None:
        register = register.strip().lower()
    if target_offset is None:
        target_offset = window.describe(initial, arch)["target_offset"]
        contexts = window.rounds
    else:
        contexts = window.contexts(initial)
    if type(target_offset) is not int or not 1 <= target_offset <= window.period:
        raise ValueError("target_offset must identify an instruction in the loop body")
    rows = []
    report = {"end_round": window.last, "target_offset": target_offset, "register": register,
              "memory_offset": memory_offset, "candidates": [], "memory_candidates": [],
              "rows": rows, "continuation": None}

    def finish(status, reason):
        return dict(report, status=status, reason=reason)

    offset = target_offset
    out, formula = contexts[window.last].value(arch, offset)
    for number in range(window.last, window.first - 1, -1):
        current = contexts[number]
        event = current.body[offset - 1]
        row = dict(out, round=number, offset=offset, pc=event["address"],
                   instruction=event.get("disassembly") or event.get("operation", ""))
        rows.append(row)
        if not formula:
            return finish("partial", out["reason"])
        row["formula"] = formula
        if number == window.last:
            regs, memory, default = chain_sources(contexts, number, out)
            report.update(candidates=regs, memory_candidates=memory)
            if register is None and memory_offset is None:
                if isinstance(default, str):
                    register = report["register"] = default
                elif isinstance(default, int):
                    memory_offset = report["memory_offset"] = default
                elif regs or memory:
                    return finish("choose_input" if memory else "choose_register", "multiple_inputs")
                else:
                    return finish("observed", "independent_write")
        binding = _input(out, current, register, memory_offset)
        if binding is None:
            return finish("unavailable", "not_an_input")
        previous = contexts.get(number - 1)
        if memory_offset is not None:
            read = memory_source(current, previous, memory_offset)
            row["read"] = read
            if read.get("value") is not None:
                row["entry"] = read["value"]
            if read["status"] not in ("match", "group_start"):
                report.update(blocked_round=number, blocked_sequence=read["sequence"])
                return finish("partial", read["status"])
            if binding["offset"] or binding["bits"] != read["size"] * 8:
                return finish("partial", "split_write")
        else:
            row["entry"] = binding["value"]
        if number == 1:
            return finish("observed", "group_start")

        if memory_offset is not None:
            offset = read["writer_offset"]
        else:
            offset, reason = last_exact_writer(previous.body, arch, register)
            if reason:
                report["blocked_round"] = number - 1
                return finish("partial", reason)
        writer = previous.body[offset - 1]
        result, checked = previous.value(arch, offset)
        if not checked or result["value"] != binding["value"] or checked["bits"] != binding["bits"]:
            report.update(blocked_round=number - 1, blocked_sequence=writer["sequence"])
            return finish("partial", result.get("reason", "mismatch"))
        row["writer"] = {"round": number - 1, "sequence": writer["sequence"], "offset": offset,
                         "pc": writer["address"], "value": result["value"]}
        if not _input(result, previous, register, memory_offset):
            row["writer"].update(formula=checked, bindings=result["bindings"])
            return finish("observed", "independent_write")
        out, formula = result, checked
        if number == window.first:
            selector = {"memory_offset": memory_offset} if memory_offset is not None else {"register": register}
            report["continuation"] = dict(end_round=number - 1, target_offset=offset, **selector)
            return finish("more", "page_limit")


def trace_chain(trace_id, sequence, period, iterations, *, end_round=None, target_offset=None,
                register=None, memory_offset=None, limit=PAGE_ROUNDS):
    window = chain_window(sequence, period, iterations, end_round, limit)
    summary = load_window(trace_id, window)
    return describe_chain(window, summary.get("initial_registers", {}), summary["case"]["arch"],
                          target_offset, register, memory_offset)
