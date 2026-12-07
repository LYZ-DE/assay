"""Describe the initial state used for a concrete Unicorn execution."""

from collections.abc import Mapping, Sequence

from .case import Case, Span, number
from .engine import ARCHITECTURES, Session, argument_locations


def describe_arguments(case: Case, count: int, *, args: Sequence[int] | None = None,
                       stack_pointer: int | None = None) -> list[dict[str, str | int]]:
    arguments = []
    for index, location in enumerate(argument_locations(case.arch, case.abi, count)):
        item: dict[str, str | int] = {"index": index + 1}
        if isinstance(location, str):
            item["register"] = location
        else:
            item["stack_offset"] = location
            if stack_pointer is not None:
                item["address"] = hex(stack_pointer + location)
        if args is not None:
            item["value"] = hex(args[index])
        arguments.append(item)
    return arguments


def describe_initial_setup(case: Case, args: Sequence[int], registers: Mapping[str, int | str],
                           buffers: Sequence[Span], *, session: Session | None = None) -> dict:
    """Describe configured values and ABI locations without reading guest or input bytes."""
    sp = ARCHITECTURES[case.arch].sp
    overrides = {name.lower(): hex(number(value)) for name, value in registers.items()}
    frame = {"abi": case.abi, "stack_register": sp, "stack_pointer_source": "configuration" if sp in overrides else "abi"}
    if case.debugger_stack is not None:
        frame["stack_pointer_source"] = "debugger"
        if sp in overrides:
            frame["entry_stack_pointer"] = overrides[sp]
    if session is not None:
        frame.update(entry_stack_pointer=hex(session.initial_sp), stack_start=hex(session.stack.start),
                     stack_end=hex(session.stack.end))
        if session.return_pc is not None:
            frame["synthetic_return"] = hex(session.return_pc)
    arguments = describe_arguments(case, len(args), args=args, stack_pointer=session.initial_sp if session else None)
    for argument in arguments:
        argument.update(value_source="configuration", location_source="abi")
    return {
        "entry": hex(case.start),
        "source": "debugger_snapshot" if case.debugger_stack is not None else "configuration",
        "capture_mode": "selection" if case.is_selection else "function",
        "arguments": arguments,
        "register_overrides": overrides,
        "buffers": [{"address": hex(span.start), "mapped_size": len(span.data),
                     "source": "debugger" if case.debugger_stack is not None else "configuration"}
                    for span in buffers],
        "call_frame": frame,
        "environment": {"memory": "captured_image_and_configured_buffers",
                        "unspecified_registers": "emulator_defaults",
                        "operating_system": "not_modeled"},
    }


def describe_session_setup(session: Session) -> dict:
    return describe_initial_setup(session.case, session.initial_args, session.initial_regs, session.extra,
                                  session=session)
