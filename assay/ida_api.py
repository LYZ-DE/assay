"""Emulation for the current IDB, callable from Hex-Rays execute_python."""

from dataclasses import asdict

import ida_idaapi
import ida_name

from .case import Case, number
from .engine import Session
from .execution_context import describe_arguments
from .ida_capture import capture, capture_current, include_target
from .ida_present import annotate_ida_stop, annotate_verification_batch, internal_target
from .ida_signature import FunctionSignature, bind_template_signature, detect_signature, trial_signature
from .parameters import load_template, parse_argument_buffers
from .run_outputs import annotate_buffer_sizes
from .sessions import Sessions, describe_target
from .trace_compare import TraceCompareContinuation, compare_traces
from .trial_inputs import TRIAL_INSTRUCTIONS, open_arguments, suggest_inputs


def _address(value: int | str) -> int:
    if isinstance(value, str):
        try:
            return number(value)
        except ValueError:
            ea = ida_name.get_name_ea(ida_idaapi.BADADDR, value)
            if ea == ida_idaapi.BADADDR:
                raise ValueError(f"Address or IDA name not found: {value!r}") from None
            return ea
    return number(value)


def _capture_target(address, end):
    if address is None:
        if end is not None:
            raise ValueError("An explicit end requires an address")
        return capture_current()
    start = _address(address)
    return capture(start, (start, _address(end)) if end is not None else None)


def _signature_metadata(signature: FunctionSignature) -> dict:
    result = asdict(signature)
    result["parameters"] = list(result["parameters"])
    return result


class Emulator(Sessions):
    """Create one instance per Hex-Rays MCP database lease and reuse it between calls."""

    @staticmethod
    def _record_decoder(case):
        from .ida_trace_ops import trace_decoder
        return trace_decoder(case)

    def run(self, *args, **kwargs) -> dict:
        return annotate_ida_stop(super().run(*args, **kwargs))

    def verify(self, session_id: str, **options) -> dict:
        return annotate_ida_stop(super().verify(session_id, **options))

    def verify_batch(self, session_id: str, cases: list[dict], **limits) -> dict:
        return annotate_verification_batch(super().verify_batch(session_id, cases, **limits))

    def trial(self, address: int | str | None = None, preview_only: bool = False,
              instructions: int = TRIAL_INSTRUCTIONS, timeout_ms: int = 250,
              call_site: str | int | None = None, site_offset: int = 0,
              stack_fills: list[dict] | None = None) -> dict:
        """Use examples or one caller's constants and reconstructed buffers."""
        from .call_inputs import call_options
        from .ida_call_inputs import capture_call, describe_site, list_sites, supported

        if site_offset and (not preview_only or call_site is not None):
            raise ValueError("Use site_offset with preview_only and no selected call_site.")
        if stack_fills and call_site is None:
            raise ValueError("Select a call_site before providing stack_fills.")
        case = (capture_call(_address(call_site)) if address is None and call_site is not None
                else _capture_target(address, None))
        signature = trial_signature(case)
        result = {"target": describe_target(case), "signature": _signature_metadata(signature)}
        if signature.status == "manual":
            return {**result, "status": "needs_input", "reason": signature.note}
        if call_site is None:
            examples = suggest_inputs(signature.parameters)
            arguments = describe_arguments(case, len(examples))
            for argument, example in zip(arguments, examples):
                argument["reason"] = example.reason
            options = open_arguments(examples)
            if preview_only and supported(case):
                page = list_sites(case, signature, site_offset)
                result["call_sites"] = [{k: v for k, v in site.items() if k not in ("arguments", "setup_paths")}
                                        for site in page["sites"]]
                result["next_site_offset"] = page["next_offset"]
        else:
            site = describe_site(case, signature, _address(call_site), stack_fills=stack_fills)
            arguments = site.pop("arguments")
            result.update(site, sample_inputs=False, arguments=arguments)
            if not site["complete"]:
                if site["resolved"] + site["candidates"] == len(arguments):
                    result["candidate_open_options"] = {"address": hex(case.start),
                                                        **call_options(arguments, include_candidates=True)}
                    return {**result, "status": "needs_input", "reason": "请核对推测的缓冲区长度后再用 assay_open。"}
                return {**result, "status": "needs_input", "reason": "调用点仅能确定部分参数，请补全后用 assay_open。"}
            options = call_options(arguments)
        result.update(sample_inputs=call_site is None, arguments=arguments,
                      open_options={"address": hex(case.start), **options})
        if preview_only:
            return {**result, "status": "preview"}
        opened = self.open(case, args=options["args"], arg_buffers=parse_argument_buffers(options["arg_buffers"]))
        sid = opened["session_id"]
        try:
            run = self.run(sid, instructions=instructions, timeout_ms=timeout_ms, trace_limit=0, record_values=True)
        except Exception:
            self.close(sid)
            raise
        for argument, actual in zip(arguments, opened["arguments"]):
            argument.update(actual)
        annotate_buffer_sizes(run["outputs"], {item["index"]: item["size"] for item in options["arg_buffers"]})
        return {**result, "status": run["stop"]["status"], "session_id": sid, **run}

    def open_at(self, address: int | str, end: int | str | None = None,
                registers: dict[str, str] | None = None, buffers: list[dict] | None = None, *,
                args: list[int | str | None] | None = None, arg_buffers: list[dict] | None = None,
                stubs: list[dict] | None = None, syscalls: dict | None = None) -> dict:
        """Open the containing function by IDA name or EA, or set an exclusive end for a range."""
        return self._open_with_args(_capture_target(address, end), registers, buffers, args, arg_buffers,
                                    stubs, syscalls)

    def open_selection(self, registers: dict[str, str] | None = None,
                       buffers: list[dict] | None = None, *, args: list[int | str | None] | None = None,
                       arg_buffers: list[dict] | None = None, stubs: list[dict] | None = None,
                       syscalls: dict | None = None) -> dict:
        """Open the selection or current function in the attached IDA GUI."""
        return self._open_with_args(capture_current(), registers, buffers, args, arg_buffers, stubs, syscalls)

    def _open_with_args(self, case: Case, registers, buffers, args, arg_buffers, stubs=None, syscalls=None) -> dict:
        from .stubs import parse_stubs

        configured = parse_stubs(stubs)
        if not args and not arg_buffers:
            return self.open(case, registers, buffers, stubs=configured, syscalls=syscalls)
        signature = detect_signature(case)
        if not signature.allow_positional:
            raise ValueError(signature.note)
        prepared = parse_argument_buffers(arg_buffers)
        count = len(args) if args else max(prepared, default=0)
        if signature.status == "stored":
            if count != len(signature.parameters):
                raise ValueError(f"The recorded signature requires {len(signature.parameters)} arguments; got {count}")
            for index in prepared:
                if index > count or not signature.parameters[index - 1].is_pointer:
                    raise ValueError(f"Argument {index} is not a pointer in the recorded signature")
        result = self.open(case, registers, buffers, args=args or (), arg_buffers=prepared, stubs=configured,
                           syscalls=syscalls)
        return {**result, "signature": _signature_metadata(signature)}

    def open_template(self, template_id: str, address: int | str | None = None, end: int | str | None = None,
                      registers: dict[str, str] | None = None, buffers: list[dict] | None = None,
                      stubs: list[dict] | None = None, syscalls: dict | None = None) -> dict:
        """Validate and bind a parameter template to the current function entry."""
        from .stubs import parse_stubs

        template = load_template(template_id)
        case = _capture_target(address, end)
        signature, args = bind_template_signature(case, template)
        result = self.open(case, registers, buffers, args=args, arg_buffers=dict(template.buffers),
                           stubs=parse_stubs(stubs), syscalls=syscalls)
        return {**result, "template_id": template_id, "signature": _signature_metadata(signature)}

    def inspect(self, address: int | str | None = None, end: int | str | None = None, *,
                config_id: str | None = None) -> dict:
        """Describe captured code or a saved configuration without creating an emulator session."""
        if config_id is not None:
            from .run_config import describe_config

            if address is not None or end is not None:
                raise ValueError("A run configuration already specifies its target; omit address and end")
            return describe_config(config_id)

        case = _capture_target(address, end)
        signature = detect_signature(case)
        count = len(signature.parameters) if signature.allow_positional else 0
        return {**describe_target(case), "signature": _signature_metadata(signature),
                "arguments": describe_arguments(case, count)}

    def annotate(self, items: list[dict], overwrite: bool = False) -> dict:
        """Write comments into the IDB; this is the only call that modifies a database."""
        from .ida_annotate import annotate

        return annotate(items, overwrite=overwrite)

    def imports(self, address: int | str | None = None, end: int | str | None = None, *,
                config_id: str | None = None) -> dict:
        """List the imports of a captured image and the behaviors that can model them."""
        from .stubs import describe_imports

        if config_id is not None:
            from .run_config import load_config

            case = load_config(config_id).case
        else:
            case = _capture_target(address, end)
        return {**describe_target(case), "config_id": config_id, **describe_imports(case)}

    def open_config(self, config_id: str, stubs: list[dict] | None = None,
                    syscalls: dict | None = None) -> dict:
        """Start a fresh guest from a configuration explicitly saved in the GUI."""
        from .run_config import load_config, with_stubs, with_syscalls
        from .stubs import describe_stub_bindings

        config = with_syscalls(with_stubs(load_config(config_id), stubs), syscalls)
        result = self.open_prepared(config.case, config.registers, config.buffers, args=config.args,
                                    config_id=config_id, checkpoints=config.checkpoints, stubs=config.stubs,
                                    syscalls=config.syscalls)
        return {**result, "config_id": config_id, "signature": config.signature,
                "stub_bindings": describe_stub_bindings(config.case, config.stubs),
                "syscalls": config.syscalls}

    def include_and_run(self, session_id: str, instructions: int = 10_000, timeout_ms: int = 250,
                        trace_limit: int = 64, register_trace: list[str] | None = None, *,
                        save_trace: bool = False, full_trace: bool = False, max_targets: int = 1,
                        record_values: bool = False) -> dict:
        """Include the previous outside-code target and replay the original fixed inputs."""
        if type(max_targets) is not int or not 1 <= max_targets <= 32:
            raise ValueError("max_targets must be between 1 and 32")
        if type(record_values) is not bool:
            raise ValueError("record_values must be a boolean")
        with self._lock:
            old = self._get(session_id)
            if old.reason != "outside_code":
                raise ValueError("The session must have stopped at code outside its mapped range")
            target = number(old.detail["address"])
            case, targets = old.case, []

            def fresh(scope):
                guest = Session(scope, old.extra, old.initial_regs, args=old.initial_args, stubs=old.stubs,
                                syscalls=old.syscalls)
                guest.copy_run_controls(old)
                return guest

            expansion_error = None
            while True:
                try:
                    expanded = include_target(case, target)
                    replay = fresh(expanded)
                except (ValueError, RuntimeError, OSError) as error:
                    if not targets:
                        raise
                    expansion_error = str(error)
                    replay = fresh(case)
                    break
                case = expanded
                targets.append(hex(target))
                # Only persist the final replay. Earlier runs discover the next internal entry.
                if len(targets) < max_targets:
                    result = annotate_ida_stop(replay.run(instructions, timeout_ms, trace_limit,
                                                         register_trace=register_trace))
                    target = internal_target(result)
                    if target is not None and hex(target) not in targets:
                        continue
                    replay = fresh(case)
                break
            if record_values:
                result = self._record_replay(replay, instructions, timeout_ms, trace_limit, register_trace)
            else:
                result = self._run_guest(replay, instructions, timeout_ms, trace_limit, register_trace,
                                         save_trace, full_trace=full_trace)
            annotate_ida_stop(result)
            if expansion_error:
                result["include_error"] = expansion_error
            self._stop_recording(session_id, "code_scope_changed")
            self._source_configs.pop(session_id, None)
            self._edited_inputs.discard(session_id)
            self._sessions[session_id] = replay
            self._instructions_dispatched[session_id] = result["instructions_dispatched"]
            additions = [{"kind": span.kind, "start": hex(span.start), "end": hex(span.end)}
                         for span in case.spans[len(old.case.spans):]]
            return {**result, "session_id": session_id, "included_target": targets[0], "included_targets": targets,
                    "included_ranges": additions, "target_limit_reached": len(targets) == max_targets
                    and internal_target(result) is not None}

    def query_trace(self, trace_id: str, *, cursor: int | None = None, limit: int = 32,
                    pc: int | str | None = None, register: str | None = None,
                    first_sequence: int | None = None, last_sequence: int | None = None,
                    fold_loops: bool = False, stack_offset: int | None = None, stack_size: int = 1) -> dict:
        """Read a shared trace snapshot without opening an emulation session."""
        from .trace_query import query_trace

        return query_trace(trace_id, cursor=cursor, limit=limit, pc=pc, register=register,
                           first_sequence=first_sequence, last_sequence=last_sequence, fold_loops=fold_loops,
                           stack_offset=stack_offset, stack_size=stack_size)

    def trace_source(self, trace_id: str, sequence: int, *, read_index: int = 1,
                     end_sequence: int | None = None) -> dict:
        from .trace_source import trace_source

        return trace_source(trace_id, sequence, read_index=read_index, end_sequence=end_sequence)

    def trace_loop(self, trace_id: str, sequence: int, period: int, iterations: int, **options) -> dict:
        from .trace_loops import trace_loop
        return trace_loop(trace_id, sequence, period, iterations, **options)

    def trace_loop_compare(self, left_trace_id: str, right_trace_id: str, **options) -> dict:
        from .trace_loop_compare import trace_loop_compare
        return trace_loop_compare(left_trace_id, right_trace_id, **options)

    def trace_chain(self, trace_id: str, sequence: int, period: int, iterations: int, **options) -> dict:
        from .trace_chain import trace_chain
        return trace_chain(trace_id, sequence, period, iterations, **options)

    def trace_values(self, trace_id: str, sequence: int, **options) -> dict:
        from .trace_values import trace_values
        return trace_values(trace_id, sequence, **options)

    def compare_traces(self, left_trace_id: str, right_trace_id: str, *, address_mode: str = "relative",
                       register: str | None = None, max_rows: int = 512,
                       continuation: TraceCompareContinuation | None = None) -> dict:
        """Compare shared traces through their first observed divergence."""
        return compare_traces(left_trace_id, right_trace_id, address_mode=address_mode,
                              register=register, max_rows=max_rows, continuation=continuation)

    def capture_target(self, address: int | str | None = None, end: int | str | None = None) -> dict:
        """Return the captured case as a document, so a long run can happen outside IDA."""
        return {"case": _capture_target(address, end).to_json()}

    def solve_path(self, config_id: str, spec: dict, stubs: list[dict] | None = None) -> dict:
        from .model_solver import solve_path_config

        return solve_path_config(config_id, spec, stubs)

    def run_angr(self, address: int | str | None = None, end: int | str | None = None,
                 **options) -> dict:
        """Run one concrete path with ABI arguments from the current IDB or a saved configuration."""
        from .model_solver import run_angr_case, run_angr_config

        config_id = options.pop("config_id", None)
        if config_id is not None:
            if address is not None or end is not None:
                raise ValueError("运行配置已经指定目标，请省略 address 和 end。")
            return run_angr_config(config_id, **options)
        return run_angr_case(_capture_target(address, end).to_json(), **options)

    def run_regression(self, suite: dict, address: int | str | None = None,
                       end: int | str | None = None, *, config_id: str | None = None, **limits) -> dict:
        """Check fixed input vectors against the current or a saved target."""
        from .model_solver import run_regression_case, run_regression_config

        if config_id is not None:
            if address is not None or end is not None:
                raise ValueError("A run configuration already specifies its target; omit address and end")
            return run_regression_config(config_id, suite, **limits)
        return run_regression_case(_capture_target(address, end).to_json(), suite, **limits)
