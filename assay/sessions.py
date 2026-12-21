from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from threading import Lock
from typing import Any
from uuid import uuid4

from .case import MAX_IMAGE, Case, Span, number
from .engine import PAGE, Session
from .execution_context import describe_arguments, describe_session_setup
from .parameters import MAX_BUFFERS, bind_argument_buffers
from .stop_info import RESUMABLE_STOPS
from .stubs import Stub
from .trace_file import TraceRecorder
from .trace_query import create_trace_path


TRACE_BATCH_ROWS = 128
MAX_RECORD_ROWS = 200_000
MAX_RECORD_BYTES = 64 * 1024 * 1024


class _TraceSpool:
    """Batch instruction rows outside the response window."""

    def __init__(self, recorder: TraceRecorder, previous: int, *, max_rows: int | None = None):
        self.recorder = recorder
        self.sequence = previous
        self.previous = previous
        self.rows = []
        self.error = None
        self.max_rows = max_rows
        self.last_status = None
        self.outputs = None

    def finish_batch(self) -> None:
        if self.error is None:
            try:
                self.recorder.append(self.rows, omitted=self.previous)
                if self.outputs is not None:
                    for row in self.rows:
                        self.outputs.observe(row)
                self.previous = 0
            except (OSError, ValueError) as error:
                # A storage error must leave the guest's stop result intact.
                self.error = str(error)
        self.rows.clear()

    def record(self, row: dict) -> None:
        if self.error is None:
            if self.max_rows is not None and self.recorder.retained + len(self.rows) >= self.max_rows:
                self.finish_batch()
                if self.error is None:
                    self.error = "Recording reached its instruction limit"
                return
            self.sequence += 1
            self.last_status = row["status"]
            self.rows.append(dict(row, sequence=self.sequence))
            if len(self.rows) == TRACE_BATCH_ROWS:
                self.finish_batch()


@dataclass
class _Recording:
    spool: _TraceSpool
    trace_id: str
    path: Path
    mode: str
    names: tuple[str, ...]
    initial: dict[str, str] | None
    memory: bool
    stack: bool
    arguments: bool
    provenance: dict[str, str] | None
    result: dict | None = None
    final: dict[str, str] | None = None
    ended: str | None = None
    outputs: dict | None = None

    def summary(self) -> dict:
        recorder = self.spool.recorder
        result = {"active": self.ended is None, "mode": self.mode, "memory": self.memory, "stack": self.stack,
                  "arguments": self.arguments, "retained": recorder.retained, "omitted": recorder.omitted}
        if self.ended is not None:
            result["ended"] = self.ended
        if self.spool.error is not None:
            result["error"] = self.spool.error
        return result


def describe_target(case: Case, buffers: tuple[Span, ...] = ()) -> dict[str, Any]:
    return {
        "name": case.name, "arch": case.arch, "abi": case.abi,
        "capture_mode": "selection" if case.is_selection else "function",
        "entry": hex(case.start), "stop_address": hex(case.end),
        "mapped_ranges": [{"start": hex(span.start), "end": hex(span.end), "kind": span.kind}
                          for span in (*case.spans, *buffers)],
    }


class Sessions:
    """Keep one bounded collection of Unicorn sessions for a tool frontend."""

    def __init__(self) -> None:
        self._sessions: dict[str, Session] = {}
        self._instructions_dispatched: dict[str, int] = {}
        self._recordings: dict[str, _Recording] = {}
        self._source_configs: dict[str, str] = {}
        self._edited_inputs: set[str] = set()
        self._lock = Lock()

    def _get(self, session_id: str) -> Session:
        try:
            return self._sessions[session_id]
        except KeyError:
            raise ValueError("Unknown session ID. Open a case first.") from None

    def open(self, case: Case, registers: dict[str, int | str] | None = None,
             buffers: list[dict] | None = None, *, args: Sequence[int | str | None] = (),
             arg_buffers: Mapping[int, bytes] | None = None, stubs: Sequence[Stub] = (),
             syscalls=None) -> dict[str, Any]:
        spans = []
        buffers = buffers or []
        arg_buffers = arg_buffers or {}
        if (len(buffers) + len(arg_buffers) > MAX_BUFFERS
                or sum(item["size"] for item in buffers) + len(arg_buffers) * PAGE > MAX_IMAGE):
            raise ValueError("Too many buffers or too much buffer memory")
        for item in buffers:
            address = number(item["address"])
            size = item["size"]
            if address % PAGE or not PAGE <= size <= MAX_IMAGE or size % PAGE:
                raise ValueError("Buffer address and size must be aligned to 4096 bytes")
            data_hex = item.get("data_hex", "")
            if len(data_hex) > 2 * size:
                raise ValueError("Initial buffer bytes exceed its size")
            if any(address < span.end and span.start < address + size for span in spans):
                raise ValueError("Guest buffers must not overlap")
            data = bytes.fromhex(data_hex).ljust(size, b"\0")
            spans.append(Span(address, data, "buffer"))

        values, mapped, bindings = bind_argument_buffers(case, args, arg_buffers, spans)
        result = self.open_prepared(case, registers, mapped, args=values, stubs=stubs, syscalls=syscalls)
        if bindings:
            result["arg_buffers"] = [binding.describe() for binding in bindings]
        return result

    def open_prepared(self, case: Case, registers: dict[str, int | str] | None = None,
                      buffers: tuple[Span, ...] = (), *, args: Sequence[int | str] = (),
                      config_id: str | None = None, checkpoints: dict | None = None,
                      stubs: Sequence[Stub] = (), syscalls=None) -> dict[str, Any]:
        """Start a bounded guest from validated input buffers and fixed arguments."""
        with self._lock:
            if len(self._sessions) >= 8:
                raise ValueError("Close an existing session before opening another (limit: 8)")
            session = Session(case, buffers, registers, args=args, stubs=stubs, syscalls=syscalls)
            if checkpoints is not None:
                session.set_checkpoints(checkpoints)
            initial_registers = session.read_registers()
            target = describe_target(case, buffers)
            arguments = describe_arguments(case, len(session.initial_args), args=session.initial_args,
                                           stack_pointer=number(initial_registers[session.arch.sp]))
            session_id = uuid4().hex
            self._sessions[session_id] = session
            if config_id is not None:
                self._source_configs[session_id] = config_id
            return {
                **target, "session_id": session_id, "arguments": arguments,
                "initial_setup": describe_session_setup(session),
                "stack": {"start": hex(session.stack.start), "end": hex(session.stack.end)},
                "synthetic_return": hex(session.return_pc) if session.return_pc is not None else None,
                "registers": initial_registers,
                "trace_register_names": list(session.trace_register_names),
                "image_ranges": target["mapped_ranges"][:len(case.spans)],
                **({"checkpoints": {key: hex(value) for key, value in session.checkpoints.items()}} if checkpoints else {}),
            }

    def inspect_session(self, session_id: str) -> dict:
        with self._lock:
            session = self._get(session_id)
            state = {"pc": hex(session.pc), "reason": session.reason,
                     "manually_edited": session_id in self._edited_inputs}
            if config_id := self._source_configs.get(session_id):
                state["config_id"] = config_id
            return {**describe_target(session.case, session.extra), "session_id": session_id,
                    "initial_setup": describe_session_setup(session), "current_state": state,
                    "checkpoints": {name: hex(address) for name, address in session.checkpoints.items()}}

    def configure_checkpoints(self, session_id: str, checkpoints: dict | None = None) -> dict[str, str]:
        with self._lock:
            session = self._get(session_id)
            if checkpoints is not None:
                session.set_checkpoints(checkpoints)
            return {name: hex(address) for name, address in session.checkpoints.items()}

    def configure_branches(self, session_id: str, watch=None, assertions=None, forced=None) -> dict[str, Any]:
        """Watch, assert or force the side a branch takes in an existing session."""
        with self._lock:
            session = self._get(session_id)
            if watch is not None:
                session.set_watched_branches([number(address) for address in watch])
            if assertions is not None:
                session.set_branch_assertions(assertions)
            if forced is not None:
                session.set_forced_branches(forced)
            return {"watched": [hex(address) for address in sorted(session.watched_branches)],
                    "assertions": {hex(address): hex(target)
                                   for address, target in session.branch_assertions.items()},
                    "forced": {hex(address): hex(target) for address, target in session.forced_branches.items()}}

    def verify(self, session_id: str, *, expect: str, expected_return: int | str | None = None,
               outputs: list[dict] | None = None, instructions: int = 10_000, timeout_ms: int = 250,
               stubs=None, syscalls=None) -> dict:
        """Replay original inputs without advancing or editing the interactive session."""
        from .run_config import with_stubs, with_syscalls
        from .verification import snapshot_config, verify_fixed_input

        with self._lock:
            config = snapshot_config(self._get(session_id))
        config = with_syscalls(with_stubs(config, stubs), syscalls)
        return verify_fixed_input(config, expect=expect, expected_return=expected_return,
                                  outputs=outputs, instructions=instructions, timeout_ms=timeout_ms)

    def verify_batch(self, session_id: str, cases: list[dict], stubs=None, syscalls=None, **limits) -> dict:
        from .run_config import with_stubs, with_syscalls
        from .verification import snapshot_config, verify_batch

        with self._lock:
            config = snapshot_config(self._get(session_id))
        return verify_batch(with_syscalls(with_stubs(config, stubs), syscalls), cases, **limits)

    def session_config(self, session_id: str) -> dict:
        """Return the session's original inputs as a configuration document, running nothing."""
        from .run_config import config_document
        from .verification import snapshot_config

        with self._lock:
            return config_document(snapshot_config(self._get(session_id)))

    def configure_trace(self, session_id: str, breakpoints: list[str] | None = None,
                        probes: list[dict[str, str]] | None = None) -> dict[str, int]:
        with self._lock:
            session = self._get(session_id)
            session.configure([number(address) for address in breakpoints or []],
                              [(probe["kind"], number(probe["start"]), number(probe["end"]))
                               for probe in probes or []])
            return {"breakpoints": len(session.breakpoints), "probes": len(session.probes)}

    def run(self, session_id: str, instructions: int = 10_000, timeout_ms: int = 250,
            trace_limit: int = 64, register_trace: list[str] | None = None, *,
            save_trace: bool = False, full_trace: bool = False, record_values: bool = False) -> dict[str, Any]:
        with self._lock:
            session = self._get(session_id)
            previous = self._instructions_dispatched.get(session_id, 0)
            recording = self._recordings.get(session_id)
            active = recording if recording is not None and recording.ended is None else None
            provenance = self._provenance(session_id, session)
            if record_values:
                if active is not None:
                    raise ValueError("Finish the ongoing recording before starting a separate value trace")
                result = self._record_replay(session, instructions, timeout_ms, trace_limit, register_trace,
                                             previous, provenance)
            else:
                result = self._run_guest(session, instructions, timeout_ms, trace_limit,
                                         register_trace, save_trace, previous, full_trace=full_trace,
                                         recording=active, provenance=provenance)
            total = previous + result["instructions_dispatched"]
            self._instructions_dispatched[session_id] = total
            if active is not None:
                self._update_recording(active, session, result, total)
            if recording is not None:
                result["recording"] = recording.summary()
            return result

    def _provenance(self, session_id: str, session: Session) -> dict[str, str] | None:
        config_id = self._source_configs.get(session_id)
        if config_id is not None and session_id not in self._edited_inputs:
            label = "".join(char for char in session.case.name[:120] if char.isprintable())
            return {"config_id": config_id, "label": label or "Saved run configuration"}
        return None

    def _stop_recording(self, session_id: str, reason: str) -> None:
        recording = self._recordings.get(session_id)
        if recording is not None and recording.ended is None:
            recording.ended = reason

    def record(self, session_id: str, action: str, *, mode: str = "registers",
               register_trace: list[str] | None = None, memory: bool = False, stack: bool = False,
               arguments: bool = False) -> dict:
        """Manage a bounded recording without executing any guest instructions."""
        with self._lock:
            session = self._get(session_id)
            recording = self._recordings.get(session_id)
            if action == "status":
                return recording.summary() if recording is not None else {"active": False}
            if action == "finish":
                if recording is None:
                    raise ValueError("This session has no recording to finish")
                if recording.ended is None and recording.result and recording.spool.outputs:
                    recording.outputs = recording.spool.outputs.report(
                        session, recording.result["stop"], total=recording.spool.sequence)
                return self._finish_recording(session_id, recording)
            if action != "start":
                raise ValueError("Recording action must be start, status, or finish")
            if recording is not None:
                raise ValueError("Finish the existing recording before starting another")
            if mode not in ("registers", "flow") or not all(type(v) is bool for v in (memory, stack, arguments)):
                raise ValueError("Use registers or flow mode and boolean memory, stack and arguments options")
            if stack and session.case.debugger_stack is not None:
                raise ValueError("Automatic stack tracing requires a synthetic stack")
            if mode == "flow" and register_trace is not None:
                raise ValueError("Flow recordings do not accept register selection")
            if session.reason not in RESUMABLE_STOPS and session.reason != "ready":
                raise ValueError(f"Session stopped with {session.reason}; reset it before recording")
            previous = self._instructions_dispatched.get(session_id, 0)
            recording = self._new_recording(session, previous, mode, register_trace, memory, stack, arguments,
                                            self._provenance(session_id, session))
            self._recordings[session_id] = recording
            return recording.summary()

    def _new_recording(self, session, previous, mode, register_trace, memory, stack, arguments, provenance):
        from .run_outputs import RunOutputs

        initial = session.read_trace_registers(register_trace or []) if mode == "registers" else {}
        outputs = RunOutputs(session, previous=previous) if mode == "registers" and arguments else None
        trace_id, path = create_trace_path()
        case = replace(session.case, spans=(*session.case.spans, *session.extra))
        decoder = self._record_decoder(case) if mode == "registers" else None
        recorder = TraceRecorder(case, directory=path.parent, max_bytes=MAX_RECORD_BYTES, decode=decoder)
        spool = _TraceSpool(recorder, previous, max_rows=MAX_RECORD_ROWS)
        spool.outputs = outputs
        return _Recording(spool, trace_id, path, mode, tuple(initial), initial if previous == 0 else None,
                          memory, stack, arguments and bool(session.argument_buffers), provenance)

    @staticmethod
    def _record_decoder(case):
        return None

    def _record_replay(self, session, instructions, timeout_ms, trace_limit, register_trace,
                       previous=0, provenance=None):
        recording = self._new_recording(session, previous, "registers", None, False,
                                        session.case.debugger_stack is None, True, provenance)
        try:
            result = self._run_guest(session, instructions, timeout_ms, trace_limit, register_trace,
                                     False, recording=recording)
            total = previous + result["instructions_dispatched"]
            self._update_recording(recording, session, result, total)
            result["outputs"] = recording.outputs or recording.spool.outputs.report(session, result["stop"], total=total)
            try:
                saved = self._save_recording(recording)
            except (ValueError, OSError) as error:
                result["trace_save_error"] = str(error)
            else:
                result["saved_trace"] = saved
                if "trace_id" in saved:
                    result["trace_id"] = saved["trace_id"]
            return result
        finally:
            recording.spool.recorder.close()

    @staticmethod
    def _update_recording(recording: _Recording, session: Session, result: dict, total: int) -> None:
        spool = recording.spool
        spool.finish_batch()
        recorder = spool.recorder
        gap = total - recorder.retained - recorder.omitted
        if gap > 0:
            recorder.omitted += gap
        recording.result = {key: result[key] for key in ("reason", "pc", "detail", "stop")}
        recording.final = session.read_trace_registers(list(recording.names)) if recording.names else None
        if spool.error is not None:
            recording.ended = "capture_stopped"
        elif gap != 0 or spool.last_status == "unconfirmed":
            recording.ended = "incomplete_instruction"
        elif not result["stop"]["can_resume"]:
            recording.ended = result["reason"]
        if recording.ended and spool.outputs:
            recording.outputs = spool.outputs.report(session, result["stop"], total=total)

    def _finish_recording(self, session_id: str, recording: _Recording) -> dict:
        result = self._save_recording(recording)
        if recording.outputs:
            result["outputs"] = recording.outputs
        recording.spool.recorder.close()
        del self._recordings[session_id]
        return result

    @staticmethod
    def _save_recording(recording: _Recording) -> dict:
        recorder = recording.spool.recorder
        result = recording.summary()
        if recorder.retained and recording.result is not None:
            stop = recording.result
            metadata = {"mode": recording.mode, "memory": recording.memory or recording.arguments,
                        "arguments": recording.arguments, "stack": recording.stack}
            if recording.ended is not None:
                metadata["ended"] = recording.ended
            recorder.save(recording.path, register_names=recording.names, status=stop["reason"], pc=stop["pc"],
                          detail=stop["detail"], initial_registers=recording.initial,
                          final_registers=recording.final, stop_summary=stop["stop"],
                          provenance=recording.provenance, recording=metadata)
            result["trace_id"] = recording.trace_id
        return {**result, "active": False}

    @staticmethod
    def _run_guest(session: Session, instructions: int, timeout_ms: int, trace_limit: int,
                   register_trace: list[str] | None, save_trace: bool, previous: int = 0, *,
                   full_trace: bool = False, recording: _Recording | None = None,
                   provenance: dict[str, str] | None = None) -> dict[str, Any]:
        if type(full_trace) is not bool:
            raise ValueError("full_trace must be a boolean")
        if not save_trace and not full_trace:
            result = Sessions._run_with_sinks(session, instructions, timeout_ms, trace_limit, register_trace, recording)
            if register_trace is None and recording is not None:
                del result["register_trace"], result["register_trace_events_omitted"]
            return result
        names = register_trace if register_trace is not None else []
        initial = session.read_trace_registers(names)
        case = replace(session.case, spans=(*session.case.spans, *session.extra))
        if full_trace:
            result = Sessions._run_full_trace(session, instructions, timeout_ms, trace_limit,
                                              names, initial, case, previous, recording, provenance)
        else:
            result = Sessions._run_windowed_trace(session, instructions, timeout_ms, trace_limit,
                                                  names, initial, case, previous, recording, provenance)
        if register_trace is None:
            del result["register_trace"], result["register_trace_events_omitted"]
        return result

    @staticmethod
    def _run_with_sinks(session, instructions, timeout_ms, trace_limit, register_trace, recording, *, spool=None):
        if recording is None:
            options = {"register_trace_sink": spool.record} if spool is not None else {}
            return session.run(instructions, timeout_ms, trace_limit, register_trace=register_trace, **options)
        sink = recording.spool.record
        names = recording.names
        if spool is not None:
            full_names = session._select_trace_registers(register_trace or [])
            names = tuple(dict.fromkeys((*names, *full_names)))

            def both(row):
                # The separately requested snapshot retains its legacy projection.
                changes = row["changes"]
                full_row = {k: v for k, v in row.items() if k not in ("memory", "memory_omitted")}
                full_row["changes"] = {k: v for k, v in changes.items() if k in full_names}
                spool.record(full_row)
                row["changes"] = {k: v for k, v in changes.items() if k in recording.names}
                recording.spool.record(row)

            sink = both
        # A wall-clock interrupt inside a dispatch leaves its writes unconfirmed and
        # ends a continuous trace. Value recordings check time at instruction boundaries.
        return session.run(instructions, timeout_ms, trace_limit, register_trace=register_trace,
                           inline_timeout=recording.spool.outputs is not None,
                           register_trace_sink=sink, sink_registers=names, capture_memory=recording.memory,
                           capture_stack=recording.stack, capture_arguments=recording.arguments)

    @staticmethod
    def _run_windowed_trace(session, instructions, timeout_ms, trace_limit, names, initial, case, previous,
                            recording, provenance):
        result = Sessions._run_with_sinks(session, instructions, timeout_ms, trace_limit, names, recording)
        omitted = previous + result["register_trace_events_omitted"]
        try:
            trace_id, path = create_trace_path()
            recorder = TraceRecorder(case)
            try:
                rows = (dict(row, sequence=index) for index, row in
                        enumerate(result["register_trace"], start=omitted + 1))
                recorder.append(rows, omitted=omitted)
                Sessions._save_trace(recorder, path, session, names, initial, previous, result, provenance)
            finally:
                recorder.close()
            result["trace_id"] = trace_id
        except (OSError, ValueError) as error:
            result["trace_save_error"] = str(error)
        return result

    @staticmethod
    def _run_full_trace(session, instructions, timeout_ms, trace_limit, names, initial, case, previous,
                        recording, provenance):
        try:
            trace_id, path = create_trace_path()
            recorder = TraceRecorder(case, directory=path.parent)
        except (OSError, ValueError) as error:
            result = Sessions._run_with_sinks(session, instructions, timeout_ms, trace_limit, names, recording)
            result["trace_save_error"] = str(error)
            return result
        try:
            spool = _TraceSpool(recorder, previous)
            result = Sessions._run_with_sinks(session, instructions, timeout_ms, trace_limit, names, recording,
                                              spool=spool)
            spool.finish_batch()
            if spool.error is not None:
                result["trace_save_error"] = spool.error
                return result
            try:
                Sessions._save_trace(recorder, path, session, names, initial, previous, result, provenance)
                result["trace_id"] = trace_id
                result["saved_trace"] = {"retained": recorder.retained, "omitted": recorder.omitted}
            except (OSError, ValueError) as error:
                result["trace_save_error"] = str(error)
            return result
        finally:
            recorder.close()

    @staticmethod
    def _save_trace(recorder, path, session, names, initial, previous, result, provenance):
        recorder.save(path, register_names=list(initial), status=result["reason"], pc=result["pc"],
                      detail=result["detail"], initial_registers=initial if previous == 0 else None,
                      final_registers=session.read_trace_registers(names), stop_summary=result["stop"],
                      provenance=provenance)

    def registers(self, session_id: str, values: dict[str, str] | None = None) -> dict[str, str]:
        with self._lock:
            session = self._get(session_id)
            if values:
                before = session.read_registers()
                session.set_registers(values)
                after = session.read_registers()
                if before != after:
                    self._edited_inputs.add(session_id)
                    self._stop_recording(session_id, "registers_edited")
                return after
            return session.read_registers()

    def memory(self, session_id: str, address: str, size: int = 16,
               write_hex: str | None = None) -> dict[str, str]:
        with self._lock:
            session = self._get(session_id)
            start = number(address)
            if write_hex is not None:
                if len(write_hex) > 2 * PAGE:
                    raise ValueError("Maximum write is 4096 bytes")
                data = bytes.fromhex(write_hex)
                before = session.read(start, len(data))
                session.write(start, data)
                if data != before:
                    self._edited_inputs.add(session_id)
                    self._stop_recording(session_id, "memory_edited")
                size = len(data)
            return {"address": hex(start), "bytes": session.read(start, size).hex()}

    def reset(self, session_id: str) -> dict[str, str]:
        with self._lock:
            session = self._get(session_id)
            session.reset()
            self._stop_recording(session_id, "reset")
            self._edited_inputs.discard(session_id)
            self._instructions_dispatched.pop(session_id, None)
            return {"reason": session.reason, "pc": hex(session.pc)}

    def close(self, session_id: str) -> dict[str, bool]:
        with self._lock:
            self._get(session_id)
            del self._sessions[session_id]
            self._instructions_dispatched.pop(session_id, None)
            self._source_configs.pop(session_id, None)
            self._edited_inputs.discard(session_id)
            recording = self._recordings.pop(session_id, None)
            if recording is not None:
                recording.spool.recorder.close()
            return {"closed": True}
