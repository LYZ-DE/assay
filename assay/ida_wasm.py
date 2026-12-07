"""Use the original module of the current WASM IDB in the UI and IDA MCP."""

from pathlib import Path

import ida_ida
import ida_nalt

from .wasm import DEFAULT_FUEL, WasmError, WasmModule


def is_wasm() -> bool:
    return ida_ida.inf_get_procname().lower() == "wasm"


def current_source() -> tuple[Path, bytes | None]:
    if not is_wasm():
        raise WasmError("wrong_target", "Open a WebAssembly module in IDA first.")
    name = ida_nalt.get_input_file_path()
    if not name:
        raise WasmError("source_unavailable", "This IDB has no original WASM file path.")
    return Path(name), ida_nalt.retrieve_input_file_sha256()


def wasm_request(export: str | None = None, args: list[int | str] | None = None, fuel: int = DEFAULT_FUEL) -> dict:
    """Inspect exports with args omitted. Pass an explicit list, including [], to run."""
    try:
        if args is not None and export is None:
            raise WasmError("invalid_arguments", "Provide an export name to run with these arguments.")
        module = WasmModule(*current_source())
        if args is None:
            return module.inspect(export)
        return module.run(export, args, fuel)
    except WasmError as error:
        return {"status": error.reason, "message": str(error)}
