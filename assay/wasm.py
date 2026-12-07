"""Bounded calls to integer exports in an import-free core WebAssembly module."""

from hashlib import sha256
from pathlib import Path


DEFAULT_FUEL = 1_000_000
MAX_FUEL = 10_000_000
MAX_MODULE_SIZE = 2 * 1024 * 1024
MAX_EXPORTS = 128
MAX_PARAMETERS = 32
WORD_BITS = {"i32": 32, "i64": 64}


class WasmError(ValueError):
    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason


def _integer(value: int | str, kind: str, index: int) -> int:
    bits = WORD_BITS[kind]
    try:
        if type(value) is str and len(value) <= 24:
            value = int(value, 16 if value.lstrip().lstrip("+-").lower().startswith("0x") else 10)
        if type(value) is int and -(1 << (bits - 1)) <= value < (1 << bits):
            return value if value < (1 << (bits - 1)) else value - (1 << bits)
    except ValueError:
        pass
    raise WasmError("invalid_arguments", f"Argument {index} must fit in {kind} (decimal or 0x hex).")


class WasmModule:
    def __init__(self, path: Path, expected_sha256: bytes | None = None):
        try:
            with path.open("rb") as source:
                data = source.read(MAX_MODULE_SIZE + 1)
        except OSError as error:
            raise WasmError("source_unavailable", f"Cannot read the original WASM file: {path.name}") from error
        if len(data) > MAX_MODULE_SIZE or not data.startswith(b"\0asm\x01\0\0\0"):
            raise WasmError("unsupported_module", "Expected a core WASM binary up to 2 MiB.")
        digest = sha256(data)
        if expected_sha256 and digest.digest() != expected_sha256:
            raise WasmError("source_changed", "The WASM file differs from the one imported into this IDB.")
        try:
            import wasmtime
        except (ImportError, OSError) as error:
            raise WasmError("runtime_unavailable", "Wasmtime is unavailable in the IDA Python environment.") from error
        self.runtime = wasmtime
        self.source = {"name": path.name, "sha256": digest.hexdigest()}
        config = wasmtime.Config()
        config.consume_fuel = True
        config.wasm_threads = False
        config.wasm_memory64 = False
        self.engine = wasmtime.Engine(config)
        try:
            self.module = wasmtime.Module(self.engine, data)
        except wasmtime.WasmtimeError as error:
            raise WasmError("invalid_module", str(error)[:500]) from error
        self.imports = self.module.imports
        self.exports = {}
        for export in self.module.exports:
            if isinstance(export.type, wasmtime.FuncType):
                params = [str(value) for value in export.type.params]
                results = [str(value) for value in export.type.results]
                supported = (not self.imports and len(params) <= MAX_PARAMETERS
                             and all(value in WORD_BITS for value in params + results))
                self.exports[export.name] = {"name": export.name, "params": params,
                                             "results": results, "runnable": supported}

    def inspect(self, export: str | None = None) -> dict:
        if export is not None:
            exports = [self._export(export)]
        else:
            exports = list(self.exports.values())[:MAX_EXPORTS]
        return {"status": "ready", "source": self.source, "exports": exports,
                "export_count": len(self.exports), "import_count": len(self.imports),
                "imports": [{"module": item.module, "name": item.name} for item in self.imports[:MAX_EXPORTS]],
                "default_fuel": DEFAULT_FUEL, "max_fuel": MAX_FUEL}

    def _export(self, name: str) -> dict:
        try:
            return self.exports[name]
        except KeyError:
            raise WasmError("export_not_found", "The selected name is not a function export.") from None

    def run(self, export: str, args: list[int | str], fuel: int = DEFAULT_FUEL) -> dict:
        signature = self._export(export)
        if self.imports:
            raise WasmError("imports_required", "This module requires imports. See the imports from inspect.")
        if not signature["runnable"]:
            raise WasmError("unsupported_signature", "Use an export with up to 32 integer parameters and integer results.")
        params = signature["params"]
        if len(args) != len(params):
            raise WasmError("invalid_arguments", f"Expected {len(params)} arguments, received {len(args)}.")
        if type(fuel) is not int or not 1 <= fuel <= MAX_FUEL:
            raise WasmError("invalid_fuel", f"Fuel must be an integer from 1 to {MAX_FUEL}.")
        values = [_integer(value, kind, index) for index, (value, kind) in enumerate(zip(args, params), 1)]
        wasm = self.runtime
        outcome = {"source": self.source, "export": signature, "fuel_limit": fuel}
        with wasm.Store(self.engine) as store:
            store.set_limits(memory_size=16 * 1024 * 1024, table_elements=10_000, instances=1, tables=4, memories=4)
            store.set_fuel(fuel)
            stage = "instantiate"
            try:
                instance = wasm.Instance(store, self.module, [])
                stage = "call"
                result = instance.exports(store)[export](store, *values)
            except wasm.Trap as error:
                code = error.trap_code
                status = "fuel_exhausted" if code == wasm.TrapCode.OUT_OF_FUEL else "trapped"
                outcome.update(status=status, stage=stage, trap=code.name.lower() if code is not None else None,
                               message=str(error)[:500])
            except wasm.WasmtimeError as error:
                outcome.update(status="instance_error", stage=stage, message=str(error)[:500])
            else:
                returned = result if isinstance(result, list) else ([] if result is None else [result])
                outcome.update(status="returned", results=[
                    {"type": kind, "signed": str(value), "hex": hex(value % (1 << WORD_BITS[kind]))}
                    for kind, value in zip(signature["results"], returned, strict=True)
                ])
            outcome["fuel_used"] = fuel - store.get_fuel()
        return outcome
