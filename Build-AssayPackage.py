"""Package the built Assay plugin DLL as a portable Windows x64 distribution."""

import argparse
import json
import re
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from tempfile import NamedTemporaryFile
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parent
DLL_NAME = "assay.dll"
# The MCP bridges import the `assay` package, so the sources travel with the DLL.
ROOT_FILES = ("README.md", "QUICKSTART.md", "requirements-dev.txt", "requirements.txt", "requirements-wasm.txt",
              "run_ida_mcp.py", "run_mcp.py", "examples/headless_tour.py",
              "examples/quickstart/start.png", "examples/quickstart/total.png", "examples/quickstart/output.png")


def build_version() -> str:
    """Read the version from the DLL build script so the two cannot drift apart."""
    spec = spec_from_file_location("build_assay", ROOT / "Build-Assay.py")
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.VERSION


def default_dll(version: str) -> Path:
    """The DLL that Build-Assay.py writes for the same version."""
    return ROOT / "dist" / f"Assay-{version}-windows-x64" / DLL_NAME


def build_package(destination: Path, version: str, dll: Path | None = None) -> Path:
    dll = (dll or default_dll(version)).resolve()
    if not dll.is_file():
        raise SystemExit(f"{dll} does not exist. Run Build-Assay.py first or pass --dll.")
    name = f"Assay-{version}-windows-x64"
    sources = [(DLL_NAME, dll)]
    sources.extend((filename, ROOT / filename) for filename in ROOT_FILES)
    sources.extend((f"assay/{path.name}", path) for path in sorted((ROOT / "assay").glob("*.py")))
    for filename in ("LICENSE", "LICENSE.txt"):
        if (ROOT / filename).is_file():
            sources.append((filename, ROOT / filename))
    missing = [archive_name for archive_name, source in sources if not source.is_file()]
    if missing:
        raise SystemExit("Missing files: " + ", ".join(missing))

    destination.mkdir(parents=True, exist_ok=True)
    archive = destination / f"{name}.zip"
    marker = json.dumps({"format": "assay.windows-distribution", "version": version}, indent=2) + "\n"
    checksum = f"{sha256(dll.read_bytes()).hexdigest()}  {DLL_NAME}\n"
    temporary = None
    try:
        with NamedTemporaryFile(dir=destination, suffix=".tmp", delete=False) as handle:
            temporary = Path(handle.name)
            with ZipFile(handle, "w") as package:
                package.writestr(ZipInfo(f"{name}/Assay-Distribution.json"), marker, compress_type=ZIP_DEFLATED)
                for archive_name, source in sources:
                    package.writestr(ZipInfo(f"{name}/{archive_name}"), source.read_bytes(), compress_type=ZIP_DEFLATED)
                package.writestr(ZipInfo(f"{name}/SHA256SUMS.txt"), checksum, compress_type=ZIP_DEFLATED)
        temporary.replace(archive)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return archive


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default=build_version(), help="release version in X.Y.Z format")
    parser.add_argument("--dll", type=Path, help=f"built {DLL_NAME}; defaults to the Build-Assay.py output")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.version):
        parser.error("--version must have the form X.Y.Z")
    print(build_package(args.output_dir.resolve(), args.version, args.dll))


if __name__ == "__main__":
    main()
