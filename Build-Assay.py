"""Build and optionally Authenticode-sign the Windows x64 IDA plugin."""

import argparse
from hashlib import sha256
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parent
VERSION = "0.15.0"
FILENAME = "assay.dll"


def generate_resources(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    boot = ROOT / "native" / "bootstrap.py"
    (directory / "bootstrap_code.hpp").write_text(
        f'constexpr char bootstrap_code_hex[] = "{boot.read_bytes().hex()}";\n', encoding="ascii"
    )
    archive = directory / "bundle.zip"
    with ZipFile(archive, "w") as package:
        sources = [("_bootstrap.py", boot)]
        sources.extend((path.name, path) for path in sorted((ROOT / "assay").glob("*.py")))
        for name, path in sources:
            package.writestr(ZipInfo(f"assay/{name}"), path.read_bytes(), compress_type=ZIP_DEFLATED)
    numbers = ", ".join(str(value) for value in ([int(part) for part in VERSION.split(".")] + [0])[:4])
    (directory / "bundle.rc").write_text(
        f'101 RCDATA "{archive.as_posix()}"\n'
        "1 VERSIONINFO\n"
        f"FILEVERSION {numbers}\n"
        f"PRODUCTVERSION {numbers}\n"
        "// VOS_NT_WINDOWS32 and VFT_DLL as literals: the resource compiler does not\n"
        "// define the winver.h keywords unless the script includes that header.\n"
        "FILEOS 0x00040004L\n"
        "FILETYPE 0x00000002L\n"
        "BEGIN\n"
        '  BLOCK "StringFileInfo"\n'
        "  BEGIN\n"
        '    BLOCK "040904b0"\n'
        "    BEGIN\n"
        '      VALUE "FileDescription", "Assay IDA plugin"\n'
        f'      VALUE "FileVersion", "{VERSION}"\n'
        '      VALUE "ProductName", "Assay"\n'
        f'      VALUE "ProductVersion", "{VERSION}"\n'
        "    END\n"
        "  END\n"
        '  BLOCK "VarFileInfo"\n'
        "  BEGIN\n"
        '    VALUE "Translation", 0x409, 1200\n'
        "  END\n"
        "END\n",
        encoding="utf-8",
    )


def build(cmake: str, sdk: Path, work: Path) -> Path:
    payload = work / "payload"
    generate_resources(payload)
    subprocess.run([
        cmake, "-S", str(ROOT / "native"), "-B", str(work), "-G", "Visual Studio 17 2022", "-A", "x64",
        f"-DASSAY_SDK={sdk.as_posix()}", f"-DASSAY_PAYLOAD={payload.as_posix()}",
        f"-DIDASDK={(sdk / 'src').as_posix()}", f"-DIDABIN={(work / 'out').as_posix()}",
    ], check=True)
    subprocess.run([cmake, "--build", str(work), "--config", "Release", "--target", "assay"], check=True)
    return work / "out" / "plugins" / FILENAME


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, required=True, help="official IDA 9.5 SDK repository root")
    parser.add_argument("--cmake", default="cmake", help="CMake 3.25+ executable")
    parser.add_argument("--build-dir", type=Path, default=ROOT / ".tmp" / "assay-build")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "dist" / f"Assay-{VERSION}-windows-x64")
    parser.add_argument("--signtool", help="path to Windows SDK signtool.exe")
    parser.add_argument("--sign-thumbprint", help="thumbprint of an existing Current User code-signing certificate")
    parser.add_argument("--timestamp-url", help="RFC 3161 timestamp URL for a signing build")
    args = parser.parse_args()
    if args.sign_thumbprint and not re.fullmatch(r"[a-fA-F0-9]{40}", args.sign_thumbprint):
        parser.error("--sign-thumbprint must contain 40 hexadecimal digits")
    if args.sign_thumbprint and not args.timestamp_url:
        parser.error("--timestamp-url is required for signed releases")
    if not (args.sdk / "src" / "cmake" / "idasdk_init.cmake").is_file():
        parser.error("--sdk must point to the official SDK repository root")

    artifact = build(args.cmake, args.sdk.resolve(), args.build_dir.resolve())
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output) as temporary:
        staged = Path(temporary) / FILENAME
        shutil.copyfile(artifact, staged)
        if args.sign_thumbprint:
            signtool = args.signtool or "signtool"
            subprocess.run([signtool, "sign", "/sha1", args.sign_thumbprint, "/fd", "SHA256",
                            "/tr", args.timestamp_url, "/td", "SHA256", str(staged)], check=True)
            subprocess.run([signtool, "verify", "/pa", str(staged)], check=True)
        digest = sha256(staged.read_bytes()).hexdigest()
        staged.replace(output / FILENAME)
    (output / "SHA256SUMS.txt").write_text(f"{digest}  {FILENAME}\n", encoding="ascii")
    print(output / FILENAME)
    print(f"SHA256 {digest}")
    print("Authenticode verified" if args.sign_thumbprint else "Unsigned local build")


if __name__ == "__main__":
    main()
