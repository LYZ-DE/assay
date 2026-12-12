"""The distribution archive: the built DLL, its checksum and what the MCP bridges need."""

import importlib.util
import json
import re
import tempfile
import unittest
import zipfile
from hashlib import sha256
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def load_package_script():
    spec = importlib.util.spec_from_file_location("build_assay_package", ROOT / "Build-AssayPackage.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = load_package_script()

    def test_the_default_version_is_the_one_the_dll_is_built_with(self):
        source = (ROOT / "Build-Assay.py").read_text(encoding="utf-8")
        self.assertEqual(self.script.build_version(), re.search(r'VERSION = "([^"]+)"', source).group(1))

    def test_the_default_dll_is_the_build_output_for_the_same_version(self):
        self.assertEqual(self.script.default_dll("1.2.3"),
                         ROOT / "dist" / "Assay-1.2.3-windows-x64" / "assay.dll")

    def test_the_archive_carries_the_dll_its_checksum_and_the_bridge_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dll = root / "somewhere" / "assay.dll"
            dll.parent.mkdir()
            dll.write_bytes(b"MZ fake dll")
            archive = self.script.build_package(root / "out", "9.9.9", dll)
            self.assertEqual(archive.name, "Assay-9.9.9-windows-x64.zip")
            with zipfile.ZipFile(archive) as package:
                names = set(package.namelist())
                prefix = "Assay-9.9.9-windows-x64/"
                self.assertIn(prefix + "assay.dll", names)
                self.assertEqual(package.read(prefix + "assay.dll"), b"MZ fake dll")
                self.assertEqual(package.read(prefix + "SHA256SUMS.txt").decode("ascii"),
                                 f"{sha256(b'MZ fake dll').hexdigest()}  assay.dll\n")
                self.assertEqual(json.loads(package.read(prefix + "Assay-Distribution.json")),
                                 {"format": "assay.windows-distribution", "version": "9.9.9"})
                for name in ("README.md", "run_ida_mcp.py", "run_mcp.py", "requirements.txt", "assay/case.py",
                             "examples/headless_tour.py"):
                    self.assertIn(prefix + name, names)
                self.assertNotIn(prefix + "ida_plugin/assay_ida.py", names)
                self.assertNotIn(prefix + "Install-AssayIda.ps1", names)
                if (ROOT / "LICENSE").is_file():
                    self.assertIn(prefix + "LICENSE", names)

    def test_packaging_without_a_built_dll_fails_with_a_hint(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(SystemExit) as caught:
                self.script.build_package(Path(directory), "9.9.9", Path(directory) / "missing.dll")
            self.assertIn("Build-Assay.py", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
