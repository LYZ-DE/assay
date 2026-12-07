"""Access Assay's Python package directly from its DLL resource."""

import ctypes
import importlib.abc
import importlib.util
import io
import sys
import zipfile
from ctypes import wintypes
from pathlib import Path


PACKAGE = "assay"
RESOURCE_ID = 101
RT_RCDATA = 10
LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE = 0x40
LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x800


def read_bundle(path):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True, winmode=LOAD_LIBRARY_SEARCH_SYSTEM32)
    kernel.LoadLibraryExW.argtypes = [wintypes.LPCWSTR, wintypes.HANDLE, wintypes.DWORD]
    kernel.LoadLibraryExW.restype = wintypes.HMODULE
    kernel.FindResourceW.argtypes = [wintypes.HMODULE, ctypes.c_void_p, ctypes.c_void_p]
    kernel.FindResourceW.restype = wintypes.HRSRC
    kernel.LoadResource.argtypes = [wintypes.HMODULE, wintypes.HRSRC]
    kernel.LoadResource.restype = wintypes.HGLOBAL
    kernel.SizeofResource.argtypes = [wintypes.HMODULE, wintypes.HRSRC]
    kernel.SizeofResource.restype = wintypes.DWORD
    kernel.LockResource.argtypes = [wintypes.HGLOBAL]
    kernel.LockResource.restype = ctypes.c_void_p
    kernel.FreeLibrary.argtypes = [wintypes.HMODULE]
    kernel.FreeLibrary.restype = wintypes.BOOL

    module = kernel.LoadLibraryExW(path, None, LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE)
    if not module:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        resource = kernel.FindResourceW(module, RESOURCE_ID, RT_RCDATA)
        if not resource:
            raise ctypes.WinError(ctypes.get_last_error())
        size = kernel.SizeofResource(module, resource)
        loaded = kernel.LoadResource(module, resource)
        address = kernel.LockResource(loaded) if loaded else None
        if not address or not 0 < size <= 2 * 1024 * 1024:
            raise ImportError("Assay resource is missing or invalid.")
        return ctypes.string_at(address, size)
    finally:
        kernel.FreeLibrary(module)


class AssayImporter(importlib.abc.MetaPathFinder, importlib.abc.SourceLoader):
    def __init__(self, dll):
        self.assay_dll = dll
        with zipfile.ZipFile(io.BytesIO(read_bundle(dll))) as package:
            self.archive = {name: package.read(name) for name in package.namelist()}

    def find_spec(self, fullname, path=None, target=None):
        if fullname != PACKAGE and not fullname.startswith(PACKAGE + "."):
            return None
        if self._member(fullname) not in self.archive:
            return None
        return importlib.util.spec_from_loader(fullname, self, is_package=fullname == PACKAGE)

    def get_filename(self, fullname):
        return self.assay_dll + "/" + self._member(fullname)

    def get_data(self, path):
        try:
            return self.archive[path.removeprefix(self.assay_dll + "/")]
        except KeyError:
            raise FileNotFoundError(path) from None

    @staticmethod
    def _member(fullname):
        return PACKAGE + "/__init__.py" if fullname == PACKAGE else fullname.replace(".", "/") + ".py"


def mount(dll):
    path = str(Path(dll).resolve(strict=True))
    for finder in sys.meta_path:
        if getattr(finder, "assay_dll", None) == path:
            return
    if any(name == PACKAGE or name.startswith(PACKAGE + ".") for name in sys.modules):
        raise ImportError("Assay's package was already imported from another location.")
    sys.meta_path.insert(0, AssayImporter(path))
