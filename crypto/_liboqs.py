"""Internal helper for loading liboqs-python cleanly across platforms."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from types import ModuleType

from crypto.base import CryptoRuntimeError

_DLL_DIRS_CONFIGURED = False


def _configure_windows_dll_dirs() -> None:
    """Register liboqs and MSYS2 UCRT64 DLL directories on Windows (Python 3.8+)."""
    global _DLL_DIRS_CONFIGURED
    if _DLL_DIRS_CONFIGURED or sys.platform != "win32" or not hasattr(os, "add_dll_directory"):
        return

    candidates = [
        Path(os.environ["OQS_INSTALL_PATH"]) / "bin" if "OQS_INSTALL_PATH" in os.environ else None,
        Path.home() / "_oqs" / "bin",
        Path(r"C:\msys64\ucrt64\bin"),
    ]
    for path in candidates:
        if path is not None and path.is_dir():
            os.add_dll_directory(str(path))
    _DLL_DIRS_CONFIGURED = True


def load_oqs() -> ModuleType:
    """Import and return the ``oqs`` module, configuring Windows DLL paths if needed."""
    _configure_windows_dll_dirs()
    try:
        import oqs
    except Exception as exc:
        raise CryptoRuntimeError(f"Failed to load liboqs-python: {exc}") from exc
    return oqs
