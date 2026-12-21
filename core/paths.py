"""Where CREDWATCH keeps its (visible, local) data. Normal mode: per-user folders. Portable mode: next to the EXE.

Portable mode is on when a file named ``portable.flag`` sits beside the executable (or the project root in source runs).
In that mode nothing is written outside the application folder (settings, logs and the canary lab live in ``data\\``).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path


def app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent       # the .exe's folder, not the onefile temp extraction dir
    return Path(__file__).resolve().parent.parent


def portable() -> bool:
    return (app_dir() / "portable.flag").is_file()


def _base(env: str) -> Path:
    return Path(os.environ.get(env) or Path.home()) / "CREDWATCH"


def settings_dir() -> Path:
    return app_dir() / "data" if portable() else _base("APPDATA")


def local_dir() -> Path:
    return app_dir() / "data" if portable() else _base("LOCALAPPDATA")
