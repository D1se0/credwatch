"""Thin, read-only helpers around Windows facilities (registry, processes).

All functions degrade gracefully (return defaults) on non-Windows hosts so
the unit tests that do not need Windows can still import the package.
"""
from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import dataclass
from typing import Any

IS_WINDOWS = sys.platform == "win32"
_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0

if IS_WINDOWS:
    import winreg

    HIVES = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}


@dataclass(slots=True)
class CmdResult:
    rc: int
    out: str
    err: str

    @property
    def ok(self) -> bool:
        return self.rc == 0


def run(args: list[str], timeout: int = 30) -> CmdResult:
    """Run a command without a shell or console window; never raises."""
    try:
        p = subprocess.run(
            args, capture_output=True, timeout=timeout, creationflags=_NO_WINDOW,
            shell=False, stdin=subprocess.DEVNULL,
        )
        enc = "oem" if IS_WINDOWS else "utf-8"
        return CmdResult(p.returncode, p.stdout.decode(enc, "replace"), p.stderr.decode(enc, "replace"))
    except subprocess.TimeoutExpired:
        return CmdResult(-1, "", f"timeout after {timeout}s")
    except (OSError, ValueError) as exc:
        return CmdResult(-2, "", str(exc))


def powershell(script: str, timeout: int = 60) -> CmdResult:
    """Run a PowerShell snippet; output is forced to UTF-8 (locale independent)."""
    full = "[Console]::OutputEncoding=[Text.Encoding]::UTF8;$ProgressPreference='SilentlyContinue';" + script
    args = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", full]
    try:
        p = subprocess.run(args, capture_output=True, timeout=timeout, creationflags=_NO_WINDOW,
                           shell=False, stdin=subprocess.DEVNULL)
        return CmdResult(p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace"))
    except subprocess.TimeoutExpired:
        return CmdResult(-1, "", f"timeout after {timeout}s")
    except (OSError, ValueError) as exc:
        return CmdResult(-2, "", str(exc))


def powershell_encoded(script: str, timeout: int = 120) -> CmdResult:
    """Run a long PowerShell script via -EncodedCommand (no quoting issues). Output is forced to UTF-8."""
    import base64
    full = "[Console]::OutputEncoding=[Text.Encoding]::UTF8;$ProgressPreference='SilentlyContinue';" + script
    enc = base64.b64encode(full.encode("utf-16-le")).decode("ascii")
    try:
        p = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc],
                           capture_output=True, timeout=timeout, creationflags=_NO_WINDOW, shell=False, stdin=subprocess.DEVNULL)
        return CmdResult(p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace"))
    except subprocess.TimeoutExpired:
        return CmdResult(-1, "", f"timeout after {timeout}s")
    except (OSError, ValueError) as exc:
        return CmdResult(-2, "", str(exc))


def powershell_json(script: str, timeout: int = 60) -> Any:
    """Run PowerShell that ends in ConvertTo-Json; return parsed data or None."""
    r = powershell(script, timeout)
    if r.rc < 0 or not r.out.strip():   # PowerShell exits 1 on benign non-terminating errors; judge by output
        return None
    try:
        return json.loads(r.out)
    except json.JSONDecodeError:
        return None


def as_list(value: Any) -> list:
    """PowerShell's ConvertTo-Json collapses 1-element arrays; normalize."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def reg_get(hive: str, path: str, name: str, default: Any = None) -> Any:
    """Read one registry value (64-bit view). Returns ``default`` on any failure."""
    if not IS_WINDOWS:
        return default
    try:
        with winreg.OpenKey(HIVES[hive], path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return default


def run_bytes(args: list[str], timeout: int = 120) -> tuple[int, bytes, str]:
    """Like ``run`` but returns raw stdout bytes (for UTF-8 XML from wevtutil)."""
    try:
        p = subprocess.run(args, capture_output=True, timeout=timeout, creationflags=_NO_WINDOW,
                           shell=False, stdin=subprocess.DEVNULL)
        return p.returncode, p.stdout, p.stderr.decode("oem" if IS_WINDOWS else "utf-8", "replace")
    except subprocess.TimeoutExpired:
        return -1, b"", f"timeout after {timeout}s"
    except (OSError, ValueError) as exc:
        return -2, b"", str(exc)


def reg_exists(hive: str, path: str, name: str) -> bool:
    """True if the value exists. The value itself is never returned (used for secrets)."""
    if not IS_WINDOWS:
        return False
    try:
        with winreg.OpenKey(HIVES[hive], path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            winreg.QueryValueEx(k, name)
            return True
    except OSError:
        return False


def reg_subkeys(hive: str, path: str) -> list[str]:
    if not IS_WINDOWS:
        return []
    try:
        with winreg.OpenKey(HIVES[hive], path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            n = winreg.QueryInfoKey(k)[0]
            return [winreg.EnumKey(k, i) for i in range(n)]
    except OSError:
        return []
