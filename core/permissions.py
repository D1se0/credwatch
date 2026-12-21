"""Privilege and UAC detection (read-only)."""
from __future__ import annotations

import csv
import io

from core.winutil import IS_WINDOWS, reg_get, run

_UAC = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
_ADMIN_PROMPT = {
    0: "Elevate without prompting", 1: "Prompt for credentials on secure desktop",
    2: "Prompt for consent on secure desktop", 3: "Prompt for credentials",
    4: "Prompt for consent", 5: "Prompt for consent for non-Windows binaries",
}


def is_admin() -> bool:
    """True when the current process token is elevated."""
    if not IS_WINDOWS:
        return False
    import ctypes
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def current_privileges() -> list[dict]:
    """Privileges of the current token via ``whoami /priv`` (names + state)."""
    r = run(["whoami", "/priv", "/fo", "csv", "/nh"])
    out = []
    if r.ok:
        for row in csv.reader(io.StringIO(r.out)):
            if len(row) >= 3:
                out.append({"name": row[0], "state": row[2]})
    return out


def uac_status() -> dict:
    """UAC configuration from the registry."""
    enable = reg_get("HKLM", _UAC, "EnableLUA")
    prompt = reg_get("HKLM", _UAC, "ConsentPromptBehaviorAdmin")
    return {
        "enabled": None if enable is None else bool(enable),
        "admin_prompt_behavior": prompt,
        "admin_prompt_text": _ADMIN_PROMPT.get(prompt, "unknown"),
        "secure_desktop": reg_get("HKLM", _UAC, "PromptOnSecureDesktop"),
        "filter_admin_token": reg_get("HKLM", _UAC, "FilterAdministratorToken"),
    }


def relaunch_as_admin(argv: list[str]) -> bool:
    """Ask Windows (UAC prompt) to start a new elevated instance. User-initiated only. Returns True if launched."""
    if not IS_WINDOWS:
        return False
    import ctypes
    import subprocess
    params = subprocess.list2cmdline(argv)
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", argv[0], params, None, 1)
    return rc > 32
