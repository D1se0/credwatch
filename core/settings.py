"""User settings stored in a visible JSON file (%APPDATA%\\CREDWATCH\\settings.json). No registry, no hidden state."""
from __future__ import annotations

import json
import os
from pathlib import Path

DEFAULTS: dict = {"scan_paths": [], "auth_hours": 168, "lab_dir": "", "max_files": 30000, "fail_threshold": 10}


def settings_path() -> Path:
    from core import paths
    return paths.settings_dir() / "settings.json"


def load(path: Path | None = None) -> dict:
    p = path or settings_path()
    data = dict(DEFAULTS)
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            data.update({k: raw[k] for k in DEFAULTS if k in raw and type(raw[k]) is type(DEFAULTS[k])})
    except (OSError, json.JSONDecodeError):
        pass
    return data


def save(data: dict, path: Path | None = None) -> None:
    p = path or settings_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({k: data.get(k, v) for k, v in DEFAULTS.items()}, indent=2), encoding="utf-8")


def engine_options(s: dict) -> dict:
    """Translate settings into the option names modules read."""
    o: dict = {"hours": s["auth_hours"], "max_files": s["max_files"], "fail_threshold": s["fail_threshold"]}
    if s["scan_paths"]:
        o["paths"] = list(s["scan_paths"])
    if s["lab_dir"]:
        o["lab_dir"] = s["lab_dir"]
    return o
