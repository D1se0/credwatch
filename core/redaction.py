"""Secret redaction. The ONLY way a discovered value may enter a Finding.

Design rule: redaction reveals nothing about the value except its length
bucket. No prefix/suffix characters are kept, so partial secrets can never
leak into logs, reports or the GUI.
"""
from __future__ import annotations

import re


def redact(value: str) -> str:
    """Return a placeholder that carries no characters of ``value``."""
    n = len(value.strip())
    if n == 0:
        return "[EMPTY]"
    bucket = "short" if n < 8 else "medium" if n < 20 else "long"
    return f"[REDACTED:{bucket}]"


_ASSIGN = re.compile(r"(?i)\b(password|passwd|pwd|token|api[_-]?key|secret|credentials?|authorization)\b(\s*[:=]\s*)(\S+)")


def scrub_text(text: str) -> str:
    """Defensive last-pass scrubber for any free text headed to logs/reports."""
    return _ASSIGN.sub(lambda m: f"{m.group(1)}{m.group(2)}{redact(m.group(3))}", text)


def scrub_obj(obj):
    """Recursively scrub every string in a JSON-like structure (keeps structure valid)."""
    if isinstance(obj, str):
        return scrub_text(obj)
    if isinstance(obj, dict):
        return {k: scrub_obj(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [scrub_obj(v) for v in obj]
    return obj
