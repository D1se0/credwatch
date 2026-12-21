"""Structured (JSON-lines) logging with a secret scrubber on every record."""
from __future__ import annotations

import json
import logging
import os
from logging.handlers import RotatingFileHandler
from pathlib import Path

from core.redaction import scrub_text

_CONFIGURED = False


class _ScrubFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = scrub_text(record.getMessage())
        record.args = ()
        return True


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {"ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"), "level": record.levelname,
                   "logger": record.name, "msg": record.getMessage()}
        if record.exc_info:
            payload["exc"] = scrub_text(self.formatException(record.exc_info))
        return json.dumps(payload, ensure_ascii=False)


def log_dir() -> Path:
    from core import paths
    return paths.local_dir() / "logs"


def setup_logging(level: int = logging.INFO, directory: Path | None = None) -> None:
    """Idempotent. Logs stay local; there is no network handler."""
    global _CONFIGURED
    if _CONFIGURED:
        return
    root = logging.getLogger("credwatch")
    root.setLevel(level)
    root.addFilter(_ScrubFilter())
    d = directory or log_dir()
    try:
        d.mkdir(parents=True, exist_ok=True)
        h: logging.Handler = RotatingFileHandler(d / "credwatch.log", maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    except OSError:
        h = logging.NullHandler()
    h.setFormatter(_JsonFormatter())
    h.addFilter(_ScrubFilter())
    root.addHandler(h)
    root.propagate = False
    _CONFIGURED = True


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"credwatch.{name}")
