"""Core data model shared by every CREDWATCH module.

A module never returns free-form text: it returns a ``ModuleResult`` holding
``Finding`` objects. Reports, the GUI and the risk analyzer all consume only
these types, which keeps modules independent from presentation.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL").index(self.value)


class Status(str, Enum):
    """Outcome of a single check."""
    FAIL = "FAIL"          # weakness present: counts toward the score
    PASS = "PASS"          # control verified OK (shown in green)
    ERROR = "ERROR"        # check could not run (e.g. missing privileges)
    INFO = "INFO"          # informational only


@dataclass(slots=True)
class Finding:
    """One audit result. ``evidence`` must never contain real secrets."""
    id: str                       # stable id, e.g. "CW-PWD-001"
    title: str
    description: str
    severity: Severity
    status: Status = Status.FAIL
    evidence: list[str] = field(default_factory=list)   # already redacted
    impact: str = ""
    recommendation: str = ""
    reference: str = ""           # e.g. "CIS Win11 1.1.4", "MITRE T1003.001"
    module: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["status"] = self.status.value
        return d


@dataclass(slots=True)
class ModuleResult:
    module: str
    title: str
    findings: list[Finding] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)  # structured, non-secret data
    started: str = ""
    duration_s: float = 0.0
    error: str | None = None      # set when the whole module failed

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module, "title": self.title,
            "findings": [f.to_dict() for f in self.findings],
            "data": self.data, "started": self.started,
            "duration_s": round(self.duration_s, 3), "error": self.error,
        }


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
