"""Contract every audit module implements."""
from __future__ import annotations

import time
from abc import ABC, abstractmethod
from typing import Callable

from core.models import Finding, ModuleResult, utc_now_iso  # noqa: F401

ProgressCb = Callable[[str, int], None]   # (message, percent 0-100)


class AuditModule(ABC):
    """Subclasses set ``key``/``title`` and implement ``collect``.

    ``run`` wraps collect() so a crashing module yields an ERROR result
    instead of taking down the engine or GUI.
    """
    key: str = ""
    title: str = ""
    requires_admin: bool = False

    def __init__(self, options: dict | None = None):
        self.options = options or {}
        self.progress: ProgressCb = lambda msg, pct: None

    @abstractmethod
    def collect(self, result: ModuleResult) -> None:
        """Populate ``result.findings`` / ``result.data``. Read-only."""

    def run(self, progress: ProgressCb | None = None) -> ModuleResult:
        if progress:
            self.progress = progress
        res = ModuleResult(module=self.key, title=self.title, started=utc_now_iso())
        t0 = time.perf_counter()
        try:
            self.collect(res)
            for f in res.findings:
                f.module = self.key
        except Exception as exc:  # noqa: BLE001 - isolation boundary by design
            res.error = f"{type(exc).__name__}: {exc}"
        res.duration_s = time.perf_counter() - t0
        return res


def check(fid: str, title: str, passed: bool, severity, description: str, *, evidence=None,
          impact: str = "", recommendation: str = "", reference: str = "", pass_note: str = ""):
    """Build a PASS/FAIL finding. A PASS is shown as INFO severity (never penalized)."""
    from core.models import Finding, Severity, Status
    return Finding(
        id=fid, title=title, severity=Severity.INFO if passed else severity,
        status=Status.PASS if passed else Status.FAIL,
        description=(pass_note or f"Verified: {title}.") if passed else description,
        evidence=list(evidence or []), impact="" if passed else impact,
        recommendation="" if passed else recommendation, reference=reference)
