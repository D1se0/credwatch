"""Audit engine: module registry, sequential execution, progress, cancellation."""
from __future__ import annotations

import importlib
import threading
from dataclasses import dataclass, field
from typing import Callable

from core import APP_NAME, VERSION
from core.logger import get_logger
from core.models import ModuleResult, utc_now_iso
from core.permissions import is_admin
from core.risk_analyzer import ScoreResult, compute_score
from modules.base import AuditModule

log = get_logger("engine")

# (python module, class). Modules not yet present are skipped, never fatal.
MODULE_SPECS: list[tuple[str, str]] = [
    ("modules.system_info_module", "SystemInfoModule"),
    ("modules.credential_audit", "CredentialAuditModule"),
    ("modules.windows_security", "WindowsCredentialSecurityModule"),
    ("modules.authentication_audit", "AuthenticationAuditModule"),
    ("modules.password_policy", "PasswordPolicyModule"),
    ("modules.credential_exposure", "CredentialExposureModule"),
    ("modules.suspicious_configurations", "SecurityConfigurationModule"),
    ("modules.active_directory", "ActiveDirectoryModule"),
]

# progress(module_key, message, overall_percent)
EngineProgress = Callable[[str, str, int], None]


@dataclass(slots=True)
class AuditSession:
    started: str
    finished: str = ""
    elevated: bool = False
    results: list[ModuleResult] = field(default_factory=list)
    score: ScoreResult | None = None
    cancelled: bool = False

    @property
    def system(self) -> dict:
        for r in self.results:
            if r.module == "system_info":
                return r.data
        return {}

    def to_dict(self) -> dict:
        return {"tool": APP_NAME, "version": VERSION, "started": self.started, "finished": self.finished,
                "elevated": self.elevated, "cancelled": self.cancelled,
                "score": self.score.to_dict() if self.score else None,
                "modules": [r.to_dict() for r in self.results]}


def load_registry(specs: list[tuple[str, str]] = MODULE_SPECS) -> dict[str, type[AuditModule]]:
    reg: dict[str, type[AuditModule]] = {}
    for mod_name, cls_name in specs:
        try:
            cls = getattr(importlib.import_module(mod_name), cls_name)
        except (ImportError, AttributeError) as exc:
            log.warning("module %s unavailable: %s", mod_name, exc)
            continue
        reg[cls.key] = cls
    return reg


class Engine:
    def __init__(self, options: dict | None = None, registry: dict[str, type[AuditModule]] | None = None):
        self.options = options or {}
        self.registry = registry if registry is not None else load_registry()
        self.cancel_event = threading.Event()

    def available(self) -> list[tuple[str, str]]:
        return [(k, c.title) for k, c in self.registry.items()]

    def cancel(self) -> None:
        self.cancel_event.set()

    def run(self, keys: list[str] | None = None, progress: EngineProgress | None = None,
            on_result: Callable[[ModuleResult], None] | None = None) -> AuditSession:
        self.cancel_event.clear()
        selected = [k for k in (keys or list(self.registry)) if k in self.registry]
        session = AuditSession(started=utc_now_iso(), elevated=is_admin())
        total = max(len(selected), 1)
        log.info("audit started modules=%s elevated=%s", selected, session.elevated)
        for i, key in enumerate(selected):
            if self.cancel_event.is_set():
                session.cancelled = True
                break
            base = int(100 * i / total)
            if progress:
                progress(key, "starting", base)
            mod = self.registry[key](self.options)
            span = 100 // total

            def cb(msg: str, pct: int, _k=key, _b=base, _s=span) -> None:
                if progress:
                    progress(_k, msg, min(99, _b + _s * pct // 100))
            res = mod.run(cb)
            session.results.append(res)
            if on_result:
                on_result(res)
            log.info("module %s done in %.2fs error=%s findings=%d", key, res.duration_s, res.error, len(res.findings))
            if progress:
                progress(key, "done", int(100 * (i + 1) / total))
        session.finished = utc_now_iso()
        session.score = compute_score(session.results)
        return session
