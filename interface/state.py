"""Application state shared by all pages + background audit worker (UI thread never runs audits)."""
from __future__ import annotations

from datetime import datetime

from PySide6.QtCore import QObject, QThread, Signal

from core import settings as cfg
from core.engine import AuditSession, Engine
from core.logger import get_logger
from core.models import ModuleResult, utc_now_iso
from core.permissions import is_admin
from core.risk_analyzer import ScoreResult, compute_score

log = get_logger("ui")


class _Worker(QObject):
    progress = Signal(str, str, int)
    result = Signal(object)
    done = Signal(object)
    failed = Signal(str)

    def __init__(self, engine: Engine, keys: list[str]):
        super().__init__()
        self.engine, self.keys = engine, keys

    def run(self) -> None:
        try:
            s = self.engine.run(self.keys, progress=lambda k, m, p: self.progress.emit(k, m, p),
                                on_result=lambda r: self.result.emit(r))
            self.done.emit(s)
        except Exception as exc:  # noqa: BLE001 - last-resort guard for the thread
            log.exception("audit worker crashed")
            self.failed.emit(f"{type(exc).__name__}: {exc}")


class AppState(QObject):
    changed = Signal()                  # results updated
    progress = Signal(str, str, int)    # module, message, overall percent
    running_changed = Signal(bool)
    error = Signal(str)

    def __init__(self, settings: dict | None = None):
        super().__init__()
        self.settings = settings if settings is not None else cfg.load()
        self.results: dict[str, ModuleResult] = {}
        self.titles: dict[str, str] = {k: t for k, t in Engine().available()}
        self.running = False
        self.running_keys: list[str] = []
        self.last_run: datetime | None = None
        self.elevated = is_admin()
        self.demo = False
        self._engine: Engine | None = None
        self._thread: QThread | None = None
        self._worker: _Worker | None = None

    # -- queries
    def all_results(self) -> list[ModuleResult]:
        order = list(self.titles)
        return [self.results[k] for k in order if k in self.results]

    def score(self) -> ScoreResult | None:
        rs = self.all_results()
        return compute_score(rs) if rs else None

    def session(self) -> AuditSession:
        s = AuditSession(started=min((r.started for r in self.results.values()), default=utc_now_iso()),
                         finished=utc_now_iso(), elevated=self.elevated, results=self.all_results())
        s.score = compute_score(s.results)
        return s

    # -- control
    def load_demo(self) -> None:
        """Fill the state with the fictitious demo session (no real audit is possible in demo mode)."""
        from core.demo_data import build_demo_session
        sess = build_demo_session()
        self.demo, self.elevated = True, True
        self.results = {r.module: r for r in sess.results}
        self.last_run = datetime.now()
        self.changed.emit()

    def start(self, keys: list[str] | None = None, extra: dict | None = None) -> bool:
        if self.demo:
            self.error.emit("Demo mode: the data shown is fictitious and no audit is run. Start CREDWATCH without --demo to audit this machine.")
            return False
        if self.running:
            return False
        keys = keys or list(self.titles)
        opts = {**cfg.engine_options(self.settings), **(extra or {})}
        self._engine = Engine(opts)
        self._thread = QThread()
        self._worker = _Worker(self._engine, keys)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.progress.connect(self.progress)
        self._worker.result.connect(self._on_result)
        self._worker.done.connect(self._on_done)
        self._worker.failed.connect(self._on_failed)
        self.running, self.running_keys = True, keys
        self.running_changed.emit(True)
        self._thread.start()
        return True

    def cancel(self) -> None:
        if self._engine:
            self._engine.cancel()

    def shutdown(self) -> None:
        self.cancel()
        if self._thread and self._thread.isRunning():
            self._thread.quit()
            self._thread.wait(15000)

    # -- slots (UI thread)
    def _on_result(self, res: ModuleResult) -> None:
        self.results[res.module] = res
        self.last_run = datetime.now()
        self.changed.emit()

    def _finish(self) -> None:
        self.running = False
        if self._thread:
            self._thread.quit()
            self._thread.wait(5000)
        self.running_changed.emit(False)
        self.changed.emit()

    def _on_done(self, _session) -> None:
        self._finish()

    def _on_failed(self, msg: str) -> None:
        self._finish()
        self.error.emit(msg)
