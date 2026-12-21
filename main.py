"""CREDWATCH entry point.

    CREDWATCH.exe                      -> GUI
    CREDWATCH.exe --cli [--modules a,b] [--out report.json|.csv] [--hours N]
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import traceback

from core import APP_NAME, VERSION
from core.logger import get_logger, setup_logging


def attach_console() -> None:
    """A windowed (no-console) EXE has no stdout/stderr. For CLI use, attach to the parent console if there is one."""
    if sys.stdout is not None and sys.stderr is not None:
        return
    import os
    if os.name == "nt":
        import ctypes
        if ctypes.windll.kernel32.AttachConsole(-1):          # ATTACH_PARENT_PROCESS
            sys.stdout = open("CONOUT$", "w", encoding="utf-8")
            sys.stderr = open("CONOUT$", "w", encoding="utf-8")
            return
    sys.stdout = sys.stdout or open(os.devnull, "w")
    sys.stderr = sys.stderr or open(os.devnull, "w")


def fatal(exc: BaseException) -> None:
    """Last-resort startup failure: log it and tell the user without a console."""
    try:
        get_logger("main").error("fatal startup error: %s", "".join(traceback.format_exception(type(exc), exc, exc.__traceback__)))
    except Exception:  # noqa: BLE001
        pass
    msg = f"{APP_NAME} could not start:\n\n{type(exc).__name__}: {exc}\n\nDetails were written to the log folder."
    if "--cli" in sys.argv or sys.stdout is None or not sys.stdout.isatty() and "--smoke" in " ".join(sys.argv):
        print(msg, file=sys.stderr)     # command-line use: never block a script/SSH session with a dialog
        return
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, msg, APP_NAME, 0x10)
    except Exception:  # noqa: BLE001
        print(msg, file=sys.stderr)


def run_cli(args: argparse.Namespace) -> int:
    from core.engine import Engine
    from core.models import Status
    from core import report_manager
    opts: dict = {"hours": args.hours}
    if args.paths:
        opts["paths"] = args.paths.split(";")
    if args.demo:
        from core.demo_data import build_demo_session
        s = build_demo_session()
        for r in s.results:
            print(f"{r.module:22} {len(r.findings):3d} results {sum(f.status is Status.FAIL for f in r.findings):3d} issues {r.duration_s:5.1f}s")
        print(f"Score: {s.score.score}/100 ({s.score.grade})  [DEMO DATA - fictitious]")
        if args.out:
            from core import report_manager
            print("Report:", report_manager.save(s, args.out))
        return 0
    eng = Engine(opts)
    keys = args.modules.split(",") if args.modules else None
    try:
        s = eng.run(keys, progress=lambda k, m, p: print(f"[{p:3d}%] {k}: {m}", file=sys.stderr) if m == "done" else None)
    except Exception as exc:  # noqa: BLE001 - CLI must fail with a message and a non-zero exit code
        get_logger("main").error("cli audit failed: %s", exc)
        print(f"Error: audit failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    for r in s.results:
        bad = sum(f.status is Status.FAIL for f in r.findings)
        print(f"{r.module:22} {len(r.findings):3d} results {bad:3d} issues {r.duration_s:5.1f}s" + (f"  ERROR {r.error}" if r.error else ""))
    print(f"Score: {s.score.score}/100 ({s.score.grade})")
    from core import mitre
    ex = mitre.exposure([f.to_dict() for r in s.results for f in r.findings])
    print(f"ATT&CK: {ex['techniques']} technique(s) exposed across {ex['tactic_count']} tactic(s)")
    baseline = None
    if args.compare:
        from core import compare
        try:
            baseline = compare.load(args.compare)
        except (OSError, ValueError) as exc:
            print(f"Error: cannot read baseline {args.compare}: {exc}", file=sys.stderr)
            return 1
        print("\n".join(compare.summary_lines(compare.diff_reports(baseline, json.loads(report_manager.to_json(s))))))
    if args.out:
        try:
            print("Report:", report_manager.save(s, args.out, baseline))
        except (OSError, ValueError) as exc:
            print(f"Error: cannot write report to {args.out}: {exc}", file=sys.stderr)
            return 1
    return 0


def run_gui(smoke_seconds: float = 0, smoke_audit: bool = False, demo: bool = False) -> int:
    from PySide6.QtWidgets import QApplication, QMessageBox
    from interface.dashboard import MainWindow
    from interface.styles import apply_theme
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    apply_theme(app)
    log = get_logger("main")

    def hook(et, ev, tb) -> None:
        log.error("unhandled exception: %s", "".join(traceback.format_exception(et, ev, tb)))
        QMessageBox.critical(None, APP_NAME, f"Unexpected error: {et.__name__}: {ev}\nDetails were written to the log.")
    sys.excepthook = hook
    state = None
    if demo:
        from interface.state import AppState
        state = AppState()
        state.load_demo()
    win = MainWindow(state)
    win.show()
    if smoke_audit:        # end-to-end self-test of the real GUI: full audit in the worker thread, exit 0 only if all modules ran
        from PySide6.QtCore import QTimer
        state = win.state

        def finish(code: int) -> None:
            win.close(); app.exit(code)

        def on_running(running: bool) -> None:
            if running:
                return
            ok = len(state.results) == len(state.titles) and not any(r.error for r in state.results.values())
            sc = state.score()
            log.info("smoke-audit %s: modules=%d/%d score=%s", "ok" if ok else "FAILED", len(state.results), len(state.titles), sc.score if sc else None)
            QTimer.singleShot(int(smoke_seconds * 1000), lambda: finish(0 if ok else 1))   # optional hold, e.g. to take a screenshot
        state.running_changed.connect(on_running)
        QTimer.singleShot(0, state.start)
        QTimer.singleShot(240_000, lambda: (log.error("smoke-audit timeout"), finish(3)))
    elif smoke_seconds:    # self-test: keep the real window open briefly, then quit cleanly
        from PySide6.QtCore import QTimer
        QTimer.singleShot(int(smoke_seconds * 1000), lambda: (log.info("smoke test ok: window shown %.1fs", smoke_seconds), win.close(), app.quit()))
    return app.exec()


def main() -> int:
    attach_console()
    ap = argparse.ArgumentParser(prog=APP_NAME, description="Windows credential exposure & security auditor (offline, read-only).")
    ap.add_argument("--cli", action="store_true", help="run headless and print a summary")
    ap.add_argument("--modules", help="comma-separated module keys")
    ap.add_argument("--out", help="write report (.json or .csv)")
    ap.add_argument("--paths", help="semicolon-separated folders for the credential audit (default: user profile, Public, Temp)")
    ap.add_argument("--compare", metavar="BASELINE.json", help="compare with a previous JSON report (new / resolved / worse findings, score delta)")
    ap.add_argument("--demo", action="store_true", help="use a fictitious demo session (GUI or --cli): training, presentations, sample reports; audits nothing")
    ap.add_argument("--hours", type=int, default=168, help="authentication analysis range in hours")
    ap.add_argument("--smoke", type=float, metavar="SECONDS", help="open the GUI for N seconds and exit 0 (self-test)")
    ap.add_argument("--smoke-audit", action="store_true", help="GUI self-test: run a full audit, exit 0 if every module ran (--smoke N holds the window N s afterwards)")
    ap.add_argument("--version", action="version", version=f"{APP_NAME} {VERSION}")
    args = ap.parse_args()
    setup_logging(logging.INFO)
    if args.cli:
        return run_cli(args)
    try:
        import PySide6  # noqa: F401
    except ImportError:
        print(f"{APP_NAME} console edition has no GUI. Use --cli (see --help), or run CREDWATCH.exe for the graphical interface.", file=sys.stderr)
        return 2
    return run_gui(args.smoke or 0, args.smoke_audit, args.demo)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except BaseException as exc:  # noqa: BLE001
        fatal(exc)
        sys.exit(1)
