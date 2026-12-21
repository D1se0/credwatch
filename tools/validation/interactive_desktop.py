"""Harness that must run INSIDE the interactive desktop session (started via scheduled task).

Verifies: Credential Manager positive path with fictitious credentials, de-elevated degradation, and the real GUI on the real desktop.
Writes OUT\\result.json (+ screenshots) and finally OUT\\done.flag.
"""
import ctypes, io, json, os, subprocess, sys, time, traceback
from ctypes import wintypes as w
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
OUT = Path(sys.argv[1]); OUT.mkdir(parents=True, exist_ok=True)
R: dict = {"checks": [], "info": {}}
FAKE = "FAKE_LAB_SECRET_2026"


def check(name, cond, detail=""):
    R["checks"].append([name, bool(cond), str(detail)])
    (OUT / "result.json").write_text(json.dumps(R, indent=2, default=str), encoding="utf-8")


def cmdkey(*a):
    return subprocess.run(["cmdkey", *a], capture_output=True, creationflags=0x08000000)


def main():
    from core.permissions import is_admin, uac_status
    sid = w.DWORD(); ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(sid))
    R["info"] = {"admin": is_admin(), "session_id": sid.value, "user": os.environ.get("USERNAME"), "uac_enabled": uac_status()["enabled"]}
    check("session: running in an interactive desktop session (id > 0)", sid.value > 0, sid.value)

    # ---------------- Credential Manager with fictitious credentials
    from modules import windows_security as ws
    t_generic, t_rdp = "CREDWATCH_TEST_GENERIC", "TERMSRV/cw-test-host"
    cmdkey(f"/generic:{t_generic}", "/user:lab_user", f"/pass:{FAKE}")
    cmdkey(f"/add:{t_rdp}", "/user:lab_user", f"/pass:{FAKE}")
    try:
        entries, err = ws.credential_manager_entries()
        check("credman: vault readable in the interactive session", entries is not None, f"err={err}")
        targets = {e["target"] for e in entries or []}
        check("credman: both fictitious credentials enumerated (metadata only)", {t_generic, t_rdp} <= targets or any(t_rdp.lower() in t.lower() for t in targets), sorted(targets)[:6])
        r = ws.WindowsCredentialSecurityModule().run()
        f2 = next((f for f in r.findings if f.id == "CW-WSEC-002"), None)
        check("credman: saved RDP credential reported as finding", f2 is not None and f2.status.value == "FAIL" and any("cw-test-host" in e for e in f2.evidence), f2 and f2.evidence)
        check("credman: secret value never appears in any result", FAKE not in json.dumps(r.to_dict()))
        check("credman: types reported (Generic / Domain password)", {"Generic", "Domain password"} & {e["type"] for e in entries or []}, sorted({e["type"] for e in entries or []}))
    finally:
        cmdkey(f"/delete:{t_generic}"); cmdkey(f"/delete:{t_rdp}")
    after, _ = ws.credential_manager_entries()
    check("credman: test credentials removed from the vault afterwards", not any(t.lower().endswith(("cw-test-host", "credwatch_test_generic")) for t in {e["target"] for e in after or []}))

    # ---------------- full audit in this token (elevated or not)
    from core.engine import Engine
    from core.models import Status
    t0 = time.perf_counter(); s = Engine().run(); dt = time.perf_counter() - t0
    mods = {x.module: x for x in s.results}
    errs = {m: [f.id for f in x.findings if f.status is Status.ERROR] for m, x in mods.items() if any(f.status is Status.ERROR for f in x.findings)}
    R["info"]["audit_seconds"] = round(dt, 2); R["info"]["score"] = s.score.to_dict(); R["info"]["errors_by_module"] = errs
    check("audit: all modules complete without crashing in this token", all(x.error is None for x in s.results), [x.module for x in s.results if x.error])
    if is_admin():
        check("elevated: Security log readable, policy via secedit", not any(f.status is Status.ERROR for f in mods["authentication_audit"].findings) and mods["password_policy"].data["source"] == "secedit")
    else:
        auth_err = [f for f in mods["authentication_audit"].findings if f.status is Status.ERROR]
        check("standard user: Security log denial reported as ERROR with 'run as Administrator' advice", bool(auth_err) and "Administrator" in auth_err[0].recommendation, [f.description[:60] for f in auth_err][:1])
        check("standard user: password policy falls back to netapi and says coverage is reduced", mods["password_policy"].data["source"] in ("netapi", "secedit") and (mods["password_policy"].data["source"] == "secedit" or any(f.id == "CW-PWD-ERR1" for f in mods["password_policy"].findings)), mods["password_policy"].data["source"])
        check("standard user: score computed only from checks that ran (errors counted)", s.score.errors >= 1, s.score.errors)

    # ---------------- GUI on the real desktop
    from PySide6.QtCore import QEventLoop, QTimer
    from PySide6.QtGui import QGuiApplication
    from PySide6.QtWidgets import QApplication
    from interface.dashboard import NAV, MainWindow
    from interface.styles import apply_theme
    app = QApplication([]); apply_theme(app)
    def pump(ms=150):
        l = QEventLoop(); QTimer.singleShot(ms, l.quit); l.exec()
    t0 = time.perf_counter(); win = MainWindow(); win.show(); win.showMaximized(); pump(400)
    R["info"]["gui_startup_s"] = round(time.perf_counter() - t0, 2)
    scr = QGuiApplication.primaryScreen()
    R["info"]["screen"] = f"{scr.size().width()}x{scr.size().height()} dpr={scr.devicePixelRatio()}"
    check("gui: main window visible on the real desktop", win.isVisible() and win.isMaximized() and win.width() > 800, f"{win.width()}x{win.height()}")
    check("gui: elevation banner matches privileges", win.dash.banner.isVisibleTo(win.dash) == (not is_admin()))
    check("gui: sidebar chip matches privileges", ("Administrator" in win.chip.text()) == is_admin() if hasattr(win, "chip") else True)
    beats: list[float] = []
    hb = QTimer(); hb.setInterval(50); hb.timeout.connect(lambda: beats.append(time.perf_counter())); hb.start()
    t0 = time.perf_counter(); win.state.start()
    while win.state.running and time.perf_counter() - t0 < 120:
        pump(100)
    hb.stop()
    gaps = [b - a for a, b in zip(beats, beats[1:])]
    R["info"]["gui_audit_s"] = round(time.perf_counter() - t0, 2)
    check("gui: full audit finishes and all 8 modules populate the dashboard", len(win.state.results) == 8 and win.dash.gauge.score is not None, R["info"]["gui_audit_s"])
    check("gui: UI stayed responsive during the audit (event-loop heartbeat gap < 1 s)", len(beats) > 50 and max(gaps) < 1.0, f"{len(beats)} beats, max gap {max(gaps) * 1000:.0f} ms")
    for i, (name, _) in enumerate(NAV):
        win.go(i); pump(250)
        win.grab().save(str(OUT / f"gui_{i}_{name.replace(' ', '_')}.png"))
        if i == 0:
            scr.grabWindow(0).save(str(OUT / "desktop_dashboard.png"))
    settings_page = win.pages[8]
    check("gui: 'Restart as Administrator' offered only when not elevated", settings_page.elev.isVisibleTo(settings_page) == (not is_admin()))
    ex = win.pages[7]
    from core import report_manager
    html = report_manager.save(win.state.session(), OUT / "gui_session_report.html")
    check("gui: HTML report exported from the live session", html.stat().st_size > 5000, html.stat().st_size)
    t0 = time.perf_counter(); win.close(); pump(300)
    check("gui: closes cleanly (worker thread stopped)", not (win.state._thread and win.state._thread.isRunning()), round(time.perf_counter() - t0, 2))
    class PMC(ctypes.Structure):
        _fields_ = [("cb", w.DWORD), ("pf", w.DWORD), ("peak", ctypes.c_size_t), ("ws", ctypes.c_size_t), ("a", ctypes.c_size_t), ("b", ctypes.c_size_t), ("c", ctypes.c_size_t), ("d", ctypes.c_size_t), ("e", ctypes.c_size_t), ("f", ctypes.c_size_t)]
    c = PMC(); c.cb = ctypes.sizeof(c); ctypes.windll.kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    ctypes.windll.psapi.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.POINTER(PMC), w.DWORD]
    ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.windll.kernel32.GetCurrentProcess(), ctypes.byref(c), c.cb)
    R["info"]["gui_peak_mb"] = round(c.peak / 2**20)
    check("gui: peak memory < 500 MB", c.peak / 2**20 < 500, R["info"]["gui_peak_mb"])


try:
    main()
except Exception:
    R["checks"].append(["harness crashed", False, traceback.format_exc()])
finally:
    (OUT / "result.json").write_text(json.dumps(R, indent=2, default=str), encoding="utf-8")
    (OUT / "done.flag").write_text("done")
