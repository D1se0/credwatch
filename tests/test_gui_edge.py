"""GUI edge cases: extreme widget values, worker failure, settings/export/confirm flows (dialogs are stubbed)."""
import os
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="GUI tests run on Windows")
os.environ.setdefault("QT_QPA_PLATFORM", "windows")

from PySide6.QtCore import QEventLoop, QTimer  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from core import settings as cfg  # noqa: E402
from core.engine import Engine  # noqa: E402
from core.models import Finding, Severity, Status  # noqa: E402
from interface import components as comp  # noqa: E402
from interface import dialogs, pages  # noqa: E402
from interface.dashboard import MainWindow  # noqa: E402
from interface.state import AppState  # noqa: E402
from interface.styles import apply_theme, score_color  # noqa: E402


@pytest.fixture(scope="module")
def app():
    a = QApplication.instance() or QApplication([])
    apply_theme(a)
    return a


def pump(ms=100):
    loop = QEventLoop(); QTimer.singleShot(ms, loop.quit); loop.exec()


def wait_idle(state, timeout_s=120):
    for _ in range(timeout_s * 10):
        if not state.running:
            return
        pump(50)
    raise AssertionError("did not finish")


@pytest.fixture
def win(app, tmp_path, monkeypatch):
    monkeypatch.setattr(cfg, "settings_path", lambda: tmp_path / "settings.json")
    w = MainWindow(AppState(settings={**cfg.DEFAULTS, "lab_dir": str(tmp_path / "lab"), "scan_paths": [str(tmp_path)]}))
    w.show(); pump(100)
    yield w
    w.close()


def test_widgets_paint_with_extreme_values(app):
    g = comp.ScoreGauge(); g.resize(200, 200)
    for sc in (None, 0, 1, 50, 100):
        g.set_score(sc, "Grade"); g.grab()
    bar = comp.SeverityBar(); bar.resize(400, 60)
    for counts in ({}, {"CRITICAL": 0}, {"HIGH": 10**6, "LOW": 1}, {"INFO": 3}):
        bar.set_counts(counts); bar.grab()
    ch = comp.BarChart(); ch.resize(500, 160)
    for data in ([], [("a", 0)] * 24, [(f"{i:02d}", i * 1000) for i in range(24)], [("x", 5)]):
        ch.set_data(data); ch.grab()
    rl = comp.RankList("t")
    rl.set_items({}); rl.set_items({f"u{i}": i + 1 for i in range(20)}); rl.set_items({"<b>x</b>": 0})
    kv = comp.KVCard("t"); kv.set_rows([("a", True), ("b", False), ("c", None), ("d", ""), ("e", 0, "ok"), ("f", "x", "bad"), ("g", "<i>y</i>", "warn")])
    assert score_color(80) != score_color(60) != score_color(10)


def test_findings_panel_and_html_are_safe_with_hostile_text(app):
    p = comp.FindingsPanel(); p.resize(900, 500)
    hostile = "<script>alert(1)</script><img src=x>"
    p.set_findings([])
    assert p.proxy.rowCount() == 0 and "No findings" in p.detail.toPlainText()
    f = Finding("CW-X-1", hostile, hostile, Severity.HIGH, evidence=[hostile], impact=hostile, recommendation=hostile, reference=hostile)
    f.module = "m"
    p.set_findings([f, Finding("CW-X-2", "ok", "d", Severity.INFO, Status.PASS)])
    p.table.selectRow(0)
    html = p.detail.toHtml()
    assert "<script" not in html.lower() and "alert(1)" in p.detail.toPlainText()          # shown as text, not executed/parsed
    for i in range(p.status.count()):
        p.status.setCurrentIndex(i)
        for j in range(p.sev.count()):
            p.sev.setCurrentIndex(j)
    p.grab()


def test_worker_failure_is_reported_not_crashing(win, monkeypatch):
    errors = []
    win.state.error.disconnect()
    win.state.error.connect(errors.append)
    monkeypatch.setattr(Engine, "run", lambda self, *a, **k: (_ for _ in ()).throw(RuntimeError("engine exploded")))
    win.state.start(["system_info"]); wait_idle(win.state)
    assert errors == ["RuntimeError: engine exploded"] and not win.state.running
    monkeypatch.undo()


def test_shutdown_while_running_is_clean(win):
    win.state.start(); pump(100)
    win.state.shutdown()
    assert not win.state._thread.isRunning()


def test_settings_page_save_and_failure(win, monkeypatch, tmp_path):
    sp = win.pages[9]
    msgs = []
    monkeypatch.setattr(dialogs, "info", lambda *a: msgs.append(("info", a[2])))
    monkeypatch.setattr(dialogs, "error", lambda *a: msgs.append(("error", a[2])))
    sp.hours.setValue(24); sp.thr.setValue(20); sp.lab.setText(str(tmp_path / "mylab")); sp.max_files.setValue(7000)
    monkeypatch.setattr(dialogs, "choose_dir", lambda *a: str(tmp_path))
    sp._add(); assert sp.paths.count() == 2
    sp._save()
    saved = cfg.load(tmp_path / "settings.json")
    assert saved["auth_hours"] == 24 and saved["fail_threshold"] == 20 and saved["lab_dir"].endswith("mylab") and saved["max_files"] == 7000 and msgs[-1][0] == "info"
    monkeypatch.setattr(cfg, "save", lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")))
    sp._save(); assert msgs[-1] == ("error", "Could not save settings: disk full")
    monkeypatch.setattr(dialogs, "choose_dir", lambda *a: None)
    n = sp.paths.count(); sp._add(); assert sp.paths.count() == n
    sp.state.elevated = False; sp.refresh()
    assert sp.elev.isVisibleTo(sp) and "standard rights" in sp.priv_lbl.text()
    sp.state.elevated = True; sp.refresh(); assert "Administrator rights" in sp.priv_lbl.text()


def test_exposure_confirmation_flow(win, monkeypatch, tmp_path):
    page = win.pages[5]
    monkeypatch.setattr(dialogs, "confirm", lambda *a, **k: False)
    page.run(); page.cleanup()
    assert not win.state.running and not (tmp_path / "lab").exists()
    monkeypatch.setattr(dialogs, "confirm", lambda *a, **k: True)
    page.run(); wait_idle(win.state)
    assert (tmp_path / "lab" / ".credwatch_lab.json").exists() and page.cov.value.text() == "8/8"
    page.cleanup(); wait_idle(win.state)
    texts = [page.lab.grid.itemAt(i).widget().text() for i in range(page.lab.grid.count())]
    assert not (tmp_path / "lab").exists() and "8 file(s) removed" in texts and page.cov.value.text() == "–"


def test_reports_page_export_flow(win, monkeypatch, tmp_path):
    rp = win.pages[8]
    assert all(not b.isEnabled() for b in rp.btns)                  # nothing to export yet
    win.state.start(["password_policy"]); wait_idle(win.state)
    assert all(b.isEnabled() for b in rp.btns)
    exts = [b.text() for b in rp.btns]
    assert exts == ["Export HTML", "Export JSON", "Export CSV", "Export MD"]
    monkeypatch.setattr(dialogs, "choose_export_path", lambda parent, ext: str(tmp_path / f"out{ext}"))
    for ext in (".html", ".json", ".csv", ".md"):
        rp.export(ext)
        assert (tmp_path / f"out{ext}").stat().st_size > 300 and str(tmp_path) in rp.last.text()
    assert rp.open_btn.text() == "Open folder"
    rp.export(".html"); assert rp.open_btn.text() == "Open report"
    errs = []
    monkeypatch.setattr(dialogs, "error", lambda *a: errs.append(a[2]))
    monkeypatch.setattr(dialogs, "choose_export_path", lambda parent, ext: str(tmp_path / "x.exe"))
    rp.export(".exe"); assert errs and "unsupported" in errs[0]
    monkeypatch.setattr(dialogs, "choose_export_path", lambda parent, ext: None)
    rp.export(".html")                                               # user cancelled: nothing happens


def test_pages_survive_partial_and_failed_results(win):
    from core.models import ModuleResult
    st = win.state
    st.results["authentication_audit"] = ModuleResult("authentication_audit", "A", [], data={}, error="boom")
    st.results["password_policy"] = ModuleResult("password_policy", "P", [], data={})
    st.results["credential_exposure"] = ModuleResult("credential_exposure", "E", [], data={"removed": 3})
    st.results["system_info"] = ModuleResult("system_info", "S", [], data={})
    st.changed.emit(); pump(100)
    assert "module error" in win.dash.mod_rows["authentication_audit"][1].text()
    assert win.pages[5].cov.value.text() == "–"
    for i in range(10):
        win.go(i); pump(20); win.grab()


def test_system_page_tolerates_null_gateway_and_one_broken_page_does_not_stop_the_others(win, monkeypatch):
    from core.models import ModuleResult
    win.state.results["system_info"] = ModuleResult("system_info", "S", [], data={"hostname": "h", "windows": {}, "memory": {}, "user": {}, "uac": {}, "firewall": {}, "defender": {},
                                                                                 "network": [{"name": "Eth", "status": "Up", "ipv4": [None], "gateway": [None, None]}], "privileges": []})
    win.pages[1].refresh()                                   # used to raise TypeError
    calls = []
    monkeypatch.setattr(win.pages[1], "refresh", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    monkeypatch.setattr(win.pages[2], "refresh", lambda: calls.append("cred"))
    win._refresh_all()                                       # page 1 explodes, page 2 must still refresh
    assert calls == ["cred"]
