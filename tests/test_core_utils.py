"""logger, winutil, permissions, settings, engine edge cases."""
import json
import logging
import sys

import pytest

import core.logger as L
from core import settings as cfg
from core.engine import AuditSession, Engine, load_registry
from core.models import ModuleResult
from core.redaction import redact, scrub_obj, scrub_text
from core.winutil import CmdResult, as_list

win_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows-only")


# ------------------------------------------------------------------ logger
@pytest.fixture
def clean_logger(monkeypatch):
    root = logging.getLogger("credwatch")
    saved = (root.handlers[:], root.filters[:], root.level, root.propagate)
    root.handlers.clear(); root.filters.clear()
    monkeypatch.setattr(L, "_CONFIGURED", False)
    yield root
    for h in root.handlers:
        h.close()
    root.handlers[:], root.filters[:], root.level, root.propagate = saved


def test_logger_json_scrubbed_idempotent(clean_logger, tmp_path):
    L.setup_logging(logging.INFO, tmp_path); L.setup_logging(logging.INFO, tmp_path)
    assert len(clean_logger.handlers) == 1
    L.get_logger("t").info("login password=Sup3rS3cret1 for %s", "bob")
    try:
        raise ValueError("token=abc12345xyz")
    except ValueError:
        L.get_logger("t").exception("boom")
    for h in clean_logger.handlers:
        h.flush()
    lines = (tmp_path / "credwatch.log").read_text(encoding="utf-8").splitlines()
    recs = [json.loads(x) for x in lines]
    assert recs[0]["level"] == "INFO" and "bob" in recs[0]["msg"]
    assert "Sup3rS3cret1" not in lines[0] and "abc12345xyz" not in lines[1] and "exc" in recs[1]


def test_logger_unwritable_dir_falls_back_to_null(clean_logger, tmp_path):
    blocker = tmp_path / "file"; blocker.write_text("x")
    L.setup_logging(logging.INFO, blocker / "sub")
    assert isinstance(clean_logger.handlers[0], logging.NullHandler)
    L.get_logger("t").info("must not raise")


# ------------------------------------------------------------------ winutil
def test_as_list_and_cmdresult():
    assert as_list(None) == [] and as_list({"a": 1}) == [{"a": 1}] and as_list([1, 2]) == [1, 2]
    assert CmdResult(0, "", "").ok and not CmdResult(1, "", "").ok


@win_only
def test_run_variants():
    from core.winutil import powershell, powershell_json, run, run_bytes
    assert run(["cmd", "/c", "echo", "hi"]).out.strip() == "hi"
    assert run(["definitely_not_a_program_xyz"]).rc == -2
    assert run(["ping", "-n", "6", "127.0.0.1"], timeout=1).rc == -1
    rc, out, _ = run_bytes(["cmd", "/c", "echo", "x"]); assert rc == 0 and b"x" in out
    assert run_bytes(["definitely_not_a_program_xyz"])[0] == -2 and run_bytes(["ping", "-n", "6", "127.0.0.1"], timeout=1)[0] == -1
    assert powershell("Write-Output 'é✓'").out.strip() == "é✓"                     # UTF-8, locale independent
    assert powershell("Start-Sleep 5", timeout=1).rc == -1
    assert powershell_json("@{a=1;b='x'} | ConvertTo-Json") == {"a": 1, "b": "x"}
    assert powershell_json("'not json'") is None and powershell_json("") is None
    assert powershell_json("Write-Error 'x'; @{ok=1} | ConvertTo-Json") == {"ok": 1}    # non-terminating errors tolerated


@win_only
def test_registry_helpers():
    from core.winutil import reg_exists, reg_get, reg_subkeys
    nt = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    assert reg_get("HKLM", nt, "CurrentBuild").isdigit() and reg_get("HKLM", nt, "NoSuchValue", "dflt") == "dflt"
    assert reg_exists("HKLM", nt, "ProductName") and not reg_exists("HKLM", nt, "NoSuchValue")
    assert reg_get("HKLM", r"SOFTWARE\NoSuchKey", "x") is None and reg_subkeys("HKLM", r"SOFTWARE\NoSuchKey") == []
    assert "Windows NT" in " ".join(reg_subkeys("HKLM", r"SOFTWARE\Microsoft"))


# ------------------------------------------------------------------ permissions
@win_only
def test_permissions(monkeypatch):
    import ctypes
    import core.permissions as P
    assert isinstance(P.is_admin(), bool) and {"enabled", "admin_prompt_text"} <= set(P.uac_status())
    monkeypatch.setattr(P, "run", lambda a, t=30: CmdResult(0, '"SeDebugPrivilege","Depurar programas","Deshabilitada"\n"bad row"\n', ""))
    assert P.current_privileges() == [{"name": "SeDebugPrivilege", "state": "Deshabilitada"}]
    monkeypatch.setattr(P, "run", lambda a, t=30: CmdResult(1, "", "x"))
    assert P.current_privileges() == []
    calls = []
    monkeypatch.setattr(ctypes.windll.shell32, "ShellExecuteW", lambda *a: calls.append(a) or 42, raising=False)
    assert P.relaunch_as_admin(["C:\\a b\\app.exe", "--x"]) is True
    assert calls[0][1] == "runas" and calls[0][2] == "C:\\a b\\app.exe" and "--x" in calls[0][3]
    monkeypatch.setattr(ctypes.windll.shell32, "ShellExecuteW", lambda *a: 5, raising=False)    # user declined UAC
    assert P.relaunch_as_admin(["app.exe"]) is False


# ------------------------------------------------------------------ settings
def test_settings_validation(tmp_path):
    p = tmp_path / "s.json"
    p.write_text(json.dumps({"auth_hours": "oops", "scan_paths": "not-a-list", "max_files": 5000, "evil_key": 1, "fail_threshold": True}))
    s = cfg.load(p)
    assert s["auth_hours"] == cfg.DEFAULTS["auth_hours"] and s["scan_paths"] == [] and s["max_files"] == 5000 and "evil_key" not in s
    assert s["fail_threshold"] == cfg.DEFAULTS["fail_threshold"]        # bool is not accepted as int
    p.write_text("[1,2]"); assert cfg.load(p) == cfg.DEFAULTS
    assert cfg.load(tmp_path / "missing.json") == cfg.DEFAULTS
    assert cfg.engine_options({**cfg.DEFAULTS}).get("paths") is None
    cfg.save({"auth_hours": 5, "unknown": 1}, tmp_path / "n" / "s.json")
    assert "unknown" not in json.loads((tmp_path / "n" / "s.json").read_text())


# ------------------------------------------------------------------ engine
def test_registry_skips_missing_modules():
    reg = load_registry([("modules.nope", "X"), ("modules.base", "Nope"), ("modules.system_info_module", "SystemInfoModule")])
    assert list(reg) == ["system_info"]


def test_engine_unknown_keys_callbacks_and_session():
    from modules.base import AuditModule
    from core.models import Finding, Severity

    class M(AuditModule):
        key, title = "m", "M"
        def collect(self, r): r.findings.append(Finding("1", "t", "d", Severity.HIGH))

    eng = Engine(registry={"m": M})
    s = eng.run(["nope"]); assert s.results == [] and s.score.score == 100
    got = []
    s = eng.run(["m", "nope"], progress=lambda k, m, p: got.append((k, m, p)), on_result=lambda r: got.append(r.module))
    assert s.system == {} and "m" in got and ("m", "starting", 0) in got
    d = s.to_dict(); assert d["tool"] == "CREDWATCH" and d["score"]["score"] == 92 and d["modules"][0]["module"] == "m"
    assert eng.available() == [("m", "M")]


def test_session_system_property():
    s = AuditSession(started="t", results=[ModuleResult("x", "X"), ModuleResult("system_info", "S", data={"hostname": "h"})])
    assert s.system == {"hostname": "h"}


# ------------------------------------------------------------------ redaction fuzz
def test_redaction_never_leaks_and_never_crashes():
    import random
    rnd = random.Random(1234)
    alphabet = "abcXYZ0123456789!@#$%^&*()_+-=[]{};:'\",.<>/?\\| \t\u00e9\u4e2d"
    for _ in range(3000):
        val = "".join(rnd.choice(alphabet[:46]) for _ in range(rnd.randint(1, 40))).strip() or "x"
        assert len(set(val)) < 2 or val not in redact(val)
        out = scrub_text("".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 60))) + f" password={val}")
        assert isinstance(out, str)
    obj = {"a": ["token=abcdefg1", {"b": ("secret: zzzzzzz9", 3)}], "n": None}
    out = scrub_obj(obj)
    assert "abcdefg1" not in str(out) and "zzzzzzz9" not in str(out) and out["n"] is None


# ------------------------------------------------------------------ portable mode / paths
def test_portable_mode_keeps_everything_beside_the_exe(tmp_path, monkeypatch):
    from core import paths
    from modules.canary_credentials import default_lab_dir
    monkeypatch.setattr(paths, "app_dir", lambda: tmp_path)
    monkeypatch.setenv("APPDATA", str(tmp_path / "appdata")); monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    assert not paths.portable()
    assert cfg.settings_path() == tmp_path / "appdata" / "CREDWATCH" / "settings.json"
    assert L.log_dir() == tmp_path / "local" / "CREDWATCH" / "logs" and default_lab_dir() == tmp_path / "local" / "CREDWATCH" / "lab"
    (tmp_path / "portable.flag").write_text("")
    assert paths.portable()
    assert cfg.settings_path() == tmp_path / "data" / "settings.json"
    assert L.log_dir() == tmp_path / "data" / "logs" and default_lab_dir() == tmp_path / "data" / "lab"


def test_app_dir_in_frozen_build_is_the_exe_folder(monkeypatch, tmp_path):
    from core import paths
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "CREDWATCH.exe"))
    assert paths.app_dir() == tmp_path.resolve()


# ------------------------------------------------------------------ regressions found by CI on a hosted runner
def test_network_interfaces_drop_null_addresses(monkeypatch):
    """CI: an adapter without gateway made PowerShell emit [null]; ', '.join([None]) crashed the System page."""
    import core.system_info as si
    monkeypatch.setattr(si, "powershell_json", lambda *a, **k: [{"name": "Eth", "status": "Up", "mac": "00", "ipv4": ["10.0.0.5", None], "gateway": [None]},
                                                               {"name": "Lo", "status": "Up", "mac": None, "ipv4": None, "gateway": None}])
    nets = si.network_interfaces()
    assert nets[0]["ipv4"] == ["10.0.0.5"] and nets[0]["gateway"] == [] and nets[1]["ipv4"] == []
