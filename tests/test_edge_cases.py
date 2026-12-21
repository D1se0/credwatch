"""Edge cases for scanners, event analysis, canaries, password policy and the GUI."""
import os
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from core.models import Finding, Severity, Status
from core.winutil import CmdResult
from modules import authentication_audit as au
from modules import canary_credentials as cc
from modules import credential_audit as ca
from modules import password_policy as pp
from modules.credential_exposure import CredentialExposureModule

win_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows-only")
T0 = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)   # a Monday


# ------------------------------------------------------------------ credential scanner
def test_scanner_encodings_long_lines_and_authorization(tmp_path):
    (tmp_path / "u16.ini").write_bytes("password=Sup3rSecret99\n".encode("utf-16"))
    (tmp_path / "long.json").write_text('{"x": "' + "a" * 5000 + '", "api_key": "AKIA1234567890"}')
    (tmp_path / "beyond.json").write_text("x" * (ca.LINE_LIMIT + 10) + ' password="hidden-too-far"')
    (tmp_path / "hdr.txt").write_text("Authorization: Bearer abcdefghijklmnop\nAuthorization: Basic dXNlcjpwYXNz1234\nAuthorization: Bearer\n")
    (tmp_path / "multi.env").write_text("password=abcdef12 token=ghijkl34\n")
    (tmp_path / "big.json").write_text("password=abcdefgh\n" * 100000)           # > 1 MB: skipped
    hits, st = ca.scan_roots([tmp_path])
    by = {Path(h.path).name: [x for x in hits if x.path == h.path] for h in hits}
    assert len(by["u16.ini"]) == 1 and by["long.json"][0].kind == "api_key"
    assert "beyond.json" not in by and "big.json" not in by                        # documented limits
    assert [h.kind for h in by["hdr.txt"]] == ["authorization", "authorization"]  # bare 'Bearer' ignored
    assert len(by["multi.env"]) == 2


def test_scanner_limits_and_findings_cap(tmp_path):
    for i in range(5):
        (tmp_path / f"f{i}.env").write_text("password=abcdefgh1\n")
    hits, st = ca.scan_roots([tmp_path], max_files=2)
    assert st["truncated"] and st["files_scanned"] == 2
    hits, _ = ca.scan_roots([tmp_path])
    f = ca.build_findings(hits, limit=3)
    assert len(f) == 4 and f[-1].status is Status.INFO and "More files" in f[-1].title
    r = ca.CredentialAuditModule({"paths": [str(tmp_path)], "max_files": 1}).run()
    assert any(x.id == "CW-CRED-998" for x in r.findings)
    r = ca.CredentialAuditModule({"paths": [str(tmp_path / "nothing")]}).run()
    assert r.findings[0].id == "CW-CRED-000" and r.findings[0].status is Status.PASS


def test_scanner_depth_and_default_roots(tmp_path, monkeypatch):
    d = tmp_path
    for i in range(4):
        d = d / f"d{i}"
    d.mkdir(parents=True); (d / "deep.env").write_text("password=abcdefgh1")
    assert list(ca.iter_files([tmp_path], max_depth=2)) == [] and len(list(ca.iter_files([tmp_path]))) == 1
    monkeypatch.setenv("USERPROFILE", str(tmp_path)); monkeypatch.setenv("PUBLIC", str(tmp_path / "pub")); monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    roots = [str(r) for r in ca.default_roots()]
    assert str(tmp_path) in roots and str(tmp_path / "la" / "Temp") in roots and "C:\\inetpub" in roots


def test_scanner_fuzz_never_crashes_and_never_returns_values():
    rnd = random.Random(7)
    chars = "abcdefPASSWORDtoken=:\"'<>/ \t-_$%{}[]@!0123456789\u00e9"
    for _ in range(4000):
        line = "".join(rnd.choice(chars) for _ in range(rnd.randint(0, 120)))
        for kind, key, red in ca.scan_line(line):
            assert red.startswith("[REDACTED:") or red == "[EMPTY]" and kind in ca.KIND_BASE


# ------------------------------------------------------------------ authentication events
def ev(i, eid=4625, user="admin", ip="45.33.32.156", sec=0, **kw):
    return au.AuthEvent(eid, T0 + timedelta(seconds=sec), user, "PC", ip, kw.pop("lt", "3"), **kw)


def test_bruteforce_thresholds_and_window():
    assert not [f for f in au.analyze([ev(i, sec=i) for i in range(9)])[0] if f.status is Status.FAIL]          # 9 < 10
    assert [f for f in au.analyze([ev(i, sec=i) for i in range(10)])[0] if f.status is Status.FAIL]            # exactly 10
    slow = [ev(i, sec=i * 70) for i in range(12)]                                                              # 12 over 14 minutes: never 10 in 10 min
    assert not [f for f in au.analyze(slow)[0] if f.status is Status.FAIL]
    big = [ev(i, sec=i) for i in range(60)]
    assert au.analyze(big)[0][0].severity is Severity.CRITICAL                                                  # >= 5x threshold
    assert au._max_window([], timedelta(minutes=1)) == (0, None)


def test_local_and_machine_failures_group_by_user_only():
    events = [ev(i, ip="-", user="victim", sec=i) for i in range(12)] + [ev(i, user="PC$", sec=i) for i in range(30)]
    f, stats = au.analyze(events)
    assert [x.title for x in f if x.status is Status.FAIL] == ["Repeated failed logons for account 'victim'"]
    assert stats["failed_by_ip"] == {} and stats["failed_total"] == 12


def test_user_targeted_with_success_is_critical_and_misc_detections():
    events = [ev(i, ip=f"198.51.100.{i}", user="ceo", sec=i) for i in range(10)] + [au.AuthEvent(4624, T0 + timedelta(minutes=1), "ceo", "PC", "10.0.0.9", "10")]
    f, _ = au.analyze(events)
    assert any("'ceo'" in x.title and x.severity is Severity.CRITICAL for x in f)
    wide = [au.AuthEvent(4648, T0, "svc", target=f"adm@srv{i}", sid="S-1-5-21-1-2-3-1100") for i in range(6)]
    f, _ = au.analyze(wide)
    assert any("Explicit credentials" in x.title for x in f)
    f, _ = au.analyze([au.AuthEvent(4624, T0, "bob", ip="not-an-ip", logon_type="2")])        # invalid IP must not crash
    assert not any("public" in x.title for x in f)
    sat = datetime(2026, 6, 6, 12, 0, tzinfo=timezone.utc)                                    # weekend midday
    f, _ = au.analyze([au.AuthEvent(4624, sat, "bob", ip="10.0.0.1", logon_type="2")])
    assert any("outside working hours" in x.title for x in f)


def test_parse_xml_edge_cases():
    ns = "xmlns='http://schemas.microsoft.com/win/2004/08/events/event'"
    notime = f"<Event {ns}><System><EventID>4624</EventID></System></Event>"
    nosys = f"<Event {ns}></Event>"
    e4740 = (f"<Event {ns}><System><EventID>4740</EventID><TimeCreated SystemTime='2026-06-01T10:00:00.1234567Z'/></System>"
             "<EventData><Data Name='TargetUserName'>bob</Data><Data Name='TargetDomainName'>WS01</Data></EventData></Event>")
    e4648 = (f"<Event {ns}><System><EventID>4648</EventID><TimeCreated SystemTime='2026-06-01T10:00:00Z'/></System><EventData>"
             "<Data Name='SubjectUserName'>a</Data><Data Name='TargetUserName'>b</Data><Data Name='TargetServerName'>srv</Data></EventData></Event>")
    out = au.parse_events_xml(notime + nosys + e4740 + e4648)
    assert [(e.id, e.user, e.ip, e.target) for e in out] == [(4740, "bob", "WS01", ""), (4648, "a", "", "b@srv")]


def test_query_events_errors_truncation_and_bad_xml(monkeypatch):
    xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4624</EventID>"
           "<TimeCreated SystemTime='2026-06-01T10:00:00Z'/></System></Event>")

    def fake(args, timeout=120):
        eid = int(args[3].split("EventID=")[1].split(")")[0])
        return {4624: (0, (xml * 2).encode(), ""), 4625: (5, b"", "Access is denied."), 4648: (0, b"<broken", ""),
                4672: (0, b"", ""), 4740: (0, b"", "")}[eid]
    monkeypatch.setattr(au, "run_bytes", fake)
    events, errors, trunc = au.query_events(24, 2)
    assert len(events) == 2 and trunc[4624] is True and trunc[4672] is False
    assert any("Access is denied" in e for e in errors) and any("unreadable event XML" in e for e in errors)


def test_auth_module_paths(monkeypatch):
    monkeypatch.setattr(au, "query_events", lambda h, c, ids=None: ([], ["EventID 4624: Access is denied."], {}))
    r = au.AuthenticationAuditModule().run()
    assert r.findings[0].status is Status.ERROR and "Administrator" in r.findings[0].recommendation
    monkeypatch.setattr(au, "query_events", lambda h, c, ids=None: ([], [], {}))
    assert au.AuthenticationAuditModule().run().findings[0].id == "CW-AUTH-001"
    monkeypatch.setattr(au, "query_events", lambda h, c, ids=None: ([au.AuthEvent(4624, T0, "bob", ip="10.0.0.1", logon_type="3")], [], {4624: True}))
    r = au.AuthenticationAuditModule({"hours": 2}).run()
    assert r.findings[0].id == "CW-AUTH-000" and r.data["truncated"] == {"4624": True} and r.data["hours"] == 2


# ------------------------------------------------------------------ canaries / exposure
def test_canary_edge_cases(tmp_path):
    assert not cc._inside(tmp_path / "lab", tmp_path / "other") and cc._inside(tmp_path, tmp_path / "a" / ".." / "b")
    assert cc.load_manifest(tmp_path) is None
    (tmp_path / cc.MANIFEST).write_text("{bad"); assert cc.load_manifest(tmp_path) is None and cc.cleanup(tmp_path) == 0
    big = tmp_path / "big.txt"; big.write_text((cc.CANARY_PASSWORD + "\n") * 100000)
    (tmp_path / "ok.txt").write_text(f"x\n{cc.MARK_USER}=lab\n")
    hits = cc.scan_canaries([tmp_path])
    assert [Path(h.path).name for h in hits] == ["ok.txt"] and hits[0].marker == cc.MARK_USER                    # > 1 MB skipped
    assert cc.scan_canaries([tmp_path], max_files=1) == [] or len(cc.scan_canaries([tmp_path], max_files=1)) <= 1


def _set_acl(folder: Path, *grants: str) -> None:
    """Replace the folder's ACL with: current user full control + the given icacls grants (by SID, so it is locale independent)."""
    import subprocess
    from core.system_info import current_user
    sid = current_user()["sid"]                        # the SID works on workgroup, domain and any language ("WORKGROUP\\user" does not resolve)
    assert sid and sid.startswith("S-1-"), f"could not determine the current user's SID: {sid!r}"
    cmd = ["icacls", str(folder), "/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F", *grants]
    r = subprocess.run(cmd, capture_output=True, text=True)
    assert r.returncode == 0, f"icacls failed: {r.stdout} {r.stderr}"


@win_only
@pytest.mark.host_specific          # depends on how PowerShell reads ACLs on the host (Get-Acl returns nothing on GitHub runners)
@pytest.mark.parametrize("grants,expected", [
    ([], []),                                                              # owner only
    (["/grant", "*S-1-1-0:(OI)(CI)R"], ["Everyone"]),
    (["/grant", "*S-1-5-32-545:(OI)(CI)RX"], ["Users"]),
    (["/grant", "*S-1-5-11:(OI)(CI)M"], ["Authenticated Users"]),
    (["/grant", "*S-1-5-4:(OI)(CI)RX"], ["Interactive users"]),
    (["/grant", "*S-1-1-0:(OI)(CI)W"], []),                                # write-only is not read access
    (["/deny", "*S-1-1-0:(OI)(CI)R"], []),                                 # deny entries never count as exposure
    (["/grant", "*S-1-1-0:(OI)(CI)R", "/grant", "*S-1-5-32-545:(OI)(CI)R"], ["Everyone", "Users"]),
])
def test_broad_readers_reports_exactly_the_grants_we_set(tmp_path, grants, expected):
    """Deterministic: builds its own ACLs, so it does not depend on the Windows image (C:\\Windows, Public...)."""
    folder = tmp_path / "acl"; folder.mkdir()
    _set_acl(folder)
    if grants:
        import subprocess
        r = subprocess.run(["icacls", str(folder), *grants], capture_output=True, text=True)
        assert r.returncode == 0, f"icacls failed: {r.stdout} {r.stderr}"
    got = cc.broad_readers(folder)
    if got != sorted(expected):
        import subprocess
        dump = subprocess.run(["icacls", str(folder)], capture_output=True, text=True).stdout
        raw = subprocess.run(["powershell", "-NoProfile", "-Command", f"(Get-Acl -LiteralPath '{folder}').Access | Format-List IdentityReference,FileSystemRights,AccessControlType | Out-String"],
                             capture_output=True, text=True)
        raw = f"{raw.stdout}\n[stderr] {raw.stderr}\n[rc] {raw.returncode}"
        pytest.fail(f"grants={grants} expected={sorted(expected)} got={got}\n--- icacls:\n{dump}\n--- Get-Acl:\n{raw}")
    assert got == sorted(expected)


@win_only
@pytest.mark.host_specific
def test_broad_readers_is_robust_to_quotes_and_missing_paths(tmp_path):
    quote = tmp_path / "it's"; quote.mkdir(); _set_acl(quote, "/grant", "*S-1-1-0:(OI)(CI)R")
    assert cc.broad_readers(quote) == ["Everyone"]              # a single quote in the path must not break the PowerShell command
    assert cc.broad_readers(tmp_path / "does-not-exist") == []


def test_exposure_outside_lab_and_missed_detection(tmp_path, monkeypatch):
    stray = tmp_path / "Downloads"; stray.mkdir()
    (stray / "copy.txt").write_text(f"{cc.MARK_PASS}={cc.CANARY_PASSWORD}\n")
    r = CredentialExposureModule({"lab_dir": str(tmp_path / "lab"), "extra_roots": [str(stray)]}).run()
    out = [f for f in r.findings if "outside lab template" in f.title]
    assert len(out) == 1 and out[0].severity is Severity.HIGH and out[0].status is Status.INFO
    import modules.credential_exposure as ce
    monkeypatch.setattr(ce, "scan_roots", lambda roots, **kw: ([], {}))
    r = CredentialExposureModule({"lab_dir": str(tmp_path / "lab")}).run()
    miss = [f for f in r.findings if f.id == "CW-EXP-900"][0]
    assert miss.status is Status.FAIL and len(miss.evidence) == len(cc.TEMPLATES)


# ------------------------------------------------------------------ password policy
def _fake_secedit(monkeypatch, text, rc=0):
    def fake(args, timeout=30):
        if rc == 0:
            with open(args[3], "wb") as fh:
                fh.write(text.encode("utf-16"))
        return CmdResult(rc, "", "")
    monkeypatch.setattr(pp, "run", fake)


def test_secedit_parsing(monkeypatch):
    _fake_secedit(monkeypatch, "[Unicode]\nUnicode=yes\n[System Access]\nMinimumPasswordLength = 12\nPasswordComplexity = 1\nNote = abc\n[Registry Values]\nX = 1\n")
    assert pp._read_secedit() == {"MinimumPasswordLength": 12, "PasswordComplexity": 1, "Note": "abc"}
    _fake_secedit(monkeypatch, "", rc=1); assert pp._read_secedit() is None


@win_only
def test_netapi_fallback_real_and_source_selection(monkeypatch):
    p = pp._read_netapi()
    assert {"MinimumPasswordLength", "LockoutBadCount", "PasswordHistorySize"} <= set(p) and all(isinstance(v, int) for v in p.values())
    monkeypatch.setattr(pp, "_read_secedit", lambda: None)
    assert pp.read_policy()[1] == "netapi"
    monkeypatch.setattr(pp, "_read_netapi", lambda: None)
    assert pp.read_policy() == (None, "unavailable")
    r = pp.PasswordPolicyModule().run()
    assert r.findings[0].status is Status.ERROR and r.error is None


def test_policy_boundaries():
    def ev(**kw):
        return {f.id: f for f in pp.evaluate_policy(kw)}
    assert ev(MinimumPasswordLength=7)["CW-PWD-001"].severity is Severity.HIGH
    assert ev(MinimumPasswordLength=10)["CW-PWD-001"].severity is Severity.MEDIUM and ev(MinimumPasswordLength=14)["CW-PWD-001"].status is Status.PASS
    assert ev(MaximumPasswordAge=365)["CW-PWD-003"].status is Status.PASS and ev(MaximumPasswordAge=366)["CW-PWD-003"].status is Status.FAIL
    assert ev(MaximumPasswordAge=0)["CW-PWD-003"].status is Status.FAIL
    assert ev(PasswordHistorySize=0)["CW-PWD-005"].severity is Severity.MEDIUM and ev(PasswordHistorySize=12)["CW-PWD-005"].severity is Severity.LOW
    assert ev(LockoutBadCount=10)["CW-PWD-006"].status is Status.PASS and ev(LockoutBadCount=11)["CW-PWD-006"].status is Status.FAIL
    assert ev(LockoutBadCount=5, LockoutDuration=-1)["CW-PWD-007"].status is Status.PASS       # locked until admin unlocks
    assert ev(LockoutBadCount=5, LockoutDuration=14)["CW-PWD-007"].status is Status.FAIL
    assert ev(PasswordComplexity=0, MinimumPasswordLength=20)["CW-PWD-002"].severity is Severity.LOW
    assert pp.evaluate_policy({}) == []


def test_accounts_age_and_bad_dates():
    assert pp._age_days(None) is None and pp._age_days("garbage") is None
    old = (datetime.now(timezone.utc) - timedelta(days=500)).isoformat()
    f = {x.id: x for x in pp.evaluate_accounts([{"Name": "a", "Enabled": True, "PasswordRequired": True, "PwdExpires": None, "PwdLastSet": old}])}
    assert f["CW-PWD-012"].status is Status.FAIL and f["CW-PWD-011"].status is Status.FAIL and f["CW-PWD-010"].status is Status.PASS


def test_policy_module_reduced_coverage_for_standard_user(monkeypatch):
    monkeypatch.setattr(pp, "read_policy", lambda: ({"MinimumPasswordLength": 14}, "netapi"))
    monkeypatch.setattr(pp, "is_admin", lambda: False)
    monkeypatch.setattr(pp, "local_users", lambda: [])
    f = pp.PasswordPolicyModule().run().findings
    assert any(x.id == "CW-PWD-ERR1" and "Run as Administrator" in x.description for x in f)


# ------------------------------------------------------------------ reports with hostile content
def test_reports_with_hostile_unicode_and_control_chars():
    import csv
    import io
    from core.engine import AuditSession
    from core.models import ModuleResult
    from core.report_html import to_html
    from core.report_manager import to_csv, to_json
    from core.risk_analyzer import compute_score
    from tests.test_reports import _Check
    nasty = "A\u0000B\u202e\r\n<b>x</b>&amp; \"q\" 'r' \u4e2d\u6587 " + "L" * 20000
    f = Finding("CW-N-1", nasty, nasty, Severity.MEDIUM, evidence=[nasty, "=cmd|' /C calc'!A0"], impact=nasty, recommendation=nasty, reference=nasty)
    f.module = "m"
    s = AuditSession(started=nasty, finished="bad", results=[ModuleResult("m", nasty, [f])]); s.score = compute_score(s.results)
    h = to_html(s)
    p = _Check(); p.feed(h)
    assert not p.errors and "<b>x</b>" not in h
    rows = list(csv.reader(io.StringIO(to_csv(s))))
    assert len(rows) == 2 and len(rows[1]) == 10
    assert '"title"' in to_json(s) or '"title": ' in to_json(s)
