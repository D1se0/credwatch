"""Active Directory module, Kerberos event analysis, MITRE mapping, baseline comparison, demo mode, report additions."""
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from core import compare, mitre, report_manager
from core.demo_data import build_demo_session
from core.engine import AuditSession
from core.models import Finding, ModuleResult, Severity, Status
from core.risk_analyzer import compute_score
from modules import active_directory as ad
from modules import authentication_audit as au

win_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows-only")
NOW = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
ROOT = Path(__file__).resolve().parent.parent


def days(n):
    return (NOW - timedelta(days=n)).isoformat()


def strong():
    return {"domain_dn": "DC=corp,DC=example", "domain": {"functional_level": 7, "forest_level": 7, "machine_account_quota": 0,
            "policy": {"MinimumPasswordLength": 14, "PasswordHistorySize": 24, "pwd_properties": 1, "MaximumPasswordAge": 90, "MinimumPasswordAge": 1,
                       "LockoutBadCount": 5, "LockoutDuration": 30, "ResetLockoutCount": 30}},
            "counts": {"users": 50, "enabled_users": 40, "computers": 11}, "kerberoastable": [], "asrep_roastable": [], "passwd_notreq": [], "pwd_never_expires_priv": [],
            "reversible_pwd": [], "des_only": [], "unconstrained": [], "constrained_t2a4d": [], "priv_stale": [], "krbtgt": [{"name": "krbtgt", "pwd_last_set": days(30)}],
            "guest_enabled": [], "admin500": [{"name": "Administrator", "last_logon": days(400)}], "old_os": [], "dcs": [{"name": "DC1$"}],
            "groups": {"Domain Admins": {"count": 2, "members": ["a", "b"]}, "Enterprise Admins": {"count": 0, "members": []}, "Schema Admins": {"count": 0, "members": []},
                       "Account Operators": {"count": 0, "members": []}, "Server Operators": {"count": 0, "members": []}, "Print Operators": {"count": 0, "members": []},
                       "Backup Operators": {"count": 0, "members": []}, "Protected Users": {"count": 2, "members": ["a", "b"]},
                       "Pre-Windows 2000 Compatible Access": {"count": 1, "members": ["S-1-5-11"]}},
            "laps": {"legacy_schema": False, "windows_schema": True, "computers_with_laps": 10}, "trusts": [], "cas": [], "fgpp": 0}


def by_id(fs):
    return {f.id: f for f in fs}


# ------------------------------------------------------------------ AD evaluation
def test_ad_strong_domain_has_no_failures():
    fs = ad.evaluate_ad(strong(), NOW)
    assert [f.id for f in fs if f.status is Status.FAIL] == []
    assert by_id(fs)["CW-AD-001"].status is Status.INFO


def test_ad_weak_domain_flags_each_risk_with_exact_severity():
    d = strong()
    d["domain"]["machine_account_quota"] = 10
    d["domain"]["policy"].update(MinimumPasswordLength=7, LockoutBadCount=0)
    d["kerberoastable"] = [{"name": "svc_sql", "spn_sample": "MSSQLSvc/x", "pwd_last_set": days(900), "admin_count": 1}]
    d["asrep_roastable"] = {"name": "u1"}                       # PowerShell collapses 1-element arrays into a bare object
    d["passwd_notreq"] = [{"name": "k1"}]; d["reversible_pwd"] = [{"name": "r1"}]; d["des_only"] = [{"name": "d1"}]
    d["pwd_never_expires_priv"] = [{"name": "adm", "pwd_last_set": days(500)}]
    d["priv_stale"] = [{"name": "old", "last_logon": days(300)}]; d["guest_enabled"] = [{"name": "Guest"}]
    d["unconstrained"] = [{"name": "APP$"}]; d["old_os"] = [{"name": "X$", "os": "Windows 2003"}]
    d["krbtgt"] = [{"name": "krbtgt", "pwd_last_set": days(700)}]
    d["domain"]["functional_level"] = 3
    d["groups"]["Domain Admins"] = {"count": 12, "members": ["x"] * 12}; d["groups"]["Enterprise Admins"] = {"count": 3, "members": ["a"]}
    d["groups"]["Backup Operators"] = {"count": 1, "members": ["bk"]}; d["groups"]["Protected Users"] = {"count": 0, "members": []}
    d["groups"]["Pre-Windows 2000 Compatible Access"] = {"count": 2, "members": ["S-1-5-11", "S-1-1-0"]}
    d["laps"] = {"legacy_schema": False, "windows_schema": False, "computers_with_laps": 0}
    d["trusts"] = [{"name": "ext.example", "attributes": 0, "direction": 3, "type": 2}]
    f = by_id(ad.evaluate_ad(d, NOW))
    want = {"CW-ADP-001": "HIGH", "CW-ADP-006": "HIGH", "CW-AD-010": "MEDIUM", "CW-AD-011": "MEDIUM", "CW-AD-012": "MEDIUM", "CW-AD-013": "LOW", "CW-AD-020": "HIGH",
            "CW-AD-021": "HIGH", "CW-AD-022": "HIGH", "CW-AD-023": "MEDIUM", "CW-AD-024": "HIGH", "CW-AD-025": "MEDIUM", "CW-AD-026": "MEDIUM", "CW-AD-027": "HIGH",
            "CW-AD-030": "HIGH", "CW-AD-040": "HIGH", "CW-AD-041": "MEDIUM", "CW-AD-042": "MEDIUM", "CW-AD-043": "MEDIUM", "CW-AD-044": "HIGH", "CW-AD-045": "MEDIUM", "CW-AD-046": "HIGH"}
    for fid, sev in want.items():
        assert (f[fid].status, f[fid].severity.value) == (Status.FAIL, sev), fid
    assert "svc_sql" in " ".join(f["CW-AD-020"].evidence) and "PRIVILEGED" in " ".join(f["CW-AD-020"].evidence)


def test_kerberoast_severity_depends_on_privilege_and_password_age():
    d = strong(); d["kerberoastable"] = [{"name": "s1", "spn_sample": "x", "pwd_last_set": days(100)}]
    assert by_id(ad.evaluate_ad(d, NOW))["CW-AD-020"].severity is Severity.MEDIUM
    d["kerberoastable"][0]["pwd_last_set"] = days(400)
    assert by_id(ad.evaluate_ad(d, NOW))["CW-AD-020"].severity is Severity.HIGH


def test_laps_coverage_and_levels():
    d = strong(); d["laps"]["computers_with_laps"] = 3
    assert by_id(ad.evaluate_ad(d, NOW))["CW-AD-042"].severity is Severity.LOW          # schema present, coverage low
    d["domain"]["functional_level"] = 6
    assert by_id(ad.evaluate_ad(d, NOW))["CW-AD-043"].severity is Severity.LOW
    assert ad._lvl(None) == "unknown" and ad._lvl(7) == "2016" and ad._lvl("x") == "unknown"


def test_dc_hardening():
    weak = by_id(ad.evaluate_dc_hardening({"ldap_signing": 1, "channel_binding": None, "full_secure_channel": 0, "vulnerable_allowlist": True,
                                           "smb_signing_required": 0, "spooler": {"Status": "Running", "StartType": "Automatic"}}))
    assert weak["CW-AD-052"].severity is Severity.CRITICAL and all(weak[i].status is Status.FAIL for i in ("CW-AD-050", "CW-AD-051", "CW-AD-052", "CW-AD-053", "CW-AD-054"))
    ok = ad.evaluate_dc_hardening({"ldap_signing": 2, "channel_binding": 2, "full_secure_channel": None, "vulnerable_allowlist": False, "smb_signing_required": 1,
                                   "spooler": {"Status": "Stopped", "StartType": "Disabled"}})
    assert all(f.status is Status.PASS for f in ok)


def test_sysvol_scan_finds_gpp_password_redacts_and_never_returns_it(tmp_path):
    secret = "edBSHOwhZLTjt/QS9FeIcJ83mjWA98gw9guKOhJOdcqh+ZGMeXOsQbCpZ3xUjTLfCuNH8pG5aSVYdYw/NglVmQ"
    pol = tmp_path / "Policies" / "{31B2F340}" / "Machine" / "Preferences" / "Groups"; pol.mkdir(parents=True)
    (pol / "Groups.xml").write_text(f'<Groups><User name="x"><Properties action="U" cpassword="{secret}" userName="local_admin"/></User></Groups>')
    (pol / "Empty.xml").write_text('<Groups><User><Properties cpassword=""/></User></Groups>')
    (tmp_path / "scripts").mkdir(); (tmp_path / "scripts" / "map.bat").write_text("net use z: \\\\fs\\x /user:corp\\svc password=Winter2022x\n")
    res = ad.scan_sysvol("corp.example", base=tmp_path)
    assert len(res["cpassword"]) == 1 and res["cpassword"][0][0].endswith("Groups.xml") and res["gpp_files"] == 1
    fs = ad.evaluate_sysvol(res)
    blob = json.dumps([f.to_dict() for f in fs]) + str(res)
    assert secret not in blob and "Winter2022x" not in blob
    f = by_id(fs)
    assert f["CW-AD-060"].status is Status.FAIL and f["CW-AD-060"].severity is Severity.CRITICAL and any(x.id.startswith("CW-ADS-") for x in fs)
    assert ad.scan_sysvol("x", base=tmp_path / "missing") is None
    assert ad.evaluate_sysvol(None)[0].status is Status.ERROR


def test_ad_module_paths(monkeypatch):
    role = {"role": "workstation", "is_dc": False, "dns_domain": "", "domain_joined": False}
    monkeypatch.setattr(ad, "host_role", lambda: role)
    r = ad.ActiveDirectoryModule().run()
    assert r.error is None and r.findings[0].status is Status.INFO and "not domain-joined" in r.findings[0].title
    role.update(domain_joined=True, role="server")
    monkeypatch.setattr(ad, "collect_ad_data", lambda *a, **k: (None, "LDAP unreachable"))
    r = ad.ActiveDirectoryModule().run()
    assert r.findings[0].status is Status.ERROR and "LDAP unreachable" in r.findings[0].description
    fresh = strong(); fresh["krbtgt"][0]["pwd_last_set"] = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()   # the module uses the real clock
    monkeypatch.setattr(ad, "collect_ad_data", lambda *a, **k: (fresh, ""))
    monkeypatch.setattr(ad, "scan_sysvol", lambda dns: {"cpassword": [], "script_hits": [], "gpp_files": 0, "script_files": 0})
    r = ad.ActiveDirectoryModule().run()
    assert r.error is None and r.data["users"] == 50 and not [f for f in r.findings if f.status is Status.FAIL]
    role.update(is_dc=True, role="domain_controller")
    monkeypatch.setattr(ad, "dc_values", lambda: {"ldap_signing": 1, "channel_binding": 2, "full_secure_channel": None, "vulnerable_allowlist": False, "smb_signing_required": 1, "spooler": {}})
    assert any(f.id == "CW-AD-050" and f.status is Status.FAIL for f in ad.ActiveDirectoryModule({"ad_sysvol": False}).run().findings)


def test_dns_and_collector_script_is_present_and_readonly():
    assert ad.dns_from_dn("DC=corp,DC=example") == "corp.example" and ad.dns_from_dn("") == ""
    raw = (ROOT / "modules" / "ad_collector.ps1").read_text(encoding="utf-8")
    text = "\n".join(line for line in raw.splitlines() if not line.lstrip().startswith("#"))      # the header comment names what is NOT read
    verbs = re.findall(r"\b(Set|New|Remove|Add|Clear|Stop|Start|Restart|Enable|Disable|Install|Invoke|Out-File|Register|Grant|Revoke|Reset|Move|Copy|Rename|Write)-[A-Za-z]+", text)
    bad = [m for m in re.finditer(r"\b(?:Set|New|Remove|Add|Clear|Stop|Start|Restart|Enable|Disable|Install|Invoke|Register|Grant|Revoke|Reset|Move|Copy|Rename|Write)-[A-Za-z]+", text)
           if m.group(0) != "New-Object"]
    assert not bad, [m.group(0) for m in bad]
    assert not re.search(r"\.(Put|SetInfo|Delete|DeleteTree|CommitChanges|Invoke)\(|unicodepwd|ms-mcs-admpwd'|mslaps-password'", text, re.I) or "ms-Mcs-AdmPwdExpirationTime" in text
    for forbidden in ("unicodePwd", "msLAPS-Password'", "ms-Mcs-AdmPwd'", "ntSecurityDescriptor"):
        assert forbidden not in text.replace("msLAPS-PasswordExpirationTime", "").replace("ms-Mcs-AdmPwdExpirationTime", ""), forbidden


# ------------------------------------------------------------------ Kerberos / NTLM events
T0 = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)


def tgs(i, user="jsmith", ip="10.0.0.9", enc="0x17", svc=None, sec=0):
    return au.AuthEvent(4769, T0 + timedelta(seconds=i * 5 + sec), user, ip=ip, status="0x0", enc=enc, service=svc or f"MSSQLSvc/h{i}")


def test_kerberoasting_detection_thresholds_and_cipher():
    assert not [f for f in au.analyze([tgs(i) for i in range(4)])[0] if f.status is Status.FAIL]             # 4 distinct services: below threshold
    f, _ = au.analyze([tgs(i) for i in range(5)])
    assert any("Kerberoasting" in x.title and x.severity is Severity.HIGH for x in f)
    assert any(x.severity is Severity.CRITICAL for x in au.analyze([tgs(i) for i in range(16)])[0])
    assert not [x for x in au.analyze([tgs(i, enc="0x12") for i in range(10)])[0] if x.status is Status.FAIL]  # AES tickets are not suspicious
    assert not [x for x in au.analyze([tgs(i, svc="krbtgt/LAB") for i in range(10)])[0] if x.status is Status.FAIL]
    assert not [x for x in au.analyze([tgs(0, svc="MSSQLSvc/h") for _ in range(10)])[0] if x.status is Status.FAIL]   # same service repeated: not roasting
    spread = [tgs(i, sec=i * 900) for i in range(8)]                                                          # 8 services over 2 hours
    assert not [x for x in au.analyze(spread)[0] if x.status is Status.FAIL]


def test_asrep_preauth_failures_and_ntlm():
    asrep = [au.AuthEvent(4768, T0, f"u{i}", ip="10.0.0.5", status="0x0", enc="0x17", preauth="0") for i in range(3)]
    f, _ = au.analyze(asrep)
    assert any("AS-REP" in x.title and x.severity is Severity.HIGH for x in f)
    f, _ = au.analyze(asrep[:1])
    assert any("AS-REP" in x.title and x.severity is Severity.MEDIUM for x in f)
    pre = [au.AuthEvent(4771, T0 + timedelta(seconds=i), "ceo", ip="10.0.0.7", status="0x18") for i in range(12)]
    assert sum("pre-authentication failures" in x.title for x in au.analyze(pre)[0]) == 2            # by source and by account
    ntlm = [au.AuthEvent(4776, T0 + timedelta(seconds=i), f"u{i % 3}", extra="WS-9", status="0xc000006a") for i in range(11)]
    assert any("NTLM credential validation failures from workstation WS-9" in x.title for x in au.analyze(ntlm)[0])
    assert not [x for x in au.analyze(ntlm[:5])[0] if x.status is Status.FAIL]


def test_parse_kerberos_events():
    ns = "xmlns='http://schemas.microsoft.com/win/2004/08/events/event'"

    def ev(eid, **data):
        d = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data.items())
        return f"<Event {ns}><System><EventID>{eid}</EventID><TimeCreated SystemTime='2026-06-01T10:00:00Z'/></System><EventData>{d}</EventData></Event>"
    out = au.parse_events_xml(ev(4769, TargetUserName="JSmith@LAB.LOCAL", ServiceName="MSSQLSvc/x", TicketEncryptionType="0x17", IpAddress="::ffff:10.1.2.3", Status="0x0")
                              + ev(4768, TargetUserName="bob", PreAuthType="0", TicketEncryptionType="0x17", IpAddress="::1", Status="0x0")
                              + ev(4771, TargetUserName="x", IpAddress="::ffff:10.9.9.9", Status="0x18") + ev(4776, TargetUserName="x", Workstation="WS1", Status="0xc000006a"))
    a, b, c, d = out
    assert (a.user, a.ip, a.service, a.enc) == ("JSmith", "10.1.2.3", "MSSQLSvc/x", "0x17") and (b.preauth, b.ip) == ("0", "::1")
    assert c.ip == "10.9.9.9" and (d.extra, d.status) == ("WS1", "0xc000006a")


def test_dc_queries_only_on_dc(monkeypatch):
    seen = []
    monkeypatch.setattr(au, "query_events", lambda h, c, ids=au.EVENT_IDS: seen.append(ids) or ([], [], {}))
    import core.system_info as si
    for is_dc, expect in ((False, au.EVENT_IDS), (True, au.EVENT_IDS + au.DC_EVENT_IDS)):
        monkeypatch.setattr(si, "host_role", lambda dc=is_dc: {"is_dc": dc})
        au.AuthenticationAuditModule().run()
        assert seen[-1] == expect


# ------------------------------------------------------------------ MITRE and compare
def F(fid, sev, status="FAIL", ref="", module="m", title=None):
    return {"id": fid, "title": title or fid, "severity": sev, "status": status, "reference": ref, "module": module}


def test_mitre_exposure_only_from_failures_with_worst_severity():
    ex = mitre.exposure([F("1", "LOW", ref="MITRE ATT&CK T1558.003 Kerberoasting"), F("2", "CRITICAL", ref="T1558.003; T1110.001"), F("3", "HIGH", "PASS", ref="T1003.001"),
                         F("4", "MEDIUM", ref="T9999 and nonsense")])
    kr = [t for t in ex["tactics"]["Credential Access"] if t["id"] == "T1558.003"][0]
    assert kr["severity"] == "CRITICAL" and kr["findings"] == ["1", "2"] and ex["techniques"] == 3
    assert "Other" in ex["tactics"] and mitre.technique_ids("x T1078.002 y T1078.002") == ["T1078.002"] and mitre.technique_ids("") == []
    assert list(ex["tactics"])[-1] == "Other"                                                                  # unknown tactics last


def test_every_technique_referenced_in_code_is_mapped():
    ids = set(re.findall(r"T\d{4}(?:\.\d{3})?", " ".join(p.read_text(encoding="utf-8") for p in (ROOT / "modules").glob("*.py"))))
    assert ids - set(mitre.TECHNIQUES) == set(), ids - set(mitre.TECHNIQUES)


def doc(score, fails):
    return {"score": {"score": score}, "modules": [{"module": "m", "findings": fails}]}


def test_compare_new_resolved_worse_better():
    old = doc(40, [F("A", "HIGH"), F("B", "LOW"), F("C", "MEDIUM"), F("D", "MEDIUM", "PASS")])
    new = doc(55, [F("A", "CRITICAL"), F("C", "LOW"), F("N", "HIGH"), F("D2", "LOW", title="Other"), F("B2", "HIGH", "PASS", title="B")])
    d = compare.diff_reports(old, new)
    assert d.delta == 15 and [f["id"] for f in d.new] == ["N", "D2"] and [f["id"] for f in d.resolved] == ["B"]
    assert [f["id"] for f, was in d.worse] == ["A"] and [f["id"] for f, was in d.better] == ["C"] and d.unchanged == 0
    assert "Score: 40 -> 55 (+15)" in compare.summary_lines(d)[0] and d.to_dict()["new"][0]["id"] == "N"
    assert compare.diff_reports(doc(1, []), doc(1, [])).unchanged == 0


def test_compare_keys_on_module_and_title_so_renumbered_dynamic_ids_match():
    old = doc(50, [F("CW-CRED-001", "HIGH", title="Probable secrets in a.env")])
    new = doc(50, [F("CW-CRED-007", "HIGH", title="Probable secrets in a.env")])
    d = compare.diff_reports(old, new)
    assert not d.new and not d.resolved and d.unchanged == 1


def test_compare_load_handles_bom_and_errors(tmp_path):
    (tmp_path / "b.json").write_bytes(b"\xef\xbb\xbf" + json.dumps(doc(1, [])).encode())
    assert compare.load(tmp_path / "b.json")["score"]["score"] == 1
    (tmp_path / "bad.json").write_text("{nope")
    with pytest.raises(ValueError):
        compare.load(tmp_path / "bad.json")


# ------------------------------------------------------------------ reports with the additions
def test_reports_include_mitre_and_comparison(tmp_path):
    s = build_demo_session()
    old = json.loads(report_manager.to_json(s))
    old["score"]["score"] = 10
    old["modules"][1]["findings"] = [f for f in old["modules"][1]["findings"] if f["id"] != "CW-CRED-001"]      # pretend one finding is new
    html = report_manager.to_html(s, old) if hasattr(report_manager, "to_html") else None
    from core.report_html import to_html
    html = to_html(s, old)
    assert "MITRE ATT&amp;CK exposure" in html and "Changes since baseline" in html and "10 → 28" in html and 'class="chip"' in html
    j = json.loads(report_manager.to_json(s, old))
    assert j["mitre"]["techniques"] >= 20 and j["comparison"]["delta"] == 18 and j["comparison"]["new"]
    assert "Changes since baseline" not in to_html(s)
    p = report_manager.save(s, tmp_path / "r.html", old)
    assert "Changes since baseline" in p.read_text(encoding="utf-8")


# ------------------------------------------------------------------ demo data
def test_demo_session_is_complete_fictitious_and_safe():
    s = build_demo_session()
    assert [r.module for r in s.results] == ["system_info", "credential_audit", "windows_security", "authentication_audit", "password_policy", "credential_exposure",
                                             "security_config", "active_directory"]
    assert all(r.error is None for r in s.results) and 20 <= s.score.score <= 40 and s.score.counts["CRITICAL"] >= 1
    blob = json.dumps(s.to_dict())
    import socket
    for real in {socket.gethostname(), os.environ.get("USERNAME") or os.environ.get("USER") or "", os.environ.get("COMPUTERNAME", "")} - {""}:
        if len(real) >= 5:
            assert real.lower() not in blob.lower(), real          # nothing about the machine running the tests
    for private_range in ("192.168.", "172.16.", "172.31."):
        assert private_range not in blob, private_range
    for secret in ("Tr0ub4dor", "AKIAFAKEEXAMPLE", "ghp_fakeToken", "Spring2023", "j1Uyj3Vx8i", "FAKE_LAB_SECRET_2026"):
        assert secret not in blob, secret
    assert re.search(r"10\.10\.20\.|203\.0\.113\.", blob) and "acme.corp" in blob
    assert all(f.id and f.title and f.module for r in s.results for f in r.findings)
    assert s.score.to_dict() == compute_score(s.results).to_dict()


def test_demo_does_not_leave_modules_patched():
    import modules.suspicious_configurations as sc
    import modules.windows_security as ws
    before = (sc.reg_get, sc.host_role, ws.reg_get, ws.credential_manager_entries)
    build_demo_session()
    assert before == (sc.reg_get, sc.host_role, ws.reg_get, ws.credential_manager_entries)


def test_cli_demo_and_compare(tmp_path):
    out = tmp_path / "demo.json"
    r = subprocess.run([sys.executable, "main.py", "--cli", "--demo", "--out", str(out)], capture_output=True, text=True, timeout=120, cwd=ROOT)
    assert r.returncode == 0 and "DEMO DATA" in r.stdout and out.exists()
    r = subprocess.run([sys.executable, "main.py", "--cli", "--demo", "--out", str(tmp_path / "x.html")], capture_output=True, text=True, timeout=120, cwd=ROOT)
    assert "Report:" in r.stdout
    base = tmp_path / "base.json"
    d = json.loads(out.read_text(encoding="utf-8")); d["score"]["score"] = 5; base.write_text(json.dumps(d))
    r = subprocess.run([sys.executable, "main.py", "--cli", "--modules", "nope", "--compare", str(base), "--out", str(tmp_path / "c.html")],
                       capture_output=True, text=True, timeout=120, cwd=ROOT)
    assert r.returncode == 0 and "Score: 5 -> 100" in r.stdout and "Resolved:" in r.stdout and "Changes since baseline" in (tmp_path / "c.html").read_text(encoding="utf-8")
    r = subprocess.run([sys.executable, "main.py", "--cli", "--modules", "nope", "--compare", str(tmp_path / "missing.json")], capture_output=True, text=True, timeout=60, cwd=ROOT)
    assert r.returncode == 1 and "cannot read baseline" in r.stderr


@win_only
def test_host_role_real():
    from core.system_info import host_role
    r = host_role(refresh=True)
    assert r["role"] in ("workstation", "server", "domain_controller") and isinstance(r["domain_joined"], bool) and (r["is_dc"] == (r["role"] == "domain_controller"))


@win_only
def test_real_ad_module_runs_safely_on_any_host():
    r = ad.ActiveDirectoryModule().run()
    assert r.error is None and r.findings and all(f.id and f.title for f in r.findings)
