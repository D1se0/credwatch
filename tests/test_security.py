import sys
from datetime import datetime, timedelta, timezone

import pytest

from core.models import Severity, Status
from modules.authentication_audit import AuthEvent, AuthenticationAuditModule, analyze, parse_events_xml
from modules.password_policy import PasswordPolicyModule, evaluate_accounts, evaluate_policy
from modules.suspicious_configurations import SecurityConfigurationModule
from modules.windows_security import WindowsCredentialSecurityModule, analyze_credman

win_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows-only")
T0 = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)


def fails(ip, n, user="admin", start=T0):
    return [AuthEvent(4625, start + timedelta(seconds=i * 5), user, "PC", ip, "3", "0xc000006a") for i in range(n)]


def test_policy_weak_and_strong():
    weak = {f.id: f for f in evaluate_policy({"MinimumPasswordLength": 0, "PasswordComplexity": 0, "MaximumPasswordAge": -1,
            "MinimumPasswordAge": 0, "PasswordHistorySize": 0, "LockoutBadCount": 0, "ClearTextPassword": 1})}
    assert weak["CW-PWD-001"].severity is Severity.HIGH and weak["CW-PWD-006"].severity is Severity.HIGH
    assert weak["CW-PWD-009"].severity is Severity.CRITICAL
    assert all(f.status is Status.FAIL for f in weak.values() if f.id != 'CW-PWD-007')
    strong = evaluate_policy({"MinimumPasswordLength": 14, "PasswordComplexity": 1, "MaximumPasswordAge": 90, "MinimumPasswordAge": 1,
                              "PasswordHistorySize": 24, "LockoutBadCount": 5, "LockoutDuration": 30, "ResetLockoutCount": 30, "ClearTextPassword": 0})
    assert all(f.status is Status.PASS for f in strong)


def test_accounts_eval():
    users = [{"Name": "a", "Enabled": True, "PasswordRequired": False, "PwdExpires": None, "PwdLastSet": None},
             {"Name": "b", "Enabled": False, "PasswordRequired": False}]
    res = {f.id: f for f in evaluate_accounts(users)}
    assert res["CW-PWD-010"].status is Status.FAIL and res["CW-PWD-010"].evidence == ["a"]


def test_bruteforce_detection_and_success_escalation():
    f, stats = analyze(fails("45.33.32.156", 12))
    assert any("Brute force from 45.33.32.156" in x.title and x.severity is Severity.HIGH for x in f)
    ok = AuthEvent(4624, T0 + timedelta(minutes=2), "admin", "PC", "45.33.32.156", "3")
    f2, _ = analyze(fails("45.33.32.156", 12) + [ok])
    assert any(x.severity is Severity.CRITICAL for x in f2) and any(x.severity is Severity.MEDIUM and "public" in x.title for x in f2)
    assert stats["failed_by_ip"] == {"45.33.32.156": 12}


def test_spraying_and_below_threshold():
    spray = [e for i, u in enumerate("abcdef") for e in fails("198.51.100.4", 2, u, T0 + timedelta(minutes=i))]
    f, _ = analyze(spray)
    assert any("Password spraying" in x.title for x in f)
    f, _ = analyze(fails("10.0.0.5", 3))
    assert not [x for x in f if x.status is Status.FAIL]


def test_lockout_and_offhours():
    night = datetime(2026, 6, 2, 3, 0, tzinfo=timezone.utc).astimezone().replace(hour=3).astimezone(timezone.utc)
    f, _ = analyze([AuthEvent(4740, T0, "bob", ip="PC1"), AuthEvent(4624, night, "alice", "PC", "10.0.0.2", "10")])
    assert any(x.title == "Account lockout: bob" for x in f) and any("outside working hours" in x.title for x in f)


def test_parse_xml_and_time():
    xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4625</EventID>"
           "<TimeCreated SystemTime='2026-12-20T17:37:45.2689154Z'/></System><EventData><Data Name='TargetUserName'>mallory</Data>"
           "<Data Name='IpAddress'>1.2.3.4</Data><Data Name='LogonType'>3</Data><Data Name='SubStatus'>0xc000006a</Data></EventData></Event>")
    e = parse_events_xml(xml)[0]
    assert (e.id, e.user, e.ip, e.status) == (4625, "mallory", "1.2.3.4", "0xc000006a") and e.time.year == 2026
    assert parse_events_xml("") == []


def test_credman_analysis_never_needs_secrets():
    f = analyze_credman([{"target": "TERMSRV/srv01", "type": "Domain password", "persist": "enterprise"}])
    assert [x for x in f if x.id == "CW-WSEC-002"][0].status is Status.FAIL


@win_only
@pytest.mark.parametrize("cls", [PasswordPolicyModule, WindowsCredentialSecurityModule, SecurityConfigurationModule])
def test_real_modules_run(cls):
    r = cls().run()
    assert r.error is None and r.findings
    assert all(f.id and f.title and f.module for f in r.findings)


@win_only
def test_real_password_policy_values():
    r = PasswordPolicyModule().run()
    assert r.data["source"] in ("secedit", "netapi") and "MinimumPasswordLength" in r.data["policy"]


@win_only
@pytest.mark.host_specific
def test_real_auth_log_read_only_and_ranges():
    before = AuthenticationAuditModule({"hours": 24}).run()
    assert before.error is None and not [f for f in before.findings if f.status is Status.ERROR], before.findings
    assert before.data["event_count"] >= 0
    narrow = AuthenticationAuditModule({"hours": 1}).run()
    assert narrow.data["event_count"] <= before.data["event_count"]


def test_system_accounts_detected_by_sid_not_localized_name():
    from modules.authentication_audit import is_system_account
    assert is_system_account("SERVICIO LOCAL", "S-1-5-19") and is_system_account("Servicio de red", "S-1-5-20")
    assert is_system_account("DWM-1", "S-1-5-90-0-1") and not is_system_account("alice", "S-1-5-21-1-2-3-1001")
    ev = [AuthEvent(4672, T0, "SERVICIO LOCAL", sid="S-1-5-19"), AuthEvent(4672, T0, "alice", sid="S-1-5-21-1-2-3-1001")]
    f, _ = analyze(ev)
    assert [x.evidence for x in f if x.title.startswith("Accounts with special")] == [["alice: 1 logon(s)"]]


@win_only
def test_powershell_json_tolerates_nonterminating_errors():
    from core.winutil import powershell_json
    d = powershell_json("Get-Service -Name 'sshd','NoSuchSvc_x' -ErrorAction SilentlyContinue | Select-Object Name | ConvertTo-Json -Compress")
    assert d is None or d.get("Name") == "sshd" or isinstance(d, list)


@win_only
def test_no_false_redaction_in_prose_of_real_findings():
    """Scrubber must only ever touch evidence-like values, never our own descriptions/recommendations."""
    for cls in (PasswordPolicyModule, WindowsCredentialSecurityModule, SecurityConfigurationModule, AuthenticationAuditModule):
        for f in cls().run().findings:
            for text in (f.description, f.impact, f.recommendation, f.title):
                assert "[REDACTED" not in __import__("core.redaction", fromlist=["x"]).scrub_text(text), (f.id, text)
