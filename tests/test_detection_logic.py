"""Detection logic exercised with injected (weak / strong) configurations, so every FAIL and PASS branch is verified."""
from datetime import datetime, timedelta, timezone

import pytest

from core.models import Severity, Status
from modules import suspicious_configurations as sc
from modules import windows_security as ws


def by_id(findings):
    return {f.id: f for f in findings}


# ------------------------------------------------------------------ Module 3: Windows credential security
def _patch_ws(mp, regs, *, guard=None, entries=([], 0), exists=False, sid="S-1-5-21-1-2-3-1001", subkeys=()):
    mp.setattr(ws, "reg_get", lambda hive, path, name, default=None: regs.get(name, default))
    mp.setattr(ws, "reg_exists", lambda *a: exists)
    mp.setattr(ws, "reg_subkeys", lambda *a: list(subkeys))
    mp.setattr(ws, "current_user", lambda: {"sid": sid})
    mp.setattr(ws, "credential_guard_state", lambda: guard)
    mp.setattr(ws, "credential_manager_entries", lambda: entries)


def test_ws_weak_configuration_flags_everything(monkeypatch):
    regs = {"RunAsPPL": 0, "UseLogonCredential": 1, "LmCompatibilityLevel": 1, "NoLMHash": 0, "RestrictAnonymous": 0,
            "RestrictAnonymousSAM": 0, "SupportedEncryptionTypes": 7, "CachedLogonsCount": "10", "AutoAdminLogon": "1", "Domain": "corp.local"}
    _patch_ws(monkeypatch, regs, guard={"SecurityServicesRunning": [], "VirtualizationBasedSecurityStatus": 0}, exists=True,
              entries=([{"target": "TERMSRV/srv01", "type": "Domain password", "persist": "enterprise"}], 0))
    r = ws.WindowsCredentialSecurityModule().run()
    f = by_id(r.findings)
    assert r.error is None
    sev = {k: (v.status, v.severity) for k, v in f.items()}
    assert sev["CW-WSEC-010"] == (Status.FAIL, Severity.HIGH)           # LSA protection
    assert sev["CW-WSEC-011"] == (Status.FAIL, Severity.CRITICAL)       # WDigest
    assert sev["CW-WSEC-012"][0] is Status.FAIL                         # Credential Guard
    assert sev["CW-WSEC-013"] == (Status.FAIL, Severity.HIGH)           # LM level < 3
    assert sev["CW-WSEC-014"][0] is Status.FAIL and sev["CW-WSEC-015"][0] is Status.FAIL
    assert sev["CW-WSEC-020"][0] is Status.FAIL and "DES-CBC-CRC" in " ".join(f["CW-WSEC-020"].evidence)
    assert sev["CW-WSEC-021"][0] is Status.FAIL                         # 10 cached logons on a domain host
    assert sev["CW-WSEC-022"] == (Status.FAIL, Severity.CRITICAL)       # autologon + stored password
    assert sev["CW-WSEC-002"][0] is Status.FAIL and any("srv01" in e for e in f["CW-WSEC-002"].evidence)
    assert "[REDACTED]" in " ".join(f["CW-WSEC-022"].evidence)          # value presence only, never the value


def test_ws_strong_configuration_passes(monkeypatch):
    regs = {"RunAsPPL": 1, "UseLogonCredential": 0, "LmCompatibilityLevel": 5, "NoLMHash": 1, "RestrictAnonymous": 1,
            "RestrictAnonymousSAM": 1, "SupportedEncryptionTypes": 24, "CachedLogonsCount": "2", "AutoAdminLogon": "0"}
    _patch_ws(monkeypatch, regs, guard={"SecurityServicesRunning": [1]}, subkeys=["S-1-5-21-1-2-3-1001"])
    f = by_id(ws.WindowsCredentialSecurityModule().run().findings)
    for fid in ("CW-WSEC-010", "CW-WSEC-011", "CW-WSEC-012", "CW-WSEC-013", "CW-WSEC-014", "CW-WSEC-015", "CW-WSEC-020", "CW-WSEC-021", "CW-WSEC-022", "CW-WSEC-002"):
        assert f[fid].status is Status.PASS, fid
    assert f["CW-WSEC-030"].status is Status.PASS and "True" in f["CW-WSEC-030"].evidence[0]   # PIN enrolled


def test_ws_credman_unavailable_session_and_defaults(monkeypatch):
    _patch_ws(monkeypatch, {}, entries=(None, 1312))
    f = by_id(ws.WindowsCredentialSecurityModule().run().findings)
    assert f["CW-WSEC-001"].status is Status.ERROR and "interactive" in f["CW-WSEC-001"].description
    _patch_ws(monkeypatch, {}, entries=(None, 5))
    assert "error 5" in by_id(ws.WindowsCredentialSecurityModule().run().findings)["CW-WSEC-001"].description
    _patch_ws(monkeypatch, {}, entries=([], 0))
    f = by_id(ws.WindowsCredentialSecurityModule().run().findings)
    assert f["CW-WSEC-001"].status is Status.INFO and "vault is empty" in f["CW-WSEC-001"].evidence
    assert f["CW-WSEC-020"].status is Status.INFO            # not configured -> informational, not a failure
    assert f["CW-WSEC-013"].status is Status.FAIL            # default level 3 < 5 recommended


# ------------------------------------------------------------------ Module 7: security configuration
class _Cfg:
    def __init__(self, mp, weak: bool):
        iso_old = (datetime.now(timezone.utc) - timedelta(days=60)).isoformat()
        iso_new = datetime.now(timezone.utc).isoformat()
        mp.setattr(sc, "defender_status", lambda: ({"RealTimeProtectionEnabled": False, "IsTamperProtected": False, "SignatureUpdated": iso_old}
                   if weak else {"RealTimeProtectionEnabled": True, "IsTamperProtected": True, "SignatureUpdated": iso_new}))
        mp.setattr(sc, "firewall_profiles", lambda: {"domain": not weak, "private": not weak, "public": not weak})
        mp.setattr(sc, "uac_status", lambda: ({"enabled": False, "admin_prompt_behavior": 0, "admin_prompt_text": "x", "secure_desktop": 0}
                   if weak else {"enabled": True, "admin_prompt_behavior": 2, "admin_prompt_text": "y", "secure_desktop": 1}))
        regs = ({"fDenyTSConnections": 0, "UserAuthentication": 0} if weak else
                {"fDenyTSConnections": 1, "EnableMulticast": 0, "EnableScriptBlockLogging": 1})
        mp.setattr(sc, "reg_get", lambda hive, path, name, default=None: regs.get(name, default))
        mp.setattr(sc, "_smb", lambda: ({"EnableSMB1Protocol": True, "RequireSecuritySignature": False} if weak else
                                        {"EnableSMB1Protocol": False, "RequireSecuritySignature": True}))

        def pj(script, timeout=60):
            if "Get-MpPreference" in script:
                return {"ExclusionPath": ["C:\\"] if weak else ["C:\\Tools\\lab"]}
            if "PowerShellV2Root" in script:
                return {"State": "Enabled" if weak else "Disabled"}
            if "Get-ExecutionPolicy" in script:
                return "Unrestricted" if weak else "RemoteSigned"
            if "Get-LocalGroupMember" in script:
                return [{"Name": f"u{i}", "ObjectClass": "User"} for i in range(5 if weak else 1)]
            return None
        mp.setattr(sc, "powershell_json", pj)
        mp.setattr(sc, "_services", lambda: ([{"Name": "TlntSvr", "Status": "Running", "StartType": "Automatic"},
                                               {"Name": "sshd", "Status": "Running", "StartType": "Automatic"}] if weak else
                                              [{"Name": "RemoteRegistry", "Status": "Stopped", "StartType": "Disabled"}]))
        mp.setattr(sc, "local_users", lambda: ([{"Name": "Guest", "SID": "S-1-5-21-1-2-3-501", "Enabled": True},
                                                 {"Name": "Administrator", "SID": "S-1-5-21-1-2-3-500", "Enabled": True}] if weak else
                                                [{"Name": "Guest", "SID": "S-1-5-21-1-2-3-501", "Enabled": False}]))
        mp.setattr(sc, "_writable_path_dirs", lambda: ([{"path": "C:\\Tools", "sid": "S-1-5-32-545", "rights": "Modify"}] if weak else []))
        mp.setattr(sc, "_unquoted_services", lambda: ([{"Name": "Svc", "PathName": "C:\\Program Files\\A\\a.exe", "StartName": "LocalSystem"}] if weak else []))


def test_sec_config_weak_flags_every_control(monkeypatch):
    _Cfg(monkeypatch, weak=True)
    r = sc.SecurityConfigurationModule().run()
    f = by_id(r.findings)
    assert r.error is None
    expected_fail = {"CW-SEC-001": Severity.HIGH, "CW-SEC-002": Severity.MEDIUM, "CW-SEC-003": Severity.MEDIUM, "CW-SEC-004": Severity.MEDIUM,
                     "CW-SEC-010": Severity.HIGH, "CW-SEC-011": Severity.HIGH, "CW-SEC-012": Severity.HIGH, "CW-SEC-020": Severity.HIGH,
                     "CW-SEC-021": Severity.HIGH, "CW-SEC-022": Severity.LOW, "CW-SEC-030": Severity.MEDIUM, "CW-SEC-031": Severity.HIGH,
                     "CW-SEC-040": Severity.HIGH, "CW-SEC-041": Severity.MEDIUM, "CW-SEC-042": Severity.MEDIUM, "CW-SEC-050": Severity.LOW,
                     "CW-SEC-051": Severity.MEDIUM, "CW-SEC-052": Severity.LOW, "CW-SEC-060": Severity.HIGH, "CW-SEC-070": Severity.HIGH,
                     "CW-SEC-071": Severity.LOW, "CW-SEC-072": Severity.MEDIUM, "CW-SEC-080": Severity.HIGH, "CW-SEC-081": Severity.MEDIUM}
    for fid, sev in expected_fail.items():
        assert (f[fid].status, f[fid].severity) == (Status.FAIL, sev), fid
    assert f["CW-SEC-069"].status is Status.INFO                       # sshd noted, not penalized
    assert r.data["module_score"]["score"] == 36        # 100 - HIGH cap 40 - MEDIUM cap 20 - LOW 4


def test_sec_config_strong_passes_everything(monkeypatch):
    _Cfg(monkeypatch, weak=False)
    r = sc.SecurityConfigurationModule().run()
    assert r.error is None
    bad = [x.id for x in r.findings if x.status is Status.FAIL]
    assert bad == [], bad
    assert r.data["module_score"]["score"] == 100


def test_sec_config_defender_unavailable(monkeypatch):
    _Cfg(monkeypatch, weak=False)
    monkeypatch.setattr(sc, "defender_status", lambda: {"error": "Get-MpComputerStatus unavailable"})
    monkeypatch.setattr(sc, "_smb", lambda: None)
    f = by_id(sc.SecurityConfigurationModule().run().findings)
    assert f["CW-SEC-001"].status is Status.ERROR and f["CW-SEC-040"].status is Status.ERROR


@pytest.mark.parametrize("path,broad", [("C:\\", True), ("c:", True), ("D:\\", True), ("*", True), ("C:\\Users", True), ("C:\\Users\\", True),
                                         ("C:\\Tools\\lab", False), ("C:\\Program Files\\App", False)])
def test_defender_broad_exclusions(monkeypatch, path, broad):
    _Cfg(monkeypatch, weak=False)
    orig = sc.powershell_json
    monkeypatch.setattr(sc, "powershell_json", lambda s, t=60: {"ExclusionPath": [path]} if "Get-MpPreference" in s else orig(s, t))
    f = by_id(sc.SecurityConfigurationModule().run().findings)["CW-SEC-004"]
    assert (f.status is Status.FAIL) == broad, path
