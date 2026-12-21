"""Demo session with FICTITIOUS data (fictional company 'ACME', domain acme.corp, documentation-range IPs).

Used by ``CREDWATCH.exe --demo`` and ``--cli --demo`` for training, presentations, screenshots and sample reports without exposing any real
machine. Findings are produced by the REAL evaluation code of each module fed with invented inputs, so wording, severities and scoring are authentic.
Nothing here reads or changes the system it runs on.
"""
from __future__ import annotations

import contextlib
from datetime import datetime, timedelta, timezone

from core.engine import AuditSession
from core.models import ModuleResult
from core.risk_analyzer import compute_score

HOST = "ACME-DCA01"
DOMAIN = "acme.corp"
ROLE = {"role": "domain_controller", "is_dc": True, "product_type": "LanmanNT", "dns_domain": DOMAIN, "domain_joined": True}


@contextlib.contextmanager
def _patched(module, **attrs):
    saved = {k: getattr(module, k) for k in attrs}
    try:
        for k, v in attrs.items():
            setattr(module, k, v)
        yield
    finally:
        for k, v in saved.items():
            setattr(module, k, v)


def _result(mod, findings, data=None, seconds=0.5, started="") -> ModuleResult:
    for f in findings:
        f.module = mod.key
    return ModuleResult(mod.key, mod.title, findings, data or {}, started, seconds, None)


def _system() -> dict:
    return {
        "hostname": HOST, "role": ROLE,
        "windows": {"product": "Windows Server 2022 Standard", "edition": "ServerStandard", "display_version": "21H2", "build": "20348", "ubr": 2227},
        "architecture": "AMD64", "processor": "Intel(R) Xeon(R) Silver 4314 CPU @ 2.40GHz", "cpu_count": 8,
        "memory": {"total_mb": 16384, "available_mb": 9120, "load_percent": 44},
        "user": {"name": "svc-audit", "domain": "ACME", "sid": "S-1-5-21-1004336348-1177238915-682003330-1104"}, "is_admin": True,
        "uac": {"enabled": True, "admin_prompt_behavior": 5, "admin_prompt_text": "Prompt for consent for non-Windows binaries", "secure_desktop": 1},
        "privileges": [{"name": n, "state": "Enabled" if i % 3 == 0 else "Disabled"} for i, n in enumerate(
            ["SeDebugPrivilege", "SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege", "SeImpersonatePrivilege", "SeLoadDriverPrivilege",
             "SeSecurityPrivilege", "SeShutdownPrivilege", "SeChangeNotifyPrivilege", "SeIncreaseQuotaPrivilege"])],
        "network": [{"name": "Ethernet0", "status": "Up", "mac": "00-15-5D-01-02-03", "ipv4": ["10.10.20.5"], "gateway": ["10.10.20.1"]}],
        "firewall": {"domain": True, "private": True, "public": True},
        "defender": {"AMServiceEnabled": True, "AntivirusEnabled": True, "RealTimeProtectionEnabled": True, "IsTamperProtected": False,
                     "AMProductVersion": "4.18.24090.11", "SignatureUpdated": datetime.now(timezone.utc).isoformat()},
    }


def build_demo_session(now: datetime | None = None) -> AuditSession:
    from modules import active_directory as ad, authentication_audit as au, credential_audit as ca, password_policy as pp
    from modules import suspicious_configurations as sc, windows_security as ws
    from modules import canary_credentials as cc
    from modules.credential_audit import Hit
    from modules.credential_exposure import CredentialExposureModule
    from modules.system_info_module import SystemInfoModule
    from core.models import Finding, Severity, Status
    from core.redaction import redact

    now = now or datetime.now(timezone.utc)
    started = (now - timedelta(seconds=75)).isoformat(timespec="seconds")
    results: list[ModuleResult] = []

    # 1 system
    sysd = _system()
    f = Finding("CW-SYS-001", "System inventory collected", "Host, OS, user, privilege and network inventory gathered read-only.", Severity.INFO, Status.INFO,
                evidence=[f"Host: {HOST}", "OS: Windows Server 2022 Standard build 20348.2227", "Architecture: AMD64", "Elevated: True"])
    results.append(_result(SystemInfoModule, [f], sysd, 3.4, started))

    # 2 credential audit
    p = r"C:\Users\svc-audit\Documents"
    hits = [Hit(rf"{p}\deploy\prod.env", 3, "password", "db_password", redact("Tr0ub4dor&3x")), Hit(rf"{p}\deploy\prod.env", 4, "api_key", "api_key", redact("AKIAFAKEEXAMPLE12345")),
            Hit(rf"{p}\deploy\prod.env", 5, "token", "token", redact("ghp_fakeTokenValue0123456789")),
            Hit(r"C:\apps\portal\appsettings.json", 18, "authorization", "authorization", redact("Bearer eyJfakeFakeFake")),
            Hit(r"C:\apps\legacy\deploy.cfg", 7, "credentials", "credentials", redact("svcuser:Spring2023"))]
    findings = ca.build_findings(hits)
    results.append(_result(ca.CredentialAuditModule, findings, {"files_scanned": 4821, "elapsed_s": 6.2, "truncated": False, "files_with_secrets": 3,
                                                              "hits_by_kind": {"password": 1, "api_key": 1, "token": 1, "authorization": 1, "credentials": 1}}, 6.3, started))

    # 3 Windows credential security (real evaluation code, invented registry)
    regs = {"RunAsPPL": 1, "UseLogonCredential": 0, "LmCompatibilityLevel": 3, "NoLMHash": 1, "RestrictAnonymous": 0, "RestrictAnonymousSAM": 1,
            "SupportedEncryptionTypes": 28, "CachedLogonsCount": "10", "AutoAdminLogon": "0", "Domain": DOMAIN}
    entries = [{"target": "TERMSRV/fs01.acme.corp", "type": "Domain password", "persist": "enterprise"}, {"target": "git:https://github.com", "type": "Generic", "persist": "local machine"}]
    with _patched(ws, reg_get=lambda h, pth, n, default=None: regs.get(n, default), reg_exists=lambda *a: False, reg_subkeys=lambda *a: [],
                  current_user=lambda: {"sid": sysd["user"]["sid"]}, credential_guard_state=lambda: {"SecurityServicesRunning": [0], "VirtualizationBasedSecurityStatus": 0},
                  credential_manager_entries=lambda: (entries, 0)):
        results.append(ws.WindowsCredentialSecurityModule().run())

    # 4 authentication (real analyzer, invented events)
    T0 = now - timedelta(hours=3)
    ev = []
    ev += [au.AuthEvent(4625, T0 + timedelta(seconds=i * 9), ("administrator", "backup", "svc_sql", "helpdesk")[i % 4], "ACME", "203.0.113.50", "3", "0xc000006a") for i in range(24)]
    ev += [au.AuthEvent(4740, T0 + timedelta(minutes=35), "user3", ip="WS-0042"), au.AuthEvent(4740, T0 + timedelta(minutes=36), "user5", ip="WS-0042")]
    ev += [au.AuthEvent(4769, T0 + timedelta(minutes=50, seconds=i * 8), "jsmith", ip="10.10.20.31", status="0x0", enc="0x17", service=f"MSSQLSvc/sql{i:02d}.acme.corp:1433") for i in range(7)]
    ev += [au.AuthEvent(4768, T0 + timedelta(minutes=70, seconds=i), f"legacy{i}", ip="10.10.20.31", status="0x0", enc="0x17", preauth="0") for i in range(2)]
    ev += [au.AuthEvent(4624, now - timedelta(minutes=17 * i + 5), f"user{i % 6}", "ACME", "10.10.20.%d" % (30 + i % 40), "3" if i % 3 else "10") for i in range(120)]
    ev += [au.AuthEvent(4672, now - timedelta(minutes=19 * i), "svc-audit", "ACME", sid="S-1-5-21-1004336348-1177238915-682003330-1104", extra="SeDebugPrivilege") for i in range(12)]
    finds, stats = au.analyze(ev)
    stats = {**stats, "hours": 24, "event_count": len(ev), "is_domain_controller": True, "truncated": {}}
    results.append(_result(au.AuthenticationAuditModule, finds, stats, 2.8, started))

    # 5 password policy (domain policy as seen from a DC)
    with _patched(pp, host_role=lambda: ROLE):
        pol = {"MinimumPasswordLength": 8, "PasswordComplexity": 1, "MaximumPasswordAge": 90, "MinimumPasswordAge": 0, "PasswordHistorySize": 5,
               "LockoutBadCount": 5, "LockoutDuration": 30, "ResetLockoutCount": 30, "ClearTextPassword": 0}
        pf = pp.evaluate_policy(pol)
        pf.append(Finding("CW-PWD-013", "Local accounts not applicable on a domain controller", "A domain controller has no local SAM; this policy is the DOMAIN policy.", Severity.INFO, Status.INFO))
    results.append(_result(pp.PasswordPolicyModule, pf, {"source": "secedit", "policy": pol, "local_accounts": []}, 0.5, started))

    # 6 credential exposure (simulation)
    lab = r"C:\Users\svc-audit\AppData\Local\CREDWATCH\lab"
    ef = []
    sev = {".env": Severity.HIGH, ".ps1": Severity.HIGH, ".bat": Severity.HIGH, ".json": Severity.HIGH, ".ini": Severity.HIGH, ".config": Severity.HIGH, ".log": Severity.MEDIUM, ".txt": Severity.MEDIUM}
    for i, t in enumerate(cc.TEMPLATES, 1):
        ext = ".env" if t.rel.lower().endswith(".env") else "." + t.rel.rsplit(".", 1)[-1]
        ef.append(Finding(f"CW-EXP-{i:03d}", f"Canary exposed in {t.rel.rsplit('/', 1)[-1]}", f"[SIMULATION] {t.leak}", sev.get(ext, Severity.MEDIUM), Status.INFO,
                          evidence=[rf"{lab}\{t.rel.replace('/', chr(92))}", "line(s) 2, 3", f"{cc.MARK_PASS} = {redact(cc.CANARY_PASSWORD)}"], impact=t.impact,
                          recommendation="Never store secrets in files; use a vault / Credential Manager and rotate anything exposed.", reference="MITRE ATT&CK T1552.001 Credentials In Files"))
    ef.append(Finding("CW-EXP-900", "Detection coverage on canary files", f"Credential Audit detected {len(cc.TEMPLATES)}/{len(cc.TEMPLATES)} canary files.", Severity.INFO, Status.PASS))
    ef.append(Finding("CW-EXP-901", "Lab directory restricted", "Broad principals with read access to the lab: none.", Severity.INFO, Status.INFO, evidence=[lab],
                      impact="Only the owner, SYSTEM and administrators can read the canaries by default."))
    results.append(_result(CredentialExposureModule, ef, {"lab_dir": lab, "canary_id": "a1b2c3d4", "canary_user": "lab_user", "canary_files": [t.rel for t in cc.TEMPLATES],
                                                         "locations": [], "broad_readers": [], "detection": {"expected": 8, "detected": 8, "missed": []}}, 0.4, started))

    # 7 security configuration (real evaluation code, invented host state)
    iso_new = now.isoformat()
    regs7 = {"fDenyTSConnections": 0, "UserAuthentication": 1, "PortNumber": 3389}

    def pj(script, timeout=60):
        if "Get-MpPreference" in script:
            return {"ExclusionPath": [r"C:\Tools\scanners"]}
        if "PowerShellV2Root" in script:
            return {"State": "Disabled"}
        if "Get-ExecutionPolicy" in script:
            return "RemoteSigned"
        return None
    with _patched(sc, host_role=lambda: ROLE,
                  defender_status=lambda: {"RealTimeProtectionEnabled": True, "IsTamperProtected": False, "SignatureUpdated": iso_new},
                  firewall_profiles=lambda: {"domain": True, "private": True, "public": True},
                  uac_status=lambda: {"enabled": True, "admin_prompt_behavior": 5, "admin_prompt_text": "consent", "secure_desktop": 1},
                  reg_get=lambda h, pth, n, default=None: regs7.get(n, default), _smb=lambda: {"EnableSMB1Protocol": False, "RequireSecuritySignature": True},
                  powershell_json=pj, _services=lambda: [{"Name": "WebClient", "Status": "Running", "StartType": "Manual"}, {"Name": "sshd", "Status": "Running", "StartType": "Automatic"}],
                  local_users=lambda: [], _writable_path_dirs=lambda: [],
                  _unquoted_services=lambda: [{"Name": "AcmeBackupSvc", "PathName": r"C:\Program Files\Acme Backup\agent.exe", "StartName": "LocalSystem"}]):
        results.append(sc.SecurityConfigurationModule().run())

    # 8 Active Directory (real evaluation code, invented directory)
    def dt(days):
        return (now - timedelta(days=days)).isoformat()
    data = {
        "domain_dn": "DC=acme,DC=corp", "truncated": False,
        "domain": {"name": "acme", "functional_level": 6, "forest_level": 6, "machine_account_quota": 10,
                   "policy": {"MinimumPasswordLength": 8, "PasswordHistorySize": 5, "pwd_properties": 1, "MaximumPasswordAge": 90, "MinimumPasswordAge": 0,
                              "LockoutBadCount": 5, "LockoutDuration": 30, "ResetLockoutCount": 30}},
        "counts": {"users": 1842, "enabled_users": 1530, "computers": 412}, "fgpp": 1,
        "kerberoastable": [{"name": "svc_sql", "spn_sample": "MSSQLSvc/sql01.acme.corp:1433", "pwd_last_set": dt(240)},
                           {"name": "svc_iis", "spn_sample": "HTTP/intranet.acme.corp", "pwd_last_set": dt(200)}, {"name": "svc_backup", "spn_sample": "backup/bk01", "pwd_last_set": dt(210)}],
        "asrep_roastable": [],
        "passwd_notreq": [], "pwd_never_expires_priv": [{"name": "svc_sql", "pwd_last_set": dt(240)}, {"name": "adm.old", "pwd_last_set": dt(400)}],
        "pwd_never_expires_count": 87, "reversible_pwd": [], "des_only": [],
        "unconstrained": [], "constrained_t2a4d": [{"name": "svc_web"}],
        "priv_stale": [{"name": "adm.contractor", "last_logon": dt(260)}], "krbtgt": [{"name": "krbtgt", "pwd_last_set": dt(150)}],
        "guest_enabled": [], "admin500": [{"name": "Administrator", "last_logon": dt(3)}],
        "old_os": [],
        "dcs": [{"name": "ACME-DCA01$"}, {"name": "ACME-DCB01$"}],
        "groups": {"Domain Admins": {"count": 9, "members": ["Administrator", "adm.alice", "adm.bob", "svc_sql", "adm.old", "adm.contractor", "adm.carol", "adm.dave", "adm.erin"]},
                   "Enterprise Admins": {"count": 3, "members": ["Administrator", "adm.alice", "adm.old"]}, "Schema Admins": {"count": 1, "members": ["Administrator"]},
                   "Account Operators": {"count": 0, "members": []}, "Server Operators": {"count": 2, "members": ["helpdesk1", "helpdesk2"]},
                   "Print Operators": {"count": 0, "members": []}, "Backup Operators": {"count": 1, "members": ["svc_backup"]}, "Protected Users": {"count": 0, "members": []},
                   "Pre-Windows 2000 Compatible Access": {"count": 1, "members": ["S-1-5-11"]}},
        "laps": {"legacy_schema": False, "windows_schema": True, "computers_with_laps": 140},
        "trusts": [{"name": "partner.example", "attributes": 0, "direction": 3, "type": 2}], "cas": [{"name": "ACME-ISSUING-CA", "host": "ca01.acme.corp"}],
    }
    adf = ad.evaluate_ad(data, now)
    adf += ad.evaluate_dc_hardening({"ldap_signing": 1, "channel_binding": None, "full_secure_channel": None, "vulnerable_allowlist": False, "smb_signing_required": 1,
                                     "spooler": {"Status": "Stopped", "StartType": "Disabled"}})
    sv_hits = []
    adf += ad.evaluate_sysvol({"cpassword": [(rf"\\{DOMAIN}\SYSVOL\{DOMAIN}\Policies\{{31B2F340-016D-11D2-945F-00C04FB984F9}}\Machine\Preferences\Groups\Groups.xml", redact("j1Uyj3Vx8i" * 4))],
                               "script_hits": sv_hits, "gpp_files": 14, "script_files": 37})
    results.append(_result(ad.ActiveDirectoryModule, adf, {"role": ROLE, "domain": "DC=acme,DC=corp", "users": 1842, "enabled_users": 1530, "computers": 412,
                                                          "functional_level": 6, "domain_controllers": 2}, 11.8, started))

    s = AuditSession(started=started, finished=now.isoformat(timespec="seconds"), elevated=True, results=results)
    s.score = compute_score(results)
    return s
