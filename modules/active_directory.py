"""Module 8: Active Directory audit (read-only).

Data comes from ``ad_collector.ps1`` (LDAP queries through ADSI: no RSAT, no AD module, no writes) plus, on a domain controller,
a few local registry/service reads and a scan of SYSVOL for Group Policy Preferences ``cpassword`` values and credentials in logon scripts.

Safety: only metadata is read. Password attributes (unicodePwd, ms-Mcs-AdmPwd, msLAPS-Password, ...) are never requested and a ``cpassword``
found in SYSVOL is redacted at discovery time and NEVER decrypted.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from core.models import Finding, ModuleResult, Severity, Status
from core.redaction import redact
from core.system_info import host_role
from core.winutil import as_list, powershell_encoded, powershell_json, reg_get
from modules.base import AuditModule, check
from modules.credential_audit import build_findings, scan_roots
from modules.password_policy import evaluate_policy

LEVELS = {0: "2000", 1: "2003 interim", 2: "2003", 3: "2008", 4: "2008 R2", 5: "2012", 6: "2012 R2", 7: "2016", 10: "2025"}
LEGACY_OPERATORS = ("Account Operators", "Server Operators", "Print Operators", "Backup Operators")
GPP_FILES = {"groups.xml", "services.xml", "scheduledtasks.xml", "datasources.xml", "printers.xml", "drives.xml"}
_CPASS = re.compile(r'cpassword\s*=\s*"([^"]*)"', re.I)
REF_KERB = "MITRE ATT&CK T1558.003 Kerberoasting"
REF_ASREP = "MITRE ATT&CK T1558.004 AS-REP Roasting"


# ------------------------------------------------------------------ collection
def _script_path() -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return base / "modules" / "ad_collector.ps1"


def collect_ad_data(timeout: int = 150) -> tuple[dict | None, str]:
    """Run the read-only collector. Returns (data, error)."""
    try:
        script = _script_path().read_text(encoding="utf-8")
    except OSError as exc:
        return None, f"collector script missing: {exc}"
    r = powershell_encoded(script, timeout)
    out = r.out.strip().lstrip("\ufeff")
    if not out:
        return None, (r.err.strip().splitlines() or ["collector produced no output"])[0][:300]
    try:
        return json.loads(out), ""
    except json.JSONDecodeError:
        return None, "collector output was not valid JSON"


def dc_values() -> dict:
    """Local hardening values that only exist on a domain controller (registry + service state)."""
    ntds = r"SYSTEM\CurrentControlSet\Services\NTDS\Parameters"
    nl = r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"
    sp = powershell_json("Get-Service Spooler -ErrorAction SilentlyContinue | Select-Object @{n='Status';e={[string]$_.Status}},@{n='StartType';e={[string]$_.StartType}} | ConvertTo-Json -Compress", timeout=25)
    return {"ldap_signing": reg_get("HKLM", ntds, "LDAPServerIntegrity"), "channel_binding": reg_get("HKLM", ntds, "LdapEnforceChannelBinding"),
            "full_secure_channel": reg_get("HKLM", nl, "FullSecureChannelProtection"),
            "vulnerable_allowlist": reg_get("HKLM", nl, "vulnerablechannelallowlist") is not None,
            "smb_signing_required": reg_get("HKLM", r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "RequireSecuritySignature"),
            "spooler": sp if isinstance(sp, dict) else {}}


def _lvl(v) -> str:
    try:
        return LEVELS.get(int(v), str(v))
    except (TypeError, ValueError):
        return "unknown"


def dns_from_dn(dn: str) -> str:
    return ".".join(p[3:] for p in dn.split(",") if p.upper().startswith("DC="))


def scan_sysvol(dns_domain: str, budget_s: float = 40.0, base: Path | None = None) -> dict | None:
    """Look for GPP cpassword values and credentials in logon scripts. Returns None when SYSVOL is unreachable."""
    base = base or Path(rf"\\{dns_domain}\SYSVOL\{dns_domain}")
    pol = base / "Policies"
    try:
        if not pol.is_dir():
            return None
    except OSError:
        return None
    t0 = time.perf_counter()
    cp: list[tuple[str, str]] = []
    scanned = 0
    for dirpath, _dirs, names in os.walk(pol):
        if time.perf_counter() - t0 > budget_s or scanned > 20000:
            break
        for n in names:
            if n.lower() in GPP_FILES:
                scanned += 1
                try:
                    text = Path(dirpath, n).read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                for m in _CPASS.finditer(text):
                    if m.group(1):
                        cp.append((str(Path(dirpath, n)), redact(m.group(1))))
    roots = [base / "scripts"] + [p for p in pol.glob("*/*/Scripts")]
    hits, st = scan_roots([r for r in roots if r.exists()], max_files=5000, time_budget_s=max(5.0, budget_s - (time.perf_counter() - t0)), lab_dir="")
    return {"cpassword": cp, "script_hits": hits, "gpp_files": scanned, "script_files": st.get("files_scanned", 0)}


# ------------------------------------------------------------------ evaluation (pure functions)
def _iso(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", s).replace("Z", "+00:00"))
    except ValueError:
        return None


def _age_days(s: str | None, now: datetime | None = None) -> int | None:
    d = _iso(s)
    return None if d is None else ((now or datetime.now(timezone.utc)) - d).days


def _names(items: list[dict], limit: int = 10, extra=lambda _x: "") -> list[str]:
    ev = [f"{x.get('name')}{extra(x)}" for x in items[:limit]]
    return ev + ([f"... and {len(items) - limit} more"] if len(items) > limit else [])


def evaluate_ad(data: dict, now: datetime | None = None) -> list[Finding]:
    """Active Directory findings from the collector JSON. ``now`` is injectable for tests."""
    now = now or datetime.now(timezone.utc)
    F: list[Finding] = []
    L = lambda k: [x for x in as_list(data.get(k)) if isinstance(x, dict)]   # noqa: E731 - PowerShell collapses 1-element arrays
    dom, counts, groups = data.get("domain") or {}, data.get("counts") or {}, data.get("groups") or {}
    dcs = L("dcs")
    lvl, flvl = dom.get("functional_level"), dom.get("forest_level")
    F.append(Finding("CW-AD-001", "Active Directory context", "Domain facts gathered through read-only LDAP queries.", Severity.INFO, Status.INFO,
                     evidence=[f"domain: {dns_from_dn(data.get('domain_dn', ''))}", f"domain level: {_lvl(lvl)} / forest level: {_lvl(flvl)}",
                               f"users: {counts.get('users')} ({counts.get('enabled_users')} enabled), computers: {counts.get('computers')}, domain controllers: {len(dcs)}"]
                     + ([f"results truncated at the query limit"] if data.get("truncated") else [])))

    # --- domain password policy (same rules as the local policy audit)
    pol = dict(dom.get("policy") or {})
    props = pol.pop("pwd_properties", 0) or 0
    pol["PasswordComplexity"] = 1 if props & 1 else 0
    pol["ClearTextPassword"] = 1 if props & 16 else 0
    F.extend(evaluate_policy({k: v for k, v in pol.items() if v is not None}, prefix="CW-ADP", scope="domain"))
    if data.get("fgpp"):
        F.append(Finding("CW-AD-002", "Fine-grained password policies present", f"{data['fgpp']} PSO(s) override the domain policy for some accounts; review them separately.",
                         Severity.INFO, Status.INFO))

    # --- privileged groups
    cnt = lambda g: (groups.get(g) or {}).get("count", 0)      # noqa: E731
    mem = lambda g: (groups.get(g) or {}).get("members", [])  # noqa: E731
    F.append(check("CW-AD-010", "Domain Admins membership size", cnt("Domain Admins") <= 5, Severity.MEDIUM,
                   f"Domain Admins has {cnt('Domain Admins')} direct members (keep it to a handful of named, audited accounts).",
                   evidence=[f"direct members: {cnt('Domain Admins')}", *mem("Domain Admins")[:15]],
                   impact="Every Domain Admin credential is a complete-domain compromise path (T1078.002).",
                   recommendation="Remove non-essential members, use tiered administration, JIT elevation and separate admin accounts.", reference="MITRE ATT&CK T1078.002; Microsoft: Securing privileged access"))
    big = {g: cnt(g) for g in ("Enterprise Admins", "Schema Admins") if cnt(g) > 1}
    F.append(check("CW-AD-011", "Enterprise / Schema Admins membership", not big, Severity.MEDIUM,
                   "Enterprise Admins / Schema Admins should be empty or contain only the built-in Administrator outside of forest changes.",
                   evidence=[f"{g}: {n} members ({', '.join(mem(g)[:5])})" for g, n in big.items()],
                   recommendation="Empty these groups and add members only temporarily when a forest-level change is needed.", reference="MITRE ATT&CK T1078.002"))
    legacy = {g: cnt(g) for g in LEGACY_OPERATORS if cnt(g) > 0}
    F.append(check("CW-AD-012", "Legacy operator groups are empty", not legacy, Severity.MEDIUM,
                   "Account / Server / Print / Backup Operators grant powerful rights (log on to DCs, back up NTDS, load drivers).",
                   evidence=[f"{g}: {n} member(s): {', '.join(mem(g)[:5])}" for g, n in legacy.items()],
                   impact="Members can often escalate to Domain Admin (e.g. Backup Operators can read NTDS.dit).",
                   recommendation="Remove members; delegate narrowly with dedicated roles instead.", reference="MITRE ATT&CK T1078.002; T1003.003"))
    if "Protected Users" in groups:
        priv = cnt("Domain Admins") + cnt("Enterprise Admins")
        F.append(check("CW-AD-013", "Protected Users group used for privileged accounts", cnt("Protected Users") > 0 or priv == 0, Severity.LOW,
                       "Protected Users is empty while privileged accounts exist: they still allow NTLM, RC4 and long-lived TGTs.",
                       evidence=[f"Protected Users members: {cnt('Protected Users')}"],
                       recommendation="Add privileged human accounts to Protected Users (not service accounts).", reference="Microsoft: Protected Users security group"))

    # --- account weaknesses
    kerb = L("kerberoastable")
    kd = lambda x: f"  [SPN {x.get('spn_sample')}, pwd age {_age_days(x.get('pwd_last_set'), now)}d{', PRIVILEGED' if x.get('admin_count') == 1 else ''}]"   # noqa: E731
    k_priv = any(x.get("admin_count") == 1 or (_age_days(x.get("pwd_last_set"), now) or 0) > 365 for x in kerb)
    F.append(check("CW-AD-020", "Kerberoastable user accounts (SPN on a user)", not kerb, Severity.HIGH if k_priv else Severity.MEDIUM,
                   f"{len(kerb)} enabled user account(s) have a servicePrincipalName, so any domain user can request a ticket and crack its password offline.",
                   evidence=_names(kerb, extra=kd), impact="Weak or old service-account passwords are recovered offline without touching the target (T1558.003).",
                   recommendation="Use gMSA / managed service accounts, set 25+ character random passwords, enforce AES (disable RC4) and remove unneeded SPNs.", reference=REF_KERB))
    asrep = L("asrep_roastable")
    F.append(check("CW-AD-021", "AS-REP roastable accounts (pre-authentication disabled)", not asrep, Severity.HIGH,
                   f"{len(asrep)} enabled account(s) do not require Kerberos pre-authentication: anyone can request encrypted material to crack offline.",
                   evidence=_names(asrep, extra=lambda x: f"  [pwd age {_age_days(x.get('pwd_last_set'), now)}d]"),
                   impact="Offline password cracking without any prior credential (T1558.004).",
                   recommendation="Clear 'Do not require Kerberos preauthentication' (userAccountControl 0x400000) on every account unless strictly required.", reference=REF_ASREP))
    nr = L("passwd_notreq")
    F.append(check("CW-AD-022", "Accounts that do not require a password", not nr, Severity.HIGH,
                   f"{len(nr)} enabled account(s) have PASSWD_NOTREQD (0x20) and may have an empty password.", evidence=_names(nr),
                   impact="Empty-password logon, often used for lateral movement (T1078.002).", recommendation="Clear the flag and set a strong password.", reference="MITRE ATT&CK T1078.002"))
    pe = L("pwd_never_expires_priv")
    F.append(check("CW-AD-023", "Privileged accounts with non-expiring passwords", not pe, Severity.MEDIUM,
                   f"{len(pe)} privileged (adminCount=1) enabled account(s) never have to change their password "
                   f"(domain-wide: {data.get('pwd_never_expires_count', '?')} enabled accounts).",
                   evidence=_names(pe, extra=lambda x: f"  [pwd age {_age_days(x.get('pwd_last_set'), now)}d]"),
                   recommendation="Rotate and remove DONT_EXPIRE_PASSWORD from privileged accounts (use gMSA for services).", reference="MITRE ATT&CK T1078.002"))
    rv = L("reversible_pwd")
    F.append(check("CW-AD-024", "Accounts storing passwords with reversible encryption", not rv, Severity.HIGH,
                   f"{len(rv)} enabled account(s) allow reversible password encryption (0x80).", evidence=_names(rv),
                   impact="Equivalent to plaintext passwords for anyone who can read the AD database.", recommendation="Disable the flag and reset the passwords.", reference="MITRE ATT&CK T1003.003"))
    des = L("des_only")
    F.append(check("CW-AD-025", "Accounts restricted to DES Kerberos keys", not des, Severity.MEDIUM,
                   f"{len(des)} enabled account(s) use DES-only Kerberos keys (0x200000).", evidence=_names(des),
                   recommendation="Clear USE_DES_KEY_ONLY and enable AES.", reference=REF_KERB))
    stale = L("priv_stale")
    F.append(check("CW-AD-026", "Stale privileged accounts", not stale, Severity.MEDIUM,
                   f"{len(stale)} enabled privileged account(s) have not logged on for 90+ days (or never).",
                   evidence=_names(stale, extra=lambda x: f"  [last logon {str(x.get('last_logon'))[:10] if x.get('last_logon') else 'never'}]"),
                   impact="Forgotten privileged accounts are ideal persistence and takeover targets.", recommendation="Disable or remove unused privileged accounts.", reference="MITRE ATT&CK T1078.002"))
    guest = L("guest_enabled")
    F.append(check("CW-AD-027", "Domain Guest account disabled", not guest, Severity.HIGH, "The domain Guest account (RID 501) is enabled.",
                   evidence=_names(guest), recommendation="Disable the Guest account.", reference="MITRE ATT&CK T1078.002"))
    a500 = L("admin500")
    if a500 and (_age_days(a500[0].get("last_logon"), now) or 9999) < 30:
        F.append(Finding("CW-AD-028", "Built-in Administrator (RID 500) used recently", "The RID-500 account should be a break-glass account; recent logons suggest daily use.",
                         Severity.INFO, Status.INFO, evidence=[f"{a500[0].get('name')}: last logon {str(a500[0].get('last_logon'))[:10]}"],
                         recommendation="Use named admin accounts and monitor every use of the built-in Administrator."))

    # --- delegation
    unc = L("unconstrained")
    F.append(check("CW-AD-030", "Unconstrained delegation (non-DC)", not unc, Severity.HIGH,
                   f"{len(unc)} enabled non-DC account(s)/computer(s) are trusted for unconstrained delegation (0x80000).", evidence=_names(unc),
                   impact="Any user who authenticates to these hosts leaves a forwardable TGT in memory; combined with coercion (Spooler/PetitPotam) this yields domain compromise (T1558).",
                   recommendation="Remove the flag; use constrained / resource-based constrained delegation and mark privileged users 'Account is sensitive and cannot be delegated'.",
                   reference="MITRE ATT&CK T1558; Microsoft: Kerberos delegation"))
    t2a = L("constrained_t2a4d")
    if t2a:
        F.append(Finding("CW-AD-031", "Constrained delegation with protocol transition", f"{len(t2a)} account(s) can impersonate users to configured services without their credentials.",
                         Severity.LOW, Status.INFO, evidence=_names(t2a), recommendation="Review the allowed-to-delegate-to lists; prefer Kerberos-only constrained delegation.",
                         reference="MITRE ATT&CK T1558"))

    # --- domain-level hardening
    kt = (L("krbtgt") or [{}])[0]
    ka = _age_days(kt.get("pwd_last_set"), now)
    if ka is not None:
        F.append(check("CW-AD-040", "krbtgt password age", ka <= 180, Severity.HIGH, f"The krbtgt password is {ka} days old (rotate it twice, at least every 180 days).",
                       evidence=[f"krbtgt password last set {str(kt.get('pwd_last_set'))[:10]} ({ka} days ago)"],
                       impact="A stolen krbtgt hash allows forging Golden Tickets that stay valid until it is rotated twice (T1558.001).",
                       recommendation="Rotate the krbtgt password twice (with replication in between) and schedule it.", reference="MITRE ATT&CK T1558.001"))
    maq = dom.get("machine_account_quota")
    if maq is not None:
        F.append(check("CW-AD-041", "MachineAccountQuota", int(maq) == 0, Severity.MEDIUM, f"Any authenticated user can join up to {maq} computers to the domain.",
                       evidence=[f"ms-DS-MachineAccountQuota = {maq}"], impact="Enables RBCD / relay chains that need a controllable machine account (T1136.002).",
                       recommendation="Set ms-DS-MachineAccountQuota to 0 and delegate domain join to a dedicated group.", reference="MITRE ATT&CK T1136.002"))
    laps = data.get("laps") or {}
    non_dc = max(0, int(counts.get("computers") or 0) - len(dcs))
    has_schema = laps.get("legacy_schema") or laps.get("windows_schema")
    covered = int(laps.get("computers_with_laps") or 0)
    laps_ok = bool(has_schema) and (non_dc == 0 or covered >= 0.9 * non_dc)
    F.append(check("CW-AD-042", "LAPS manages local administrator passwords", laps_ok, Severity.MEDIUM if not has_schema else Severity.LOW,
                   "LAPS schema extension not found: identical local admin passwords across machines enable pass-the-hash lateral movement." if not has_schema
                   else f"Only {covered} of {non_dc} computers have a LAPS-managed password.",
                   evidence=[f"legacy LAPS schema: {bool(laps.get('legacy_schema'))}", f"Windows LAPS schema: {bool(laps.get('windows_schema'))}", f"computers with LAPS: {covered}/{non_dc}"],
                   recommendation="Deploy Windows LAPS (or legacy LAPS) to all workstations and servers.", reference="MITRE ATT&CK T1078.003; T1550.002"))
    if lvl is not None:
        F.append(check("CW-AD-043", "Domain functional level", int(lvl) >= 7, Severity.MEDIUM if int(lvl) < 5 else Severity.LOW,
                       f"Domain functional level is {_lvl(lvl)}; modern protections (Protected Users, authentication policies, AES defaults) need 2012 R2/2016+.",
                       evidence=[f"domain: {_lvl(lvl)}, forest: {_lvl(flvl)}"], recommendation="Raise the functional levels after retiring older domain controllers.",
                       reference="Microsoft: Active Directory functional levels"))
    old = L("old_os")
    F.append(check("CW-AD-044", "Computers running unsupported Windows versions", not old, Severity.HIGH,
                   f"{len(old)} enabled computer account(s) report an end-of-life operating system.",
                   evidence=_names(old, extra=lambda x: f"  [{x.get('os')}]"), impact="Unpatched hosts are the easiest lateral-movement pivots (T1210).",
                   recommendation="Upgrade, isolate or retire these systems.", reference="MITRE ATT&CK T1210"))
    risky = []
    for t in L("trusts"):
        attrs = int(t.get("attributes") or 0)
        if int(t.get("type") or 0) == 2 and not (attrs & 0x4) and not (attrs & 0x8):
            risky.append(f"{t.get('name')} (direction {t.get('direction')}, attributes 0x{attrs:x}): SID filtering not enforced")
    if L("trusts"):
        F.append(check("CW-AD-045", "External trusts enforce SID filtering", not risky, Severity.MEDIUM, "An external trust without SID filtering allows SID-history injection from the trusted domain.",
                       evidence=risky or [f"{len(L('trusts'))} trust(s) reviewed"], recommendation="Enable quarantine (netdom trust /quarantine:yes) on external trusts.", reference="MITRE ATT&CK T1134.005"))
    pre = [m for m in (groups.get("Pre-Windows 2000 Compatible Access") or {}).get("members", []) if m in ("S-1-1-0", "S-1-5-7")]
    if "Pre-Windows 2000 Compatible Access" in groups:
        F.append(check("CW-AD-046", "Pre-Windows 2000 Compatible Access excludes Everyone/Anonymous", not pre, Severity.HIGH,
                       "Everyone / Anonymous can enumerate users and groups without authenticating.", evidence=pre,
                       recommendation="Remove Everyone and Anonymous Logon from the group.", reference="MITRE ATT&CK T1087.002"))
    cas = L("cas")
    if cas:
        F.append(Finding("CW-AD-003", "Active Directory Certificate Services present",
                         "Enterprise CA(s) found. Misconfigured templates / CA settings (ESC1-ESC8) are a common domain-takeover path; review them with a dedicated tool.",
                         Severity.INFO, Status.INFO, evidence=[f"CA: {c.get('name')} on {c.get('host')}" for c in cas],
                         recommendation="Audit certificate templates and CA permissions (Certify / Certipy / PSPKIAudit).", reference="SpecterOps: Certified Pre-Owned; MITRE ATT&CK T1649"))
    return F


def evaluate_dc_hardening(v: dict) -> list[Finding]:
    """Domain-controller-local hardening (pure function over ``dc_values()``)."""
    F: list[Finding] = []
    ls = v.get("ldap_signing")
    F.append(check("CW-AD-050", "LDAP server signing is required", ls == 2, Severity.MEDIUM,
                   f"LDAPServerIntegrity = {ls if ls is not None else 'not set (negotiate)'}: unsigned LDAP binds are accepted.",
                   evidence=[f"LDAPServerIntegrity = {ls}"], impact="LDAP relay (NTLM -> LDAP) can create accounts or grant rights (T1557).",
                   recommendation="Set 'Domain controller: LDAP server signing requirements' to 'Require signing' (value 2) after auditing clients.", reference="MITRE ATT&CK T1557; Microsoft ADV190023"))
    cb = v.get("channel_binding")
    F.append(check("CW-AD-051", "LDAP channel binding is enforced", cb == 2, Severity.MEDIUM, f"LdapEnforceChannelBinding = {cb if cb is not None else 'not set (disabled)'}.",
                   evidence=[f"LdapEnforceChannelBinding = {cb}"], recommendation="Set LdapEnforceChannelBinding to 2 (always) after auditing clients.", reference="MITRE ATT&CK T1557; Microsoft ADV190023"))
    zl = v.get("full_secure_channel"); allow = v.get("vulnerable_allowlist")
    F.append(check("CW-AD-052", "Netlogon secure channel enforcement (Zerologon)", zl != 0 and not allow, Severity.CRITICAL,
                   "Zerologon (CVE-2020-1472) enforcement is disabled or a vulnerable-channel allow list exists.",
                   evidence=[f"FullSecureChannelProtection = {zl}", f"vulnerablechannelallowlist present: {bool(allow)}"],
                   impact="Unauthenticated attacker can reset the DC machine password and take over the domain (T1210).",
                   recommendation="Remove the allow list and set FullSecureChannelProtection to 1 (or leave unset on a patched DC).", reference="CVE-2020-1472; MITRE ATT&CK T1210"))
    if v.get("smb_signing_required") is not None:
        F.append(check("CW-AD-053", "SMB signing required on the domain controller", v["smb_signing_required"] == 1, Severity.HIGH, "The DC does not require SMB signing.",
                       evidence=[f"RequireSecuritySignature = {v['smb_signing_required']}"], recommendation="Require SMB signing on domain controllers.", reference="MITRE ATT&CK T1557.001"))
    sp = v.get("spooler") or {}
    if sp:
        running = str(sp.get("Status", "")).lower() == "running"
        F.append(check("CW-AD-054", "Print Spooler is not running on the domain controller", not running, Severity.HIGH,
                       "The Print Spooler service runs on a DC: it enables authentication coercion (PrinterBug) and PrintNightmare-class exploits.",
                       evidence=[f"Spooler: {sp.get('Status')} / {sp.get('StartType')}"], impact="Forced DC authentication to an attacker-controlled host, relayable for domain takeover (T1187).",
                       recommendation="Stop and disable the Print Spooler on domain controllers: `Stop-Service Spooler; Set-Service Spooler -StartupType Disabled`.", reference="MITRE ATT&CK T1187; CVE-2021-34527"))
    return F


def evaluate_sysvol(res: dict | None) -> list[Finding]:
    if res is None:
        return [Finding("CW-AD-060", "SYSVOL not reachable", "Could not read SYSVOL; GPP passwords and logon-script credentials were not checked.", Severity.INFO, Status.ERROR)]
    cp = res["cpassword"]
    F = [check("CW-AD-060", "No Group Policy Preferences passwords (cpassword) in SYSVOL", not cp, Severity.CRITICAL,
               f"{len(cp)} GPP setting(s) contain a cpassword. Microsoft published the AES key (MS14-025): any domain user can decrypt them.",
               evidence=[f"{p}  cpassword = {red}" for p, red in cp[:10]], impact="Domain-wide readable credentials, often for local or service accounts (T1552.006).",
               recommendation="Delete the GPP settings, rotate every exposed password and use LAPS / gMSA instead.", reference="MS14-025; MITRE ATT&CK T1552.006",
               pass_note=f"{res['gpp_files']} GPP preference file(s) checked: no cpassword found.")]
    F.extend(build_findings(res["script_hits"], prefix="CW-ADS", limit=50))
    if not res["script_hits"]:
        F.append(Finding("CW-ADS-000", "No plaintext secrets in SYSVOL logon scripts", f"{res['script_files']} script file(s) scanned.", Severity.INFO, Status.PASS))
    return F


# ------------------------------------------------------------------ module
class ActiveDirectoryModule(AuditModule):
    key = "active_directory"
    title = "Active Directory"

    def collect(self, result: ModuleResult) -> None:
        role = host_role()
        result.data["role"] = role
        if not role["domain_joined"]:
            result.findings.append(Finding("CW-AD-000", "Host is not domain-joined", "Active Directory checks apply to domain members and domain controllers; nothing to audit on this host.",
                                      Severity.INFO, Status.INFO))
            return
        self.progress("Querying Active Directory (read-only LDAP)", 10)
        data, err = collect_ad_data()
        if data is None:
            result.findings.append(Finding("CW-AD-000", "Active Directory could not be queried", err, Severity.INFO, Status.ERROR,
                                      recommendation="Run on a domain-joined host with network access to a domain controller, as a domain user."))
            return
        counts = data.get("counts") or {}
        result.data.update(domain=data.get("domain_dn"), users=counts.get("users"), enabled_users=counts.get("enabled_users"), computers=counts.get("computers"),
                      functional_level=(data.get("domain") or {}).get("functional_level"), domain_controllers=len(as_list(data.get("dcs"))))
        self.progress("Evaluating Active Directory configuration", 60)
        result.findings.extend(evaluate_ad(data))
        if role["is_dc"]:
            self.progress("Domain controller hardening", 75)
            result.findings.extend(evaluate_dc_hardening(dc_values()))
        if self.options.get("ad_sysvol", True):
            self.progress("Scanning SYSVOL (GPP passwords, logon scripts)", 85)
            result.findings.extend(evaluate_sysvol(scan_sysvol(dns_from_dn(data.get("domain_dn", "")) or role["dns_domain"])))
