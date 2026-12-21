"""Module 3: Windows Credential Security. Metadata and configuration only.

No passwords, hashes, tickets or secrets are read. Credential Manager entries are enumerated with
CredEnumerateW but the credential blob (the secret) is never accessed.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes as w

from core.models import Finding, ModuleResult, Severity, Status
from core.system_info import current_user
from core.winutil import IS_WINDOWS, powershell_json, reg_exists, reg_get, reg_subkeys
from modules.base import AuditModule, check

LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
WDIGEST = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
MSV = r"SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0"
WINLOGON = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
KERB_POL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters"
KERB = r"SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters"
HELLO = r"SOFTWARE\Policies\Microsoft\PassportForWork"
PIN_PROVIDER = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{D6886603-9D2F-4EB2-B667-1971041FA96B}"
CTYPE = {1: "Generic", 2: "Domain password", 3: "Domain certificate", 4: "Domain visible password"}
LM_TEXT = {0: "LM+NTLM", 1: "LM+NTLM (NTLMv2 if negotiated)", 2: "NTLM only", 3: "NTLMv2 only",
           4: "NTLMv2 only, refuse LM", 5: "NTLMv2 only, refuse LM and NTLM"}


def credential_manager_entries() -> tuple[list[dict] | None, int]:
    """Metadata of the current user's stored credentials. The secret blob is never read."""
    if not IS_WINDOWS:
        return None, -1

    class CRED(ctypes.Structure):
        _fields_ = [("Flags", w.DWORD), ("Type", w.DWORD), ("TargetName", w.LPWSTR), ("Comment", w.LPWSTR),
                    ("LastWritten", w.FILETIME), ("CredentialBlobSize", w.DWORD), ("CredentialBlob", ctypes.c_void_p),
                    ("Persist", w.DWORD), ("AttributeCount", w.DWORD), ("Attributes", ctypes.c_void_p),
                    ("TargetAlias", w.LPWSTR), ("UserName", w.LPWSTR)]
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    count = w.DWORD()
    arr = ctypes.POINTER(ctypes.POINTER(CRED))()
    if not adv.CredEnumerateW(None, 0, ctypes.byref(count), ctypes.byref(arr)):
        err = ctypes.get_last_error()
        return ([], 0) if err == 1168 else (None, err)   # 1168 NOT_FOUND = empty vault; 1312 = no vault in this session
    out = [{"target": arr[i].contents.TargetName or "", "type": CTYPE.get(arr[i].contents.Type, "Other"),
            "persist": {1: "session", 2: "local machine", 3: "enterprise"}.get(arr[i].contents.Persist, "?")}
           for i in range(count.value)]
    adv.CredFree(arr)
    return out, 0


def analyze_credman(entries: list[dict]) -> list[Finding]:
    rdp = sorted({e["target"].split("/", 1)[1] for e in entries if e["target"].upper().startswith("TERMSRV/")})
    domain_pw = [e for e in entries if e["type"] in ("Domain password", "Domain visible password")]
    by_type: dict[str, int] = {}
    for e in entries:
        by_type[e["type"]] = by_type.get(e["type"], 0) + 1
    f = [Finding("CW-WSEC-001", "Windows Credential Manager inventory",
                 f"{len(entries)} stored credential(s) for the current user (secrets were not read).", Severity.INFO, Status.INFO,
                 evidence=[f"{k}: {v}" for k, v in sorted(by_type.items())] or ["vault is empty"],
                 reference="MITRE ATT&CK T1555.004 Windows Credential Manager")]
    f.append(check("CW-WSEC-002", "Saved RDP/domain credentials in Credential Manager", not (rdp or domain_pw), Severity.MEDIUM,
                   "Reusable credentials are stored and can be extracted by malware running as this user.",
                   evidence=[f"RDP host: {h}" for h in rdp] + [f"{len(domain_pw)} domain password entr(y/ies)"] if (rdp or domain_pw) else [],
                   impact="Credentials saved for RDP or domain resources enable lateral movement if the profile is compromised (T1555.004).",
                   recommendation="Remove unneeded entries (`cmdkey /delete`), prefer Windows Hello / smart cards and Remote Credential Guard.",
                   reference="MITRE ATT&CK T1555.004"))
    return f


def credential_guard_state() -> dict | None:
    d = powershell_json("Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\\Microsoft\\Windows\\DeviceGuard | "
                        "Select-Object VirtualizationBasedSecurityStatus,SecurityServicesConfigured,SecurityServicesRunning | ConvertTo-Json -Compress")
    return d if isinstance(d, dict) else None


class WindowsCredentialSecurityModule(AuditModule):
    key = "windows_security"
    title = "Windows Credential Security"

    def collect(self, r: ModuleResult) -> None:
        F = r.findings
        self.progress("LSA and credential protections", 10)
        ppl = reg_get("HKLM", LSA, "RunAsPPL")
        F.append(check("CW-WSEC-010", "LSA protection (RunAsPPL)", ppl in (1, 2), Severity.HIGH,
                       "LSASS is not running as a Protected Process Light.", evidence=[f"RunAsPPL = {ppl}"],
                       impact="Credential-dumping tools can read LSASS memory (MITRE T1003.001).",
                       recommendation="Enable 'Configure LSASS to run as a protected process' (RunAsPPL=1/2) and reboot.",
                       reference="MITRE T1003.001; Microsoft: Configure added LSA protection"))
        wd = reg_get("HKLM", WDIGEST, "UseLogonCredential")
        F.append(check("CW-WSEC-011", "WDigest cleartext credential caching", wd != 1, Severity.CRITICAL,
                       "WDigest keeps plaintext passwords in LSASS memory.", evidence=[f"UseLogonCredential = {wd}"],
                       impact="Plaintext passwords of logged-on users can be dumped.",
                       recommendation="Set UseLogonCredential to 0.", reference="MITRE T1003.001; KB2871997"))
        cg = credential_guard_state() or {}
        running = cg.get("SecurityServicesRunning") or []
        running = running if isinstance(running, list) else [running]
        F.append(check("CW-WSEC-012", "Credential Guard", 1 in running, Severity.MEDIUM,
                       "Credential Guard (VBS isolation of secrets) is not running.",
                       evidence=[f"VBS status = {cg.get('VirtualizationBasedSecurityStatus')}", f"Services running = {running}",
                                 f"LsaCfgFlags = {reg_get('HKLM', LSA, 'LsaCfgFlags')}"],
                       impact="NTLM hashes and Kerberos TGTs remain accessible to code with SYSTEM rights.",
                       recommendation="Enable virtualization-based security and Credential Guard (requires UEFI, Secure Boot, virtualization support).",
                       reference="Microsoft: Credential Guard overview"))
        self.progress("NTLM and LM settings", 35)
        lm = reg_get("HKLM", LSA, "LmCompatibilityLevel", 3)
        F.append(check("CW-WSEC-013", "LAN Manager authentication level", lm >= 5, Severity.HIGH if lm < 3 else Severity.MEDIUM,
                       f"Level {lm} permits: {LM_TEXT.get(lm, '?')} (recommended: level 5).",
                       evidence=[f"LmCompatibilityLevel = {lm} ({LM_TEXT.get(lm, '?')})"],
                       impact="LM/NTLMv1 responses can be cracked or relayed quickly (MITRE T1557.001).",
                       recommendation="Set 'Network security: LAN Manager authentication level' to 'Send NTLMv2 response only. Refuse LM & NTLM'.",
                       reference="MITRE T1557.001; CIS Win11 Security Options"))
        nolm = reg_get("HKLM", LSA, "NoLMHash", 1)
        F.append(check("CW-WSEC-014", "LM hash storage disabled", nolm == 1, Severity.HIGH, "LM hashes of new passwords are stored.",
                       evidence=[f"NoLMHash = {nolm}"], recommendation="Enable 'Do not store LAN Manager hash value on next password change'.",
                       reference="CIS Win11 Security Options"))
        ra = reg_get("HKLM", LSA, "RestrictAnonymous", 0)
        ras = reg_get("HKLM", LSA, "RestrictAnonymousSAM", 1)
        F.append(check("CW-WSEC-015", "Anonymous enumeration of accounts/shares", ra >= 1 and ras == 1, Severity.MEDIUM,
                       "Anonymous users may enumerate SAM accounts or shares.", evidence=[f"RestrictAnonymous = {ra}", f"RestrictAnonymousSAM = {ras}"],
                       recommendation="Set RestrictAnonymous=1 and RestrictAnonymousSAM=1.", reference="CIS Win11 Security Options; MITRE T1087"))
        send = reg_get("HKLM", MSV, "RestrictSendingNTLMTraffic")
        F.append(Finding("CW-WSEC-016", "Outgoing NTLM restriction policy", "NTLM outbound traffic policy value.", Severity.INFO, Status.INFO,
                         evidence=[f"RestrictSendingNTLMTraffic = {send if send is not None else 'not configured (allow all)'}"],
                         recommendation="After auditing NTLM usage, restrict or deny outgoing NTLM where possible."))
        self.progress("Kerberos and cached logons", 55)
        domain = reg_get("HKLM", r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "Domain", "")
        enc = reg_get("HKLM", KERB_POL, "SupportedEncryptionTypes", reg_get("HKLM", KERB, "SupportedEncryptionTypes"))
        if enc is None:
            F.append(Finding("CW-WSEC-020", "Kerberos encryption types",
                             "Not configured; OS defaults apply." + ("" if domain else " Host is not domain-joined, Kerberos is rarely used."),
                             Severity.INFO, Status.INFO, evidence=[f"domain = {domain or 'WORKGROUP/none'}"]))
        else:
            weak = [n for bit, n in ((1, "DES-CBC-CRC"), (2, "DES-CBC-MD5"), (4, "RC4-HMAC")) if enc & bit]
            F.append(check("CW-WSEC-020", "Kerberos weak encryption types", not weak, Severity.MEDIUM,
                           "Weak Kerberos ciphers are allowed.", evidence=[f"SupportedEncryptionTypes = {enc}", f"weak: {', '.join(weak) or 'none'}"],
                           impact="Weak ciphers ease offline cracking of tickets (Kerberoasting, MITRE T1558.003).",
                           recommendation="Allow only AES128/AES256 (value 24).", reference="MITRE T1558.003"))
        cached = reg_get("HKLM", WINLOGON, "CachedLogonsCount")
        try:
            cn = int(cached) if cached is not None else 10
        except (TypeError, ValueError):
            cn = 10
        F.append(check("CW-WSEC-021", "Cached domain logons", cn <= 4 or not domain, Severity.LOW,
                       f"{cn} cached domain logons are kept on this host.", evidence=[f"CachedLogonsCount = {cn}", f"domain = {domain or 'none'}"],
                       impact="Cached credential verifiers can be extracted and cracked offline (T1003.005).",
                       recommendation="Set 'Interactive logon: Number of previous logons to cache' to 4 or fewer (0-1 on servers).", reference="MITRE T1003.005"))
        al = reg_get("HKLM", WINLOGON, "AutoAdminLogon")
        has_pw = reg_exists("HKLM", WINLOGON, "DefaultPassword")   # presence only: the value is never read
        F.append(check("CW-WSEC-022", "Automatic logon with stored password", not (str(al) == "1" and has_pw), Severity.CRITICAL,
                       "AutoAdminLogon is enabled and a DefaultPassword is stored in cleartext in the registry.",
                       evidence=[f"AutoAdminLogon = {al}", "DefaultPassword value present: [REDACTED]"],
                       impact="Any local user can read the password from the Winlogon key (T1552.002).",
                       recommendation="Disable AutoAdminLogon and delete DefaultPassword.", reference="MITRE T1552.002"))
        self.progress("Windows Hello and Credential Manager", 75)
        sid = (current_user().get("sid") or "")
        pin = sid in reg_subkeys("HKLM", PIN_PROVIDER) if sid else False
        hello_pol = reg_get("HKLM", HELLO, "Enabled")
        F.append(Finding("CW-WSEC-030", "Windows Hello for Business / PIN", "Windows Hello configuration (metadata only).",
                         Severity.INFO, Status.PASS if pin else Status.INFO,
                         evidence=[f"PIN enrolled for current user: {pin}",
                                   f"PassportForWork policy Enabled = {hello_pol if hello_pol is not None else 'not configured'}"],
                         recommendation="" if pin else "Enroll Windows Hello (PIN/biometrics) to replace password sign-in where supported."))
        entries, err = credential_manager_entries()
        if entries is None:
            why = ("This logon session has no credential vault (remote/service logon, e.g. SSH). Run CREDWATCH from an interactive desktop session."
                   if err == 1312 else f"CredEnumerate failed (Win32 error {err}).")
            F.append(Finding("CW-WSEC-001", "Credential Manager not readable", why, Severity.INFO, Status.ERROR,
                             recommendation="Launch CREDWATCH in the interactive user session to inventory stored credentials."))
        else:
            F.extend(analyze_credman(entries))
        r.data.update(credential_guard=cg, lm_compatibility=lm, domain=domain, credman_count=len(entries or []))
