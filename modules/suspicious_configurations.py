"""Module 7: Security Configuration Auditor (read-only)."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from core.models import Finding, ModuleResult, Severity, Status
from core.permissions import uac_status
from core.risk_analyzer import compute_score
from core.system_info import defender_status, firewall_profiles, host_role, local_users
from core.winutil import as_list, powershell_json, reg_get
from modules.base import AuditModule, check

# service -> (severity, why)
RISKY_SERVICES = {
    "TlntSvr": (Severity.HIGH, "Telnet transmits credentials in cleartext."),
    "RemoteRegistry": (Severity.MEDIUM, "Allows remote registry access."),
    "SNMP": (Severity.MEDIUM, "SNMP v1/v2c community strings travel in cleartext."),
    "FTPSVC": (Severity.MEDIUM, "FTP transmits credentials in cleartext."),
    "WebClient": (Severity.MEDIUM, "WebDAV client enables NTLM relay/coercion over HTTP."),
    "simptcp": (Severity.LOW, "Legacy Simple TCP/IP services."),
    "SSDPSRV": (Severity.LOW, "UPnP discovery increases the network attack surface."),
    "upnphost": (Severity.LOW, "UPnP device host increases the attack surface."),
    "W3SVC": (Severity.LOW, "Web server (IIS) installed; verify it is intended."),
}
RDP_TCP = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
PS_POL = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell"
BROAD_SIDS = {"S-1-1-0": "Everyone", "S-1-5-11": "Authenticated Users", "S-1-5-32-545": "Users"}
BROAD_EXCL = re.compile(r"^(?:[a-z]:|\*|[a-z]:\\users)$")     # drive roots, wildcard, whole Users tree


def _services() -> list[dict]:
    names = ",".join(f"'{n}'" for n in [*RISKY_SERVICES, "sshd"])
    return [s for s in as_list(powershell_json(
        f"Get-Service -Name {names} -ErrorAction SilentlyContinue | Select-Object Name,"
        "@{n='Status';e={[string]$_.Status}},@{n='StartType';e={[string]$_.StartType}} | ConvertTo-Json -Compress")) if isinstance(s, dict)]


def _smb() -> dict | None:
    d = powershell_json("Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol,EnableSMB2Protocol,"
                        "RequireSecuritySignature,EncryptData,RejectUnencryptedAccess | ConvertTo-Json -Compress")
    return d if isinstance(d, dict) else None


def _writable_path_dirs() -> list[dict]:
    # Pure .NET (no Get-Acl/Test-Path): those cmdlets live in modules that fail to autoload on some hosts (e.g. GitHub runners).
    script = (r"$sids='S-1-1-0','S-1-5-11','S-1-5-32-545';$rx='Write|Modify|FullControl|CreateFiles|AppendData';"
              r"@([Environment]::GetEnvironmentVariable('Path','Machine') -split ';' | Where-Object {$_ -and [IO.Directory]::Exists($_)} | "
              r"ForEach-Object { $p=$_; try{$rules=[IO.Directory]::GetAccessControl($p).GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])}catch{continue}; "
              r"foreach($a in $rules){ if($a.AccessControlType -eq 'Allow'){ $s=$a.IdentityReference.Value; "
              r"if(($sids -contains $s) -and ($a.FileSystemRights.ToString() -match $rx)){ [pscustomobject]@{path=$p;sid=$s;rights=$a.FileSystemRights.ToString()} } } } }) | ConvertTo-Json -Compress")
    return [x for x in as_list(powershell_json(script, 90)) if isinstance(x, dict)]


def _unquoted_services() -> list[dict]:
    script = (r"Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.PathName -notmatch '^\"' -and "
              r"(($_.PathName -split '\.exe',2)[0] -match ' ') -and $_.PathName -match '^[A-Za-z]:\\' } | "
              r"Select-Object Name,PathName,StartMode,StartName | ConvertTo-Json -Compress")
    return [x for x in as_list(powershell_json(script, 90)) if isinstance(x, dict)]


class SecurityConfigurationModule(AuditModule):
    key = "security_config"
    title = "Security Configuration"

    def collect(self, r: ModuleResult) -> None:
        F = r.findings
        self.progress("Windows Defender", 5)
        d = defender_status()
        if "error" in d:
            F.append(Finding("CW-SEC-001", "Windows Defender status unavailable", d["error"], Severity.INFO, Status.ERROR))
        else:
            F.append(check("CW-SEC-001", "Defender real-time protection", bool(d.get("RealTimeProtectionEnabled")), Severity.HIGH,
                           "Real-time protection is off.", evidence=[f"RealTimeProtectionEnabled = {d.get('RealTimeProtectionEnabled')}"],
                           impact="Malware and credential-theft tools run undetected.", recommendation="Enable real-time protection.",
                           reference="MITRE T1562.001 Impair Defenses"))
            F.append(check("CW-SEC-002", "Defender tamper protection", bool(d.get("IsTamperProtected")), Severity.MEDIUM,
                           "Tamper protection is off; malware can disable Defender.", evidence=[f"IsTamperProtected = {d.get('IsTamperProtected')}"],
                           recommendation="Enable Tamper Protection in Windows Security.", reference="MITRE T1562.001"))
            try:
                age = (datetime.now(timezone.utc) - datetime.fromisoformat(d["SignatureUpdated"])).days
            except (KeyError, ValueError, TypeError):
                age = None
            if age is not None:
                F.append(check("CW-SEC-003", "Defender signature freshness", age <= 7, Severity.MEDIUM,
                               f"Signatures are {age} days old.", evidence=[f"SignatureUpdated = {d.get('SignatureUpdated')}"],
                               recommendation="Update Defender definitions (Update-MpSignature)."))
            pref = powershell_json("Get-MpPreference | Select-Object ExclusionPath,ExclusionExtension,ExclusionProcess | ConvertTo-Json -Compress")
            if isinstance(pref, dict):
                paths = [str(x) for x in as_list(pref.get("ExclusionPath")) if x and "Administrator" not in str(x)]
                if any("N/A" in p for p in paths):
                    paths = []
                broad = [p for p in paths if BROAD_EXCL.match(p.strip().rstrip("\\/").lower())]
                F.append(check("CW-SEC-004", "Defender exclusions", not broad, Severity.MEDIUM, "Very broad exclusion paths configured.",
                               evidence=[f"exclusion paths: {len(paths)}", *[f"broad: {b}" for b in broad]],
                               impact="Attackers hide tools in excluded locations.", recommendation="Remove drive-wide exclusions.",
                               pass_note=f"{len(paths)} path exclusion(s), none overly broad."))
        self.progress("Firewall and UAC", 20)
        fw = firewall_profiles()
        for i, (prof, on) in enumerate(fw.items(), 10):
            F.append(check(f"CW-SEC-0{i}", f"Firewall enabled ({prof} profile)", on is True, Severity.HIGH,
                           f"Windows Firewall is {'unknown' if on is None else 'disabled'} for the {prof} profile.",
                           evidence=[f"EnableFirewall = {on}"], impact="All inbound services are directly exposed to the network.",
                           recommendation=f"Enable the {prof} firewall profile: `Set-NetFirewallProfile -Profile {prof} -Enabled True`.",
                           reference="CIS Win11 Windows Defender Firewall; MITRE T1562.004"))
        u = uac_status()
        F.append(check("CW-SEC-020", "User Account Control enabled", u["enabled"] is True, Severity.HIGH, "UAC (EnableLUA) is disabled.",
                       evidence=[f"EnableLUA = {u['enabled']}"], impact="Processes run with full admin rights silently.",
                       recommendation="Enable UAC and reboot.", reference="MITRE T1548.002"))
        F.append(check("CW-SEC-021", "UAC admin prompt behavior", u["admin_prompt_behavior"] not in (0,), Severity.HIGH,
                       "Administrators are elevated without any prompt.", evidence=[f"ConsentPromptBehaviorAdmin = {u['admin_prompt_behavior']} ({u['admin_prompt_text']})"],
                       recommendation="Use 'Prompt for consent on the secure desktop' (value 2).", reference="MITRE T1548.002"))
        F.append(check("CW-SEC-022", "UAC secure desktop", u["secure_desktop"] in (1, None), Severity.LOW,
                       "Elevation prompts are not shown on the secure desktop.", evidence=[f"PromptOnSecureDesktop = {u['secure_desktop']}"],
                       recommendation="Enable PromptOnSecureDesktop."))
        self.progress("RDP and SMB", 35)
        rdp_on = reg_get("HKLM", r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections", 1) == 0
        nla = reg_get("HKLM", RDP_TCP, "UserAuthentication", 1)
        port = reg_get("HKLM", RDP_TCP, "PortNumber", 3389)
        F.append(check("CW-SEC-030", "Remote Desktop exposure", not rdp_on, Severity.MEDIUM, "Remote Desktop is enabled.",
                       evidence=[f"fDenyTSConnections = {0 if rdp_on else 1}", f"port = {port}"],
                       impact="RDP is a prime target for brute force and credential reuse (T1021.001).",
                       recommendation="Disable RDP if unused, otherwise restrict by firewall/VPN and require NLA + MFA.", reference="MITRE T1021.001",
                       pass_note="Remote Desktop is disabled."))
        if rdp_on:
            F.append(check("CW-SEC-031", "RDP Network Level Authentication", nla == 1, Severity.HIGH, "NLA is not required for RDP.",
                           evidence=[f"UserAuthentication = {nla}"], recommendation="Require Network Level Authentication.", reference="CIS Win11 Remote Desktop Services"))
        smb = _smb()
        if smb:
            F.append(check("CW-SEC-040", "SMBv1 disabled", not smb.get("EnableSMB1Protocol"), Severity.HIGH, "SMBv1 server is enabled.",
                           evidence=[f"EnableSMB1Protocol = {smb.get('EnableSMB1Protocol')}"], impact="Exposed to EternalBlue-class attacks.",
                           recommendation="`Set-SmbServerConfiguration -EnableSMB1Protocol $false`", reference="MS17-010; MITRE T1210"))
            F.append(check("CW-SEC-041", "SMB signing required", bool(smb.get("RequireSecuritySignature")), Severity.MEDIUM,
                           "SMB signing is not required on the server.", evidence=[f"RequireSecuritySignature = {smb.get('RequireSecuritySignature')}"],
                           impact="NTLM relay against SMB is possible (T1557.001).", recommendation="Require SMB signing.", reference="MITRE T1557.001"))
        else:
            F.append(Finding("CW-SEC-040", "SMB configuration unavailable", "Get-SmbServerConfiguration failed.", Severity.INFO, Status.ERROR))
        llmnr = reg_get("HKLM", r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast")
        F.append(check("CW-SEC-042", "LLMNR disabled", llmnr == 0, Severity.MEDIUM, "LLMNR name resolution is enabled.",
                       evidence=[f"EnableMulticast = {llmnr if llmnr is not None else 'not configured (enabled)'}"],
                       impact="LLMNR/NBT-NS poisoning captures NTLM hashes on the LAN (T1557.001).",
                       recommendation="Disable LLMNR via policy (Turn off multicast name resolution).", reference="MITRE T1557.001"))
        self.progress("PowerShell", 50)
        sbl = reg_get("HKLM", PS_POL + r"\ScriptBlockLogging", "EnableScriptBlockLogging")
        F.append(check("CW-SEC-050", "PowerShell script block logging", sbl == 1, Severity.LOW, "Script block logging is not enabled.",
                       evidence=[f"EnableScriptBlockLogging = {sbl}"], impact="PowerShell attacks leave no content trail.",
                       recommendation="Enable script block logging by policy.", reference="MITRE T1059.001"))
        v2 = powershell_json("Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root | Select-Object @{n='State';e={[string]$_.State}} | ConvertTo-Json -Compress", 90)
        if isinstance(v2, dict) and v2.get("State"):
            F.append(check("CW-SEC-051", "PowerShell 2.0 disabled", v2["State"].lower() == "disabled", Severity.MEDIUM,
                           "PowerShell 2.0 can be used to bypass modern logging/AMSI.", evidence=[f"State = {v2['State']}"],
                           recommendation="Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root", reference="MITRE T1059.001"))
        elif v2 is None:
            F.append(check("CW-SEC-051", "PowerShell 2.0 disabled", True, Severity.MEDIUM, "", pass_note="PowerShell 2.0 feature is not present or not queryable on this build."))
        ep = powershell_json("Get-ExecutionPolicy -Scope LocalMachine | ForEach-Object {[string]$_} | ConvertTo-Json -Compress")
        if isinstance(ep, str):
            F.append(check("CW-SEC-052", "PowerShell execution policy (LocalMachine)", ep.lower() not in ("unrestricted", "bypass"), Severity.LOW,
                           f"Execution policy is {ep}.", evidence=[f"LocalMachine = {ep}"],
                           recommendation="Use RemoteSigned or AllSigned (not a security boundary, but reduces accidental execution)."))
        self.progress("Services", 60)
        svcs = {s["Name"]: s for s in _services()}
        for name, (sev, why) in RISKY_SERVICES.items():
            s = svcs.get(name)
            if s:
                running = s["Status"].lower() == "running"
                F.append(check(f"CW-SEC-06{list(RISKY_SERVICES).index(name)}", f"Unnecessary service: {name}", not running,
                               sev, f"{name} is running ({s['StartType']}). {why}", evidence=[f"{name}: {s['Status']} / {s['StartType']}"],
                               recommendation=f"Stop and disable {name} if not required."))
        if "sshd" in svcs:
            F.append(Finding("CW-SEC-069", "OpenSSH Server present", "Remote administration over SSH is available.", Severity.INFO, Status.INFO,
                             evidence=[f"sshd: {svcs['sshd']['Status']} / {svcs['sshd']['StartType']}"],
                             recommendation="Restrict to key authentication and limit allowed users."))
        self.progress("Local accounts", 70)
        users = local_users()
        is_dc = host_role()["is_dc"]
        if is_dc:
            F.append(Finding("CW-SEC-073", "Local account checks skipped on a domain controller",
                             "A DC has no local accounts or local Administrators group; privileged accounts and groups are audited by the Active Directory module.",
                             Severity.INFO, Status.INFO))
        if not is_dc:
            guest = [u["Name"] for u in users if u.get("SID", "").endswith("-501") and u.get("Enabled")]
            F.append(check("CW-SEC-070", "Guest account disabled", not guest, Severity.HIGH, "The built-in Guest account is enabled.", evidence=guest,
                           recommendation="Disable Guest: `net user guest /active:no`.", reference="CIS Win11 Accounts"))
            adm = [u["Name"] for u in users if u.get("SID", "").endswith("-500") and u.get("Enabled")]
            F.append(check("CW-SEC-071", "Built-in Administrator disabled", not adm, Severity.LOW, "The well-known RID-500 account is enabled.",
                           evidence=adm, recommendation="Disable or rename the built-in Administrator and use named admin accounts.", reference="MITRE T1078.003"))
            members = [m for m in as_list(powershell_json("Get-LocalGroupMember -SID S-1-5-32-544 | Select-Object Name,ObjectClass | ConvertTo-Json -Compress", timeout=25)) if isinstance(m, dict)]
            if members:
                F.append(check("CW-SEC-072", "Local Administrators group size", len(members) <= 3, Severity.MEDIUM,
                               f"{len(members)} principals are local administrators.", evidence=[f"{m.get('Name')} ({m.get('ObjectClass')})" for m in members],
                               impact="Each admin account is a lateral-movement and privilege-escalation path.",
                               recommendation="Apply least privilege; remove unnecessary members.", reference="CIS Win11 User Rights; MITRE T1078"))
        self.progress("Permissions and service paths", 80)
        weak = _writable_path_dirs()
        F.append(check("CW-SEC-080", "Writable directories in system PATH", not weak, Severity.HIGH,
                       f"{len({w['path'] for w in weak})} PATH director(y/ies) are writable by non-administrators.",
                       evidence=[f"{w['path']}: {BROAD_SIDS.get(w['sid'], w['sid'])} ({w['rights']})" for w in weak[:10]],
                       impact="Binary planting / DLL hijacking for privilege escalation (T1574.007).",
                       recommendation="Remove write permissions for Users/Everyone from these directories.", reference="MITRE T1574.007"))
        unq = _unquoted_services()
        F.append(check("CW-SEC-081", "Unquoted service paths", not unq, Severity.MEDIUM,
                       f"{len(unq)} service(s) have unquoted executable paths containing spaces.",
                       evidence=[f"{s.get('Name')}: {s.get('PathName')} (runs as {s.get('StartName')})" for s in unq[:10]],
                       impact="Can allow privilege escalation by planting an executable in a parent path (T1574.009).",
                       recommendation="Quote the ImagePath of each service.", reference="MITRE T1574.009"))
        r.data["module_score"] = compute_score([r]).to_dict()
