"""Module 1 data source: technical inventory of the host (read-only)."""
from __future__ import annotations

import csv
import io
import os
import platform
import socket

from core.permissions import current_privileges, is_admin, uac_status
from core.winutil import IS_WINDOWS, as_list, powershell_json, reg_get, run

_NT = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
_FW = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"


_ROLE_BY_PRODUCT = {"LanmanNT": "domain_controller", "ServerNT": "server", "WinNT": "workstation"}


def domain_join_state() -> str:
    """'domain' | 'workgroup' | 'unknown' via NetGetJoinInformation (works without AD tools)."""
    if not IS_WINDOWS:
        return "unknown"
    import ctypes
    name = ctypes.c_wchar_p(); kind = ctypes.c_int()
    if ctypes.windll.netapi32.NetGetJoinInformation(None, ctypes.byref(name), ctypes.byref(kind)) != 0:
        return "unknown"
    ctypes.windll.netapi32.NetApiBufferFree(name)
    return {3: "domain", 2: "workgroup"}.get(kind.value, "unknown")


_ROLE_CACHE: dict | None = None


def host_role(refresh: bool = False) -> dict:
    """Role of this host: workstation / server / domain_controller, plus domain membership. Registry + one API call; cheap."""
    global _ROLE_CACHE
    if _ROLE_CACHE is not None and not refresh:
        return _ROLE_CACHE
    pt = reg_get("HKLM", r"SYSTEM\CurrentControlSet\Control\ProductOptions", "ProductType", "WinNT")
    dns = reg_get("HKLM", r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "Domain", "") or ""
    state = domain_join_state()
    role = _ROLE_BY_PRODUCT.get(pt, "workstation")
    _ROLE_CACHE = {"role": role, "is_dc": role == "domain_controller", "product_type": pt, "dns_domain": dns,
                   "domain_joined": role == "domain_controller" or state == "domain"}
    return _ROLE_CACHE


def windows_version() -> dict:
    build = reg_get("HKLM", _NT, "CurrentBuild")
    name = reg_get("HKLM", _NT, "ProductName", platform.system())
    # ProductName still says "Windows 10" on Windows 11; build >= 22000 is Windows 11.
    if build and str(build).isdigit() and int(build) >= 22000:
        name = name.replace("Windows 10", "Windows 11")
    return {
        "product": name, "edition": reg_get("HKLM", _NT, "EditionID"),
        "display_version": reg_get("HKLM", _NT, "DisplayVersion"),
        "build": build, "ubr": reg_get("HKLM", _NT, "UBR"),
    }


def memory_mb() -> dict:
    if not IS_WINDOWS:
        return {}
    import ctypes

    class MEMSTAT(ctypes.Structure):
        _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
    st = MEMSTAT()
    st.dwLength = ctypes.sizeof(MEMSTAT)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st))
    return {"total_mb": st.ullTotalPhys // 2**20, "available_mb": st.ullAvailPhys // 2**20,
            "load_percent": st.dwMemoryLoad}


def current_user() -> dict:
    sid = None
    r = run(["whoami", "/user", "/fo", "csv", "/nh"])
    if r.ok:
        rows = list(csv.reader(io.StringIO(r.out)))
        if rows and len(rows[0]) >= 2:
            sid = rows[0][1]
    return {"name": os.environ.get("USERNAME", ""), "domain": os.environ.get("USERDOMAIN", ""), "sid": sid}


def network_interfaces() -> list[dict]:
    data = powershell_json(
        "Get-NetIPConfiguration | ForEach-Object { [pscustomobject]@{"
        "name=$_.InterfaceAlias; status=[string]$_.NetAdapter.Status; mac=$_.NetAdapter.MacAddress;"
        "ipv4=@($_.IPv4Address.IPAddress); gateway=@($_.IPv4DefaultGateway.NextHop)} } | ConvertTo-Json -Depth 3")
    out = []
    for i in as_list(data):
        out.append({"name": i.get("name"), "status": i.get("status"), "mac": i.get("mac"),
                    "ipv4": [str(x) for x in as_list(i.get("ipv4")) if x], "gateway": [str(x) for x in as_list(i.get("gateway")) if x]})
    return out


def firewall_profiles() -> dict:
    """Firewall enabled state per profile, read from the registry (locale independent)."""
    res = {}
    for label, key in (("domain", "DomainProfile"), ("private", "StandardProfile"), ("public", "PublicProfile")):
        v = reg_get("HKLM", f"{_FW}\\{key}", "EnableFirewall")
        res[label] = None if v is None else bool(v)
    return res


def defender_status() -> dict:
    data = powershell_json(
        "Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,"
        "AntispywareEnabled,IsTamperProtected,AMProductVersion,"
        "@{n='SignatureUpdated';e={$_.AntivirusSignatureLastUpdated.ToString('o')}} | ConvertTo-Json")
    return data if isinstance(data, dict) else {"error": "Get-MpComputerStatus unavailable"}


def collect_system_info() -> dict:
    """Aggregate everything for the System Information section. Never raises."""
    info: dict = {
        "hostname": socket.gethostname(),
        "role": host_role(),
        "windows": windows_version(),
        "architecture": platform.machine(),
        "processor": reg_get("HKLM", r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString"),
        "cpu_count": os.cpu_count(),
        "memory": memory_mb(),
        "user": current_user(),
        "is_admin": is_admin(),
        "uac": uac_status(),
        "privileges": current_privileges(),
        "network": network_interfaces(),
        "firewall": firewall_profiles(),
        "defender": defender_status(),
    }
    if isinstance(info["processor"], str):
        info["processor"] = " ".join(info["processor"].split())
    return info


def local_users() -> list[dict]:
    """Local accounts (metadata only). A domain controller has no local SAM: Get-LocalUser would hang ~40 s there, so it is skipped."""
    if host_role()["is_dc"]:
        return []
    iso = "if($_.{0}){{$_.{0}.ToString('o')}}"
    data = powershell_json(
        "Get-LocalUser | Select-Object Name,Enabled,PasswordRequired,UserMayChangePassword,"
        f"@{{n='SID';e={{$_.SID.Value}}}},@{{n='PwdLastSet';e={{{iso.format('PasswordLastSet')}}}}},"
        f"@{{n='PwdExpires';e={{{iso.format('PasswordExpires')}}}}},"
        f"@{{n='LastLogon';e={{{iso.format('LastLogon')}}}}} | ConvertTo-Json", timeout=25)
    users = [u for u in as_list(data) if isinstance(u, dict)]
    for u in users:                       # PowerShell serializes $null calculated props as {}
        for k in ("PwdLastSet", "PwdExpires", "LastLogon"):
            if not isinstance(u.get(k), str):
                u[k] = None
    return users
