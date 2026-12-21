"""Module 4: Authentication Analyzer. Reads the Security event log (never modifies it)."""
from __future__ import annotations

import ipaddress
import re
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

from core.models import Finding, ModuleResult, Severity, Status
from core.winutil import run_bytes
from modules.base import AuditModule

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
EVENT_IDS = (4624, 4625, 4648, 4672, 4740)
DC_EVENT_IDS = (4768, 4769, 4771, 4776)          # Kerberos / NTLM validation events, only meaningful (and queried) on domain controllers
WEAK_KERB_ENC = {"0x17", "0x18", "0x1", "0x3"}   # RC4-HMAC, RC4-HMAC-EXP, DES
INTERACTIVE = {"2", "7", "10", "11"}          # interactive, unlock, RDP, cached
LOCAL_IPS = {"", "-", "::1", "127.0.0.1", "0.0.0.0", "::"}
SYSTEM_NAMES = {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON", "-", ""}
REF_BF = "MITRE ATT&CK T1110 Brute Force"


@dataclass(slots=True)
class AuthEvent:
    id: int
    time: datetime            # timezone-aware
    user: str = ""
    domain: str = ""
    ip: str = ""
    logon_type: str = ""
    status: str = ""
    target: str = ""
    extra: str = ""
    sid: str = ""
    service: str = ""
    enc: str = ""
    preauth: str = ""


def is_system_account(name: str, sid: str = "") -> bool:
    """System/service/machine accounts. SIDs are used first because account names are localized."""
    if sid in ("S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-7") or sid.startswith(("S-1-5-90-", "S-1-5-96-")):
        return True
    n = name.strip().upper()
    return n in SYSTEM_NAMES or n.endswith("$") or n.startswith(("DWM-", "UMFD-"))


def _ip(v: str) -> str:
    """Normalize IPv4-mapped IPv6 addresses (::ffff:10.0.0.5) that Kerberos events use."""
    return v[7:] if v.lower().startswith("::ffff:") else v


def _ts(s: str) -> datetime:
    s = re.sub(r"(\.\d{6})\d+", r"\1", s).replace("Z", "+00:00")
    return datetime.fromisoformat(s)


def parse_events_xml(text: str) -> list[AuthEvent]:
    """Parse the concatenated <Event> elements produced by ``wevtutil qe /f:xml``."""
    if not text.strip():
        return []
    root = ET.fromstring(f"<Events>{text}</Events>")
    out: list[AuthEvent] = []
    for ev in root.iter(f"{NS}Event"):
        sysn = ev.find(f"{NS}System")
        if sysn is None:
            continue
        eid = int(sysn.findtext(f"{NS}EventID", "0"))
        tc = sysn.find(f"{NS}TimeCreated")
        if tc is None:
            continue
        d = {x.get("Name"): (x.text or "") for x in ev.iter(f"{NS}Data")}
        e = AuthEvent(eid, _ts(tc.get("SystemTime")))
        if eid in (4624, 4625):
            e.user, e.domain, e.ip = d.get("TargetUserName", ""), d.get("TargetDomainName", ""), _ip(d.get("IpAddress", ""))
            e.logon_type, e.status = d.get("LogonType", ""), d.get("SubStatus") or d.get("Status", "")
            e.sid = d.get("TargetUserSid", "")
            e.extra = d.get("LogonProcessName", "")
        elif eid == 4648:
            e.user, e.domain, e.ip = d.get("SubjectUserName", ""), d.get("SubjectDomainName", ""), d.get("IpAddress", "")
            e.sid = d.get("SubjectUserSid", "")
            e.target = f"{d.get('TargetUserName', '')}@{d.get('TargetServerName', '')}"
        elif eid == 4672:
            e.user, e.domain, e.extra = d.get("SubjectUserName", ""), d.get("SubjectDomainName", ""), d.get("PrivilegeList", "")
            e.sid = d.get("SubjectUserSid", "")
        elif eid in (4768, 4769, 4771):
            e.user = d.get("TargetUserName", "").split("@")[0]
            e.ip, e.status, e.enc = _ip(d.get("IpAddress", "")), d.get("Status", ""), d.get("TicketEncryptionType", "")
            e.service, e.preauth, e.sid = d.get("ServiceName", ""), d.get("PreAuthType", ""), d.get("TargetSid", "")
        elif eid == 4776:
            e.user, e.extra, e.status = d.get("TargetUserName", ""), d.get("Workstation", ""), d.get("Status", "")
        elif eid == 4740:
            e.user, e.ip = d.get("TargetUserName", ""), d.get("TargetDomainName", "")  # caller computer
        out.append(e)
    return out


def query_events(hours: int, max_per_id: int, ids: tuple[int, ...] = EVENT_IDS) -> tuple[list[AuthEvent], list[str], dict[int, bool]]:
    """Query Security log by event id. Returns (events, errors, truncated_by_id)."""
    events: list[AuthEvent] = []
    errors: list[str] = []
    trunc: dict[int, bool] = {}
    ms = int(hours * 3600 * 1000)
    for eid in ids:
        q = f"*[System[(EventID={eid}) and TimeCreated[timediff(@SystemTime) <= {ms}]]]"
        rc, out, err = run_bytes(["wevtutil", "qe", "Security", f"/q:{q}", "/f:xml", f"/c:{max_per_id}", "/rd:true"])
        if rc != 0:
            errors.append(f"EventID {eid}: {err.strip()[:200] or 'wevtutil failed'}")
            continue
        try:
            got = parse_events_xml(out.decode("utf-8", "replace"))
        except ET.ParseError as exc:
            errors.append(f"EventID {eid}: unreadable event XML ({exc})")
            continue
        trunc[eid] = len(got) >= max_per_id
        events.extend(got)
    return events, errors, trunc


def _max_window(times: list[datetime], window: timedelta) -> tuple[int, datetime | None]:
    times = sorted(times)
    best, best_end, j = 0, None, 0
    for i, t in enumerate(times):
        while t - times[j] > window:
            j += 1
        if i - j + 1 > best:
            best, best_end = i - j + 1, t
    return best, best_end


def _max_distinct(events: list[AuthEvent], window: timedelta, key) -> int:
    """Largest number of distinct ``key`` values inside any sliding ``window``."""
    evs = sorted(events, key=lambda e: e.time)
    counts: dict = {}
    best, j = 0, 0
    for i, e in enumerate(evs):
        counts[key(e)] = counts.get(key(e), 0) + 1
        while e.time - evs[j].time > window:
            k = key(evs[j]); counts[k] -= 1
            if not counts[k]:
                del counts[k]
            j += 1
        best = max(best, len(counts))
    return best


def analyze(events: list[AuthEvent], *, fail_threshold: int = 10, window_min: int = 10, spray_users: int = 5,
            work_hours: tuple[int, int] = (7, 20)) -> tuple[list[Finding], dict]:
    """Pure analysis of parsed events -> (findings, statistics)."""
    F: list[Finding] = []
    win = timedelta(minutes=window_min)
    by_id = Counter(e.id for e in events)
    ok = [e for e in events if e.id == 4624]
    bad = [e for e in events if e.id == 4625 and not e.user.endswith("$")]
    fails_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    fails_user: dict[str, list[AuthEvent]] = defaultdict(list)
    for e in bad:
        if e.ip not in LOCAL_IPS:
            fails_ip[e.ip].append(e)
        fails_user[e.user].append(e)
    n = 0

    def nid() -> str:
        nonlocal n
        n += 1
        return f"CW-AUTH-{n:03d}"

    for ip, evs in sorted(fails_ip.items(), key=lambda kv: -len(kv[1])):
        peak, end = _max_window([e.time for e in evs], win)
        users = {e.user for e in evs}
        if peak >= fail_threshold or len(users) >= spray_users:
            success = [s for s in ok if s.ip == ip and end and end <= s.time <= end + win]
            sev = Severity.CRITICAL if (success or peak >= fail_threshold * 5) else Severity.HIGH
            spray = len(users) >= spray_users
            F.append(Finding(nid(), f"{'Password spraying' if spray else 'Brute force'} from {ip}",
                             f"{len(evs)} failed logons from {ip} ({peak} within {window_min} min) against {len(users)} account(s)."
                             + (" A SUCCESSFUL logon from the same address followed." if success else ""),
                             sev, evidence=[f"source IP: {ip}", f"failures: {len(evs)}", f"peak in {window_min} min: {peak}",
                                            f"targeted accounts: {', '.join(sorted(users)[:8])}",
                                            *([f"successful logon after burst for: {', '.join(sorted({s.user for s in success}))}"] if success else [])],
                             impact="Online guessing may have compromised an account (T1110.001 / T1110.003).",
                             recommendation="Block the source, enforce account lockout, require MFA and review the affected accounts.",
                             reference=REF_BF))
    for user, evs in sorted(fails_user.items(), key=lambda kv: -len(kv[1])):
        peak, end = _max_window([e.time for e in evs], win)
        if peak >= fail_threshold:
            success = [s for s in ok if s.user == user and end and end <= s.time <= end + win]
            F.append(Finding(nid(), f"Repeated failed logons for account '{user}'",
                             f"{len(evs)} failures ({peak} within {window_min} min) from {len({e.ip for e in evs})} source(s)."
                             + (" Followed by a successful logon." if success else ""),
                             Severity.CRITICAL if success else Severity.HIGH,
                             evidence=[f"account: {user}", f"failures: {len(evs)}", f"sources: {', '.join(sorted({e.ip or '-' for e in evs})[:8])}"],
                             impact="Targeted password guessing against a single account.", recommendation="Reset the account password if a success followed; enforce lockout and MFA.",
                             reference=REF_BF))
    locked = Counter(e.user for e in events if e.id == 4740)
    for user, c in locked.items():
        F.append(Finding(nid(), f"Account lockout: {user}", f"Account '{user}' was locked out {c} time(s).", Severity.MEDIUM,
                         evidence=[f"lockouts: {c}"], impact="Indicates guessing attempts or misconfigured services using stale credentials.",
                         recommendation="Identify the source machine in event 4740 and investigate.", reference=REF_BF))
    off = defaultdict(int)
    for e in ok:
        if e.logon_type in INTERACTIVE and not is_system_account(e.user, e.sid):
            lt = e.time.astimezone()
            if lt.weekday() >= 5 or not (work_hours[0] <= lt.hour < work_hours[1]):
                off[e.user] += 1
    if off:
        F.append(Finding(nid(), "Interactive logons outside working hours",
                         f"{sum(off.values())} interactive/remote logons outside {work_hours[0]:02d}:00-{work_hours[1]:02d}:00 or on weekends.",
                         Severity.LOW, evidence=[f"{u}: {c}" for u, c in sorted(off.items(), key=lambda kv: -kv[1])[:10]],
                         impact="Off-hours access can indicate compromised credentials (T1078).",
                         recommendation="Confirm the activity is legitimate; alert on off-hours privileged logons.", reference="MITRE T1078 Valid Accounts"))
    public: dict[str, set[str]] = defaultdict(set)
    for e in ok:
        try:
            if e.ip not in LOCAL_IPS and ipaddress.ip_address(e.ip).is_global and not is_system_account(e.user, e.sid):
                public[e.ip].add(e.user)
        except ValueError:
            pass
    for ip, us in public.items():
        F.append(Finding(nid(), f"Successful logon from public address {ip}", f"Accounts: {', '.join(sorted(us))}.", Severity.MEDIUM,
                         evidence=[f"source IP: {ip}"], impact="Internet-originated authentication (exposed RDP/SMB?).",
                         recommendation="Restrict inbound access with VPN/firewall rules and require MFA.", reference="MITRE T1133 External Remote Services"))
    explicit: dict[str, set[str]] = defaultdict(set)
    for e in events:
        if e.id == 4648 and not is_system_account(e.user, e.sid):
            explicit[e.user].add(e.target)
    wide = {u: t for u, t in explicit.items() if len(t) >= 5}
    if wide:
        F.append(Finding(nid(), "Explicit credentials used against many targets", "Possible lateral movement or scripted admin activity.",
                         Severity.LOW, evidence=[f"{u}: {len(t)} distinct targets" for u, t in wide.items()],
                         recommendation="Verify the activity (runas, scheduled tasks, admin tooling).", reference="MITRE T1550 / T1021"))
    # ---- domain-controller Kerberos / NTLM analysis (events 4768, 4769, 4771, 4776)
    tgs = [e for e in events if e.id == 4769 and e.status in ("0x0", "") and e.enc.lower() in WEAK_KERB_ENC and not e.user.endswith("$")
           and e.service and not e.service.lower().startswith("krbtgt") and not e.service.endswith("$")]
    by_client: dict[tuple[str, str], list[AuthEvent]] = defaultdict(list)
    for e in tgs:
        by_client[(e.user, e.ip)].append(e)
    for (user, ip), evs in sorted(by_client.items(), key=lambda kv: -len(kv[1])):
        peak = _max_distinct(evs, win, lambda x: x.service)
        if peak >= 5:
            F.append(Finding(nid(), f"Possible Kerberoasting by '{user}' from {ip or '-'}",
                             f"{len(evs)} RC4/DES service-ticket requests; up to {peak} distinct services within {window_min} min.",
                             Severity.CRITICAL if peak >= 15 else Severity.HIGH,
                             evidence=[f"account: {user}", f"source IP: {ip or '-'}", f"distinct services in window: {peak}", f"services: {', '.join(sorted({x.service for x in evs})[:8])}"],
                             impact="Service-account tickets requested in bulk with a weak cipher are the signature of Kerberoasting (T1558.003).",
                             recommendation="Investigate the account and host; enforce AES on service accounts, use gMSA and long random passwords.", reference="MITRE ATT&CK T1558.003"))
    rc4_total = len(tgs)
    asrep = [e for e in events if e.id == 4768 and e.preauth == "0" and e.status in ("0x0", "") and not e.user.endswith("$")]
    if asrep:
        users_ = sorted({e.user for e in asrep})
        by_ip_asrep: dict[str, set[str]] = defaultdict(set)
        for e in asrep:
            by_ip_asrep[e.ip].add(e.user)
        spread = [ip for ip, us in by_ip_asrep.items() if len(us) >= 3]
        F.append(Finding(nid(), "TGTs issued without Kerberos pre-authentication (AS-REP roasting exposure)",
                         f"{len(asrep)} TGT request(s) for {len(users_)} account(s) succeeded without pre-authentication."
                         + (f" Source(s) {', '.join(spread)} queried 3+ different accounts (likely enumeration)." if spread else ""),
                         Severity.HIGH if spread else Severity.MEDIUM, evidence=[f"accounts: {', '.join(users_[:10])}", f"sources: {', '.join(sorted(by_ip_asrep)[:6])}"],
                         impact="The encrypted part of the response can be cracked offline (T1558.004).",
                         recommendation="Enable pre-authentication on these accounts.", reference="MITRE ATT&CK T1558.004"))
    pre_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    pre_user: dict[str, list[AuthEvent]] = defaultdict(list)
    for e in events:
        if e.id == 4771 and e.status.lower() in ("0x18", "0x17"):
            if e.ip not in LOCAL_IPS:
                pre_ip[e.ip].append(e)
            pre_user[e.user].append(e)
    for key, group, label_ in ([(k, v, "source") for k, v in pre_ip.items()] + [(k, v, "account") for k, v in pre_user.items()]):
        peak, _ = _max_window([e.time for e in group], win)
        users_hit = {e.user for e in group}
        if peak >= fail_threshold or (label_ == "source" and len(users_hit) >= spray_users):
            F.append(Finding(nid(), f"Kerberos pre-authentication failures from {key}" if label_ == "source" else f"Kerberos pre-authentication failures for '{key}'",
                             f"{len(group)} failed pre-authentications ({peak} within {window_min} min) against {len(users_hit)} account(s).", Severity.HIGH,
                             evidence=[f"{label_}: {key}", f"failures: {len(group)}", f"accounts: {', '.join(sorted(users_hit)[:8])}"],
                             impact="Online password guessing / spraying against Kerberos (T1110.001 / T1110.003).",
                             recommendation="Block the source, enforce lockout and MFA, review the targeted accounts.", reference=REF_BF))
    ntlm_bad: dict[str, list[AuthEvent]] = defaultdict(list)
    for e in events:
        if e.id == 4776 and e.status.lower() in ("0xc000006a", "0xc0000064", "0xc000006d") and not e.user.endswith("$"):
            ntlm_bad[e.extra or "-"].append(e)
    for ws_, group in ntlm_bad.items():
        peak, _ = _max_window([e.time for e in group], win)
        if peak >= fail_threshold:
            F.append(Finding(nid(), f"NTLM credential validation failures from workstation {ws_}",
                             f"{len(group)} failed NTLM validations ({peak} within {window_min} min) against {len({e.user for e in group})} account(s).", Severity.HIGH,
                             evidence=[f"workstation: {ws_}", f"accounts: {', '.join(sorted({e.user for e in group})[:8])}"],
                             impact="NTLM password guessing against the domain (T1110).", recommendation="Investigate the host; restrict NTLM and enforce lockout.", reference=REF_BF))
    priv = Counter(e.user for e in events if e.id == 4672 and not is_system_account(e.user, e.sid))
    if priv:
        F.append(Finding(nid(), "Accounts with special privileges logged on", "Event 4672 for non-system accounts.", Severity.INFO, Status.INFO,
                         evidence=[f"{u}: {c} logon(s)" for u, c in priv.most_common(10)]))
    hourly = Counter(e.time.astimezone().hour for e in ok)
    stats = {"events_by_id": {str(k): v for k, v in sorted(by_id.items())},
             "failed_by_user": dict(Counter(e.user for e in bad).most_common(15)),
             "failed_by_ip": dict(Counter(e.ip for e in bad if e.ip not in LOCAL_IPS).most_common(15)),
             "success_by_user": dict(Counter(e.user for e in ok if not is_system_account(e.user, e.sid)).most_common(15)),
             "logon_types": dict(Counter(e.logon_type for e in ok)),
             "success_by_hour": {str(h): hourly.get(h, 0) for h in range(24)},
             "failed_total": len(bad), "success_total": len(ok)}
    return F, stats


class AuthenticationAuditModule(AuditModule):
    key = "authentication_audit"
    title = "Authentication Analysis"
    requires_admin = True

    def collect(self, r: ModuleResult) -> None:
        hours = int(self.options.get("hours", 168))
        cap = int(self.options.get("max_per_id", 20_000))
        self.progress(f"Reading Security log (last {hours} h)", 10)
        from core.system_info import host_role
        is_dc = host_role()["is_dc"]
        events, errors, trunc = query_events(hours, cap, EVENT_IDS + (DC_EVENT_IDS if is_dc else ()))
        for i, err in enumerate(errors, 1):
            r.findings.append(Finding(f"CW-AUTH-E{i:02d}", "Security log query failed", err, Severity.INFO, Status.ERROR,
                                      recommendation="Run CREDWATCH as Administrator (reading the Security log requires it)."))
        self.progress("Analyzing authentication events", 60)
        finds, stats = analyze(events, fail_threshold=int(self.options.get("fail_threshold", 10)),
                               window_min=int(self.options.get("window_min", 10)))
        r.findings.extend(finds)
        r.data.update(stats, is_domain_controller=is_dc, kerberos_rc4_tickets=sum(1 for e in events if e.id == 4769 and e.enc.lower() in WEAK_KERB_ENC), hours=hours, truncated={str(k): v for k, v in trunc.items() if v}, event_count=len(events))
        if events and not any(f.status is Status.FAIL for f in finds):
            r.findings.append(Finding("CW-AUTH-000", "No suspicious authentication patterns", f"{len(events)} events analyzed.",
                                      Severity.INFO, Status.PASS))
        if not events and not errors:
            r.findings.append(Finding("CW-AUTH-001", "No authentication events in range",
                                      "Logon auditing may be disabled or the interval too short.", Severity.INFO, Status.INFO,
                                      recommendation="Enable 'Audit Logon' (success and failure) in Advanced Audit Policy."))
