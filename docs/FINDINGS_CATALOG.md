# CREDWATCH findings catalog

Generated from the source code by `tools/gen_catalog.py`. A **check** yields PASS or FAIL; a **finding** is informational or an error report.

**111 statically defined finding definitions** across 8 modules, plus the dynamically numbered families at the end.

Severity shows the level used when the control FAILS (several values mean it depends on the measured value).

## 1 · System Information

| ID | Title | Type | Severity on failure |
|---|---|---|---|
| `CW-SYS-001` | System inventory collected | Finding | INFO |

## 2 · Credential Audit

| ID | Title | Type | Severity on failure |
|---|---|---|---|
| `CW-CRED-000` | No probable plaintext secrets found | Finding | INFO |
| `CW-CRED-998` | Scan truncated | Finding | INFO |
| `CW-CRED-NNN` | Probable secrets in <file> (one finding per file) | Finding | CRITICAL/HIGH/MEDIUM |

## 3 · Windows Credential Security

| ID | Title | Type | Severity on failure |
|---|---|---|---|
| `CW-WSEC-001` | Windows Credential Manager inventory | Finding | INFO |
| `CW-WSEC-001` | Credential Manager not readable | Finding | INFO |
| `CW-WSEC-002` | Saved RDP/domain credentials in Credential Manager | check | MEDIUM |
| `CW-WSEC-010` | LSA protection (RunAsPPL) | check | HIGH |
| `CW-WSEC-011` | WDigest cleartext credential caching | check | CRITICAL |
| `CW-WSEC-012` | Credential Guard | check | MEDIUM |
| `CW-WSEC-013` | LAN Manager authentication level | check | HIGH/MEDIUM |
| `CW-WSEC-014` | LM hash storage disabled | check | HIGH |
| `CW-WSEC-015` | Anonymous enumeration of accounts/shares | check | MEDIUM |
| `CW-WSEC-016` | Outgoing NTLM restriction policy | Finding | INFO |
| `CW-WSEC-020` | Kerberos encryption types | Finding | INFO |
| `CW-WSEC-020` | Kerberos weak encryption types | check | MEDIUM |
| `CW-WSEC-021` | Cached domain logons | check | LOW |
| `CW-WSEC-022` | Automatic logon with stored password | check | CRITICAL |
| `CW-WSEC-030` | Windows Hello for Business / PIN | Finding | INFO |

## 4 · Authentication Analysis

| ID | Title | Type | Severity on failure |
|---|---|---|---|
| `CW-AUTH-000` | No suspicious authentication patterns | Finding | INFO |
| `CW-AUTH-001` | No authentication events in range | Finding | INFO |
| `CW-AUTH-NNN` | Brute force / password spraying / Kerberoasting / AS-REP exposure / lockouts / off-hours and public-IP logons | Finding | CRITICAL/HIGH/MEDIUM/LOW |

## 5 · Password Policy

| ID | Title | Type | Severity on failure |
|---|---|---|---|
| `CW-PWD-001` | Minimum password length | check | INFO |
| `CW-PWD-002` | Password complexity requirement | check | MEDIUM/LOW |
| `CW-PWD-003` | Maximum password age | check | LOW |
| `CW-PWD-004` | Minimum password age | check | LOW |
| `CW-PWD-005` | Password history | check | MEDIUM/LOW |
| `CW-PWD-006` | Account lockout threshold | check | INFO |
| `CW-PWD-007` | Lockout duration not applicable | Finding | INFO |
| `CW-PWD-007` | Account lockout duration | check | LOW |
| `CW-PWD-008` | Reset lockout counter window | check | LOW |
| `CW-PWD-009` | Reversible password encryption | check | CRITICAL |
| `CW-PWD-010` | Enabled local accounts that do not require a password | check | HIGH |
| `CW-PWD-011` | Enabled local accounts with non-expiring passwords | check | LOW |
| `CW-PWD-012` | Local account passwords older than one year | check | LOW |
| `CW-PWD-013` | Local accounts not applicable on a domain controller | Finding | INFO |
| `CW-PWD-ERR` | Password policy unavailable | Finding | INFO |
| `CW-PWD-ERR1` | Reduced policy coverage | Finding | INFO |

## 6 · Credential Exposure

| ID | Title | Type | Severity on failure |
|---|---|---|---|
| `CW-EXP-000` | Lab canaries removed | Finding | INFO |
| `CW-EXP-900` | Detection coverage on canary files | check | HIGH |
| `CW-EXP-901` | 'Lab directory readable by broad groups' if readers else 'Lab directory restricted | Finding | MEDIUM |

## 7 · Security Configuration

| ID | Title | Type | Severity on failure |
|---|---|---|---|
| `CW-SEC-001` | Windows Defender status unavailable | Finding | INFO |
| `CW-SEC-001` | Defender real-time protection | check | HIGH |
| `CW-SEC-002` | Defender tamper protection | check | MEDIUM |
| `CW-SEC-003` | Defender signature freshness | check | MEDIUM |
| `CW-SEC-004` | Defender exclusions | check | MEDIUM |
| `CW-SEC-020` | User Account Control enabled | check | HIGH |
| `CW-SEC-021` | UAC admin prompt behavior | check | HIGH |
| `CW-SEC-022` | UAC secure desktop | check | LOW |
| `CW-SEC-030` | Remote Desktop exposure | check | MEDIUM |
| `CW-SEC-031` | RDP Network Level Authentication | check | HIGH |
| `CW-SEC-040` | SMBv1 disabled | check | HIGH |
| `CW-SEC-040` | SMB configuration unavailable | Finding | INFO |
| `CW-SEC-041` | SMB signing required | check | MEDIUM |
| `CW-SEC-042` | LLMNR disabled | check | MEDIUM |
| `CW-SEC-050` | PowerShell script block logging | check | LOW |
| `CW-SEC-051` | PowerShell 2.0 disabled | check | MEDIUM |
| `CW-SEC-052` | PowerShell execution policy (LocalMachine) | check | LOW |
| `CW-SEC-069` | OpenSSH Server present | Finding | INFO |
| `CW-SEC-070` | Guest account disabled | check | HIGH |
| `CW-SEC-071` | Built-in Administrator disabled | check | LOW |
| `CW-SEC-072` | Local Administrators group size | check | MEDIUM |
| `CW-SEC-073` | Local account checks skipped on a domain controller | Finding | INFO |
| `CW-SEC-080` | Writable directories in system PATH | check | HIGH |
| `CW-SEC-081` | Unquoted service paths | check | MEDIUM |
| `CW-SEC-010..012` | Firewall enabled (domain / private / public profile) | check | HIGH |
| `CW-SEC-060..068` | Unnecessary service running (Telnet, RemoteRegistry, SNMP, FTP, WebClient, UPnP, IIS, ...) | check | HIGH/MEDIUM/LOW |

## 8 · Active Directory

| ID | Title | Type | Severity on failure |
|---|---|---|---|
| `CW-AD-000` | Host is not domain-joined | Finding | INFO |
| `CW-AD-000` | Active Directory could not be queried | Finding | INFO |
| `CW-AD-001` | Active Directory context | Finding | INFO |
| `CW-AD-002` | Fine-grained password policies present | Finding | INFO |
| `CW-AD-003` | Active Directory Certificate Services present | Finding | INFO |
| `CW-AD-010` | Domain Admins membership size | check | MEDIUM |
| `CW-AD-011` | Enterprise / Schema Admins membership | check | MEDIUM |
| `CW-AD-012` | Legacy operator groups are empty | check | MEDIUM |
| `CW-AD-013` | Protected Users group used for privileged accounts | check | LOW |
| `CW-AD-020` | Kerberoastable user accounts (SPN on a user) | check | HIGH/MEDIUM |
| `CW-AD-021` | AS-REP roastable accounts (pre-authentication disabled) | check | HIGH |
| `CW-AD-022` | Accounts that do not require a password | check | HIGH |
| `CW-AD-023` | Privileged accounts with non-expiring passwords | check | MEDIUM |
| `CW-AD-024` | Accounts storing passwords with reversible encryption | check | HIGH |
| `CW-AD-025` | Accounts restricted to DES Kerberos keys | check | MEDIUM |
| `CW-AD-026` | Stale privileged accounts | check | MEDIUM |
| `CW-AD-027` | Domain Guest account disabled | check | HIGH |
| `CW-AD-028` | Built-in Administrator (RID 500) used recently | Finding | INFO |
| `CW-AD-030` | Unconstrained delegation (non-DC) | check | HIGH |
| `CW-AD-031` | Constrained delegation with protocol transition | Finding | LOW |
| `CW-AD-040` | krbtgt password age | check | HIGH |
| `CW-AD-041` | MachineAccountQuota | check | MEDIUM |
| `CW-AD-042` | LAPS manages local administrator passwords | check | MEDIUM/LOW |
| `CW-AD-043` | Domain functional level | check | MEDIUM/LOW |
| `CW-AD-044` | Computers running unsupported Windows versions | check | HIGH |
| `CW-AD-045` | External trusts enforce SID filtering | check | MEDIUM |
| `CW-AD-046` | Pre-Windows 2000 Compatible Access excludes Everyone/Anonymous | check | HIGH |
| `CW-AD-050` | LDAP server signing is required | check | MEDIUM |
| `CW-AD-051` | LDAP channel binding is enforced | check | MEDIUM |
| `CW-AD-052` | Netlogon secure channel enforcement (Zerologon) | check | CRITICAL |
| `CW-AD-053` | SMB signing required on the domain controller | check | HIGH |
| `CW-AD-054` | Print Spooler is not running on the domain controller | check | HIGH |
| `CW-AD-060` | No Group Policy Preferences passwords (cpassword) in SYSVOL | check | CRITICAL |
| `CW-AD-060` | SYSVOL not reachable | Finding | INFO |
| `CW-ADP-001` | Minimum password length (domain) | check | INFO |
| `CW-ADP-002` | Password complexity requirement (domain) | check | MEDIUM/LOW |
| `CW-ADP-003` | Maximum password age (domain) | check | LOW |
| `CW-ADP-004` | Minimum password age (domain) | check | LOW |
| `CW-ADP-005` | Password history (domain) | check | MEDIUM/LOW |
| `CW-ADP-006` | Account lockout threshold (domain) | check | INFO |
| `CW-ADP-007` | Account lockout duration (domain) | check | LOW |
| `CW-ADP-008` | Reset lockout counter window (domain) | check | LOW |
| `CW-ADP-009` | Reversible password encryption (domain) | check | CRITICAL |
| `CW-ADS-000` | No plaintext secrets in SYSVOL logon scripts | Finding | INFO |

## Dynamically numbered findings

| Pattern | Produced by | Severity |
|---|---|---|
| `CW-CRED-NNN` | one per file with probable secrets (Credential Audit) | base by secret type (password/secret/api_key/token/private key = HIGH, credentials/authorization = MEDIUM); +1 level when the file has 5+ secrets or sits in a shared location (Public, inetpub) |
| `CW-AUTH-NNN` | brute force, password spraying, lockouts, off-hours / public-IP logons, explicit credentials, privileged logons, Kerberoasting, AS-REP exposure, Kerberos pre-auth failures, NTLM validation failures | HIGH/CRITICAL (CRITICAL if a successful logon followed the burst or it is 5x the threshold), MEDIUM, LOW, INFO |
| `CW-AUTH-Enn` | Security log query failed (usually not elevated) | ERROR (does not affect the score) |
| `CW-ADS-NNN` | one per SYSVOL / logon-script file with plaintext secrets (Active Directory) | as `CW-CRED-NNN` |
| `CW-EXP-NNN` | one per canary location found by the simulator | INFO status (simulation; never scored) |
