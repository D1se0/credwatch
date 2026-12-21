# CREDWATCH security report

- **Host:** ACME-DCA01  
- **Analysis:** 2026-12-21T08:46:55+00:00 -> 2026-12-21T08:48:10+00:00  
- **Tool:** CREDWATCH 1.1.0 (elevated)  
- **Score:** **28/100 (Poor)** - 41 open findings, 45 controls passed

| Critical | High | Medium | Low |
|---:|---:|---:|---:|
| 1 | 3 | 27 | 10 |

## Findings

| Severity | ID | Finding | Module |
|---|---|---|---|
| CRITICAL | `CW-AD-060` | No Group Policy Preferences passwords (cpassword) in SYSVOL | active_directory |
| HIGH | `CW-AUTH-001` | Brute force from 203.0.113.50 | authentication_audit |
| HIGH | `CW-AUTH-005` | Possible Kerberoasting by 'jsmith' from 10.10.20.31 | authentication_audit |
| HIGH | `CW-CRED-001` | Probable secrets in C:\Users\svc-audit\Documents\deploy\prod.env | credential_audit |
| MEDIUM | `CW-AD-010` | Domain Admins membership size | active_directory |
| MEDIUM | `CW-AD-011` | Enterprise / Schema Admins membership | active_directory |
| MEDIUM | `CW-AD-012` | Legacy operator groups are empty | active_directory |
| MEDIUM | `CW-AD-020` | Kerberoastable user accounts (SPN on a user) | active_directory |
| MEDIUM | `CW-AD-023` | Privileged accounts with non-expiring passwords | active_directory |
| MEDIUM | `CW-AD-026` | Stale privileged accounts | active_directory |
| MEDIUM | `CW-AD-041` | MachineAccountQuota | active_directory |
| MEDIUM | `CW-AD-045` | External trusts enforce SID filtering | active_directory |
| MEDIUM | `CW-AD-050` | LDAP server signing is required | active_directory |
| MEDIUM | `CW-AD-051` | LDAP channel binding is enforced | active_directory |
| MEDIUM | `CW-ADP-001` | Minimum password length (domain) | active_directory |
| MEDIUM | `CW-AUTH-002` | Account lockout: user3 | authentication_audit |
| MEDIUM | `CW-AUTH-003` | Account lockout: user5 | authentication_audit |
| MEDIUM | `CW-AUTH-006` | TGTs issued without Kerberos pre-authentication (AS-REP roasting exposure) | authentication_audit |
| MEDIUM | `CW-CRED-002` | Probable secrets in C:\apps\legacy\deploy.cfg | credential_audit |
| MEDIUM | `CW-CRED-003` | Probable secrets in C:\apps\portal\appsettings.json | credential_audit |
| MEDIUM | `CW-PWD-001` | Minimum password length | password_policy |
| MEDIUM | `CW-SEC-002` | Defender tamper protection | security_config |
| MEDIUM | `CW-SEC-030` | Remote Desktop exposure | security_config |
| MEDIUM | `CW-SEC-042` | LLMNR disabled | security_config |
| MEDIUM | `CW-SEC-064` | Unnecessary service: WebClient | security_config |
| MEDIUM | `CW-SEC-081` | Unquoted service paths | security_config |
| MEDIUM | `CW-WSEC-002` | Saved RDP/domain credentials in Credential Manager | windows_security |
| MEDIUM | `CW-WSEC-012` | Credential Guard | windows_security |
| MEDIUM | `CW-WSEC-013` | LAN Manager authentication level | windows_security |
| MEDIUM | `CW-WSEC-015` | Anonymous enumeration of accounts/shares | windows_security |
| MEDIUM | `CW-WSEC-020` | Kerberos weak encryption types | windows_security |
| LOW | `CW-AD-013` | Protected Users group used for privileged accounts | active_directory |
| LOW | `CW-AD-042` | LAPS manages local administrator passwords | active_directory |
| LOW | `CW-AD-043` | Domain functional level | active_directory |
| LOW | `CW-ADP-004` | Minimum password age (domain) | active_directory |
| LOW | `CW-ADP-005` | Password history (domain) | active_directory |
| LOW | `CW-AUTH-004` | Interactive logons outside working hours | authentication_audit |
| LOW | `CW-PWD-004` | Minimum password age | password_policy |
| LOW | `CW-PWD-005` | Password history | password_policy |
| LOW | `CW-SEC-050` | PowerShell script block logging | security_config |
| LOW | `CW-WSEC-021` | Cached domain logons | windows_security |

### [CRITICAL] No Group Policy Preferences passwords (cpassword) in SYSVOL (`CW-AD-060`)

1 GPP setting(s) contain a cpassword. Microsoft published the AES key (MS14-025): any domain user can decrypt them.

**Evidence (redacted)**

```text
\\acme.corp\SYSVOL\acme.corp\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\Machine\Preferences\Groups\Groups.xml  cpassword = [REDACTED:long]
```

**Impact:** Domain-wide readable credentials, often for local or service accounts (T1552.006).

**Recommendation:** Delete the GPP settings, rotate every exposed password and use LAPS / gMSA instead.

**Reference:** MS14-025; MITRE ATT&CK T1552.006

### [HIGH] Brute force from 203.0.113.50 (`CW-AUTH-001`)

24 failed logons from 203.0.113.50 (24 within 10 min) against 4 account(s).

**Evidence (redacted)**

```text
source IP: 203.0.113.50
failures: 24
peak in 10 min: 24
targeted accounts: administrator, backup, helpdesk, svc_sql
```

**Impact:** Online guessing may have compromised an account (T1110.001 / T1110.003).

**Recommendation:** Block the source, enforce account lockout, require MFA and review the affected accounts.

**Reference:** MITRE ATT&CK T1110 Brute Force

### [HIGH] Possible Kerberoasting by 'jsmith' from 10.10.20.31 (`CW-AUTH-005`)

7 RC4/DES service-ticket requests; up to 7 distinct services within 10 min.

**Evidence (redacted)**

```text
account: jsmith
source IP: 10.10.20.31
distinct services in window: 7
services: MSSQLSvc/sql00.acme.corp:1433, MSSQLSvc/sql01.acme.corp:1433, MSSQLSvc/sql02.acme.corp:1433, MSSQLSvc/sql03.acme.corp:1433, MSSQLSvc/sql04.acme.corp:1433, MSSQLSvc/sql05.acme.corp:1433, MSSQLSvc/sql06.acme.corp:1433
```

**Impact:** Service-account tickets requested in bulk with a weak cipher are the signature of Kerberoasting (T1558.003).

**Recommendation:** Investigate the account and host; enforce AES on service accounts, use gMSA and long random passwords.

**Reference:** MITRE ATT&CK T1558.003

### [HIGH] Probable secrets in C:\Users\svc-audit\Documents\deploy\prod.env (`CW-CRED-001`)

File contains 3 probable embedded secret(s): api_key, password, token.

**Evidence (redacted)**

```text
C:\Users\svc-audit\Documents\deploy\prod.env
line 3: db_password = [REDACTED:medium]
line 4: api_key = [REDACTED:medium]
line 5: token = [REDACTED:medium]
```

**Impact:** Anyone able to read this file (other local users, malware, backups, sync clients) can reuse the credential (MITRE T1552.001).

**Recommendation:** Remove the plaintext password; use Windows Credential Manager, DPAPI, a secrets vault or an interactive prompt, and rotate the exposed password.

**Reference:** MITRE ATT&CK T1552.001 Credentials In Files

### [MEDIUM] Domain Admins membership size (`CW-AD-010`)

Domain Admins has 9 direct members (keep it to a handful of named, audited accounts).

**Evidence (redacted)**

```text
direct members: 9
Administrator
adm.alice
adm.bob
svc_sql
adm.old
adm.contractor
adm.carol
adm.dave
adm.erin
```

**Impact:** Every Domain Admin credential is a complete-domain compromise path (T1078.002).

**Recommendation:** Remove non-essential members, use tiered administration, JIT elevation and separate admin accounts.

**Reference:** MITRE ATT&CK T1078.002; Microsoft: Securing privileged access

### [MEDIUM] Enterprise / Schema Admins membership (`CW-AD-011`)

Enterprise Admins / Schema Admins should be empty or contain only the built-in Administrator outside of forest changes.

**Evidence (redacted)**

```text
Enterprise Admins: 3 members (Administrator, adm.alice, adm.old)
```

**Recommendation:** Empty these groups and add members only temporarily when a forest-level change is needed.

**Reference:** MITRE ATT&CK T1078.002

### [MEDIUM] Legacy operator groups are empty (`CW-AD-012`)

Account / Server / Print / Backup Operators grant powerful rights (log on to DCs, back up NTDS, load drivers).

**Evidence (redacted)**

```text
Server Operators: 2 member(s): helpdesk1, helpdesk2
Backup Operators: 1 member(s): svc_backup
```

**Impact:** Members can often escalate to Domain Admin (e.g. Backup Operators can read NTDS.dit).

**Recommendation:** Remove members; delegate narrowly with dedicated roles instead.

**Reference:** MITRE ATT&CK T1078.002; T1003.003

### [MEDIUM] Kerberoastable user accounts (SPN on a user) (`CW-AD-020`)

3 enabled user account(s) have a servicePrincipalName, so any domain user can request a ticket and crack its password offline.

**Evidence (redacted)**

```text
svc_sql  [SPN MSSQLSvc/sql01.acme.corp:1433, pwd age 240d]
svc_iis  [SPN HTTP/intranet.acme.corp, pwd age 200d]
svc_backup  [SPN backup/bk01, pwd age 210d]
```

**Impact:** Weak or old service-account passwords are recovered offline without touching the target (T1558.003).

**Recommendation:** Use gMSA / managed service accounts, set 25+ character random passwords, enforce AES (disable RC4) and remove unneeded SPNs.

**Reference:** MITRE ATT&CK T1558.003 Kerberoasting

### [MEDIUM] Privileged accounts with non-expiring passwords (`CW-AD-023`)

2 privileged (adminCount=1) enabled account(s) never have to change their password (domain-wide: 87 enabled accounts).

**Evidence (redacted)**

```text
svc_sql  [pwd age 240d]
adm.old  [pwd age 400d]
```

**Recommendation:** Rotate and remove DONT_EXPIRE_PASSWORD from privileged accounts (use gMSA for services).

**Reference:** MITRE ATT&CK T1078.002

### [MEDIUM] Stale privileged accounts (`CW-AD-026`)

1 enabled privileged account(s) have not logged on for 90+ days (or never).

**Evidence (redacted)**

```text
adm.contractor  [last logon 2026-04-05]
```

**Impact:** Forgotten privileged accounts are ideal persistence and takeover targets.

**Recommendation:** Disable or remove unused privileged accounts.

**Reference:** MITRE ATT&CK T1078.002

### [MEDIUM] MachineAccountQuota (`CW-AD-041`)

Any authenticated user can join up to 10 computers to the domain.

**Evidence (redacted)**

```text
ms-DS-MachineAccountQuota = 10
```

**Impact:** Enables RBCD / relay chains that need a controllable machine account (T1136.002).

**Recommendation:** Set ms-DS-MachineAccountQuota to 0 and delegate domain join to a dedicated group.

**Reference:** MITRE ATT&CK T1136.002

### [MEDIUM] External trusts enforce SID filtering (`CW-AD-045`)

An external trust without SID filtering allows SID-history injection from the trusted domain.

**Evidence (redacted)**

```text
partner.example (direction 3, attributes 0x0): SID filtering not enforced
```

**Recommendation:** Enable quarantine (netdom trust /quarantine:yes) on external trusts.

**Reference:** MITRE ATT&CK T1134.005

### [MEDIUM] LDAP server signing is required (`CW-AD-050`)

LDAPServerIntegrity = 1: unsigned LDAP binds are accepted.

**Evidence (redacted)**

```text
LDAPServerIntegrity = 1
```

**Impact:** LDAP relay (NTLM -> LDAP) can create accounts or grant rights (T1557).

**Recommendation:** Set 'Domain controller: LDAP server signing requirements' to 'Require signing' (value 2) after auditing clients.

**Reference:** MITRE ATT&CK T1557; Microsoft ADV190023

### [MEDIUM] LDAP channel binding is enforced (`CW-AD-051`)

LdapEnforceChannelBinding = not set (disabled).

**Evidence (redacted)**

```text
LdapEnforceChannelBinding = None
```

**Recommendation:** Set LdapEnforceChannelBinding to 2 (always) after auditing clients.

**Reference:** MITRE ATT&CK T1557; Microsoft ADV190023

### [MEDIUM] Minimum password length (domain) (`CW-ADP-001`)

Minimum password length is 8 (recommended: 14 or more).

**Evidence (redacted)**

```text
MinimumPasswordLength = 8
```

**Impact:** Short or empty passwords are cracked or guessed quickly (MITRE T1110).

**Recommendation:** Set 'Minimum password length' to at least 14 (Local Security Policy > Account Policies).

**Reference:** CIS Microsoft Windows 11 Benchmark (Account Policies); NIST SP 800-63B

### [MEDIUM] Account lockout: user3 (`CW-AUTH-002`)

Account 'user3' was locked out 1 time(s).

**Evidence (redacted)**

```text
lockouts: 1
```

**Impact:** Indicates guessing attempts or misconfigured services using stale credentials.

**Recommendation:** Identify the source machine in event 4740 and investigate.

**Reference:** MITRE ATT&CK T1110 Brute Force

### [MEDIUM] Account lockout: user5 (`CW-AUTH-003`)

Account 'user5' was locked out 1 time(s).

**Evidence (redacted)**

```text
lockouts: 1
```

**Impact:** Indicates guessing attempts or misconfigured services using stale credentials.

**Recommendation:** Identify the source machine in event 4740 and investigate.

**Reference:** MITRE ATT&CK T1110 Brute Force

### [MEDIUM] TGTs issued without Kerberos pre-authentication (AS-REP roasting exposure) (`CW-AUTH-006`)

2 TGT request(s) for 2 account(s) succeeded without pre-authentication.

**Evidence (redacted)**

```text
accounts: legacy0, legacy1
sources: 10.10.20.31
```

**Impact:** The encrypted part of the response can be cracked offline (T1558.004).

**Recommendation:** Enable pre-authentication on these accounts.

**Reference:** MITRE ATT&CK T1558.004

### [MEDIUM] Probable secrets in C:\apps\legacy\deploy.cfg (`CW-CRED-002`)

File contains 1 probable embedded secret(s): credentials.

**Evidence (redacted)**

```text
C:\apps\legacy\deploy.cfg
line 7: credentials = [REDACTED:medium]
```

**Impact:** Anyone able to read this file (other local users, malware, backups, sync clients) can reuse the credential (MITRE T1552.001).

**Recommendation:** Replace embedded credentials with integrated authentication or a secrets store.

**Reference:** MITRE ATT&CK T1552.001 Credentials In Files

### [MEDIUM] Probable secrets in C:\apps\portal\appsettings.json (`CW-CRED-003`)

File contains 1 probable embedded secret(s): authorization.

**Evidence (redacted)**

```text
C:\apps\portal\appsettings.json
line 18: authorization = [REDACTED:medium]
```

**Impact:** Anyone able to read this file (other local users, malware, backups, sync clients) can reuse the credential (MITRE T1552.001).

**Recommendation:** Do not persist Authorization headers; request short-lived tokens at runtime.

**Reference:** MITRE ATT&CK T1552.001 Credentials In Files

### [MEDIUM] Minimum password length (`CW-PWD-001`)

Minimum password length is 8 (recommended: 14 or more).

**Evidence (redacted)**

```text
MinimumPasswordLength = 8
```

**Impact:** Short or empty passwords are cracked or guessed quickly (MITRE T1110).

**Recommendation:** Set 'Minimum password length' to at least 14 (Local Security Policy > Account Policies).

**Reference:** CIS Microsoft Windows 11 Benchmark (Account Policies); NIST SP 800-63B

### [MEDIUM] Defender tamper protection (`CW-SEC-002`)

Tamper protection is off; malware can disable Defender.

**Evidence (redacted)**

```text
IsTamperProtected = False
```

**Recommendation:** Enable Tamper Protection in Windows Security.

**Reference:** MITRE T1562.001

### [MEDIUM] Remote Desktop exposure (`CW-SEC-030`)

Remote Desktop is enabled.

**Evidence (redacted)**

```text
fDenyTSConnections = 0
port = 3389
```

**Impact:** RDP is a prime target for brute force and credential reuse (T1021.001).

**Recommendation:** Disable RDP if unused, otherwise restrict by firewall/VPN and require NLA + MFA.

**Reference:** MITRE T1021.001

### [MEDIUM] LLMNR disabled (`CW-SEC-042`)

LLMNR name resolution is enabled.

**Evidence (redacted)**

```text
EnableMulticast = not configured (enabled)
```

**Impact:** LLMNR/NBT-NS poisoning captures NTLM hashes on the LAN (T1557.001).

**Recommendation:** Disable LLMNR via policy (Turn off multicast name resolution).

**Reference:** MITRE T1557.001

### [MEDIUM] Unnecessary service: WebClient (`CW-SEC-064`)

WebClient is running (Manual). WebDAV client enables NTLM relay/coercion over HTTP.

**Evidence (redacted)**

```text
WebClient: Running / Manual
```

**Recommendation:** Stop and disable WebClient if not required.

### [MEDIUM] Unquoted service paths (`CW-SEC-081`)

1 service(s) have unquoted executable paths containing spaces.

**Evidence (redacted)**

```text
AcmeBackupSvc: C:\Program Files\Acme Backup\agent.exe (runs as LocalSystem)
```

**Impact:** Can allow privilege escalation by planting an executable in a parent path (T1574.009).

**Recommendation:** Quote the ImagePath of each service.

**Reference:** MITRE T1574.009

### [MEDIUM] Saved RDP/domain credentials in Credential Manager (`CW-WSEC-002`)

Reusable credentials are stored and can be extracted by malware running as this user.

**Evidence (redacted)**

```text
RDP host: fs01.acme.corp
1 domain password entr(y/ies)
```

**Impact:** Credentials saved for RDP or domain resources enable lateral movement if the profile is compromised (T1555.004).

**Recommendation:** Remove unneeded entries (`cmdkey /delete`), prefer Windows Hello / smart cards and Remote Credential Guard.

**Reference:** MITRE ATT&CK T1555.004

### [MEDIUM] Credential Guard (`CW-WSEC-012`)

Credential Guard (VBS isolation of secrets) is not running.

**Evidence (redacted)**

```text
VBS status = 0
Services running = [0]
LsaCfgFlags = None
```

**Impact:** NTLM hashes and Kerberos TGTs remain accessible to code with SYSTEM rights.

**Recommendation:** Enable virtualization-based security and Credential Guard (requires UEFI, Secure Boot, virtualization support).

**Reference:** Microsoft: Credential Guard overview

### [MEDIUM] LAN Manager authentication level (`CW-WSEC-013`)

Level 3 permits: NTLMv2 only (recommended: level 5).

**Evidence (redacted)**

```text
LmCompatibilityLevel = 3 (NTLMv2 only)
```

**Impact:** LM/NTLMv1 responses can be cracked or relayed quickly (MITRE T1557.001).

**Recommendation:** Set 'Network security: LAN Manager authentication level' to 'Send NTLMv2 response only. Refuse LM & NTLM'.

**Reference:** MITRE T1557.001; CIS Win11 Security Options

### [MEDIUM] Anonymous enumeration of accounts/shares (`CW-WSEC-015`)

Anonymous users may enumerate SAM accounts or shares.

**Evidence (redacted)**

```text
RestrictAnonymous = 0
RestrictAnonymousSAM = 1
```

**Recommendation:** Set RestrictAnonymous=1 and RestrictAnonymousSAM=1.

**Reference:** CIS Win11 Security Options; MITRE T1087

### [MEDIUM] Kerberos weak encryption types (`CW-WSEC-020`)

Weak Kerberos ciphers are allowed.

**Evidence (redacted)**

```text
SupportedEncryptionTypes = 28
weak: RC4-HMAC
```

**Impact:** Weak ciphers ease offline cracking of tickets (Kerberoasting, MITRE T1558.003).

**Recommendation:** Allow only AES128/AES256 (value 24).

**Reference:** MITRE T1558.003

### [LOW] Protected Users group used for privileged accounts (`CW-AD-013`)

Protected Users is empty while privileged accounts exist: they still allow NTLM, RC4 and long-lived TGTs.

**Evidence (redacted)**

```text
Protected Users members: 0
```

**Recommendation:** Add privileged human accounts to Protected Users (not service accounts).

**Reference:** Microsoft: Protected Users security group

### [LOW] LAPS manages local administrator passwords (`CW-AD-042`)

Only 140 of 410 computers have a LAPS-managed password.

**Evidence (redacted)**

```text
legacy LAPS schema: False
Windows LAPS schema: True
computers with LAPS: 140/410
```

**Recommendation:** Deploy Windows LAPS (or legacy LAPS) to all workstations and servers.

**Reference:** MITRE ATT&CK T1078.003; T1550.002

### [LOW] Domain functional level (`CW-AD-043`)

Domain functional level is 2012 R2; modern protections (Protected Users, authentication policies, AES defaults) need 2012 R2/2016+.

**Evidence (redacted)**

```text
domain: 2012 R2, forest: 2012 R2
```

**Recommendation:** Raise the functional levels after retiring older domain controllers.

**Reference:** Microsoft: Active Directory functional levels

### [LOW] Minimum password age (domain) (`CW-ADP-004`)

Users can change passwords repeatedly to cycle back to an old one.

**Evidence (redacted)**

```text
MinimumPasswordAge = 0 days
```

**Recommendation:** Set minimum password age to at least 1 day.

**Reference:** CIS Microsoft Windows 11 Benchmark (Account Policies); NIST SP 800-63B

### [LOW] Password history (domain) (`CW-ADP-005`)

Only 5 previous passwords are remembered (recommended: 24).

**Evidence (redacted)**

```text
PasswordHistorySize = 5
```

**Impact:** Old (possibly compromised) passwords can be reused.

**Recommendation:** Set 'Enforce password history' to 24.

**Reference:** CIS Microsoft Windows 11 Benchmark (Account Policies); NIST SP 800-63B

### [LOW] Interactive logons outside working hours (`CW-AUTH-004`)

36 interactive/remote logons outside 07:00-20:00 or on weekends.

**Evidence (redacted)**

```text
user0: 18
user3: 18
```

**Impact:** Off-hours access can indicate compromised credentials (T1078).

**Recommendation:** Confirm the activity is legitimate; alert on off-hours privileged logons.

**Reference:** MITRE T1078 Valid Accounts

### [LOW] Minimum password age (`CW-PWD-004`)

Users can change passwords repeatedly to cycle back to an old one.

**Evidence (redacted)**

```text
MinimumPasswordAge = 0 days
```

**Recommendation:** Set minimum password age to at least 1 day.

**Reference:** CIS Microsoft Windows 11 Benchmark (Account Policies); NIST SP 800-63B

### [LOW] Password history (`CW-PWD-005`)

Only 5 previous passwords are remembered (recommended: 24).

**Evidence (redacted)**

```text
PasswordHistorySize = 5
```

**Impact:** Old (possibly compromised) passwords can be reused.

**Recommendation:** Set 'Enforce password history' to 24.

**Reference:** CIS Microsoft Windows 11 Benchmark (Account Policies); NIST SP 800-63B

### [LOW] PowerShell script block logging (`CW-SEC-050`)

Script block logging is not enabled.

**Evidence (redacted)**

```text
EnableScriptBlockLogging = None
```

**Impact:** PowerShell attacks leave no content trail.

**Recommendation:** Enable script block logging by policy.

**Reference:** MITRE T1059.001

### [LOW] Cached domain logons (`CW-WSEC-021`)

10 cached domain logons are kept on this host.

**Evidence (redacted)**

```text
CachedLogonsCount = 10
domain = acme.corp
```

**Impact:** Cached credential verifiers can be extracted and cracked offline (T1003.005).

**Recommendation:** Set 'Interactive logon: Number of previous logons to cache' to 4 or fewer (0-1 on servers).

**Reference:** MITRE T1003.005

## MITRE ATT&CK exposure

| Tactic | Techniques |
|---|---|
| Execution | `T1059.001` PowerShell (Low) |
| Persistence | `T1136.002` Domain Account (Medium), `T1574.009` Path Interception by Unquoted Path (Medium) |
| Privilege Escalation | `T1134.005` SID-History Injection (Medium) |
| Defense Evasion | `T1078.002` Domain Accounts (Medium), `T1562.001` Disable or Modify Tools (Medium), `T1078` Valid Accounts (Low), `T1078.003` Local Accounts (Low) |
| Credential Access | `T1552.006` Group Policy Preferences (Critical), `T1110` Brute Force (High), `T1552.001` Credentials In Files (High), `T1558.003` Kerberoasting (High), `T1003.003` NTDS (Medium), `T1555.004` Windows Credential Manager (Medium), `T1557` Adversary-in-the-Middle (Medium), `T1557.001` LLMNR/NBT-NS Poisoning and SMB Relay (Medium), `T1558.004` AS-REP Roasting (Medium), `T1003.005` Cached Domain Credentials (Low) |
| Discovery | `T1087` Account Discovery (Medium) |
| Lateral Movement | `T1021.001` Remote Desktop Protocol (Medium), `T1550.002` Pass the Hash (Low) |

---
_Generated by CREDWATCH 1.1.0. Read-only audit; evidence is redacted and no secret values are stored._
