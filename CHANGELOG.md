# Changelog

All notable changes to CREDWATCH. Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [SemVer](https://semver.org/).

## [1.1.0] — 2026-12-21

### Added
- **Active Directory module** (`active_directory`, 44 checks): read-only LDAP collector (ADSI, no RSAT / AD module / writes); domain password policy; privileged groups; Kerberoastable and AS-REP roastable accounts; password-not-required, reversible encryption, DES-only, stale privileged accounts; unconstrained / constrained delegation; `krbtgt` age; MachineAccountQuota; LAPS coverage; functional level; end-of-life OS; trusts without SID filtering; Pre-Windows 2000 Compatible Access; AD CS presence; DC hardening (LDAP signing, channel binding, Zerologon, SMB signing, Print Spooler); SYSVOL scan for GPP `cpassword` (redacted, never decrypted) and credentials in logon scripts.
- **Kerberos / NTLM detections** on domain controllers (events 4768, 4769, 4771, 4776): Kerberoasting bursts, AS-REP exposure, pre-authentication failures, NTLM validation failures.
- **MITRE ATT&CK exposure map** (37 techniques) in the GUI, JSON, HTML and Markdown reports.
- **Baseline comparison**: `--compare baseline.json` and *Load baseline…* in the GUI; “Changes since baseline” in HTML / Markdown / JSON.
- **Markdown report** (`--out report.md`) for pentesters.
- **Demo mode** (`--demo`): fictitious ACME dataset for training, slides and screenshots (GUI and CLI).
- **Active Directory page** in the GUI (10 sections); host role (workstation / server / domain controller) on System Information.
- Interactive website (React + TypeScript) with score lab, UV redaction reader, AD attack map, ATT&CK heatmap, CLI playground and searchable check catalog.

### Changed
- Domain-controller aware: local-account checks (`Get-LocalUser` hangs ~40 s on a DC) are skipped; a full audit of a DC with 101 k accounts dropped from 166 s to ~35 s.
- Validation tooling moved to `tools/validation/`; example reports and screenshots now come from the demo dataset (no real host data).

### Fixed
- CREDWATCH no longer flags its **own exported reports** as secrets: prose of the form `key: Word` (e.g. MITRE names like “Unsecured Credentials: Credentials In Files”, or “Reset your password: contact admin”) is not an assignment.
- Several test-suite and harness weaknesses found while validating on Windows Server (vacuous cross-checks, a heavyweight read-only proof replaced by the directory USN).

## [1.0.0] — 2026-12-20

First release: seven read-only audit modules (system information, credential audit, Windows credential security, authentication analysis, password policy, credential-exposure simulator, security configuration), dark PySide6 GUI, HTML / JSON / CSV reports, redaction by design, portable and console editions, PyInstaller executables, 131 tests.
