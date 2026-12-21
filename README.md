<div align="center">

<img src="assets/banner.svg" alt="CREDWATCH — Find the secrets before someone else does." width="100%">

<br>

[![Release](https://img.shields.io/github/v/release/D1se0/credwatch?color=ff7a1a&label=release&logo=github)](https://github.com/D1se0/credwatch/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/D1se0/credwatch/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white)](https://github.com/D1se0/credwatch/actions/workflows/ci.yml)
[![Website](https://img.shields.io/badge/website-live-3ddc84?logo=githubpages&logoColor=white)](https://d1se0.github.io/credwatch/)
![Platform](https://img.shields.io/badge/Windows-10%20%C2%B7%2011%20%C2%B7%20Server%202019%2B-0078D4?logo=windows&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Tests](https://img.shields.io/badge/tests-167%20passing-3ddc84)
![Coverage](https://img.shields.io/badge/coverage-95%-3ddc84)
![Read-only](https://img.shields.io/badge/mode-read--only-ff7a1a)
![Telemetry](https://img.shields.io/badge/telemetry-none-ff7a1a)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**[🌐 Interactive website](https://d1se0.github.io/credwatch/)** · **[⬇ Download](https://github.com/D1se0/credwatch/releases/latest)** · **[📖 User manual](docs/USER_MANUAL.md)** · **[🇪🇸 Leer en español](README.es.md)**

</div>

---

**CREDWATCH** audits a Windows host — or a whole Active Directory domain — for **exposed credentials** and for the **configuration weaknesses that make credential theft easy**, then explains every finding with redacted evidence, impact, a concrete fix and its MITRE ATT&CK technique.

It was built for **red teamers, pentesters, auditors and defenders** who want a fast, trustworthy first look at a Windows environment: read-only, offline, with every secret redacted the moment it is found.

<div align="center">
<img src="docs/screenshots/00-dashboard.png" alt="CREDWATCH dashboard" width="92%">
<br><sub>Dashboard — all screenshots use the built-in <b>fictitious demo dataset</b> (<code>CREDWATCH.exe --demo</code>); no real machine is shown.</sub>
</div>

> **Intended use.** Run it only on systems you own or are explicitly authorized to assess. It does **not** dump LSASS, read stored passwords, decrypt vaults or GPP passwords, capture keystrokes or touch other users' secrets — by design, and enforced by tests.

## Contents
[Highlights](#highlights) · [Modules](#the-eight-modules) · [What's new in 1.1](#whats-new-in-11) · [Quick start](#quick-start) · [Command line](#command-line) · [Pentest workflow](#using-it-in-an-engagement) · [Reports](#reports) · [Guarantees](#guarantees-verified-not-just-stated) · [Validation](#validated-on-real-machines) · [Architecture](#architecture) · [Build & test](#build-and-test-from-source) · [Roadmap](#roadmap) · [Contributing](#contributing)

## Highlights

| | |
|---|---|
| 🔍 **Finds real exposure** | Plaintext secrets in `.env`, JSON, XML, INI, PowerShell, batch and config files; private keys; GPP `cpassword` and credentials in SYSVOL / logon scripts |
| 🛡 **Explains credential-theft readiness** | LSA protection, WDigest, Credential Guard, NTLM/LM level, Kerberos ciphers, cached logons, autologon, Windows Hello, Credential Manager inventory (metadata only) |
| 🏰 **Understands Active Directory** | Kerberoastable & AS-REP accounts, unconstrained delegation, privileged groups, `krbtgt` age, LAPS, MachineAccountQuota, LDAP signing / channel binding, Zerologon, Print Spooler on DCs — **44 AD checks**, read-only LDAP, no RSAT |
| 🕵 **Detects attacks in the logs** | Brute force, spraying, lockouts, off-hours and public-IP logons — and on a DC: **Kerberoasting**, AS-REP exposure, Kerberos pre-auth failures, NTLM validation failures |
| 🎯 **Speaks ATT&CK** | Every check carries its MITRE technique; reports show which tactics your open findings expose (37 techniques mapped) |
| 🔁 **Built for retests** | `--compare baseline.json` shows what is new, resolved or worse, and adds a *Changes since baseline* section to the report |
| 📄 **Reports people can use** | Self-contained HTML (no JS, strict CSP), JSON, CSV and **Markdown** ready to paste into an assessment report |
| 🧪 **Safe to demo** | `--demo` loads a fictitious company (ACME) — perfect for training, slides and screenshots; audits nothing |
| 📦 **Zero dependencies to run** | Single-file GUI EXE, a small console EXE and a portable zip. No Python, no installer |

<table>
<tr>
<td width="50%"><img src="docs/screenshots/07-active-directory.png" alt="Active Directory page"><br><sub><b>Active Directory</b> — read-only LDAP review with redacted evidence</sub></td>
<td width="50%"><img src="docs/screenshots/03-authentication-analysis.png" alt="Authentication analysis"><br><sub><b>Authentication analysis</b> — brute force, Kerberoasting, per-hour logons</sub></td>
</tr>
<tr>
<td><img src="docs/screenshots/02-credential-audit.png" alt="Credential audit"><br><sub><b>Credential audit</b> — secrets in files + credential protections</sub></td>
<td><img src="docs/screenshots/08-reports.png" alt="Reports and ATT&CK"><br><sub><b>Reports</b> — HTML / JSON / CSV / Markdown, baseline compare, ATT&CK exposure</sub></td>
</tr>
</table>

## The eight modules

| # | Module | What it does |
|---|---|---|
| 1 | **System Information** | Role (workstation / server / DC), Windows build, user & SID, token privileges, UAC, hardware, network, firewall, Defender |
| 2 | **Credential Audit** | Scans your profile, Public, Temp and `C:\inetpub` (and folders you add) for `password=`, `passwd=`, `token=`, `api_key=`, `secret=`, `credentials=`, `authorization=` and private keys. Values are redacted **in memory** |
| 3 | **Windows Credential Security** | LSA/PPL, WDigest, Credential Guard, NTLM & Kerberos settings, cached logons, autologon, Windows Hello, Credential Manager metadata |
| 4 | **Authentication Analysis** | Security-log events 4624/4625/4648/4672/4740 — plus 4768/4769/4771/4776 on a DC — with a selectable time range |
| 5 | **Password Policy** | Length, complexity, age, history, lockout, reversible encryption vs CIS / NIST 800-63B; local accounts |
| 6 | **Credential Exposure** | Canary simulator: plants fictitious credentials in a lab folder, finds them, proves the scanner catches every one |
| 7 | **Security Configuration** | Defender, firewall, UAC, RDP/NLA, SMB1/signing, LLMNR, PowerShell logging, risky services, admins, writable PATH, unquoted service paths |
| 8 | **Active Directory** *(new)* | Domain policy, privileged groups, roastable accounts, delegation, krbtgt, LAPS, MAQ, GPP `cpassword`, SYSVOL scripts, DC hardening |

Every finding has an **ID**, **severity** (CRITICAL → INFO), **redacted evidence**, **impact**, **recommendation** and **reference**. A global **0–100 score** summarizes the posture (formula: [manual](docs/USER_MANUAL.md#how-the-score-works)). The complete list of checks is generated from the source: [FINDINGS_CATALOG.md](docs/FINDINGS_CATALOG.md).

## What's new in 1.1

- **Active Directory module** (44 checks) with a read-only LDAP collector — cross-validated against Microsoft's own `ActiveDirectory` module on a real Windows Server 2019 domain controller.
- **Kerberos / NTLM detections** from DC logs: Kerberoasting bursts, AS-REP exposure, pre-auth spraying, NTLM validation failures.
- **MITRE ATT&CK exposure map** in the GUI, JSON, HTML and Markdown reports.
- **Baseline comparison** (`--compare`) for retests and remediation tracking.
- **Markdown export** and a **demo mode** (`--demo`).
- **Domain-controller aware**: local-account checks that hang for ~40 s on a DC are skipped; a full audit of a DC with 100 k accounts takes ~35 s.
- Fix: CREDWATCH no longer flags its own exported reports as secrets (MITRE names such as *“Unsecured Credentials: Credentials In Files”* looked like `key: value`).

See the [CHANGELOG](CHANGELOG.md).

## Quick start

1. Download from the **[latest release](https://github.com/D1se0/credwatch/releases/latest)**: `CREDWATCH.exe` (GUI), `CREDWATCH-cli.exe` (console) or the portable zip.
2. Verify it:
   ```powershell
   Get-FileHash .\CREDWATCH.exe -Algorithm SHA256   # compare with SHA256SUMS.txt
   ```
3. Run it **as Administrator** for complete results (Security log, policy export, Defender exclusions) and press **Run full audit**.

The executables are **not code-signed yet**: SmartScreen may say *unknown publisher* — continue only if the hash matches. No Python or installer is needed. Try it risk-free first: `CREDWATCH.exe --demo`.

## Command line

```powershell
CREDWATCH-cli.exe --cli --out report.html                          # full audit + HTML report
CREDWATCH-cli.exe --cli --modules active_directory,password_policy # only what you need
CREDWATCH-cli.exe --cli --paths "C:\Projects;D:\Share" --out secrets.md   # hunt secrets, Markdown out
CREDWATCH-cli.exe --cli --out retest.html --compare baseline.json  # prove the fix
CREDWATCH-cli.exe --cli --demo --out demo.html                     # fictitious data, audits nothing
```

| Flag | Meaning |
|---|---|
| `--cli` | Headless run; prints one line per module + score + ATT&CK summary |
| `--modules a,b` | `system_info`, `credential_audit`, `windows_security`, `authentication_audit`, `password_policy`, `credential_exposure`, `security_config`, `active_directory` |
| `--out FILE` | Report; format from extension: `.html` `.json` `.csv` `.md` |
| `--paths "A;B"` | Folders for the credential audit |
| `--hours N` | Authentication log range (default 168) |
| `--compare BASE.json` | Diff against an earlier JSON report |
| `--demo` | Use the fictitious ACME session (GUI or CLI) |
| `--smoke N` / `--smoke-audit` | GUI self-tests |

Exit codes: `0` ok · `1` audit/report/baseline error (message on stderr) · `2` usage error. Full reference: [User manual](docs/USER_MANUAL.md#command-line).

## Using it in an engagement

1. **Triage** — run the full audit elevated on a foothold or a jump box; read the *Top findings* and the ATT&CK card to scope what an attacker could chain.
2. **Quick wins** — `credential_audit` + `active_directory` surface roastable accounts, GPP passwords, secrets in scripts and delegation in minutes.
3. **Detect what you triggered** — `authentication_audit` on a DC shows how your own Kerberoasting / spraying looks to a defender (purple-team debrief).
4. **Report** — export Markdown straight into your findings section; every item already has evidence, impact, recommendation and reference.
5. **Retest** — run again with `--compare baseline.json` to show what was fixed.

## Reports

| Format | For |
|---|---|
| **HTML** | One self-contained file: executive summary, score gauge, system info, every open finding, prioritized actions, ATT&CK exposure, baseline changes. No scripts, strict CSP, print-friendly |
| **JSON** | Machine-readable (`schema_version`, findings, structured data, `mitre`, `comparison`) |
| **CSV** | One row per finding; formula-injection characters neutralized |
| **Markdown** | Pentester-friendly — paste into a ticket, wiki or assessment report |

Examples (fictitious data): [`docs/examples/`](docs/examples) — [HTML](docs/examples/demo_report.html) · [JSON](docs/examples/demo_report.json) · [Markdown](docs/examples/demo_report.md) · [CSV](docs/examples/demo_report.csv).

## Guarantees (verified, not just stated)

| Promise | How it was verified |
|---|---|
| **Read-only** | A full audit ran only `whoami`, `secedit /export`, `wevtutil qe` and read-only PowerShell (15 scripts inspected, 0 state-changing verbs). Registry and Security log unchanged. On a domain controller the directory **USN did not advance** — not one AD object was written. The AD collector script is checked for write verbs by a test |
| **Offline** | A static gate fails the build if any network library is imported; **0 TCP/UDP sockets** opened by either executable across 365 samples in two full audits. On a domain-joined host the AD module talks only to *your* domain controller (LDAP/SMB) |
| **No secrets at rest** | 3,000 fuzzed secrets: none leaked; 12 seeded fake secrets never appeared in any JSON/CSV/HTML/log. `[REDACTED:short|medium|long]` keeps no prefix, suffix or hash. A GPP `cpassword` is redacted on sight and **never decrypted** |
| **No hidden persistence** | Run keys, scheduled tasks, services, startup items, WMI subscriptions and firewall rules identical before/after |
| **Cross-validated AD facts** | Policy, AS-REP/Kerberoastable counts, Domain Admins, MachineAccountQuota, `krbtgt` age, enabled users, Spooler, LDAP signing and GPP checked against Microsoft's AD module |

## Validated on real machines

| Environment | Result |
|---|---|
| Windows 11 Pro 26H2 (workgroup) — elevated & standard user, GUI on the real desktop | 32/32 release checks · full audit ≈ 12 s |
| Windows Server 2019 domain controller, 101,631 AD accounts, **no Python installed** | 30/30 checks incl. 12 cross-validations against the official AD module · AD module ≈ 12 s |
| Unit / component / quality-gate tests | 167 passing, 95% coverage |

Details and honest limits (single OS build per family, not code-signed, 4740 lockouts and remote-IP spraying verified with synthetic events…): [VALIDATION.md](docs/VALIDATION.md) · [REQUIREMENTS_TRACEABILITY.md](docs/REQUIREMENTS_TRACEABILITY.md).

## Architecture

```mermaid
flowchart LR
  A["Collectors<br/>registry · wevtutil · secedit<br/>PowerShell→JSON · ADSI/LDAP"] --> B["Redaction<br/>at discovery"]
  B --> C["Typed findings"]
  C --> D["Engine<br/>isolated modules · 1 worker thread"]
  D --> E["Score 0-100<br/>+ ATT&CK exposure"]
  E --> F["HTML · JSON · CSV · Markdown"]
  E --> G["PySide6 GUI"]
```

Modules return **data, never text**; the GUI, reports and score consume the same typed `Finding` objects. A crashing module yields an error entry and the audit continues. Deep dive: [TECHNICAL.md](docs/TECHNICAL.md).

## Build and test from source

Windows 10/11 or Server 2019+, x64, **Python 3.12 from python.org** (the Microsoft Store Python redirects `%LOCALAPPDATA%`, which distorts file-based tests).

```powershell
python -m venv .venv ; .\.venv\Scripts\pip install -r requirements-dev.txt
.\.venv\Scripts\python -m pytest                      # 167 tests
.\.venv\Scripts\python main.py --demo                 # GUI on fictitious data
.\build\build_windows.ps1 -Python .\.venv\Scripts\python.exe   # tests + PyInstaller + smoke tests + portable zip + SHA256
```

```
core/        models, redaction, engine, scoring, reports (HTML/JSON/CSV/MD), MITRE, compare, demo data, logging, settings
modules/     the eight audit modules (+ ad_collector.ps1, the read-only LDAP collector)
interface/   PySide6 GUI (styles, icons, components, pages, dashboard)
build/       PyInstaller spec, asset generation, build script
tests/       unit, edge-case, real-host, GUI and static quality-gate tests
tools/       validation harnesses, catalog / banner generators
site/        the interactive website (React + TypeScript + Vite) — deployed to GitHub Pages
docs/        manual, technical docs, findings catalog, validation, examples, screenshots
```

## Roadmap

**Next:** AD CS template audit (ESC1–ESC8) · ACL review (DCSync rights, AdminSDHolder, GPO permissions) · SARIF export · code-signed binaries · Windows 10 and more locales · remediation-script generator.
**Wishlist:** agentless multi-host mode over WinRM · plugin API · Sigma rules from detections · BloodHound-compatible export · WDAC/AppLocker/ASR/BitLocker checks · Entra ID checks · scheduled baselines with drift alerts.

## Contributing

Issues and pull requests are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Found a vulnerability in CREDWATCH itself? Please read [SECURITY.md](SECURITY.md).

## License & disclaimer

[MIT](LICENSE). CREDWATCH is provided for **authorized security assessments, laboratories and training**. You are responsible for having permission to audit the systems you run it on.
