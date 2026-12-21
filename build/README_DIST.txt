CREDWATCH 1.1 - Windows credential exposure & Active Directory security auditor
===============================================================================

CREDWATCH audits the machine it runs on - and, on a domain-joined host, the Active
Directory it belongs to - for credential exposure and insecure configuration. It is
READ-ONLY, sends NO telemetry and never extracts passwords, hashes, tickets or other
secrets. Findings carry redacted evidence only.
Use it only on systems you are authorized to assess.

REQUIREMENTS
  Windows 10 / 11 or Windows Server 2019+, 64-bit. No Python or other runtime needed.
  For complete results run it as Administrator (Security log, policy export, Defender
  exclusions). Without elevation it still runs and reports what it could not check.

NETWORK
  The tool has no network code and never contacts the internet. On a domain-joined host
  the Active Directory module queries YOUR domain controller (LDAP) and reads SYSVOL
  (SMB), nothing else. On a workgroup host it makes no network connection at all.

RUN
  Double-click CREDWATCH.exe  ->  dashboard  ->  "Run full audit".
  CREDWATCH-cli.exe is the console edition (no GUI, small): use it in scripts, CI, SSH or
  any terminal - it waits for completion, returns an exit code and can be piped.
  The first start of the single-file EXE takes a few seconds (it unpacks to %TEMP%,
  then removes the files when you close it).
  Try it risk-free:  CREDWATCH.exe --demo   (fictitious data, audits nothing)

COMMAND LINE (CREDWATCH-cli.exe; CREDWATCH.exe accepts the same flags)
  CREDWATCH-cli.exe --cli                            run every module, print a summary
  CREDWATCH-cli.exe --cli --modules password_policy,active_directory
  CREDWATCH-cli.exe --cli --out report.html          also write a report (.html .json .csv .md)
  CREDWATCH-cli.exe --cli --paths "C:\Projects;D:\Share"   folders for the credential audit
  CREDWATCH-cli.exe --cli --hours 24                 authentication log range
  CREDWATCH-cli.exe --cli --out retest.html --compare baseline.json
                                                     diff against an earlier JSON report
  CREDWATCH-cli.exe --cli --demo --out demo.html     fictitious data for training / slides
  CREDWATCH-cli.exe --version   |   CREDWATCH.exe --smoke 5 / --smoke-audit  (self-tests)
  Module keys: system_info, credential_audit, windows_security, authentication_audit,
               password_policy, credential_exposure, security_config, active_directory
  Exit codes: 0 ok | 1 audit/report/baseline error (message on stderr) | 2 usage error

VERIFY THE DOWNLOAD
  PowerShell:   Get-FileHash .\CREDWATCH.exe -Algorithm SHA256
  Compare with SHA256SUMS.txt. The EXE is not code-signed: Windows SmartScreen may show
  "unknown publisher" - choose "More info" > "Run anyway" only if the hash matches.
  Some antivirus products flag any PyInstaller program heuristically; verify the hash
  and, if needed, allow-list it in your lab.

PORTABLE MODE
  The portable zip contains an empty file "portable.flag" next to the EXE. In that mode
  settings, logs and the canary lab are stored in the "data" folder beside the EXE and
  nothing is written to the user profile. Delete portable.flag to use per-user folders:
     settings  %APPDATA%\CREDWATCH\settings.json
     logs      %LOCALAPPDATA%\CREDWATCH\logs
     lab       %LOCALAPPDATA%\CREDWATCH\lab   (fictitious canary files, only when you run the simulation)

WHAT IT NEVER DOES
  No LSASS access, no credential dumping, no key logging, no changes to Windows or Active
  Directory settings, no hidden persistence. A GPP cpassword found in SYSVOL is detected
  but never decrypted. The only files it writes are the ones listed above plus reports you
  export. Uninstall = delete the EXE (and data).
