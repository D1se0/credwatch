// All user-facing copy, English + Spanish. The parity test (tests/content.test.ts) guarantees both languages expose the same structure.
export interface ModuleCopy { key: string; name: string; tag: string; what: string; reads: string[]; finds: string[] }
export interface PathCopy { id: string; name: string; story: string; check: string; attack: string; fix: string }

export interface Dict {
  nav: { items: { id: string; label: string }[]; download: string; github: string }
  boot: string[]
  hero: { eyebrow: string; title1: string; title2: string; sub: string; cta1: string; cta2: string; scanned: string; neutralized: string; strip: string[] }
  stats: { items: { n: number; suffix: string; label: string }[]; stamps: string[] }
  section: Record<'score' | 'modules' | 'redaction' | 'anatomy' | 'ad' | 'mitre' | 'usage' | 'explorer' | 'arch' | 'proof' | 'roadmap' | 'download' | 'faq', { file: string; title: string; lead: string }>
  score: { formula: string; fix: string; reset: string; presets: string[]; open: string; passed: string; grade: string; caps: string; capHit: string; toggles: { id: string; label: string; sev: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'; n: number; id2: string }[] }
  modules: { flip: string; reads: string; finds: string; items: ModuleCopy[] }
  redaction: { hint: string; touch: string; lines: string[]; legend: string }
  anatomy: { layers: { k: string; v: string; note: string }[] }
  ad: { pick: string; attacker: string; detects: string; attack: string; fix: string; paths: PathCopy[]; nodes: Record<string, string> }
  mitre: { hover: string; none: string; legend: string; stat: string }
  usage: {
    tabs: { id: string; label: string }[]
    quick: { title: string; steps: string[] }
    gui: { title: string; screens: { img: string; name: string; text: string }[]; zoom: string }
    cli: { title: string; run: string; replay: string; examples: { cmd: string; note: string; out: string[] }[] }
    flags: { title: string; head: [string, string]; rows: [string, string][]; exit: string; exitRows: [string, string][]; modulesTitle: string }
    data: { title: string; head: [string, string, string]; rows: [string, string, string][]; settings: [string, string][]; settingsTitle: string; copy: string; copied: string }
  }
  explorer: { search: string; all: string; results: string; none: string; module: string }
  arch: { steps: { t: string; d: string }[] }
  proof: { show: string; hide: string; items: { title: string; claim: string; proof: string[] }[] }
  roadmap: { cols: { title: string; tag: string; items: string[] }[] }
  download: { title: string; get: string; verify: string; hashes: string; steps: string[]; note: string; portable: string; source: string; release: string }
  faq: { q: string; a: string }[]
  footer: { legal: string; made: string; top: string }
}

const MODULE_NAMES = ['system_info', 'credential_audit', 'windows_security', 'authentication_audit', 'password_policy', 'credential_exposure', 'security_config', 'active_directory']

const en: Dict = {
  nav: { items: [{ id: 'score', label: 'Score lab' }, { id: 'modules', label: 'Modules' }, { id: 'redaction', label: 'Redaction' }, { id: 'ad', label: 'AD attack map' }, { id: 'mitre', label: 'ATT&CK' }, { id: 'usage', label: 'Usage' }, { id: 'explorer', label: 'Checks' }, { id: 'proof', label: 'Proof' }, { id: 'roadmap', label: 'Roadmap' }], download: 'Download', github: 'GitHub' },
  boot: ['CREDWATCH//1.1.0 — evidence locker', 'mounting read-only filesystem ........ ok', 'loading 111 check definitions ........ ok', 'opening network sockets .............. 0 (none needed)', 'redaction engine armed ............... ok', 'ACCESS GRANTED'],
  hero: {
    eyebrow: 'WINDOWS CREDENTIAL & ACTIVE DIRECTORY AUDITOR', title1: 'Find the secrets', title2: 'before someone else does.',
    sub: 'CREDWATCH audits a Windows host or a whole domain for exposed credentials and the settings that make credential theft easy — read-only, offline, with every secret redacted at the moment it is found.',
    cta1: 'Get CREDWATCH', cta2: 'See how it works', scanned: 'lines scanned', neutralized: 'secrets neutralized',
    strip: ['READ-ONLY', 'OFFLINE', 'NO TELEMETRY', 'REDACTED BY DESIGN', 'MITRE ATT&CK MAPPED', 'AD AWARE'],
  },
  stats: { items: [{ n: 8, suffix: '', label: 'audit modules' }, { n: 111, suffix: '', label: 'check definitions' }, { n: 37, suffix: '', label: 'ATT&CK techniques mapped' }, { n: 0, suffix: ' B', label: 'sent over the internet' }], stamps: ['READ-ONLY', 'OFFLINE', 'NO TELEMETRY'] },
  section: {
    score: { file: 'FILE 01', title: 'The score lab', lead: 'One number is easy to ignore, so CREDWATCH shows its work. Flip the misconfigurations below and watch the real formula — the same code path as the tool — recompute the score.' },
    modules: { file: 'FILE 02', title: 'Eight modules, one evidence locker', lead: 'Each module is an independent, failure-isolated collector. Pick a card to see what it reads, what it flags and which Windows API it talks to.' },
    redaction: { file: 'FILE 03', title: 'Redacted by design', lead: 'A scanner that stores the secrets it finds is just another leak. CREDWATCH replaces every value with a length bucket the instant it matches — not a prefix, not a hash, nothing.' },
    anatomy: { file: 'FILE 04', title: 'Anatomy of a finding', lead: 'Every result has the same seven layers, so reports read the same whether the problem is a firewall or a Kerberoastable service account.' },
    ad: { file: 'FILE 05', title: 'The Active Directory attack map', lead: 'New in 1.1: a read-only LDAP review that looks at your domain the way an attacker would. Click a path to see which check catches it.' },
    mitre: { file: 'FILE 06', title: 'ATT&CK, mapped', lead: 'Every check carries its MITRE ATT&CK technique. After an audit, the report shows which tactics your open findings expose — handy for scoping and for the purple-team debrief.' },
    usage: { file: 'FILE 07', title: 'How to use it', lead: 'GUI for exploring, CLI for scripts and pipelines. Same engine, same findings, same reports.' },
    explorer: { file: 'FILE 08', title: 'Every check, searchable', lead: 'The full catalog, generated straight from the source code — it cannot drift from what the tool really does.' },
    arch: { file: 'FILE 09', title: 'Under the hood', lead: 'Collectors return data, never text. Redaction happens at the edge. Everything downstream — score, GUI, reports — consumes the same typed findings.' },
    proof: { file: 'FILE 10', title: 'Promises, verified', lead: 'Claims are cheap. These were each proven on a real Windows 11 machine and on a Windows Server 2019 domain controller — and are now enforced by tests.' },
    roadmap: { file: 'FILE 11', title: 'Mission log & next operations', lead: 'What is shipped, what is next and what is on the wishlist. Ideas and pull requests welcome.' },
    download: { file: 'FILE 12', title: 'Take it with you', lead: 'No installer, no Python, no admin needed to start. Check the hash, run it.' },
    faq: { file: 'FILE 13', title: 'Questions, answered', lead: 'The things people ask before they run a security tool on a production machine.' },
  },
  score: {
    formula: 'score = max(0, 100 − Σ min(cap, weight × failed))', fix: 'Fix everything', reset: 'Break it again', presets: ['Hardened host', 'Typical lab', 'Domain disaster'], open: 'open findings', passed: 'toggles fixed', grade: 'grade',
    caps: 'penalty per severity (capped)', capHit: 'cap reached',
    toggles: [
      { id: 'fw', label: 'Firewall disabled on all profiles', sev: 'HIGH', n: 3, id2: 'CW-SEC-010..012' },
      { id: 'smb1', label: 'SMBv1 enabled', sev: 'HIGH', n: 1, id2: 'CW-SEC-040' },
      { id: 'rt', label: 'Defender real-time protection off', sev: 'HIGH', n: 1, id2: 'CW-SEC-001' },
      { id: 'wd', label: 'WDigest keeps cleartext passwords', sev: 'CRITICAL', n: 1, id2: 'CW-WSEC-011' },
      { id: 'auto', label: 'Autologon with a stored password', sev: 'CRITICAL', n: 1, id2: 'CW-WSEC-022' },
      { id: 'files', label: 'Plaintext secrets in 4 scripts / configs', sev: 'HIGH', n: 4, id2: 'CW-CRED-NNN' },
      { id: 'ppl', label: 'LSASS not protected (RunAsPPL)', sev: 'HIGH', n: 1, id2: 'CW-WSEC-010' },
      { id: 'len', label: 'Minimum password length < 8', sev: 'HIGH', n: 1, id2: 'CW-PWD-001' },
      { id: 'lock', label: 'No account lockout', sev: 'HIGH', n: 1, id2: 'CW-PWD-006' },
      { id: 'rdp', label: 'RDP exposed', sev: 'MEDIUM', n: 1, id2: 'CW-SEC-030' },
      { id: 'llmnr', label: 'LLMNR enabled', sev: 'MEDIUM', n: 1, id2: 'CW-SEC-042' },
      { id: 'cg', label: 'Credential Guard not running', sev: 'MEDIUM', n: 1, id2: 'CW-WSEC-012' },
      { id: 'ntlm', label: 'Weak NTLM / LM level', sev: 'MEDIUM', n: 1, id2: 'CW-WSEC-013' },
      { id: 'sbl', label: 'No PowerShell script-block logging', sev: 'LOW', n: 1, id2: 'CW-SEC-050' },
      { id: 'cache', label: '10 cached domain logons', sev: 'LOW', n: 1, id2: 'CW-WSEC-021' },
      { id: 'asrep', label: '5 AS-REP roastable accounts', sev: 'HIGH', n: 5, id2: 'CW-AD-021' },
      { id: 'kerb', label: '3 Kerberoastable service accounts', sev: 'MEDIUM', n: 3, id2: 'CW-AD-020' },
      { id: 'gpp', label: 'GPP cpassword in SYSVOL', sev: 'CRITICAL', n: 1, id2: 'CW-AD-060' },
      { id: 'spool', label: 'Print Spooler running on the DC', sev: 'HIGH', n: 1, id2: 'CW-AD-054' },
      { id: 'maq', label: 'MachineAccountQuota = 10', sev: 'MEDIUM', n: 1, id2: 'CW-AD-041' },
    ],
  },
  modules: {
    flip: 'flip', reads: 'READS', finds: 'FLAGS',
    items: [
      { key: MODULE_NAMES[0], name: 'System Information', tag: 'know your target', what: 'Inventory of the host: role (workstation / server / domain controller), Windows build, user and SID, token privileges, UAC, CPU/RAM, interfaces, firewall and Defender.', reads: ['Registry (product, build, UBR)', 'whoami /user, /priv', 'Get-NetIPConfiguration, Get-MpComputerStatus', 'NetGetJoinInformation'], finds: ['Context only — feeds the report header and the role-aware checks'] },
      { key: MODULE_NAMES[1], name: 'Credential Audit', tag: 'secrets in files', what: 'Walks your profile, Public, Temp and C:\\inetpub for .env, JSON, XML, INI, PowerShell, batch and config files and finds password=, token=, api_key=, secret=, credentials=, authorization= and private keys.', reads: ['Text files ≤ 1 MB, depth ≤ 8', 'No junctions, no other users\' profiles', 'UTF-8 and UTF-16'], finds: ['One finding per file: path, line, type, redacted marker, risk', 'Risk rises with count and shared locations'] },
      { key: MODULE_NAMES[2], name: 'Windows Credential Security', tag: 'how hard is theft', what: 'Reads the protections that decide whether credentials are easy to steal: LSA protection, WDigest, Credential Guard, NTLM/LM level, Kerberos ciphers, cached logons, autologon, Windows Hello and the Credential Manager inventory.', reads: ['Lsa, WDigest, MSV1_0, Winlogon, Kerberos keys', 'Win32_DeviceGuard (CIM)', 'CredEnumerate — metadata only, the secret blob is never touched'], finds: ['WDigest / autologon = CRITICAL', 'RunAsPPL off, Credential Guard off, weak LM level'] },
      { key: MODULE_NAMES[3], name: 'Authentication Analysis', tag: 'who is guessing', what: 'Reads the Security log (4624/4625/4648/4672/4740 — and on a DC 4768/4769/4771/4776) and looks for brute force, spraying, Kerberoasting, AS-REP exposure, lockouts, off-hours and public-IP logons. You choose the time range.', reads: ['wevtutil qe Security (XPath + time window)', 'System accounts recognized by SID, not by localized name'], finds: ['≥10 failures / 10 min per source or account', 'RC4 ticket bursts across ≥5 services = Kerberoasting', 'Success after a burst = CRITICAL'] },
      { key: MODULE_NAMES[4], name: 'Password Policy', tag: 'the rules', what: 'Compares length, complexity, age, history, lockout and reversible encryption with CIS / NIST 800-63B — locally via secedit, and for the domain through Active Directory — plus per-account flags.', reads: ['secedit /export (UTF-16 temp file, deleted)', 'NetUserModalsGet fallback when not elevated'], finds: ['No lockout, short minimum length, reversible encryption', 'Accounts with no password required'] },
      { key: MODULE_NAMES[5], name: 'Credential Exposure', tag: 'canaries', what: 'A simulator: plants fictitious canary credentials in a lab folder, locates them, proves the scanner detects every one and shows the real-world impact of each kind of leak. Never touches a real secret.', reads: ['Only its own lab folder', 'ACLs of the lab (Everyone, Users, Authenticated, Interactive)'], finds: ['Detection coverage 8/8', 'Simulated exposures are INFO — they never lower the score'] },
      { key: MODULE_NAMES[6], name: 'Security Configuration', tag: 'the baseline', what: 'Defender, firewall, UAC, RDP + NLA, SMB1 and signing, LLMNR, PowerShell logging / v2, risky services, local accounts and admins, PATH folders writable by users and unquoted service paths.', reads: ['Registry, Get-Mp*, Get-Smb*, Get-Service, Get-Acl, Win32_Service'], finds: ['24 checks with exact severities', 'Local-account checks are skipped on a DC (no 40 s hang)'] },
      { key: MODULE_NAMES[7], name: 'Active Directory', tag: 'new in 1.1', what: 'A read-only LDAP review through ADSI: no RSAT, no module, no writes. Kerberoastable and AS-REP accounts, delegation, privileged groups, krbtgt age, LAPS, MachineAccountQuota, GPP cpassword and credentials in SYSVOL, plus DC hardening.', reads: ['LDAP via System.DirectoryServices', 'SYSVOL (cpassword redacted, never decrypted)', 'Registry on a DC: LDAP signing, channel binding, Zerologon'], finds: ['44 AD checks', 'Cross-validated against Microsoft\'s own ActiveDirectory module'] },
    ],
  },
  redaction: {
    hint: 'Move your UV lamp over the document', touch: 'Touch and drag — the lamp follows your finger',
    legend: 'Black bars are what CREDWATCH stores. The lamp shows what the file contained.',
    lines: [
      'FILE   C:\\Users\\svc-audit\\Documents\\deploy\\prod.env',
      'LINE 3  db_password = [[Tr0ub4dor&3x]]   ->  stored as  [REDACTED:medium]',
      'LINE 4  api_key     = [[AKIAFAKEEXAMPLE12345]]   ->  stored as  [REDACTED:long]',
      'RULE   redact() keeps the length bucket only: short < 8 · medium < 20 · long ≥ 20.',
      'RULE   no prefix, no suffix, no hash. [[Nothing about the value survives.]]',
      'LOG    a second scrubber covers logs and every export, JSON, CSV, HTML and Markdown.',
      'AD     a GPP cpassword in SYSVOL is redacted on sight — [[and never decrypted.]]',
    ],
  },
  anatomy: { layers: [
    { k: 'ID', v: 'CW-AD-021', note: 'Stable identifier (CW-<AREA>-<NNN>) — safe to track across runs.' },
    { k: 'Title', v: 'AS-REP roastable accounts', note: 'One readable line, the same in the GUI, HTML, JSON, CSV and Markdown.' },
    { k: 'Severity', v: 'HIGH', note: 'CRITICAL · HIGH · MEDIUM · LOW · INFO — drives the score.' },
    { k: 'Evidence', v: 'u0097  [pwd age 29d]  u0194 …', note: 'Redacted, non-sensitive facts. Account names yes, secret values never.' },
    { k: 'Impact', v: 'Offline cracking with no prior credential', note: 'Why a pentester — or an attacker — cares.' },
    { k: 'Recommendation', v: 'Clear "Do not require Kerberos preauthentication"', note: 'A concrete fix, often with the exact command.' },
    { k: 'Reference', v: 'MITRE ATT&CK T1558.004', note: 'Technique or CVE — feeds the ATT&CK exposure map.' },
  ] },
  ad: {
    pick: 'Choose an attack path', attacker: 'attacker', detects: 'CREDWATCH check', attack: 'ATT&CK', fix: 'Fix',
    nodes: { atk: 'Any domain user', dc: 'Domain controller', da: 'Domain Admins', svc: 'svc_sql (SPN)', u: 'legacy_app', app: 'APP01$', sysvol: 'SYSVOL / GPP', krb: 'krbtgt', spool: 'Print Spooler' },
    paths: [
      { id: 'kerb', name: 'Kerberoasting', story: 'Any authenticated user requests a service ticket for an account with an SPN, takes it offline and cracks the password. If that account is privileged, the domain falls.', check: 'CW-AD-020 · CW-AUTH-NNN (RC4 ticket bursts)', attack: 'T1558.003', fix: 'gMSA, 25+ character passwords, AES only, remove unneeded SPNs.' },
      { id: 'asrep', name: 'AS-REP roasting', story: 'Accounts without Kerberos pre-authentication hand anyone encrypted material to crack offline — no credential needed to start.', check: 'CW-AD-021 · CW-AUTH-NNN (TGT without pre-auth)', attack: 'T1558.004', fix: 'Clear the pre-authentication flag on every account.' },
      { id: 'gpp', name: 'GPP cpassword', story: 'Group Policy Preferences once stored passwords AES-encrypted with a key Microsoft published. Every domain user can read SYSVOL and decrypt them.', check: 'CW-AD-060 (redacted, never decrypted)', attack: 'T1552.006', fix: 'Delete the settings, rotate the passwords, use LAPS.' },
      { id: 'deleg', name: 'Unconstrained delegation + coercion', story: 'A host trusted for unconstrained delegation keeps forwardable TGTs. Coerce the DC to authenticate to it (Print Spooler) and you hold a DC ticket.', check: 'CW-AD-030 · CW-AD-054', attack: 'T1558 · T1187', fix: 'Remove the flag, disable Spooler on DCs, mark admins "sensitive, cannot be delegated".' },
      { id: 'golden', name: 'Golden ticket', story: 'A krbtgt hash that is never rotated lets an attacker forge tickets for any user, for as long as the hash lives.', check: 'CW-AD-040 (krbtgt age)', attack: 'T1558.001', fix: 'Rotate krbtgt twice, at least every 180 days.' },
    ],
  },
  mitre: { hover: 'Hover a technique to see the checks behind it', none: 'no checks', legend: 'chip = technique ID · colour = worst severity once you run an audit', stat: 'techniques across' },
  usage: {
    tabs: [{ id: 'quick', label: 'Quick start' }, { id: 'gui', label: 'GUI tour' }, { id: 'cli', label: 'CLI playground' }, { id: 'flags', label: 'Flags & options' }, { id: 'data', label: 'Settings & data' }],
    quick: { title: 'From download to first report in four steps', steps: ['Download CREDWATCH.exe (GUI) or CREDWATCH-cli.exe from the latest release and check its SHA256.', 'Run as Administrator for complete results (Security log, policy export, Defender exclusions). Without elevation it still runs and tells you what it could not verify.', 'GUI: press “Run full audit”. CLI: CREDWATCH-cli.exe --cli --out report.html.', 'Open the report, start with CRITICAL and HIGH, apply the recommendations and run again with --compare to prove the fix.'] },
    gui: {
      title: 'A guided tour of the interface (demo data)', zoom: 'click to enlarge',
      screens: [
        { img: '00-dashboard', name: 'Dashboard', text: 'Score gauge, open findings, critical risks, last analysis, risk distribution, per-module status with one-click run, and the top findings.' },
        { img: '01-system-information', name: 'System Information', text: 'OS, role, hardware, user & SID, UAC, firewall per profile, Defender, network interfaces and token privileges.' },
        { img: '02-credential-audit', name: 'Credential Audit', text: 'Secrets in files plus the Windows credential protections, with a searchable, filterable findings table and a detail pane.' },
        { img: '03-authentication-analysis', name: 'Authentication Analysis', text: 'Pick a time range. Logons by hour, top failing users and IPs, and the brute-force / Kerberoasting findings.' },
        { img: '04-password-policy', name: 'Password Policy', text: 'Current → recommended for every setting, green or red.' },
        { img: '05-credential-exposure', name: 'Credential Exposure', text: 'Run the canary simulation, see where the fake secrets land and whether the scanner caught every one.' },
        { img: '06-security-configuration', name: 'Security Configuration', text: 'A module score and severity bar for the whole baseline: Defender, firewall, SMB, RDP, services, accounts…' },
        { img: '07-active-directory', name: 'Active Directory', text: 'Domain, enabled users, computers and DCs at a glance, then every AD finding with its evidence.' },
        { img: '08-reports', name: 'Reports', text: 'Export HTML, JSON, CSV or Markdown. Load a baseline to see what is new, resolved or worse. See the ATT&CK techniques you expose.' },
        { img: '09-settings', name: 'Settings', text: 'Scan folders, limits, brute-force threshold, canary lab, privacy notes and “Restart as Administrator”.' },
      ],
    },
    cli: { title: 'Try the command line', run: 'run', replay: 'replay', examples: [
      { cmd: 'CREDWATCH-cli.exe --version', note: 'Version', out: ['CREDWATCH 1.1.0'] },
      { cmd: 'CREDWATCH-cli.exe --cli --out report.html', note: 'Full audit + HTML report', out: ['[ 12%] system_info: done', '[ 25%] credential_audit: done', '[ 37%] windows_security: done', '[ 50%] authentication_audit: done', '[ 62%] password_policy: done', '[ 75%] credential_exposure: done', '[ 87%] security_config: done', '[100%] active_directory: done', 'system_info              1 results   0 issues   2.5s', 'credential_audit         1 results   0 issues   0.1s', 'windows_security        12 results   5 issues   0.3s', 'authentication_audit     3 results   2 issues   4.8s', 'password_policy          9 results   2 issues   0.1s', 'credential_exposure     10 results   0 issues   0.3s', 'security_config         25 results   4 issues   3.8s', 'active_directory        36 results  10 issues  11.6s', 'Score: 35/100 (Poor)', 'ATT&CK: 17 technique(s) exposed across 6 tactic(s)', 'Report: report.html'] },
      { cmd: 'CREDWATCH-cli.exe --cli --modules active_directory,password_policy', note: 'Only the modules you choose', out: ['active_directory        36 results  10 issues  11.6s', 'password_policy          9 results   2 issues   0.1s', 'Score: 49/100 (Fair)', 'ATT&CK: 9 technique(s) exposed across 4 tactic(s)'] },
      { cmd: 'CREDWATCH-cli.exe --cli --paths "C:\\Projects;D:\\Share" --out secrets.md', note: 'Hunt for secrets in chosen folders, Markdown output', out: ['credential_audit         3 results   2 issues   6.3s', 'Score: 76/100 (Good)', 'Report: secrets.md'] },
      { cmd: 'CREDWATCH-cli.exe --cli --out retest.html --compare baseline.json', note: 'Prove the fix: diff against an earlier JSON report', out: ['Score: 35 -> 62 (+27)', 'New findings: 0 | Resolved: 7 | Worse: 0 | Improved: 1 | Unchanged: 12', '  - [HIGH] AS-REP roastable accounts  (resolved)', '  - [HIGH] Print Spooler is not running on the domain controller  (resolved)', 'Report: retest.html'] },
      { cmd: 'CREDWATCH-cli.exe --cli --demo --out demo.html', note: 'Fictitious data for training and slides — audits nothing', out: ['active_directory        41 results  17 issues  11.8s', 'Score: 28/100 (Poor)  [DEMO DATA - fictitious]', 'Report: demo.html'] },
      { cmd: 'CREDWATCH.exe --demo', note: 'Open the GUI on the fictitious ACME dataset', out: ['(opens the GUI with a blue DEMO MODE banner — nothing on this machine is audited)'] },
    ] },
    flags: {
      title: 'Every flag', head: ['Flag', 'What it does'], exit: 'Exit codes', modulesTitle: 'Module keys for --modules',
      rows: [['--cli', 'Run headless and print one line per module plus the score.'], ['--modules a,b', 'Comma-separated module keys (below). Default: all eight.'], ['--out FILE', 'Write a report; the format follows the extension: .html, .json, .csv or .md.'], ['--paths "A;B"', 'Folders for the credential audit (replaces the default roots).'], ['--hours N', 'Authentication log range in hours (default 168).'], ['--compare BASE.json', 'Diff against an earlier JSON report: score delta, new, resolved, worse. Also adds “Changes since baseline” to HTML / Markdown / JSON.'], ['--demo', 'Use the fictitious ACME session (GUI or CLI). Audits nothing.'], ['--smoke N', 'GUI self-test: open the window for N seconds, exit 0.'], ['--smoke-audit', 'GUI self-test: run a full audit, exit 0 only if every module ran.'], ['--version', 'Print the version and exit.']],
      exitRows: [['0', 'Success'], ['1', 'Audit failed, report could not be written, or baseline unreadable (message on stderr)'], ['2', 'Usage error, or the console edition started without --cli']],
    },
    data: { title: 'Where things live', head: ['Data', 'Normal mode', 'Portable mode'], settingsTitle: 'Settings (GUI)', copy: 'copy', copied: 'copied',
      rows: [['Settings', '%APPDATA%\\CREDWATCH\\settings.json', 'data\\settings.json'], ['Logs (JSON lines, scrubbed)', '%LOCALAPPDATA%\\CREDWATCH\\logs\\credwatch.log', 'data\\logs\\'], ['Canary lab', '%LOCALAPPDATA%\\CREDWATCH\\lab', 'data\\lab\\'], ['Reports', 'where you choose', 'where you choose']],
      settings: [['Scan folders', 'Extra or replacement folders for the credential audit (empty = profile, Public, Temp, inetpub).'], ['Max files per scan', 'Safety cap (default 30,000; a 90 s time budget also applies).'], ['Default time range', 'Hours of log analysed by the dashboard run.'], ['Brute-force threshold', 'Failures per 10 minutes that trigger a finding (default 10).'], ['Canary lab folder', 'Where the simulator plants its fictitious files.'], ['Restart as Administrator', 'Visible only when you are not elevated — asks Windows (UAC) for an elevated copy.']] },
  },
  explorer: { search: 'Search checks, IDs, ATT&CK…', all: 'all', results: 'checks', none: 'Nothing matches. Try a technique ID such as T1558 or a word like “password”.', module: 'module' },
  arch: { steps: [
    { t: 'Collectors', d: 'Registry, wevtutil, secedit, PowerShell→JSON, ADSI/LDAP, ctypes. Process runner: no shell, no window, timeouts, never raises.' },
    { t: 'Redaction', d: 'redact() at discovery; scrub_obj() on every string before it leaves the process.' },
    { t: 'Findings', d: 'Typed Finding objects: id, severity, status, redacted evidence, impact, recommendation, reference.' },
    { t: 'Engine', d: 'Failure-isolated modules, progress, cancellation, one worker thread — the UI never blocks.' },
    { t: 'Score + ATT&CK', d: 'Capped penalty formula; technique exposure by tactic; baseline diff.' },
    { t: 'Reports & GUI', d: 'HTML (no JS, strict CSP), JSON, CSV, Markdown, PySide6 dashboard.' },
  ] },
  proof: { show: 'show the proof', hide: 'hide', items: [
    { title: 'Read-only', claim: 'Auditing never changes the system.', proof: ['A full audit ran only whoami, secedit /export, wevtutil qe and read-only PowerShell — 15 scripts inspected, 0 state-changing verbs.', 'Registry hash and Security-log oldest record unchanged.', 'On the domain controller the directory USN stayed 500361 → 500361: not a single AD object was written.', 'The AD collector script is checked for write verbs by a test.'] },
    { title: 'Offline', claim: 'Nothing leaves your network.', proof: ['A static gate fails the build if any network library is imported.', '0 TCP/UDP sockets opened by either executable across 365 samples in two full audits.', 'The AD module talks only to your own domain controllers (LDAP / SMB), never to the internet.', 'No telemetry, no update check, no analytics.'] },
    { title: 'No secrets at rest', claim: 'Values are redacted the moment they are found.', proof: ['3,000 fuzzed secrets: none leaked through redact() or the scrubber.', '12 seeded fake secrets never appeared in any JSON, CSV, HTML or log output.', 'A GPP cpassword is redacted on sight and never decrypted.', 'A regression test makes sure CREDWATCH\'s own reports do not trip its scanner.'] },
    { title: 'No hidden persistence', claim: 'It leaves nothing behind.', proof: ['Run keys, scheduled tasks, services, startup items, WMI subscriptions and firewall rules were identical before and after.', 'No registry key is ever created.', 'Portable mode keeps everything in one data\\ folder beside the EXE.'] },
    { title: 'Cross-validated', claim: 'Its Active Directory facts match Microsoft\'s.', proof: ['On a Windows Server 2019 DC, every AD fact was compared with the official ActiveDirectory module: policy, AS-REP and Kerberoastable counts, Domain Admins, MachineAccountQuota, krbtgt age, enabled users, Spooler, LDAP signing, GPP.', 'Domain of 101,631 accounts audited in about 12 seconds.'] },
    { title: 'Tested', claim: 'Built like a product.', proof: ['165 tests, 95 % coverage, run inside the build.', 'Real-machine harnesses on Windows 11 and Windows Server 2019.', 'Honest limits are documented — see the FAQ and the traceability matrix.'] },
  ] },
  roadmap: { cols: [
    { title: 'Shipped', tag: 'v1.0 – v1.1', items: ['Eight read-only audit modules', 'Dark GUI with dashboard, 10 sections', 'HTML / JSON / CSV / Markdown reports', 'Active Directory module (44 checks) with DC hardening', 'Kerberoasting, AS-REP and NTLM spray detection from DC logs', 'MITRE ATT&CK exposure map', 'Baseline compare (--compare) for retests', 'Demo mode, portable build, console edition'] },
    { title: 'Next operations', tag: 'v1.2', items: ['AD CS template audit (ESC1–ESC8)', 'ACL review: DCSync rights, AdminSDHolder, GPO permissions', 'SARIF export for CI pipelines', 'Code-signed executables', 'Validation on Windows 10 and non-Spanish/English locales', 'Remediation script generator (dry-run PowerShell)'] },
    { title: 'Wishlist', tag: 'ideas', items: ['Agentless multi-host mode over WinRM', 'Plugin API for custom checks', 'Sigma rules exported from the detections', 'BloodHound-compatible export', 'WDAC / AppLocker / ASR / BitLocker checks', 'Entra ID / hybrid identity checks', 'Scheduled baselines with drift alerts', 'More UI languages'] },
  ] },
  download: { title: 'Latest release', get: 'Download from GitHub', verify: 'Verify the download', hashes: 'SHA256', release: 'Release notes',
    steps: ['Get CREDWATCH.exe, CREDWATCH-cli.exe or the portable zip from the Releases page.', 'In PowerShell: Get-FileHash .\\CREDWATCH.exe -Algorithm SHA256 — compare with SHA256SUMS.txt.', 'Right-click → Run as administrator for complete results.', 'Windows SmartScreen may say “unknown publisher”: the executables are not code-signed yet. Only continue if the hash matches.'],
    note: 'Windows 10/11 x64 and Windows Server 2019+. No Python, no installer.', portable: 'Portable zip: everything stays in data\\ next to the EXE.', source: 'Source code on GitHub' },
  faq: [
    { q: 'Is it safe to run on a production machine?', a: 'It is read-only by design and by test: no registry writes, no LSASS access, no changes to Windows or Active Directory. The only files it writes are its log, its settings, the reports you export and — only if you run the simulation — a lab folder of fictitious canaries. Still, run any tool on production only with authorization and a change window.' },
    { q: 'Does it steal or dump passwords?', a: 'No. It never reads LSASS, never decrypts vaults, never extracts hashes or tickets. Credential Manager is read as metadata only, and a GPP cpassword is detected but never decrypted. Secret values found in files are redacted in memory.' },
    { q: 'Does it need administrator rights?', a: 'It runs without, but Security-log analysis, the full password-policy export and Defender exclusions need elevation. Anything it cannot check is reported as “not verified” and does not count against the score — so a standard-user run usually scores higher than the elevated one.' },
    { q: 'Does it phone home?', a: 'No. There is no network code in the app. On a domain-joined host the Active Directory module queries your own domain controller over LDAP and reads SYSVOL over SMB — nothing else.' },
    { q: 'Where does it work?', a: 'Validated for real on Windows 11 Pro (26H2) and on a Windows Server 2019 domain controller. Windows 10, other builds and other languages are covered by injected-configuration tests, not by real runs yet.' },
    { q: 'Why was my antivirus or SmartScreen unhappy?', a: 'The executables are built with PyInstaller and are not code-signed yet, so SmartScreen shows “unknown publisher” and some products flag the packaging heuristically. Verify the SHA256 and allow-list it in your lab. Windows Defender raised nothing in testing.' },
    { q: 'How reliable are the secret findings?', a: 'The scanner is pattern based. It misses secrets that are not key=value shaped and can flag prose; it ignores placeholders, variables and templates. Treat each finding as a lead and read the redacted evidence line.' },
    { q: 'Can I use it in a pentest or red-team engagement?', a: 'Yes — that is what it is for: quick-win discovery, AD hygiene review, ATT&CK-scoped reporting, Markdown output for your report and --compare for the retest. Only on systems you are authorized to assess.' },
  ],
  footer: { legal: 'CREDWATCH is MIT-licensed and intended for authorized security assessments, laboratories and training.', made: 'Built with care for people who audit Windows for a living.', top: 'back to top' },
}

const es: Dict = {
  nav: { items: [{ id: 'score', label: 'Laboratorio' }, { id: 'modules', label: 'Módulos' }, { id: 'redaction', label: 'Censura' }, { id: 'ad', label: 'Mapa AD' }, { id: 'mitre', label: 'ATT&CK' }, { id: 'usage', label: 'Uso' }, { id: 'explorer', label: 'Checks' }, { id: 'proof', label: 'Pruebas' }, { id: 'roadmap', label: 'Roadmap' }], download: 'Descargar', github: 'GitHub' },
  boot: ['CREDWATCH//1.1.0 — caja de evidencias', 'montando sistema de ficheros de solo lectura ... ok', 'cargando 111 definiciones de checks ........... ok', 'abriendo sockets de red ....................... 0 (no hacen falta)', 'motor de censura armado ....................... ok', 'ACCESO CONCEDIDO'],
  hero: {
    eyebrow: 'AUDITOR DE CREDENCIALES WINDOWS Y ACTIVE DIRECTORY', title1: 'Encuentra los secretos', title2: 'antes que otro.',
    sub: 'CREDWATCH audita un equipo Windows o un dominio entero en busca de credenciales expuestas y de configuraciones que facilitan su robo — solo lectura, sin conexión, y con cada secreto censurado en el instante en que aparece.',
    cta1: 'Conseguir CREDWATCH', cta2: 'Ver cómo funciona', scanned: 'líneas analizadas', neutralized: 'secretos neutralizados',
    strip: ['SOLO LECTURA', 'SIN CONEXIÓN', 'SIN TELEMETRÍA', 'CENSURADO POR DISEÑO', 'MAPEADO A MITRE ATT&CK', 'CONSCIENTE DE AD'],
  },
  stats: { items: [{ n: 8, suffix: '', label: 'módulos de auditoría' }, { n: 111, suffix: '', label: 'definiciones de checks' }, { n: 37, suffix: '', label: 'técnicas ATT&CK mapeadas' }, { n: 0, suffix: ' B', label: 'enviados por internet' }], stamps: ['SOLO LECTURA', 'SIN CONEXIÓN', 'SIN TELEMETRÍA'] },
  section: {
    score: { file: 'EXPEDIENTE 01', title: 'El laboratorio de puntuación', lead: 'Un solo número es fácil de ignorar, así que CREDWATCH enseña sus cuentas. Activa y desactiva fallos de configuración y mira cómo la fórmula real — el mismo código que la herramienta — recalcula la nota.' },
    modules: { file: 'EXPEDIENTE 02', title: 'Ocho módulos, una caja de evidencias', lead: 'Cada módulo es un recolector independiente y aislado ante fallos. Elige una tarjeta para ver qué lee, qué señala y con qué API de Windows habla.' },
    redaction: { file: 'EXPEDIENTE 03', title: 'Censurado por diseño', lead: 'Un escáner que guarda los secretos que encuentra es solo otra fuga. CREDWATCH sustituye cada valor por un tramo de longitud en cuanto coincide — ni prefijo, ni hash, nada.' },
    anatomy: { file: 'EXPEDIENTE 04', title: 'Anatomía de un hallazgo', lead: 'Todo resultado tiene las mismas siete capas, de modo que los informes se leen igual tanto si el problema es un firewall como una cuenta de servicio kerberoasteable.' },
    ad: { file: 'EXPEDIENTE 05', title: 'El mapa de ataque de Active Directory', lead: 'Novedad de la 1.1: una revisión LDAP de solo lectura que mira tu dominio como lo haría un atacante. Pulsa un camino para ver qué check lo detecta.' },
    mitre: { file: 'EXPEDIENTE 06', title: 'ATT&CK, mapeado', lead: 'Cada check lleva su técnica MITRE ATT&CK. Tras una auditoría, el informe muestra qué tácticas exponen tus hallazgos abiertos: útil para acotar el alcance y para el debrief de purple team.' },
    usage: { file: 'EXPEDIENTE 07', title: 'Cómo se usa', lead: 'GUI para explorar, CLI para scripts y pipelines. Mismo motor, mismos hallazgos, mismos informes.' },
    explorer: { file: 'EXPEDIENTE 08', title: 'Todos los checks, con buscador', lead: 'El catálogo completo, generado directamente desde el código fuente: no puede desviarse de lo que la herramienta hace de verdad.' },
    arch: { file: 'EXPEDIENTE 09', title: 'Bajo el capó', lead: 'Los recolectores devuelven datos, nunca texto. La censura ocurre en el borde. Todo lo demás — nota, GUI, informes — consume los mismos hallazgos tipados.' },
    proof: { file: 'EXPEDIENTE 10', title: 'Promesas, verificadas', lead: 'Prometer es barato. Cada una de estas se comprobó en un Windows 11 real y en un controlador de dominio Windows Server 2019, y ahora las protegen tests.' },
    roadmap: { file: 'EXPEDIENTE 11', title: 'Diario de misión y próximas operaciones', lead: 'Qué está hecho, qué viene y qué está en la lista de deseos. Ideas y pull requests, bienvenidos.' },
    download: { file: 'EXPEDIENTE 12', title: 'Llévatelo', lead: 'Sin instalador, sin Python y sin administrador para empezar. Comprueba el hash y ejecútalo.' },
    faq: { file: 'EXPEDIENTE 13', title: 'Preguntas, respondidas', lead: 'Lo que la gente pregunta antes de ejecutar una herramienta de seguridad en un equipo de producción.' },
  },
  score: {
    formula: 'nota = max(0, 100 − Σ min(tope, peso × fallos))', fix: 'Arreglarlo todo', reset: 'Romperlo otra vez', presets: ['Equipo endurecido', 'Laboratorio típico', 'Dominio desastre'], open: 'hallazgos abiertos', passed: 'ajustes corregidos', grade: 'calificación',
    caps: 'penalización por severidad (con tope)', capHit: 'tope alcanzado',
    toggles: [
      { id: 'fw', label: 'Firewall desactivado en todos los perfiles', sev: 'HIGH', n: 3, id2: 'CW-SEC-010..012' },
      { id: 'smb1', label: 'SMBv1 activado', sev: 'HIGH', n: 1, id2: 'CW-SEC-040' },
      { id: 'rt', label: 'Protección en tiempo real de Defender apagada', sev: 'HIGH', n: 1, id2: 'CW-SEC-001' },
      { id: 'wd', label: 'WDigest guarda contraseñas en claro', sev: 'CRITICAL', n: 1, id2: 'CW-WSEC-011' },
      { id: 'auto', label: 'Autologon con contraseña almacenada', sev: 'CRITICAL', n: 1, id2: 'CW-WSEC-022' },
      { id: 'files', label: 'Secretos en claro en 4 scripts / configs', sev: 'HIGH', n: 4, id2: 'CW-CRED-NNN' },
      { id: 'ppl', label: 'LSASS sin proteger (RunAsPPL)', sev: 'HIGH', n: 1, id2: 'CW-WSEC-010' },
      { id: 'len', label: 'Longitud mínima de contraseña < 8', sev: 'HIGH', n: 1, id2: 'CW-PWD-001' },
      { id: 'lock', label: 'Sin bloqueo de cuenta', sev: 'HIGH', n: 1, id2: 'CW-PWD-006' },
      { id: 'rdp', label: 'RDP expuesto', sev: 'MEDIUM', n: 1, id2: 'CW-SEC-030' },
      { id: 'llmnr', label: 'LLMNR activado', sev: 'MEDIUM', n: 1, id2: 'CW-SEC-042' },
      { id: 'cg', label: 'Credential Guard no está en ejecución', sev: 'MEDIUM', n: 1, id2: 'CW-WSEC-012' },
      { id: 'ntlm', label: 'Nivel NTLM / LM débil', sev: 'MEDIUM', n: 1, id2: 'CW-WSEC-013' },
      { id: 'sbl', label: 'Sin script-block logging de PowerShell', sev: 'LOW', n: 1, id2: 'CW-SEC-050' },
      { id: 'cache', label: '10 inicios de sesión de dominio en caché', sev: 'LOW', n: 1, id2: 'CW-WSEC-021' },
      { id: 'asrep', label: '5 cuentas AS-REP roasteables', sev: 'HIGH', n: 5, id2: 'CW-AD-021' },
      { id: 'kerb', label: '3 cuentas de servicio kerberoasteables', sev: 'MEDIUM', n: 3, id2: 'CW-AD-020' },
      { id: 'gpp', label: 'cpassword de GPP en SYSVOL', sev: 'CRITICAL', n: 1, id2: 'CW-AD-060' },
      { id: 'spool', label: 'Print Spooler activo en el DC', sev: 'HIGH', n: 1, id2: 'CW-AD-054' },
      { id: 'maq', label: 'MachineAccountQuota = 10', sev: 'MEDIUM', n: 1, id2: 'CW-AD-041' },
    ],
  },
  modules: {
    flip: 'girar', reads: 'LEE', finds: 'SEÑALA',
    items: [
      { key: MODULE_NAMES[0], name: 'Información del sistema', tag: 'conoce tu objetivo', what: 'Inventario del equipo: rol (estación / servidor / controlador de dominio), build de Windows, usuario y SID, privilegios del token, UAC, CPU/RAM, interfaces, firewall y Defender.', reads: ['Registro (producto, build, UBR)', 'whoami /user, /priv', 'Get-NetIPConfiguration, Get-MpComputerStatus', 'NetGetJoinInformation'], finds: ['Solo contexto: alimenta la cabecera del informe y los checks según el rol'] },
      { key: MODULE_NAMES[1], name: 'Auditoría de credenciales', tag: 'secretos en ficheros', what: 'Recorre tu perfil, Public, Temp y C:\\inetpub buscando .env, JSON, XML, INI, PowerShell, batch y configs con password=, token=, api_key=, secret=, credentials=, authorization= y claves privadas.', reads: ['Ficheros de texto ≤ 1 MB, profundidad ≤ 8', 'Sin junctions ni perfiles de otros usuarios', 'UTF-8 y UTF-16'], finds: ['Un hallazgo por fichero: ruta, línea, tipo, marcador censurado, riesgo', 'El riesgo sube con el número de secretos y las ubicaciones compartidas'] },
      { key: MODULE_NAMES[2], name: 'Seguridad de credenciales Windows', tag: 'lo difícil que es robarlas', what: 'Lee las protecciones que deciden si robar credenciales es fácil: protección de LSA, WDigest, Credential Guard, nivel NTLM/LM, cifrados Kerberos, inicios en caché, autologon, Windows Hello e inventario del Administrador de credenciales.', reads: ['Claves Lsa, WDigest, MSV1_0, Winlogon, Kerberos', 'Win32_DeviceGuard (CIM)', 'CredEnumerate: solo metadatos, el secreto nunca se toca'], finds: ['WDigest / autologon = CRÍTICO', 'RunAsPPL apagado, Credential Guard apagado, nivel LM débil'] },
      { key: MODULE_NAMES[3], name: 'Análisis de autenticación', tag: 'quién está adivinando', what: 'Lee el log de seguridad (4624/4625/4648/4672/4740 y, en un DC, 4768/4769/4771/4776) y busca fuerza bruta, spraying, Kerberoasting, exposición AS-REP, bloqueos y accesos fuera de horario o desde IP públicas. Tú eliges el rango temporal.', reads: ['wevtutil qe Security (XPath + ventana temporal)', 'Cuentas del sistema por SID, no por nombre localizado'], finds: ['≥10 fallos / 10 min por origen o cuenta', 'Ráfagas de tickets RC4 sobre ≥5 servicios = Kerberoasting', 'Éxito tras una ráfaga = CRÍTICO'] },
      { key: MODULE_NAMES[4], name: 'Política de contraseñas', tag: 'las reglas', what: 'Compara longitud, complejidad, caducidad, historial, bloqueo y cifrado reversible con CIS / NIST 800-63B — en local con secedit y, para el dominio, a través de Active Directory — más indicadores por cuenta.', reads: ['secedit /export (temporal UTF-16, borrado)', 'NetUserModalsGet cuando no hay elevación'], finds: ['Sin bloqueo, longitud mínima corta, cifrado reversible', 'Cuentas sin contraseña obligatoria'] },
      { key: MODULE_NAMES[5], name: 'Exposición de credenciales', tag: 'canarios', what: 'Un simulador: planta credenciales canario ficticias en una carpeta de laboratorio, las localiza, demuestra que el escáner detecta todas y muestra el impacto real de cada tipo de fuga. Nunca toca un secreto real.', reads: ['Solo su propia carpeta de laboratorio', 'ACL del laboratorio (Everyone, Users, Authenticated, Interactive)'], finds: ['Cobertura de detección 8/8', 'Las exposiciones simuladas son INFO: nunca bajan la nota'] },
      { key: MODULE_NAMES[6], name: 'Configuración de seguridad', tag: 'la línea base', what: 'Defender, firewall, UAC, RDP + NLA, SMB1 y firma, LLMNR, logging de PowerShell / v2, servicios de riesgo, cuentas locales y administradores, carpetas del PATH escribibles y rutas de servicio sin comillas.', reads: ['Registro, Get-Mp*, Get-Smb*, Get-Service, Get-Acl, Win32_Service'], finds: ['24 checks con severidades exactas', 'En un DC se omiten los checks de cuentas locales (sin esperas de 40 s)'] },
      { key: MODULE_NAMES[7], name: 'Active Directory', tag: 'novedad 1.1', what: 'Una revisión LDAP de solo lectura mediante ADSI: sin RSAT, sin módulo, sin escrituras. Cuentas kerberoasteables y AS-REP, delegación, grupos privilegiados, antigüedad de krbtgt, LAPS, MachineAccountQuota, cpassword de GPP y credenciales en SYSVOL, más el endurecimiento del DC.', reads: ['LDAP con System.DirectoryServices', 'SYSVOL (cpassword censurado, jamás descifrado)', 'Registro en un DC: firma LDAP, channel binding, Zerologon'], finds: ['44 checks de AD', 'Validado contra el propio módulo ActiveDirectory de Microsoft'] },
    ],
  },
  redaction: {
    hint: 'Mueve tu lámpara UV sobre el documento', touch: 'Toca y arrastra: la lámpara sigue tu dedo',
    legend: 'Las barras negras son lo que CREDWATCH guarda. La lámpara muestra lo que contenía el fichero.',
    lines: [
      'FICHERO C:\\Users\\svc-audit\\Documents\\deploy\\prod.env',
      'LÍNEA 3  db_password = [[Tr0ub4dor&3x]]   ->  se guarda como  [REDACTED:medium]',
      'LÍNEA 4  api_key     = [[AKIAFAKEEXAMPLE12345]]   ->  se guarda como  [REDACTED:long]',
      'REGLA   redact() conserva solo el tramo de longitud: short < 8 · medium < 20 · long ≥ 20.',
      'REGLA   sin prefijo, sin sufijo, sin hash. [[Nada del valor sobrevive.]]',
      'LOG     un segundo depurador cubre logs y todas las exportaciones, JSON, CSV, HTML y Markdown.',
      'AD      un cpassword de GPP en SYSVOL se censura al verlo — [[y nunca se descifra.]]',
    ],
  },
  anatomy: { layers: [
    { k: 'ID', v: 'CW-AD-021', note: 'Identificador estable (CW-<ÁREA>-<NNN>): sirve para seguir hallazgos entre ejecuciones.' },
    { k: 'Título', v: 'Cuentas AS-REP roasteables', note: 'Una línea legible, igual en la GUI, HTML, JSON, CSV y Markdown.' },
    { k: 'Severidad', v: 'HIGH', note: 'CRITICAL · HIGH · MEDIUM · LOW · INFO — determina la nota.' },
    { k: 'Evidencia', v: 'u0097  [edad pwd 29d]  u0194 …', note: 'Datos censurados y no sensibles. Nombres de cuenta sí, valores secretos jamás.' },
    { k: 'Impacto', v: 'Cracking offline sin credencial previa', note: 'Por qué le importa a un pentester — o a un atacante.' },
    { k: 'Recomendación', v: 'Quitar «No requerir preautenticación Kerberos»', note: 'Una solución concreta, a menudo con el comando exacto.' },
    { k: 'Referencia', v: 'MITRE ATT&CK T1558.004', note: 'Técnica o CVE: alimenta el mapa de exposición ATT&CK.' },
  ] },
  ad: {
    pick: 'Elige un camino de ataque', attacker: 'atacante', detects: 'Check de CREDWATCH', attack: 'ATT&CK', fix: 'Solución',
    nodes: { atk: 'Cualquier usuario del dominio', dc: 'Controlador de dominio', da: 'Admins. del dominio', svc: 'svc_sql (SPN)', u: 'legacy_app', app: 'APP01$', sysvol: 'SYSVOL / GPP', krb: 'krbtgt', spool: 'Print Spooler' },
    paths: [
      { id: 'kerb', name: 'Kerberoasting', story: 'Cualquier usuario autenticado pide un ticket de servicio de una cuenta con SPN, se lo lleva y descifra la contraseña offline. Si la cuenta es privilegiada, cae el dominio.', check: 'CW-AD-020 · CW-AUTH-NNN (ráfagas de tickets RC4)', attack: 'T1558.003', fix: 'gMSA, contraseñas de 25+ caracteres, solo AES, quitar SPN innecesarios.' },
      { id: 'asrep', name: 'AS-REP roasting', story: 'Las cuentas sin preautenticación Kerberos entregan a cualquiera material cifrado para crackear offline: no hace falta ninguna credencial para empezar.', check: 'CW-AD-021 · CW-AUTH-NNN (TGT sin preautenticación)', attack: 'T1558.004', fix: 'Quitar el indicador de preautenticación en todas las cuentas.' },
      { id: 'gpp', name: 'cpassword de GPP', story: 'Las preferencias de directiva de grupo guardaban contraseñas cifradas con AES con una clave que Microsoft publicó. Cualquier usuario del dominio lee SYSVOL y las descifra.', check: 'CW-AD-060 (censurado, jamás descifrado)', attack: 'T1552.006', fix: 'Borrar los ajustes, rotar las contraseñas, usar LAPS.' },
      { id: 'deleg', name: 'Delegación sin restricciones + coerción', story: 'Un equipo con delegación sin restricciones guarda TGT reenviables. Fuerza al DC a autenticarse contra él (Print Spooler) y tendrás un ticket de DC.', check: 'CW-AD-030 · CW-AD-054', attack: 'T1558 · T1187', fix: 'Quitar el indicador, deshabilitar Spooler en DC, marcar admins como «sensibles, no delegables».' },
      { id: 'golden', name: 'Golden ticket', story: 'Un hash de krbtgt que nunca se rota permite falsificar tickets de cualquier usuario mientras el hash siga vivo.', check: 'CW-AD-040 (antigüedad de krbtgt)', attack: 'T1558.001', fix: 'Rotar krbtgt dos veces, al menos cada 180 días.' },
    ],
  },
  mitre: { hover: 'Pasa el cursor por una técnica para ver los checks que la cubren', none: 'sin checks', legend: 'chip = ID de técnica · color = peor severidad cuando ejecutes una auditoría', stat: 'técnicas en' },
  usage: {
    tabs: [{ id: 'quick', label: 'Inicio rápido' }, { id: 'gui', label: 'Tour de la GUI' }, { id: 'cli', label: 'CLI interactiva' }, { id: 'flags', label: 'Flags y opciones' }, { id: 'data', label: 'Ajustes y datos' }],
    quick: { title: 'De la descarga al primer informe en cuatro pasos', steps: ['Descarga CREDWATCH.exe (GUI) o CREDWATCH-cli.exe de la última release y comprueba su SHA256.', 'Ejecuta como Administrador para resultados completos (log de seguridad, exportación de política, exclusiones de Defender). Sin elevación funciona igual y te dice lo que no pudo verificar.', 'GUI: pulsa «Run full audit». CLI: CREDWATCH-cli.exe --cli --out informe.html.', 'Abre el informe, empieza por CRITICAL y HIGH, aplica las recomendaciones y vuelve a ejecutar con --compare para demostrar la corrección.'] },
    gui: {
      title: 'Visita guiada por la interfaz (datos de demo)', zoom: 'pulsa para ampliar',
      screens: [
        { img: '00-dashboard', name: 'Dashboard', text: 'Gauge de nota, hallazgos abiertos, riesgos críticos, último análisis, distribución de riesgo, estado por módulo con ejecución en un clic y los hallazgos principales.' },
        { img: '01-system-information', name: 'System Information', text: 'SO, rol, hardware, usuario y SID, UAC, firewall por perfil, Defender, interfaces de red y privilegios del token.' },
        { img: '02-credential-audit', name: 'Credential Audit', text: 'Secretos en ficheros más las protecciones de credenciales de Windows, con tabla filtrable y buscable y panel de detalle.' },
        { img: '03-authentication-analysis', name: 'Authentication Analysis', text: 'Elige un rango temporal. Inicios por hora, usuarios e IP con más fallos y los hallazgos de fuerza bruta / Kerberoasting.' },
        { img: '04-password-policy', name: 'Password Policy', text: 'Actual → recomendado para cada ajuste, en verde o en rojo.' },
        { img: '05-credential-exposure', name: 'Credential Exposure', text: 'Ejecuta la simulación de canarios, mira dónde caen los secretos falsos y si el escáner los cazó todos.' },
        { img: '06-security-configuration', name: 'Security Configuration', text: 'Nota de módulo y barra de severidad de toda la línea base: Defender, firewall, SMB, RDP, servicios, cuentas…' },
        { img: '07-active-directory', name: 'Active Directory', text: 'Dominio, usuarios habilitados, equipos y DC de un vistazo, y luego cada hallazgo de AD con su evidencia.' },
        { img: '08-reports', name: 'Reports', text: 'Exporta HTML, JSON, CSV o Markdown. Carga una línea base para ver qué es nuevo, resuelto o peor. Consulta las técnicas ATT&CK expuestas.' },
        { img: '09-settings', name: 'Settings', text: 'Carpetas a escanear, límites, umbral de fuerza bruta, laboratorio de canarios, notas de privacidad y «Restart as Administrator».' },
      ],
    },
    cli: { title: 'Prueba la línea de comandos', run: 'ejecutar', replay: 'repetir', examples: [
      { cmd: 'CREDWATCH-cli.exe --version', note: 'Versión', out: ['CREDWATCH 1.1.0'] },
      { cmd: 'CREDWATCH-cli.exe --cli --out informe.html', note: 'Auditoría completa + informe HTML', out: ['[ 12%] system_info: done', '[ 25%] credential_audit: done', '[ 37%] windows_security: done', '[ 50%] authentication_audit: done', '[ 62%] password_policy: done', '[ 75%] credential_exposure: done', '[ 87%] security_config: done', '[100%] active_directory: done', 'system_info              1 results   0 issues   2.5s', 'credential_audit         1 results   0 issues   0.1s', 'windows_security        12 results   5 issues   0.3s', 'authentication_audit     3 results   2 issues   4.8s', 'password_policy          9 results   2 issues   0.1s', 'credential_exposure     10 results   0 issues   0.3s', 'security_config         25 results   4 issues   3.8s', 'active_directory        36 results  10 issues  11.6s', 'Score: 35/100 (Poor)', 'ATT&CK: 17 technique(s) exposed across 6 tactic(s)', 'Report: informe.html'] },
      { cmd: 'CREDWATCH-cli.exe --cli --modules active_directory,password_policy', note: 'Solo los módulos que elijas', out: ['active_directory        36 results  10 issues  11.6s', 'password_policy          9 results   2 issues   0.1s', 'Score: 49/100 (Fair)', 'ATT&CK: 9 technique(s) exposed across 4 tactic(s)'] },
      { cmd: 'CREDWATCH-cli.exe --cli --paths "C:\\Proyectos;D:\\Share" --out secretos.md', note: 'Caza de secretos en carpetas concretas, salida Markdown', out: ['credential_audit         3 results   2 issues   6.3s', 'Score: 76/100 (Good)', 'Report: secretos.md'] },
      { cmd: 'CREDWATCH-cli.exe --cli --out retest.html --compare base.json', note: 'Demuestra la corrección: diff contra un informe JSON anterior', out: ['Score: 35 -> 62 (+27)', 'New findings: 0 | Resolved: 7 | Worse: 0 | Improved: 1 | Unchanged: 12', '  - [HIGH] AS-REP roastable accounts  (resolved)', '  - [HIGH] Print Spooler is not running on the domain controller  (resolved)', 'Report: retest.html'] },
      { cmd: 'CREDWATCH-cli.exe --cli --demo --out demo.html', note: 'Datos ficticios para formación y diapositivas: no audita nada', out: ['active_directory        41 results  17 issues  11.8s', 'Score: 28/100 (Poor)  [DEMO DATA - fictitious]', 'Report: demo.html'] },
      { cmd: 'CREDWATCH.exe --demo', note: 'Abre la GUI con el dataset ficticio ACME', out: ['(abre la GUI con un banner azul DEMO MODE: no se audita nada de este equipo)'] },
    ] },
    flags: {
      title: 'Todos los flags', head: ['Flag', 'Qué hace'], exit: 'Códigos de salida', modulesTitle: 'Claves de módulo para --modules',
      rows: [['--cli', 'Ejecuta sin interfaz e imprime una línea por módulo y la nota.'], ['--modules a,b', 'Claves de módulo separadas por comas (abajo). Por defecto: los ocho.'], ['--out FICHERO', 'Escribe un informe; el formato lo da la extensión: .html, .json, .csv o .md.'], ['--paths "A;B"', 'Carpetas para la auditoría de credenciales (sustituye a las de por defecto).'], ['--hours N', 'Rango del log de autenticación en horas (por defecto 168).'], ['--compare BASE.json', 'Diff contra un informe JSON anterior: variación de nota, nuevos, resueltos, peores. Añade «Changes since baseline» a HTML / Markdown / JSON.'], ['--demo', 'Usa la sesión ficticia ACME (GUI o CLI). No audita nada.'], ['--smoke N', 'Autotest de la GUI: abre la ventana N segundos y sale con 0.'], ['--smoke-audit', 'Autotest de la GUI: ejecuta una auditoría completa y sale con 0 solo si todos los módulos corrieron.'], ['--version', 'Imprime la versión y sale.']],
      exitRows: [['0', 'Correcto'], ['1', 'Falló la auditoría, no se pudo escribir el informe o la línea base es ilegible (mensaje por stderr)'], ['2', 'Error de uso, o la edición de consola iniciada sin --cli']],
    },
    data: { title: 'Dónde vive cada cosa', head: ['Dato', 'Modo normal', 'Modo portable'], settingsTitle: 'Ajustes (GUI)', copy: 'copiar', copied: 'copiado',
      rows: [['Ajustes', '%APPDATA%\\CREDWATCH\\settings.json', 'data\\settings.json'], ['Logs (JSON lines, depurados)', '%LOCALAPPDATA%\\CREDWATCH\\logs\\credwatch.log', 'data\\logs\\'], ['Laboratorio de canarios', '%LOCALAPPDATA%\\CREDWATCH\\lab', 'data\\lab\\'], ['Informes', 'donde tú elijas', 'donde tú elijas']],
      settings: [['Scan folders', 'Carpetas extra o sustitutivas para la auditoría de credenciales (vacío = perfil, Public, Temp, inetpub).'], ['Max files per scan', 'Tope de seguridad (30.000 por defecto; también hay un presupuesto de 90 s).'], ['Default time range', 'Horas de log que analiza la ejecución del dashboard.'], ['Brute-force threshold', 'Fallos por 10 minutos que disparan un hallazgo (10 por defecto).'], ['Canary lab folder', 'Dónde planta el simulador sus ficheros ficticios.'], ['Restart as Administrator', 'Solo visible si no estás elevado: pide a Windows (UAC) una copia elevada.']] },
  },
  explorer: { search: 'Busca checks, IDs, ATT&CK…', all: 'todos', results: 'checks', none: 'Nada coincide. Prueba un ID de técnica como T1558 o una palabra como «password».', module: 'módulo' },
  arch: { steps: [
    { t: 'Recolectores', d: 'Registro, wevtutil, secedit, PowerShell→JSON, ADSI/LDAP, ctypes. Ejecutor de procesos: sin shell, sin ventana, con timeouts, nunca lanza excepciones.' },
    { t: 'Censura', d: 'redact() al descubrir; scrub_obj() sobre cada cadena antes de salir del proceso.' },
    { t: 'Hallazgos', d: 'Objetos Finding tipados: id, severidad, estado, evidencia censurada, impacto, recomendación, referencia.' },
    { t: 'Motor', d: 'Módulos aislados ante fallos, progreso, cancelación y un hilo de trabajo: la UI nunca se bloquea.' },
    { t: 'Nota + ATT&CK', d: 'Fórmula de penalización con topes; exposición de técnicas por táctica; diff de línea base.' },
    { t: 'Informes y GUI', d: 'HTML (sin JS, CSP estricta), JSON, CSV, Markdown y dashboard PySide6.' },
  ] },
  proof: { show: 'ver la prueba', hide: 'ocultar', items: [
    { title: 'Solo lectura', claim: 'Auditar nunca cambia el sistema.', proof: ['Una auditoría completa solo ejecutó whoami, secedit /export, wevtutil qe y PowerShell de lectura: 15 scripts inspeccionados, 0 verbos que cambien estado.', 'El hash del registro y el registro más antiguo del log de seguridad no cambiaron.', 'En el controlador de dominio el USN del directorio siguió en 500361 → 500361: no se escribió ni un solo objeto de AD.', 'Un test comprueba que el script recolector de AD no contiene verbos de escritura.'] },
    { title: 'Sin conexión', claim: 'Nada sale de tu red.', proof: ['Un gate estático rompe el build si se importa alguna librería de red.', '0 sockets TCP/UDP abiertos por cualquiera de los ejecutables en 365 muestras de dos auditorías completas.', 'El módulo AD solo habla con tus propios controladores de dominio (LDAP / SMB), nunca con internet.', 'Sin telemetría, sin comprobación de actualizaciones, sin analítica.'] },
    { title: 'Sin secretos en reposo', claim: 'Los valores se censuran en el instante en que aparecen.', proof: ['3.000 secretos aleatorios: ninguno se filtró por redact() ni por el depurador.', '12 secretos falsos sembrados no aparecieron en ningún JSON, CSV, HTML ni log.', 'Un cpassword de GPP se censura al verlo y jamás se descifra.', 'Un test de regresión garantiza que los informes de CREDWATCH no disparan su propio escáner.'] },
    { title: 'Sin persistencia oculta', claim: 'No deja nada atrás.', proof: ['Claves Run, tareas programadas, servicios, inicio, suscripciones WMI y reglas de firewall: idénticos antes y después.', 'Nunca se crea ninguna clave de registro.', 'El modo portable guarda todo en una carpeta data\\ junto al EXE.'] },
    { title: 'Validación cruzada', claim: 'Sus datos de Active Directory coinciden con los de Microsoft.', proof: ['En un DC Windows Server 2019 se compararon todos los datos de AD con el módulo ActiveDirectory oficial: política, cuentas AS-REP y kerberoasteables, Domain Admins, MachineAccountQuota, edad de krbtgt, usuarios habilitados, Spooler, firma LDAP, GPP.', 'Un dominio de 101.631 cuentas auditado en unos 12 segundos.'] },
    { title: 'Probado', claim: 'Construido como un producto.', proof: ['165 tests, 95 % de cobertura, ejecutados dentro del build.', 'Arneses en máquina real en Windows 11 y Windows Server 2019.', 'Los límites honestos están documentados: ver FAQ y matriz de trazabilidad.'] },
  ] },
  roadmap: { cols: [
    { title: 'Hecho', tag: 'v1.0 – v1.1', items: ['Ocho módulos de auditoría de solo lectura', 'GUI oscura con dashboard y 10 secciones', 'Informes HTML / JSON / CSV / Markdown', 'Módulo Active Directory (44 checks) con endurecimiento de DC', 'Detección de Kerberoasting, AS-REP y spraying NTLM desde logs del DC', 'Mapa de exposición MITRE ATT&CK', 'Comparación de línea base (--compare) para retests', 'Modo demo, build portable y edición de consola'] },
    { title: 'Próximas operaciones', tag: 'v1.2', items: ['Auditoría de plantillas AD CS (ESC1–ESC8)', 'Revisión de ACL: derechos DCSync, AdminSDHolder, permisos de GPO', 'Exportación SARIF para pipelines de CI', 'Ejecutables firmados', 'Validación en Windows 10 y en otros idiomas además de español/inglés', 'Generador de scripts de remediación (PowerShell en dry-run)'] },
    { title: 'Lista de deseos', tag: 'ideas', items: ['Modo multi-equipo sin agente por WinRM', 'API de plugins para checks propios', 'Reglas Sigma exportadas desde las detecciones', 'Exportación compatible con BloodHound', 'Checks de WDAC / AppLocker / ASR / BitLocker', 'Checks de Entra ID / identidad híbrida', 'Líneas base programadas con alertas de deriva', 'Más idiomas de interfaz'] },
  ] },
  download: { title: 'Última release', get: 'Descargar desde GitHub', verify: 'Verifica la descarga', hashes: 'SHA256', release: 'Notas de la release',
    steps: ['Consigue CREDWATCH.exe, CREDWATCH-cli.exe o el zip portable en la página de Releases.', 'En PowerShell: Get-FileHash .\\CREDWATCH.exe -Algorithm SHA256 y compara con SHA256SUMS.txt.', 'Clic derecho → Ejecutar como administrador para resultados completos.', 'Windows SmartScreen puede decir «editor desconocido»: los ejecutables aún no están firmados. Continúa solo si el hash coincide.'],
    note: 'Windows 10/11 x64 y Windows Server 2019+. Sin Python, sin instalador.', portable: 'Zip portable: todo se queda en data\\ junto al EXE.', source: 'Código fuente en GitHub' },
  faq: [
    { q: '¿Es seguro ejecutarlo en producción?', a: 'Es de solo lectura por diseño y por test: no escribe en el registro, no accede a LSASS y no cambia Windows ni Active Directory. Solo escribe su log, sus ajustes, los informes que exportes y — únicamente si ejecutas la simulación — una carpeta de laboratorio con canarios ficticios. Aun así, ejecuta cualquier herramienta en producción solo con autorización y ventana de cambios.' },
    { q: '¿Roba o vuelca contraseñas?', a: 'No. Nunca lee LSASS, nunca descifra almacenes, nunca extrae hashes ni tickets. El Administrador de credenciales se lee solo como metadatos y un cpassword de GPP se detecta pero jamás se descifra. Los valores secretos hallados en ficheros se censuran en memoria.' },
    { q: '¿Necesita administrador?', a: 'Funciona sin él, pero el análisis del log de seguridad, la exportación completa de la política de contraseñas y las exclusiones de Defender requieren elevación. Lo que no puede comprobar se marca «no verificado» y no cuenta contra la nota, así que una ejecución sin elevar suele puntuar más que la elevada.' },
    { q: '¿Llama a casa?', a: 'No. La aplicación no tiene código de red. En un equipo unido a dominio, el módulo Active Directory consulta tu propio controlador de dominio por LDAP y lee SYSVOL por SMB: nada más.' },
    { q: '¿Dónde funciona?', a: 'Validado de verdad en Windows 11 Pro (26H2) y en un controlador de dominio Windows Server 2019. Windows 10, otras builds y otros idiomas están cubiertos por tests con configuraciones inyectadas, todavía no por ejecuciones reales.' },
    { q: '¿Por qué se queja mi antivirus o SmartScreen?', a: 'Los ejecutables se construyen con PyInstaller y todavía no están firmados, así que SmartScreen muestra «editor desconocido» y algunos productos marcan el empaquetado de forma heurística. Verifica el SHA256 y añádelo a la lista de permitidos en tu laboratorio. Windows Defender no detectó nada en las pruebas.' },
    { q: '¿Qué fiabilidad tienen los hallazgos de secretos?', a: 'El escáner se basa en patrones. No ve secretos que no tengan forma clave=valor y puede marcar prosa; ignora marcadores, variables y plantillas. Trata cada hallazgo como una pista y lee la línea de evidencia censurada.' },
    { q: '¿Sirve en un pentest o ejercicio de red team?', a: 'Sí, para eso está: descubrimiento de quick wins, revisión de higiene de AD, informes acotados por ATT&CK, salida Markdown para tu informe y --compare para el retest. Solo en sistemas que estés autorizado a evaluar.' },
  ],
  footer: { legal: 'CREDWATCH tiene licencia MIT y está pensado para evaluaciones de seguridad autorizadas, laboratorios y formación.', made: 'Hecho con cariño para quienes auditan Windows para ganarse la vida.', top: 'volver arriba' },
}

export const dict: Record<'en' | 'es', Dict> = { en, es }
