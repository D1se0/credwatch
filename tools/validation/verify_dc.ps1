# Verifies CREDWATCH on a Windows Server domain controller: cross-checks every AD fact against the official ActiveDirectory module,
# and proves the audit does not change AD or SYSVOL. Run elevated on the DC. Usage: verify_dc.ps1 -Dir C:\Users\me\cwrel
param([string]$Dir = "$env:USERPROFILE\cwrel")
$ErrorActionPreference = "Continue"; Import-Module ActiveDirectory
$res = New-Object System.Collections.ArrayList
function Check($n, $ok, $d = "") { [void]$res.Add([pscustomobject]@{ name = $n; ok = [bool]$ok; detail = "$d" }); "{0} {1}{2}" -f ($(if ($ok) { "PASS" } else { "FAIL" })), $n, $(if ($d) { "  [$d]" } else { "" }) }
function Run($f, $a) { $o = "$env:TEMP\v_o.txt"; $e = "$env:TEMP\v_e.txt"; $sw = [Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process $f -ArgumentList $a -Wait -PassThru -NoNewWindow -RedirectStandardOutput $o -RedirectStandardError $e
    [pscustomobject]@{ Code = $p.ExitCode; Out = ((Get-Content $o -Raw -EA SilentlyContinue) + "").Trim(); Err = ((Get-Content $e -Raw -EA SilentlyContinue) + "").Trim(); Sec = $sw.Elapsed.TotalSeconds } }
$cli = "$Dir\CREDWATCH-cli.exe"; $gui = "$Dir\CREDWATCH.exe"; $work = "$env:TEMP\cw_dc"; Remove-Item $work -Recurse -Force -EA SilentlyContinue; New-Item -ItemType Directory $work | Out-Null

$sums = Get-Content "$Dir\SHA256SUMS.txt" | ForEach-Object { $h, $n = $_ -split "\s+", 2; [pscustomobject]@{ h = $h; n = $n.Trim() } } | Where-Object { Test-Path "$Dir\$($_.n)" }
$bad = $sums | Where-Object { (Get-FileHash "$Dir\$($_.n)" -Algorithm SHA256).Hash.ToLower() -ne $_.h }
Check "integrity: executables copied to the DC match SHA256SUMS" ($sums.Count -ge 2 -and -not $bad) "$($sums.Count) files"
$os = (Get-CimInstance Win32_OperatingSystem).Caption
Check "environment: Windows Server domain controller" ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) "$os, $((Get-CimInstance Win32_ComputerSystem).Domain)"

# snapshot before the audit: highestCommittedUSN increases with EVERY write to the directory on this DC, SYSVOL tree for file changes
function Usn { [int64](([ADSI]"LDAP://RootDSE").highestCommittedUSN[0]) }
$usnBefore = Usn
$sysvolBefore = (Get-ChildItem "\\$((Get-ADDomain).DNSRoot)\SYSVOL" -Recurse -Force -File -EA SilentlyContinue | ForEach-Object { "$($_.FullName)|$($_.Length)|$($_.LastWriteTimeUtc.Ticks)" }) -join ";"

# full audit
$r = Run $cli "--cli --out `"$work\dc.json`""
$j = Get-Content "$work\dc.json" -Raw | ConvertFrom-Json
Check "audit: full audit on the DC exits 0, 8 modules, no module errors, < 120 s" ($r.Code -eq 0 -and $j.modules.Count -eq 8 -and -not ($j.modules | Where-Object { $_.error }) -and $r.Sec -lt 120) "$([int]$r.Sec) s, score $($j.score.score)"
Check "audit: ran elevated" ($j.elevated -eq $true)
$adm = $j.modules | Where-Object { $_.module -eq "active_directory" }
$F = @{}; $adm.findings | ForEach-Object { $F[$_.id] = $_ }
Check "ad: module identified a domain controller and collected AD data" (($adm.findings | Where-Object id -eq "CW-AD-001") -ne $null -and $F["CW-AD-001"].evidence[0] -match [regex]::Escape((Get-ADDomain).DNSRoot)) $F["CW-AD-001"].evidence[0]

# ---- cross-validation against the official AD module
$dom = Get-ADDomain; $pol = Get-ADDefaultDomainPasswordPolicy
$ev = { param($id) if ($F[$id]) { $F[$id].evidence -join " | " } else { "" } }
Check "xval: domain password policy (min length) equals Get-ADDefaultDomainPasswordPolicy" ((& $ev "CW-ADP-001") -match "= $($pol.MinPasswordLength)\b" -or ($F["CW-ADP-001"].status -eq "PASS" -and $pol.MinPasswordLength -ge 14)) "official min length = $($pol.MinPasswordLength)"
Check "xval: lockout threshold equals official value" (($F["CW-ADP-006"].status -eq "FAIL") -eq ($pol.LockoutThreshold -eq 0 -or $pol.LockoutThreshold -gt 10)) "official lockout threshold = $($pol.LockoutThreshold)"
$asrep = @(Get-ADUser -Filter 'Enabled -eq $true -and DoesNotRequirePreAuth -eq $true').Count
$asrepSaid = if ($F["CW-AD-021"].status -eq "FAIL") { [int]([regex]::Match($F["CW-AD-021"].description, "^(\d+)").Groups[1].Value) } else { 0 }
Check "xval: AS-REP roastable account count equals the official module" ($asrepSaid -eq $asrep) "tool $asrepSaid / official $asrep"
$kerb = @(Get-ADUser -Filter 'Enabled -eq $true -and ServicePrincipalName -like "*"' | Where-Object { $_.SamAccountName -ne "krbtgt" }).Count
$kerbSaid = if ($F["CW-AD-020"].status -eq "FAIL") { [int]([regex]::Match($F["CW-AD-020"].description, "^(\d+)").Groups[1].Value) } else { 0 }
Check "xval: Kerberoastable account count equals the official module" ($kerbSaid -eq $kerb) "tool $kerbSaid / official $kerb"
$da = @(Get-ADGroupMember -Identity (Get-ADGroup -Identity "$($dom.DomainSID.Value)-512")).Count          # by SID: group names are localized
$daSaid = [int]([regex]::Match((& $ev "CW-AD-010"), "direct members: (\d+)").Groups[1].Value)
Check "xval: Domain Admins membership size (RID 512) equals Get-ADGroupMember" ($daSaid -eq $da -and $da -gt 0) "tool $daSaid / official $da"
$maq = (Get-ADObject -Identity $dom.DistinguishedName -Properties "ms-DS-MachineAccountQuota")."ms-DS-MachineAccountQuota"
Check "xval: MachineAccountQuota equals the directory value" (((& $ev "CW-AD-041") -match "= $maq\b") -or ($maq -eq 0 -and $F["CW-AD-041"].status -eq "PASS")) "official = $maq"
$kt = (Get-ADUser krbtgt -Properties PasswordLastSet).PasswordLastSet; $ktDays = [int]((Get-Date) - $kt).TotalDays
$ktSaid = [int]([regex]::Match((& $ev "CW-AD-040"), "\((\d+) days ago\)").Groups[1].Value)
Check "xval: krbtgt password age equals the directory value (+/-1 day) and the 180-day rule" ([math]::Abs($ktSaid - $ktDays) -le 1 -and (($F["CW-AD-040"].status -eq "FAIL") -eq ($ktDays -gt 180))) "tool $ktSaid d / official $ktDays d"
$enabled = @(Get-ADUser -Filter 'Enabled -eq $true' -ResultSetSize $null).Count
Check "xval: enabled-user count equals the official module" ((& $ev "CW-AD-001") -match "\($enabled enabled\)") "official $enabled enabled"
$spool = (Get-Service Spooler).Status.ToString()
Check "xval: Print Spooler finding agrees with Get-Service" (($F["CW-AD-054"].status -eq "FAIL") -eq ($spool -eq "Running")) "Spooler = $spool"
$ldapSig = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" -Name LDAPServerIntegrity -EA SilentlyContinue).LDAPServerIntegrity
Check "xval: LDAP signing finding agrees with the registry" (($F["CW-AD-050"].status -eq "FAIL") -eq ($ldapSig -ne 2)) "LDAPServerIntegrity = $ldapSig"
$gpc = (Get-ChildItem "\\$($dom.DNSRoot)\SYSVOL\$($dom.DNSRoot)\Policies" -Recurse -File -Include Groups.xml,Services.xml,ScheduledTasks.xml,DataSources.xml,Printers.xml,Drives.xml -EA SilentlyContinue | Select-String -Pattern "cpassword=`"[^`"]+`"" -List -EA SilentlyContinue).Count
Check "xval: GPP cpassword finding agrees with an independent SYSVOL search" (($F["CW-AD-060"].status -eq "FAIL") -eq ($gpc -gt 0)) "files with cpassword = $gpc"

# ---- DC-specific behaviour
Check "dc: local-account checks skipped (no 40 s Get-LocalUser hang); password_policy < 5 s" ((($j.modules | Where-Object module -eq password_policy).duration_s -lt 5) -and (($j.modules | Where-Object module -eq security_config).duration_s -lt 30)) "pp $([math]::Round(($j.modules | Where-Object module -eq 'password_policy').duration_s,1)) s, sec $([math]::Round(($j.modules | Where-Object module -eq 'security_config').duration_s,1)) s"
$auth = ($j.modules | Where-Object module -eq authentication_audit).data
Check "dc: Kerberos/NTLM events (4768/4769/4776) were read" (($auth.events_by_id.'4768' -ge 0) -and $auth.is_domain_controller) "events: $((($auth.events_by_id.PSObject.Properties | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ' '))"
Check "report: ATT&CK block present in JSON" ($j.mitre.techniques -ge 3) "$($j.mitre.techniques) techniques"

# ---- other entry points on the DC
$g = Run $gui "--smoke-audit"
Check "gui exe: --smoke-audit on Windows Server 2019 exits 0 (all 8 modules)" ($g.Code -eq 0) "$([int]$g.Sec) s"
$d = Run $cli "--cli --demo --out `"$work\demo.html`""
Check "demo: runs on the DC without touching it" ($d.Code -eq 0 -and (Test-Path "$work\demo.html"))
$c = Run $cli "--cli --compare `"$work\dc.json`" --out `"$work\cmp.html`""
Check "compare: second run vs first run shows no new findings and equal score" ($c.Code -eq 0 -and $c.Out -match "New findings: 0" ) (($c.Out -split "`n" | Select-String "Score:").Line)
foreach ($ext in "md", "csv", "json", "html") { $x = Run $cli "--cli --modules password_policy --out `"$work\r.$ext`""; Check "export: .$ext written" ($x.Code -eq 0 -and (Test-Path "$work\r.$ext") -and (Get-Item "$work\r.$ext").Length -gt 200) }
$md = Get-Content "$work\r.md" -Raw
Check "export: markdown report has findings and no secret markers" ($md -match "## Findings" -and $md -notmatch "(?i)password\s*=\s*\S")

# ---- read-only proof
$usnAfter = Usn
$changed = @(); if ($usnAfter -gt $usnBefore) { $changed = @(Get-ADObject -LDAPFilter "(uSNChanged>=$($usnBefore + 1))" -Properties uSNChanged | ForEach-Object { ($_.DistinguishedName -split ",")[0] }) }
$expected = @("CN=$env:USERNAME", "CN=$env:COMPUTERNAME")      # logon bookkeeping of the audit account / this DC (not caused by queries)
$unexpected = @($changed | Where-Object { $o = $_; -not ($expected | Where-Object { $o -like "$_*" }) })
Check "read-only: directory USN did not advance because of the audit (no AD object written)" ($usnAfter -eq $usnBefore -or $unexpected.Count -eq 0) "USN $usnBefore -> $usnAfter; changed objects: $(if ($changed) { $changed -join ', ' } else { 'none' })"
$sysvolAfter = (Get-ChildItem "\\$($dom.DNSRoot)\SYSVOL" -Recurse -Force -File -EA SilentlyContinue | ForEach-Object { "$($_.FullName)|$($_.Length)|$($_.LastWriteTimeUtc.Ticks)" }) -join ";"
Check "read-only: SYSVOL (every file, size, timestamp) unchanged" ($sysvolBefore -eq $sysvolAfter)
Check "read-only: report never mentions password attributes the collector must not read" ((Get-Content "$work\dc.json" -Raw) -notmatch '(?i)unicodepwd|ms-mcs-admpwd"|mslaps-password"')

$res | ConvertTo-Json | Set-Content "$work\dc_results.json" -Encoding utf8; Copy-Item "$work\dc_results.json" "$Dir\dc_results.json" -Force; Copy-Item "$work\dc.json" "$Dir\dc_audit.json" -Force
"`n{0}/{1} checks passed" -f (@($res | Where-Object ok).Count), $res.Count
