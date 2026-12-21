# Verifies the BUILT executables on Windows (run elevated). Usage: verify_release.ps1 -Release <release dir> -Python <python.exe>
param([string]$Release = "$env:USERPROFILE\credwatch\release", [string]$Python = "$env:USERPROFILE\cwenv\Scripts\python.exe", [string]$Out = "$env:USERPROFILE\credwatch\real\release_check")
$ErrorActionPreference = "Continue"
New-Item -ItemType Directory $Out -Force | Out-Null
$results = New-Object System.Collections.ArrayList
function Check($name, $ok, $detail = "") { [void]$results.Add([pscustomobject]@{ name = $name; ok = [bool]$ok; detail = "$detail" }); "{0} {1}{2}" -f ($(if ($ok) { "PASS" } else { "FAIL" })), $name, $(if ($detail) { "  [$detail]" } else { "" }) }
function Run($file, $argLine, $envs = @{}) {
    $o = Join-Path $env:TEMP "cw9_o.txt"; $e = Join-Path $env:TEMP "cw9_e.txt"; Remove-Item $o, $e -ErrorAction SilentlyContinue
    $saved = @{}; foreach ($k in $envs.Keys) { $saved[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, $envs[$k]) }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process $file -ArgumentList $argLine -Wait -PassThru -NoNewWindow -RedirectStandardOutput $o -RedirectStandardError $e
    $sw.Stop(); foreach ($k in $envs.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) }
    [pscustomobject]@{ Code = $p.ExitCode; Out = ((Get-Content $o -Raw -ErrorAction SilentlyContinue) + "").Trim(); Err = ((Get-Content $e -Raw -ErrorAction SilentlyContinue) + "").Trim(); Sec = $sw.Elapsed.TotalSeconds }
}
function Subsystem($path) { $b = [IO.File]::ReadAllBytes($path); $pe = [BitConverter]::ToInt32($b, 0x3C); [BitConverter]::ToUInt16($b, $pe + 24 + 68) }   # 2 = GUI, 3 = console
function TreeStamp($p) { if (Test-Path $p) { (Get-ChildItem $p -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object { "$($_.FullName)|$($_.Length)|$($_.LastWriteTimeUtc.Ticks)" }) -join ";" } else { "" } }

$gui = Join-Path $Release "CREDWATCH.exe"; $cli = Join-Path $Release "CREDWATCH-cli.exe"
$ver = (Get-Item $gui).VersionInfo.ProductVersion
$work = Join-Path $env:TEMP "cw_p9"; Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory $work | Out-Null

# 1 integrity
$sums = Get-Content (Join-Path $Release "SHA256SUMS.txt") | ForEach-Object { $h, $n = $_ -split "\s+", 2; [pscustomobject]@{ h = $h; n = $n.Trim() } }
$bad = $sums | Where-Object { (Get-FileHash (Join-Path $Release $_.n) -Algorithm SHA256).Hash.ToLower() -ne $_.h }
Check "integrity: SHA256SUMS.txt matches every released file" (($sums.Count -ge 3) -and -not $bad) "$($sums.Count) files"

# 2 PE properties, version resource, icon
Check "pe: CREDWATCH.exe is a GUI-subsystem (no console) 64-bit executable" ((Subsystem $gui) -eq 2) "subsystem=$(Subsystem $gui)"
Check "pe: CREDWATCH-cli.exe is a console-subsystem executable" ((Subsystem $cli) -eq 3) "subsystem=$(Subsystem $cli)"
$b = [IO.File]::ReadAllBytes($gui); $pe = [BitConverter]::ToInt32($b, 0x3C)
Check "pe: machine type is x64" ([BitConverter]::ToUInt16($b, $pe + 4) -eq 0x8664)
$vi = (Get-Item $gui).VersionInfo
Check "version resource present (product, version, description, copyright)" ($vi.ProductName -eq "CREDWATCH" -and $vi.FileVersion -match "^$([regex]::Escape($ver))" -and $vi.FileDescription -and $vi.LegalCopyright) "$($vi.ProductName) $($vi.FileVersion)"
Add-Type -AssemblyName System.Drawing
$ico = [System.Drawing.Icon]::ExtractAssociatedIcon($gui); $ico.ToBitmap().Save((Join-Path $Out "exe_icon.png"), [System.Drawing.Imaging.ImageFormat]::Png)
Check "icon: custom icon embedded in the executable" ($ico.Width -ge 32) "$($ico.Width)x$($ico.Height)"

# 3 full audit parity: EXE vs source (all 7 modules, hidden imports resolved)
$srcJson = Join-Path $work "src.json"; $exeJson = Join-Path $work "exe.json"; $cliJson = Join-Path $work "cli.json"
Push-Location "$env:USERPROFILE\credwatch"; $s = Run $Python "main.py --cli --out `"$srcJson`""; Pop-Location
$e1 = Run $gui "--cli --out `"$exeJson`""; $e2 = Run $cli "--cli --out `"$cliJson`""
Check "audit: all three (source, GUI exe, console exe) complete with exit code 0" ($s.Code -eq 0 -and $e1.Code -eq 0 -and $e2.Code -eq 0) "$($s.Code)/$($e1.Code)/$($e2.Code)"
function Sig($f) { $j = Get-Content $f -Raw | ConvertFrom-Json; ($j.modules | ForEach-Object { $m = $_.module; $_.findings | ForEach-Object { "$m/$($_.id)/$($_.status)/$($_.severity)" } } | Sort-Object) -join "," }
$sigS = Sig $srcJson; $sigE = Sig $exeJson; $sigC = Sig $cliJson
$jE = Get-Content $exeJson -Raw | ConvertFrom-Json
Check "audit: EXE ran all 8 modules without module errors" (($jE.modules.Count -eq 8) -and -not ($jE.modules | Where-Object { $_.error })) "$($jE.modules.Count) modules"
Check "audit: findings identical between source run, GUI exe and console exe" (($sigS -eq $sigE) -and ($sigE -eq $sigC)) "$(($sigS -split ',').Count) findings"
Check "audit: score identical" ((Get-Content $srcJson -Raw | ConvertFrom-Json).score.score -eq $jE.score.score) "score $($jE.score.score)"
$html = Join-Path $work "r.html"; $h = Run $cli "--cli --modules password_policy --out `"$html`""
Check "report: HTML written by the console exe" ((Test-Path $html) -and ((Get-Item $html).Length -gt 5000))

# 4 GUI end-to-end from the EXE (worker thread + all pages), exit code is the verdict
$g = Run $gui "--smoke-audit"
Check "gui exe: --smoke-audit (real GUI, full audit, all 8 modules) exits 0" ($g.Code -eq 0) "exit $($g.Code), $([int]$g.Sec) s"

# 5 portable mode must not touch the user profile
$zipDir = Join-Path $work "portable"; Expand-Archive (Join-Path $Release "CREDWATCH-$ver-portable.zip") $zipDir -Force
$have = @(Get-ChildItem $zipDir -Name); $want = @("CREDWATCH-cli.exe", "CREDWATCH.exe", "LICENSE", "portable.flag", "README.txt")
Check "portable zip contents (2 exes, portable.flag, README, LICENSE)" (($have.Count -eq $want.Count) -and -not (Compare-Object $have $want)) ($have -join ",")
$before = (TreeStamp "$env:APPDATA\CREDWATCH") + "||" + (TreeStamp "$env:LOCALAPPDATA\CREDWATCH")
$p1 = Run (Join-Path $zipDir "CREDWATCH-cli.exe") "--cli --modules credential_exposure,password_policy"
$p2 = Run (Join-Path $zipDir "CREDWATCH.exe") "--smoke 3"
$after = (TreeStamp "$env:APPDATA\CREDWATCH") + "||" + (TreeStamp "$env:LOCALAPPDATA\CREDWATCH")
Check "portable: runs (cli + gui) with exit 0" ($p1.Code -eq 0 -and $p2.Code -eq 0)
Check "portable: data\logs and data\lab created beside the EXE" ((Test-Path "$zipDir\data\logs\credwatch.log") -and (Test-Path "$zipDir\data\lab\.credwatch_lab.json")) ((Get-ChildItem "$zipDir\data" -Name) -join ",")
Check "portable: user profile folders (%APPDATA%/%LOCALAPPDATA%\CREDWATCH) untouched" ($before -eq $after)
Check "portable: log written there contains the GUI smoke run" ((Get-Content "$zipDir\data\logs\credwatch.log" -Raw) -match "smoke test ok")

# 6 error handling inside the frozen app
$z = Run $cli "--cli --modules password_policy" @{ APPDATA = "Z:\nope"; LOCALAPPDATA = "Z:\nope"; USERPROFILE = "Z:\nope" }
Check "errors: unwritable/nonexistent profile folders do not crash the console exe" ($z.Code -eq 0 -and $z.Out -match "Score:") "exit $($z.Code)"
Set-Content "$zipDir\data\settings.json" "{ this is not json" -Encoding ascii
$cz = Run (Join-Path $zipDir "CREDWATCH.exe") "--smoke 3"
Check "errors: corrupt settings.json -> GUI still starts" ($cz.Code -eq 0)
$bm = Run $cli "--cli --modules does_not_exist"
Check "errors: unknown module key handled (no crash)" ($bm.Code -eq 0 -and $bm.Out -match "Score: 100")
$bp = Run $cli "--cli --modules credential_audit --paths `"Z:\no\such\folder`""
Check "errors: nonexistent scan folder handled" ($bp.Code -eq 0)
$bo = Run $cli "--cli --modules password_policy --out `"Z:\nope\r.html`""
Check "errors: unwritable report path -> clean message on stderr, exit 1, never a blocking dialog" ($bo.Code -eq 1 -and $bo.Err -match "cannot write report" -and $bo.Err -notmatch "Traceback") "exit $($bo.Code) in $([int]$bo.Sec) s: $($bo.Err)"

# 7 startup time and cleanup of the onefile extraction
$mei0 = @(Get-ChildItem $env:TEMP -Directory -Filter "_MEI*" -ErrorAction SilentlyContinue).Count
$tg = 1..3 | ForEach-Object { (Run $gui "--version").Sec }; $tc = 1..3 | ForEach-Object { (Run $cli "--version").Sec }
Check "perf: console exe starts in < 5 s" (($tc | Measure-Object -Maximum).Maximum -lt 5) ("cli " + (($tc | ForEach-Object { "{0:N1}" -f $_ }) -join "/") + " s")
Check "perf: GUI exe (onefile, includes Qt) starts in < 10 s" (($tg | Measure-Object -Maximum).Maximum -lt 10) ("gui " + (($tg | ForEach-Object { "{0:N1}" -f $_ }) -join "/") + " s")
$mei1 = @(Get-ChildItem $env:TEMP -Directory -Filter "_MEI*" -ErrorAction SilentlyContinue).Count
Check "cleanup: onefile temp extraction folders removed after exit" ($mei1 -le $mei0) "$mei0 -> $mei1"


# 9 v1.1 features inside the frozen executables
$demo = Run $cli "--cli --demo --out `"$work\demo.html`""
Check "demo: --cli --demo runs without touching the system and writes a report" ($demo.Code -eq 0 -and $demo.Out -match "DEMO DATA" -and (Test-Path "$work\demo.html")) ($demo.Out -split "`n" | Select-String "Score")
$demoHtml = Get-Content "$work\demo.html" -Raw
Check "demo: report is fictitious (no real host name) and includes MITRE ATT&CK section" (($demoHtml -match "ACME-DCA01") -and ($demoHtml -notmatch $env:COMPUTERNAME) -and ($demoHtml -match "MITRE ATT&amp;CK exposure"))
$base = Join-Path $work "base.json"; $cur = Join-Path $work "cur.json"
$b1 = Run $cli "--cli --modules password_policy --out `"$base`""
$b2 = Run $cli "--cli --modules password_policy --compare `"$base`" --out `"$work\cmp.html`""
Check "compare: --compare against a previous report works (score line + 'Changes since baseline' in HTML)" ($b2.Code -eq 0 -and $b2.Out -match "Score: \d+ -> \d+" -and ((Get-Content "$work\cmp.html" -Raw) -match "Changes since baseline"))
$ad = Run $cli "--cli --modules active_directory --out `"$work\ad.json`""
$adj = Get-Content "$work\ad.json" -Raw | ConvertFrom-Json
$adMod = $adj.modules | Where-Object { $_.module -eq "active_directory" }
Check "active directory: module runs inside the EXE (collector script packaged) and reports a coherent result" ($ad.Code -eq 0 -and -not $adMod.error -and $adMod.findings.Count -ge 1) "$($adMod.findings[0].title)"
$mj = Get-Content "$work\ad.json" -Raw | ConvertFrom-Json
Check "json: contains schema_version and mitre block" (($mj.schema_version -ge 1) -and ($null -ne $mj.mitre))
Check "gui exe: --demo window opens and closes (smoke)" ((Run $gui "--demo --smoke 3").Code -eq 0)

# 8 antivirus
$det = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.Resources -match "CREDWATCH|cw_p9" })
Check "antivirus: Windows Defender raised no detection for the executables" ($det.Count -eq 0) "$($det.Count) detections"

Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
$results | ConvertTo-Json | Set-Content (Join-Path $Out "release_check.json") -Encoding utf8
"`n{0}/{1} checks passed" -f (@($results | Where-Object ok).Count), $results.Count
