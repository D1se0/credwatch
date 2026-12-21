<#
.SYNOPSIS  Builds CREDWATCH.exe (PyInstaller, onefile, windowed), the portable zip and SHA256 sums. Run on Windows.
.EXAMPLE   .\build\build_windows.ps1 -Python C:\Users\me\cwenv\Scripts\python.exe
#>
param([string]$Python = "python", [switch]$SkipTests, [switch]$SkipSmoke)
$ErrorActionPreference = "Continue"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $root
function Step($t) { Write-Host "`n== $t" -ForegroundColor Cyan }
function Fail($t) { Write-Host "BUILD FAILED: $t" -ForegroundColor Red; exit 1 }

$ver = (& $Python -c "from core import VERSION; print(VERSION)").Trim()
Write-Host "CREDWATCH $ver | python: $((& $Python --version) 2>&1)"

if (-not $SkipTests) { Step "Unit tests"; & $Python -m pytest -q; if ($LASTEXITCODE -ne 0) { Fail "tests failed" } }

Step "Assets (icon, version resource)"; & $Python build\assets.py; if ($LASTEXITCODE -ne 0) { Fail "asset generation" }

Step "PyInstaller"
Remove-Item build\work, dist -Recurse -Force -ErrorAction SilentlyContinue
& $Python -m PyInstaller --noconfirm --clean --log-level WARN --workpath build\work --distpath dist build\credwatch.spec
$exe = Join-Path $root "dist\CREDWATCH.exe"; $cli = Join-Path $root "dist\CREDWATCH-cli.exe"
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $exe) -or -not (Test-Path $cli)) { Fail "PyInstaller did not produce both executables" }
foreach ($f in $exe, $cli) {
    $vi = (Get-Item $f).VersionInfo
    "{0,-18} {1,6:N1} MB | {2} {3} | {4}" -f (Split-Path $f -Leaf), ((Get-Item $f).Length / 1MB), $vi.ProductName, $vi.ProductVersion, $vi.OriginalFilename
}

function Run-Captured($file, $argLine) {   # waits, captures stdout/stderr and the exit code (works for GUI-subsystem EXEs too)
    $o = Join-Path $env:TEMP "cw_o.txt"; $e = Join-Path $env:TEMP "cw_e.txt"
    $p = Start-Process $file -ArgumentList $argLine -Wait -PassThru -NoNewWindow -RedirectStandardOutput $o -RedirectStandardError $e
    [pscustomobject]@{ Code = $p.ExitCode; Out = ((Get-Content $o -Raw -ErrorAction SilentlyContinue) + "").Trim(); Err = ((Get-Content $e -Raw -ErrorAction SilentlyContinue) + "").Trim() }
}

if (-not $SkipSmoke) {
    Step "Smoke tests of the built executables"
    foreach ($f in $cli, $exe) {
        $r = Run-Captured $f "--version"
        Write-Host ("{0} --version -> exit {1}: {2}" -f (Split-Path $f -Leaf), $r.Code, $r.Out)
        if ($r.Code -ne 0 -or $r.Out -ne "CREDWATCH $ver") { Fail "$f --version" }
    }
    $p = Start-Process $exe -ArgumentList "--smoke 4" -Wait -PassThru; Write-Host "CREDWATCH.exe --smoke 4 -> exit $($p.ExitCode)"; if ($p.ExitCode -ne 0) { Fail "GUI smoke test" }
    $tmp = Join-Path $env:TEMP "cw_build_check.json"
    foreach ($f in $cli, $exe) {
        Remove-Item $tmp -ErrorAction SilentlyContinue
        $r = Run-Captured $f "--cli --modules password_policy,system_info --out `"$tmp`""
        Write-Host ("{0} --cli -> exit {1}; {2}" -f (Split-Path $f -Leaf), $r.Code, (($r.Out -split "`n" | Select-String "Score") -join ""))
        if ($r.Code -ne 0 -or $r.Out -notmatch "Score:" -or -not (Test-Path $tmp)) { Fail "$f --cli" }
    }
    Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    $r = Run-Captured $cli "--hours 1"; if ($r.Code -ne 2) { Fail "console edition without --cli should exit 2" } else { Write-Host "CREDWATCH-cli.exe (no --cli) -> exit 2: $($r.Err)" }
}

Step "Release folder"
$rel = Join-Path $root "release"; Remove-Item $rel -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory $rel | Out-Null
Copy-Item $exe $rel; Copy-Item $cli $rel
$pf = Join-Path $rel "portable"; New-Item -ItemType Directory $pf | Out-Null
Copy-Item $exe $pf; Copy-Item $cli $pf; Copy-Item LICENSE $pf; Copy-Item build\README_DIST.txt (Join-Path $pf "README.txt"); Set-Content (Join-Path $pf "portable.flag") ""
$zip = Join-Path $rel "CREDWATCH-$ver-portable.zip"
Compress-Archive -Path "$pf\*" -DestinationPath $zip -Force
Remove-Item $pf -Recurse -Force
Copy-Item build\README_DIST.txt (Join-Path $rel "README.txt"); Copy-Item LICENSE $rel
$lines = Get-ChildItem $rel -File | Where-Object { $_.Extension -in ".exe", ".zip" } | ForEach-Object {
    "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name }
$lines | Set-Content (Join-Path $rel "SHA256SUMS.txt") -Encoding ascii
$lines
Write-Host "`nBUILD OK -> $rel" -ForegroundColor Green
