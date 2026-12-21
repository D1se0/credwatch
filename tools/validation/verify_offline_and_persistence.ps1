# Phase 10: dynamic proof of "offline, no telemetry, no persistence" on the BUILT executables (run elevated).
param([string]$Release = "$env:USERPROFILE\credwatch\release", [string]$Out = "$env:USERPROFILE\credwatch\real\offline")
$ErrorActionPreference = "Continue"; New-Item -ItemType Directory $Out -Force | Out-Null
$results = New-Object System.Collections.ArrayList
function Check($name, $ok, $detail = "") { [void]$results.Add([pscustomobject]@{ name = $name; ok = [bool]$ok; detail = "$detail" }); "{0} {1}{2}" -f ($(if ($ok) { "PASS" } else { "FAIL" })), $name, $(if ($detail) { "  [$detail]" } else { "" }) }

function Snapshot {
    $runKeys = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run", "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
               "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
    [ordered]@{
        run      = ($runKeys | ForEach-Object { (Get-ItemProperty $_ -ErrorAction SilentlyContinue | Out-String) }) -join "|"
        tasks    = (Get-ScheduledTask | ForEach-Object { "$($_.TaskPath)$($_.TaskName)" } | Sort-Object) -join "|"
        services = (Get-CimInstance Win32_Service | ForEach-Object { "$($_.Name):$($_.StartMode):$($_.PathName)" } | Sort-Object) -join "|"
        startup  = ((Get-ChildItem "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp" -ErrorAction SilentlyContinue | ForEach-Object Name) -join "|")
        hkcu_sw  = (Test-Path "HKCU:\Software\CREDWATCH") -or (Test-Path "HKLM:\Software\CREDWATCH")
        wmi_sub  = (@(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue).Count)
        fw_rules = (@(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match "CREDWATCH" }).Count)
        profile_dirs = ((Get-ChildItem "$env:APPDATA\CREDWATCH", "$env:LOCALAPPDATA\CREDWATCH" -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName.Substring(3) }) -join "|")
    }
}
$before = Snapshot

# run every entry point while sampling sockets of every CREDWATCH process (and the bootloader's child)
function Sample-Run($file, $argLine) {
    $p = Start-Process $file -ArgumentList $argLine -PassThru -WindowStyle Hidden
    $seen = New-Object System.Collections.Generic.HashSet[string]; $samples = 0; $pids = New-Object System.Collections.Generic.HashSet[int]
    while (-not $p.HasExited) {
        $ids = @($p.Id) + @(Get-Process -Name "CREDWATCH*" -ErrorAction SilentlyContinue | ForEach-Object Id)
        foreach ($i in $ids) { [void]$pids.Add($i) }
        $tcp = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $ids -contains $_.OwningProcess })
        $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $ids -contains $_.OwningProcess })
        foreach ($c in $tcp) { [void]$seen.Add("TCP $($c.LocalAddress):$($c.LocalPort) -> $($c.RemoteAddress):$($c.RemotePort) $($c.State)") }
        foreach ($c in $udp) { [void]$seen.Add("UDP $($c.LocalAddress):$($c.LocalPort)") }
        $samples++
    }
    $p.WaitForExit()
    [pscustomobject]@{ Code = $p.ExitCode; Samples = $samples; Pids = $pids.Count; Sockets = @($seen) }
}
$runs = @(
    @{ n = "CREDWATCH-cli.exe full audit"; f = "$Release\CREDWATCH-cli.exe"; a = "--cli --out `"$Out\net_cli.html`"" },
    @{ n = "CREDWATCH.exe GUI full audit"; f = "$Release\CREDWATCH.exe"; a = "--smoke-audit" })
foreach ($r in $runs) {
    $s = Sample-Run $r.f $r.a
    Check "network: $($r.n) opened no TCP/UDP socket" (($s.Code -eq 0) -and ($s.Sockets.Count -eq 0)) "exit $($s.Code), $($s.Samples) samples, $($s.Pids) processes, sockets: $($s.Sockets -join '; ')"
}
$after = Snapshot
foreach ($k in "run", "tasks", "services", "startup", "wmi_sub", "fw_rules") { Check "persistence: $k unchanged after running both executables" ($before[$k] -eq $after[$k]) }
Check "persistence: no CREDWATCH registry key created (HKCU/HKLM Software)" (-not $after.hkcu_sw)
$new = @($after.profile_dirs -split "\|" | Where-Object { $_ -and ($before.profile_dirs -split "\|") -notcontains $_ })
Check "files: only expected user-profile files created (logs / lab)" (-not ($new | Where-Object { $_ -notmatch "CREDWATCH\\(logs\\credwatch\.log|lab\\)" })) ($new -join ", ")
Check "report: console exe HTML contains no external resource or script" ((Test-Path "$Out\net_cli.html") -and -not ((Get-Content "$Out\net_cli.html" -Raw) -match "<script|src=.http|href=.http|<link ")) 
$results | ConvertTo-Json | Set-Content "$Out\offline_persistence.json" -Encoding utf8
"`n{0}/{1} checks passed" -f (@($results | Where-Object ok).Count), $results.Count
