# Runs INSIDE the interactive desktop session (scheduled task). Launches the real EXE, waits for the audit, screenshots the desktop.
param([string]$Exe, [string]$Out)
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
New-Item -ItemType Directory $Out -Force | Out-Null
$res = [ordered]@{ admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
$log = "$env:LOCALAPPDATA\CREDWATCH\logs\credwatch.log"
$n0 = if (Test-Path $log) { @(Get-Content $log).Count } else { 0 }
$p = Start-Process $Exe -ArgumentList "--smoke-audit --smoke 14" -PassThru
$t0 = Get-Date; $shot = $false
while (-not $p.HasExited -and ((Get-Date) - $t0).TotalSeconds -lt 150) {
    $p.Refresh()
    if (-not $res.Contains("title") -and $p.MainWindowTitle) { $res.title = $p.MainWindowTitle; $res.window_seen_after_s = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1) }
    if (-not $shot -and (Test-Path $log) -and ((Get-Content $log | Select-Object -Skip $n0) -match "smoke-audit ok")) {
        Start-Sleep 3; $p.Refresh()
        $res.responding_after_audit = $p.Responding
        $res.child_processes = @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($p.Id)" | ForEach-Object { $_.Name })
        $b = [Windows.Forms.Screen]::PrimaryScreen.Bounds; $bmp = New-Object Drawing.Bitmap $b.Width, $b.Height
        $g = [Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen($b.Location, [Drawing.Point]::Empty, $b.Size)
        $bmp.Save((Join-Path $Out "desktop_exe.png"), [Drawing.Imaging.ImageFormat]::Png); $g.Dispose(); $bmp.Dispose()
        $res.screenshot = $true; $shot = $true
    }
    Start-Sleep -Milliseconds 500
}
if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force; $res.timeout = $true } else { $p.WaitForExit(); $res.exit_code = $p.ExitCode }
$res.audit_seconds = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1)
$res.log_tail = @(Get-Content $log | Select-Object -Skip $n0 | Select-Object -Last 3)
$res | ConvertTo-Json | Set-Content (Join-Path $Out "result.json") -Encoding utf8
Set-Content (Join-Path $Out "done.flag") "done"
