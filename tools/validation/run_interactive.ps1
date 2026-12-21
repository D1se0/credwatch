# Runs interactive_desktop.py inside the logged-on user's desktop session (Limited = standard token, Highest = elevated).
param([ValidateSet("Limited","Highest")][string]$Level = "Limited", [int]$TimeoutSec = 240)
$root = "$env:USERPROFILE\credwatch"; $out = Join-Path $root "real\$Level"
Remove-Item $out -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory $out | Out-Null
$arg = "/c $env:USERPROFILE\cwenv\Scripts\python.exe tools\validation\interactive_desktop.py `"$out`" > `"$out\console.log`" 2>&1"
$act = New-ScheduledTaskAction -Execute "cmd.exe" -Argument $arg -WorkingDirectory $root
$prn = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\$env:USERNAME" -LogonType Interactive -RunLevel $Level
Register-ScheduledTask -TaskName "CW_P8_$Level" -Action $act -Principal $prn -Force | Out-Null
Start-ScheduledTask -TaskName "CW_P8_$Level"
$t0 = Get-Date
while (-not (Test-Path "$out\done.flag") -and ((Get-Date) - $t0).TotalSeconds -lt $TimeoutSec) { Start-Sleep 2 }
Unregister-ScheduledTask -TaskName "CW_P8_$Level" -Confirm:$false
if (Test-Path "$out\done.flag") { "finished in $([int]((Get-Date) - $t0).TotalSeconds)s" } else { "TIMEOUT" }
if (Test-Path "$out\console.log") { Get-Content "$out\console.log" | Select-Object -First 15 }
