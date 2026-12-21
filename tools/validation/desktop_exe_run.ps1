param([ValidateSet("Limited","Highest")][string]$Level = "Limited", [string]$Exe = "$env:USERPROFILE\credwatch\release\CREDWATCH.exe")
$root = "$env:USERPROFILE\credwatch"; $out = "$root\real\desktop_exe_$Level"
Remove-Item $out -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory $out | Out-Null
$arg = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$root\tools\validation\desktop_exe_task.ps1`" -Exe `"$Exe`" -Out `"$out`""
$act = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $arg
$prn = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\$env:USERNAME" -LogonType Interactive -RunLevel $Level
Register-ScheduledTask -TaskName "CW_P9_$Level" -Action $act -Principal $prn -Force | Out-Null
Start-ScheduledTask -TaskName "CW_P9_$Level"
$t0 = Get-Date; while (-not (Test-Path "$out\done.flag") -and ((Get-Date) - $t0).TotalSeconds -lt 200) { Start-Sleep 2 }
Unregister-ScheduledTask -TaskName "CW_P9_$Level" -Confirm:$false
if (Test-Path "$out\result.json") { Get-Content "$out\result.json" -Raw } else { "TIMEOUT: no result" }
