# Runs a command line inside the logged-on user's interactive desktop session (scheduled task) and waits for it. Dev tool.
param([Parameter(Mandatory)][string]$Command, [string]$Name = "CW_DESKTOP", [int]$TimeoutSec = 240, [ValidateSet("Limited","Highest")][string]$Level = "Limited")
$flag = Join-Path $env:TEMP "$Name.flag"; Remove-Item $flag -ErrorAction SilentlyContinue
$act = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c $Command & echo done> `"$flag`"" -WorkingDirectory "$env:USERPROFILE\credwatch"
$prn = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\$env:USERNAME" -LogonType Interactive -RunLevel $Level
Register-ScheduledTask -TaskName $Name -Action $act -Principal $prn -Force | Out-Null
Start-ScheduledTask -TaskName $Name
$t0 = Get-Date; while (-not (Test-Path $flag) -and ((Get-Date) - $t0).TotalSeconds -lt $TimeoutSec) { Start-Sleep 1 }
Unregister-ScheduledTask -TaskName $Name -Confirm:$false
if (Test-Path $flag) { "finished in $([int]((Get-Date) - $t0).TotalSeconds)s" } else { "TIMEOUT" }
