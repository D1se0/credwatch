$d = Join-Path $env:TEMP "aclcmp"; Remove-Item $d -Recurse -Force -EA SilentlyContinue; New-Item -ItemType Directory $d | Out-Null
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
icacls $d /inheritance:r /grant:r "*${sid}:(OI)(CI)F" | Out-Null
icacls $d /grant "*S-1-1-0:(OI)(CI)R" "*S-1-5-4:(OI)(CI)RX" | Out-Null
$acl = Get-Acl -LiteralPath $d
"--- OLD (Translate):"
foreach($a in $acl.Access){ try{ $s=$a.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value; "$s  $($a.FileSystemRights)" } catch { "TRANSLATE FAILED for '$($a.IdentityReference)': $($_.Exception.Message)" } }
"--- NEW (GetAccessRules SID):"
foreach($a in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){ "$($a.IdentityReference.Value)  $($a.FileSystemRights)" }
Remove-Item $d -Recurse -Force
