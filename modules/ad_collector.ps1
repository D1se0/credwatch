# CREDWATCH Active Directory collector - READ-ONLY LDAP queries through ADSI (no RSAT, no AD module, no writes).
# Reads metadata only. It never reads password attributes (unicodePwd, ms-Mcs-AdmPwd, msLAPS-Password...).
$ErrorActionPreference = 'Stop'
$limit = 3000
function Iso($v) { if ($v -and [int64]$v -gt 0 -and [int64]$v -lt 2650467743999999999) { [DateTime]::FromFileTimeUtc([int64]$v).ToString('o') } else { $null } }
function Get1($r, $n) { if ($r.Properties[$n].Count -gt 0) { $r.Properties[$n][0] } else { $null } }
function Search($filter, $props, $base, $scope = 'Subtree', $size = $limit) {
    $s = New-Object DirectoryServices.DirectorySearcher
    if ($base) { $s.SearchRoot = New-Object DirectoryServices.DirectoryEntry("LDAP://$base") }
    $s.Filter = $filter; $s.PageSize = 500; $s.SizeLimit = $size; $s.SearchScope = $scope
    foreach ($p in $props) { [void]$s.PropertiesToLoad.Add($p) }
    $res = $s.FindAll(); $out = @($res); $res.Dispose(); $out
}
$UAC = '1.2.840.113556.1.4.803'
$notDisabled = "(!(userAccountControl:${UAC}:=2))"
$root = New-Object DirectoryServices.DirectoryEntry('LDAP://RootDSE')
$dn = [string]$root.Properties['defaultNamingContext'][0]
$cfg = [string]$root.Properties['configurationNamingContext'][0]
$schema = [string]$root.Properties['schemaNamingContext'][0]
$now = [DateTime]::UtcNow
$out = [ordered]@{ collected = $now.ToString('o'); domain_dn = $dn; truncated = $false }

# ---- domain object: policy, MAQ, level, SID
$d = (Search '(objectClass=domainDNS)' @('minpwdlength','pwdproperties','pwdhistorylength','maxpwdage','minpwdage','lockoutthreshold','lockoutduration','lockoutobservationwindow','ms-ds-machineaccountquota','msds-behavior-version','objectsid','name') $dn 'Base')[0]
$sidBytes = $d.Properties['objectsid'][0]; $domSid = (New-Object Security.Principal.SecurityIdentifier($sidBytes, 0)).Value
function Days($v) { if ([int64]$v -eq [int64]::MinValue) { -1 } else { [math]::Round([math]::Abs([int64]$v) / 864000000000) } }
function Mins($v) { if ([int64]$v -eq [int64]::MinValue) { -1 } else { [math]::Round([math]::Abs([int64]$v) / 600000000) } }
$out.domain = [ordered]@{
    name = (Get1 $d 'name'); sid = $domSid; functional_level = (Get1 $d 'msds-behavior-version'); machine_account_quota = (Get1 $d 'ms-ds-machineaccountquota')
    policy = [ordered]@{ MinimumPasswordLength = (Get1 $d 'minpwdlength'); PasswordHistorySize = (Get1 $d 'pwdhistorylength'); pwd_properties = (Get1 $d 'pwdproperties')
        MaximumPasswordAge = (Days (Get1 $d 'maxpwdage')); MinimumPasswordAge = (Days (Get1 $d 'minpwdage')); LockoutBadCount = (Get1 $d 'lockoutthreshold')
        LockoutDuration = (Mins (Get1 $d 'lockoutduration')); ResetLockoutCount = (Mins (Get1 $d 'lockoutobservationwindow')) }
}
try { $p = (Search '(objectClass=crossRefContainer)' @('msds-behavior-version') "CN=Partitions,$cfg" 'Base')[0]; $out.domain.forest_level = (Get1 $p 'msds-behavior-version') } catch { $out.domain.forest_level = $null }

function SidFilter($sid) { $b = New-Object Security.Principal.SecurityIdentifier($sid); $bytes = New-Object byte[] $b.BinaryLength; $b.GetBinaryForm($bytes, 0); '(objectSid=' + (($bytes | ForEach-Object { '\{0:x2}' -f $_ }) -join '') + ')' }
function Slim($r, $extra = @()) {
    $o = [ordered]@{ name = (Get1 $r 'samaccountname'); dn = (Get1 $r 'distinguishedname') }
    if ($r.Properties['pwdlastset'].Count) { $o.pwd_last_set = (Iso (Get1 $r 'pwdlastset')) }
    if ($r.Properties['lastlogontimestamp'].Count) { $o.last_logon = (Iso (Get1 $r 'lastlogontimestamp')) }
    if ($r.Properties['serviceprincipalname'].Count) { $o.spn_count = $r.Properties['serviceprincipalname'].Count; $o.spn_sample = [string]$r.Properties['serviceprincipalname'][0] }
    if ($r.Properties['admincount'].Count) { $o.admin_count = (Get1 $r 'admincount') }
    if ($r.Properties['operatingsystem'].Count) { $o.os = (Get1 $r 'operatingsystem') }
    $o
}
$uProps = @('samaccountname','distinguishedname','pwdlastset','lastlogontimestamp','serviceprincipalname','admincount','useraccountcontrol','operatingsystem')
function Q($f, $base = $dn) { $r = Search $f $uProps $base; if ($r.Count -ge $limit) { $script:out.truncated = $true }; @($r | ForEach-Object { Slim $_ }) }

$person = '(objectCategory=person)(objectClass=user)'
$out.counts = [ordered]@{
    users = (Search "(&$person)" @('samaccountname') $dn 'Subtree' 100000).Count
    enabled_users = (Search "(&$person$notDisabled)" @('samaccountname') $dn 'Subtree' 100000).Count
    computers = (Search '(objectCategory=computer)' @('samaccountname') $dn 'Subtree' 100000).Count
}
$out.kerberoastable = Q "(&$person(servicePrincipalName=*)(!(samAccountName=krbtgt))$notDisabled)"
$out.asrep_roastable = Q "(&$person(userAccountControl:${UAC}:=4194304)$notDisabled)"
$out.passwd_notreq = Q "(&$person(userAccountControl:${UAC}:=32)$notDisabled)"
$out.pwd_never_expires_priv = Q "(&$person(adminCount=1)(userAccountControl:${UAC}:=65536)$notDisabled)"
$out.pwd_never_expires_count = (Search "(&$person(userAccountControl:${UAC}:=65536)$notDisabled)" @('samaccountname') $dn 'Subtree' 100000).Count
$out.reversible_pwd = Q "(&$person(userAccountControl:${UAC}:=128)$notDisabled)"
$out.des_only = Q "(&$person(userAccountControl:${UAC}:=2097152)$notDisabled)"
$out.unconstrained = @(Q "(&(|(objectCategory=person)(objectCategory=computer))(userAccountControl:${UAC}:=524288)(!(primaryGroupID=516))$notDisabled)")
$out.constrained_t2a4d = @(Q "(&(|(objectCategory=person)(objectCategory=computer))(userAccountControl:${UAC}:=16777216)$notDisabled)")
$out.priv_stale = @(Q "(&$person(adminCount=1)$notDisabled)") | Where-Object { -not $_.last_logon -or ([DateTime]$_.last_logon) -lt $now.AddDays(-90) }
$out.krbtgt = @(Q "(&$person(samAccountName=krbtgt))")
$out.guest_enabled = @(Q "(&$person$(SidFilter "$domSid-501")$notDisabled)")
$out.admin500 = @(Q "(&$person$(SidFilter "$domSid-500"))")
$out.old_os = @(Q "(&(objectCategory=computer)(|(operatingSystem=*2000*)(operatingSystem=*2003*)(operatingSystem=*2008*)(operatingSystem=*XP*)(operatingSystem=*Vista*)(operatingSystem=Windows 7*)(operatingSystem=Windows 8 *))$notDisabled)")
$out.dcs = @(Q "(&(objectCategory=computer)(userAccountControl:${UAC}:=8192))")

# ---- privileged groups (direct members only)
$groups = [ordered]@{ 'Domain Admins' = "$domSid-512"; 'Enterprise Admins' = "$domSid-519"; 'Schema Admins' = "$domSid-518"; 'Administrators' = 'S-1-5-32-544'
    'Account Operators' = 'S-1-5-32-548'; 'Server Operators' = 'S-1-5-32-549'; 'Print Operators' = 'S-1-5-32-550'; 'Backup Operators' = 'S-1-5-32-551'; 'Protected Users' = "$domSid-525"; 'Pre-Windows 2000 Compatible Access' = 'S-1-5-32-554' }
$out.groups = [ordered]@{}
foreach ($g in $groups.Keys) {
    try {
        $r = (Search "(&(objectClass=group)$(SidFilter $groups[$g]))" @('member','samaccountname') $dn)[0]
        if ($r) { $names = @(); $m = $r.Properties['member']; foreach ($mdn in ($m | Select-Object -First 40)) { $names += (($mdn -split ',')[0] -replace '^(CN|OU)=', '') }
                  $out.groups[$g] = [ordered]@{ count = $m.Count; members = $names } }
    } catch { }
}
# ---- LAPS (schema presence + expiration attribute counts only; passwords are never read)
$out.laps = [ordered]@{ legacy_schema = $false; windows_schema = $false; computers_with_laps = 0 }
try { $out.laps.legacy_schema = ((Search '(&(objectClass=attributeSchema)(lDAPDisplayName=ms-Mcs-AdmPwdExpirationTime))' @('cn') $schema).Count -gt 0) } catch { }
try { $out.laps.windows_schema = ((Search '(&(objectClass=attributeSchema)(lDAPDisplayName=msLAPS-PasswordExpirationTime))' @('cn') $schema).Count -gt 0) } catch { }
if ($out.laps.legacy_schema) { $out.laps.computers_with_laps = (Search '(&(objectCategory=computer)(ms-Mcs-AdmPwdExpirationTime=*))' @('cn') $dn 'Subtree' 100000).Count }
elseif ($out.laps.windows_schema) { $out.laps.computers_with_laps = (Search '(&(objectCategory=computer)(msLAPS-PasswordExpirationTime=*))' @('cn') $dn 'Subtree' 100000).Count }
# ---- trusts and AD CS
$out.trusts = @(Search '(objectClass=trustedDomain)' @('name','trustattributes','trustdirection','trusttype') "CN=System,$dn" | ForEach-Object { [ordered]@{ name = (Get1 $_ 'name'); attributes = (Get1 $_ 'trustattributes'); direction = (Get1 $_ 'trustdirection'); type = (Get1 $_ 'trusttype') } })
$out.cas = @(); try { $out.cas = @(Search '(objectClass=pKIEnrollmentService)' @('name','dnshostname') "CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg" | ForEach-Object { [ordered]@{ name = (Get1 $_ 'name'); host = (Get1 $_ 'dnshostname') } }) } catch { }
$out.fgpp = 0; try { $out.fgpp = (Search '(objectClass=msDS-PasswordSettings)' @('cn') "CN=Password Settings Container,CN=System,$dn").Count } catch { }
$out | ConvertTo-Json -Depth 6 -Compress
