# The scripts of cp-windows on a domain controller, the way playbook/server-2022.md says
$ProgressPreference = 'SilentlyContinue'; $bad = 0; $all = 0; Import-Module ActiveDirectory
function CheckIt([string]$w, [bool]$ok, [string]$n = '') { $script:all++; if (-not $ok) { $script:bad++ }; "$(if ($ok) { 'PASS' } else { 'FAIL' }) dc scripts: $w  $n" }
Set-Location C:\t\cp; $d = [Environment]::GetFolderPath('Desktop'); if (-not $d) { $d = "$env:USERPROFILE\Desktop" }; New-Item $d -ItemType Directory -Force | Out-Null; "desktop $d"
$pw = ConvertTo-SecureString 'Plant!Pass2026x' -AsPlainText -Force; foreach ($n in 'mallory', 'eve', 'bob') { New-ADUser $n -AccountPassword $pw -Enabled $true }; Add-ADGroupMember 'Domain Admins' mallory, eve
"<html><body><h2>Authorized Administrators:</h2><pre>Administrator (you)`n   password: x`n</pre><h2>Authorized Users:</h2><pre>eve`nbob`nplanted`nagenttest`n</pre><h2>Critical Services:</h2><ul><li>Active Directory</li><li>DNS</li></ul></body></html>" | Set-Content "$d\README.html"
CheckIt '(plant) accounts and rights are there' (@(Get-ADGroupMember 'Domain Admins').SamAccountName -contains 'mallory')
$o = & .\Read-Readme.ps1 *>&1 | Out-String; CheckIt 'Read-Readme' ($LASTEXITCODE -eq 0 -and $o -match 'bob') "exit $LASTEXITCODE"
$o = & .\Audit.ps1 -Quick *>&1 | Out-String; $o | Set-Content C:\t\dcaudit.txt; CheckIt 'Audit runs to the end' ($o -match 'DONE:') "$(([regex]::Matches($o, '\[!\]')).Count) findings"
function global:Read-Host([string]$Prompt) { $a = if ($Prompt -match "Delete (local|AD) user '(mallory|oldadmin)'|Remove '([^']*\\)?eve' from") { 'y' } else { 'n' }; Write-Host "$Prompt -> $a"; $a }
$o = & .\Users.ps1 -Readme auto -Apply *>&1 | Out-String; Remove-Item function:global:Read-Host; [regex]::Matches($o, '.*\[y/N\] -> .') | ForEach-Object { "      $($_.Value.Trim())" }
CheckIt 'mallory is deleted' (-not (Get-ADUser -Filter "SamAccountName -eq 'mallory'")); CheckIt 'eve is no admin any more' (@(Get-ADGroupMember 'Domain Admins').SamAccountName -notcontains 'eve'); CheckIt 'bob stays' ([bool](Get-ADUser bob))
$o = & .\Harden.ps1 -DryRun -CriticalService AD, DNS *>&1 | Out-String; CheckIt 'preview of Harden' ($o -match 'Next steps')
$o = & .\Harden.ps1 -CriticalService AD, DNS *>&1 | Out-String; $o | Set-Content C:\t\dcharden.txt; CheckIt 'Harden runs to the end' ($o -match 'Next steps') "$(([regex]::Matches($o, 'FAILED')).Count) FAILED lines"
gpupdate.exe /force | Out-Null; Start-Sleep 20; $p = Get-ADDefaultDomainPasswordPolicy; CheckIt 'domain password rules' ($p.MinPasswordLength -ge 10 -and $p.LockoutThreshold -gt 0) "length $($p.MinPasswordLength), lockout $($p.LockoutThreshold)"
$b = (Get-ChildItem $d, C:\ProgramData -Directory -Filter 'CP-Backup-*' -ErrorAction SilentlyContinue | Select-Object -Last 1).FullName; CheckIt 'copy of the domain policies' (Test-Path "$b\domain-GPOs") $b
[regex]::Matches($o, '(?m)^\s*(WARNING|FAILED).*$') | ForEach-Object { "      Harden: $($_.Value.Trim())" }
function State([string]$w) { Clear-DnsClientCache; $q = Get-ADDefaultDomainPasswordPolicy; $r = [pscustomobject]@{ Srv = [bool](Resolve-DnsName '_ldap._tcp.dc._msdcs.corp.internal' -Type SRV -ErrorAction SilentlyContinue | Where-Object Type -eq 'SRV'); Len = $q.MinPasswordLength; Lock = $q.LockoutThreshold; Outside = [bool](Resolve-DnsName example.com -ErrorAction SilentlyContinue); Diag = (dcdiag.exe /q | Out-String).Trim() -replace '\s+', ' ' }; Write-Host "STATE $w : finds itself $($r.Srv), length $($r.Len), lockout $($r.Lock), internet names $($r.Outside), dcdiag [$($r.Diag)]"; $r }
$null = State 'after Harden'; $if = (Get-NetAdapter | Where-Object Status -eq Up | Select-Object -First 1).InterfaceIndex
Get-DnsClientServerAddress | Where-Object ServerAddresses | ForEach-Object { "      name servers before: $($_.InterfaceIndex) $($_.InterfaceAlias) $($_.ServerAddresses -join ',')" }
Set-DnsClientServerAddress -InterfaceIndex $if -ServerAddresses 10.0.2.3, 'fec0:0:0:ffff::1'; Set-ADDefaultDomainPasswordPolicy corp.internal -MinPasswordLength 3; gpupdate.exe /force | Out-Null; Start-Sleep 20
$s = State 'foreign name server planted'; CheckIt '(plant) it does not find itself any more' (-not $s.Srv) "policy applied anyway: $($s.Len -eq 14)"
Set-DnsClientServerAddress -InterfaceIndex $if -ServerAddresses 127.0.0.1, ::1; Clear-DnsClientCache; ipconfig.exe /registerdns | Out-Null; nltest.exe /dsregdns | Out-Null; gpupdate.exe /force | Out-Null; Start-Sleep 20
$s = State 'after the fix of the checklist'; CheckIt 'it finds itself again' $s.Srv; CheckIt 'the policy is applied again' ($s.Len -eq 14); CheckIt 'internet names still work' $s.Outside
"TOTAL dc scripts $bad failed of $all"
