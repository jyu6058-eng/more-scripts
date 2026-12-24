# Follows playbook/server-2022.md like an agent without a keyboard
$ProgressPreference = 'SilentlyContinue'; $bad = 0; $all = 0
function CheckIt([string]$w, [bool]$ok, [string]$n = '') { $script:all++; if (-not $ok) { $script:bad++ }; "$(if ($ok) { 'PASS' } else { 'FAIL' }) guide: $w  $n" }
Set-Location C:\cp; $me = $env:USERNAME; $d = [Environment]::GetFolderPath('Desktop')
$pw = ConvertTo-SecureString 'Plant!Pass2026x' -AsPlainText -Force; foreach ($n in 'mallory', 'eve', 'bob') { New-LocalUser $n -Password $pw | Out-Null; Add-LocalGroupMember -SID S-1-5-32-545 -Member $n }; Add-LocalGroupMember -SID S-1-5-32-544 -Member eve
CheckIt '(plant) the accounts are there' (@(Get-LocalUser mallory, eve, bob -ErrorAction SilentlyContinue).Count -eq 3 -and [bool]((Get-LocalGroupMember -SID S-1-5-32-544).Name -match '\\eve$'))
"<html><body><h2>Authorized Administrators:</h2><pre>$me (you)`n   password: x`n</pre><h2>Authorized Users:</h2><pre>eve`nbob`n</pre><h2>Critical Services:</h2><ul><li>IIS</li><li>Remote Desktop</li></ul></body></html>" | Set-Content "$d\README.html"
$o = & .\Read-Readme.ps1 *>&1 | Out-String; $rc = $LASTEXITCODE; $o | Set-Content C:\cp\a.txt; CheckIt 'a Read-Readme reads the lists' ($rc -eq 0 -and $o -match 'eve' -and $o -match 'IIS') "exit $rc"
$o = & .\Audit.ps1 -Quick *>&1 | Out-String; CheckIt 'b Audit makes a report' (@(Get-ChildItem "$d\CP-Audit-*.txt").Count -gt 0) "$(([regex]::Matches($o, '\[!\]')).Count) findings"
$o = & .\Users.ps1 -Readme auto *>&1 | Out-String; CheckIt 'd the preview changes nothing' ([bool](Get-LocalUser mallory -ErrorAction SilentlyContinue) -and $o -match 'mallory')
function global:Read-Host([string]$Prompt) { $a = if ($Prompt -match "Delete local user '(mallory|oldadmin)'|Remove '([^']*\\)?eve' from") { 'y' } else { 'n' }; Write-Host "$Prompt -> $a"; $a }
$o = & .\Users.ps1 -Readme auto -Apply *>&1 | Out-String; Remove-Item function:global:Read-Host; $o | Set-Content C:\cp\e.txt
CheckIt 'e mallory is deleted, as allowed' (-not (Get-LocalUser mallory -ErrorAction SilentlyContinue)); CheckIt 'e eve is no admin any more' (-not ((Get-LocalGroupMember -SID S-1-5-32-544).Name -match '\\eve$')); CheckIt 'e everything else was answered with no' ([bool](Get-LocalUser bob) -and $o -match '-> n')
[regex]::Matches($o, '.*\[y/N\] -> .') | ForEach-Object { "      $($_.Value.Trim())" }
$o = & .\Harden.ps1 -DryRun -CriticalService IIS, RDP *>&1 | Out-String; CheckIt 'f the preview of Harden runs to the end' ($o -match 'Next steps')
$o = & .\Harden.ps1 -CriticalService Unknown *>&1 | Out-String; CheckIt 'f an unknown service stops Harden' ($o -match 'Nothing was changed')
$o = & .\Harden.ps1 -CriticalService IIS, RDP *>&1 | Out-String; CheckIt 'g Harden runs to the end' ($o -match 'Next steps') "$(([regex]::Matches($o, 'FAILED')).Count) FAILED lines"
CheckIt 'g IIS still answers' ((Invoke-WebRequest http://localhost -UseBasicParsing).StatusCode -eq 200); CheckIt 'g Remote Desktop still listens' ((Test-NetConnection localhost -Port 3389 -WarningAction SilentlyContinue).TcpTestSucceeded)
$o = net.exe accounts | Out-String; CheckIt 'g password rules are set' ($o -match 'Minimum password length:\s+1\d')
$b = (Get-ChildItem $d -Directory -Filter 'CP-Backup-*' | Select-Object -Last 1).FullName; CheckIt '6 the backup files of the guide exist' ((Test-Path "$b\secpol-before.inf") -and (Test-Path "$b\auditpol-before.csv")) $b
secedit.exe /configure /db C:\cp\undo.sdb /cfg "$b\secpol-before.inf" /quiet; $o = net.exe accounts | Out-String; CheckIt '6 going back works' ($o -notmatch 'Minimum password length:\s+1\d')
auditpol.exe /restore /file:"$b\auditpol-before.csv" | Out-Null; CheckIt '6 audit rules can be restored' ($LASTEXITCODE -eq 0)
$o = & .\Update.ps1 -SkipWindows *>&1 | Out-String; CheckIt 'i the preview of Update runs' ($o -match 'PREVIEW ONLY')
"TOTAL guide $bad failed of $all"
