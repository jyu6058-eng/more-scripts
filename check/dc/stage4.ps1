# after the last restart: does the domain controller still work?
$ProgressPreference = 'SilentlyContinue'; $o = "$((Get-Volume | Where-Object FileSystemLabel -eq 'RESULT').DriveLetter):\"; Disable-ScheduledTask stage4 | Out-Null
foreach ($i in 1..40) { try { Get-ADDomain -ErrorAction Stop | Out-Null; if (Test-Path \\localhost\SYSVOL\corp.internal) { break } } catch { }; Start-Sleep 10 }
Start-Sleep 150
$l = @("RESTART dcdiag [$((dcdiag.exe /q | Out-String).Trim() -replace '\s+', ' ')]", "RESTART nltest $(if (nltest.exe /dsgetdc:corp.internal | Select-String 'successfully') { 'ok' } else { 'FAILED' })")
$l += "RESTART services: $((Get-Service NTDS, ADWS, DNS, Kdc, Netlogon, DFSR | ForEach-Object { "$($_.Name)=$($_.Status)" }) -join ' ')"
Add-Type -AssemblyName System.DirectoryServices.AccountManagement; $c = New-Object DirectoryServices.AccountManagement.PrincipalContext 'Domain', 'corp.internal'
$l += "RESTART sign-in of bob: $($c.ValidateCredentials('bob', 'Plant!Pass2026x')), with a wrong password: $(try { $c.ValidateCredentials('bob', 'wrong') } catch { $_.Exception.InnerException.Message })"
$q = Get-ADDefaultDomainPasswordPolicy; $l += "RESTART password rules: length $($q.MinPasswordLength), lockout $($q.LockoutThreshold)"
$l += "RESTART names: inside $([bool](Resolve-DnsName dc1.corp.internal -Server 127.0.0.1 -ErrorAction SilentlyContinue)) outside $([bool](Resolve-DnsName example.com -Server 127.0.0.1 -ErrorAction SilentlyContinue))"
$l | Set-Content C:\t\after.txt; Copy-Item C:\t\*.txt $o -Force; Start-Sleep 3; Stop-Computer -Force
