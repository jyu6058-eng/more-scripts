# Does a domain controller still apply domain policies after Harden.ps1? Changes the password length in the Default Domain Policy at every step
param([string]$phase = 'first')
$ProgressPreference = 'SilentlyContinue'; Import-Module ActiveDirectory; $dn = (Get-ADDomain).DistinguishedName; $g = '{31B2F340-016D-11D2-945F-00C04FB984F9}'
$p = "C:\Windows\SYSVOL\sysvol\corp.internal\Policies\$g"; $inf = "$p\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}' ExtensionDebugLevel 2 -Type DWord
function Bump([int]$n) {
    $t = [IO.File]::ReadAllText($inf) -replace 'MinimumPasswordLength\s*=\s*\d+', "MinimumPasswordLength = $n"; [IO.File]::WriteAllText($inf, $t, [Text.Encoding]::Unicode)
    $v = [int]([regex]::Match([IO.File]::ReadAllText("$p\GPT.INI"), 'Version=(\d+)').Groups[1].Value) + 1; [IO.File]::WriteAllText("$p\GPT.INI", "[General]`r`nVersion=$v`r`n", [Text.Encoding]::ASCII)
    Set-ADObject "CN=$g,CN=Policies,CN=System,$dn" -Replace @{versionNumber = $v }
}
function Try-Policy([string]$w, [int]$n) {
    Bump $n; $from = Get-Date; $o = (gpupdate.exe /force /target:computer | Out-String).Trim() -replace '\s+', ' '; Start-Sleep 8
    $l = (Get-ADDefaultDomainPasswordPolicy).MinPasswordLength; $eff = [regex]::Match((net.exe accounts | Out-String), 'length:\s+(\d+)').Groups[1].Value
    "GPO $(if ($l -eq $n) { 'APPLIED ' } else { 'NOT APPLIED' }) $w : wanted $n, domain says $l, net accounts $eff | gpupdate: $o"
    if ($l -ne $n) {
        Get-WinEvent -FilterHashtable @{LogName = 'System'; ProviderName = 'Microsoft-Windows-GroupPolicy'; StartTime = $from } -MaxEvents 6 -ErrorAction SilentlyContinue | ForEach-Object { "      system $($_.Id): $(($_.Message -replace '\s+', ' ').Substring(0, [Math]::Min(330, ($_.Message -replace '\s+', ' ').Length)))" }
        Get-WinEvent -FilterHashtable @{LogName = 'Application'; ProviderName = 'SceCli'; StartTime = $from } -MaxEvents 3 -ErrorAction SilentlyContinue | ForEach-Object { "      scecli $($_.Id): $($_.Message -replace '\s+', ' ')" }
        Get-WinEvent -FilterHashtable @{LogName = 'Microsoft-Windows-GroupPolicy/Operational'; StartTime = $from } -ErrorAction SilentlyContinue | Where-Object { $_.Level -le 3 -or $_.Id -in 4016, 5016, 5312, 5313, 7016 } | Select-Object -First 9 | ForEach-Object { "      operational $($_.Id): $(($_.Message -replace '\s+', ' ').Substring(0, [Math]::Min(260, ($_.Message -replace '\s+', ' ').Length)))" }
        $wl = "$env:windir\security\logs\winlogon.log"; if (Test-Path $wl) { Get-Content $wl -Tail 14 | Where-Object { $_.Trim() } | ForEach-Object { "      winlogon.log: $($_.Trim())" } }
    }
    [Console]::Out.Flush()
}
$me = Split-Path -Parent $PSCommandPath; Set-Location "$me\cp"; $if = (Get-NetAdapter | Where-Object Status -eq Up | Select-Object -First 1).InterfaceIndex
if ($phase -eq 'first') {
    Try-Policy 'before Harden' 8
    $o = & .\Harden.ps1 -CriticalService AD, DNS *>&1 | Out-String; "      Harden finished: $($o -match 'Next steps'), warning: $($o -match 'is not being applied')"
    "      after Harden the domain says $((Get-ADDefaultDomainPasswordPolicy).MinPasswordLength)"
    Try-Policy 'after Harden' 9
}
else {
    Try-Policy "after the restart" 10
    # one setting after the other back to what it was, until it works
    if ((Get-ADDefaultDomainPasswordPolicy).MinPasswordLength -ne 10) {
        $hp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'
        $steps = [ordered]@{
            'hardened UNC paths' = { Remove-Item $hp -Recurse -Force -ErrorAction SilentlyContinue }
            'SMB encryption' = { Set-SmbServerConfiguration -EncryptData $false -RejectUnencryptedAccess $true -Force }
            'SMB signing' = { Set-SmbServerConfiguration -RequireSecuritySignature $false -Force; Set-SmbClientConfiguration -RequireSecuritySignature $false -Force }
            'LDAP signing and binding' = { Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters LDAPServerIntegrity 1; Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters LdapEnforceChannelBinding 0 }
            'NTLM' = { Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa LmCompatibilityLevel 3; Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0 NTLMMinClientSec 536870912; Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0 NTLMMinServerSec 536870912 }
            'secure channel' = { Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters FullSecureChannelProtection 0; Restart-Service Netlogon }
            'anonymous and remote SAM' = { foreach ($n in 'RestrictAnonymous', 'RestrictAnonymousSAM', 'RestrictRemoteSAM') { Remove-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa $n -ErrorAction SilentlyContinue } }
        }
        $n = 10; foreach ($k in $steps.Keys) { $n++; & $steps[$k] 2>&1 | Out-Null; Start-Sleep 3; Try-Policy "without: $k" $n; if ((Get-ADDefaultDomainPasswordPolicy).MinPasswordLength -eq $n) { "GPO CAUSE $k"; break } }
    }
    # a foreign name server, and the fix of the checklist
    Set-DnsClientServerAddress -InterfaceIndex $if -ServerAddresses 10.0.2.3, 'fec0:0:0:ffff::1'; Clear-DnsClientCache; Try-Policy 'with a foreign name server' 20
    Set-DnsClientServerAddress -InterfaceIndex $if -ServerAddresses 127.0.0.1, ::1; Clear-DnsClientCache; ipconfig.exe /registerdns | Out-Null; nltest.exe /dsregdns | Out-Null; Try-Policy 'name server repaired' 21
}
