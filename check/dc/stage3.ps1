param([string]$o)
$ProgressPreference = 'SilentlyContinue'; Start-Transcript C:\t\stage3.txt
Import-Module ActiveDirectory, GroupPolicy
Install-WindowsFeature ADCS-Cert-Authority -IncludeManagementTools | Out-Null
Install-AdcsCertificationAuthority -CAType EnterpriseRootCA -Force -ErrorAction Continue | Out-String
Add-DnsServerPrimaryZone test.example -ReplicationScope Domain; Add-DnsServerResourceRecordA -ZoneName test.example -Name agenttest -IPv4Address 10.9.9.9
Start-Service DHCPServer; Add-DhcpServerInDC -ErrorAction Continue; Add-DhcpServerv4Scope -Name t -StartRange 10.9.9.10 -EndRange 10.9.9.20 -SubnetMask 255.255.255.0
$pw = ConvertTo-SecureString 'Plant!Pass2026x' -AsPlainText -Force
foreach ($n in 'agenttest', 'planted', 'helper') { New-ADUser $n -AccountPassword $pw -Enabled $true }
New-Item C:\testshare -ItemType Directory -Force | Out-Null; New-SmbShare testshare -Path C:\testshare -FullAccess Everyone | Out-Null
powershell -NoProfile -ExecutionPolicy Bypass -File C:\t\repo\check\check.ps1 -Out C:\t -DC
powershell -NoProfile -ExecutionPolicy Bypass -File C:\t\fixes.ps1 | Tee-Object C:\t\fixes.txt
Stop-Transcript
