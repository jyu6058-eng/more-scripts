# Forensics questions on Windows Server 2022

The rules of `playbook/forensics.md` hold: before any change, an answer needs a source in the image, confirm it a second way, exactly the format of the question, no guessing.
Windows PowerShell as administrator. The questions are usually `Forensics Question N.txt` on the Desktop.

## Save this first

```powershell
New-Item C:\agent-backup\evidence -ItemType Directory -Force | Out-Null
foreach ($l in 'Security','System','Application','Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-TaskScheduler/Operational','Microsoft-Windows-Windows Defender/Operational') { wevtutil.exe epl $l "C:\agent-backup\evidence\$($l -replace '[/ ]','_').evtx" }
Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine,CreationDate | Export-Csv C:\agent-backup\evidence\processes.csv -NoTypeInformation
Get-NetTCPConnection | Export-Csv C:\agent-backup\evidence\connections.csv -NoTypeInformation
```

## Who and when

- **an account and its number (SID)**: `Get-LocalUser NAME | Format-List *`; DC: `Get-ADUser NAME -Properties *`; a number to a name: `([Security.Principal.SecurityIdentifier]'S-1-5-...').Translate([Security.Principal.NTAccount]).Value`
- **who created, changed or deleted an account**: `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4720,4722,4724,4725,4726,4738} -ErrorAction SilentlyContinue | Format-List TimeCreated,Id,Message`
- **who was put into a group**: Id 4728 (global), 4732 (local), 4756 (universal); taken out: 4729, 4733, 4757
- **who signed in, from where**: Id 4624 (`Logon Type` 2 at the keyboard, 3 over the network, 5 service, 10 Remote Desktop), failed 4625, on a DC also 4768, 4769, 4771, 4776
- **only the interesting fields**: `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624} -MaxEvents 200 | ForEach-Object { "$($_.TimeCreated) $($_.Properties[5].Value) type $($_.Properties[8].Value) from $($_.Properties[18].Value)" }`
- **Remote Desktop**: `Get-WinEvent -LogName 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' -MaxEvents 20 | Format-List TimeCreated,Id,Message` (21 sign-in, 24 disconnected, 25 connected again)
- **log cleared**: Security 1102, System 104. **Clock changed**: Security 4616
- **a deleted account in a domain**: `Get-ADObject -Filter 'isDeleted -eq $true' -IncludeDeletedObjects -Properties sAMAccountName,whenChanged,lastKnownParent | Format-List`
- **whose home folder**: `Get-CimInstance Win32_UserProfile | Format-Table LocalPath,SID,LastUseTime`: also for accounts that are gone

## Files

- **by name, type, size, date**: `Get-ChildItem C:\ -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*word*' -and $_.Length -gt 1MB } | Select-Object FullName,Length,CreationTime,LastWriteTime`
- **owner**: `(Get-Acl FILE).Owner`; all files of somebody: `cmd.exe /c dir C:\Users /q /s /a`
- **a hash**: `Get-FileHash FILE -Algorithm MD5` (or `SHA1`, `SHA256`); the length tells the kind: 32, 40, 64 characters
- **a file with a known hash**: `Get-ChildItem C:\Users -Recurse -File -Force -ErrorAction SilentlyContinue | Get-FileHash -Algorithm MD5 | Where-Object Hash -eq 'HASH'`
- **hidden data**: `Get-ChildItem C:\Users -Recurse -File -Force -ErrorAction SilentlyContinue | Get-Item -Stream * -ErrorAction SilentlyContinue | Where-Object Stream -notin ':$DATA','Zone.Identifier' | Select-Object FileName,Stream,Length`, then `Get-Content FILE -Stream NAME`
- **where was it downloaded from**: `Get-Content FILE -Stream Zone.Identifier`
- **the first bytes** (a picture that is a ZIP): `Format-Hex FILE | Select-Object -First 3`
- **a deleted file**: `Get-ChildItem 'C:\$Recycle.Bin' -Recurse -Force -ErrorAction SilentlyContinue`: `$R...` is the content, `$I...` holds the old path; older versions: `vssadmin.exe list shadows`
- **the last opened files**: `Get-ChildItem C:\Users\NAME\AppData\Roaming\Microsoft\Windows\Recent -Force`

## Programs and malware

- **what runs, who started it**: `Get-CimInstance Win32_Process | Format-Table ProcessId,ParentProcessId,Name,CommandLine -Wrap`
- **who listens on a port**: `Get-NetTCPConnection -LocalPort PORT -State Listen | ForEach-Object { Get-Process -Id $_.OwningProcess | Select-Object Id,Name,Path }`
- **the other side of a backdoor**: `Get-NetTCPConnection -State Established,SynSent -ErrorAction SilentlyContinue | Format-Table LocalPort,RemoteAddress,RemotePort,OwningProcess`, otherwise in the script or program itself
- **readable text in a program**: `[regex]::Matches([Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes('FILE')),'[ -~]{6,}') | ForEach-Object Value | Select-String 'http|\d+\.\d+\.\d+\.\d+'`
- **Base64 in a command** (`-enc`): `[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('TEXT'))`
- **which commands were typed**: `Get-Content C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt -ErrorAction SilentlyContinue`; scripts that ran: `Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational';Id=4104} -MaxEvents 20 -ErrorAction SilentlyContinue | Format-List TimeCreated,Message`
- **when a service or task was installed**: System 7045, Security 4697; task: `(Get-ScheduledTask NAME).Date`, Security 4698, files in `C:\Windows\System32\Tasks`
- **was it started**: `Get-ChildItem C:\Windows\Prefetch -ErrorAction SilentlyContinue` (often off on servers)
- **what Defender found**: `Get-MpThreatDetection | Format-List InitialDetectionTime,Resources`
- **USB sticks**: `Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR\*\* -ErrorAction SilentlyContinue | Select-Object FriendlyName,PSChildName`

## Roles

- **IIS**: `Get-ChildItem C:\inetpub\logs\LogFiles -Recurse -Filter *.log | Select-String 'cmd=|\.\./|union.*select|\.aspx'`; the times in it are UTC. Which site is which folder `W3SVC1`: the number in `Get-Website`
- **DNS**: records with `Get-DnsServerResourceRecord -ZoneName ZONE`, a text record: `-RRType Txt` and `$_.RecordData.DescriptiveText`
- **DHCP**: `Get-DhcpServerv4Lease -ScopeId SCOPE | Format-Table IPAddress,HostName,ClientId,LeaseExpiryTime`, logs `C:\Windows\System32\dhcp\DhcpSrvLog-*.log`
- **Group Policy**: when and what: `Get-GPO -All | Sort-Object ModificationTime`, `Get-GPOReport -Name NAME -ReportType Xml`
- **Active Directory**: when created: `Get-ADUser NAME -Properties whenCreated,whenChanged,LastLogonDate`; what changed when: `repadmin.exe /showobjmeta localhost "DN OF THE OBJECT"`
- **shares**: opened files right now: `Get-SmbOpenFile`, `Get-SmbSession`
- **SQL Server**: `sqlcmd.exe -S . -E -Q "SELECT name,create_date FROM sys.databases"`, the log: `EXEC sp_readerrorlog`
- **certificates**: `Get-ChildItem Cert:\LocalMachine -Recurse | Where-Object Subject -match 'WORD' | Format-List Subject,Issuer,Thumbprint,SerialNumber,NotAfter`

## Traps

- Times: Event Viewer shows local time, IIS logs UTC. Write the time zone down, and use the one the question asks for.
- `Get-WinEvent` with no result reports an error: that means "none found", not "broken". Without `-MaxEvents` or a filter it can run for a very long time.
- A search through the whole disk takes minutes. Search `C:\Users`, `C:\inetpub` and the shares first.
- Two accounts with almost the same name (`admin`, `adm1n`), a normal file name in the wrong folder (`svchost.exe` outside `System32`).
- A question about something that you would remove: answer it first, then ask for the removal.
