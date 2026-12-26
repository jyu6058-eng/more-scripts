# Windows Server 2022 · Original playbook kit

Start with [the server kit selector](../START-SERVER-2022.md). The script commands on this page are for the original `cp-windows/windows-server` kit. For the separate bundled kit, use [its own instructions](https://github.com/jyu6058-eng/cyberpatriot-script-tests/blob/codex-version/windows-server-2022/README.md). The service tests below are useful with either kit.

Read the [practice safeguards](../AGENTS.md#stop-conditions), [server forensics guide](forensics-server-2022.md) and [server checklist](categories-server-2022.md) before changing anything.

## 1. Review risk first

The operator owns approval and runs commands locally. Inspection can proceed while a decision is pending. Before a proposed change, identify the requirement, affected clients, protected backup, recovery path and a test. Use individual decisions for identity, access, service, firewall, software, policy and restart changes. A set of unrelated changes needs separate decisions.

For example, if an unexpected administrator appears in a group, confirm whether a service, task or role uses it before proposing a membership change. If you lack evidence, record it as open. Preserve a second administrative session.

The checklist tags indicate review priority. A tag never authorizes an unattended edit. Domain-wide changes need an isolated lab domain and a coordinated recovery plan.

## 2. Which server is this?

```powershell
Get-CimInstance Win32_ComputerSystem | Format-List Name,Domain,DomainRole,Model   # DomainRole 2 = alone, 3 = member of a domain, 4 or 5 = domain controller
Get-CimInstance Win32_OperatingSystem | Format-List Caption,BuildNumber           # Server 2022 = 20348
Get-WindowsFeature | Where-Object { $_.Installed -and $_.FeatureType -eq 'Role' } | Format-Table Name,DisplayName
Get-NetTCPConnection -State Listen | Sort-Object LocalPort | Format-Table LocalAddress,LocalPort,@{n='Program';e={(Get-Process -Id $_.OwningProcess).Name}}
```

**On a domain controller**, review domain accounts through the AD tools. Identify the effective password and lockout policies and the Group Policy objects that actually apply. Check inheritance, scope and any fine-grained password policy before deciding where a change belongs. A local edit may be overwritten.

## 3. Original kit commands

Use a clean `C:\cp` directory. Record the exact revision of each source.

| Files | From |
|---|---|
| `Read-Readme.ps1`, `Audit.ps1`, `Users.ps1`, `Harden.ps1` | [cp-windows/windows-server](https://github.com/jyu6058-eng/cp-windows/tree/main/windows-server) |
| `Update.ps1` | [matching Update.ps1](https://github.com/jyu6058-eng/cyberpatriot-script-tests/blob/codex-version/scripts/Update.ps1) |

The other set has scripts with the same names (`Audit.ps1`, `Users.ps1`, `Harden.ps1`). **Do not mix them up:** on a server use those of `cp-windows`. Its `Read-Readme.ps1` must lie next to `Users.ps1`.

Start 64-bit Windows PowerShell as administrator with `powershell.exe -NoProfile`. Run `Set-Location -LiteralPath C:\cp -ErrorAction Stop` and compare the files with the table. Use the lab's permitted execution policy. Keep generated lists, reports and recovery material in this guest. The original kit has its own password-file behavior. Avoid optional resets.

| Step | Command | What to check |
|---|---|---|
| a | `.\Read-Readme.ps1` | Writes extracted lists. Check every name and service against the lab README. |
| b | `.\Audit.ps1` | Review the Desktop report privately. Keep screen output out of transcripts. |
| c | [Forensics](forensics-server-2022.md) | Preserve the sources of each conclusion before cleanup. |
| d | `.\Users.ps1 -Readme auto` | no, shows what it would do |
| e | `.\Users.ps1 -Readme auto -Apply` | yes, after your questions to the user |
| f | `.\Harden.ps1 -DryRun -CriticalService LIST` | no |
| g | `.\Harden.ps1 -CriticalService LIST` | yes. Ask once, with the short list from step f |
| h | Approved restart, then `.\Audit.ps1 -Quick` | Confirm fresh sign-in and retest the required client workflows. |
| i | `.\Update.ps1`, then `.\Update.ps1 -Apply` | the second one, slow, near the end |

- `LIST` are the critical services of the README: `RDP`, `SMB`, `IIS`, `FTP`, `DNS`, `DHCP`, `AD`, `Print`, `SSH`, `SQL`, `WinRM`, `SNMP`, `SMTP`, separated by commas. On a domain controller always add `AD,DNS`.
  An unknown name stops the script before it changes anything. Protect that service by hand.
- Read the last lines of `Harden.ps1` every time. Every `WARNING` and `FAILED` line is work for you. On a domain controller the good line is "the domain and the Default Domain Policy both hold the new password and lockout rules". If it is missing, or if
  you read "still wrong" or "not being applied", go to checklist part 2, "the old ones are back", then part 4, first entry.
- If `Read-Readme.ps1` stops (exit code 2 or 3), read its message. Then write the lists yourself into `C:\cp\users.txt` (`[admins]`, `[users]`, one name per line, `(you)` behind your own) and use `-ListFile C:\cp\users.txt` instead of `-Readme auto`.
- README only as a web page: ask the user before you use `-AllowOnline`.

**No keyboard?** `Users.ps1 -Apply` and `Update.ps1 -Apply` ask questions. Do not replace `Read-Host` and do not feed answers in. Give the user the exact command.
They run it in their own administrator window and answer each question there. Or make one approved change by hand with the command from the checklist.

**Credentials and confirmations.** Use an approved local account-management prompt. Never put passwords in command arguments or suppress confirmations to accommodate a noninteractive session. Verify each approved change independently.

`Harden.ps1` does not ask anything. Therefore `-DryRun` first, and one question to the user.

## 4. Critical services: test before, after every step, after the restart

Write down the result of each test in step 2 of `AGENTS.md`, then repeat it after d to i and after every part of the checklist.

| Service | Test on the server | The better test |
|---|---|---|
| Active Directory | `dcdiag.exe /q` (no output is good), `nltest.exe /dsgetdc:DOMAIN` | an ordinary user signs in |
| DNS | `Resolve-DnsName NAME -Server 127.0.0.1`, inside and outside | from another computer |
| DHCP | `Get-DhcpServerv4ScopeStatistics` | another computer gets an address |
| IIS | `(Invoke-WebRequest http://localhost/PAGE -UseBasicParsing).StatusCode` | every site with its real name |
| FTP | `Test-NetConnection localhost -Port 21` | sign in, upload, download |
| Shares | `Get-SmbShare`, `Test-Path \\localhost\SHARE` | an authorized user opens and saves a file |
| Remote Desktop | `Test-NetConnection localhost -Port 3389` | a new connection while the old one stays |
| Printing | `Get-Service Spooler`, `Get-Printer` | a test page |
| SQL Server | `sqlcmd.exe -S . -E -Q "SELECT 1"` | the program that uses it |
| Mail | `Test-NetConnection localhost -Port 25` | send and receive a message |
| Certificates | `certutil.exe -ping` | request a certificate |

A test on the server itself does not notice a closed firewall. If there is no second computer, ask the user to try, or read the rules: is the port open in `Get-NetFirewallPortFilter`?

## 5. By hand: the checklist

Go through `playbook/categories-server-2022.md` from top to bottom, first the parts whose role is installed. Entries marked **(H)** are not covered by any script: most missed points are there.
Record each `[!]` and `[?]` as verified, required, harmless with evidence, or open on the [run sheet](../RUN-SHEET.md). A question awaiting an answer remains open.

## 6. Going back

- `C:\agent-backup` holds your copies. `Harden.ps1` makes a folder `CP-Backup-DATE` on the Desktop (policy, audit rules, firewall, Defender, registry keys, the files of each domain policy).
- Security policy: `secedit.exe /configure /db C:\agent-backup\undo.sdb /cfg "FOLDER\secpol-before.inf"`. Audit policy: `auditpol.exe /restore /file:"FOLDER\auditpol-before.csv"`.
- Web server: `Restore-WebConfiguration -Name agent`. Firewall: `netsh.exe advfirewall import FILE`. Group policies: `Restore-GPO -Name NAME -Path C:\agent-backup`.
- A deleted account comes back with a **new** number (SID): its rights are lost. That is why deleting is a question.
- If a domain controller fails, stop, record the exact change and use the recovery plan for the entire isolated lab domain. Avoid rolling one controller back independently.

## 7. At the end

The report of `AGENTS.md`, and three lists more: questions the user answered with no, questions without an answer, and entries of the checklist you left out because the role is not installed.
