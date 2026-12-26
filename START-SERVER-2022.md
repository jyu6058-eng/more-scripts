# Windows Server 2022 setup

Confirm this is an authorized [practice VM](README.md#practice-boundary). Follow [the isolation and snapshot steps](START.md#1-prepare-a-clean-starting-point). Identify the guest and its role in a new 64-bit Windows PowerShell session opened with `powershell.exe -NoProfile`.

```powershell
Get-CimInstance Win32_OperatingSystem | Format-List Caption,BuildNumber
Get-CimInstance Win32_ComputerSystem | Format-List Model,DomainRole
```

For Server 2022 expect build 20348. DomainRole 2 means standalone, 3 means member server, and 4 or 5 means domain controller. On a domain controller, confirm the whole lab domain is isolated and has a recovery plan before any change. A single VM snapshot may be insufficient for a multi-machine domain.

## Pick one kit

Both kits contain files called `Users.ps1` and `Harden.ps1`. Their parameters and recovery behavior differ. Put one kit in a new `C:\cp` folder. Never merge the two directories.

| Kit | Files to copy from a trusted computer | First preview |
|---|---|---|
| Original server playbook | `Read-Readme.ps1`, `Audit.ps1`, `Users.ps1` and `Harden.ps1` from [cp-windows/windows-server](https://github.com/jyu6058-eng/cp-windows/tree/main/windows-server), plus [Update.ps1](https://github.com/jyu6058-eng/cyberpatriot-script-tests/blob/codex-version/scripts/Update.ps1) | `.\Read-Readme.ps1`, then `.\Users.ps1 -Readme auto`. Follow [the server guide](playbook/server-2022.md). |
| Codex version of the bundled Server 2022 scripts | The contents of [windows-server-2022/scripts](https://github.com/jyu6058-eng/cyberpatriot-script-tests/tree/codex-version/windows-server-2022/scripts) and [the blank user list](examples/users.example.txt) | Prepare `users.txt`, then `.\Users.ps1 -ListFile .\users.txt`. Follow the [bundled kit instructions](https://github.com/jyu6058-eng/cyberpatriot-script-tests/blob/codex-version/windows-server-2022/README.md). |

In the bundled kit, account recovery is encrypted under the operator's Windows profile. Its `Users.ps1` requires a local list file. The original server guide's `-Readme auto` and `-CriticalService` examples belong to the original kit.

## Before changing anything

1. Open the [run sheet](RUN-SHEET.md). Record the kit, exact version, role, snapshot and independent console login. Keep the original image README visible.
2. Complete [server forensics](playbook/forensics-server-2022.md) and the [baseline service checks](playbook/server-2022.md#4-critical-services-test-before-after-every-step-after-the-restart).
3. Run `.\Audit.ps1`. Preview the accounts using your kit and read `.\Harden.ps1 -DryRun` before deciding on any apply step. If scripts are blocked, ask the lab owner about the approved signing or execution policy.
4. Use the [manual checklist](playbook/categories-server-2022.md) to investigate omissions. Approve changes individually, repeat each service test, and log the result. Record unresolved items as open.

For an optional second opinion use [assisted review](START.md#3-optional-assisted-review). Keep the assistant outside the guest and enter all passwords yourself.
