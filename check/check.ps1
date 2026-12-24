# Runs or checks every command of the Server 2022 pages. Only for a throwaway machine.
param([string]$Out = 'out', [switch]$DC)
$ErrorActionPreference = 'Continue'; $ProgressPreference = 'SilentlyContinue'; $WarningPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Force $Out | Out-Null
$root = Split-Path $PSScriptRoot
Import-Module WebAdministration, ActiveDirectory, GroupPolicy, DnsServer, DhcpServer -ErrorAction SilentlyContinue
$items = @()
foreach ($f in 'categories-server-2022.md', 'forensics-server-2022.md', 'server-2022.md') {
    $title = ''; $code = $false; $block = @()
    foreach ($l in [IO.File]::ReadAllLines("$root\playbook\$f", [Text.Encoding]::UTF8)) {
        if ($l -match '^```') { if ($code -and $block) { $items += [pscustomobject]@{ File = $f; Title = $title; Kind = 'block'; Cmd = ($block -join "`n") } }; $code = -not $code; $block = @(); continue }
        if ($code) { $block += $l; continue }
        if ($l -match '^(#+ |- \*\*)') { $title = $l -replace '\*\*|^#+ |^- ' }
        $kind = if ($l -match '^\s+- (find|fix|check|risk):') { $Matches[1] } elseif ($f -like 'forensics*') { 'find' } else { 'text' }
        foreach ($m in [regex]::Matches($l, '`([^`]+)`')) { $items += [pscustomobject]@{ File = $f; Title = $title; Kind = $kind; Cmd = $m.Groups[1].Value } }
    }
}
$isCmd = '^\s*(\(*[A-Z][a-z]+-[A-Z]\w+|\(+Get|\(Invoke|[a-z0-9]+\.exe|foreach|\$|\[[A-Z]|''|New-Item)'
$items = @($items | Where-Object { $_.Kind -eq 'block' -or $_.Cmd -match $isCmd } | Where-Object { $_.Cmd -notmatch '^(Update|Users|Audit|Harden|Read-Readme)\.ps1|^\[(do|ask|!|\?)' })
function Fill([string]$c) {
    $dn = if ($DC) { (Get-ADDomain).DistinguishedName } else { 'DC=corp,DC=example' }
    $c = $c -replace 'DC=corp,DC=example', $dn -replace 'S-1-5-\.\.\.', 'S-1-5-32-544' -replace '"DN OF THE OBJECT"', "`"$dn`""
    $c = $c -creplace 'ZONE', 'test.example' -creplace 'SITE', 'Default Web Site' -creplace 'FOLDER', 'C:\inetpub\wwwroot' -creplace 'SCOPE', '10.9.9.0' -creplace 'ADDRESS', '10.9.9.1' -creplace '\\\\localhost\\SHARE', '\\localhost\testshare'
    $c = $c -creplace 'DOMAIN\b', $(if ($DC) { (Get-ADDomain).DNSRoot } else { 'corp.example' }) -creplace '\bFILE\b', 'C:\agent-backup\probe.txt' -creplace "'HASH'", "'0'" -creplace "'WORD'", "'Microsoft'" -creplace '\bPORT\b', '445' -creplace '/PAGE', '/' -creplace "'TEXT'", "'dABlAHMAdAA='"
    if ($script:sql) { $c = $c -replace 'sqlcmd\.exe -S \. ', 'sqlcmd.exe -S "(localdb)\MSSQLLocalDB" ' }
    return ($c -creplace '\bNAME\b', 'agenttest')
}
New-Item -ItemType Directory -Force C:\agent-backup | Out-Null; 'probe http://1.2.3.4/x and more text' | Set-Content C:\agent-backup\probe.txt; 'x' | Set-Content C:\agent-backup\probe.txt:hid
$script:sql = $false; if (Get-Command sqllocaldb.exe -ErrorAction SilentlyContinue) { sqllocaldb.exe start MSSQLLocalDB | Out-Null; $script:sql = $LASTEXITCODE -eq 0 }
$log = New-Object System.Collections.Generic.List[string]; $bad = 0; $run = 0
foreach ($i in $items) {
    $c = Fill $i.Cmd; $tok = $null; $err = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput($c, [ref]$tok, [ref]$err)
    $why = @()
    if ($err) { $why += "PARSE: $($err[0].Message)" }
    foreach ($ca in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true)) {
        $n = $ca.GetCommandName(); if (-not $n) { continue }
        $cmd = Get-Command $n -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $cmd) { if ($n -notmatch '\\') { $why += "NOT FOUND: $n" }; continue }
        if ($cmd.CommandType -eq 'Alias') { $cmd = $cmd.ResolvedCommand }
        if ($cmd.CommandType -in 'Cmdlet', 'Function') {
            foreach ($p in $ca.CommandElements | Where-Object { $_ -is [Management.Automation.Language.CommandParameterAst] }) {
                $pn = $p.ParameterName; $names = @($cmd.Parameters.Values | ForEach-Object { $_.Name; $_.Aliases })
                if ($names -notcontains $pn -and @($cmd.Parameters.Keys | Where-Object { $_ -like "$pn*" }).Count -ne 1) { $dyn = $cmd.Parameters.Count -eq 0; if (-not $dyn) { $why += "PARAMETER: $n -$pn" } }
            }
        }
    }
    $state = 'read'; $text = ''
    if (-not $why -and ($i.Kind -in 'find', 'check', 'block') -and $c -notmatch 'dcdiag|sfc\.exe|/scannow|runas|Remove-|Read-Host|Set-|Restart-|Stop-|hiddenmode|mysql\.exe|config\.inc\.php|\.torrent|cmd\.exe /c dir|like .\*word|Hash -eq|^Get-WinEvent$|^svchost') {
        $run++
        $ps = [powershell]::Create(); [void]$ps.AddScript("Import-Module WebAdministration,ActiveDirectory -ErrorAction SilentlyContinue; `$ProgressPreference='SilentlyContinue'; & { $c`n} | Out-String -Width 220")
        $h = $ps.BeginInvoke()
        if ($h.AsyncWaitHandle.WaitOne(90000)) {
            try { $o = $ps.EndInvoke($h) } catch { $o = @(); $why += "STOPPED: $($_.Exception.InnerException.Message)" }
            $state = 'ran'; $text = (("$o" -split "`r?`n" | Where-Object { $_.Trim() }) | Select-Object -First 4) -join ' ~ '
            foreach ($e in $ps.Streams.Error) { $why += "ERROR: $($e.FullyQualifiedErrorId.Split(',')[0]): $(($e.Exception.Message -replace '\s+', ' '))" }
        } else { $why += 'TIMEOUT 90 s'; $ps.Stop() }
        $ps.Dispose()
    }
    if ($why) { $bad++ }
    $log.Add("$(if ($why) { 'LOOK' } else { 'ok  ' }) $state [$($i.File.Split('-')[0])/$($i.Kind)] $($i.Title)"); $log.Add("       > $($i.Cmd -replace '\s+', ' ')")
    foreach ($w in $why | Select-Object -Unique -First 3) { $log.Add("       ! $($w.Substring(0, [Math]::Min(300, $w.Length)))") }
    if ($text) { $log.Add("       = $($text.Substring(0, [Math]::Min(330, $text.Length)))") }
}
$log.Add("TOTAL $($items.Count) commands, $run run, $bad to look at"); $log | Set-Content "$Out\check.txt" -Encoding utf8
"TOTAL $($items.Count) commands, $run run, $bad to look at"
