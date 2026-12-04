# ScriptLibrary.ps1 - the built-in scripts of the SCCM Run Scripts window (ScriptsCore.ps1, Get-BuiltInScripts).
# Dot-sourced after TenableCore.ps1: it uses New-RegTemplate, New-RegRollback and the registry helpers.
#
# Every script that changes something has three parts:
#   Detect   : prints one line, exit 1 = this server needs the fix, exit 0 = it does not.
#   Fix      : saves the old values the first time (%ProgramData%\CustomizedPatchingTool\rollback\<id>.json),
#              changes the setting, exit 0 (or 3010 when a restart is needed). It never restarts the server.
#   Rollback : puts the saved values back.
# Diagnostics are read-only (Fix only, ReadOnly = $true).
#
# Names: vulnerability fixes use the plugin name Tenable publishes (plugin IDs only where they are certain; the
# Match regex finds the other plugin variants and the names of Qualys, Rapid7 and OpenVAS). CIS settings use the
# "Ensure '<setting>' is set to '<value>'" wording of the CIS Microsoft Windows Server benchmark (the same wording
# as the Tenable compliance checks), without the section numbers, which change between benchmark versions.
# Plain ASCII on purpose.

$lib = New-Object System.Collections.Generic.List[object]
$dcOnly = "if (-not (Get-Service NTDS -ErrorAction SilentlyContinue)) { 'NOT AFFECTED: not a domain controller'; exit 0 }"
$msOnly = "if (Get-Service NTDS -ErrorAction SilentlyContinue) { 'NOT AFFECTED: domain controller (this setting is for member servers)'; exit 0 }"
$lsa = 'SYSTEM\CurrentControlSet\Control\Lsa'; $msv = "$lsa\MSV1_0"
$sys = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$exp = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
$wl = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$wks = 'SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
$srv = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
$nl = 'SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
$tcp = 'SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'; $tcp6 = 'SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters'
$pw = 'SOFTWARE\Policies\Microsoft\Windows'; $pnt = 'SOFTWARE\Policies\Microsoft\Windows NT'
$ts = "$pnt\Terminal Services"; $prn = "$pnt\Printers"; $el = "$pw\EventLog"
$def = 'SOFTWARE\Policies\Microsoft\Windows Defender'
$rdpTcp = 'SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'

# ---------------------------------------------------------------- generators
function Add-LibReg([string]$Id, [string]$Name, [string]$Category, $Set, [bool]$Reboot = $false, [string]$Guard = '', [string]$Desc = '', [string[]]$Ids = @(), [string]$Match = '', [string]$Note = '', [string]$Sev = '', [string[]]$Cves = @(), $Aliases = $null, [string]$Scope = '', [int]$Level = 0) {
    $t = New-RegTemplate $Name $Set $Reboot $Guard '' $Id
    $lib.Add(@{ Id = $Id; Name = $Name; Category = $Category; Ids = $Ids; Match = $Match; Cves = $Cves; Severity = $Sev; Description = $Desc; Aliases = $Aliases
        Detect = $t.Detect; Fix = $t.Fix; Rollback = $t.Rollback; Reboot = $Reboot; Note = $Note; Reg = @($Set); Scope = $Scope; Level = $Level })
}
# CIS: Scope 'MS' = member servers only, 'DC' = domain controllers only, '' = both.
function Add-Cis([string]$Setting, [string]$Value, $Set, [string]$Scope = '', [int]$Level = 1, [bool]$Reboot = $false, [string]$Note = '', [string]$Key = '') {
    $id = 'cis-' + $(if ($Key) { $Key } else { ConvertTo-ScriptId $Setting })
    if ($id.Length -gt 60) { $id = $id.Substring(0, 60).Trim('-') }
    $guard = switch ($Scope) { 'MS' { $msOnly } 'DC' { $dcOnly } default { '' } }
    $where = switch ($Scope) { 'MS' { 'member servers only' } 'DC' { 'domain controllers only' } default { 'member servers and domain controllers' } }
    Add-LibReg $id "Ensure '$Setting' is set to '$Value'" 'CIS hardening' $Set $Reboot $guard "CIS Microsoft Windows Server benchmark, Level $Level, $where. A Group Policy that sets the same value wins over this script." -Note $Note -Scope $Scope -Level $Level
}

# Advanced audit policy (auditpol, by subcategory GUID so it works in every Windows language).
$auditHelper = @'
function Get-AuditValue([string]$Guid) {
    $f = Join-Path $env:TEMP ('cpt-audit-' + [guid]::NewGuid().ToString('n') + '.csv')
    & auditpol.exe /backup "/file:$f" | Out-Null
    $row = @(Import-Csv -LiteralPath $f -ErrorAction SilentlyContinue | Where-Object { $_.'Subcategory GUID' -eq $Guid })[0]
    Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
    if ($row -and "$($row.'Setting Value')" -match '^\d+$') { [int]$row.'Setting Value' } else { 0 }
}
function Set-AuditValue([string]$Guid, [int]$Value) {
    & auditpol.exe /set "/subcategory:$Guid" "/success:$(if ($Value -band 1) { 'enable' } else { 'disable' })" "/failure:$(if ($Value -band 2) { 'enable' } else { 'disable' })" | Out-Null
    $LASTEXITCODE
}
function Get-AuditText([int]$Value) { switch ($Value) { 0 { 'No Auditing' } 1 { 'Success' } 2 { 'Failure' } 3 { 'Success and Failure' } } }
'@
function Add-Audit([string]$Sub, [string]$Hex, [int]$Want, [bool]$Include = $false, [string]$Scope = '', [int]$Level = 1) {
    $guid = "{0CCE$Hex-69AE-11D9-BED3-505054503030}"
    $txt = switch ($Want) { 1 { 'Success' } 2 { 'Failure' } 3 { 'Success and Failure' } }
    $val = if ($Include) { "include '$txt'" } else { "'$txt'" }
    $id = 'cis-audit-' + (ConvertTo-ScriptId $Sub)
    $guard = switch ($Scope) { 'MS' { $msOnly } 'DC' { $dcOnly } default { '' } }
    $detect = $auditHelper + "`n" + $guard + "`n" + @"
`$cur = Get-AuditValue '$guid'
if ((`$cur -band $Want) -eq $Want) { "NOT AFFECTED: $Sub is `$(Get-AuditText `$cur)"; exit 0 }
"AFFECTED: $Sub is `$(Get-AuditText `$cur) (should $(if ($Include) { 'include' } else { 'be' }) $txt)"; exit 1
"@
    $fix = $auditHelper + "`n" + @"
`$bf = Join-Path `$env:ProgramData 'CustomizedPatchingTool\rollback\$id.json'
`$cur = Get-AuditValue '$guid'
if (-not (Test-Path -LiteralPath `$bf)) { New-Item -ItemType Directory -Force -Path (Split-Path `$bf) | Out-Null; ConvertTo-Json -InputObject @{ Guid = '$guid'; Value = `$cur } | Set-Content -LiteralPath `$bf -Encoding UTF8 }
`$new = `$cur -bor $Want
if ((Set-AuditValue '$guid' `$new) -ne 0) { 'auditpol could not change $Sub.'; exit 1 }
"$($Sub): now `$(Get-AuditText `$new). A Group Policy with advanced audit settings wins over this script."
exit 0
"@
    $rollback = $auditHelper + "`n" + @"
`$bf = Join-Path `$env:ProgramData 'CustomizedPatchingTool\rollback\$id.json'
if (-not (Test-Path -LiteralPath `$bf)) { 'Nothing to roll back: the fix saved no backup on this server.'; exit 0 }
`$b = Get-Content -LiteralPath `$bf -Raw | ConvertFrom-Json
if ((Set-AuditValue `$b.Guid ([int]`$b.Value)) -ne 0) { 'auditpol could not change $Sub back.'; exit 1 }
Remove-Item -LiteralPath `$bf -Force
"$($Sub): back to `$(Get-AuditText ([int]`$b.Value))."
exit 0
"@
    $where = switch ($Scope) { 'MS' { 'member servers only' } 'DC' { 'domain controllers only' } default { 'member servers and domain controllers' } }
    $lib.Add(@{ Id = $id; Name = "Ensure 'Audit $Sub' is set to $val"; Category = 'CIS hardening'; Description = "CIS Microsoft Windows Server benchmark (Advanced Audit Policy), Level $Level, $where. Needs 'Audit: Force audit policy subcategory settings' enabled."
        Detect = $detect; Fix = $fix; Rollback = $rollback; Reboot = $false; Note = 'A Group Policy with advanced audit settings wins over this script.'; Audit = "$guid|$Want"; Scope = $Scope; Level = $Level })
}

# A Windows service: stopped and disabled, with the start mode saved for the rollback.
function Add-Svc([string]$Id, [string]$Name, [string]$Category, [string]$Svc, [string]$Guard = '', [string]$Desc = '', [string[]]$Ids = @(), [string]$Match = '', [string]$Note = '', [int]$Level = 0) {
    $detect = $Guard + "`n" + @"
`$s = Get-CimInstance Win32_Service -Filter "Name='$Svc'" -ErrorAction SilentlyContinue
if (-not `$s) { 'NOT AFFECTED: the $Svc service is not installed'; exit 0 }
if (`$s.StartMode -eq 'Disabled' -and `$s.State -ne 'Running') { 'NOT AFFECTED: the $Svc service is disabled'; exit 0 }
"AFFECTED: the $Svc service is `$(`$s.State), start mode `$(`$s.StartMode)"; exit 1
"@
    $fix = @"
`$bf = Join-Path `$env:ProgramData 'CustomizedPatchingTool\rollback\$Id.json'
`$s = Get-CimInstance Win32_Service -Filter "Name='$Svc'" -ErrorAction SilentlyContinue
if (-not `$s) { 'The $Svc service is not installed.'; exit 0 }
if (-not (Test-Path -LiteralPath `$bf)) { New-Item -ItemType Directory -Force -Path (Split-Path `$bf) | Out-Null; ConvertTo-Json -InputObject @{ StartMode = [string]`$s.StartMode; State = [string]`$s.State } | Set-Content -LiteralPath `$bf -Encoding UTF8 }
try { Stop-Service -Name '$Svc' -Force -ErrorAction Stop } catch { "Could not stop $($Svc): `$(`$_.Exception.Message)" }
Set-Service -Name '$Svc' -StartupType Disabled
'$($Svc): stopped and disabled.'
exit 0
"@
    $rollback = @"
`$bf = Join-Path `$env:ProgramData 'CustomizedPatchingTool\rollback\$Id.json'
if (-not (Test-Path -LiteralPath `$bf)) { 'Nothing to roll back: the fix saved no backup on this server.'; exit 0 }
`$b = Get-Content -LiteralPath `$bf -Raw | ConvertFrom-Json
`$mode = switch ([string]`$b.StartMode) { 'Auto' { 'Automatic' } 'Manual' { 'Manual' } default { 'Disabled' } }
Set-Service -Name '$Svc' -StartupType `$mode
if (`$b.State -eq 'Running') { try { Start-Service -Name '$Svc' -ErrorAction Stop } catch { "Could not start $($Svc): `$(`$_.Exception.Message)" } }
Remove-Item -LiteralPath `$bf -Force
"$($Svc): start mode back to `$mode."
exit 0
"@
    $scope = if ($Guard -eq $dcOnly) { 'DC' } elseif ($Guard -eq $msOnly) { 'MS' } else { '' }
    if (-not $Level -and $Desc -match 'Level (\d)') { $Level = [int]$Matches[1] }
    $lib.Add(@{ Id = $Id; Name = $Name; Category = $Category; Ids = $Ids; Match = $Match; Description = $Desc; Detect = $detect; Fix = $fix; Rollback = $rollback; Reboot = $false; Note = $Note; Service = $Svc; Scope = $scope; Level = $Level })
}

# OpenSSH server (Windows): one sshd_config directive. The file is copied before the change; sshd -t checks the result.
function Add-Sshd([string]$Id, [string]$Name, [string]$Directive, [string]$Value, [string[]]$Ids = @(), [string]$Match = '', [string]$Note = '', $Aliases = $null, [string[]]$Cves = @()) {
    $helper = @"
`$cfg = Join-Path `$env:ProgramData 'ssh\sshd_config'
function Get-SshdValue {
    foreach (`$l in (Get-Content -LiteralPath `$cfg)) { if (`$l -match '^\s*Match\s') { break }; if (`$l -match '^\s*$Directive\s+(.+?)\s*$') { return `$Matches[1] } }
    `$null
}
`$want = '$Value'
"@
    $detect = $helper + @"

if (-not (Test-Path -LiteralPath `$cfg)) { 'NOT AFFECTED: no OpenSSH server configuration on this server'; exit 0 }
`$v = Get-SshdValue
if (`$v -eq `$want) { 'NOT AFFECTED: $Directive is set'; exit 0 }
"AFFECTED: $Directive is `$(if (`$v) { `$v } else { 'not set (OpenSSH defaults)' })"; exit 1
"@
    $fix = $helper + @"

if (-not (Test-Path -LiteralPath `$cfg)) { 'No OpenSSH server configuration on this server.'; exit 0 }
`$bf = Join-Path `$env:ProgramData 'CustomizedPatchingTool\rollback\$Id.sshd_config'
if (-not (Test-Path -LiteralPath `$bf)) { New-Item -ItemType Directory -Force -Path (Split-Path `$bf) | Out-Null; Copy-Item -LiteralPath `$cfg -Destination `$bf }
`$out = New-Object System.Collections.Generic.List[string]; `$out.Add("$Directive `$want"); `$inMatch = `$false
foreach (`$l in (Get-Content -LiteralPath `$cfg)) { if (`$l -match '^\s*Match\s') { `$inMatch = `$true }; if (-not `$inMatch -and `$l -match '^\s*$Directive\s') { continue }; `$out.Add(`$l) }
`$old = Get-Content -LiteralPath `$cfg -Raw
Set-Content -LiteralPath `$cfg -Value `$out -Encoding Ascii
`$exe = Join-Path `$env:windir 'System32\OpenSSH\sshd.exe'; if (-not (Test-Path `$exe)) { `$exe = (Get-Command sshd.exe -ErrorAction SilentlyContinue).Source }
if (`$exe) { `$t = & `$exe -t 2>&1; if (`$LASTEXITCODE -ne 0) { Set-Content -LiteralPath `$cfg -Value `$old -Encoding Ascii -NoNewline; "sshd rejected the new setting, nothing changed: `$t"; exit 1 } }
try { Restart-Service sshd -Force -ErrorAction Stop; '$($Directive): set, sshd restarted.' } catch { "$($Directive): set. sshd not restarted: `$(`$_.Exception.Message)" }
exit 0
"@
    $rollback = @"
`$cfg = Join-Path `$env:ProgramData 'ssh\sshd_config'
`$bf = Join-Path `$env:ProgramData 'CustomizedPatchingTool\rollback\$Id.sshd_config'
if (-not (Test-Path -LiteralPath `$bf)) { 'Nothing to roll back: the fix saved no backup on this server.'; exit 0 }
Copy-Item -LiteralPath `$bf -Destination `$cfg -Force; Remove-Item -LiteralPath `$bf -Force
try { Restart-Service sshd -Force -ErrorAction Stop; 'sshd_config is back, sshd restarted.' } catch { "sshd_config is back. sshd not restarted: `$(`$_.Exception.Message)" }
exit 0
"@
    $lib.Add(@{ Id = $Id; Name = $Name; Category = 'Vulnerability fix'; Ids = $Ids; Match = $Match; Cves = $Cves; Aliases = $Aliases; Description = "OpenSSH server for Windows: $Directive in %ProgramData%\ssh\sshd_config."
        Detect = $detect; Fix = $fix; Rollback = $rollback; Reboot = $false; Note = "$Note SSH clients that only support the removed algorithms can no longer connect." })
}

# IIS (server level, applicationHost.config) with appcmd. Each item: Section, Need (regex that must be in the section)
# or Bad (regex that must not), Add (appcmd arguments that fix it) and Undo (arguments that put it back).
$iisHelper = @'
$ac = Join-Path $env:windir 'System32\inetsrv\appcmd.exe'
function Get-IisSection([string]$Section) { (& $ac list config "/section:$Section" /config:* 2>$null) -join "`n" }
function Test-IisItem($I) { $x = Get-IisSection $I.Section; if ($I.Need) { $x -match $I.Need } else { $x -notmatch $I.Bad } }
'@
function Add-Iis([string]$Id, [string]$Name, [string]$Items, [string[]]$Ids = @(), [string]$Match = '', [string]$Note = '', $Aliases = $null) {
    $detect = $iisHelper + "`n" + $Items + "`n" + @'
if (-not (Test-Path -LiteralPath $ac)) { 'NOT AFFECTED: IIS is not installed'; exit 0 }
$bad = @($items | Where-Object { -not (Test-IisItem $_) } | ForEach-Object { $_.Text })
if ($bad) { "AFFECTED: $($bad -join '; ')"; exit 1 }
'NOT AFFECTED: IIS is configured'; exit 0
'@
    $fix = $iisHelper + "`n" + $Items + "`n" + @"
`$bf = Join-Path `$env:ProgramData 'CustomizedPatchingTool\rollback\$Id.json'
if (-not (Test-Path -LiteralPath `$ac)) { 'IIS is not installed.'; exit 0 }
`$done = New-Object System.Collections.ArrayList
for (`$i = 0; `$i -lt `$items.Count; `$i++) {
    if (Test-IisItem `$items[`$i]) { continue }
    `$o = & `$ac @(`$items[`$i].Add) 2>&1
    if (`$LASTEXITCODE -ne 0) { "appcmd failed (`$(`$items[`$i].Text)): `$o"; continue }
    [void]`$done.Add(`$i); "Fixed: `$(`$items[`$i].Text)"
}
if (`$done.Count -and -not (Test-Path -LiteralPath `$bf)) { New-Item -ItemType Directory -Force -Path (Split-Path `$bf) | Out-Null; ConvertTo-Json -InputObject @(`$done) | Set-Content -LiteralPath `$bf -Encoding UTF8 }
exit 0
"@
    $rollback = $iisHelper + "`n" + $Items + "`n" + @"
`$bf = Join-Path `$env:ProgramData 'CustomizedPatchingTool\rollback\$Id.json'
if (-not (Test-Path -LiteralPath `$bf)) { 'Nothing to roll back: the fix saved no backup on this server.'; exit 0 }
foreach (`$i in (Get-Content -LiteralPath `$bf -Raw | ConvertFrom-Json)) { `$o = & `$ac @(`$items[[int]`$i].Undo) 2>&1; "Undone: `$(`$items[[int]`$i].Text) `$(if (`$LASTEXITCODE) { `$o })" }
Remove-Item -LiteralPath `$bf -Force
exit 0
"@
    $lib.Add(@{ Id = $Id; Name = $Name; Category = 'Vulnerability fix'; Ids = $Ids; Match = $Match; Aliases = $Aliases; Description = 'IIS, server level (applicationHost.config). A site whose own web.config sets something else keeps its value.'
        Detect = $detect; Fix = $fix; Rollback = $rollback; Reboot = $false; Note = $Note })
}

# A protocol handler key under HKLM\SOFTWARE\Classes (exported with reg.exe before it is deleted).
function Add-ProtoHandler([string]$Id, [string]$Name, [string]$Handler, [string]$Match, [string[]]$Cves, [string]$Note) {
    $k = "HKLM\SOFTWARE\Classes\$Handler"
    $detect = "if (Test-Path -LiteralPath 'Registry::$k') { 'AFFECTED: the $Handler protocol handler is registered'; exit 1 }`n'NOT AFFECTED: the $Handler protocol handler is not registered'; exit 0`n"
    $fix = @"
`$bf = Join-Path `$env:ProgramData 'CustomizedPatchingTool\rollback\$Id.reg'
if (-not (Test-Path -LiteralPath 'Registry::$k')) { 'The $Handler handler is not registered.'; exit 0 }
if (-not (Test-Path -LiteralPath `$bf)) { New-Item -ItemType Directory -Force -Path (Split-Path `$bf) | Out-Null; & reg.exe export '$k' `$bf /y | Out-Null; if (`$LASTEXITCODE -ne 0) { 'Could not back up the key, nothing changed.'; exit 1 } }
& reg.exe delete '$k' /f | Out-Null
if (`$LASTEXITCODE -ne 0) { 'Could not delete the key.'; exit 1 }
'The $Handler protocol handler is removed (workaround).'
exit 0
"@
    $rollback = @"
`$bf = Join-Path `$env:ProgramData 'CustomizedPatchingTool\rollback\$Id.reg'
if (-not (Test-Path -LiteralPath `$bf)) { 'Nothing to roll back: the fix saved no backup on this server.'; exit 0 }
& reg.exe import `$bf 2>&1 | Out-Null
if (`$LASTEXITCODE -ne 0) { 'reg import failed.'; exit 1 }
Remove-Item -LiteralPath `$bf -Force
'The $Handler protocol handler is back.'
exit 0
"@
    $lib.Add(@{ Id = $Id; Name = $Name; Category = 'Vulnerability fix'; Match = $Match; Cves = $Cves; Description = "Microsoft workaround: remove the $Handler protocol handler."
        Detect = $detect; Fix = $fix; Rollback = $rollback; Reboot = $false; Note = $Note })
}

# Software that is out of support: uninstalled silently (MSI, or the vendor's quiet uninstall command).
$uninstHelper = @'
function Get-Installed([string]$NameRe, [string]$VerRe) {
    foreach ($view in 'Registry64', 'Registry32') {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view).OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
        if (-not $base) { continue }
        foreach ($n in $base.GetSubKeyNames()) {
            $k = $base.OpenSubKey($n); $dn = [string]$k.GetValue('DisplayName')
            if ($dn -and $dn -match $NameRe -and (-not $VerRe -or [string]$k.GetValue('DisplayVersion') -match $VerRe) -and -not $k.GetValue('SystemComponent')) {
                [pscustomobject]@{ Key = $n; Name = $dn; Version = [string]$k.GetValue('DisplayVersion'); Uninstall = [string]$k.GetValue('UninstallString'); Quiet = [string]$k.GetValue('QuietUninstallString') }
            }
            $k.Close()
        }
        $base.Close()
    }
}
'@
function Add-Uninstall([string]$Id, [string]$Name, [string]$NameRe, [string]$VerRe = '', [string]$Match = '', [string]$ExeArgs = '/S', [string]$Note = '') {
    $vars = "`$nameRe = '$($NameRe -replace "'", "''")'; `$verRe = '$($VerRe -replace "'", "''")'"
    $detect = $uninstHelper + "`n" + $vars + "`n" + @'
$found = @(Get-Installed $nameRe $verRe)
if ($found) { "AFFECTED: $(($found | ForEach-Object { "$($_.Name) $($_.Version)" }) -join '; ')"; exit 1 }
'NOT AFFECTED: not installed'; exit 0
'@
    $fix = $uninstHelper + "`n" + $vars + "`n`$exeArgs = '$ExeArgs'`n" + @'
$bad = 0; $reboot = $false
foreach ($p in @(Get-Installed $nameRe $verRe)) {
    $cmd = $null
    if ($p.Uninstall -match '(?i)msiexec' -and ($p.Uninstall + ' ' + $p.Key) -match '(\{[0-9A-Fa-f\-]{36}\})') { $r = Start-Process msiexec.exe -ArgumentList "/x $($Matches[1]) /qn /norestart" -Wait -PassThru -WindowStyle Hidden; $c = $r.ExitCode }
    elseif ($p.Quiet) { $r = Start-Process cmd.exe -ArgumentList "/c `"$($p.Quiet)`"" -Wait -PassThru -WindowStyle Hidden; $c = $r.ExitCode }
    elseif ($p.Uninstall -match '^\s*"?([^"]+\.exe)"?') { $r = Start-Process $Matches[1] -ArgumentList $exeArgs -Wait -PassThru -WindowStyle Hidden; $c = $r.ExitCode }
    else { "$($p.Name): no silent uninstall command."; $bad++; continue }
    if ($c -eq 3010 -or $c -eq 1641) { $reboot = $true; "$($p.Name) $($p.Version): removed (restart needed)." } elseif ($c -eq 0 -or $c -eq 1605) { "$($p.Name) $($p.Version): removed." } else { "$($p.Name) $($p.Version): uninstall returned $c."; $bad++ }
}
if ($bad) { exit 1 } elseif ($reboot) { exit 3010 } else { exit 0 }
'@
    $rollback = "'An uninstall cannot be rolled back by a script: if the software is still needed, reinstall a supported version from SCCM (Software Library > Applications).'`nexit 0`n"
    $lib.Add(@{ Id = $Id; Name = $Name; Category = 'Vulnerability fix'; Match = $Match; Description = 'Out-of-support software: there will be no more security updates, so it is removed.'
        Detect = $detect; Fix = $fix; Rollback = $rollback; Reboot = $false; Note = "Check first that no application on the server still needs it. $Note" })
}
function Add-Diag([string]$Id, [string]$Name, [string]$Desc, [string]$Code, [string]$Category = 'Diagnostics') {
    $lib.Add(@{ Id = "diag-$Id"; Name = $Name; Category = $Category; Description = $Desc; Fix = $Code; ReadOnly = $true; Reboot = $false })
}
function Add-Maint([string]$Id, [string]$Name, [string]$Desc, [string]$Code, [string]$Rollback = '', [bool]$Reboot = $false, [string]$Note = '', [string]$Detect = '') {
    if (-not $Rollback) { $Rollback = "'Nothing to roll back: this action (" + ($Name -replace "'", "''") + ") changes no setting, or what it removed cannot be put back by a script.'`nexit 0`n" }
    $lib.Add(@{ Id = "maint-$Id"; Name = $Name; Category = 'Maintenance'; Description = $Desc; Detect = $Detect; Fix = $Code; Rollback = $Rollback; Reboot = $Reboot; Note = $Note })
}

# ================================================================ vulnerability fixes (names as Tenable publishes them)
$schan = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
Add-LibReg 'vuln-tls12-enabled' 'TLS Version 1.2 Protocol: make sure it is enabled' 'Vulnerability fix' @(@("$schan\Protocols\TLS 1.2\Server", 'Enabled', 1), @("$schan\Protocols\TLS 1.2\Server", 'DisabledByDefault', 0), @("$schan\Protocols\TLS 1.2\Client", 'Enabled', 1), @("$schan\Protocols\TLS 1.2\Client", 'DisabledByDefault', 0)) $true -Desc 'Run before turning off TLS 1.0 / 1.1, so the server keeps a working protocol.' -Match 'TLS Version 1\.2.*(not|Disabled)'
Add-LibReg 'vuln-ssl-64bit-block' 'SSL 64-bit Block Size Cipher Suites Supported (SWEET32)' 'Vulnerability fix' @(, @("$schan\Ciphers\Triple DES 168", 'Enabled', 0)) $true -Ids @('94437') -Match 'SWEET32|64-bit Block Size|Birthday attacks against TLS' -Cves @('CVE-2016-2183', 'CVE-2016-6329') -Note 'Very old clients (Windows XP / IE 8) that only know 3DES stop connecting.' -Aliases @{ Qualys = 'Birthday attacks against TLS ciphers with 64bit block size vulnerability (Sweet32)'; OpenVAS = 'SSL/TLS: Report Vulnerable Cipher Suites for HTTPS' }
Add-LibReg 'vuln-ssl-anon-ciphers' 'SSL Anonymous Cipher Suites Supported' 'Vulnerability fix' @(@("$schan\Ciphers\NULL", 'Enabled', 0), @("$schan\KeyExchangeAlgorithms\Diffie-Hellman", 'ServerMinKeyBitLength', 2048)) $true -Ids @('31705') -Match 'Anonymous Cipher' -Note 'Windows does not offer anonymous suites by default: if Tenable still finds them, the port belongs to another product (Java, OpenSSL) that has its own setting.'
Add-LibReg 'vuln-freak' 'SSL/TLS EXPORT_RSA <= 512-bit Cipher Suites Supported (FREAK)' 'Vulnerability fix' @(@("$schan\Ciphers\RC2 40/128", 'Enabled', 0), @("$schan\Ciphers\RC4 40/128", 'Enabled', 0), @("$schan\Ciphers\DES 56/56", 'Enabled', 0), @("$schan\KeyExchangeAlgorithms\PKCS", 'ClientMinKeyBitLength', 2048)) $true -Ids @('81606') -Match 'FREAK|EXPORT_RSA' -Cves @('CVE-2015-0204', 'CVE-2015-1637')
Add-LibReg 'vuln-logjam-export' 'SSL/TLS EXPORT_DHE <= 512-bit Export Cipher Suites Supported (Logjam)' 'Vulnerability fix' @(@("$schan\KeyExchangeAlgorithms\Diffie-Hellman", 'ServerMinKeyBitLength', 2048), @("$schan\KeyExchangeAlgorithms\Diffie-Hellman", 'ClientMinKeyBitLength', 2048)) $true -Ids @('83738') -Match 'EXPORT_DHE' -Cves @('CVE-2015-4000')
Add-LibReg 'vuln-bluekeep-nla' 'Microsoft RDP RCE (CVE-2019-0708) (BlueKeep) - NLA mitigation' 'Vulnerability fix' @(, @($rdpTcp, 'UserAuthentication', 1)) $false -Ids @('125313') -Match 'BlueKeep|CVE-2019-0708' -Cves @('CVE-2019-0708') -Note 'Mitigation only: Network Level Authentication stops the unauthenticated attack. The real fix is the May 2019 (or newer) Windows update; install it too.'
Add-LibReg 'vuln-credssp' 'CredSSP Encryption Oracle Remediation (CVE-2018-0886)' 'Vulnerability fix' @(, @("$sys\CredSSP\Parameters", 'AllowEncryptionOracle', 0)) $false -Match 'CredSSP|CVE-2018-0886' -Cves @('CVE-2018-0886') -Note 'Force Updated Clients: unpatched clients and servers can no longer connect over RDP. Patch them first.'
Add-LibReg 'vuln-cve-2017-8529' 'Microsoft Windows Print Spooler Information Disclosure (CVE-2017-8529) - FeatureControl fix' 'Vulnerability fix' @(@('SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_ENABLE_PRINT_INFO_DISCLOSURE_FIX', 'iexplore.exe', 1), @('SOFTWARE\Wow6432Node\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_ENABLE_PRINT_INFO_DISCLOSURE_FIX', 'iexplore.exe', 1)) $false -Match 'CVE-2017-8529|PRINT_INFO_DISCLOSURE' -Cves @('CVE-2017-8529') -Note 'Microsoft turns this fix on only with this registry value. The update itself must already be installed.'
Add-LibReg 'vuln-cve-2010-3190' 'Microsoft Windows SafeDllSearchMode / CWDIllegalInDllSearch (insecure library loading)' 'Vulnerability fix' @(, @('SYSTEM\CurrentControlSet\Control\Session Manager', 'CWDIllegalInDllSearch', 2)) $false -Match 'CWDIllegalInDllSearch|Insecure Library Loading|DLL Preloading|KB2264107' -Note 'Value 2 blocks loading DLLs from a WebDAV or network current folder (KB2264107). Programs started from network shares that load DLLs from their own folder keep working.'
Add-LibReg 'vuln-mdns' 'mDNS Detection (Remote Network) - turn off mDNS' 'Vulnerability fix' @(, @('SYSTEM\CurrentControlSet\Services\Dnscache\Parameters', 'EnableMDNS', 0)) $true -Ids @('12218') -Match '\bmDNS\b|Multicast DNS' -Note 'Servers rarely need mDNS. Name resolution by DNS is not affected.'
Add-LibReg 'vuln-netbios-nodetype' 'NetBIOS Name Service: use P-node (no broadcasts)' 'Vulnerability fix' @(, @('SYSTEM\CurrentControlSet\Services\NetBT\Parameters', 'NodeType', 2)) $true -Match 'NBT-NS|NetBIOS.*(Broadcast|Spoof)' -Note 'The server stops answering NetBIOS name broadcasts (NBT-NS poisoning).'
Add-LibReg 'vuln-kerberos-rc4-des' 'Kerberos: RC4 and DES encryption types allowed' 'Vulnerability fix' @(, @("$sys\Kerberos\Parameters", 'SupportedEncryptionTypes', 2147483640)) $false -Match 'Kerberos.*(RC4|DES)|SupportedEncryptionTypes' -Note 'AES only. Accounts whose passwords were set before the domain had Windows 2008 DCs, and old appliances, may fail to authenticate: check the AES keys first.'
Add-LibReg 'vuln-always-install-elevated' 'Microsoft Windows Installer AlwaysInstallElevated Enabled' 'Vulnerability fix' @(, @("$pw\Installer", 'AlwaysInstallElevated', 0)) $false -Match 'AlwaysInstallElevated' -Note 'Users can no longer install MSI packages as SYSTEM. The per-user (HKCU) value is not touched by SCCM scripts.'
Add-LibReg 'vuln-cached-logons' 'Microsoft Windows Cached Logon Credentials (CachedLogonsCount)' 'Vulnerability fix' @(, @($wl, 'CachedLogonsCount', '4', 'String')) $false -Match 'Cached ?Logon|CachedLogonsCount' -Note 'Servers rarely need cached logons; if the DCs cannot be reached, only the last 4 users can sign in.'
Add-LibReg 'vuln-autoadminlogon' 'Microsoft Windows AutoAdminLogon Enabled (password stored in the registry)' 'Vulnerability fix' @(@($wl, 'AutoAdminLogon', '0', 'String'), @($wl, 'DefaultPassword', '', 'String')) $false -Match 'AutoAdminLogon|Automatic Logon|DefaultPassword' -Note 'Kiosk or lab servers that sign in automatically will stop doing so. The old password value is kept in the rollback file on that server only.'
Add-LibReg 'vuln-zerologon' 'Netlogon Elevation of Privilege (Zerologon) - enforcement mode' 'Vulnerability fix' @(, @($nl, 'FullSecureChannelProtection', 1)) $false $dcOnly -Match 'Zerologon|CVE-2020-1472' -Cves @('CVE-2020-1472') -Note 'Domain controllers only, after the August 2020 (or newer) update. Non-Windows devices that use vulnerable Netlogon connections are refused: check events 5827-5829 first.'
Add-LibReg 'vuln-netlogon-rpc-seal' 'Netlogon RPC Elevation of Privilege (CVE-2022-38023) - RequireSeal' 'Vulnerability fix' @(, @($nl, 'RequireSeal', 2)) $false $dcOnly -Match 'CVE-2022-38023|RequireSeal' -Cves @('CVE-2022-38023') -Note 'Domain controllers only, with the November 2022 (or newer) update. Check events 5838-5841 for devices that would break.'
Add-LibReg 'vuln-certifried' 'Active Directory Certificate Services (Certifried) - strong certificate binding' 'Vulnerability fix' @(, @('SYSTEM\CurrentControlSet\Services\Kdc', 'StrongCertificateBindingEnforcement', 2)) $false $dcOnly -Match 'Certifried|CVE-2022-26923|CVE-2022-34691|StrongCertificateBinding' -Cves @('CVE-2022-26923', 'CVE-2022-34691') -Note 'Domain controllers only (KB5014754). Certificates without a strong mapping can no longer be used to sign in: check events 39-41 first.'
Add-LibReg 'vuln-dcom-hardening' 'Windows DCOM Server Security Feature Bypass (CVE-2021-26414) - hardening' 'Vulnerability fix' @(, @('SOFTWARE\Microsoft\Ole\AppCompat', 'RequireIntegrityActivationAuthenticationLevel', 1)) $false -Match 'CVE-2021-26414|DCOM.*Hardening' -Cves @('CVE-2021-26414') -Note 'KB5004442. Old DCOM clients that use a low authentication level are refused (event 10036).'
Add-LibReg 'vuln-smb-client-signing' 'Microsoft Windows SMB Client: signing not required' 'Vulnerability fix' @(@($wks, 'RequireSecuritySignature', 1), @($wks, 'EnableSecuritySignature', 1)) $false -Match 'SMB Client.*Sign' -Note 'Old NAS devices that do not support SMB signing can no longer be reached from this server.'
Add-LibReg 'vuln-smb-guest' 'Microsoft Windows SMB: insecure guest logons allowed' 'Vulnerability fix' @(, @("$pw\LanmanWorkstation", 'AllowInsecureGuestAuth', 0)) $false -Match 'Insecure Guest|Guest (Logon|Access).*SMB|SMB.*Guest' -Note 'Shares that allow only guest access (some NAS devices) can no longer be opened from this server.'
Add-LibReg 'vuln-ipv6-source-routing' 'IP Source Routing Enabled (IPv4 and IPv6)' 'Vulnerability fix' @(@($tcp, 'DisableIPSourceRouting', 2), @($tcp6, 'DisableIPSourceRouting', 2)) $true -Match 'Source Rout' -Note ''
Add-LibReg 'vuln-icmp-redirect' 'ICMP Redirect accepted (EnableICMPRedirect)' 'Vulnerability fix' @(, @($tcp, 'EnableICMPRedirect', 0)) $true -Match 'ICMP Redirect' -Note ''
Add-LibReg 'vuln-tcp-timestamps' 'TCP/IP Timestamps Supported' 'Vulnerability fix' @(, @($tcp, 'Tcp1323Opts', 1)) $true -Ids @('25220') -Match 'TCP/IP Timestamps|TCP timestamps' -Note 'Keeps TCP window scaling and turns off TCP timestamps (the uptime of the server can no longer be guessed). Low risk; a restart is needed.' -Aliases @{ OpenVAS = 'TCP timestamps' }
Add-LibReg 'vuln-lsa-protection' 'Microsoft Windows LSA Protection (RunAsPPL) Not Enabled' 'Vulnerability fix' @(, @($lsa, 'RunAsPPL', 1)) $true -Match 'RunAsPPL|LSA Protection' -Note 'LSASS runs as a protected process. Old smart-card, password-filter or security add-ins that are not signed for it stop loading: check events 3065/3066 in audit mode first.'
Add-LibReg 'vuln-wpad' 'Web Proxy Auto-Discovery (WPAD) - turn off automatic proxy detection' 'Vulnerability fix' @(, @('SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp', 'DisableWpad', 1)) $false -Match '\bWPAD\b|Proxy Auto-Discovery' -Note 'WinHTTP stops looking for wpad.dat. Servers that get their proxy from WPAD need a proxy set with netsh winhttp.'
Add-LibReg 'vuln-remote-uac' 'Microsoft Windows LocalAccountTokenFilterPolicy Enabled (remote UAC off)' 'Vulnerability fix' @(, @($sys, 'LocalAccountTokenFilterPolicy', 0)) $false $msOnly -Match 'LocalAccountTokenFilterPolicy|Remote UAC' -Note 'Local accounts (not domain accounts) lose admin rights over the network. Tools that connect with a local admin account stop working.'
Add-LibReg 'vuln-spooler-redirection-guard' 'Windows Print Spooler: Redirection Guard and RPC over TCP' 'Vulnerability fix' @(@($prn, 'RedirectionguardPolicy', 1), @("$prn\RPC", 'RpcUseNamedPipeProtocol', 0), @("$prn\RPC", 'RpcTcpPort', 0)) $false -Match 'Print Spooler.*(Redirection|RPC)|CVE-2022-21999|CVE-2022-30206' -Note 'Hardening from the CIS benchmark for the many 2022 Print Spooler vulnerabilities. Install the updates too.'
Add-LibReg 'vuln-ntfs-8dot3' 'Microsoft IIS Tilde Character Short File/Folder Name Disclosure' 'Vulnerability fix' @(, @('SYSTEM\CurrentControlSet\Control\FileSystem', 'NtfsDisable8dot3NameCreation', 1)) $true -Match 'Tilde|Short (File|Name).*Disclosure|8\.3 (short )?name' -Note 'New files get no 8.3 short names. Existing short names stay until removed with fsutil 8dot3name strip (test first: old installers may need them).'

# HiveNightmare: file permissions (no registry), rollback not needed (the update sets the same permissions).
$lib.Add(@{ Id = 'vuln-hivenightmare-acl'; Name = 'HiveNightmare: fix the file permissions of the registry hives (CVE-2021-36934)'; Category = 'Vulnerability fix'; Match = 'HiveNightmare|SeriousSAM|CVE-2021-36934'; Cves = @('CVE-2021-36934')
    Description = 'Microsoft workaround: BUILTIN\Users lose read access to %windir%\system32\config\*. Old shadow copies keep the old permissions: delete them yourself after a new backup.'
    Detect = @'
$f = Join-Path $env:windir 'System32\config\SAM'
$acl = (Get-Acl -LiteralPath $f).Access | Where-Object { $_.IdentityReference -match 'BUILTIN\\Users|S-1-5-32-545' }
if ($acl) { 'AFFECTED: BUILTIN\Users can read the SAM file'; exit 1 }
'NOT AFFECTED: BUILTIN\Users cannot read the SAM file'; exit 0
'@
    Fix = @'
$d = Join-Path $env:windir 'System32\config'
$o = & icacls.exe "$d\*.*" /inheritance:e 2>&1
if ($LASTEXITCODE -ne 0) { "icacls failed: $o"; exit 1 }
'Permissions fixed. Delete the old Volume Shadow Copies yourself after making a new backup, then create a new restore point.'
exit 0
'@
    Rollback = "'Nothing to roll back: the permissions are the same as after the Microsoft update.'`nexit 0`n"; Reboot = $false; Note = 'Run on servers that had the July 2021 issue; the August 2021 update sets the same permissions.' })

Add-ProtoHandler 'vuln-follina-msdt' 'Microsoft Windows Support Diagnostic Tool (MSDT) RCE (Follina) - workaround' 'ms-msdt' 'Follina|CVE-2022-30190|MSDT' @('CVE-2022-30190') 'Microsoft workaround until the June 2022 (or newer) update is installed. Troubleshooters started from links stop working.'
Add-ProtoHandler 'vuln-search-ms' 'Windows search-ms protocol handler abuse - workaround' 'search-ms' 'search-ms' @() 'Remote search windows opened from documents or links stop working. Local Windows search is not affected.'

Add-Svc 'vuln-telnet-server' 'Unencrypted Telnet Server' 'Vulnerability fix' 'TlntSvr' -Ids @('42263') -Match 'Telnet Server|Unencrypted Telnet' -Note 'Use SSH or WinRM instead.'
Add-Svc 'vuln-spooler-dc' 'Microsoft Windows Print Spooler Service Enabled on a Domain Controller' 'Vulnerability fix' 'Spooler' $dcOnly -Match 'Spooler.*Domain Controller|Domain Controller.*Spooler|PrintNightmare' -Note 'Domain controllers only. Printer pruning for published printers stops.'
Add-Svc 'vuln-simple-tcp' 'Simple TCP/IP Services (echo, chargen, daytime, qotd) Enabled' 'Vulnerability fix' 'simptcp' -Match 'Quote of the Day|chargen|Character Generator|Echo Service|daytime|Simple TCP' -Note ''
Add-Svc 'vuln-snmp-trap' 'SNMP Trap Service Enabled' 'Vulnerability fix' 'SNMPTRAP' -Match 'SNMP Trap' -Note 'Monitoring tools that send traps to this server stop being received.'
Add-Svc 'vuln-ftp-service' 'Microsoft IIS FTP Service Enabled (cleartext FTP)' 'Vulnerability fix' 'FTPSVC' -Match 'FTP.*(Cleartext|Unencrypted|Anonymous)|Anonymous FTP' -Note 'File transfers over FTP to this server stop. Use SFTP or HTTPS.'

# SNMP: the "public" community.
$lib.Add(@{ Id = 'vuln-snmp-public'; Name = 'SNMP Agent Default Community Name (public)'; Category = 'Vulnerability fix'; Ids = @('41028'); Match = 'SNMP Agent Default Community|SNMP.*public|default community'
    Aliases = @{ OpenVAS = 'Report default community names of the SNMP Agent' }; Description = 'Removes the community "public" from the Windows SNMP service.'
    Detect = @'
$k = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64').OpenSubKey('SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities')
if (-not $k) { 'NOT AFFECTED: the SNMP service has no communities'; exit 0 }
$n = @($k.GetValueNames() | Where-Object { $_ -in 'public', 'private' }); $k.Close()
if ($n) { "AFFECTED: SNMP community $($n -join ', ')"; exit 1 }
'NOT AFFECTED: no default SNMP community'; exit 0
'@
    Fix = $script:RegHelper + "`n" + $script:RegBackupHelper + "`n" + @'
$key = 'SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities'
$items = @(foreach ($n in 'public', 'private') { if ($null -ne (Get-RegValue $key $n)) { , @($key, $n, 0, 'DWord') } })
if (-not $items) { 'No default community.'; exit 0 }
Save-RegBackup 'vuln-snmp-public' $items
foreach ($i in $items) { Remove-RegValue $i[0] $i[1]; "Community $($i[1]) removed." }
try { Restart-Service SNMP -Force -ErrorAction Stop; 'SNMP service restarted.' } catch { }
'Set your own community name (read-only) in the SNMP service if monitoring needs it.'
exit 0
'@
    Rollback = (New-RegRollback 'vuln-snmp-public' 'SNMP default community' $false); Reboot = $false; Note = 'Monitoring tools that use "public" stop getting answers until they use your own community name.' })

# ICMP timestamp: Windows Firewall rules.
$lib.Add(@{ Id = 'vuln-icmp-timestamp'; Name = 'ICMP Timestamp Request Remote Date Disclosure'; Category = 'Vulnerability fix'; Ids = @('10114'); Match = 'ICMP Timestamp'; Cves = @('CVE-1999-0524')
    Aliases = @{ Qualys = 'ICMP Timestamp Request'; OpenVAS = 'ICMP Timestamp Reply Information Disclosure' }; Description = 'Windows Firewall rules that block ICMP timestamp requests (type 13) and replies (type 14).'
    Detect = @'
$r = @(Get-NetFirewallRule -Name 'CPT-Block-ICMP-Timestamp-In', 'CPT-Block-ICMP-Timestamp-Out' -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' })
if ($r.Count -eq 2) { 'NOT AFFECTED: the blocking rules are in place'; exit 0 }
'AFFECTED: ICMP timestamp is not blocked'; exit 1
'@
    Fix = @'
if (-not (Get-NetFirewallRule -Name 'CPT-Block-ICMP-Timestamp-In' -ErrorAction SilentlyContinue)) { New-NetFirewallRule -Name 'CPT-Block-ICMP-Timestamp-In' -DisplayName 'Block ICMP timestamp request (Customized Patching Tool)' -Direction Inbound -Protocol ICMPv4 -IcmpType 13 -Action Block | Out-Null }
if (-not (Get-NetFirewallRule -Name 'CPT-Block-ICMP-Timestamp-Out' -ErrorAction SilentlyContinue)) { New-NetFirewallRule -Name 'CPT-Block-ICMP-Timestamp-Out' -DisplayName 'Block ICMP timestamp reply (Customized Patching Tool)' -Direction Outbound -Protocol ICMPv4 -IcmpType 14 -Action Block | Out-Null }
Enable-NetFirewallRule -Name 'CPT-Block-ICMP-Timestamp-In', 'CPT-Block-ICMP-Timestamp-Out'
$off = @(Get-NetFirewallProfile | Where-Object { -not $_.Enabled } | ForEach-Object Name)
"Rules added.$(if ($off) { " The firewall is OFF for: $($off -join ', '), so the rules do nothing there." })"
exit 0
'@
    Rollback = "Remove-NetFirewallRule -Name 'CPT-Block-ICMP-Timestamp-In', 'CPT-Block-ICMP-Timestamp-Out' -ErrorAction SilentlyContinue`n'The blocking rules are removed.'`nexit 0`n"; Reboot = $false; Note = 'Ping (types 0 and 8) keeps working.' })

# OpenSSH server (Windows)
$sshCiphers = 'aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr'
Add-Sshd 'vuln-ssh-cbc' 'SSH Server CBC Mode Ciphers Enabled' 'Ciphers' $sshCiphers -Ids @('70658') -Match 'SSH.*CBC|CBC Mode Ciphers' -Cves @('CVE-2008-5161') -Aliases @{ OpenVAS = 'Weak Encryption Algorithm(s) Supported (SSH)' }
Add-Sshd 'vuln-ssh-weak-mac' 'SSH Weak MAC Algorithms Enabled' 'MACs' 'hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256' -Ids @('71049') -Match 'SSH Weak MAC|Weak MAC Algorithm' -Aliases @{ OpenVAS = 'Weak MAC Algorithm(s) Supported (SSH)' }
Add-Sshd 'vuln-ssh-weak-kex' 'SSH Weak Key Exchange Algorithms Enabled' 'KexAlgorithms' 'curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp521,ecdh-sha2-nistp384,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256' -Ids @('153953') -Match 'SSH Weak Key Exchange|Weak Key Exchange \(KEX\)' -Aliases @{ OpenVAS = 'Weak Key Exchange (KEX) Algorithm(s) Supported (SSH)' }
Add-Sshd 'vuln-ssh-terrapin' 'SSH Terrapin Prefix Truncation Weakness (CVE-2023-48795)' 'Ciphers' $sshCiphers -Ids @('187315') -Match 'Terrapin|CVE-2023-48795' -Cves @('CVE-2023-48795') -Note 'Removes ChaCha20-Poly1305 and the CBC ciphers (the combinations Terrapin needs). Updating OpenSSH to 9.6 or newer is the full fix.' -Aliases @{ OpenVAS = 'SSH Prefix Truncation Vulnerability (Terrapin Attack)' }

# IIS
Add-Iis 'vuln-iis-trace' 'HTTP TRACE / TRACK Methods Allowed' @'
$items = @(
    @{ Text = 'TRACE denied'; Section = 'system.webServer/security/requestFiltering'; Need = 'verb="TRACE"\s+allowed="false"'; Add = @('set', 'config', '/section:system.webServer/security/requestFiltering', '/+verbs.[verb=''TRACE'',allowed=''false'']', '/commit:apphost'); Undo = @('set', 'config', '/section:system.webServer/security/requestFiltering', '/-verbs.[verb=''TRACE'']', '/commit:apphost') }
    @{ Text = 'TRACK denied'; Section = 'system.webServer/security/requestFiltering'; Need = 'verb="TRACK"\s+allowed="false"'; Add = @('set', 'config', '/section:system.webServer/security/requestFiltering', '/+verbs.[verb=''TRACK'',allowed=''false'']', '/commit:apphost'); Undo = @('set', 'config', '/section:system.webServer/security/requestFiltering', '/-verbs.[verb=''TRACK'']', '/commit:apphost') }
)
'@ -Ids @('11213') -Match 'TRACE.*TRACK|HTTP TRACE|TRACK Method' -Aliases @{ OpenVAS = 'HTTP Debugging Methods (TRACE/TRACK) Enabled' }
Add-Iis 'vuln-iis-dir-browsing' 'Browsable Web Directories' @'
$items = @(, @{ Text = 'directory browsing off'; Section = 'system.webServer/directoryBrowse'; Bad = 'enabled="true"'; Add = @('set', 'config', '/section:system.webServer/directoryBrowse', '/enabled:false', '/commit:apphost'); Undo = @('set', 'config', '/section:system.webServer/directoryBrowse', '/enabled:true', '/commit:apphost') })
'@ -Ids @('40984') -Match 'Browsable Web Directories|Directory (Listing|Browsing)'
Add-Iis 'vuln-iis-clickjacking' 'Web Application Potentially Vulnerable to Clickjacking' @'
$items = @(, @{ Text = 'X-Frame-Options header'; Section = 'system.webServer/httpProtocol'; Need = 'name="X-Frame-Options"'; Add = @('set', 'config', '/section:system.webServer/httpProtocol', '/+customHeaders.[name=''X-Frame-Options'',value=''SAMEORIGIN'']', '/commit:apphost'); Undo = @('set', 'config', '/section:system.webServer/httpProtocol', '/-customHeaders.[name=''X-Frame-Options'']', '/commit:apphost') })
'@ -Ids @('85582') -Match 'Clickjacking|X-Frame-Options' -Note 'Pages of this server can no longer be shown in frames of other web sites.'
Add-Iis 'vuln-iis-hsts' 'HSTS Missing From HTTPS Server (RFC 6797)' @'
$items = @(, @{ Text = 'Strict-Transport-Security header'; Section = 'system.webServer/httpProtocol'; Need = 'name="Strict-Transport-Security"'; Add = @('set', 'config', '/section:system.webServer/httpProtocol', '/+customHeaders.[name=''Strict-Transport-Security'',value=''max-age=31536000'']', '/commit:apphost'); Undo = @('set', 'config', '/section:system.webServer/httpProtocol', '/-customHeaders.[name=''Strict-Transport-Security'']', '/commit:apphost') })
'@ -Ids @('142960', '84502') -Match 'HSTS|Strict-Transport-Security' -Note 'Browsers then refuse plain HTTP to this server for a year. Only for servers that are reached over HTTPS.'
Add-Iis 'vuln-iis-csp-frame' 'Missing or Permissive Content-Security-Policy frame-ancestors HTTP Response Header' @'
$items = @(, @{ Text = 'Content-Security-Policy frame-ancestors'; Section = 'system.webServer/httpProtocol'; Need = 'name="Content-Security-Policy"'; Add = @('set', 'config', '/section:system.webServer/httpProtocol', '/+customHeaders.[name=''Content-Security-Policy'',value=''frame-ancestors ''''self'''''']', '/commit:apphost'); Undo = @('set', 'config', '/section:system.webServer/httpProtocol', '/-customHeaders.[name=''Content-Security-Policy'']', '/commit:apphost') })
'@ -Ids @('50344') -Match 'frame-ancestors|Content-Security-Policy' -Note 'Applications that set their own Content-Security-Policy get both headers (browsers apply both): test them.'
Add-Iis 'vuln-iis-nosniff' 'Missing X-Content-Type-Options HTTP Response Header' @'
$items = @(, @{ Text = 'X-Content-Type-Options nosniff'; Section = 'system.webServer/httpProtocol'; Need = 'name="X-Content-Type-Options"'; Add = @('set', 'config', '/section:system.webServer/httpProtocol', '/+customHeaders.[name=''X-Content-Type-Options'',value=''nosniff'']', '/commit:apphost'); Undo = @('set', 'config', '/section:system.webServer/httpProtocol', '/-customHeaders.[name=''X-Content-Type-Options'']', '/commit:apphost') })
'@ -Match 'X-Content-Type-Options|nosniff'
Add-Iis 'vuln-iis-powered-by' 'Web Server HTTP Header Information Disclosure (X-Powered-By, Server)' @'
$items = @(
    @{ Text = 'X-Powered-By removed'; Section = 'system.webServer/httpProtocol'; Bad = 'name="X-Powered-By"'; Add = @('set', 'config', '/section:system.webServer/httpProtocol', '/-customHeaders.[name=''X-Powered-By'']', '/commit:apphost'); Undo = @('set', 'config', '/section:system.webServer/httpProtocol', '/+customHeaders.[name=''X-Powered-By'',value=''ASP.NET'']', '/commit:apphost') }
    @{ Text = 'Server header removed'; Section = 'system.webServer/security/requestFiltering'; Need = 'removeServerHeader="true"'; Add = @('set', 'config', '/section:system.webServer/security/requestFiltering', '/removeServerHeader:true', '/commit:apphost'); Undo = @('set', 'config', '/section:system.webServer/security/requestFiltering', '/removeServerHeader:false', '/commit:apphost') }
)
'@ -Match 'X-Powered-By|HTTP Header Information Disclosure|Server Type and Version|Server header' -Note 'removeServerHeader needs IIS 10 (Windows Server 2016 or newer).'

# Out-of-support software
Add-Uninstall 'vuln-flash' 'Adobe Flash Player Unsupported Version Detection' '^Adobe Flash Player' '' 'Flash Player.*(Unsupported|SEoL|End of Life)|Adobe Flash Player'
Add-Uninstall 'vuln-silverlight' 'Microsoft Silverlight Unsupported Version Detection' '^Microsoft Silverlight' '' 'Silverlight'
Add-Uninstall 'vuln-quicktime' 'Apple QuickTime Unsupported on Windows' '^QuickTime' '' 'QuickTime'
Add-Uninstall 'vuln-shockwave' 'Adobe Shockwave Player Unsupported Version Detection' '^Adobe Shockwave' '' 'Shockwave'
Add-Uninstall 'vuln-adobe-air' 'Adobe AIR Unsupported Version Detection' '^Adobe AIR' '' 'Adobe AIR'
Add-Uninstall 'vuln-msxml4' 'Microsoft XML Parser (MSXML) 4.0 Unsupported' '^MSXML 4\.0' '' 'MSXML.*4\.0|XML Core Services 4'
Add-Uninstall 'vuln-winpcap' 'WinPcap Unsupported' '^WinPcap' '' 'WinPcap' '/S' 'Npcap replaces it for tools such as Wireshark.'
Add-Uninstall 'vuln-java6-7' 'Oracle Java SE 6 / 7 Unsupported Version Detection (Windows)' '^Java( \d+)? (6|7)|^Java\(TM\) (6|7)|^J2SE Runtime' '' 'Java.*(Unsupported|SEoL)'  '/s' 'Only Java 6 and 7. Install a supported Java first if an application needs it.'
Add-Uninstall 'vuln-dotnetcore-eol' 'Microsoft .NET Core SEoL (2.x, 3.x, 5, 7)' '^Microsoft (\.NET|ASP\.NET) Core (Runtime|Windows Server Hosting|Shared Framework)?.*\b(2\.\d|3\.\d|5\.0|7\.0)\.\d+' '' '\.NET Core.*(SEoL|Unsupported)|\.NET (5|7)\.\d.*(SEoL|Unsupported)' '/quiet /norestart' 'Applications built for these versions stop working: move them to .NET 8 or newer first.'
Add-Uninstall 'vuln-python2' 'Python Unsupported Version Detection (2.x)' '^Python 2\.' '' 'Python.*(Unsupported|SEoL)' '/quiet' ''

# ================================================================ CIS hardening: Security Options (registry)
Add-Cis 'Accounts: Limit local account use of blank passwords to console logon only' 'Enabled' @(, @($lsa, 'LimitBlankPasswordUse', 1))
Add-Cis 'Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings' 'Enabled' @(, @($lsa, 'SCENoApplyLegacyAuditPolicy', 1)) -Key 'audit-force-subcategory'
Add-Cis 'Audit: Shut down system immediately if unable to log security audits' 'Disabled' @(, @($lsa, 'CrashOnAuditFail', 0)) -Key 'audit-shutdown-if-unable'
Add-Cis 'Devices: Prevent users from installing printer drivers' 'Enabled' @(, @('SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers', 'AddPrinterDrivers', 1))
Add-Cis 'Domain member: Digitally encrypt or sign secure channel data (always)' 'Enabled' @(, @($nl, 'RequireSignOrSeal', 1))
Add-Cis 'Domain member: Digitally encrypt secure channel data (when possible)' 'Enabled' @(, @($nl, 'SealSecureChannel', 1))
Add-Cis 'Domain member: Digitally sign secure channel data (when possible)' 'Enabled' @(, @($nl, 'SignSecureChannel', 1))
Add-Cis 'Domain member: Disable machine account password changes' 'Disabled' @(, @($nl, 'DisablePasswordChange', 0))
Add-Cis 'Domain member: Maximum machine account password age' '30 or fewer days, but not 0' @(, @($nl, 'MaximumPasswordAge', 30))
Add-Cis 'Domain member: Require strong (Windows 2000 or later) session key' 'Enabled' @(, @($nl, 'RequireStrongKey', 1))
Add-Cis "Interactive logon: Don't display last signed-in" 'Enabled' @(, @($sys, 'DontDisplayLastUserName', 1))
Add-Cis "Interactive logon: Do not require CTRL+ALT+DEL" 'Disabled' @(, @($sys, 'DisableCAD', 0))
Add-Cis 'Interactive logon: Machine inactivity limit' '900 or fewer second(s), but not 0' @(, @($sys, 'InactivityTimeoutSecs', 900))
Add-Cis 'Interactive logon: Number of previous logons to cache (in case domain controller is not available)' '4 or fewer logon(s)' @(, @($wl, 'CachedLogonsCount', '4', 'String')) 'MS' 2 -Key 'logon-cache-count'
Add-Cis 'Interactive logon: Prompt user to change password before expiration' 'between 5 and 14 days' @(, @($wl, 'PasswordExpiryWarning', 14))
Add-Cis 'Interactive logon: Smart card removal behavior' 'Lock Workstation or higher' @(, @($wl, 'ScRemoveOption', '1', 'String'))
Add-Cis 'Microsoft network client: Digitally sign communications (always)' 'Enabled' @(, @($wks, 'RequireSecuritySignature', 1)) -Key 'smb-client-sign-always'
Add-Cis 'Microsoft network client: Digitally sign communications (if server agrees)' 'Enabled' @(, @($wks, 'EnableSecuritySignature', 1)) -Key 'smb-client-sign-if-agrees'
Add-Cis 'Microsoft network client: Send unencrypted password to third-party SMB servers' 'Disabled' @(, @($wks, 'EnablePlainTextPassword', 0)) -Key 'smb-client-plaintext-password'
Add-Cis 'Microsoft network server: Amount of idle time required before suspending session' '15 or fewer minute(s)' @(, @($srv, 'AutoDisconnect', 15)) -Key 'smb-server-idle-time'
Add-Cis 'Microsoft network server: Digitally sign communications (always)' 'Enabled' @(, @($srv, 'RequireSecuritySignature', 1)) -Key 'smb-server-sign-always'
Add-Cis 'Microsoft network server: Digitally sign communications (if client agrees)' 'Enabled' @(, @($srv, 'EnableSecuritySignature', 1)) -Key 'smb-server-sign-if-agrees'
Add-Cis 'Microsoft network server: Disconnect clients when logon hours expire' 'Enabled' @(, @($srv, 'enableforcedlogoff', 1)) -Key 'smb-server-logon-hours'
Add-Cis 'Microsoft network server: Server SPN target name validation level' 'Accept if provided by client or higher' @(, @($srv, 'SmbServerNameHardeningLevel', 1)) 'MS' -Key 'smb-server-spn-validation'
Add-Cis 'Network access: Do not allow anonymous enumeration of SAM accounts' 'Enabled' @(, @($lsa, 'RestrictAnonymousSAM', 1)) 'MS' -Key 'no-anonymous-sam'
Add-Cis 'Network access: Do not allow anonymous enumeration of SAM accounts and shares' 'Enabled' @(, @($lsa, 'RestrictAnonymous', 1)) 'MS' -Key 'no-anonymous-sam-shares'
Add-Cis 'Network access: Do not allow storage of passwords and credentials for network authentication' 'Enabled' @(, @($lsa, 'DisableDomainCreds', 1)) '' 2 -Key 'no-stored-network-creds'
Add-Cis 'Network access: Let Everyone permissions apply to anonymous users' 'Disabled' @(, @($lsa, 'EveryoneIncludesAnonymous', 0)) -Key 'everyone-not-anonymous'
Add-Cis 'Network access: Restrict anonymous access to Named Pipes and Shares' 'Enabled' @(, @($srv, 'RestrictNullSessAccess', 1)) -Key 'restrict-null-sessions'
Add-Cis 'Network access: Restrict clients allowed to make remote calls to SAM' 'Administrators: Remote Access: Allow' @(, @($lsa, 'RestrictRemoteSAM', 'O:BAG:BAD:(A;;RC;;;BA)', 'String')) 'MS' -Key 'restrict-remote-sam'
Add-Cis 'Network access: Sharing and security model for local accounts' 'Classic - local users authenticate as themselves' @(, @($lsa, 'ForceGuest', 0)) -Key 'classic-sharing-model'
Add-Cis 'Network security: Allow Local System to use computer identity for NTLM' 'Enabled' @(, @($lsa, 'UseMachineId', 1)) -Key 'localsystem-computer-identity'
Add-Cis 'Network security: Allow LocalSystem NULL session fallback' 'Disabled' @(, @($msv, 'allownullsessionfallback', 0)) -Key 'no-null-session-fallback'
Add-Cis 'Network Security: Allow PKU2U authentication requests to this computer to use online identities' 'Disabled' @(, @("$lsa\pku2u", 'AllowOnlineID', 0)) -Key 'no-pku2u-online-id'
Add-Cis 'Network security: Configure encryption types allowed for Kerberos' 'AES128_HMAC_SHA1, AES256_HMAC_SHA1, Future encryption types' @(, @("$sys\Kerberos\Parameters", 'SupportedEncryptionTypes', 2147483640)) -Key 'kerberos-aes-only' -Note 'Old accounts without AES keys and old appliances may fail Kerberos.'
Add-Cis 'Network security: Do not store LAN Manager hash value on next password change' 'Enabled' @(, @($lsa, 'NoLMHash', 1)) -Key 'no-lm-hash'
Add-Cis 'Network security: LAN Manager authentication level' 'Send NTLMv2 response only. Refuse LM & NTLM' @(, @($lsa, 'LmCompatibilityLevel', 5)) -Key 'lm-auth-level' -Note 'Very old clients that only speak LM or NTLMv1 can no longer sign in.'
Add-Cis 'Network security: LDAP client signing requirements' 'Negotiate signing or higher' @(, @('SYSTEM\CurrentControlSet\Services\LDAP', 'LDAPClientIntegrity', 1)) -Key 'ldap-client-signing'
Add-Cis 'Network security: Minimum session security for NTLM SSP based (including secure RPC) clients' 'Require NTLMv2 session security, Require 128-bit encryption' @(, @($msv, 'NTLMMinClientSec', 537395200)) -Key 'ntlm-min-client-sec'
Add-Cis 'Network security: Minimum session security for NTLM SSP based (including secure RPC) servers' 'Require NTLMv2 session security, Require 128-bit encryption' @(, @($msv, 'NTLMMinServerSec', 537395200)) -Key 'ntlm-min-server-sec'
Add-Cis 'System objects: Strengthen default permissions of internal system objects (e.g. Symbolic Links)' 'Enabled' @(, @('SYSTEM\CurrentControlSet\Control\Session Manager', 'ProtectionMode', 1)) -Key 'strengthen-system-objects'
Add-Cis 'User Account Control: Admin Approval Mode for the Built-in Administrator account' 'Enabled' @(, @($sys, 'FilterAdministratorToken', 1)) -Key 'uac-builtin-admin'
Add-Cis 'User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode' 'Prompt for consent on the secure desktop' @(, @($sys, 'ConsentPromptBehaviorAdmin', 2)) -Key 'uac-admin-prompt'
Add-Cis 'User Account Control: Behavior of the elevation prompt for standard users' 'Automatically deny elevation requests' @(, @($sys, 'ConsentPromptBehaviorUser', 0)) -Key 'uac-user-prompt'
Add-Cis 'User Account Control: Detect application installations and prompt for elevation' 'Enabled' @(, @($sys, 'EnableInstallerDetection', 1)) -Key 'uac-installer-detection'
Add-Cis 'User Account Control: Only elevate UIAccess applications that are installed in secure locations' 'Enabled' @(, @($sys, 'EnableSecureUIAPaths', 1)) -Key 'uac-secure-uia-paths'
Add-Cis 'User Account Control: Run all administrators in Admin Approval Mode' 'Enabled' @(, @($sys, 'EnableLUA', 1)) '' 1 $true -Key 'uac-enable-lua'
Add-Cis 'User Account Control: Switch to the secure desktop when prompting for elevation' 'Enabled' @(, @($sys, 'PromptOnSecureDesktop', 1)) -Key 'uac-secure-desktop'
Add-Cis 'User Account Control: Virtualize file and registry write failures to per-user locations' 'Enabled' @(, @($sys, 'EnableVirtualization', 1)) -Key 'uac-virtualization'
Add-Cis 'Shutdown: Allow system to be shut down without having to log on' 'Disabled' @(, @($sys, 'ShutdownWithoutLogon', 0)) -Key 'no-shutdown-without-logon'

# ================================================================ CIS hardening: Administrative Templates (registry)
Add-Cis 'Configure SMB v1 client driver' 'Enabled: Disable driver (recommended)' @(, @('SYSTEM\CurrentControlSet\Services\mrxsmb10', 'Start', 4)) '' 1 $true -Key 'smb1-client-driver' -Note 'Old NAS devices that speak only SMB1 can no longer be reached from this server.'
Add-Cis 'Configure SMB v1 server' 'Disabled' @(, @($srv, 'SMB1', 0)) '' 1 $true -Key 'smb1-server'
Add-Cis 'Enable Structured Exception Handling Overwrite Protection (SEHOP)' 'Enabled' @(, @('SYSTEM\CurrentControlSet\Control\Session Manager\kernel', 'DisableExceptionChainValidation', 0)) '' 1 $true -Key 'sehop'
Add-Cis 'NetBT NodeType configuration' 'Enabled: P-node (recommended)' @(, @('SYSTEM\CurrentControlSet\Services\NetBT\Parameters', 'NodeType', 2)) '' 1 $true -Key 'netbt-nodetype'
Add-Cis 'WDigest Authentication (disabling may require KB2871997)' 'Disabled' @(, @('SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest', 'UseLogonCredential', 0)) -Key 'wdigest'
Add-Cis 'MSS: (AutoAdminLogon) Enable Automatic Logon (not recommended)' 'Disabled' @(, @($wl, 'AutoAdminLogon', '0', 'String')) -Key 'mss-autoadminlogon'
Add-Cis 'MSS: (DisableIPSourceRouting IPv6) IP source routing protection level (protects against packet spoofing)' 'Enabled: Highest protection, source routing is completely disabled' @(, @($tcp6, 'DisableIPSourceRouting', 2)) '' 1 $true -Key 'mss-source-routing-ipv6'
Add-Cis 'MSS: (DisableIPSourceRouting) IP source routing protection level (protects against packet spoofing)' 'Enabled: Highest protection, source routing is completely disabled' @(, @($tcp, 'DisableIPSourceRouting', 2)) '' 1 $true -Key 'mss-source-routing-ipv4'
Add-Cis 'MSS: (EnableICMPRedirect) Allow ICMP redirects to override OSPF generated routes' 'Disabled' @(, @($tcp, 'EnableICMPRedirect', 0)) '' 1 $true -Key 'mss-icmp-redirect'
Add-Cis 'MSS: (KeepAliveTime) How often keep-alive packets are sent in milliseconds' 'Enabled: 300,000 or 5 minutes' @(, @($tcp, 'KeepAliveTime', 300000)) '' 2 $true -Key 'mss-keepalive'
Add-Cis 'MSS: (NoNameReleaseOnDemand) Allow the computer to ignore NetBIOS name release requests except from WINS servers' 'Enabled' @(, @('SYSTEM\CurrentControlSet\Services\NetBT\Parameters', 'NoNameReleaseOnDemand', 1)) -Key 'mss-no-name-release'
Add-Cis 'MSS: (PerformRouterDiscovery) Allow IRDP to detect and configure Default Gateway addresses (could lead to DoS)' 'Disabled' @(, @($tcp, 'PerformRouterDiscovery', 0)) '' 2 $true -Key 'mss-router-discovery'
Add-Cis 'MSS: (SafeDllSearchMode) Enable Safe DLL search mode (recommended)' 'Enabled' @(, @('SYSTEM\CurrentControlSet\Control\Session Manager', 'SafeDllSearchMode', 1)) -Key 'mss-safe-dll-search'
Add-Cis 'MSS: (ScreenSaverGracePeriod) The time in seconds before the screen saver grace period expires (0 recommended)' 'Enabled: 5 or fewer seconds' @(, @($wl, 'ScreenSaverGracePeriod', '5', 'String')) -Key 'mss-screensaver-grace'
Add-Cis 'MSS: (TcpMaxDataRetransmissions IPv6) How many times unacknowledged data is retransmitted' 'Enabled: 3' @(, @($tcp6, 'TcpMaxDataRetransmissions', 3)) '' 2 $true -Key 'mss-retransmissions-ipv6'
Add-Cis 'MSS: (TcpMaxDataRetransmissions) How many times unacknowledged data is retransmitted' 'Enabled: 3' @(, @($tcp, 'TcpMaxDataRetransmissions', 3)) '' 2 $true -Key 'mss-retransmissions-ipv4'
Add-Cis 'MSS: (WarningLevel) Percentage threshold for the security event log at which the system will generate a warning' 'Enabled: 90% or less' @(, @('SYSTEM\CurrentControlSet\Services\Eventlog\Security', 'WarningLevel', 90)) -Key 'mss-security-log-warning'
Add-Cis 'MSS: (DisableSavePassword) Prevent the dial-up password from being saved' 'Enabled' @(, @('SYSTEM\CurrentControlSet\Services\RasMan\Parameters', 'DisableSavePassword', 1)) '' 2 -Key 'mss-dialup-password'
Add-Cis 'Turn off multicast name resolution' 'Enabled' @(, @("$pnt\DNSClient", 'EnableMulticast', 0)) -Key 'llmnr-off'
Add-Cis 'Enable insecure guest logons' 'Disabled' @(, @("$pw\LanmanWorkstation", 'AllowInsecureGuestAuth', 0)) -Key 'insecure-guest-logons'
Add-Cis 'Turn on Mapper I/O (LLTDIO) driver' 'Disabled' @(@("$pw\LLTD", 'AllowLLTDIOOnDomain', 0), @("$pw\LLTD", 'AllowLLTDIOOnPublicNet', 0), @("$pw\LLTD", 'EnableLLTDIO', 0), @("$pw\LLTD", 'ProhibitLLTDIOOnPrivateNet', 0)) '' 2 -Key 'lltdio-off'
Add-Cis 'Turn on Responder (RSPNDR) driver' 'Disabled' @(@("$pw\LLTD", 'AllowRspndrOnDomain', 0), @("$pw\LLTD", 'AllowRspndrOnPublicNet', 0), @("$pw\LLTD", 'EnableRspndr', 0), @("$pw\LLTD", 'ProhibitRspndrOnPrivateNet', 0)) '' 2 -Key 'rspndr-off'
Add-Cis 'Turn off Microsoft Peer-to-Peer Networking Services' 'Enabled' @(, @('SOFTWARE\Policies\Microsoft\Peernet', 'Disabled', 1)) '' 2 -Key 'peernet-off'
Add-Cis 'Prohibit installation and configuration of Network Bridge on your DNS domain network' 'Enabled' @(, @("$pw\Network Connections", 'NC_AllowNetBridge_NLA', 0)) -Key 'no-network-bridge'
Add-Cis 'Prohibit use of Internet Connection Sharing on your DNS domain network' 'Enabled' @(, @("$pw\Network Connections", 'NC_ShowSharedAccessUI', 0)) -Key 'no-ics'
Add-Cis "Require domain users to elevate when setting a network's location" 'Enabled' @(, @("$pw\Network Connections", 'NC_StdDomainUserSetLocation', 1)) -Key 'elevate-network-location'
Add-Cis 'Hardened UNC Paths' 'Enabled, with "Require Mutual Authentication" and "Require Integrity" set for all NETLOGON and SYSVOL shares' @(@("$pw\NetworkProvider\HardenedPaths", '\\*\NETLOGON', 'RequireMutualAuthentication=1, RequireIntegrity=1', 'String'), @("$pw\NetworkProvider\HardenedPaths", '\\*\SYSVOL', 'RequireMutualAuthentication=1, RequireIntegrity=1', 'String')) -Key 'hardened-unc-paths'
Add-Cis 'Minimize the number of simultaneous connections to the Internet or a Windows Domain' 'Enabled: 3 = Prevent Wi-Fi when on Ethernet' @(, @("$pw\WcmSvc\GroupPolicy", 'fMinimizeConnections', 3)) -Key 'minimize-connections'
Add-Cis 'Include command line in process creation events' 'Enabled' @(, @("$sys\Audit", 'ProcessCreationIncludeCmdLine_Enabled', 1)) -Key 'process-cmdline-audit'
Add-Cis 'Encryption Oracle Remediation' 'Enabled: Force Updated Clients' @(, @("$sys\CredSSP\Parameters", 'AllowEncryptionOracle', 0)) -Key 'credssp-oracle'
Add-Cis 'Remote host allows delegation of non-exportable credentials' 'Enabled' @(, @("$pw\CredentialsDelegation", 'AllowProtectedCreds', 1)) -Key 'allow-protected-creds'
Add-Cis 'Boot-Start Driver Initialization Policy' 'Enabled: Good, unknown and bad but critical' @(, @('SYSTEM\CurrentControlSet\Policies\EarlyLaunch', 'DriverLoadPolicy', 3)) -Key 'early-launch-driver-policy'
Add-Cis 'Configure registry policy processing: Do not apply during periodic background processing' 'Enabled: FALSE' @(, @("$pw\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}", 'NoBackgroundPolicy', 0)) -Key 'gp-registry-background'
Add-Cis 'Configure registry policy processing: Process even if the Group Policy objects have not changed' 'Enabled: TRUE' @(, @("$pw\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}", 'NoGPOListChanges', 0)) -Key 'gp-registry-process-unchanged'
Add-Cis 'Continue experiences on this device' 'Disabled' @(, @("$pw\System", 'EnableCdp', 0)) -Key 'no-cdp'
Add-Cis 'Turn off downloading of print drivers over HTTP' 'Enabled' @(, @($prn, 'DisableWebPnPDownload', 1)) -Key 'no-http-print-drivers'
Add-Cis 'Turn off printing over HTTP' 'Enabled' @(, @($prn, 'DisableHTTPPrinting', 1)) '' 2 -Key 'no-http-printing'
Add-Cis 'Turn off Internet download for Web publishing and online ordering wizards' 'Enabled' @(, @($exp, 'NoWebServices', 1)) -Key 'no-web-publishing-wizard'
Add-Cis "Turn off the 'Order Prints' picture task" 'Enabled' @(, @($exp, 'NoOnlinePrintsWizard', 1)) '' 2 -Key 'no-order-prints'
Add-Cis 'Turn off Internet Connection Wizard if URL connection is referring to Microsoft.com' 'Enabled' @(, @("$pw\Internet Connection Wizard", 'ExitOnMSICW', 1)) '' 2 -Key 'no-icw'
Add-Cis 'Turn off Registration if URL connection is referring to Microsoft.com' 'Enabled' @(, @("$pw\Registration Wizard Control", 'NoRegistration', 1)) '' 2 -Key 'no-registration-wizard'
Add-Cis 'Turn off Search Companion content file updates' 'Enabled' @(, @('SOFTWARE\Policies\Microsoft\SearchCompanion', 'DisableContentFileUpdates', 1)) '' 2 -Key 'no-search-companion-updates'
Add-Cis 'Turn off the Windows Messenger Customer Experience Improvement Program' 'Enabled' @(, @('SOFTWARE\Policies\Microsoft\Messenger\Client', 'CEIP', 2)) '' 2 -Key 'no-messenger-ceip'
Add-Cis 'Turn off Windows Customer Experience Improvement Program' 'Enabled' @(, @('SOFTWARE\Policies\Microsoft\SQMClient\Windows', 'CEIPEnable', 0)) '' 2 -Key 'no-ceip'
Add-Cis 'Turn off handwriting personalization data sharing' 'Enabled' @(, @("$pw\TabletPC", 'PreventHandwritingDataSharing', 1)) '' 2 -Key 'no-handwriting-sharing'
Add-Cis 'Turn off handwriting recognition error reporting' 'Enabled' @(, @("$pw\HandwritingErrorReports", 'PreventHandwritingErrorReports', 1)) '' 2 -Key 'no-handwriting-reports'
Add-Cis 'Turn off KMS Client Online AVS Validation' 'Enabled' @(, @("$pnt\CurrentVersion\Software Protection Platform", 'NoGenTicket', 1)) '' 2 -Key 'no-kms-avs'
Add-Cis 'Disallow copying of user input methods to the system account for sign-in' 'Enabled' @(, @('SOFTWARE\Policies\Microsoft\Control Panel\International', 'BlockUserInputMethodsForSignIn', 1)) -Key 'no-input-methods-copy'
Add-Cis 'Block user from showing account details on sign-in' 'Enabled' @(, @("$pw\System", 'BlockUserFromShowingAccountDetailsOnSignin', 1)) -Key 'no-account-details-signin'
Add-Cis 'Do not display network selection UI' 'Enabled' @(, @("$pw\System", 'DontDisplayNetworkSelectionUI', 1)) -Key 'no-network-selection-ui'
Add-Cis 'Do not enumerate connected users on domain-joined computers' 'Enabled' @(, @("$pw\System", 'DontEnumerateConnectedUsers', 1)) -Key 'no-enumerate-connected-users'
Add-Cis 'Enumerate local users on domain-joined computers' 'Disabled' @(, @("$pw\System", 'EnumerateLocalUsers', 0)) 'MS' -Key 'no-enumerate-local-users'
Add-Cis 'Turn off app notifications on the lock screen' 'Enabled' @(, @("$pw\System", 'DisableLockScreenAppNotifications', 1)) -Key 'no-lock-screen-notifications'
Add-Cis 'Turn off picture password sign-in' 'Enabled' @(, @("$pw\System", 'BlockDomainPicturePassword', 1)) -Key 'no-picture-password'
Add-Cis 'Turn on convenience PIN sign-in' 'Disabled' @(, @("$pw\System", 'AllowDomainPINLogon', 0)) -Key 'no-convenience-pin'
Add-Cis 'Allow Clipboard synchronization across devices' 'Disabled' @(, @("$pw\System", 'AllowCrossDeviceClipboard', 0)) '' 2 -Key 'no-clipboard-sync'
Add-Cis 'Allow upload of User Activities' 'Disabled' @(, @("$pw\System", 'UploadUserActivities', 0)) '' 2 -Key 'no-user-activity-upload'
Add-Cis 'Require a password when a computer wakes (on battery)' 'Enabled' @(, @('SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51', 'DCSettingIndex', 1)) -Key 'wake-password-battery'
Add-Cis 'Require a password when a computer wakes (plugged in)' 'Enabled' @(, @('SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51', 'ACSettingIndex', 1)) -Key 'wake-password-plugged'
Add-Cis 'Configure Offer Remote Assistance' 'Disabled' @(, @($ts, 'fAllowUnsolicited', 0)) -Key 'no-offer-remote-assistance'
Add-Cis 'Configure Solicited Remote Assistance' 'Disabled' @(, @($ts, 'fAllowToGetHelp', 0)) -Key 'no-solicited-remote-assistance'
Add-Cis 'Enable RPC Endpoint Mapper Client Authentication' 'Enabled' @(, @("$pnt\Rpc", 'EnableAuthEpResolution', 1)) 'MS' -Key 'rpc-epmap-client-auth'
Add-Cis 'Restrict Unauthenticated RPC clients' 'Enabled: Authenticated' @(, @("$pnt\Rpc", 'RestrictRemoteClients', 1)) 'MS' -Key 'rpc-restrict-unauthenticated'
Add-Cis 'Allow Microsoft accounts to be optional' 'Enabled' @(, @($sys, 'MSAOptional', 1)) -Key 'msa-optional'
Add-Cis 'Disallow Autoplay for non-volume devices' 'Enabled' @(, @("$pw\Explorer", 'NoAutoplayfornonVolume', 1)) -Key 'no-autoplay-nonvolume'
Add-Cis 'Set the default behavior for AutoRun' 'Enabled: Do not execute any autorun commands' @(, @($exp, 'NoAutorun', 1)) -Key 'autorun-default'
Add-Cis 'Turn off Autoplay' 'Enabled: All drives' @(, @($exp, 'NoDriveTypeAutoRun', 255)) -Key 'autoplay-off'
Add-Cis 'Do not display the password reveal button' 'Enabled' @(, @("$pw\CredUI", 'DisablePasswordReveal', 1)) -Key 'no-password-reveal'
Add-Cis 'Enumerate administrator accounts on elevation' 'Disabled' @(, @("$sys\CredUI", 'EnumerateAdministrators', 0)) -Key 'no-enumerate-admins'
Add-Cis 'Allow Diagnostic Data' 'Enabled: Diagnostic data off (not recommended) or Enabled: Send required diagnostic data' @(, @("$pw\DataCollection", 'AllowTelemetry', 1)) -Key 'diagnostic-data'
Add-Cis 'Do not show feedback notifications' 'Enabled' @(, @("$pw\DataCollection", 'DoNotShowFeedbackNotifications', 1)) -Key 'no-feedback-notifications'
Add-Cis 'Toggle user control over Insider builds' 'Disabled' @(, @("$pw\PreviewBuilds", 'AllowBuildPreview', 0)) -Key 'no-insider-builds'
Add-Cis 'Turn off cloud consumer account state content' 'Enabled' @(, @("$pw\CloudContent", 'DisableConsumerAccountStateContent', 1)) -Key 'no-consumer-account-content'
Add-Cis 'Turn off Microsoft consumer experiences' 'Enabled' @(, @("$pw\CloudContent", 'DisableWindowsConsumerFeatures', 1)) -Key 'no-consumer-experiences'
Add-Cis 'Application: Control Event Log behavior when the log file reaches its maximum size' 'Disabled' @(, @("$el\Application", 'Retention', '0', 'String')) -Key 'evtlog-application-retention'
Add-Cis 'Application: Specify the maximum log file size (KB)' 'Enabled: 32,768 or greater' @(, @("$el\Application", 'MaxSize', 32768)) -Key 'evtlog-application-size'
Add-Cis 'Security: Control Event Log behavior when the log file reaches its maximum size' 'Disabled' @(, @("$el\Security", 'Retention', '0', 'String')) -Key 'evtlog-security-retention'
Add-Cis 'Security: Specify the maximum log file size (KB)' 'Enabled: 196,608 or greater' @(, @("$el\Security", 'MaxSize', 196608)) -Key 'evtlog-security-size'
Add-Cis 'Setup: Control Event Log behavior when the log file reaches its maximum size' 'Disabled' @(, @("$el\Setup", 'Retention', '0', 'String')) -Key 'evtlog-setup-retention'
Add-Cis 'Setup: Specify the maximum log file size (KB)' 'Enabled: 32,768 or greater' @(, @("$el\Setup", 'MaxSize', 32768)) -Key 'evtlog-setup-size'
Add-Cis 'System: Control Event Log behavior when the log file reaches its maximum size' 'Disabled' @(, @("$el\System", 'Retention', '0', 'String')) -Key 'evtlog-system-retention'
Add-Cis 'System: Specify the maximum log file size (KB)' 'Enabled: 32,768 or greater' @(, @("$el\System", 'MaxSize', 32768)) -Key 'evtlog-system-size'
Add-Cis 'Turn off Data Execution Prevention for Explorer' 'Disabled' @(, @("$pw\Explorer", 'NoDataExecutionPrevention', 0)) -Key 'explorer-dep'
Add-Cis 'Turn off heap termination on corruption' 'Disabled' @(, @("$pw\Explorer", 'NoHeapTerminationOnCorruption', 0)) -Key 'explorer-heap-termination'
Add-Cis 'Turn off shell protocol protected mode' 'Disabled' @(, @($exp, 'PreXPSP2ShellProtocolBehavior', 0)) -Key 'shell-protocol-protected-mode'
Add-Cis 'Turn off access to the Store' 'Enabled' @(, @("$pw\Explorer", 'NoUseStoreOpenWith', 1)) '' 2 -Key 'no-store-open-with'
Add-Cis 'Prevent the usage of OneDrive for file storage' 'Enabled' @(, @("$pw\OneDrive", 'DisableFileSyncNGSC', 1)) -Key 'no-onedrive'
Add-Cis 'Do not allow passwords to be saved' 'Enabled' @(, @($ts, 'DisablePasswordSaving', 1)) -Key 'rdp-no-saved-passwords'
Add-Cis 'Do not allow drive redirection' 'Enabled' @(, @($ts, 'fDisableCdm', 1)) -Key 'rdp-no-drive-redirection' -Note 'Users can no longer copy files to the server through their own drives in Remote Desktop.'
Add-Cis 'Always prompt for password upon connection' 'Enabled' @(, @($ts, 'fPromptForPassword', 1)) -Key 'rdp-always-prompt'
Add-Cis 'Require secure RPC communication' 'Enabled' @(, @($ts, 'fEncryptRPCTraffic', 1)) -Key 'rdp-secure-rpc'
Add-Cis 'Require use of specific security layer for remote (RDP) connections' 'Enabled: SSL' @(, @($ts, 'SecurityLayer', 2)) -Key 'rdp-security-layer'
Add-Cis 'Require user authentication for remote connections by using Network Level Authentication' 'Enabled' @(, @($ts, 'UserAuthentication', 1)) -Key 'rdp-nla'
Add-Cis 'Set client connection encryption level' 'Enabled: High Level' @(, @($ts, 'MinEncryptionLevel', 3)) -Key 'rdp-encryption-level'
Add-Cis 'Do not delete temp folders upon exit' 'Disabled' @(, @($ts, 'DeleteTempDirsOnExit', 1)) -Key 'rdp-delete-temp'
Add-Cis 'Do not use temporary folders per session' 'Disabled' @(, @($ts, 'PerSessionTempDir', 1)) -Key 'rdp-per-session-temp'
Add-Cis 'Prevent downloading of enclosures' 'Enabled' @(, @('SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds', 'DisableEnclosureDownload', 1)) -Key 'no-feed-enclosures'
Add-Cis 'Allow indexing of encrypted files' 'Disabled' @(, @("$pw\Windows Search", 'AllowIndexingEncryptedStoresOrItems', 0)) -Key 'no-index-encrypted'
Add-Cis 'Allow Cortana' 'Disabled' @(, @("$pw\Windows Search", 'AllowCortana', 0)) -Key 'no-cortana'
Add-Cis 'Allow Cortana above lock screen' 'Disabled' @(, @("$pw\Windows Search", 'AllowCortanaAboveLock', 0)) -Key 'no-cortana-lock'
Add-Cis 'Allow search and Cortana to use location' 'Disabled' @(, @("$pw\Windows Search", 'AllowSearchToUseLocation', 0)) -Key 'no-search-location'
Add-Cis 'Allow Online Tips' 'Disabled' @(, @($exp, 'AllowOnlineTips', 0)) -Key 'no-online-tips'
Add-Cis 'Prevent enabling lock screen camera' 'Enabled' @(, @("$pw\Personalization", 'NoLockScreenCamera', 1)) -Key 'no-lock-screen-camera'
Add-Cis 'Prevent enabling lock screen slide show' 'Enabled' @(, @("$pw\Personalization", 'NoLockScreenSlideshow', 1)) -Key 'no-lock-screen-slideshow'
Add-Cis 'Allow users to enable online speech recognition services' 'Disabled' @(, @('SOFTWARE\Policies\Microsoft\InputPersonalization', 'AllowInputPersonalization', 0)) -Key 'no-online-speech'
Add-Cis 'Apply UAC restrictions to local accounts on network logons' 'Enabled' @(, @($sys, 'LocalAccountTokenFilterPolicy', 0)) 'MS' -Key 'uac-local-accounts-network'
Add-Cis 'Limits print driver installation to Administrators' 'Enabled' @(, @("$prn\PointAndPrint", 'RestrictDriverInstallationToAdministrators', 1)) -Key 'print-drivers-admins-only'
Add-Cis 'Point and Print Restrictions: When installing drivers for a new connection' 'Enabled: Show warning and elevation prompt' @(, @("$prn\PointAndPrint", 'NoWarningNoElevationOnInstall', 0)) -Key 'point-print-new-connection'
Add-Cis 'Point and Print Restrictions: When updating drivers for an existing connection' 'Enabled: Show warning and elevation prompt' @(, @("$prn\PointAndPrint", 'UpdatePromptSettings', 0)) -Key 'point-print-update'
Add-Cis 'Configure Redirection Guard' 'Enabled: Redirection Guard Enabled' @(, @($prn, 'RedirectionguardPolicy', 1)) -Key 'print-redirection-guard'
Add-Cis 'Configure RPC connection settings: Protocol to use for outgoing RPC connections' 'Enabled: RPC over TCP' @(, @("$prn\RPC", 'RpcUseNamedPipeProtocol', 0)) -Key 'print-rpc-over-tcp'
Add-Cis 'Configure RPC over TCP port' 'Enabled: 0' @(, @("$prn\RPC", 'RpcTcpPort', 0)) -Key 'print-rpc-tcp-port'
Add-Cis 'Manage processing of Queue-specific files' 'Enabled: Limit Queue-specific files to Color profiles' @(, @($prn, 'CopyFilesPolicy', 1)) -Key 'print-queue-files'
Add-Cis 'Allow user control over installs' 'Disabled' @(, @("$pw\Installer", 'EnableUserControl', 0)) -Key 'msi-no-user-control'
Add-Cis 'Always install with elevated privileges' 'Disabled' @(, @("$pw\Installer", 'AlwaysInstallElevated', 0)) -Key 'msi-no-elevated'
Add-Cis 'Prevent Internet Explorer security prompt for Windows Installer scripts' 'Disabled' @(, @("$pw\Installer", 'SafeForScripting', 0)) '' 2 -Key 'msi-ie-prompt'
Add-Cis 'Sign-in and lock last interactive user automatically after a restart' 'Disabled' @(, @($sys, 'DisableAutomaticRestartSignOn', 1)) -Key 'no-auto-restart-signon'
Add-Cis 'Turn on PowerShell Script Block Logging' 'Enabled' @(, @("$pw\PowerShell\ScriptBlockLogging", 'EnableScriptBlockLogging', 1)) -Key 'ps-script-block-logging'
Add-Cis 'WinRM Client: Allow Basic authentication' 'Disabled' @(, @("$pw\WinRM\Client", 'AllowBasic', 0)) -Key 'winrm-client-basic'
Add-Cis 'WinRM Client: Allow unencrypted traffic' 'Disabled' @(, @("$pw\WinRM\Client", 'AllowUnencryptedTraffic', 0)) -Key 'winrm-client-unencrypted'
Add-Cis 'WinRM Client: Disallow Digest authentication' 'Enabled' @(, @("$pw\WinRM\Client", 'AllowDigest', 0)) -Key 'winrm-client-digest'
Add-Cis 'WinRM Service: Allow Basic authentication' 'Disabled' @(, @("$pw\WinRM\Service", 'AllowBasic', 0)) -Key 'winrm-service-basic'
Add-Cis 'WinRM Service: Allow unencrypted traffic' 'Disabled' @(, @("$pw\WinRM\Service", 'AllowUnencryptedTraffic', 0)) -Key 'winrm-service-unencrypted'
Add-Cis 'WinRM Service: Disallow WinRM from storing RunAs credentials' 'Enabled' @(, @("$pw\WinRM\Service", 'DisableRunAs', 1)) -Key 'winrm-service-runas'
Add-Cis 'Configure Windows Defender SmartScreen' 'Enabled: Warn and prevent bypass' @(@("$pw\System", 'EnableSmartScreen', 1), @("$pw\System", 'ShellSmartScreenLevel', 'Block', 'String')) -Key 'smartscreen'
Add-Cis 'Configure local setting override for reporting to Microsoft MAPS' 'Disabled' @(, @("$def\Spynet", 'LocalSettingOverrideSpynetReporting', 0)) -Key 'defender-maps-override'
Add-Cis 'Turn on behavior monitoring' 'Enabled' @(, @("$def\Real-Time Protection", 'DisableBehaviorMonitoring', 0)) -Key 'defender-behavior-monitoring'
Add-Cis 'Turn on script scanning' 'Enabled' @(, @("$def\Real-Time Protection", 'DisableScriptScanning', 0)) -Key 'defender-script-scanning'
Add-Cis 'Turn off real-time protection' 'Disabled' @(, @("$def\Real-Time Protection", 'DisableRealtimeMonitoring', 0)) -Key 'defender-realtime-on'
Add-Cis 'Scan removable drives' 'Enabled' @(, @("$def\Scan", 'DisableRemovableDriveScanning', 0)) -Key 'defender-scan-removable'
Add-Cis 'Turn on e-mail scanning' 'Enabled' @(, @("$def\Scan", 'DisableEmailScanning', 0)) -Key 'defender-scan-email'
Add-Cis 'Configure detection for potentially unwanted applications' 'Enabled: Block' @(, @($def, 'PUAProtection', 1)) -Key 'defender-pua'
Add-Cis 'Enable file hash computation feature' 'Enabled' @(, @("$def\MpEngine", 'EnableFileHashComputation', 1)) '' 2 -Key 'defender-file-hash'
Add-Cis 'Prevent users and apps from accessing dangerous websites' 'Enabled: Block' @(, @("$def\Windows Defender Exploit Guard\Network Protection", 'EnableNetworkProtection', 1)) -Key 'defender-network-protection'
Add-Cis 'Windows Firewall: Domain: Logging: Log dropped packets' 'Yes' @(, @('SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging', 'LogDroppedPackets', 1)) -Key 'fw-domain-log-dropped'
Add-Cis 'Windows Firewall: Domain: Logging: Log successful connections' 'Yes' @(, @('SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging', 'LogSuccessfulConnections', 1)) -Key 'fw-domain-log-success'
Add-Cis 'Windows Firewall: Domain: Logging: Size limit (KB)' '16,384 KB or greater' @(, @('SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging', 'LogFileSize', 16384)) -Key 'fw-domain-log-size'
Add-Cis 'Windows Firewall: Private: Logging: Log dropped packets' 'Yes' @(, @('SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging', 'LogDroppedPackets', 1)) -Key 'fw-private-log-dropped'
Add-Cis 'Windows Firewall: Private: Logging: Log successful connections' 'Yes' @(, @('SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging', 'LogSuccessfulConnections', 1)) -Key 'fw-private-log-success'
Add-Cis 'Windows Firewall: Private: Logging: Size limit (KB)' '16,384 KB or greater' @(, @('SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging', 'LogFileSize', 16384)) -Key 'fw-private-log-size'
Add-Cis 'Windows Firewall: Public: Logging: Log dropped packets' 'Yes' @(, @('SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging', 'LogDroppedPackets', 1)) -Key 'fw-public-log-dropped'
Add-Cis 'Windows Firewall: Public: Logging: Log successful connections' 'Yes' @(, @('SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging', 'LogSuccessfulConnections', 1)) -Key 'fw-public-log-success'
Add-Cis 'Windows Firewall: Public: Logging: Size limit (KB)' '16,384 KB or greater' @(, @('SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging', 'LogFileSize', 16384)) -Key 'fw-public-log-size'

# ================================================================ CIS hardening: Advanced Audit Policy (auditpol)
Add-Audit 'Credential Validation' '923F' 3
Add-Audit 'Kerberos Authentication Service' '9242' 3 $false 'DC'
Add-Audit 'Kerberos Service Ticket Operations' '9240' 3 $false 'DC'
Add-Audit 'Application Group Management' '9239' 3
Add-Audit 'Computer Account Management' '9236' 1 $true 'DC'
Add-Audit 'Distribution Group Management' '9238' 1 $true 'DC'
Add-Audit 'Other Account Management Events' '923A' 1 $true 'DC'
Add-Audit 'Security Group Management' '9237' 1 $true
Add-Audit 'User Account Management' '9235' 3
Add-Audit 'PNP Activity' '9248' 1 $true
Add-Audit 'Process Creation' '922B' 1 $true
Add-Audit 'Directory Service Access' '923B' 2 $true 'DC'
Add-Audit 'Directory Service Changes' '923C' 1 $true 'DC'
Add-Audit 'Account Lockout' '9217' 2 $true
Add-Audit 'Group Membership' '9249' 1 $true
Add-Audit 'Logoff' '9216' 1 $true
Add-Audit 'Logon' '9215' 3
Add-Audit 'Other Logon/Logoff Events' '921C' 3
Add-Audit 'Special Logon' '921B' 1 $true
Add-Audit 'Detailed File Share' '9244' 2 $true
Add-Audit 'File Share' '9224' 3
Add-Audit 'Other Object Access Events' '9227' 3
Add-Audit 'Removable Storage' '9245' 3
Add-Audit 'Audit Policy Change' '922F' 1 $true
Add-Audit 'Authentication Policy Change' '9230' 1 $true
Add-Audit 'Authorization Policy Change' '9231' 1 $true
Add-Audit 'MPSSVC Rule-Level Policy Change' '9232' 3
Add-Audit 'Other Policy Change Events' '9234' 2 $true
Add-Audit 'Sensitive Privilege Use' '9228' 3
Add-Audit 'IPsec Driver' '9213' 3
Add-Audit 'Other System Events' '9214' 3
Add-Audit 'Security State Change' '9210' 1 $true
Add-Audit 'Security System Extension' '9211' 1 $true
Add-Audit 'System Integrity' '9212' 3

# ================================================================ CIS hardening: services
Add-Svc 'cis-svc-spooler-dc' "Ensure 'Print Spooler (Spooler)' is set to 'Disabled' (DC only)" 'CIS hardening' 'Spooler' $dcOnly 'CIS Microsoft Windows Server benchmark, Level 1, domain controllers only.'
Add-Svc 'cis-svc-xbox-auth' "Ensure 'Xbox Accessory Management Service (XboxGipSvc)' is set to 'Disabled'" 'CIS hardening' 'XboxGipSvc' '' 'CIS benchmark, Level 1 (Windows Server with Desktop Experience).'
Add-Svc 'cis-svc-xbl-auth' "Ensure 'Xbox Live Auth Manager (XblAuthManager)' is set to 'Disabled'" 'CIS hardening' 'XblAuthManager' '' 'CIS benchmark, Level 1 (Windows Server with Desktop Experience).'
Add-Svc 'cis-svc-xbl-game-save' "Ensure 'Xbox Live Game Save (XblGameSave)' is set to 'Disabled'" 'CIS hardening' 'XblGameSave' '' 'CIS benchmark, Level 1 (Windows Server with Desktop Experience).'
Add-Svc 'cis-svc-xbox-net' "Ensure 'Xbox Live Networking Service (XboxNetApiSvc)' is set to 'Disabled'" 'CIS hardening' 'XboxNetApiSvc' '' 'CIS benchmark, Level 1 (Windows Server with Desktop Experience).'
Add-Svc 'cis-svc-simptcp' "Ensure 'Simple TCP/IP Services (simptcp)' is set to 'Disabled' or 'Not Installed'" 'CIS hardening' 'simptcp' '' 'CIS benchmark, Level 1.'
Add-Svc 'cis-svc-wmp-network' "Ensure 'Windows Media Player Network Sharing Service (WMPNetworkSvc)' is set to 'Disabled' or 'Not Installed'" 'CIS hardening' 'WMPNetworkSvc' '' 'CIS benchmark, Level 2.'
Add-Svc 'cis-svc-ssdp' "Ensure 'SSDP Discovery (SSDPSRV)' is set to 'Disabled'" 'CIS hardening' 'SSDPSRV' '' 'CIS benchmark, Level 2.'
Add-Svc 'cis-svc-upnp' "Ensure 'UPnP Device Host (upnphost)' is set to 'Disabled'" 'CIS hardening' 'upnphost' '' 'CIS benchmark, Level 2.'
Add-Svc 'cis-svc-browser' "Ensure 'Computer Browser (Browser)' is set to 'Disabled' or 'Not Installed'" 'CIS hardening' 'Browser' '' 'CIS benchmark, Level 2. Only on Windows versions that still have SMB1 browsing.'
Add-Svc 'cis-svc-lxss' "Ensure 'LxssManager (LxssManager)' is set to 'Disabled' or 'Not Installed'" 'CIS hardening' 'LxssManager' '' 'CIS benchmark, Level 1 (Windows Subsystem for Linux).'

# ================================================================ diagnostics (read-only)
Add-Diag 'pending-reboot' 'Pending restart check' 'Exit 1 when the server waits for a restart (Windows Update, servicing, file renames, SCCM client).' @'
$why = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $why += 'Component servicing' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $why += 'Windows Update' }
if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations) { $why += 'File rename operations' }
try { $c = Invoke-CimMethod -Namespace root\ccm\ClientSDK -ClassName CCM_ClientUtilities -MethodName DetermineIfRebootPending -ErrorAction Stop; if ($c.RebootPending -or $c.IsHardRebootPending) { $why += 'SCCM client' } } catch { }
if ($why) { "Restart pending: $($why -join ', ')"; exit 1 }
'No restart pending'; exit 0
'@
Add-Diag 'disk-space' 'Disk free space' 'Free space of every fixed disk. Exit 1 when a disk has less than 10% free.' @'
$low = $false
foreach ($d in Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3') {
    $pct = if ($d.Size) { [math]::Round($d.FreeSpace / $d.Size * 100, 1) } else { 0 }
    if ($pct -lt 10) { $low = $true }
    "{0} {1:N1} GB free of {2:N1} GB ({3}%)" -f $d.DeviceID, ($d.FreeSpace / 1GB), ($d.Size / 1GB), $pct
}
if ($low) { exit 1 } else { exit 0 }
'@
Add-Diag 'last-updates' 'Last installed updates' 'The 15 most recent updates (KB) with their install date.' @'
Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 15 | ForEach-Object { "{0}  {1:yyyy-MM-dd}  {2}" -f $_.HotFixID, $_.InstalledOn, $_.Description }
exit 0
'@
Add-Diag 'uptime' 'Uptime and last boot' 'When the server last started, and the Windows version and build.' @'
$os = Get-CimInstance Win32_OperatingSystem
$ubr = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
"Last boot: {0:yyyy-MM-dd HH:mm}  (up {1:N1} days)" -f $os.LastBootUpTime, ((Get-Date) - $os.LastBootUpTime).TotalDays
"$($os.Caption) build $($os.BuildNumber).$ubr"
exit 0
'@
Add-Diag 'sccm-client' 'SCCM client health' 'Client service, version, site, management point and last policy request.' @'
$s = Get-Service CcmExec -ErrorAction SilentlyContinue
if (-not $s) { 'SCCM client not installed'; exit 1 }
"CcmExec service: $($s.Status)"
try { $c = Get-CimInstance -Namespace root\ccm -ClassName SMS_Client -ErrorAction Stop; "Client version: $($c.ClientVersion)" } catch { }
try { $a = Get-CimInstance -Namespace root\ccm -ClassName SMS_Authority -ErrorAction Stop; "Site: $($a.Name -replace 'SMS:', '')  Management point: $($a.CurrentManagementPoint)" } catch { }
try { $p = Get-CimInstance -Namespace root\ccm\Scheduler -ClassName CCM_Scheduler_History -Filter "ScheduleID='{00000000-0000-0000-0000-000000000021}'" -ErrorAction Stop | Select-Object -First 1; "Last machine policy request: $($p.LastTriggerTime)" } catch { }
if ($s.Status -ne 'Running') { exit 1 } else { exit 0 }
'@
Add-Diag 'sccm-cache' 'SCCM client cache size and use' 'Configured size, used space and the number of cached items.' @'
try {
    $ui = New-Object -ComObject UIResource.UIResourceMgr
    $c = $ui.GetCacheInfo()
    $items = @($c.GetCacheElements())
    $used = ($items | Measure-Object ContentSize -Sum).Sum / 1KB
    "Cache: $($c.Location)  size $($c.TotalSize) MB  used {0:N0} MB  items $($items.Count)" -f $used
    exit 0
} catch { "SCCM client cache not available: $($_.Exception.Message)"; exit 1 }
'@
Add-Diag 'wu-settings' 'Windows Update settings (WSUS / SCCM)' 'Where the server gets updates from, and the Windows Update service state.' @'
$p = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction SilentlyContinue
$au = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
"WSUS server: $(if ($p.WUServer) { $p.WUServer } else { '(none)' })  UseWUServer: $($au.UseWUServer)  AUOptions: $($au.AUOptions)"
"wuauserv: $((Get-Service wuauserv).Status)  BITS: $((Get-Service BITS).Status)"
try { $r = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results; "Last search: $($r.LastSearchSuccessDate)  Last install: $($r.LastInstallationSuccessDate)" } catch { }
exit 0
'@
Add-Diag 'local-admins' 'Local Administrators group members' 'Members of the local Administrators group (any language: by SID).' @'
$g = ([ADSI]"WinNT://$env:COMPUTERNAME").Children | Where-Object { $_.SchemaClassName -eq 'group' -and (New-Object Security.Principal.SecurityIdentifier($_.objectSid[0], 0)).Value -eq 'S-1-5-32-544' }
foreach ($m in @($g.Invoke('Members'))) { $m.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $m, $null) -replace '^WinNT://', '' }
exit 0
'@
Add-Diag 'stopped-auto-services' 'Automatic services that are not running' 'Services set to start automatically that are stopped (delayed-start and trigger services are left out). Exit 1 when there are any.' @'
$skip = 'gupdate|edgeupdate|sppsvc|RemoteRegistry|MapsBroker|tiledatamodelsvc|CDPSvc|WbioSrvc|ShellHWDetection|TrustedInstaller|clr_optimization|sysmain'
$bad = @(Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State<>'Running'" | Where-Object { $_.Name -notmatch $skip -and -not (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($_.Name)" -Name DelayedAutostart -ErrorAction SilentlyContinue).DelayedAutostart -and -not (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\$($_.Name)\TriggerInfo") })
foreach ($s in $bad) { "$($s.Name)  ($($s.DisplayName))  $($s.State)" }
if ($bad) { exit 1 } else { 'All automatic services are running'; exit 0 }
'@
Add-Diag 'listening-ports' 'Listening TCP ports' 'TCP ports this server listens on, with the process.' @'
$proc = @{}; Get-Process | ForEach-Object { $proc[$_.Id] = $_.ProcessName }
Get-NetTCPConnection -State Listen | Sort-Object LocalPort -Unique | ForEach-Object { "{0,-6} {1,-15} {2}" -f $_.LocalPort, $_.LocalAddress, $proc[[int]$_.OwningProcess] }
exit 0
'@
Add-Diag 'schannel' 'TLS / SSL settings (SCHANNEL)' 'Which protocols and ciphers are turned on or off in the registry (not set = Windows default).' @'
$b = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
foreach ($p in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3') { foreach ($side in 'Server', 'Client') {
    $v = Get-ItemProperty "$b\Protocols\$p\$side" -ErrorAction SilentlyContinue
    "{0} {1}: Enabled={2} DisabledByDefault={3}" -f $p, $side, $(if ($null -ne $v.Enabled) { $v.Enabled } else { 'not set' }), $(if ($null -ne $v.DisabledByDefault) { $v.DisabledByDefault } else { 'not set' }) } }
foreach ($c in Get-ChildItem "$b\Ciphers" -ErrorAction SilentlyContinue) { "Cipher $($c.PSChildName): Enabled=$((Get-ItemProperty $c.PSPath -ErrorAction SilentlyContinue).Enabled)" }
exit 0
'@
Add-Diag 'smb-config' 'SMB server settings' 'SMB1, signing and encryption on this server.' @'
$c = Get-SmbServerConfiguration
"SMB1: $($c.EnableSMB1Protocol)  SMB2/3: $($c.EnableSMB2Protocol)  Require signing: $($c.RequireSecuritySignature)  Encrypt data: $($c.EncryptData)  Reject unencrypted: $($c.RejectUnencryptedAccess)"
exit 0
'@
Add-Diag 'installed-software' 'Installed software' 'Name, version and publisher of the installed programs (64-bit and 32-bit).' @'
$r = foreach ($view in 'Registry64', 'Registry32') {
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view).OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
    if ($base) { foreach ($n in $base.GetSubKeyNames()) { $k = $base.OpenSubKey($n); if ($k.GetValue('DisplayName') -and -not $k.GetValue('SystemComponent')) { "{0} | {1} | {2}" -f $k.GetValue('DisplayName'), $k.GetValue('DisplayVersion'), $k.GetValue('Publisher') }; $k.Close() } }
}
$r | Sort-Object -Unique
exit 0
'@
Add-Diag 'certs-expiring' 'Certificates that expire soon' 'Computer certificates (Personal store) that expire within 60 days, or already expired. Exit 1 when there are any.' @'
$soon = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.NotAfter -lt (Get-Date).AddDays(60) })
foreach ($c in $soon) { "{0:yyyy-MM-dd}  {1}  {2}" -f $c.NotAfter, $c.Subject, $c.Thumbprint }
if ($soon) { exit 1 } else { 'No certificate expires in the next 60 days'; exit 0 }
'@
Add-Diag 'system-errors' 'System errors in the last 24 hours' 'Critical and error events of the System log (newest 20).' @'
$e = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = 1, 2; StartTime = (Get-Date).AddDays(-1) } -MaxEvents 20 -ErrorAction SilentlyContinue)
foreach ($x in $e) { "{0:yyyy-MM-dd HH:mm} {1} {2}: {3}" -f $x.TimeCreated, $x.ProviderName, $x.Id, (($x.Message -split "`n")[0]).Trim() }
if (-not $e) { 'No critical or error events in the last 24 hours' }
exit 0
'@
Add-Diag 'firewall' 'Windows Firewall profiles' 'On or off, and the default actions, for each profile.' @'
Get-NetFirewallProfile | ForEach-Object { "{0}: Enabled={1} Inbound={2} Outbound={3} LogDropped={4}" -f $_.Name, $_.Enabled, $_.DefaultInboundAction, $_.DefaultOutboundAction, $_.LogBlocked }
exit 0
'@
Add-Diag 'defender' 'Microsoft Defender status' 'Real-time protection, signature age and last scan.' @'
try { $s = Get-MpComputerStatus -ErrorAction Stop } catch { 'Microsoft Defender is not available (another antivirus?)'; exit 0 }
"Real-time: $($s.RealTimeProtectionEnabled)  Mode: $($s.AMRunningMode)  Signatures: $($s.AntivirusSignatureVersion) ($($s.AntivirusSignatureAge) days old)  Last quick scan: $($s.QuickScanEndTime)"
if ($s.AntivirusSignatureAge -gt 3) { exit 1 } else { exit 0 }
'@
Add-Diag 'bitlocker' 'BitLocker status' 'Protection status of each volume.' @'
try { Get-BitLockerVolume -ErrorAction Stop | ForEach-Object { "{0} {1} {2} {3}%" -f $_.MountPoint, $_.ProtectionStatus, $_.VolumeStatus, $_.EncryptionPercentage } } catch { 'BitLocker is not installed on this server' }
exit 0
'@
Add-Diag 'time-sync' 'Time synchronization' 'Time source and last successful sync (w32tm).' @'
& w32tm.exe /query /status 2>&1 | Select-Object -First 12
exit 0
'@
Add-Diag 'network' 'Network adapters, IP and DNS servers' 'IP addresses, gateway and DNS servers per adapter (stays inside SCCM).' @'
Get-NetIPConfiguration | ForEach-Object { "{0}: IP {1}  Gateway {2}  DNS {3}" -f $_.InterfaceAlias, (@($_.IPv4Address.IPAddress) -join ','), (@($_.IPv4DefaultGateway.NextHop) -join ','), (@($_.DNSServer | Where-Object AddressFamily -eq 2 | ForEach-Object ServerAddresses) -join ',') }
exit 0
'@
Add-Diag 'top-processes' 'Top processes by CPU and memory' 'The 10 processes that use the most CPU time and the most memory.' @'
'By CPU (seconds):'; Get-Process | Sort-Object CPU -Descending | Select-Object -First 10 | ForEach-Object { "  {0,-30} {1,10:N0}" -f $_.ProcessName, $_.CPU }
'By memory (MB):'; Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 10 | ForEach-Object { "  {0,-30} {1,10:N0}" -f $_.ProcessName, ($_.WorkingSet64 / 1MB) }
exit 0
'@
Add-Diag 'scheduled-tasks' 'Scheduled tasks (not Microsoft)' 'Tasks outside \Microsoft\, with the account they run as.' @'
Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object { "{0}{1}  [{2}]  as {3}" -f $_.TaskPath, $_.TaskName, $_.State, $_.Principal.UserId }
exit 0
'@
Add-Diag 'secure-channel' 'Domain secure channel test' 'Exit 1 when the trust between this server and the domain is broken.' @'
try { if (Test-ComputerSecureChannel -ErrorAction Stop) { 'The secure channel to the domain is OK'; exit 0 } else { 'The secure channel to the domain is BROKEN'; exit 1 } } catch { "Not tested: $($_.Exception.Message)"; exit 0 }
'@
Add-Diag 'gpresult' 'Group Policy applied to the computer' 'Applied computer GPOs and the last time Group Policy was applied.' @'
& gpresult.exe /r /scope computer 2>&1 | Where-Object { $_.Trim() } | Select-Object -First 60
exit 0
'@
Add-Diag 'features' 'Installed roles and features' 'Windows Server roles and features that are installed.' @'
try { Get-WindowsFeature -ErrorAction Stop | Where-Object Installed | ForEach-Object { $_.Name } } catch { Get-WindowsOptionalFeature -Online | Where-Object State -eq 'Enabled' | ForEach-Object FeatureName }
exit 0
'@
Add-Diag 'dotnet' '.NET Framework and PowerShell versions' '.NET Framework 4.x release, .NET runtimes, PowerShell version and execution policy.' @'
$r = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
$v = switch ($r) { { $_ -ge 533320 } { '4.8.1'; break } { $_ -ge 528040 } { '4.8'; break } { $_ -ge 461808 } { '4.7.2'; break } { $_ -ge 461308 } { '4.7.1'; break } { $_ -ge 460798 } { '4.7'; break } { $_ -ge 394802 } { '4.6.2'; break } default { if ($r) { "older ($r)" } else { 'not installed' } } }
".NET Framework: $v"
$dn = Join-Path $env:ProgramFiles 'dotnet\shared'
if (Test-Path $dn) { Get-ChildItem $dn -Directory | ForEach-Object { $n = $_.Name; Get-ChildItem $_.FullName -Directory | ForEach-Object { ".NET runtime: $n $($_.Name)" } } }
"PowerShell: $($PSVersionTable.PSVersion)  Execution policy (machine): $(Get-ExecutionPolicy -Scope LocalMachine)"
exit 0
'@
Add-Diag 'memory-pagefile' 'Memory and page file' 'Physical memory in use and the page file.' @'
$os = Get-CimInstance Win32_OperatingSystem
"Memory: {0:N1} GB used of {1:N1} GB" -f (($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / 1MB), ($os.TotalVisibleMemorySize / 1MB)
Get-CimInstance Win32_PageFileUsage | ForEach-Object { "Page file $($_.Name): $($_.CurrentUsage) MB used of $($_.AllocatedBaseSize) MB (peak $($_.PeakUsage))" }
exit 0
'@
Add-Diag 'shares' 'Shared folders' 'Shares of this server and their paths (no permissions changed).' @'
Get-SmbShare | ForEach-Object { "{0,-20} {1}  {2}" -f $_.Name, $_.Path, $_.Description }
exit 0
'@
Add-Diag 'logged-on-users' 'Signed-in users' 'Who is signed in (console and Remote Desktop).' @'
$q = & quser.exe 2>&1
if ($LASTEXITCODE -ne 0) { 'Nobody is signed in' } else { $q }
exit 0
'@
Add-Diag 'failed-logons' 'Failed sign-ins in the last 24 hours' 'Count of failed sign-ins (event 4625) per account. Needs Logon auditing.' @'
$e = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = (Get-Date).AddDays(-1) } -MaxEvents 2000 -ErrorAction SilentlyContinue)
if (-not $e) { 'No failed sign-ins in the last 24 hours'; exit 0 }
$e | ForEach-Object { $x = [xml]$_.ToXml(); ($x.Event.EventData.Data | Where-Object Name -eq 'TargetUserName').'#text' } | Group-Object | Sort-Object Count -Descending | Select-Object -First 15 | ForEach-Object { "{0,5}  {1}" -f $_.Count, $_.Name }
exit 0
'@
Add-Diag 'spectre-status' 'CPU side-channel mitigation settings' 'The registry values of KB4072698 and the CPU model.' @'
$m = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' -ErrorAction SilentlyContinue
"CPU: $((Get-CimInstance Win32_Processor | Select-Object -First 1).Name)"
"FeatureSettingsOverride: $(if ($null -ne $m.FeatureSettingsOverride) { $m.FeatureSettingsOverride } else { 'not set' })  FeatureSettingsOverrideMask: $(if ($null -ne $m.FeatureSettingsOverrideMask) { $m.FeatureSettingsOverrideMask } else { 'not set' })"
exit 0
'@
Add-Diag 'vbs-secure-boot-tpm' 'Secure Boot, TPM and Credential Guard' 'Secure Boot state, TPM and virtualization-based security.' @'
try { "Secure Boot: $(Confirm-SecureBootUEFI -ErrorAction Stop)" } catch { 'Secure Boot: not supported (BIOS mode) or unknown' }
try { $t = Get-Tpm -ErrorAction Stop; "TPM: present=$($t.TpmPresent) ready=$($t.TpmReady)" } catch { 'TPM: unknown' }
try { $d = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop; "VBS: $($d.VirtualizationBasedSecurityStatus) (2 = running)  Running services: $(@($d.SecurityServicesRunning) -join ',') (1 = Credential Guard, 2 = HVCI)" } catch { 'VBS: unknown' }
exit 0
'@
Add-Diag 'activation' 'Windows activation' 'License status of Windows (1 = licensed).' @'
Get-CimInstance SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL AND Name LIKE 'Windows%'" | ForEach-Object { "$($_.Name): LicenseStatus=$($_.LicenseStatus)" }
exit 0
'@
Add-Diag 'winrm' 'WinRM listeners and settings' 'WinRM service, listeners and authentication settings.' @'
"WinRM service: $((Get-Service WinRM).Status)"
& winrm.exe enumerate winrm/config/listener 2>&1 | Where-Object { $_ -match 'Transport|Port|Address|Enabled' }
& winrm.exe get winrm/config/service/auth 2>&1 | Where-Object { $_ -match '=' }
exit 0
'@
Add-Diag 'proxy' 'Proxy settings (WinHTTP)' 'The proxy used by system services such as Windows Update.' @'
& netsh.exe winhttp show proxy
exit 0
'@
Add-Diag 'hosts-file' 'Hosts file entries' 'Lines of the hosts file that are not comments.' @'
$h = Get-Content (Join-Path $env:windir 'System32\drivers\etc\hosts') | Where-Object { $_.Trim() -and $_.Trim() -notlike '#*' }
if ($h) { $h } else { 'The hosts file has no entries' }
exit 0
'@
Add-Diag 'startup' 'Programs that start automatically' 'Run keys and Startup folders (Win32_StartupCommand).' @'
Get-CimInstance Win32_StartupCommand | ForEach-Object { "{0} | {1} | {2}" -f $_.Name, $_.Command, $_.Location }
exit 0
'@
Add-Diag 'problem-devices' 'Devices with problems' 'Devices that Device Manager shows with an error. Exit 1 when there are any.' @'
$d = @(Get-CimInstance Win32_PnPEntity | Where-Object { $_.ConfigManagerErrorCode -ne 0 })
foreach ($x in $d) { "Error $($x.ConfigManagerErrorCode): $($x.Name)" }
if ($d) { exit 1 } else { 'No device has an error'; exit 0 }
'@
Add-Diag 'crash-dumps' 'Recent crashes (blue screens)' 'Memory dump files and BugCheck events of the last 30 days. Exit 1 when there are any.' @'
$e = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting'; StartTime = (Get-Date).AddDays(-30) } -ErrorAction SilentlyContinue)
foreach ($x in $e) { "{0:yyyy-MM-dd HH:mm} {1}" -f $x.TimeCreated, (($x.Message -split "`n")[0]) }
$f = @(Get-ChildItem (Join-Path $env:windir 'Minidump') -ErrorAction SilentlyContinue | Where-Object LastWriteTime -gt (Get-Date).AddDays(-30))
foreach ($x in $f) { "Dump: $($x.Name) $($x.LastWriteTime)" }
if ($e -or $f) { exit 1 } else { 'No crash in the last 30 days'; exit 0 }
'@
Add-Diag 'sccm-updates-pending' 'SCCM: software updates waiting on this server' 'Updates the SCCM client has to install, with their state.' @'
try { $u = @(Get-CimInstance -Namespace root\ccm\ClientSDK -ClassName CCM_SoftwareUpdate -ErrorAction Stop) } catch { 'SCCM client not available'; exit 0 }
$st = @{ 0 = 'None'; 1 = 'Available'; 2 = 'Submitted'; 3 = 'Detecting'; 4 = 'PreDownload'; 5 = 'Downloading'; 6 = 'WaitInstall'; 7 = 'Installing'; 8 = 'PendingSoftReboot'; 9 = 'PendingHardReboot'; 10 = 'WaitReboot'; 11 = 'Verifying'; 12 = 'InstallComplete'; 13 = 'Error'; 14 = 'WaitServiceWindow' }
foreach ($x in $u) { "{0}  {1}  {2}" -f $x.ArticleID, $st[[int]$x.EvaluationState], $x.Name }
if (-not $u) { 'No update is waiting' }
exit 0
'@
Add-Diag 'sccm-apps' 'SCCM: application deployments on this server' 'Applications deployed to this server and whether they are installed.' @'
try { Get-CimInstance -Namespace root\ccm\ClientSDK -ClassName CCM_Application -ErrorAction Stop | ForEach-Object { "{0} | {1} | {2}" -f $_.FullName, $_.InstallState, $_.EvaluationState } } catch { 'SCCM client not available' }
exit 0
'@
Add-Diag 'audit-policy' 'Audit policy summary' 'Advanced audit policy of every subcategory (auditpol).' @'
& auditpol.exe /get /category:* 2>&1 | Where-Object { $_.Trim() }
exit 0
'@
Add-Diag 'ntlm-kerberos' 'NTLM, LM and Kerberos settings' 'LmCompatibilityLevel, NoLMHash, NTLM session security and Kerberos encryption types.' @'
$l = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
$m = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' -ErrorAction SilentlyContinue
$k = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' -ErrorAction SilentlyContinue
"LmCompatibilityLevel: $($l.LmCompatibilityLevel)  NoLMHash: $($l.NoLMHash)  RunAsPPL: $($l.RunAsPPL)"
"NTLMMinClientSec: $($m.NTLMMinClientSec)  NTLMMinServerSec: $($m.NTLMMinServerSec)  RestrictSendingNTLMTraffic: $($m.RestrictSendingNTLMTraffic)"
"Kerberos SupportedEncryptionTypes: $($k.SupportedEncryptionTypes)"
exit 0
'@
Add-Diag 'office-version' 'Microsoft Office version' 'Click-to-Run Office version, channel and update settings.' @'
$c = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration' -ErrorAction SilentlyContinue
if (-not $c) { 'Office Click-to-Run is not installed'; exit 0 }
"Version: $($c.VersionToReport)  Platform: $($c.Platform)  Products: $($c.ProductReleaseIds)  Channel: $($c.CDNBaseUrl -replace '.*/', '')  Updates enabled: $($c.UpdatesEnabled)"
exit 0
'@
Add-Diag 'wmi-check' 'WMI repository check' 'winmgmt /verifyrepository (read-only check). Exit 1 when it is inconsistent.' @'
$o = & winmgmt.exe /verifyrepository 2>&1
$o
if ($o -match 'inconsistent') { exit 1 } else { exit 0 }
'@
Add-Diag 'sql-instances' 'SQL Server instances and versions' 'SQL Server instances on this server, their version and edition.' @'
$k = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL' -ErrorAction SilentlyContinue
if (-not $k) { 'No SQL Server instance'; exit 0 }
foreach ($p in $k.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) { $s = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$($p.Value)\Setup" -ErrorAction SilentlyContinue; "$($p.Name): $($s.Version) $($s.Edition) (patch level $($s.PatchLevel))" }
exit 0
'@
Add-Diag 'iis-sites' 'IIS sites and bindings' 'Web sites with their bindings and state.' @'
$ac = Join-Path $env:windir 'System32\inetsrv\appcmd.exe'
if (-not (Test-Path $ac)) { 'IIS is not installed'; exit 0 }
& $ac list site
exit 0
'@
Add-Diag 'rdp-settings' 'Remote Desktop settings' 'Is Remote Desktop on, NLA, security layer and encryption level.' @'
$t = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue
$r = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue
"Remote Desktop: $(if ($t.fDenyTSConnections -eq 0) { 'on' } else { 'off' })  NLA: $($r.UserAuthentication)  SecurityLayer: $($r.SecurityLayer)  MinEncryptionLevel: $($r.MinEncryptionLevel)  Port: $($r.PortNumber)"
exit 0
'@
Add-Diag 'ssl-protocols-dotnet' '.NET Framework TLS settings' 'SchUseStrongCrypto and SystemDefaultTlsVersions for .NET 4 and 2 (64-bit and 32-bit).' @'
foreach ($p in 'SOFTWARE\Microsoft\.NETFramework\v4.0.30319', 'SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v4.0.30319', 'SOFTWARE\Microsoft\.NETFramework\v2.0.50727', 'SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v2.0.50727') {
    $v = Get-ItemProperty "HKLM:\$p" -ErrorAction SilentlyContinue
    "$($p): SchUseStrongCrypto=$($v.SchUseStrongCrypto) SystemDefaultTlsVersions=$($v.SystemDefaultTlsVersions)" }
exit 0
'@

# ================================================================ maintenance
$ccmTrigger = @'
param(
    # Which client action: MachinePolicy, UpdateScan, UpdateDeployment, AppDeployment, HardwareInventory, SoftwareInventory, DiscoveryData
    [string]$Action = 'MachinePolicy'
)
$ids = @{ MachinePolicy = '{00000000-0000-0000-0000-000000000021}'; UpdateScan = '{00000000-0000-0000-0000-000000000113}'; UpdateDeployment = '{00000000-0000-0000-0000-000000000108}'
          AppDeployment = '{00000000-0000-0000-0000-000000000121}'; HardwareInventory = '{00000000-0000-0000-0000-000000000001}'; SoftwareInventory = '{00000000-0000-0000-0000-000000000002}'; DiscoveryData = '{00000000-0000-0000-0000-000000000003}' }
if (-not $ids.ContainsKey($Action)) { "Unknown action $Action. Use one of: $($ids.Keys -join ', ')"; exit 1 }
try { Invoke-CimMethod -Namespace root\ccm -ClassName SMS_Client -MethodName TriggerSchedule -Arguments @{ sScheduleID = $ids[$Action] } -ErrorAction Stop | Out-Null; "$Action started." ; exit 0 }
catch { "Could not start $($Action): $($_.Exception.Message)"; exit 1 }
'@
Add-Maint 'sccm-trigger' 'SCCM client: run a client action now' 'Machine policy, update scan, update deployment evaluation, application evaluation or an inventory, without waiting for the schedule.' $ccmTrigger
Add-Maint 'sccm-restart-client' 'SCCM client: restart the client service' 'Restarts CcmExec (the SCCM agent). Running installations finish first.' @'
try { Restart-Service CcmExec -Force -ErrorAction Stop; "CcmExec restarted: $((Get-Service CcmExec).Status)"; exit 0 } catch { "Could not restart CcmExec: $($_.Exception.Message)"; exit 1 }
'@
Add-Maint 'sccm-repair-client' 'SCCM client: repair' 'Starts ccmrepair.exe in the background (it takes several minutes; check ccmrepair.log).' @'
$exe = Join-Path $env:windir 'CCM\ccmrepair.exe'
if (-not (Test-Path $exe)) { 'ccmrepair.exe not found: the SCCM client is not installed'; exit 1 }
Start-Process $exe -WindowStyle Hidden
'ccmrepair started. Results in C:\Windows\CCM\Logs\ccmrepair.log.'
exit 0
'@
Add-Maint 'sccm-clear-cache' 'SCCM client: clear old cache content' 'Removes cached content not used for the given number of days (content still needed is downloaded again).' @'
param(
    # Remove content not used for this many days
    [int]$Days = 30
)
try {
    $ui = New-Object -ComObject UIResource.UIResourceMgr; $c = $ui.GetCacheInfo()
    $old = @($c.GetCacheElements() | Where-Object { [datetime]$_.LastReferenceTime -lt (Get-Date).AddDays(-$Days) })
    foreach ($e in $old) { $c.DeleteCacheElement($e.CacheElementID) }
    "$($old.Count) cached item(s) removed ({0:N0} MB)." -f (($old | Measure-Object ContentSize -Sum).Sum / 1KB)
    exit 0
} catch { "Could not clear the cache: $($_.Exception.Message)"; exit 1 }
'@ -Note 'Content in use by a running deployment is not removed.'
Add-Maint 'clean-temp' 'Clean the Windows temp folder' 'Deletes files older than the given number of days from C:\Windows\Temp (files in use are skipped).' @'
param(
    # Delete files older than this many days
    [int]$Days = 7
)
$t = Join-Path $env:windir 'Temp'; $n = 0; $size = 0
Get-ChildItem -LiteralPath $t -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$Days) } | ForEach-Object { try { $s = $_.Length; Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop; $n++; $size += $s } catch { } }
"$n file(s) removed ({0:N0} MB)." -f ($size / 1MB)
exit 0
'@
Add-Maint 'reset-wu' 'Reset Windows Update components' 'Stops the update services, renames SoftwareDistribution and catroot2, and starts them again. For servers that cannot scan or install updates.' @'
$svc = 'wuauserv', 'bits', 'cryptsvc', 'msiserver'
foreach ($s in $svc) { Stop-Service $s -Force -ErrorAction SilentlyContinue }
$stamp = Get-Date -Format 'yyyyMMddHHmm'
foreach ($d in (Join-Path $env:windir 'SoftwareDistribution'), (Join-Path $env:windir 'System32\catroot2')) { if (Test-Path $d) { try { Rename-Item -LiteralPath $d -NewName ((Split-Path $d -Leaf) + ".old-$stamp") -ErrorAction Stop; "Renamed $d" } catch { "Could not rename $($d): $($_.Exception.Message)" } } }
foreach ($s in $svc) { Start-Service $s -ErrorAction SilentlyContinue }
'Windows Update components reset. Run an update scan (SCCM client: run a client action, UpdateScan).'
exit 0
'@ -Note 'Update history shown in Settings is lost (installed updates are not). The .old folders can be deleted after a successful scan.'
Add-Maint 'component-cleanup' 'Windows component store cleanup (DISM)' 'Starts DISM /StartComponentCleanup in the background to free disk space in WinSxS.' @'
Start-Process dism.exe -ArgumentList '/Online /Cleanup-Image /StartComponentCleanup /Quiet' -WindowStyle Hidden
'DISM component cleanup started in the background (it can take 30 minutes or more; see C:\Windows\Logs\DISM\dism.log).'
exit 0
'@ -Note 'Installed updates can no longer be uninstalled after the cleanup.'
Add-Maint 'time-resync' 'Synchronize the time now' 'w32tm /resync, then shows the time source.' @'
& w32tm.exe /resync /force 2>&1
& w32tm.exe /query /source 2>&1
exit 0
'@
Add-Maint 'dns-flush-register' 'Flush DNS cache and register in DNS' 'ipconfig /flushdns and /registerdns.' @'
& ipconfig.exe /flushdns | Out-Null; & ipconfig.exe /registerdns | Out-Null
'DNS cache flushed; DNS registration started.'
exit 0
'@
Add-Maint 'gpupdate' 'Apply Group Policy now (computer)' 'gpupdate /target:computer /force.' @'
& gpupdate.exe /target:computer /force 2>&1 | Where-Object { $_.Trim() }
exit 0
'@
Add-Maint 'restart-service' 'Restart a service' 'Restarts the named service (and the services that depend on it).' @'
param(
    # Service name (not the display name), for example Spooler
    [Parameter(Mandatory = $true)][string]$Name
)
try { Restart-Service -Name $Name -Force -ErrorAction Stop; "$Name restarted: $((Get-Service $Name).Status)"; exit 0 } catch { "Could not restart $($Name): $($_.Exception.Message)"; exit 1 }
'@
Add-Maint 'disable-service' 'Stop and disable a service (with rollback)' 'Stops and disables the named service; the rollback puts its start mode back.' @'
param(
    # Service name (not the display name)
    [Parameter(Mandatory = $true)][string]$Name
)
$s = Get-CimInstance Win32_Service -Filter "Name='$($Name -replace "'", '')'"
if (-not $s) { "Service $Name not found."; exit 1 }
$bf = Join-Path $env:ProgramData "CustomizedPatchingTool\rollback\service-$Name.json"
if (-not (Test-Path $bf)) { New-Item -ItemType Directory -Force -Path (Split-Path $bf) | Out-Null; ConvertTo-Json -InputObject @{ StartMode = [string]$s.StartMode; State = [string]$s.State } | Set-Content -LiteralPath $bf -Encoding UTF8 }
Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue; Set-Service -Name $Name -StartupType Disabled
"$Name stopped and disabled."
exit 0
'@ @'
param(
    # Service name (not the display name)
    [Parameter(Mandatory = $true)][string]$Name
)
$bf = Join-Path $env:ProgramData "CustomizedPatchingTool\rollback\service-$Name.json"
if (-not (Test-Path $bf)) { 'Nothing to roll back: no backup for this service on this server.'; exit 0 }
$b = Get-Content -LiteralPath $bf -Raw | ConvertFrom-Json
$mode = switch ([string]$b.StartMode) { 'Auto' { 'Automatic' } 'Manual' { 'Manual' } default { 'Disabled' } }
Set-Service -Name $Name -StartupType $mode
if ($b.State -eq 'Running') { Start-Service -Name $Name -ErrorAction SilentlyContinue }
Remove-Item -LiteralPath $bf -Force
"$Name start mode back to $mode."
exit 0
'@
Add-Maint 'schedule-restart' 'Schedule a restart' 'Restarts the server after the given number of minutes, with a message; the rollback cancels it.' @'
param(
    # Minutes before the restart
    [int]$Minutes = 60,
    # Message shown to signed-in users
    [string]$Message = 'This server restarts for maintenance (SCCM).'
)
& shutdown.exe /r /t ([math]::Max(0, $Minutes * 60)) /d p:4:1 /c $Message
if ($LASTEXITCODE -ne 0) { "shutdown.exe returned $LASTEXITCODE (a restart may already be scheduled)."; exit 1 }
"Restart scheduled in $Minutes minute(s)."
exit 0
'@ @'
& shutdown.exe /a
if ($LASTEXITCODE -eq 0) { 'The scheduled restart is cancelled.' } else { 'No scheduled restart to cancel.' }
exit 0
'@ -Note 'Check the maintenance window of the server first.'
Add-Maint 'clear-bits' 'Clear stuck BITS transfers' 'Removes BITS jobs that are in error or suspended (all users). Windows Update and SCCM start new ones.' @'
Import-Module BitsTransfer -ErrorAction SilentlyContinue
$j = @(Get-BitsTransfer -AllUsers -ErrorAction SilentlyContinue | Where-Object { $_.JobState -in 'Error', 'TransientError', 'Suspended' })
$j | Remove-BitsTransfer -ErrorAction SilentlyContinue
"$($j.Count) BITS job(s) removed."
exit 0
'@
Add-Maint 'restart-winrm' 'Restart WinRM' 'Restarts the Windows Remote Management service.' @'
try { Restart-Service WinRM -Force -ErrorAction Stop; "WinRM: $((Get-Service WinRM).Status)"; exit 0 } catch { "Could not restart WinRM: $($_.Exception.Message)"; exit 1 }
'@
Add-Maint 'iis-log-cleanup' 'Delete old IIS log files' 'Deletes IIS log files older than the given number of days from the IIS log folders.' @'
param(
    # Keep this many days of logs
    [int]$Days = 30
)
$root = Join-Path $env:SystemDrive 'inetpub\logs\LogFiles'
if (-not (Test-Path $root)) { 'No IIS log folder.'; exit 0 }
$f = @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter *.log -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$Days) })
$size = ($f | Measure-Object Length -Sum).Sum
$f | Remove-Item -Force -ErrorAction SilentlyContinue
"$($f.Count) log file(s) removed ({0:N0} MB)." -f ($size / 1MB)
exit 0
'@ -Note 'Deleted logs cannot be restored. Keep what your audit rules ask for.'
Add-Maint 'collect-logs' 'Collect logs for support' 'Copies the SCCM client logs, CBS, WindowsUpdate (ETL) and DISM logs into a zip in C:\Windows\Temp.' @'
$z = Join-Path $env:windir ("Temp\cpt-logs-$env:COMPUTERNAME-" + (Get-Date -Format 'yyyyMMdd-HHmm') + '.zip')
$t = Join-Path $env:TEMP ('cpt-logs-' + [guid]::NewGuid().ToString('n')); New-Item -ItemType Directory -Path $t | Out-Null
foreach ($p in (Join-Path $env:windir 'CCM\Logs'), (Join-Path $env:windir 'Logs\CBS'), (Join-Path $env:windir 'Logs\DISM'), (Join-Path $env:windir 'Logs\WindowsUpdate')) { if (Test-Path $p) { Copy-Item -LiteralPath $p -Destination (Join-Path $t (Split-Path $p -Leaf)) -Recurse -ErrorAction SilentlyContinue } }
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory($t, $z)
Remove-Item -LiteralPath $t -Recurse -Force
"Logs collected: $z ({0:N1} MB)" -f ((Get-Item $z).Length / 1MB)
exit 0
'@
Add-Maint 'defender-update-scan' 'Microsoft Defender: update signatures and quick scan' 'Updates the Defender signatures, then starts a quick scan in the background.' @'
try { Update-MpSignature -ErrorAction Stop; 'Signatures updated.' } catch { "Signature update failed: $($_.Exception.Message)" }
try { Start-MpScan -ScanType QuickScan -AsJob | Out-Null; 'Quick scan started.' } catch { "Scan not started: $($_.Exception.Message)" }
exit 0
'@
Add-Maint 'enable-rdp' 'Turn on Remote Desktop (with NLA)' 'Turns on Remote Desktop with Network Level Authentication and the built-in firewall rules; the rollback puts the old state back.' @'
$bf = Join-Path $env:ProgramData 'CustomizedPatchingTool\rollback\maint-enable-rdp.json'
$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
if (-not (Test-Path $bf)) { New-Item -ItemType Directory -Force -Path (Split-Path $bf) | Out-Null; ConvertTo-Json -InputObject @{ Deny = (Get-ItemProperty $k).fDenyTSConnections; Nla = (Get-ItemProperty "$k\WinStations\RDP-Tcp").UserAuthentication } | Set-Content -LiteralPath $bf -Encoding UTF8 }
Set-ItemProperty $k -Name fDenyTSConnections -Value 0
Set-ItemProperty "$k\WinStations\RDP-Tcp" -Name UserAuthentication -Value 1
Enable-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -ErrorAction SilentlyContinue
'Remote Desktop is on (NLA required).'
exit 0
'@ @'
$bf = Join-Path $env:ProgramData 'CustomizedPatchingTool\rollback\maint-enable-rdp.json'
if (-not (Test-Path $bf)) { 'Nothing to roll back: no backup on this server.'; exit 0 }
$b = Get-Content -LiteralPath $bf -Raw | ConvertFrom-Json
$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
Set-ItemProperty $k -Name fDenyTSConnections -Value ([int]$b.Deny)
if ($null -ne $b.Nla) { Set-ItemProperty "$k\WinStations\RDP-Tcp" -Name UserAuthentication -Value ([int]$b.Nla) }
if ([int]$b.Deny -eq 1) { Disable-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -ErrorAction SilentlyContinue }
Remove-Item -LiteralPath $bf -Force
'Remote Desktop is back to its old state.'
exit 0
'@ -Detect @'
if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections -eq 0) { 'NOT AFFECTED: Remote Desktop is on'; exit 0 }
'AFFECTED: Remote Desktop is off'; exit 1
'@

$script:LibraryEntries = $lib.ToArray()
