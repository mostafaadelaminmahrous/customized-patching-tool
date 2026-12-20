# TenableCore.ps1 - vulnerability remediation from Tenable reports for the Customized Patching Tool.
# Dot-sourced by SccmExtras.ps1 (so it is loaded wherever SCCM work runs).
#
#   Stage 1 (offline): read a Tenable report (.csv or .nessus) WITHOUT the hosts/IPs, and find the fix for every
#                      vulnerability: a detection script (exit 1 = affected, 0 = not affected) and a fix
#                      (script, Windows update KB, or a newer version of an application already in SCCM).
#                      Fix sources without any API: the report's Solution field, the KB numbers it names, the
#                      tool's library of fix templates, and the applications this tool already packages.
#                      With an API key the AI mode asks Claude (see Invoke-ClaudeVulnFix); without one,
#                      "Copy prompt" makes a text to paste into Claude in the browser, and the answer is pasted back.
#   Stage 2 (SCCM):    import the IP list (.xlsx/.csv/.nessus), match IPs to SCCM devices, make one collection per
#                      vulnerability, deliver the approved fix (pilot servers first), and read the result per server.
#
# Nothing runs on a server before the admin approves the fix of that vulnerability.

# Saved files (settings, sign-ins, branding, libraries) live in %ProgramData%\CustomizedPatchingTool (ToolHost.ps1),
# so the tool's own folder can be Program Files. A copy without ToolHost.ps1 keeps them next to its scripts.
if (-not (Get-Command Get-CptDataFolder -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'ToolHost.ps1'))) { . (Join-Path $PSScriptRoot 'ToolHost.ps1') }
$script:CptData = if (Get-Command Get-CptDataFolder -ErrorAction SilentlyContinue) { Get-CptDataFolder } else { $PSScriptRoot }
$script:VulnStatePath = Join-Path $script:CptData 'vulnerabilities.json'
$script:VulnRunsPath = Join-Path $script:CptData 'remediation.json'

# ---------------------------------------------------------------- small helpers
function Get-FirstField($Row, [string[]]$Names) {
    foreach ($n in $Names) {
        $p = $Row.PSObject.Properties[$n]
        if ($p -and "$($p.Value)".Trim()) { return "$($p.Value)".Trim() }
    }
    ''
}
function ConvertTo-SeverityName($Value) {
    $v = "$Value".Trim()
    switch -Regex ($v) {
        '^(4|critical)$' { 'Critical'; break }
        '^(3|high)$' { 'High'; break }
        '^(2|medium)$' { 'Medium'; break }
        '^(1|low)$' { 'Low'; break }
        default { 'Info' }
    }
}
$script:SeverityRank = @{ Critical = 4; High = 3; Medium = 2; Low = 1; Info = 0 }
# Removes IPv4 addresses and host names in typical forms from text that may leave this PC.
function Remove-HostData([string]$Text) {
    $t = [regex]::Replace([string]$Text, '\b\d{1,3}(\.\d{1,3}){3}\b', '<ip>')
    $t = [regex]::Replace($t, '\b[\w\-]+\.[\w\-]+\.(local|lan|corp|internal|intra|com|net|org)\b', '<host>', 'IgnoreCase')
    $t
}

# ---------------------------------------------------------------- stage 1: read the report (no hosts)
# Returns one object per plugin (vulnerability), Severity Low and above. Host/IP columns are never read.
function Import-TenableReport([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { throw "File not found: $Path" }
    $by = [ordered]@{}
    $findings = 0
    $addItem = {
        param($Id, $Name, $Sev, $Cves, $Cvss, $Syn, $Desc, $Sol, $See, $Family)
        if (-not $Id) { return }
        $sevName = ConvertTo-SeverityName $Sev
        if ($sevName -eq 'Info') { return }
        $script:VulnImportFindings++
        if (-not $by.Contains($Id)) {
            $by[$Id] = [pscustomobject]@{ PluginId = $Id; Name = $Name; Severity = $sevName; Cvss = $Cvss; Cves = New-Object System.Collections.Generic.List[string]
                Synopsis = $Syn; Description = $Desc; Solution = $Sol; SeeAlso = $See; Family = $Family; Findings = 0 }
        }
        $v = $by[$Id]; $v.Findings++
        foreach ($c in @($Cves)) { foreach ($x in ("$c" -split '[,;\s]+')) { if ($x -match '^CVE-\d{4}-\d+$' -and -not $v.Cves.Contains($x)) { $v.Cves.Add($x) } } }
        if (-not $v.Cvss -and $Cvss) { $v.Cvss = $Cvss }
    }
    $script:VulnImportFindings = 0
    if ($Path -match '\.nessus$') {
        $xml = New-Object Xml.XmlDocument; $xml.XmlResolver = $null; $xml.Load($Path)
        foreach ($ri in $xml.SelectNodes('//ReportItem')) {
            $get = { param($n) $x = $ri.SelectSingleNode($n); if ($x) { $x.InnerText.Trim() } else { '' } }
            $cves = @($ri.SelectNodes('cve') | ForEach-Object { $_.InnerText })
            $cvss = & $get 'cvss3_base_score'; if (-not $cvss) { $cvss = & $get 'cvss_base_score' }
            & $addItem $ri.GetAttribute('pluginID') $ri.GetAttribute('pluginName') $ri.GetAttribute('severity') $cves $cvss (& $get 'synopsis') (& $get 'description') (& $get 'solution') (& $get 'see_also') $ri.GetAttribute('pluginFamily')
        }
    } else {
        foreach ($r in @(Import-Csv -LiteralPath $Path)) {
            $sev = Get-FirstField $r @('Risk', 'Severity', 'Risk Factor')
            & $addItem (Get-FirstField $r @('Plugin ID', 'Plugin', 'PluginID', 'Plugin Id')) (Get-FirstField $r @('Name', 'Plugin Name', 'Vulnerability')) $sev `
                (Get-FirstField $r @('CVE', 'CVEs')) (Get-FirstField $r @('CVSS v3.0 Base Score', 'CVSS V3 Base Score', 'CVSS v3 Base Score', 'CVSS v2.0 Base Score', 'CVSS V2 Base Score', 'CVSS')) `
                (Get-FirstField $r @('Synopsis')) (Get-FirstField $r @('Description')) (Get-FirstField $r @('Solution', 'Steps to Remediate')) (Get-FirstField $r @('See Also')) (Get-FirstField $r @('Family', 'Plugin Family'))
        }
    }
    $findings = $script:VulnImportFindings
    $list = @($by.Values | Sort-Object @{ e = { $script:SeverityRank[$_.Severity] }; Descending = $true }, @{ e = { [double]("0$($_.Cvss)" -replace '[^\d\.]', '') }; Descending = $true }, Name)
    foreach ($v in $list) { $v | Add-Member -NotePropertyName CveText -NotePropertyValue (@($v.Cves) -join ', ') -Force }
    [pscustomobject]@{ File = $Path; Vulnerabilities = $list; Findings = $findings }
}

# ---------------------------------------------------------------- stage 1: fix library (no API)
# Detection scripts: exit 1 = affected, exit 0 = not affected; they print one line saying why.
# They run on the server as SYSTEM (SCCM) with Windows PowerShell 5.1.
$script:RegHelper = @'
function Get-RegValue([string]$Key, [string]$Name) {
    $k = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64').OpenSubKey($Key)
    if (-not $k) { return $null }
    try { $k.GetValue($Name, $null) } finally { $k.Close() }
}
function Set-RegValue([string]$Key, [string]$Name, $Value, [string]$Kind = 'DWord') {
    $k = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64').CreateSubKey($Key)
    try { $k.SetValue($Name, $Value, [Microsoft.Win32.RegistryValueKind]$Kind) } finally { $k.Close() }
}
'@
# Fix and rollback scripts: the fix keeps the values it changes (only the first time) in
# %ProgramData%\CustomizedPatchingTool\rollback\<id>.json; the rollback script puts them back.
$script:RegBackupHelper = @'
function Remove-RegValue([string]$Key, [string]$Name) {
    $k = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64').CreateSubKey($Key)
    try { $k.DeleteValue($Name, $false) } finally { $k.Close() }
}
function Get-RegBackupFile([string]$Id) { Join-Path $env:ProgramData "CustomizedPatchingTool\rollback\$Id.json" }
function Save-RegBackup([string]$Id, $Items) {
    $f = Get-RegBackupFile $Id
    if (Test-Path -LiteralPath $f) { return }
    New-Item -ItemType Directory -Force -Path (Split-Path $f) | Out-Null
    $rows = @(foreach ($i in $Items) { [pscustomobject]@{ Key = $i[0]; Name = $i[1]; Kind = $i[3]; Value = (Get-RegValue $i[0] $i[1]) } })
    ConvertTo-Json -InputObject $rows -Depth 4 | Set-Content -LiteralPath $f -Encoding UTF8
}
function Restore-RegBackup([string]$Id) {
    $f = Get-RegBackupFile $Id
    if (-not (Test-Path -LiteralPath $f)) { return $false }
    foreach ($b in (Get-Content -LiteralPath $f -Raw | ConvertFrom-Json)) {
        if ($null -eq $b.Value) { Remove-RegValue $b.Key $b.Name; continue }
        $v = switch ([string]$b.Kind) { 'DWord' { [int]$b.Value } 'QWord' { [long]$b.Value } 'MultiString' { [string[]]@($b.Value) } default { [string]$b.Value } }
        Set-RegValue $b.Key $b.Name $v $b.Kind
    }
    Remove-Item -LiteralPath $f -Force
    $true
}
'@
# The rollback script of a registry fix: restores the values saved by the fix on that server.
function New-RegRollback([string]$Id, [string]$Title, [bool]$Reboot) {
    $script:RegHelper + "`n" + $script:RegBackupHelper + "`n" + @"
if (Restore-RegBackup '$Id') { '$($Title -replace "'", "''"): the previous settings are back.$(if ($Reboot) { ' A restart is needed before it takes effect.' })'; exit $(if ($Reboot) { 3010 } else { 0 }) }
'Nothing to roll back: the fix saved no backup on this server (it was not run here, or it was rolled back already).'; exit 0
"@
}
function New-SchannelTemplate([string]$Title, [string[]]$Protocols, [string[]]$Ciphers, [string]$Id = '') {
    if (-not $Id) { $Id = 'schannel-' + (($Title -replace '[^\w]+', '-').Trim('-').ToLower()) }
    $pList = ($Protocols | ForEach-Object { "'$_'" }) -join ', '
    $cList = ($Ciphers | ForEach-Object { "'$_'" }) -join ', '
    $detect = $script:RegHelper + @"

`$bad = @()
foreach (`$p in @($pList)) { if (`$p) { `$v = Get-RegValue "SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\`$p\Server" 'Enabled'; if (`$v -ne 0) { `$bad += "`$p server enabled" } } }
foreach (`$c in @($cList)) { if (`$c) { `$v = Get-RegValue "SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\`$c" 'Enabled'; if (`$v -ne 0) { `$bad += "`$c enabled" } } }
if (`$bad) { "AFFECTED: `$(`$bad -join ', ')"; exit 1 }
'NOT AFFECTED'; exit 0
"@
    $fix = $script:RegHelper + "`n" + $script:RegBackupHelper + @"

`$items = New-Object System.Collections.ArrayList
foreach (`$p in @($pList)) { if (`$p) { foreach (`$side in 'Server', 'Client') { foreach (`$n in 'Enabled', 'DisabledByDefault') { [void]`$items.Add(@("SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\`$p\`$side", `$n, 0, 'DWord')) } } } }
foreach (`$c in @($cList)) { if (`$c) { [void]`$items.Add(@("SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\`$c", 'Enabled', 0, 'DWord')) } }
Save-RegBackup '$Id' `$items
foreach (`$p in @($pList)) { if (`$p) { foreach (`$side in 'Server', 'Client') {
    Set-RegValue "SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\`$p\`$side" 'Enabled' 0
    Set-RegValue "SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\`$p\`$side" 'DisabledByDefault' 1 } } }
foreach (`$c in @($cList)) { if (`$c) { Set-RegValue "SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\`$c" 'Enabled' 0 } }
'$($Title): done. A restart is needed before it takes effect.'
exit 3010
"@
    @{ Detect = $detect; Fix = $fix; Reboot = $true; Rollback = (New-RegRollback $Id $Title $true) }
}
# Each template: Match (regex on plugin name), optional Ids (plugin IDs), Type, Action, Detect, Fix, Reboot, Note.
$script:VulnTemplates = @(
    @{ Key = 'smb-signing'; Ids = @('57608'); Match = 'SMB Signing not required'; Type = 'Config hardening'; Action = 'Require SMB signing (server)'
       Reboot = $false; Note = 'A Group Policy that sets SMB signing wins over this; check GPOs if servers stay affected.'
       Detect = $script:RegHelper + @'

$v = Get-RegValue 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'RequireSecuritySignature'
if ($v -ne 1) { "AFFECTED: RequireSecuritySignature = $v"; exit 1 }
'NOT AFFECTED: RequireSecuritySignature = 1'; exit 0
'@
       Rollback = (New-RegRollback 'smb-signing' 'SMB signing' $false)
       Fix = $script:RegHelper + "`n" + $script:RegBackupHelper + @'

Save-RegBackup 'smb-signing' @(@('SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'RequireSecuritySignature', 1, 'DWord'), @('SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'EnableSecuritySignature', 1, 'DWord'))
Set-RegValue 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'RequireSecuritySignature' 1
Set-RegValue 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'EnableSecuritySignature' 1
'SMB signing required: done (applies to new SMB sessions).'
exit 0
'@ }
    @{ Key = 'smbv1'; Ids = @('96982', '100464', '97833'); Match = 'SMBv1|SMB.*Version 1|MS17-010'; Type = 'Disable protocol'; Action = 'Turn off SMB version 1 (server)'
       Reboot = $true; Note = 'Old devices that only speak SMBv1 (very old scanners, Windows XP/2003) can no longer connect.'
       Detect = $script:RegHelper + @'

$v = $null
try { $v = (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch { $v = (Get-RegValue 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1') -ne 0 }
if ($v) { 'AFFECTED: SMBv1 server enabled'; exit 1 }
'NOT AFFECTED: SMBv1 server disabled'; exit 0
'@
       Rollback = $script:RegHelper + "`n" + $script:RegBackupHelper + @'

$bf = Get-RegBackupFile 'smbv1'
if (-not (Test-Path -LiteralPath $bf)) { 'Nothing to roll back: the fix saved no backup on this server.'; exit 0 }
$b = Get-Content -LiteralPath $bf -Raw | ConvertFrom-Json
if ($b.Smb1) { try { Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force -ErrorAction Stop } catch { } }
if ($null -eq $b.Reg) { Remove-RegValue 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1' } else { Set-RegValue 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1' ([int]$b.Reg) }
Remove-Item -LiteralPath $bf -Force
'SMBv1 server setting is back as before. A restart is needed before it takes effect.'
exit 3010
'@
       Fix = $script:RegHelper + "`n" + $script:RegBackupHelper + @'

$bf = Get-RegBackupFile 'smbv1'
if (-not (Test-Path -LiteralPath $bf)) {
    $on = $null; try { $on = [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch { }
    New-Item -ItemType Directory -Force -Path (Split-Path $bf) | Out-Null
    ConvertTo-Json -InputObject @{ Smb1 = $on; Reg = (Get-RegValue 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1') } | Set-Content -LiteralPath $bf -Encoding UTF8
}
try { Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction Stop } catch { }
Set-RegValue 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1' 0
'SMBv1 server turned off. A restart is needed before it takes effect.'
exit 3010
'@ }
    @{ Key = 'wintrust'; Ids = @('166555'); Match = 'WinVerifyTrust|CVE-2013-3900|EnableCertPaddingCheck'; Type = 'Config hardening'; Action = 'Turn on EnableCertPaddingCheck (WinVerifyTrust)'
       Reboot = $true; Note = 'Microsoft mitigation for CVE-2013-3900.'
       Detect = $script:RegHelper + @'

$a = Get-RegValue 'SOFTWARE\Microsoft\Cryptography\Wintrust\Config' 'EnableCertPaddingCheck'
$b = Get-RegValue 'SOFTWARE\Wow6432Node\Microsoft\Cryptography\Wintrust\Config' 'EnableCertPaddingCheck'
if ("$a" -ne '1' -or "$b" -ne '1') { "AFFECTED: EnableCertPaddingCheck = '$a' / '$b'"; exit 1 }
'NOT AFFECTED'; exit 0
'@
       Rollback = (New-RegRollback 'wintrust' 'EnableCertPaddingCheck' $true)
       Fix = $script:RegHelper + "`n" + $script:RegBackupHelper + @'

Save-RegBackup 'wintrust' @(@('SOFTWARE\Microsoft\Cryptography\Wintrust\Config', 'EnableCertPaddingCheck', '1', 'String'), @('SOFTWARE\Wow6432Node\Microsoft\Cryptography\Wintrust\Config', 'EnableCertPaddingCheck', '1', 'String'))
Set-RegValue 'SOFTWARE\Microsoft\Cryptography\Wintrust\Config' 'EnableCertPaddingCheck' '1' 'String'
Set-RegValue 'SOFTWARE\Wow6432Node\Microsoft\Cryptography\Wintrust\Config' 'EnableCertPaddingCheck' '1' 'String'
'EnableCertPaddingCheck set. A restart is needed before it takes effect.'
exit 3010
'@ }
    @{ Key = 'unquoted-path'; Ids = @('63155'); Match = 'Unquoted Service Path'; Type = 'Config hardening'; Action = 'Put quotes around service paths that have spaces'
       Reboot = $false; Note = 'Only the service registry entries are changed; the services keep running.'
       Detect = @'
$bad = foreach ($s in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
    $p = (Get-ItemProperty -LiteralPath $s.PSPath -Name ImagePath -ErrorAction SilentlyContinue).ImagePath
    if ($p -and $p -notmatch '^\s*"' -and $p -match '^\s*(?<exe>[^"]*?\.exe)' -and $Matches.exe -match ' ' -and $Matches.exe -notmatch '^\s*(\\\?\?\\|\\SystemRoot|%)') { $s.PSChildName }
}
if ($bad) { "AFFECTED: $(@($bad) -join ', ')"; exit 1 }
'NOT AFFECTED'; exit 0
'@
       Rollback = @'
$bf = Join-Path $env:ProgramData 'CustomizedPatchingTool\rollback\unquoted-path.json'
if (-not (Test-Path -LiteralPath $bf)) { 'Nothing to roll back: the fix saved no backup on this server.'; exit 0 }
foreach ($b in (Get-Content -LiteralPath $bf -Raw | ConvertFrom-Json)) {
    $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$($b.Service)"
    if (Test-Path -LiteralPath $k) { Set-ItemProperty -LiteralPath $k -Name ImagePath -Value $b.ImagePath; "Restored $($b.Service)" }
}
Remove-Item -LiteralPath $bf -Force
'Service paths are back as before.'; exit 0
'@
       Fix = @'
$bf = Join-Path $env:ProgramData 'CustomizedPatchingTool\rollback\unquoted-path.json'
$old = New-Object System.Collections.ArrayList
if (Test-Path -LiteralPath $bf) { foreach ($b in (Get-Content -LiteralPath $bf -Raw | ConvertFrom-Json)) { [void]$old.Add($b) } }
$n = 0
foreach ($s in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
    $p = (Get-ItemProperty -LiteralPath $s.PSPath -Name ImagePath -ErrorAction SilentlyContinue).ImagePath
    if ($p -and $p -notmatch '^\s*"' -and $p -match '^\s*(?<exe>[^"]*?\.exe)(?<rest>.*)$' -and $Matches.exe -match ' ' -and $Matches.exe -notmatch '^\s*(\\\?\?\\|\\SystemRoot|%)') {
        $new = '"' + $Matches.exe.Trim() + '"' + $Matches.rest
        if (-not @($old | Where-Object { $_.Service -eq $s.PSChildName })) { [void]$old.Add([pscustomobject]@{ Service = $s.PSChildName; ImagePath = $p }) }
        New-Item -ItemType Directory -Force -Path (Split-Path $bf) | Out-Null
        ConvertTo-Json -InputObject @($old) -Depth 3 | Set-Content -LiteralPath $bf -Encoding UTF8
        Set-ItemProperty -LiteralPath $s.PSPath -Name ImagePath -Value $new
        "Fixed $($s.PSChildName): $new"; $n++
    }
}
"$n service path(s) quoted."
exit 0
'@ }
)
$t = New-SchannelTemplate 'TLS 1.0/1.1 off' @('TLS 1.0', 'TLS 1.1') @()
$script:VulnTemplates += @{ Key = 'tls-legacy'; Ids = @('104743', '157288', '121010'); Match = 'TLS Version 1\.[01]'; Type = 'Disable protocol'; Action = 'Turn off TLS 1.0 and TLS 1.1 (SCHANNEL)'
    Reboot = $true; Note = 'Old clients and apps that only speak TLS 1.0/1.1 (old SQL clients, old .NET apps) stop connecting. Test on the pilot first.'; Detect = $t.Detect; Fix = $t.Fix; Rollback = $t.Rollback }
$t = New-SchannelTemplate 'SSL 2.0/3.0 off' @('SSL 2.0', 'SSL 3.0') @()
$script:VulnTemplates += @{ Key = 'ssl-legacy'; Ids = @('20007', '78479'); Match = 'SSL Version 2 and 3|SSLv3|POODLE'; Type = 'Disable protocol'; Action = 'Turn off SSL 2.0 and SSL 3.0 (SCHANNEL)'
    Reboot = $true; Note = ''; Detect = $t.Detect; Fix = $t.Fix; Rollback = $t.Rollback }
$t = New-SchannelTemplate 'Triple DES off' @() @('Triple DES 168')
$script:VulnTemplates += @{ Key = 'sweet32'; Ids = @('42873'); Match = 'SWEET32|Medium Strength Cipher'; Type = 'Config hardening'; Action = 'Turn off the Triple DES cipher (SWEET32)'
    Reboot = $true; Note = 'Very old clients (Windows XP / Server 2003) may no longer connect.'; Detect = $t.Detect; Fix = $t.Fix; Rollback = $t.Rollback }
$t = New-SchannelTemplate 'RC4 off' @() @('RC4 128/128', 'RC4 64/128', 'RC4 56/128', 'RC4 40/128')
$script:VulnTemplates += @{ Key = 'rc4'; Ids = @('65821'); Match = '\bRC4\b'; Type = 'Config hardening'; Action = 'Turn off the RC4 ciphers'
    Reboot = $true; Note = ''; Detect = $t.Detect; Fix = $t.Fix; Rollback = $t.Rollback }

# More templates (registry settings): each setting is @(Key under HKLM, Name, Value, Kind).
# $Guard: optional code that ends the detection early (for example "not a domain controller").
# $After: optional code run after the settings are written (for example restarting one service).
function New-RegTemplate([string]$Title, $Settings, [bool]$Reboot, [string]$Guard = '', [string]$After = '', [string]$Id = '') {
    if (-not $Id) { $Id = 'reg-' + (($Title -replace '[^\w]+', '-').Trim('-').ToLower()) }
    if ($Id.Length -gt 60) { $Id = $Id.Substring(0, 60) }
    $want = '$want = New-Object System.Collections.ArrayList' + "`n" + (@(foreach ($s in $Settings) {
        $v = if ($s[2] -is [string]) { "'" + ($s[2] -replace "'", "''") + "'" } else { [string]$s[2] }
        "[void]`$want.Add(@('$($s[0])', '$($s[1])', $v, '$(if ($s.Count -gt 3) { $s[3] } else { 'DWord' })'))"
    }) -join "`n")
    $detect = $script:RegHelper + "`n" + $(if ($Guard) { "$Guard`n" }) + $want + "`n" + @'
$bad = foreach ($w in $want) { $v = Get-RegValue $w[0] $w[1]; if ("$v" -ne "$($w[2])") { "$($w[1]) = '$v' (should be $($w[2]))" } }
if ($bad) { "AFFECTED: $(@($bad) -join '; ')"; exit 1 }
'NOT AFFECTED: all settings are in place'; exit 0
'@
    $fix = $script:RegHelper + "`n" + $script:RegBackupHelper + "`n" + $want + "`n" + "Save-RegBackup '$Id' `$want`n" + 'foreach ($w in $want) { Set-RegValue $w[0] $w[1] $w[2] $w[3] }' + "`n" + $(if ($After) { "$After`n" }) +
        "'$($Title -replace "'", "''"): done.$(if ($Reboot) { ' A restart is needed before it takes effect.' })'`nexit $(if ($Reboot) { 3010 } else { 0 })`n"
    @{ Detect = $detect; Fix = $fix; Reboot = $Reboot; Rollback = (New-RegRollback $Id $Title $Reboot) }
}
$lsa = 'SYSTEM\CurrentControlSet\Control\Lsa'
$rdp = 'SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
$net4 = 'SOFTWARE\Microsoft\.NETFramework\v4.0.30319'; $net4w = 'SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v4.0.30319'
$net2 = 'SOFTWARE\Microsoft\.NETFramework\v2.0.50727'; $net2w = 'SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v2.0.50727'
$dcGuard = "if (-not (Get-Service NTDS -ErrorAction SilentlyContinue)) { 'NOT AFFECTED: not a domain controller'; exit 0 }"
$dnsGuard = "if (-not (Get-Service DNS -ErrorAction SilentlyContinue)) { 'NOT AFFECTED: no DNS Server role'; exit 0 }"
foreach ($d in @(
    @{ Key = 'llmnr'; Ids = @(); Match = 'LLMNR|Link-Local Multicast'; Type = 'Config hardening'; Action = 'Turn off LLMNR (multicast name resolution)'; Reboot = $false
       Note = 'Names are then resolved by DNS only. A Group Policy that sets this wins.'
       Set = @(, @('SOFTWARE\Policies\Microsoft\Windows NT\DNSClient', 'EnableMulticast', 0)) }
    @{ Key = 'wdigest'; Ids = @(); Match = 'WDigest'; Type = 'Config hardening'; Action = 'Stop WDigest from keeping passwords in memory'; Reboot = $false
       Note = 'Takes effect at the next sign-in.'
       Set = @(, @('SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest', 'UseLogonCredential', 0)) }
    @{ Key = 'ntlmv1'; Ids = @(); Match = 'NTLMv1|NTLM version 1|LM Hash|LAN Manager|LmCompatibilityLevel'; Type = 'Config hardening'; Action = 'Allow NTLMv2 only (no LM or NTLMv1)'; Reboot = $true
       Note = 'Very old clients or appliances that only speak LM or NTLMv1 can no longer sign in. Test on the pilot first.'
       Set = @(@($lsa, 'LmCompatibilityLevel', 5), @($lsa, 'NoLMHash', 1)) }
    @{ Key = 'null-session'; Ids = @('26920'); Match = 'NULL Session|Null Session|Anonymous (SID|Enumeration|Access)|RestrictAnonymous'; Type = 'Config hardening'; Action = 'Block anonymous (null session) access'; Reboot = $true
       Note = 'Very old systems that list shares or users anonymously stop working.'
       Set = @(@($lsa, 'RestrictAnonymous', 1), @($lsa, 'RestrictAnonymousSAM', 1), @($lsa, 'EveryoneIncludesAnonymous', 0), @('SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'RestrictNullSessAccess', 1)) }
    @{ Key = 'spectre'; Ids = @('132101'); Match = 'Speculative Execution|Spectre|Meltdown|CVE-2017-5715|CVE-2017-5754|CVE-2018-3639'; Type = 'Config hardening'; Action = 'Turn on the CPU side-channel mitigations (Spectre / Meltdown)'; Reboot = $true
       Note = 'Microsoft guidance KB4072698 (values for Intel CPUs). Costs some CPU performance. AMD/ARM servers and Hyper-V hosts need other values: check the KB before approving.'
       Set = @(@('SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management', 'FeatureSettingsOverride', 72), @('SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management', 'FeatureSettingsOverrideMask', 3)) }
    @{ Key = 'printnightmare'; Ids = @(); Match = 'PrintNightmare|Point and Print|Print Spooler|CVE-2021-34527|CVE-2021-1675'; Type = 'Config hardening'; Action = 'Only administrators can install printer drivers (Point and Print)'; Reboot = $false
       Note = 'Microsoft guidance KB5005652. On servers that never print, also consider turning off the Print Spooler service.'
       Set = @(@('SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint', 'RestrictDriverInstallationToAdministrators', 1), @('SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint', 'NoWarningNoElevationOnInstall', 0), @('SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint', 'UpdatePromptSettings', 0)) }
    @{ Key = 'rdp-nla'; Ids = @('58453'); Match = 'Network Level Authentication'; Type = 'Config hardening'; Action = 'Require Network Level Authentication for Remote Desktop'; Reboot = $false
       Note = 'All current Windows clients support NLA.'
       Set = @(, @($rdp, 'UserAuthentication', 1)) }
    @{ Key = 'rdp-encryption'; Ids = @('57690', '30218', '18405'); Match = 'Terminal Services Encryption Level|Remote Desktop Protocol Server Man-in-the-Middle|RDP.*(Weak|Medium|Low).*Encryption'; Type = 'Config hardening'; Action = 'Remote Desktop: high encryption over TLS'; Reboot = $false
       Note = 'RDP then uses TLS with the server''s certificate (self-signed unless you deploy one). New sessions only.'
       Set = @(@($rdp, 'MinEncryptionLevel', 3), @($rdp, 'SecurityLayer', 2)) }
    @{ Key = 'dh-weak'; Ids = @('106459', '83875'); Match = 'Diffie-Hellman|Logjam'; Type = 'Config hardening'; Action = 'Diffie-Hellman keys of at least 2048 bits (SCHANNEL)'; Reboot = $true
       Note = 'Very old clients that only support small DH keys stop connecting.'
       Set = @(@('SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\KeyExchangeAlgorithms\Diffie-Hellman', 'ServerMinKeyBitLength', 2048), @('SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\KeyExchangeAlgorithms\Diffie-Hellman', 'ClientMinKeyBitLength', 2048)) }
    @{ Key = 'dotnet-tls'; Ids = @(); Match = 'SchUseStrongCrypto|\.NET.*(TLS|SSL|Strong Crypto)|SystemDefaultTlsVersions'; Type = 'Config hardening'; Action = '.NET Framework: strong crypto and the system TLS versions'; Reboot = $true
       Note = '.NET applications then use TLS 1.2+ like Windows. Restart the applications (or the server).'
       Set = @(@($net4, 'SchUseStrongCrypto', 1), @($net4, 'SystemDefaultTlsVersions', 1), @($net4w, 'SchUseStrongCrypto', 1), @($net4w, 'SystemDefaultTlsVersions', 1),
               @($net2, 'SchUseStrongCrypto', 1), @($net2, 'SystemDefaultTlsVersions', 1), @($net2w, 'SchUseStrongCrypto', 1), @($net2w, 'SystemDefaultTlsVersions', 1)) }
    @{ Key = 'autorun'; Ids = @(); Match = 'Autorun|AutoPlay'; Type = 'Config hardening'; Action = 'Turn off AutoRun and AutoPlay for all drives'; Reboot = $false; Note = ''
       Set = @(@('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoDriveTypeAutoRun', 255), @('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoAutorun', 1)) }
    @{ Key = 'winrm'; Ids = @(); Match = 'WinRM|Windows Remote Management'; Type = 'Config hardening'; Action = 'WinRM: no unencrypted traffic and no Basic authentication'; Reboot = $false
       Note = 'Tools that connect to WinRM with Basic authentication or plain HTTP without Kerberos/NTLM stop working.'
       Set = @(@('SOFTWARE\Policies\Microsoft\Windows\WinRM\Service', 'AllowUnencryptedTraffic', 0), @('SOFTWARE\Policies\Microsoft\Windows\WinRM\Service', 'AllowBasic', 0))
       After = "try { Restart-Service WinRM -Force -ErrorAction Stop; 'WinRM service restarted.' } catch { 'WinRM service not restarted: ' + `$_.Exception.Message }" }
    @{ Key = 'sigred'; Ids = @(); Match = 'SIGRed|CVE-2020-1350'; Type = 'Config hardening'; Action = 'DNS Server: SIGRed workaround (TcpReceivePacketSize)'; Reboot = $false
       Note = 'Microsoft workaround KB4569509. The real fix is the July 2020 (or newer) cumulative update.'; Guard = $dnsGuard
       Set = @(, @('SYSTEM\CurrentControlSet\Services\DNS\Parameters', 'TcpReceivePacketSize', 65280))
       After = "try { Restart-Service DNS -Force -ErrorAction Stop; 'DNS Server service restarted.' } catch { 'DNS Server service not restarted: ' + `$_.Exception.Message }" }
    @{ Key = 'smbghost'; Ids = @('134428'); Match = 'SMBGhost|CVE-2020-0796|SMBv3 Compression'; Type = 'Config hardening'; Action = 'SMBv3: turn off compression (SMBGhost workaround)'; Reboot = $false
       Note = 'Microsoft workaround ADV200005. The real fix is the March 2020 (or newer) cumulative update.'
       Set = @(, @('SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'DisableCompression', 1)) }
    @{ Key = 'ldap-signing'; Ids = @(); Match = 'LDAP Signing|LDAP Channel Binding|LDAP.*(signing|binding)'; Type = 'Config hardening'; Action = 'Domain controller: require LDAP signing and channel binding when supported'; Reboot = $false
       Note = 'Domain controllers only. Applications that use simple LDAP binds without TLS stop working: check event 2889 on the DCs first.'; Guard = $dcGuard
       Set = @(@('SYSTEM\CurrentControlSet\Services\NTDS\Parameters', 'LDAPServerIntegrity', 2), @('SYSTEM\CurrentControlSet\Services\NTDS\Parameters', 'LdapEnforceChannelBinding', 1)) }
)) {
    $t = New-RegTemplate $d.Action $d.Set $d.Reboot ([string]$d.Guard) ([string]$d.After) $d.Key
    $script:VulnTemplates += @{ Key = $d.Key; Ids = $d.Ids; Match = $d.Match; Type = $d.Type; Action = $d.Action; Reboot = $d.Reboot; Note = $d.Note; Detect = $t.Detect; Fix = $t.Fix; Rollback = $t.Rollback }
}
$t = New-SchannelTemplate 'Weak ciphers off' @() @('NULL', 'DES 56/56', 'RC2 40/128', 'RC2 56/128', 'RC2 128/128')
$script:VulnTemplates += @{ Key = 'weak-ciphers'; Ids = @('26928'); Match = 'NULL Cipher|Weak Cipher Suites|EXPORT Cipher|Low Strength Cipher|Anonymous Cipher'; Type = 'Config hardening'; Action = 'Turn off the NULL, DES and RC2 ciphers (SCHANNEL)'
    Reboot = $true; Note = ''; Detect = $t.Detect; Fix = $t.Fix; Rollback = $t.Rollback }
$script:VulnTemplates += @{ Key = 'powershell-v2'; Ids = @(); Match = 'PowerShell (2\.0|v2|Version 2)'; Type = 'Config hardening'; Action = 'Remove Windows PowerShell 2.0'; Reboot = $true
    Note = 'Old scripts that start powershell.exe -Version 2 stop working (rare).'
    Detect = @'
$on = @(foreach ($n in 'MicrosoftWindowsPowerShellV2Root', 'MicrosoftWindowsPowerShellV2') { try { $f = Get-WindowsOptionalFeature -Online -FeatureName $n -ErrorAction Stop; if ($f.State -eq 'Enabled') { $n } } catch { } })
if ($on) { "AFFECTED: $($on -join ', ') enabled"; exit 1 }
'NOT AFFECTED: PowerShell 2.0 is not installed'; exit 0
'@
    Rollback = @'
$bf = Join-Path $env:ProgramData 'CustomizedPatchingTool\rollback\powershell-v2.json'
if (-not (Test-Path -LiteralPath $bf)) { 'Nothing to roll back: the fix saved no backup on this server.'; exit 0 }
foreach ($n in (Get-Content -LiteralPath $bf -Raw | ConvertFrom-Json)) {
    try { Enable-WindowsOptionalFeature -Online -FeatureName $n -NoRestart -ErrorAction Stop | Out-Null; "$n turned back on." } catch { "$($n): $($_.Exception.Message)" }
}
Remove-Item -LiteralPath $bf -Force
'PowerShell 2.0 is back. A restart may be needed.'; exit 3010
'@
    Fix = @'
$bf = Join-Path $env:ProgramData 'CustomizedPatchingTool\rollback\powershell-v2.json'
if (-not (Test-Path -LiteralPath $bf)) {
    $on = @(foreach ($n in 'MicrosoftWindowsPowerShellV2Root', 'MicrosoftWindowsPowerShellV2') { try { $f = Get-WindowsOptionalFeature -Online -FeatureName $n -ErrorAction Stop; if ($f.State -eq 'Enabled') { $n } } catch { } })
    New-Item -ItemType Directory -Force -Path (Split-Path $bf) | Out-Null
    ConvertTo-Json -InputObject @($on) | Set-Content -LiteralPath $bf -Encoding UTF8
}
foreach ($n in 'MicrosoftWindowsPowerShellV2', 'MicrosoftWindowsPowerShellV2Root') {
    try { $f = Get-WindowsOptionalFeature -Online -FeatureName $n -ErrorAction Stop; if ($f.State -eq 'Enabled') { Disable-WindowsOptionalFeature -Online -FeatureName $n -NoRestart -ErrorAction Stop | Out-Null; "$n turned off." } } catch { "$($n): $($_.Exception.Message)" }
}
'PowerShell 2.0 removed. A restart may be needed.'
exit 3010
'@ }
$script:VulnTemplates += @{ Key = 'netbios'; Ids = @(); Match = 'NetBIOS over TCP|NetBIOS Name Service|NBT-NS'; Type = 'Disable protocol'; Action = 'Turn off NetBIOS over TCP/IP on all network adapters'; Reboot = $true
    Note = 'Old programs that find computers by NetBIOS name only (no DNS) stop finding this server.'
    Detect = @'
$bad = foreach ($i in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' -ErrorAction SilentlyContinue) {
    if ((Get-ItemProperty -LiteralPath $i.PSPath -Name NetbiosOptions -ErrorAction SilentlyContinue).NetbiosOptions -ne 2) { $i.PSChildName }
}
if ($bad) { "AFFECTED: NetBIOS on for $(@($bad).Count) adapter(s)"; exit 1 }
'NOT AFFECTED: NetBIOS over TCP/IP is off'; exit 0
'@
    Rollback = @'
$bf = Join-Path $env:ProgramData 'CustomizedPatchingTool\rollback\netbios.json'
if (-not (Test-Path -LiteralPath $bf)) { 'Nothing to roll back: the fix saved no backup on this server.'; exit 0 }
foreach ($b in (Get-Content -LiteralPath $bf -Raw | ConvertFrom-Json)) {
    $k = "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\$($b.Name)"
    if (-not (Test-Path -LiteralPath $k)) { continue }
    if ($null -eq $b.Value) { Remove-ItemProperty -LiteralPath $k -Name NetbiosOptions -ErrorAction SilentlyContinue } else { Set-ItemProperty -LiteralPath $k -Name NetbiosOptions -Value ([int]$b.Value) -Type DWord }
}
Remove-Item -LiteralPath $bf -Force
'NetBIOS settings are back as before. A restart makes sure it applies everywhere.'; exit 3010
'@
    Fix = @'
$bf = Join-Path $env:ProgramData 'CustomizedPatchingTool\rollback\netbios.json'
if (-not (Test-Path -LiteralPath $bf)) {
    $rows = @(foreach ($i in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' -ErrorAction SilentlyContinue) { [pscustomobject]@{ Name = $i.PSChildName; Value = (Get-ItemProperty -LiteralPath $i.PSPath -Name NetbiosOptions -ErrorAction SilentlyContinue).NetbiosOptions } })
    New-Item -ItemType Directory -Force -Path (Split-Path $bf) | Out-Null
    ConvertTo-Json -InputObject $rows | Set-Content -LiteralPath $bf -Encoding UTF8
}
$n = 0
foreach ($i in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' -ErrorAction SilentlyContinue) {
    Set-ItemProperty -LiteralPath $i.PSPath -Name NetbiosOptions -Value 2 -Type DWord; $n++
}
"NetBIOS over TCP/IP turned off on $n adapter(s). A restart makes sure it applies everywhere."
exit 3010
'@ }
Remove-Variable t, d, lsa, rdp, net4, net4w, net2, net2w, dcGuard, dnsGuard

# Detection for "<application> older than <version>" from Programs and Features (32 and 64 bit).
function New-AppVersionDetect([string]$Pattern, [string]$Version) {
    $pat = $Pattern -replace "'", "''"; $ver = $Version -replace "'", "''"
    @"
`$pattern = '$pat'; `$fixed = '$ver'
function ConvertTo-V([string]`$t) { `$m = [regex]::Match(`$t, '\d+(\.\d+){0,3}'); if (-not `$m.Success) { return `$null }; `$p = @(`$m.Value.Split('.') | ForEach-Object { [int64]`$_ }); while (`$p.Count -lt 4) { `$p += 0 }; `$p }
`$want = ConvertTo-V `$fixed; `$n = [regex]::Match(`$fixed, '\d+(\.\d+){0,3}').Value.Split('.').Count
`$keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
`$old = foreach (`$e in Get-ItemProperty `$keys -ErrorAction SilentlyContinue) {
    if (`$e.DisplayName -notlike `$pattern) { continue }
    `$have = ConvertTo-V ([string]`$e.DisplayVersion); if (-not `$have) { continue }
    for (`$i = 0; `$i -lt [Math]::Max(2, `$n); `$i++) { if (`$have[`$i] -lt `$want[`$i]) { "`$(`$e.DisplayName) `$(`$e.DisplayVersion)"; break }; if (`$have[`$i] -gt `$want[`$i]) { break } }
}
if (`$old) { "AFFECTED: `$(@(`$old) -join ', ') older than `$fixed"; exit 1 }
"NOT AFFECTED: no '`$pattern' older than `$fixed"; exit 0
"@
}
function New-KbDetect([string[]]$Kbs) {
    $list = ($Kbs | ForEach-Object { "'KB$_'" }) -join ', '
    @"
# Affected when none of these updates is installed. A newer cumulative update also contains the fix:
# SCCM's update compliance is the real check; this script is for the before/after report.
`$kbs = @($list)
`$have = @(Get-HotFix -ErrorAction SilentlyContinue | Where-Object { `$kbs -contains `$_.HotFixID })
if (`$have) { "NOT AFFECTED: `$(`$have.HotFixID -join ', ') installed"; exit 0 }
`$build = [Environment]::OSVersion.Version.ToString()
"AFFECTED: `$(`$kbs -join ', ') not installed (OS build `$build)"; exit 1
"@
}

# Rollback of a Windows update fix: uninstalls the KBs that are installed (wusa, no restart).
function New-KbRollback([string[]]$Kbs) {
    $list = ($Kbs | ForEach-Object { "'$_'" }) -join ', '
    @"
# Uninstalls these updates if they are installed. A cumulative update can often not be removed
# (wusa then reports an error): roll back with a restore point or backup in that case.
`$rc = 0
foreach (`$kb in @($list)) {
    if (-not (Get-HotFix -Id "KB`$kb" -ErrorAction SilentlyContinue)) { "KB`$kb is not installed"; continue }
    `$p = Start-Process wusa.exe -ArgumentList "/uninstall /kb:`$kb /quiet /norestart" -Wait -PassThru
    "KB`$kb uninstall: exit `$(`$p.ExitCode)"
    if (`$p.ExitCode -eq 3010) { `$rc = 3010 } elseif (`$p.ExitCode -ne 0 -and `$rc -eq 0) { `$rc = 1 }
}
exit `$rc
"@
}

# Finds the fix for one vulnerability without any API. $Products: the tool's products (Key, AppName, Pattern, Version)
# and $SccmApps: application names in SCCM (to deliver an upgrade). Returns a fix object.
function Find-VulnFix($Vuln, $Products = @(), $SccmApps = @()) {
    $text = "$($Vuln.Name)`n$($Vuln.Solution)`n$($Vuln.Synopsis)"
    $sources = New-Object System.Collections.Generic.List[object]
    $src = { param($ok, $name, $detail) $sources.Add([pscustomobject]@{ Ok = [bool]$ok; Source = $name; Detail = $detail }) }
    if ($Vuln.Solution) { & $src $true 'Tenable Solution field' (($Vuln.Solution -split "`n")[0].Trim()) }
    $fix = [pscustomobject]@{ PluginId = $Vuln.PluginId; Type = 'Manual'; Action = ''; Detect = ''; Fix = ''; Rollback = ''; Kbs = @(); App = ''; AppPattern = ''; FixedVersion = ''
        Reboot = $false; Note = ''; Confidence = 'Needs review'; Source = 'Built-in'; Sources = $sources }

    # 0. Your own fix library (fix-library folder): saved or imported fixes win over the built-in ones.
    $own = @(Get-VulnLibrary)
    $lib = @($own | Where-Object { @($_.Ids) -contains [string]$Vuln.PluginId })[0]
    if (-not $lib) { $lib = @($own | Where-Object { $_.Match -and $Vuln.Name -match $_.Match })[0] }
    if ($lib) {
        $fix.Type = [string]$lib.Type; $fix.Action = [string]$lib.Action; $fix.Detect = [string]$lib.Detect; $fix.Fix = [string]$lib.Fix; $fix.Rollback = [string]$lib.Rollback; $fix.Kbs = @($lib.Kbs | Where-Object { $_ })
        $fix.Reboot = [bool]$lib.Reboot; $fix.Note = [string]$lib.Note; $fix.Confidence = 'High'; $fix.Source = 'Your fix library'
        & $src $true "Your fix library: $($lib.Key)" "$($lib.Action)$(if ($lib.SavedBy) { " (saved by $($lib.SavedBy) $($lib.Saved))" })"
        return $fix
    }
    # 1. A template from the library (by plugin ID first, then by name).
    $tpl = @($script:VulnTemplates | Where-Object { $_.Ids -contains [string]$Vuln.PluginId })[0]
    if (-not $tpl) { $tpl = @($script:VulnTemplates | Where-Object { $Vuln.Name -match $_.Match })[0] }
    if ($tpl) {
        $fix.Type = $tpl.Type; $fix.Action = $tpl.Action; $fix.Detect = $tpl.Detect; $fix.Fix = $tpl.Fix; $fix.Rollback = [string]$tpl.Rollback; $fix.Reboot = $tpl.Reboot; $fix.Note = $tpl.Note
        $fix.Confidence = 'High'
        & $src $true "Fix template: $($tpl.Key)" $tpl.Action
        return $fix
    }

    # 2. Windows update: KB numbers named in the report.
    $kbs = @([regex]::Matches($text, '(?i)\bKB\s?(\d{6,7})\b') | ForEach-Object { $_.Groups[1].Value })
    $kbs += @([regex]::Matches($text, '(?i)(?:security update|cumulative update|monthly rollup|security only)\s+(\d{7})\b') | ForEach-Object { $_.Groups[1].Value })
    $kbs = @($kbs | Select-Object -Unique)
    if ($kbs) {
        $fix.Type = 'Windows update'; $fix.Kbs = $kbs; $fix.Action = "Install $(($kbs | ForEach-Object { "KB$_" }) -join ', ') (software update group in SCCM)"
        $fix.Detect = New-KbDetect $kbs; $fix.Rollback = New-KbRollback $kbs; $fix.Reboot = $true; $fix.Confidence = 'High'
        $fix.Note = 'SCCM picks the update from its catalog by KB number; the software update point must have synchronized this product.'
        & $src $true 'KB numbers in the report' (($kbs | ForEach-Object { "KB$_" }) -join ', ')
        return $fix
    }

    # 3. Application upgrade: "<product> < 1.2.3", "<product> prior to 1.2.3", "Upgrade to <product> 1.2.3 or later".
    $m = [regex]::Match($Vuln.Name, '^(?<prod>.+?)\s+(?:\d[\w\.]*x\s+)?(?:<|prior to|before|older than)\s*(?<ver>\d[\d\.]*\d|\d)')
    $ver = if ($m.Success) { $m.Groups['ver'].Value } else { '' }
    $prod = if ($m.Success) { ($m.Groups['prod'].Value -replace '\s+\d[\w\.]*x?$', '').Trim() } else { '' }
    if (-not $ver) {
        $m2 = [regex]::Match([string]$Vuln.Solution, '(?i)upgrade to (?<prod>[A-Za-z][\w\+\.\- ]+?)\s+(?:version\s+)?(?<ver>\d[\d\.]*\d)\s+or later')
        if ($m2.Success) { $prod = $m2.Groups['prod'].Value.Trim(); $ver = $m2.Groups['ver'].Value }
    }
    if ($ver -and $prod) {
        $fix.Type = 'App upgrade'; $fix.FixedVersion = $ver
        $p = @($Products | Where-Object { $prod -like "*$($_.AppName)*" -or $_.AppName -like "*$prod*" -or ($_.Pattern -and $prod -like ($_.Pattern -replace '\*$', '') + '*') })[0]
        $fix.AppPattern = if ($p) { $p.Pattern } else { "$prod*" }
        $fix.Detect = New-AppVersionDetect $fix.AppPattern $ver
        & $src $true 'Version in the vulnerability name' "$prod older than $ver"
        if ($p) {
            & $src $true 'Application this tool downloads' "$($p.AppName)$(if ($p.Version) { ", downloaded $($p.Version)" })"
            $app = @($SccmApps | Where-Object { $_ -like "$($p.AppName) *" } | Sort-Object { ConvertTo-AppVersion (($_ -split ' ')[-1]) } -Descending)[0]
            if ($app -and (Compare-AppVersion (($app -split ' ')[-1]) $ver) -ge 0) {
                $fix.App = $app; $fix.Action = "Deploy '$app' (already in SCCM)"; $fix.Confidence = 'High'
                & $src $true 'Package in SCCM' $app
            } else {
                $fix.Action = "Upgrade $($p.AppName) to $ver or later: publish it with option 1, then come back"
                $fix.Confidence = 'Medium'
                & $src $false 'Package in SCCM' "No '$($p.AppName)' package $ver or newer in SCCM yet"
            }
        } else {
            $fix.Action = "Upgrade $prod to $ver or later (no package in this tool: add it under More applications, or package it yourself)"
            $fix.Confidence = 'Needs review'
            & $src $false 'Application this tool downloads' "'$prod' is not one of the tool's applications"
        }
        return $fix
    }
    & $src $false 'Fix templates' 'No template matches this vulnerability'
    $fix.Action = 'Try Microsoft lookup (CVE), Copy prompt for an AI chat in your browser, or Ask AI'
    $fix
}

# The text for Claude (browser, no API): vulnerability details only, never hosts or IPs.
function New-VulnPrompt($Vuln, $Intel = $null) {
    if ($Vuln.PSObject.Properties['Prompt'] -and $Vuln.Prompt) { return ([string]$Vuln.Prompt) + "`n" + (Format-VulnIntelForPrompt $Intel) }   # Run Scripts: describe a problem
    $desc = Remove-HostData ([string]$Vuln.Description); if ($desc.Length -gt 3000) { $desc = $desc.Substring(0, 3000) + ' ...' }
    @"
You are helping a Windows server administrator fix a vulnerability found by Tenable Nessus on Windows servers managed with Microsoft SCCM.

Vulnerability: $($Vuln.Name)
Tenable plugin ID: $($Vuln.PluginId)
Severity: $($Vuln.Severity)  CVSS: $($Vuln.Cvss)
CVE: $(if ($Vuln.CveText) { $Vuln.CveText } else { 'none listed' })
Synopsis: $(Remove-HostData ([string]$Vuln.Synopsis))
Description: $desc
Tenable solution: $(Remove-HostData ([string]$Vuln.Solution))
See also: $(Remove-HostData ([string]$Vuln.SeeAlso))
$(Format-VulnIntelForPrompt $Intel)

Check the vendor's official guidance online, then give me exactly three Windows PowerShell 5.1 scripts that run as SYSTEM without any user interaction:

1. A detection script in a code block marked ``````detect``````: it prints one line and exits 1 when this server is affected, or prints one line and exits 0 when it is not.
2. A fix script in a code block marked ``````fix``````: it applies the vendor's fix, is safe to run twice, prints what it did, and exits 0 (or 3010 when a restart is needed). Do not restart the server. Before changing anything, it saves the old values (only the first time) to a JSON file under %ProgramData%\CustomizedPatchingTool\rollback\.
3. A rollback script in a code block marked ``````rollback``````: it reads that JSON file and puts the old values back, exits 0 (or 3010), and prints 'Nothing to roll back' when the file is missing.

After the three blocks, list in a few lines: the source you used, what could break, and whether a restart is needed.
"@ -replace '``````', '```'
}
# Reads the detect/fix code blocks from Claude's answer (pasted back).
function Read-VulnScriptsFromText([string]$Text) {
    $r = @{ Detect = ''; Fix = ''; Rollback = '' }
    foreach ($m in [regex]::Matches($Text, '```(?<tag>[\w\-]*)\s*\r?\n(?<code>[\s\S]*?)```')) {
        $tag = $m.Groups['tag'].Value.ToLower(); $code = $m.Groups['code'].Value.TrimEnd()
        if ($tag -match 'detect' -and -not $r.Detect) { $r.Detect = $code }
        elseif ($tag -match 'rollback|undo|revert' -and -not $r.Rollback) { $r.Rollback = $code }
        elseif ($tag -match 'fix|remed' -and -not $r.Fix) { $r.Fix = $code }
    }
    if (-not $r.Detect -and -not $r.Fix) {
        $blocks = @([regex]::Matches($Text, '```[\w\-]*\s*\r?\n([\s\S]*?)```') | ForEach-Object { $_.Groups[1].Value.TrimEnd() })
        if ($blocks.Count -ge 2) { $r.Detect = $blocks[0]; $r.Fix = $blocks[1] }
        if ($blocks.Count -ge 3) { $r.Rollback = $blocks[2] }
    }
    $r
}
# Basic safety check of a script before it is approved: syntax, and commands that must never be in a fix.
function Test-VulnScript([string]$Script) {
    $problems = New-Object System.Collections.Generic.List[string]
    if (-not $Script.Trim()) { $problems.Add('The script is empty.'); return $problems }
    $tok = $null; $err = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($Script, [ref]$tok, [ref]$err)
    foreach ($e in @($err)) { $problems.Add("Line $($e.Extent.StartLineNumber): $($e.Message)") }
    $deny = @{ 'Restart-Computer|Stop-Computer|shutdown(\.exe)?\s' = 'restarts or shuts down the server'; 'Invoke-WebRequest|Invoke-RestMethod|Net\.WebClient|DownloadString|DownloadFile|Start-BitsTransfer' = 'downloads from the internet'
              'Invoke-Expression|\biex\b' = 'runs text as code (Invoke-Expression)'; 'Format-Volume|Clear-Disk|Remove-Partition' = 'erases disks'; 'Remove-Item\s+.*-Recurse' = 'deletes folders recursively' }
    foreach ($k in $deny.Keys) { if ($Script -match "(?i)$k") { $problems.Add("It $($deny[$k]). Remove that before approving.") } }
    $problems
}

# ---------------------------------------------------------------- saved state (approvals, edited scripts)
function Read-VulnState {
    $h = @{}
    if (Test-Path -LiteralPath $script:VulnStatePath) {
        try { foreach ($p in (Get-Content -LiteralPath $script:VulnStatePath -Raw | ConvertFrom-Json).PSObject.Properties) { $h[$p.Name] = $p.Value } } catch { }
    }
    $h
}
function Write-VulnState([hashtable]$State) { [pscustomobject]$State | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $script:VulnStatePath -Encoding UTF8 }
# ConvertFrom-Json in PowerShell 5.1 returns a JSON array as one object: ForEach-Object unrolls it.
function Read-VulnRuns { if (Test-Path -LiteralPath $script:VulnRunsPath) { try { @(Get-Content -LiteralPath $script:VulnRunsPath -Raw | ConvertFrom-Json | ForEach-Object { $_ }) } catch { @() } } else { @() } }
function Write-VulnRuns($List) { ConvertTo-Json -InputObject @($List) -Depth 6 | Set-Content -LiteralPath $script:VulnRunsPath -Encoding UTF8 }

# ---------------------------------------------------------------- stage 2: the IP list
# Reads the first sheet of an .xlsx file (no Excel needed) into objects, with the first row as headers.
function Import-XlsxSheet([string]$Path) {
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $read = { param($name) $e = $zip.GetEntry($name); if (-not $e) { return $null }; $s = New-Object IO.StreamReader($e.Open()); try { $x = New-Object Xml.XmlDocument; $x.XmlResolver = $null; $x.LoadXml($s.ReadToEnd()); $x } finally { $s.Close() } }
        $strings = @()
        $ss = & $read 'xl/sharedStrings.xml'
        if ($ss) { $strings = @($ss.GetElementsByTagName('si') | ForEach-Object { ($_.GetElementsByTagName('t') | ForEach-Object { $_.InnerText }) -join '' }) }
        $sheetName = @($zip.Entries | Where-Object { $_.FullName -like 'xl/worksheets/sheet*.xml' } | Sort-Object { [int](($_.Name -replace '\D', '') + '0') })[0].FullName
        $wb = & $read 'xl/workbook.xml'; $rels = & $read 'xl/_rels/workbook.xml.rels'
        if ($wb -and $rels) {
            $first = @($wb.GetElementsByTagName('sheet'))[0]
            $rid = $first.GetAttribute('id', 'http://schemas.openxmlformats.org/officeDocument/2006/relationships')
            $t = @($rels.GetElementsByTagName('Relationship') | Where-Object { $_.GetAttribute('Id') -eq $rid })[0]
            if ($t) { $target = $t.GetAttribute('Target').TrimStart('/'); $sheetName = if ($target -like 'xl/*') { $target } else { "xl/$target" } }
        }
        $sheet = & $read $sheetName
        if (-not $sheet) { throw 'The workbook has no worksheet.' }
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($r in $sheet.GetElementsByTagName('row')) {
            $cells = @{}
            foreach ($c in $r.GetElementsByTagName('c')) {
                $ref = $c.GetAttribute('r') -replace '\d', ''
                $col = 0; foreach ($ch in $ref.ToCharArray()) { $col = $col * 26 + ([int][char]$ch - 64) }
                $v = @($c.GetElementsByTagName('v'))[0]; $is = @($c.GetElementsByTagName('t'))[0]
                $val = if ($c.GetAttribute('t') -eq 's' -and $v) { $strings[[int]$v.InnerText] } elseif ($c.GetAttribute('t') -eq 'inlineStr' -and $is) { $is.InnerText } elseif ($v) { $v.InnerText } else { '' }
                $cells[$col - 1] = [string]$val
            }
            $rows.Add($cells)
        }
        if (-not $rows.Count) { return @() }
        $hdr = $rows[0]; $max = ($hdr.Keys | Measure-Object -Maximum).Maximum
        $names = @(for ($i = 0; $i -le $max; $i++) { $n = [string]$hdr[$i]; if (-not $n) { $n = "Column$($i + 1)" }; $n.Trim() })
        for ($r = 1; $r -lt $rows.Count; $r++) {
            $o = [ordered]@{}
            for ($i = 0; $i -lt $names.Count; $i++) { $o[$names[$i]] = [string]$rows[$r][$i] }
            if (@($o.Values | Where-Object { $_ }).Count) { [pscustomobject]$o }
        }
    } finally { $zip.Dispose() }
}
# One row per affected host: IP, Name (DNS/NetBIOS), PluginId, Vulnerability. Works with .xlsx, .csv and .nessus.
function Import-VulnHostList([string]$Path) {
    if ($Path -match '\.nessus$') {
        $xml = New-Object Xml.XmlDocument; $xml.XmlResolver = $null; $xml.Load($Path)
        foreach ($h in $xml.SelectNodes('//ReportHost')) {
            $ip = ''; $dns = ''
            foreach ($t in $h.SelectNodes('HostProperties/tag')) { switch ($t.GetAttribute('name')) { 'host-ip' { $ip = $t.InnerText } 'host-fqdn' { $dns = $t.InnerText } 'netbios-name' { if (-not $dns) { $dns = $t.InnerText } } } }
            if (-not $ip) { $ip = $h.GetAttribute('name') }
            foreach ($ri in $h.SelectNodes('ReportItem')) {
                if ((ConvertTo-SeverityName $ri.GetAttribute('severity')) -eq 'Info') { continue }
                [pscustomobject]@{ IP = $ip; Name = $dns; PluginId = $ri.GetAttribute('pluginID'); Vulnerability = $ri.GetAttribute('pluginName') }
            }
        }
        return
    }
    $rows = if ($Path -match '\.xlsx$') { @(Import-XlsxSheet $Path) } else { @(Import-Csv -LiteralPath $Path) }
    foreach ($r in $rows) {
        $ip = Get-FirstField $r @('IP Address', 'IP', 'IPv4', 'IP address', 'Host IP', 'host-ip', 'Host')
        # Not 'Name': in Tenable CSV exports that column is the vulnerability name.
        $name = Get-FirstField $r @('DNS Name', 'FQDN', 'NetBIOS Name', 'Host Name', 'Hostname', 'Asset Name', 'Server', 'Computer', 'Device')
        $m = [regex]::Match($ip, '\b\d{1,3}(\.\d{1,3}){3}\b')
        if ($m.Success) { $ip = $m.Value } elseif ($ip -and -not $name) { $name = $ip; $ip = '' } else { $ip = '' }
        if ($name -match '^\d{1,3}(\.\d{1,3}){3}$') { $name = '' }
        if (-not $ip -and -not $name) { continue }
        $sev = Get-FirstField $r @('Risk', 'Severity')
        if ($sev -and (ConvertTo-SeverityName $sev) -eq 'Info') { continue }
        $vn = Get-FirstField $r @('Plugin Name', 'Vulnerability', 'Name')
        [pscustomobject]@{ IP = $ip; Name = $name; PluginId = (Get-FirstField $r @('Plugin ID', 'Plugin', 'PluginID', 'Plugin Id')); Vulnerability = $vn }
    }
}
# Short device name from an FQDN / NetBIOS / DOMAIN\name.
function Get-ShortHostName([string]$Name) { (($Name -split '\\')[-1] -split '\.')[0].Trim().ToUpperInvariant() }

# ---------------------------------------------------------------- stage 2: SCCM (runs in SCCM)
# Every active device with its IP addresses (one query; matched on this PC).
$script:SccmDeviceIpRemote = {
    param($S)
    $ErrorActionPreference = 'Stop'
    foreach ($d in @(Invoke-CMWmiQuery -Query 'SELECT ResourceId, Name, IPAddresses, OperatingSystemNameandVersion, Client FROM SMS_R_System WHERE Obsolete = 0 OR Obsolete IS NULL' -Option Fast)) {
        [pscustomobject]@{ ResourceId = [int]$d.ResourceId; Name = [string]$d.Name; IPs = @($d.IPAddresses | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' }); OS = [string]$d.OperatingSystemNameandVersion; Client = [bool]$d.Client }
    }
}
# Matches the host rows to SCCM devices: by IP first, then by short name.
function Resolve-VulnHosts($HostRows, $Devices) {
    $byIp = @{}; $byName = @{}
    foreach ($d in @($Devices)) {
        foreach ($ip in @($d.IPs)) { if (-not $byIp.ContainsKey($ip)) { $byIp[$ip] = New-Object System.Collections.Generic.List[object] }; $byIp[$ip].Add($d) }
        $byName[(Get-ShortHostName $d.Name)] = $d
    }
    foreach ($h in @($HostRows)) {
        $dev = $null; $how = ''
        if ($h.IP -and $byIp.ContainsKey($h.IP)) {
            $c = $byIp[$h.IP].ToArray()   # @() around a List of objects fails in PowerShell 5.1
            if ($c.Count -eq 1) { $dev = $c[0]; $how = 'IP' }
            elseif ($h.Name) { $dev = @($c | Where-Object { (Get-ShortHostName $_.Name) -eq (Get-ShortHostName $h.Name) })[0]; if ($dev) { $how = 'IP + name' } }
            if (-not $dev) { $dev = $c[0]; $how = "IP ($($c.Count) devices share it)" }
        }
        if (-not $dev -and $h.Name -and $byName.ContainsKey((Get-ShortHostName $h.Name))) { $dev = $byName[(Get-ShortHostName $h.Name)]; $how = 'name' }
        [pscustomobject]@{ IP = $h.IP; HostName = $h.Name; PluginId = [string]$h.PluginId; Vulnerability = $h.Vulnerability
            Device = $(if ($dev) { $dev.Name } else { '' }); ResourceId = $(if ($dev) { $dev.ResourceId } else { 0 }); MatchedBy = $how; Client = $(if ($dev) { $dev.Client } else { $false }) }
    }
}
# Creates (or reuses) the application that runs an approved fix script. Detection = the vulnerability's
# detection script turned around: "installed" = not affected, so SCCM reports success only when the fix worked.
$script:SccmVulnAppRemote = {
    param($S)   # AppName, ContentFolder, Detect, Reboot, DPGroup, Folder, optional InstallScript (default fix.ps1)
    $ErrorActionPreference = 'Stop'
    $out = New-Object System.Collections.Generic.List[string]
    $script = if ($S.InstallScript) { $S.InstallScript } else { 'fix.ps1' }
    if (Get-CMApplication -Name $S.AppName -Fast) { $out.Add("Application '$($S.AppName)' already exists, reused"); return $out }
    New-CMApplication -Name $S.AppName -Publisher 'Customized Patching Tool' -SoftwareVersion (Get-Date -Format 'yyyy.MM.dd') -Description "Vulnerability fix created by Customized Patching Tool on $(Get-Date -Format 'yyyy-MM-dd')" -AutoInstall $true | Out-Null
    $p = @{ ApplicationName = $S.AppName; DeploymentTypeName = "$($S.AppName) - script"; ContentLocation = $S.ContentFolder
            InstallCommand = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script"; InstallationBehaviorType = 'InstallForSystem'
            LogonRequirementType = 'WhetherOrNotUserLoggedOn'; UserInteractionMode = 'Hidden'; MaximumRuntimeMins = 30; EstimatedRuntimeMins = 5
            RebootBehavior = $(if ($S.Reboot) { 'BasedOnExitCode' } else { 'NoAction' }); ScriptLanguage = 'PowerShell'; ScriptText = $S.Detect; Force = $true }
    Add-CMScriptDeploymentType @p | Out-Null
    $out.Add("Application '$($S.AppName)' created (detection: the vulnerability's detection script)")
    if ($S.Folder) {
        $site = (Get-Location).Drive.Name; $path = "$($site):\Application"
        foreach ($part in ($S.Folder.Trim('\') -split '\\' | Where-Object { $_ })) { $next = "$path\$part"; if (-not (Test-Path -LiteralPath $next)) { New-Item -Path $path -Name $part -ItemType Directory | Out-Null }; $path = $next }
        try { Get-CMApplication -Name $S.AppName -Fast | Move-CMObject -FolderPath $path -ErrorAction Stop } catch { }
    }
    Start-CMContentDistribution -ApplicationName $S.AppName -DistributionPointGroupName $S.DPGroup | Out-Null
    $out.Add("Content sent to distribution point group: $($S.DPGroup)")
    $out
}
# Per-device result of a deployment: Fixed / Failed / In progress / Not reported.
$script:SccmVulnStatusRemote = {
    param($S)   # Items: @{ Key; Software; Collection; Kind (App/Updates) }
    $ErrorActionPreference = 'Stop'
    foreach ($i in @($S.Items)) {
        $dep = @(Get-CMDeployment -CollectionName $i.Collection | Where-Object { $_.SoftwareName -eq $i.Software })[0]
        if (-not $dep) { [pscustomobject]@{ Key = $i.Key; Device = ''; State = 'No deployment'; Error = '' }; continue }
        $id = [int]$dep.AssignmentID
        $rows = if ($i.Kind -eq 'Updates') { @(Invoke-CMWmiQuery -Query "SELECT * FROM SMS_SUMDeploymentAssetDetails WHERE AssignmentID = $id" -Option Fast) }
                else { @(Invoke-CMWmiQuery -Query "SELECT * FROM SMS_AppDeploymentAssetDetails WHERE AssignmentID = $id" -Option Fast) }
        foreach ($r in $rows) {
            $name = ''; foreach ($p in 'MachineName', 'DeviceName', 'ResourceName') { try { if ($r.$p) { $name = [string]$r.$p; break } } catch { } }
            $st = 0; foreach ($p in 'AppStatusType', 'StatusType') { try { if ($null -ne $r.$p) { $st = [int]$r.$p; break } } catch { } }
            $err = ''; foreach ($p in 'ErrorCode', 'StatusErrorCode', 'LastEnforcementErrorCode') { try { if ($r.$p) { $err = '0x{0:X8}' -f ([int64]$r.$p -band 0xFFFFFFFF); break } } catch { } }
            $state = switch ($st) { 1 { 'Fixed' } 2 { 'In progress' } 3 { 'Requirements not met' } 5 { 'Failed' } default { 'Not reported yet' } }
            [pscustomobject]@{ Key = $i.Key; Device = $name; State = $state; Error = $err }
        }
    }
}

# ---------------------------------------------------------------- stage 2: one run (in the background job)
# $Spec.Items: one per vulnerability: PluginId, Name, Fix (Type, Fix script, Detect, Kbs, App, Reboot), Devices (Name, ResourceId),
#              Pilot (number of devices that get the fix first; 0 = all at once). $Spec.Purpose/Available/Deadline/...
function Invoke-VulnRemediation($Session, $Cfg, $Spec) {
    $results = New-Object System.Collections.Generic.List[object]
    $runs = @(Read-VulnRuns)
    foreach ($it in @($Spec.Items)) {
        Assert-NotCancelled
        $short = ($it.Name -replace '[^\w\.\- ]', ' ' -replace '\s+', ' ').Trim(); if ($short.Length -gt 50) { $short = $short.Substring(0, 50).Trim() }
        $colName = "VULN-$($it.PluginId) $short - $(Get-Date -Format 'yyyy-MM-dd HHmm')"
        $devs = @($it.Devices | Sort-Object Name)
        $pilot = if ([int]$it.Pilot -gt 0 -and $devs.Count -gt [int]$it.Pilot) { @($devs | Select-Object -First ([int]$it.Pilot)) } else { $devs }
        $note = { param($st, $det) $results.Add([pscustomobject]@{ Product = "$($it.PluginId) $short"; Current = ''; Version = $colName; Result = $st; File = $det; Reason = $det; Fix = ''; Detail = $det; Note = $det }) }
        try {
            Set-Status "Plugin $($it.PluginId): collection '$colName'"
            $col = Invoke-Sccm $Session $script:SccmVersionCollectionRemote @(,@{ Name = $colName; Limiting = $Spec.Limiting; Mode = 'Fixed'; Ids = @($pilot | ForEach-Object { $_.ResourceId })
                Pattern = $it.Name; Latest = 'the fix'; Comment = "Tenable plugin $($it.PluginId): $($it.Name). $($devs.Count) affected device(s), $($pilot.Count) in the first wave." })
            Write-Log "Plugin $($it.PluginId): collection '$colName' created with $($col.Added) device(s)$(if ($pilot.Count -lt $devs.Count) { " (pilot; $($devs.Count - $pilot.Count) later)" })" 'OK'
            $software = ''; $kind = 'App'
            switch ($it.Fix.Type) {
                'Windows update' {
                    $kind = 'Updates'; $sug = "VULN-$($it.PluginId) $(($it.Fix.Kbs | ForEach-Object { "KB$_" }) -join ' ')"
                    if ($sug.Length -gt 200) { $sug = $sug.Substring(0, 200) }
                    $pkgName = if ($Cfg.WinUpd -and $Cfg.WinUpd.PackageName) { $Cfg.WinUpd.PackageName } else { 'Customized Patching Tool - Vulnerability fixes' }
                    $wu = @(Publish-SccmWindowsUpdates $Session $Cfg ([pscustomobject]@{ Items = @($it.Fix.Kbs | ForEach-Object { [pscustomobject]@{ KB = "KB$_"; Title = ''; Name = "Plugin $($it.PluginId)"; Match = ''; All = $true } })
                        SugName = $sug; PackageName = $pkgName; FromInternet = $true; Collection = $colName; Purpose = $Spec.Purpose
                        Available = $Spec.Available; Deadline = $Spec.Deadline; SuppressRestart = $Spec.SuppressRestart; UserNotification = $Spec.UserNotification }))
                    foreach ($w in $wu) { Write-Log "Plugin $($it.PluginId): $($w.Item): $($w.Status) - $($w.Detail)" $(if ($w.Status -eq 'FAILED') { 'ERROR' } else { 'OK' }) }
                    if (@($wu | Where-Object Status -eq 'FAILED').Count -and -not @($wu | Where-Object Status -eq 'Deployed').Count) { throw (@($wu | Where-Object Status -eq 'FAILED' | ForEach-Object Detail) -join '; ') }
                    $software = $sug
                }
                'App upgrade' {
                    if (-not $it.Fix.App) { throw 'No package in SCCM for this upgrade yet. Publish the new version with option 1 first.' }
                    $software = $it.Fix.App
                    $d = @{ App = $software; Collection = $colName; Purpose = $Spec.Purpose; Available = $Spec.Available; Deadline = $Spec.Deadline; SuppressRestart = [bool]$Spec.SuppressRestart; UserNotification = $Spec.UserNotification }
                    Write-Log "Plugin $($it.PluginId): $(@(Invoke-Sccm $Session $script:SccmDeployRemote @(,$d)) -join '; ')" 'OK'
                }
                default {
                    if (-not $it.Fix.Fix) { throw 'This vulnerability has no fix script.' }
                    $software = "VULN-$($it.PluginId) fix"
                    $content = Join-Path (Join-Path $Cfg.Share 'VulnerabilityFixes') "$($it.PluginId)-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
                    New-Item -ItemType Directory -Force -Path $content | Out-Null
                    Set-Content -LiteralPath (Join-Path $content 'fix.ps1') -Value $it.Fix.Fix -Encoding UTF8
                    Set-Content -LiteralPath (Join-Path $content 'detect.ps1') -Value $it.Fix.Detect -Encoding UTF8
                    if ($it.Fix.Rollback) { Set-Content -LiteralPath (Join-Path $content 'rollback.ps1') -Value $it.Fix.Rollback -Encoding UTF8 }
                    # SCCM script detection: "installed" when the detection script exits 0 = not affected.
                    $detect = New-VulnSccmDetect $it.Fix.Detect 0
                    $app = @(Invoke-Sccm $Session $script:SccmVulnAppRemote @(,@{ AppName = $software; ContentFolder = $content; Detect = $detect; Reboot = [bool]$it.Fix.Reboot; DPGroup = $Cfg.DPGroup; Folder = 'Vulnerability fixes' }))
                    foreach ($l in $app) { Write-Log "Plugin $($it.PluginId): $l" 'OK' }
                    $d = @{ App = $software; Collection = $colName; Purpose = $Spec.Purpose; Available = $Spec.Available; Deadline = $Spec.Deadline; SuppressRestart = [bool]$Spec.SuppressRestart; UserNotification = $Spec.UserNotification }
                    Write-Log "Plugin $($it.PluginId): $(@(Invoke-Sccm $Session $script:SccmDeployRemote @(,$d)) -join '; ')" 'OK'
                }
            }
            $runs = @($runs | Where-Object { $_.Collection -ne $colName }) + @([pscustomobject]@{
                Id = [guid]::NewGuid().ToString('n').Substring(0, 8); Profile = $Cfg.ProfileName; PluginId = $it.PluginId; Name = $it.Name; Severity = $it.Severity
                Collection = $colName; Software = $software; Kind = $kind; FixType = $it.Fix.Type; Created = (Get-Date).ToString('s')
                Devices = @($devs | ForEach-Object { [pscustomobject]@{ Name = $_.Name; ResourceId = $_.ResourceId; IP = $_.IP } })
                Waiting = @($devs | Where-Object { @($pilot.Name) -notcontains $_.Name } | ForEach-Object { $_.Name }); Status = $(if ($pilot.Count -lt $devs.Count) { 'Pilot' } else { 'All deployed' }) })
            Write-VulnRuns $runs
            & $note $(if ($pilot.Count -lt $devs.Count) { 'Pilot deployed' } else { 'Deployed' }) "$software -> $colName ($($pilot.Count) of $($devs.Count) device(s))"
        } catch {
            Write-Log "Plugin $($it.PluginId): $($_.Exception.Message)" 'ERROR'
            $f = New-FailResult "$($it.PluginId) $short" $_
            $results.Add($f)
        }
    }
    $results
}
# SCCM script detection made from a vulnerability's detection script. $When = the exit code that means "installed":
# 0 for a fix (not affected any more), 1 for a rollback (affected again = the old settings are back).
function New-VulnSccmDetect([string]$Detect, [int]$When = 0) {
    @"
`$ErrorActionPreference = 'SilentlyContinue'
`$f = Join-Path `$env:TEMP ('cpt-detect-' + [guid]::NewGuid().ToString('n') + '.ps1')
Set-Content -LiteralPath `$f -Encoding UTF8 -Value @'
$($Detect -replace "(?m)^'@", " '@")
'@
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File `$f | Out-Null
`$code = `$LASTEXITCODE
Remove-Item -LiteralPath `$f -Force
if (`$code -eq $When) { 'Done' }
"@
}
# Removes the deployment of the fix from the vulnerability's collection (so SCCM does not apply it again).
$script:SccmVulnUndeployRemote = {
    param($S)   # Collection, Software
    $ErrorActionPreference = 'Stop'
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($d in @(Get-CMDeployment -CollectionName $S.Collection | Where-Object { $_.SoftwareName -eq $S.Software })) {
        try {
            if ([int]$d.FeatureType -eq 1) { Remove-CMApplicationDeployment -Name $S.Software -CollectionName $S.Collection -Force }
            else { try { Remove-CMSoftwareUpdateDeployment -DeploymentId $d.DeploymentID -Force } catch { Remove-CMUpdateGroupDeployment -DeploymentId $d.DeploymentID -Force } }
            $out.Add("Deployment of '$($S.Software)' removed from '$($S.Collection)'")
        } catch { $out.Add("Could not remove the deployment of '$($S.Software)': $($_.Exception.Message)") }
    }
    if (-not $out.Count) { $out.Add("No deployment of '$($S.Software)' on '$($S.Collection)'") }
    $out
}
# Rolls back fixes that were deployed: the fix deployment is removed, then a 'VULN-<id> rollback' application
# (the fix's rollback script) is deployed to the same collection. $Spec.Items: RunId, PluginId, Rollback, Detect, Reboot.
function Invoke-VulnRollback($Session, $Cfg, $Spec) {
    $runs = @(Read-VulnRuns)
    foreach ($it in @($Spec.Items)) {
        Assert-NotCancelled
        $r = @($runs | Where-Object { $_.Id -eq $it.RunId })[0]
        $label = "$($it.PluginId) rollback"
        try {
            if (-not $r) { throw 'This remediation run is no longer in the list.' }
            if (-not ([string]$it.Rollback).Trim()) { throw 'This fix has no rollback script.' }
            Set-Status "Plugin $($it.PluginId): rolling back on '$($r.Collection)'"
            foreach ($l in @(Invoke-Sccm $Session $script:SccmVulnUndeployRemote @(,@{ Collection = $r.Collection; Software = $r.Software }))) { Write-Log "Plugin $($it.PluginId): $l" 'OK' }
            $software = "VULN-$($it.PluginId) rollback"
            $content = Join-Path (Join-Path $Cfg.Share 'VulnerabilityFixes') "$($it.PluginId)-rollback-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
            New-Item -ItemType Directory -Force -Path $content | Out-Null
            Set-Content -LiteralPath (Join-Path $content 'rollback.ps1') -Value $it.Rollback -Encoding UTF8
            $detect = if (([string]$it.Detect).Trim()) { New-VulnSccmDetect $it.Detect 1 } else { "if (-not (Get-ChildItem (Join-Path `$env:ProgramData 'CustomizedPatchingTool
ollback') -Filter '*.json' -ErrorAction SilentlyContinue)) { 'Done' }" }
            $app = @(Invoke-Sccm $Session $script:SccmVulnAppRemote @(,@{ AppName = $software; ContentFolder = $content; Detect = $detect; Reboot = [bool]$it.Reboot; DPGroup = $Cfg.DPGroup; Folder = 'Vulnerability fixes'; InstallScript = 'rollback.ps1' }))
            foreach ($l in $app) { Write-Log "Plugin $($it.PluginId): $l" 'OK' }
            $d = @{ App = $software; Collection = $r.Collection; Purpose = 'Required'; Available = (Get-Date); Deadline = (Get-Date); SuppressRestart = [bool]$Spec.SuppressRestart; UserNotification = $Spec.UserNotification }
            Write-Log "Plugin $($it.PluginId): $(@(Invoke-Sccm $Session $script:SccmDeployRemote @(,$d)) -join '; ')" 'OK'
            $r.Status = 'Rolled back'
            Write-VulnRuns $runs
            [pscustomobject]@{ Product = $label; Current = ''; Version = $r.Collection; Result = 'Rolled back'; File = $software; Reason = ''; Fix = ''; Detail = "$software -> $($r.Collection)"; Note = "$software -> $($r.Collection)" }
        } catch {
            Write-Log "Plugin $($it.PluginId): $($_.Exception.Message)" 'ERROR'
            New-FailResult $label $_
        }
    }
}
# After the pilot: the servers still waiting join the vulnerability's collection (same deployment).
function Invoke-VulnPromote($Session, $Cfg, [string[]]$Ids) {
    $runs = @(Read-VulnRuns)
    foreach ($r in $runs) {
        if ($Ids -notcontains $r.Id -or -not @($r.Waiting).Count) { continue }
        Assert-NotCancelled
        Set-Status "Adding $(@($r.Waiting).Count) server(s) to '$($r.Collection)'"
        try {
            $m = Invoke-Sccm $Session $script:SccmMembersRemote @(,@{ Collection = $r.Collection; Names = @($r.Waiting | ForEach-Object { Get-ShortHostName $_ }); Action = 'Add'; DryRun = $false; Refresh = $true })
            $bad = @($m.Results | Where-Object { $_.Status -in 'FAILED', 'Not found in SCCM' })
            foreach ($b in $bad) { Write-Log "$($r.Collection): $($b.Name): $($b.Detail)" 'ERROR' }
            $r.Waiting = @($bad | ForEach-Object { $_.Name })
            $r.Status = if ($bad) { 'Pilot' } else { 'All deployed' }
            Write-Log "Plugin $($r.PluginId): $(@($m.Results).Count - $bad.Count) server(s) added to '$($r.Collection)'" 'OK'
            [pscustomobject]@{ Product = "$($r.PluginId) $($r.Name)"; Current = ''; Version = $r.Collection; Result = $(if ($bad) { 'FAILED' } else { 'Promoted' })
                File = "$(@($m.Results).Count - $bad.Count) server(s) added"; Reason = $(if ($bad) { "$($bad.Count) server(s) could not be added" } else { '' }); Fix = ''; Detail = ''; Note = "$(@($m.Results).Count - $bad.Count) server(s) added" }
        } catch {
            Write-Log "Plugin $($r.PluginId): $($_.Exception.Message)" 'ERROR'
            New-FailResult "$($r.PluginId) $($r.Name)" $_
        }
    }
    Write-VulnRuns $runs
}
# Before/after: every server of every run with its state now (Fixed / Failed / ...).
function Get-VulnResults($Session, $Cfg) {
    $runs = @(Read-VulnRuns | Where-Object { -not $_.Profile -or $_.Profile -eq $Cfg.ProfileName })
    if (-not $runs) { return @() }
    $items = @($runs | ForEach-Object { @{ Key = $_.Collection; Software = $_.Software; Collection = $_.Collection; Kind = $_.Kind } })
    $st = @(Invoke-Sccm $Session $script:SccmVulnStatusRemote @(,@{ Items = $items }))
    foreach ($r in $runs) {
        $mine = @($st | Where-Object Key -eq $r.Collection)
        foreach ($d in @($r.Devices)) {
            $s = @($mine | Where-Object { (Get-ShortHostName $_.Device) -eq (Get-ShortHostName $d.Name) })[0]
            $after = if (@($r.Waiting) -contains $d.Name) { 'Waiting (after pilot)' } elseif ($s) { $s.State } elseif (@($mine | Where-Object State -eq 'No deployment').Count) { 'No deployment' } else { 'Not reported yet' }
            [pscustomobject]@{ PluginId = $r.PluginId; Vulnerability = $r.Name; Severity = $r.Severity; Collection = $r.Collection; Server = $d.Name; IP = $d.IP
                Before = 'Affected (Tenable)'; After = $after; Error = $(if ($s) { $s.Error } else { '' }); RunId = $r.Id }
        }
    }
}

# ---------------------------------------------------------------- stage 1, AI mode: Claude API (optional)
# The key is kept per Windows user, encrypted with DPAPI (only this user on this PC can read it).
# What is sent: the same text as Copy prompt (New-VulnPrompt): vulnerability details only, no host names or IPs.
$script:ClaudeKeyPath = Join-Path ([Environment]::GetFolderPath('ApplicationData')) 'CustomizedPatchingTool\claude-api.key'
$script:ClaudeSettingsPath = Join-Path ([Environment]::GetFolderPath('ApplicationData')) 'CustomizedPatchingTool\claude-api.json'
$script:ClaudeModels = @('claude-opus-5-5', 'claude-sonnet-5-5', 'claude-haiku-5-5')
function Save-ClaudeApiKey([string]$Key) {
    New-Item -ItemType Directory -Force -Path (Split-Path $script:ClaudeKeyPath) | Out-Null
    ConvertTo-SecureString $Key.Trim() -AsPlainText -Force | ConvertFrom-SecureString | Set-Content -LiteralPath $script:ClaudeKeyPath -Encoding ASCII
}
function Get-ClaudeApiKey {
    if (Test-Path -LiteralPath $script:ClaudeKeyPath) {
        try {
            $s = (Get-Content -LiteralPath $script:ClaudeKeyPath -Raw).Trim() | ConvertTo-SecureString
            return [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))
        } catch { }
    }
    if ($env:ANTHROPIC_API_KEY) { return $env:ANTHROPIC_API_KEY }
    ''
}
function Remove-ClaudeApiKey { Remove-Item -LiteralPath $script:ClaudeKeyPath -Force -ErrorAction SilentlyContinue }
function Get-ClaudeSettings {
    $s = [pscustomobject]@{ Model = 'claude-opus-5-5'; WebSearch = $true }
    if (Test-Path -LiteralPath $script:ClaudeSettingsPath) {
        try { $j = Get-Content -LiteralPath $script:ClaudeSettingsPath -Raw | ConvertFrom-Json; if ($j.Model) { $s.Model = [string]$j.Model }; if ($null -ne $j.WebSearch) { $s.WebSearch = [bool]$j.WebSearch } } catch { }
    }
    $s
}
function Save-ClaudeSettings($Settings) {
    New-Item -ItemType Directory -Force -Path (Split-Path $script:ClaudeSettingsPath) | Out-Null
    $Settings | ConvertTo-Json | Set-Content -LiteralPath $script:ClaudeSettingsPath -Encoding UTF8
}
# One HTTPS call to the Messages API. Returns the parsed response; throws a readable error.
function Invoke-ClaudeApi($Body, [string]$ApiKey) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    try { [Net.WebRequest]::DefaultWebProxy.Credentials = [Net.CredentialCache]::DefaultNetworkCredentials } catch { }
    $json = $Body | ConvertTo-Json -Depth 30 -Compress
    $headers = @{ 'x-api-key' = $ApiKey; 'anthropic-version' = '2026-10-21'; 'anthropic-beta' = 'server-side-fallback-2026-07-01' }
    try {
        $r = Invoke-WebRequest -Uri 'https://api.anthropic.com/v1/messages' -Method Post -Headers $headers -ContentType 'application/json' `
            -Body ([Text.Encoding]::UTF8.GetBytes($json)) -UseBasicParsing -TimeoutSec 600
        return ([Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray()) | ConvertFrom-Json)
    } catch [System.Net.WebException] {
        $code = 0; $msg = $_.Exception.Message
        $resp = $_.Exception.Response
        if ($resp) {
            $code = [int]$resp.StatusCode
            try { $sr = New-Object IO.StreamReader($resp.GetResponseStream()); $e = $sr.ReadToEnd() | ConvertFrom-Json; if ($e.error.message) { $msg = $e.error.message } } catch { }
        }
        $why = switch ($code) {
            401 { 'The Claude API key is not valid. Set it again with "Claude API...".' }
            403 { 'The API key has no access to this model or feature.' }
            404 { 'The model was not found. Pick another model under "Claude API...".' }
            407 { 'The company proxy needs a login and refused the request to api.anthropic.com.' }
            413 { 'The vulnerability text is too long for one request.' }
            429 { 'The Claude API rate limit was reached. Wait a minute and try again.' }
            { $_ -in 500, 502, 503, 529 } { 'The Claude API is busy or unavailable. Try again in a few minutes.' }
            0 { 'This PC could not reach api.anthropic.com (no internet, proxy or firewall).' }
            default { "The Claude API returned HTTP $code." }
        }
        throw "$why ($msg)"
    }
}
# Asks Claude for the detection and fix scripts of one vulnerability. Returns a fix object like Find-VulnFix
# (Source 'Claude (API)', Confidence 'Needs review': the admin reads, tests and approves it like any other fix).
function Invoke-ClaudeVulnFix($Vuln, [string]$ApiKey, [string]$Model = 'claude-opus-5-5', [bool]$WebSearch = $true, $Intel = $null) {
    if (-not $ApiKey) { throw 'No Claude API key. Set it with "Claude API...".' }
    $prompt = New-VulnPrompt $Vuln $Intel
    $messages = New-Object System.Collections.ArrayList
    [void]$messages.Add(@{ role = 'user'; content = $prompt })
    $body = [ordered]@{ model = $Model; max_tokens = 16000; output_config = @{ effort = 'high' }; messages = $messages
        system = 'You write Windows PowerShell 5.1 scripts for server administrators. Follow the vendor''s official remediation. Keep scripts short, idempotent and non-interactive.' }
    if ($Model -ne 'claude-haiku-5-5') { $body.fallbacks = 'default' }
    if ($WebSearch) { $body.tools = @(@{ type = 'web_search_20260209'; name = 'web_search'; max_uses = 5 }, @{ type = 'web_fetch_20260209'; name = 'web_fetch'; max_uses = 5 }) }
    $text = New-Object System.Text.StringBuilder
    $urls = New-Object System.Collections.ArrayList
    $inTok = 0; $outTok = 0; $served = $Model
    for ($round = 0; $round -lt 4; $round++) {
        $r = Invoke-ClaudeApi $body $ApiKey
        if ($r.usage) { $inTok += [int]$r.usage.input_tokens; $outTok += [int]$r.usage.output_tokens }
        if ($r.model) { $served = [string]$r.model }
        foreach ($b in @($r.content)) {
            if ($b.type -eq 'text') { [void]$text.Append([string]$b.text); foreach ($c in @($b.citations)) { if ($c.url -and -not $urls.Contains([string]$c.url)) { [void]$urls.Add([string]$c.url) } } }
        }
        if ($r.stop_reason -eq 'refusal') { throw "Claude declined this request$(if ($r.stop_details.category) { " ($($r.stop_details.category))" }). Use Copy prompt, or write the fix yourself." }
        if ($r.stop_reason -ne 'pause_turn') { break }
        # Long web research: send the answer so far back and let the server continue.
        [void]$messages.Add(@{ role = 'assistant'; content = $r.content })
    }
    $all = $text.ToString()
    $script:AiLastText = $all
    $p = Read-VulnScriptsFromText $all
    if (-not $p.Detect -and -not $p.Fix) { throw 'Claude''s answer has no detect and fix code blocks. Try again, or use Copy prompt.' }
    $notes = ([regex]::Replace($all, '```[\s\S]*?```', '')).Trim()
    foreach ($u in [regex]::Matches($notes, 'https?://[^\s\)\]>"]+')) { $x = $u.Value.TrimEnd('.', ',', ';', ':'); if (-not $urls.Contains($x)) { [void]$urls.Add($x) } }
    $sources = New-Object System.Collections.ArrayList
    [void]$sources.Add([pscustomobject]@{ Ok = $true; Source = 'Claude (API)'; Detail = "$served, $inTok input + $outTok output tokens$(if ($WebSearch) { ', with web search' })" })
    foreach ($u in @($urls | Select-Object -First 6)) { [void]$sources.Add([pscustomobject]@{ Ok = $true; Source = 'Source'; Detail = $u }) }
    if ($notes.Length -gt 1200) { $notes = $notes.Substring(0, 1200) + ' ...' }
    [pscustomobject]@{ PluginId = $Vuln.PluginId; Type = 'Script'; Action = 'Run the fix script from Claude (application in SCCM)'; Detect = $p.Detect; Fix = $p.Fix; Rollback = [string]$p.Rollback; Kbs = @(); App = ''; AppPattern = ''; FixedVersion = ''
        Reboot = ($p.Fix -match 'exit\s+3010'); Note = ($notes -replace '\s+', ' '); Confidence = 'Needs review'; Source = 'Claude (API)'; Sources = @($sources) }
}

# ---------------------------------------------------------------- stage 1: your own fix library (no API)
# fix-library\*.json in the tool folder: one fix per file, saved from an approved fix or imported from a colleague.
# Find-VulnFix checks it first. Imported fixes still need Approve like every other fix.
$script:VulnLibraryPath = Join-Path $script:CptData 'fix-library'
$script:VulnLibraryCache = $null; $script:VulnLibraryStamp = ''
function Get-VulnLibrary {
    if (-not (Test-Path -LiteralPath $script:VulnLibraryPath)) { return @() }
    $files = @(Get-ChildItem -LiteralPath $script:VulnLibraryPath -Filter '*.json' -File -ErrorAction SilentlyContinue)
    $stamp = "$script:VulnLibraryPath|" + (@($files | ForEach-Object { "$($_.Name):$($_.LastWriteTimeUtc.Ticks)" }) -join ';')
    if ($stamp -eq $script:VulnLibraryStamp -and $null -ne $script:VulnLibraryCache) { return $script:VulnLibraryCache }
    $list = foreach ($f in $files) {
        try { $j = Get-Content -LiteralPath $f.FullName -Raw | ConvertFrom-Json; if ($j.Key -and ($j.Detect -or $j.Kbs)) { $j | Add-Member -NotePropertyName File -NotePropertyValue $f.FullName -Force; $j } } catch { }
    }
    $script:VulnLibraryCache = @($list); $script:VulnLibraryStamp = $stamp
    $script:VulnLibraryCache
}
function ConvertTo-VulnLibraryEntry($Fix, $Vuln) {
    $id = [string]$(if ($Vuln) { $Vuln.PluginId } else { $Fix.PluginId })
    $name = if ($Vuln) { [string]$Vuln.Name } else { '' }
    [pscustomobject][ordered]@{ Key = "plugin-$id"; Ids = @($id); Match = ''; Name = $name; Type = [string]$Fix.Type; Action = [string]$Fix.Action
        Detect = [string]$Fix.Detect; Fix = [string]$Fix.Fix; Rollback = [string]$Fix.Rollback; Kbs = @($Fix.Kbs | Where-Object { $_ }); Reboot = [bool]$Fix.Reboot; Note = [string]$Fix.Note
        Origin = [string]$Fix.Source; SavedBy = "$env:USERDOMAIN\$env:USERNAME"; Saved = (Get-Date).ToString('yyyy-MM-dd HH:mm') }
}
# Saves one fix (normally an approved one) to the library. App upgrades are not saved: they depend on what is in SCCM.
function Save-VulnLibraryEntry($Fix, $Vuln) {
    if ($Fix.Type -eq 'App upgrade') { throw 'Application upgrades are found automatically from the downloaded versions; they are not saved to the library.' }
    if ($Fix.Type -eq 'Windows update') { if (-not @($Fix.Kbs).Count) { throw 'This fix has no KB number.' } }
    elseif (-not ([string]$Fix.Detect).Trim() -or -not ([string]$Fix.Fix).Trim()) { throw 'Only a fix with both a detection script and a fix script can be saved.' }
    $e = ConvertTo-VulnLibraryEntry $Fix $Vuln
    foreach ($s in @($e.Detect, $e.Fix, $e.Rollback)) { if ($s) { $p = @(Test-VulnScript $s); if ($p) { throw "Not saved: $($p -join ' ')" } } }
    New-Item -ItemType Directory -Force -Path $script:VulnLibraryPath | Out-Null
    $file = Join-Path $script:VulnLibraryPath ("$($e.Key).json")
    $e | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $file -Encoding UTF8
    $script:VulnLibraryStamp = ''
    $file
}
# One file to share: every library entry plus the approved script/update fixes in vulnerabilities.json.
function Export-VulnLibrary([string]$Path, [hashtable]$State = @{}) {
    $all = [ordered]@{}
    foreach ($e in @(Get-VulnLibrary)) { $x = $e.PSObject.Copy(); $x.PSObject.Properties.Remove('File'); $all[[string]$e.Key] = $x }
    foreach ($k in @($State.Keys)) {
        $s = $State[$k]
        if ($s.Status -ne 'Approved' -or -not $s.Fix -or $s.Fix.Type -eq 'App upgrade') { continue }
        if ($s.Fix.Type -ne 'Windows update' -and -not ([string]$s.Fix.Fix).Trim()) { continue }
        $e = ConvertTo-VulnLibraryEntry $s.Fix ([pscustomobject]@{ PluginId = $k; Name = $s.Name })
        if (-not $all.Contains($e.Key)) { $all[$e.Key] = $e }
    }
    [pscustomobject]@{ Format = 'CustomizedPatchingTool-FixLibrary/1'; Exported = (Get-Date).ToString('yyyy-MM-dd HH:mm'); By = "$env:USERDOMAIN\$env:USERNAME"; Fixes = @($all.Values) } |
        ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $Path -Encoding UTF8
    $all.Count
}
# Imports a shared library file. Every script is checked (syntax and blocked commands); bad ones are skipped.
function Import-VulnLibrary([string]$Path) {
    $j = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    if ([string]$j.Format -notlike 'CustomizedPatchingTool-FixLibrary/*') { throw 'This is not a fix library file exported by the Customized Patching Tool.' }
    New-Item -ItemType Directory -Force -Path $script:VulnLibraryPath | Out-Null
    $ok = 0; $skipped = New-Object System.Collections.Generic.List[string]
    foreach ($e in @($j.Fixes)) {
        $key = ([string]$e.Key) -replace '[^\w\-\.]', '_'
        if (-not $key) { continue }
        $p = @(foreach ($s in @($e.Detect, $e.Fix)) { if ($s) { Test-VulnScript $s } })
        if (-not $e.Detect -and -not @($e.Kbs).Count) { $p += 'no detection script' }
        if ($p) { $skipped.Add("$($key): $($p -join ' ')"); continue }
        $e.Key = $key
        $e | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $script:VulnLibraryPath "$key.json") -Encoding UTF8
        $ok++
    }
    $script:VulnLibraryStamp = ''
    [pscustomobject]@{ Imported = $ok; Skipped = @($skipped) }
}

# ---------------------------------------------------------------- stage 1: Microsoft lookup by CVE (internet, no key)
# api.msrc.microsoft.com (public, no account): which updates fix the CVEs of the vulnerability, and the fixed OS builds.
$script:MsrcDocs = @{}
function Get-MsrcDoc([string]$Id) {
    if (-not $script:MsrcDocs.ContainsKey($Id)) { $script:MsrcDocs[$Id] = Invoke-RestMethod -Uri "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/$Id" -Headers @{ Accept = 'application/json' } -UseBasicParsing -TimeoutSec 120 }
    $script:MsrcDocs[$Id]
}
function Find-MsrcFix($Vuln) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    try { [Net.WebRequest]::DefaultWebProxy.Credentials = [Net.CredentialCache]::DefaultNetworkCredentials } catch { }
    $cves = @([regex]::Matches("$($Vuln.CveText) $($Vuln.Name)", '(?i)CVE-\d{4}-\d{4,7}') | ForEach-Object { $_.Value.ToUpper() } | Select-Object -Unique | Select-Object -First 15)
    if (-not $cves) { throw 'This vulnerability lists no CVE, so Microsoft cannot be asked. Use Copy prompt or Ask AI.' }
    $kbs = [ordered]@{}; $builds = New-Object System.Collections.Generic.HashSet[string]; $found = @(); $notMs = @()
    foreach ($cve in $cves) {
        $u = $null
        try { $u = Invoke-RestMethod -Uri "https://api.msrc.microsoft.com/cvrf/v3.0/updates('$cve')" -Headers @{ Accept = 'application/json' } -UseBasicParsing -TimeoutSec 60 }
        catch {
            $err = $_; $code = 0
            try { $code = [int]$err.Exception.Response.StatusCode } catch { }
            if ($code -eq 404) { $notMs += $cve; continue }
            throw "api.msrc.microsoft.com could not be reached ($($err.Exception.Message)). The PC needs internet access to that site."
        }
        if (-not @($u.value).Count) { $notMs += $cve; continue }
        foreach ($doc in @($u.value | ForEach-Object { [string]$_.ID } | Where-Object { $_ } | Select-Object -Unique)) {
            $d = Get-MsrcDoc $doc
            $names = @{}; foreach ($p in @($d.ProductTree.FullProductName)) { $names[[string]$p.ProductID] = [string]$p.Value }
            foreach ($v in @($d.Vulnerability | Where-Object { [string]$_.CVE -eq $cve })) {
                $found += $cve
                foreach ($r in @($v.Remediations | Where-Object { $_.Type -eq 2 })) {
                    $kb = [string]$r.Description.Value
                    if ($kb -notmatch '^\d{6,8}$') { continue }
                    $prods = @(@($r.ProductID) | ForEach-Object { $names[[string]$_] } | Where-Object { $_ })
                    if (-not $kbs.Contains($kb)) { $kbs[$kb] = New-Object System.Collections.Generic.HashSet[string] }
                    foreach ($p in $prods) { [void]$kbs[$kb].Add($p) }
                    if ($r.FixedBuild -and [string]$r.FixedBuild -match '^10\.0\.\d+\.\d+$' -and ($prods -match 'Windows')) { [void]$builds.Add([string]$r.FixedBuild) }
                }
            }
        }
    }
    if (-not $kbs.Count) {
        $why = if ($notMs -and -not $found) { "Microsoft does not know $($notMs -join ', '): this is not a Microsoft product. Use Copy prompt or Ask AI." } else { 'Microsoft lists no update (KB) for these CVEs.' }
        throw $why
    }
    # Server and client Windows first; keep the list short enough for one update group.
    $ordered = @($kbs.Keys | Sort-Object { if (@($kbs[$_]) -match 'Windows Server') { 0 } elseif (@($kbs[$_]) -match 'Windows') { 1 } else { 2 } })
    $list = @($ordered | Select-Object -First 40)
    $sources = New-Object System.Collections.ArrayList
    [void]$sources.Add([pscustomobject]@{ Ok = $true; Source = 'Microsoft (MSRC)'; Detail = "$(@($found | Select-Object -Unique).Count) of $($cves.Count) CVE(s) found: $(@($found | Select-Object -Unique) -join ', ')" })
    foreach ($k in @($list | Select-Object -First 8)) { [void]$sources.Add([pscustomobject]@{ Ok = $true; Source = "KB$k"; Detail = ((@($kbs[$k]) | Select-Object -First 3) -join '; ') + $(if (@($kbs[$k]).Count -gt 3) { " and $(@($kbs[$k]).Count - 3) more" }) }) }
    if ($list.Count -gt 8) { [void]$sources.Add([pscustomobject]@{ Ok = $true; Source = 'More'; Detail = "$($list.Count - 8) more KBs" }) }
    if ($notMs) { [void]$sources.Add([pscustomobject]@{ Ok = $false; Source = 'Not Microsoft'; Detail = ($notMs -join ', ') }) }
    [pscustomobject]@{ PluginId = $Vuln.PluginId; Type = 'Windows update'; Action = "Install the Microsoft update for this CVE ($(@($list | Select-Object -First 4 | ForEach-Object { "KB$_" }) -join ', ')$(if ($list.Count -gt 4) { ', ...' }))"
        Detect = (New-MsrcDetect @($list) @($builds)); Fix = ''; Kbs = @($list); App = ''; AppPattern = ''; FixedVersion = ''; Reboot = $true
        Note = 'SCCM deploys the KBs as a software update group; each server installs only the one for its Windows version. A newer cumulative update also contains the fix.'
        Confidence = 'High'; Source = 'Microsoft (MSRC)'; Sources = @($sources) }
}
# Detection: Windows build (with UBR) at least the fixed build for this OS; otherwise one of the KBs installed.
function New-MsrcDetect([string[]]$Kbs, [string[]]$Builds) {
    $kbList = ($Kbs | ForEach-Object { "'KB$_'" }) -join ', '
    $bList = ($Builds | Sort-Object -Unique | ForEach-Object { "'$_'" }) -join ', '
    @"
# Affected when this Windows build is older than the build that has the fix (from Microsoft's security data),
# or, for other products, when none of the updates is installed.
`$fixed = @($bList)
`$kbs = @($kbList)
`$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
`$build = "10.0.`$(`$cv.CurrentBuildNumber).`$(`$cv.UBR)"
`$same = @(`$fixed | Where-Object { `$_ -like "10.0.`$(`$cv.CurrentBuildNumber).*" })
if (`$same) {
    `$need = @(`$same | Sort-Object { [version]`$_ } | Select-Object -First 1)[0]
    if ([version]`$build -ge [version]`$need) { "NOT AFFECTED: build `$build (fixed in `$need)"; exit 0 }
    "AFFECTED: build `$build is older than `$need"; exit 1
}
`$have = @(Get-HotFix -ErrorAction SilentlyContinue | Where-Object { `$kbs -contains `$_.HotFixID })
if (`$have) { "NOT AFFECTED: `$(`$have.HotFixID -join ', ') installed"; exit 0 }
if (`$fixed -and -not (`$kbs.Count)) { "NOT AFFECTED: no fix listed for build `$build"; exit 0 }
"AFFECTED: none of `$(`$kbs.Count) update(s) installed (build `$build)"; exit 1
"@
}

# ---------------------------------------------------------------- stage 1, AI: several providers (all optional)
# Claude (Anthropic), ChatGPT (OpenAI), Gemini (Google) with an API key, or a local model with Ollama (no key, no internet).
# Keys are stored per Windows user with DPAPI, like the Claude key. Model names can be typed, or listed from the provider.
$script:AiProviders = [ordered]@{
    Claude = @{ Name = 'Claude (Anthropic)'; Short = 'Claude'; Models = @('claude-opus-5-5', 'claude-sonnet-5-5', 'claude-haiku-5-5'); Env = 'ANTHROPIC_API_KEY'; Site = 'console.anthropic.com'; Chat = 'https://claude.ai/new' }
    OpenAI = @{ Name = 'ChatGPT (OpenAI)'; Short = 'ChatGPT'; Models = @('gpt-6.2-astra', 'gpt-6.2-sol'); Env = 'OPENAI_API_KEY'; Site = 'platform.openai.com'; Chat = 'https://chatgpt.com/' }
    Gemini = @{ Name = 'Gemini (Google)'; Short = 'Gemini'; Models = @('gemini-4-hydrogen', 'gemini-3.8-flash'); Env = 'GEMINI_API_KEY'; Site = 'aistudio.google.com'; Chat = 'https://gemini.google.com/app' }
    Ollama = @{ Name = 'Local AI on this PC (Ollama, no key)'; Short = 'Local AI (Ollama)'; Models = @('llama3.1', 'qwen2.5-coder'); Env = ''; Site = 'ollama.com'; Chat = '' }
    OpenRouter = @{ Name = 'OpenRouter (free models, free key)'; Short = 'OpenRouter'; Models = @('openrouter/free'); Env = 'OPENROUTER_API_KEY'; Site = 'openrouter.ai/keys'; Chat = ''; Free = $true }
    Groq = @{ Name = 'Groq (free key)'; Short = 'Groq'; Models = @('openai/gpt-oss-120b', 'llama-3.3-70b-versatile'); Env = 'GROQ_API_KEY'; Site = 'console.groq.com/keys'; Chat = ''; Free = $true }
}
# Free AI tried by Find fix, in this order (only the ones that are set up: a key saved, or Ollama running).
$script:FreeAiOrder = @('Ollama', 'Gemini', 'OpenRouter', 'Groq')
# OpenAI-compatible chat endpoints (no web search: they get the links found in the free sources instead).
$script:AiChatEndpoints = @{ OpenRouter = 'https://openrouter.ai/api/v1'; Groq = 'https://api.groq.com/openai/v1' }
# Browser chats for Copy prompt (no API, no key): the prompt is copied, the site opens, the answer is pasted back.
$script:AiChatSites = [ordered]@{ 'ChatGPT' = 'https://chatgpt.com/'; 'Gemini' = 'https://gemini.google.com/app'; 'Claude' = 'https://claude.ai/new'; 'Microsoft Copilot' = 'https://copilot.microsoft.com/' }
$script:AiSettingsPath = Join-Path ([Environment]::GetFolderPath('ApplicationData')) 'CustomizedPatchingTool\ai-settings.json'
function Get-AiKeyPath([string]$Provider) {
    if ($Provider -eq 'Claude') { return $script:ClaudeKeyPath }
    Join-Path (Split-Path $script:ClaudeKeyPath) ("$($Provider.ToLower())-api.key")
}
function Save-AiApiKey([string]$Provider, [string]$Key) {
    $p = Get-AiKeyPath $Provider
    New-Item -ItemType Directory -Force -Path (Split-Path $p) | Out-Null
    ConvertTo-SecureString $Key.Trim() -AsPlainText -Force | ConvertFrom-SecureString | Set-Content -LiteralPath $p -Encoding ASCII
}
function Get-AiApiKey([string]$Provider) {
    if ($Provider -eq 'Ollama') { return '' }
    $p = Get-AiKeyPath $Provider
    if (Test-Path -LiteralPath $p) {
        try { $s = (Get-Content -LiteralPath $p -Raw).Trim() | ConvertTo-SecureString; return [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)) } catch { }
    }
    $e = $script:AiProviders[$Provider].Env
    if ($e) { $v = [Environment]::GetEnvironmentVariable($e); if ($v) { return $v } }
    ''
}
function Remove-AiApiKey([string]$Provider) { Remove-Item -LiteralPath (Get-AiKeyPath $Provider) -Force -ErrorAction SilentlyContinue }
function Get-AiSettings {
    $cs = Get-ClaudeSettings
    $models = [pscustomobject]@{ Claude = $cs.Model }
    foreach ($k in @($script:AiProviders.Keys | Where-Object { $_ -ne 'Claude' })) { $models | Add-Member -NotePropertyName $k -NotePropertyValue $script:AiProviders[$k].Models[0] }
    # Find fix (the search chain): 1. free open sources, 2. free AI (FreeAi, in order), 3. the API (PaidApi, '' = off).
    $s = [pscustomobject]@{ Provider = 'Claude'; Models = $models; WebSearch = [bool]$cs.WebSearch; OllamaUrl = 'http://localhost:11434'
        FreeSources = $true; WebEngine = 'DuckDuckGo'; SearxUrl = ''; FreeAi = @($script:FreeAiOrder); PaidApi = 'Claude'; CacheDays = 7 }
    if (Test-Path -LiteralPath $script:AiSettingsPath) {
        try {
            $j = Get-Content -LiteralPath $script:AiSettingsPath -Raw | ConvertFrom-Json
            if ($script:AiProviders.Contains([string]$j.Provider)) { $s.Provider = [string]$j.Provider }
            foreach ($k in $script:AiProviders.Keys) { if ($j.Models.$k) { $s.Models.$k = [string]$j.Models.$k } }
            if ($null -ne $j.WebSearch) { $s.WebSearch = [bool]$j.WebSearch }
            if ($j.OllamaUrl) { $s.OllamaUrl = [string]$j.OllamaUrl }
            $has = { param($n) [bool]$j.PSObject.Properties[$n] }
            if (& $has 'FreeSources') { $s.FreeSources = [bool]$j.FreeSources }
            if ($j.WebEngine -in 'DuckDuckGo', 'SearXNG', 'Off') { $s.WebEngine = [string]$j.WebEngine }
            if ($j.SearxUrl) { $s.SearxUrl = [string]$j.SearxUrl }
            if (& $has 'FreeAi') { $s.FreeAi = @(@($j.FreeAi) | ForEach-Object { [string]$_ } | Where-Object { $script:FreeAiOrder -contains $_ }) }
            if (& $has 'PaidApi') { $s.PaidApi = if ($script:AiProviders.Contains([string]$j.PaidApi)) { [string]$j.PaidApi } else { '' } }
            elseif (-not $script:AiProviders[$s.Provider].Free -and $s.Provider -ne 'Ollama') { $s.PaidApi = $s.Provider }
            if ([int]$j.CacheDays -ge 0 -and (& $has 'CacheDays')) { $s.CacheDays = [int]$j.CacheDays }
        } catch { }
    }
    $s
}
function Save-AiSettings($Settings) {
    New-Item -ItemType Directory -Force -Path (Split-Path $script:AiSettingsPath) | Out-Null
    $Settings | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $script:AiSettingsPath -Encoding UTF8
    Save-ClaudeSettings ([pscustomobject]@{ Model = [string]$Settings.Models.Claude; WebSearch = [bool]$Settings.WebSearch })   # the Claude-only settings stay in step
}
# One HTTPS call to any provider. Returns the parsed JSON; throws a readable error.
function Invoke-AiHttp([string]$Provider, [string]$Uri, [hashtable]$Headers, $Body, [string]$Method = 'Post', [int]$TimeoutSec = 600) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    try { [Net.WebRequest]::DefaultWebProxy.Credentials = [Net.CredentialCache]::DefaultNetworkCredentials } catch { }
    $p = @{ Uri = $Uri; Method = $Method; Headers = $Headers; UseBasicParsing = $true; TimeoutSec = $TimeoutSec }
    if ($null -ne $Body) { $p.ContentType = 'application/json'; $p.Body = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 30 -Compress)) }
    $name = $script:AiProviders[$Provider].Name; $hostName = ([Uri]$Uri).Host
    try {
        $r = Invoke-WebRequest @p
        return ([Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray()) | ConvertFrom-Json)
    } catch [System.Net.WebException] {
        $code = 0; $msg = $_.Exception.Message
        $resp = $_.Exception.Response
        if ($resp) {
            $code = [int]$resp.StatusCode
            try { $sr = New-Object IO.StreamReader($resp.GetResponseStream()); $t = $sr.ReadToEnd(); $e = $t | ConvertFrom-Json; if ($e.error.message) { $msg = [string]$e.error.message } elseif ($e.error) { $msg = [string]$e.error } } catch { }
        }
        $why = switch ($code) {
            400 { "$name did not accept the request. If the model name is wrong, click Refresh list in AI settings." }
            401 { "The $name API key is not valid. Set it again in AI settings." }
            403 { "The $name API key has no access to this model or feature." }
            404 { "The model was not found at $name. Click Refresh list in AI settings and pick one." }
            407 { "The company proxy needs a login and refused the request to $hostName." }
            413 { 'The vulnerability text is too long for one request.' }
            429 { "The $name rate limit or quota was reached. Wait a minute, or check the account's billing." }
            { $_ -ge 500 } { "$name is busy or unavailable. Try again in a few minutes." }
            0 { if ($Provider -eq 'Ollama') { "Ollama is not running at $Uri. Install it from ollama.com, run 'ollama pull <model>', and try again." } else { "This PC could not reach $hostName (no internet, proxy or firewall)." } }
            default { "$name returned HTTP $code." }
        }
        throw "$why ($msg)"
    }
}
# Model names offered by the provider (for the list in AI settings).
function Get-AiModelList([string]$Provider, [string]$ApiKey, $Settings) {
    switch ($Provider) {
        'Claude' { $r = Invoke-AiHttp $Provider 'https://api.anthropic.com/v1/models?limit=100' @{ 'x-api-key' = $ApiKey; 'anthropic-version' = '2026-10-21' } $null 'Get' 60; @($r.data | ForEach-Object { [string]$_.id }) }
        'OpenAI' { $r = Invoke-AiHttp $Provider 'https://api.openai.com/v1/models' @{ Authorization = "Bearer $ApiKey" } $null 'Get' 60; @($r.data | ForEach-Object { [string]$_.id } | Where-Object { $_ -match '^(gpt|o\d|chatgpt)' -and $_ -notmatch 'audio|realtime|image|tts|transcribe|embedding|search-preview' } | Sort-Object -Descending) }
        'Gemini' { $r = Invoke-AiHttp $Provider 'https://generativelanguage.googleapis.com/v1beta/models?pageSize=200' @{ 'x-goog-api-key' = $ApiKey } $null 'Get' 60
                   @($r.models | Where-Object { @($_.supportedGenerationMethods) -contains 'generateContent' } | ForEach-Object { ([string]$_.name) -replace '^models/', '' } | Where-Object { $_ -match '^gemini' } | Sort-Object -Descending) }
        'Ollama' { $r = Invoke-AiHttp $Provider "$($Settings.OllamaUrl.TrimEnd('/'))/api/tags" @{} $null 'Get' 20; @($r.models | ForEach-Object { [string]$_.name }) }
        'OpenRouter' { $r = Invoke-AiHttp $Provider 'https://openrouter.ai/api/v1/models' @{ Authorization = "Bearer $ApiKey" } $null 'Get' 60
                       @('openrouter/free') + @($r.data | ForEach-Object { [string]$_.id } | Where-Object { $_ -like '*:free' } | Sort-Object) }
        'Groq' { $r = Invoke-AiHttp $Provider 'https://api.groq.com/openai/v1/models' @{ Authorization = "Bearer $ApiKey" } $null 'Get' 60
                 @($r.data | ForEach-Object { [string]$_.id } | Where-Object { $_ -notmatch 'whisper|tts|guard|playai|orpheus' } | Sort-Object) }
    }
}
$script:AiSystemPrompt = 'You write Windows PowerShell 5.1 scripts for server administrators. Follow the vendor''s official remediation. Keep scripts short, idempotent and non-interactive.'
# Asks the chosen provider for the detection and fix scripts of one vulnerability. Same result shape as Find-VulnFix.
function Invoke-AiVulnFix($Vuln, $Settings, [string]$ApiKey, $Intel = $null) {
    $prov = [string]$Settings.Provider; $model = [string]$Settings.Models.$prov; $web = [bool]$Settings.WebSearch
    $name = $script:AiProviders[$prov].Name
    if ($prov -eq 'Claude') { return Invoke-ClaudeVulnFix $Vuln $ApiKey $model $web $Intel }
    if ($prov -ne 'Ollama' -and -not $ApiKey) { throw "No $name API key. Set it in AI settings." }
    $prompt = New-VulnPrompt $Vuln $Intel
    $urls = New-Object System.Collections.ArrayList; $text = ''; $usage = ''
    switch ($prov) {
        'OpenAI' {
            $body = [ordered]@{ model = $model; instructions = $script:AiSystemPrompt; input = $prompt; max_output_tokens = 16000 }
            if ($web) { $body.tools = @(@{ type = 'web_search' }) }
            $r = Invoke-AiHttp $prov 'https://api.openai.com/v1/responses' @{ Authorization = "Bearer $ApiKey" } $body
            foreach ($o in @($r.output | Where-Object { $_.type -eq 'message' })) {
                foreach ($c in @($o.content)) {
                    if ($c.type -eq 'refusal') { throw "ChatGPT declined this request ($($c.refusal)). Use Copy prompt, or write the fix yourself." }
                    if ($c.text) { $text += [string]$c.text }
                    foreach ($a in @($c.annotations)) { if ($a.url -and -not $urls.Contains([string]$a.url)) { [void]$urls.Add([string]$a.url) } }
                }
            }
            if (-not $text -and $r.output_text) { $text = [string]$r.output_text }
            if ($r.status -eq 'incomplete' -and -not $text) { throw "ChatGPT stopped early ($($r.incomplete_details.reason)). Try again." }
            if ($r.usage) { $usage = "$($r.usage.input_tokens) input + $($r.usage.output_tokens) output tokens" }
            if ($r.model) { $model = [string]$r.model }
        }
        'Gemini' {
            $body = [ordered]@{ systemInstruction = @{ parts = @(@{ text = $script:AiSystemPrompt }) }; contents = @(@{ role = 'user'; parts = @(@{ text = $prompt }) }); generationConfig = @{ maxOutputTokens = 16000 } }
            if ($web) { $body.tools = @(@{ google_search = @{} }) }
            $r = Invoke-AiHttp $prov "https://generativelanguage.googleapis.com/v1beta/models/$([Uri]::EscapeDataString($model)):generateContent" @{ 'x-goog-api-key' = $ApiKey } $body
            if ($r.promptFeedback.blockReason) { throw "Gemini declined this request ($($r.promptFeedback.blockReason)). Use Copy prompt, or write the fix yourself." }
            $cand = @($r.candidates)[0]
            if (-not $cand) { throw 'Gemini returned no answer. Try again.' }
            if ([string]$cand.finishReason -in 'SAFETY', 'RECITATION', 'BLOCKLIST', 'PROHIBITED_CONTENT') { throw "Gemini declined this request ($($cand.finishReason)). Use Copy prompt, or write the fix yourself." }
            foreach ($p in @($cand.content.parts)) { if ($p.text -and -not $p.thought) { $text += [string]$p.text } }
            foreach ($g in @($cand.groundingMetadata.groundingChunks)) { if ($g.web.uri -and -not $urls.Contains([string]$g.web.uri)) { [void]$urls.Add([string]$g.web.uri) } }
            if ($r.usageMetadata) { $usage = "$($r.usageMetadata.promptTokenCount) input + $($r.usageMetadata.candidatesTokenCount) output tokens" }
        }
        'Ollama' {
            $body = [ordered]@{ model = $model; stream = $false; messages = @(@{ role = 'system'; content = $script:AiSystemPrompt }, @{ role = 'user'; content = $prompt }) }
            $r = Invoke-AiHttp $prov "$($Settings.OllamaUrl.TrimEnd('/'))/api/chat" @{} $body 'Post' 1800
            if ($r.error) { throw "Ollama: $($r.error)" }
            $text = [string]$r.message.content
            $usage = 'local model, no web search'
            $web = $false
        }
        { $_ -in 'OpenRouter', 'Groq' } {
            # OpenAI-compatible chat completions. No web search here (OpenRouter charges for it): the prompt carries the
            # official links that the free sources found.
            $body = [ordered]@{ model = $model; max_tokens = 8000; messages = @(@{ role = 'system'; content = $script:AiSystemPrompt }, @{ role = 'user'; content = $prompt }) }
            $h = @{ Authorization = "Bearer $ApiKey" }
            if ($prov -eq 'OpenRouter') { $h['X-Title'] = 'Customized Patching Tool' }
            $r = Invoke-AiHttp $prov "$($script:AiChatEndpoints[$prov])/chat/completions" $h $body 'Post' 600
            if ($r.error) { throw "$($name): $(if ($r.error.message) { $r.error.message } else { $r.error })" }
            $ch = @($r.choices)[0]
            if (-not $ch) { throw "$name returned no answer. Try again." }
            if ([string]$ch.finish_reason -eq 'content_filter') { throw "$name declined this request. Use Copy prompt, or write the fix yourself." }
            $text = [string]$ch.message.content
            if ($r.usage) { $usage = "$($r.usage.prompt_tokens) input + $($r.usage.completion_tokens) output tokens" }
            if ($r.model) { $model = [string]$r.model }
            $web = $false
        }
    }
    ConvertTo-AiFix $Vuln $text @($urls) "$($script:AiProviders[$prov].Short) (API)" "$model$(if ($usage) { ", $usage" })$(if ($web) { ', with web search' })"
}
# Turns an AI answer (text with ```detect and ```fix blocks) into a fix object for review.
function ConvertTo-AiFix($Vuln, [string]$Text, $Urls, [string]$Source, [string]$Detail) {
    $script:AiLastText = $Text   # the whole answer, for answers that are mostly text (Explain a script)
    $p = Read-VulnScriptsFromText $Text
    if (-not $p.Detect -and -not $p.Fix) { throw "The answer from $Source has no detect and fix code blocks. Try again, or use Copy prompt." }
    $links = New-Object System.Collections.ArrayList   # (not $urls: PowerShell names ignore case, that is the parameter)
    foreach ($u in @($Urls)) { if ($u -and -not $links.Contains([string]$u)) { [void]$links.Add([string]$u) } }
    $notes = ([regex]::Replace($Text, '```[\s\S]*?```', '')).Trim()
    foreach ($u in [regex]::Matches($notes, 'https?://[^\s\)\]>"]+')) { $x = $u.Value.TrimEnd('.', ',', ';', ':'); if (-not $links.Contains($x)) { [void]$links.Add($x) } }
    $sources = New-Object System.Collections.ArrayList
    [void]$sources.Add([pscustomobject]@{ Ok = $true; Source = $Source; Detail = $Detail })
    foreach ($u in @($links | Select-Object -First 6)) { [void]$sources.Add([pscustomobject]@{ Ok = $true; Source = 'Source'; Detail = $u }) }
    if ($notes.Length -gt 1200) { $notes = $notes.Substring(0, 1200) + ' ...' }
    $who = $Source -replace ' \(API\)$', ''
    [pscustomobject]@{ PluginId = $Vuln.PluginId; Type = 'Script'; Action = "Run the fix script from $who (application in SCCM)"; Detect = $p.Detect; Fix = $p.Fix; Rollback = [string]$p.Rollback; Kbs = @(); App = ''; AppPattern = ''; FixedVersion = ''
        Reboot = ($p.Fix -match 'exit\s+3010'); Note = ($notes -replace '\s+', ' '); Confidence = 'Needs review'; Source = $Source; Sources = @($sources) }
}
# Quick key check: a tiny request to the provider.
function Test-AiKey([string]$Provider, [string]$ApiKey, $Settings) {
    $m = [string]$Settings.Models.$Provider
    switch ($Provider) {
        'Claude' { $r = Invoke-ClaudeApi ([ordered]@{ model = $m; max_tokens = 64; output_config = @{ effort = 'low' }; messages = @(@{ role = 'user'; content = 'Reply with the word OK.' }) }) $ApiKey; "The key works ($($r.model))." }
        'OpenAI' { $r = Invoke-AiHttp $Provider 'https://api.openai.com/v1/responses' @{ Authorization = "Bearer $ApiKey" } ([ordered]@{ model = $m; input = 'Reply with the word OK.'; max_output_tokens = 64 }) 'Post' 120; "The key works ($($r.model))." }
        'Gemini' { [void](Invoke-AiHttp $Provider "https://generativelanguage.googleapis.com/v1beta/models/$([Uri]::EscapeDataString($m)):generateContent" @{ 'x-goog-api-key' = $ApiKey } ([ordered]@{ contents = @(@{ role = 'user'; parts = @(@{ text = 'Reply with the word OK.' }) }); generationConfig = @{ maxOutputTokens = 64 } }) 'Post' 120); "The key works ($m)." }
        { $_ -in 'OpenRouter', 'Groq' } { $r = Invoke-AiHttp $Provider "$($script:AiChatEndpoints[$Provider])/chat/completions" @{ Authorization = "Bearer $ApiKey" } ([ordered]@{ model = $m; max_tokens = 16; messages = @(@{ role = 'user'; content = 'Reply with the word OK.' }) }) 'Post' 120; "The key works ($(if ($r.model) { $r.model } else { $m }))." }
        'Ollama' { $l = @(Get-AiModelList 'Ollama' '' $Settings); if ($l -notcontains $m -and $l -notcontains "$($m):latest") { "Ollama is running, but model '$m' is not installed. Installed: $($l -join ', '). Run: ollama pull $m" } else { "Ollama is running and has $m." } }
    }
}

# ---------------------------------------------------------------- stage 1: Find fix = the search chain (free first)
#   0. offline   : your fix library, the fix templates, KBs in the report, the applications this tool packages
#   1. free open : Microsoft (MSRC), NVD, CISA KEV, the Tenable plugin page and a web search (DuckDuckGo, or your
#      sources     own SearXNG). No key, no account. Only CVE numbers and the vulnerability name are sent.
#   2. free AI   : Ollama on this PC, Gemini (free key), OpenRouter free models, Groq (free key), in that order,
#                  each only when it is set up. The prompt carries what step 1 found (official links, fixed version).
#   3. the API   : the paid provider chosen in AI settings (Claude by default).
# It stops at the first source that gives a fix. Every step is listed in the fix's Sources (the search trail).
# Answers are kept for CacheDays (AI settings), so opening the same report again needs no new requests.
function Get-VulnCacheDir { Join-Path (Split-Path $script:AiSettingsPath) 'lookup-cache' }
function Get-FreeCacheFile([string]$Uri) {
    $sha = [Security.Cryptography.SHA1]::Create()
    $h = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Uri))).Replace('-', '')
    Join-Path (Get-VulnCacheDir) "$h.txt"
}
function Test-FreeCache([string]$Uri, [double]$Hours) {
    $f = Get-FreeCacheFile $Uri
    $Hours -gt 0 -and (Test-Path -LiteralPath $f) -and ((Get-Date) - (Get-Item -LiteralPath $f).LastWriteTime).TotalHours -lt $Hours
}
# One GET to a free public source, kept on disk for $Hours. Returns the text (-Raw) or the parsed JSON.
function Invoke-FreeGet([string]$Uri, [double]$Hours = 24, [switch]$Raw) {
    $f = Get-FreeCacheFile $Uri
    if (Test-FreeCache $Uri $Hours) { $t = [IO.File]::ReadAllText($f, [Text.Encoding]::UTF8) }
    else {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        try { [Net.WebRequest]::DefaultWebProxy.Credentials = [Net.CredentialCache]::DefaultNetworkCredentials } catch { }
        $hostName = ([Uri]$Uri).Host
        try { $r = Invoke-WebRequest -Uri $Uri -UseBasicParsing -TimeoutSec 60 -UserAgent 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) CustomizedPatchingTool/1.0' }
        catch {
            $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch { }
            if ($code -eq 404) { throw "not found at $hostName" }
            if ($code -in 403, 429, 503) { throw "$hostName refused or limited the request (HTTP $code); try again later" }
            throw "$hostName could not be reached ($($_.Exception.Message))"
        }
        $t = [Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray())
        try { New-Item -ItemType Directory -Force -Path (Split-Path $f) | Out-Null; [IO.File]::WriteAllText($f, $t, [Text.Encoding]::UTF8) } catch { }
    }
    if ($Raw) { return $t }
    $t | ConvertFrom-Json
}
function Get-VulnCves($Vuln) { @([regex]::Matches("$($Vuln.CveText) $($Vuln.Name)", '(?i)CVE-\d{4}-\d{4,7}') | ForEach-Object { $_.Value.ToUpper() } | Select-Object -Unique) }

# CISA Known Exploited Vulnerabilities (CSV feed: the JSON one is too big for ConvertFrom-Json in PowerShell 5.1).
$script:KevIndex = $null
function Get-KevIndex {
    if ($null -ne $script:KevIndex) { return $script:KevIndex }
    $csv = Invoke-FreeGet 'https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv' 24 -Raw
    $ix = @{}
    foreach ($r in @($csv | ConvertFrom-Csv)) { if ($r.cveID) { $ix[([string]$r.cveID).ToUpper()] = $r } }
    $script:KevIndex = $ix; $ix
}
# FIRST EPSS: probability (0..1) that a CVE is exploited in the next 30 days. CVE -> [double].
function Get-EpssScores([string[]]$Cves) {
    $out = @{}; $list = @($Cves | Where-Object { $_ } | Select-Object -Unique)
    for ($i = 0; $i -lt $list.Count; $i += 50) {
        $chunk = @($list[$i..([Math]::Min($i + 49, $list.Count - 1))])
        $j = Invoke-FreeGet "https://api.first.org/data/v1/epss?cve=$($chunk -join ',')" 24
        foreach ($d in @($j.data)) { $out[([string]$d.cve).ToUpper()] = [double]$d.epss }
    }
    $out
}
# Risk of every vulnerability: in CISA KEV (actively exploited) and the highest EPSS of its CVEs. PluginId -> object.
function Get-VulnRisk($Vulns) {
    $res = @{}
    $kev = $null; $kevErr = ''
    try { $kev = Get-KevIndex } catch { $kevErr = $_.Exception.Message }
    $all = @($Vulns | ForEach-Object { Get-VulnCves $_ } | Select-Object -Unique)
    $epss = @{}; $epssErr = ''
    if ($all) { try { $epss = Get-EpssScores $all } catch { $epssErr = $_.Exception.Message } }
    foreach ($v in @($Vulns)) {
        $cves = @(Get-VulnCves $v)
        $k = if ($kev) { @($cves | ForEach-Object { $kev[$_] } | Where-Object { $_ })[0] } else { $null }
        $e = @($cves | ForEach-Object { if ($epss.ContainsKey($_)) { $epss[$_] } } | Sort-Object -Descending)[0]
        $res[[string]$v.PluginId] = [pscustomobject]@{ Kev = [bool]$k; KevDue = $(if ($k) { [string]$k.dueDate } else { '' }); KevAction = $(if ($k) { [string]$k.requiredAction } else { '' })
            Ransomware = ($k -and [string]$k.knownRansomwareCampaignUse -eq 'Known'); Epss = $(if ($null -ne $e) { [double]$e } else { $null }) }
    }
    [pscustomobject]@{ Risk = $res; Errors = @(@($(if ($kevErr) { "CISA KEV: $kevErr" }), $(if ($epssErr) { "EPSS: $epssErr" })) | Where-Object { $_ }) }
}

# NVD (no key: 5 requests in 30 seconds, so the tool waits between requests that are not in the cache).
$script:NvdLast = [datetime]::MinValue
function Get-NvdCve([string]$Cve) {
    $u = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=$Cve"
    if (-not (Test-FreeCache $u 168)) {
        $wait = 6.5 - ((Get-Date) - $script:NvdLast).TotalSeconds
        if ($wait -gt 0 -and -not $script:NvdNoWait) { Start-Sleep -Milliseconds ([int]($wait * 1000)) }
        $script:NvdLast = Get-Date
    }
    $j = Invoke-FreeGet $u 168
    @($j.vulnerabilities)[0].cve
}
# From an NVD record: the vendor's patch / advisory links, and the first fixed version of an application.
function Read-NvdFix($Cve) {
    $links = @(@($Cve.references) | Where-Object { @($_.tags) -match '^(Patch|Vendor Advisory|Mitigation|Release Notes)$' } | ForEach-Object { [string]$_.url } | Select-Object -Unique)
    $fixed = $null
    foreach ($cfg in @($Cve.configurations)) {
        foreach ($n in @($cfg.nodes)) {
            foreach ($m in @($n.cpeMatch | Where-Object { $_.vulnerable -and $_.versionEndExcluding })) {
                $p = ([string]$m.criteria).Split(':')
                if ($p.Count -lt 5 -or $p[2] -ne 'a') { continue }   # applications only (Windows is Microsoft's job)
                $c = [pscustomobject]@{ Vendor = $p[3]; Product = (($p[4] -replace '_', ' ').Trim()); Version = [string]$m.versionEndExcluding }
                if (-not $fixed -or (Compare-AppVersion $c.Version $fixed.Version) -gt 0) { $fixed = $c }
            }
        }
    }
    [pscustomobject]@{ Id = [string]$Cve.id; Links = $links; Fixed = $fixed }
}
# The Tenable plugin page (public): solution and see-also, for reports exported without those columns.
function Get-TenablePluginInfo([string]$PluginId) {
    if ($PluginId -notmatch '^\d+$') { return $null }
    $html = Invoke-FreeGet "https://www.tenable.com/plugins/nessus/$PluginId" 168 -Raw
    $get = { param($name) $m = [regex]::Match($html, '"' + $name + '"\s*:\s*("(?:[^"\\]|\\.)*")'); if ($m.Success) { try { [string]($m.Groups[1].Value | ConvertFrom-Json) } catch { '' } } else { '' } }
    $sol = & $get 'solution'
    $see = @()
    $m = [regex]::Match($html, '"see_also"\s*:\s*\[([^\]]*)\]')
    if ($m.Success) { $see = @([regex]::Matches($m.Groups[1].Value, 'https?://[^"\\]+') | ForEach-Object { $_.Value } | Select-Object -Unique) }
    if (-not $sol -and -not $see) { return $null }
    [pscustomobject]@{ Solution = $sol; SeeAlso = $see }
}
# A web search without a key: DuckDuckGo's HTML page, or your SearXNG server (JSON). Returns Title + Url.
function Search-FreeWeb([string]$Query, $Settings) {
    $q = [Uri]::EscapeDataString($Query)
    if ($Settings.WebEngine -eq 'SearXNG') {
        if (-not $Settings.SearxUrl) { throw 'no SearXNG address in AI settings' }
        $j = Invoke-FreeGet "$($Settings.SearxUrl.TrimEnd('/'))/search?q=$q&format=json" 72
        return @(@($j.results) | Select-Object -First 8 | ForEach-Object { [pscustomobject]@{ Title = [string]$_.title; Url = [string]$_.url } })
    }
    $html = Invoke-FreeGet "https://html.duckduckgo.com/html/?q=$q" 72 -Raw
    $out = New-Object System.Collections.ArrayList
    foreach ($m in [regex]::Matches($html, '<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>')) {
        $href = [Net.WebUtility]::HtmlDecode($m.Groups[1].Value)
        $u = [regex]::Match($href, '[?&]uddg=([^&]+)')
        $url = if ($u.Success) { [Uri]::UnescapeDataString($u.Groups[1].Value) } else { $href }
        if ($url -notmatch '^https?://' -or $url -match 'duckduckgo\.com/y\.js') { continue }
        $title = [Net.WebUtility]::HtmlDecode(($m.Groups[2].Value -replace '<[^>]+>', '')).Trim()
        [void]$out.Add([pscustomobject]@{ Title = $title; Url = $url })
        if ($out.Count -ge 8) { break }
    }
    if (-not $out.Count -and $html -match '(?i)anomaly|captcha|unusual traffic') { throw 'DuckDuckGo asked for a check (too many searches); try again later, or use your own SearXNG' }
    @($out)
}
# The kind of source, for the status bar: search engine, Microsoft, NVD, CISA, free AI or your AI API.
function Get-CveSourceType([string]$Source) {
    switch -regex ($Source) {
        '^Web' { 'Search engine'; break } '^Microsoft' { 'Microsoft'; break } '^NVD' { 'NVD (US vulnerability database)'; break }
        '^CISA' { 'CISA (exploited list)'; break } '^CVE\.org' { 'Official CVE record'; break } '^Vendor' { 'Vendor release notes'; break } '^OSV' { 'OSV (open source database)'; break } '^2\.' { 'Free AI'; break } '^3\.' { 'Your AI API'; break } '^AI' { 'AI'; break } default { 'Source' }
    }
}
# A CVE on every free web search engine (no key): DuckDuckGo, Bing, Mojeek, and your SearXNG when set in AI settings.
# Returns the result links (vendor advisories first), the KB numbers and fixed versions the results mention, and one
# line per engine (the search trail). One engine that is down or blocked does not stop the others.
$script:CveWebEngines = [ordered]@{
    DuckDuckGo = 'https://html.duckduckgo.com/html/?q={0}'
    Bing       = 'https://www.bing.com/search?q={0}&setlang=en'
    Mojeek     = 'https://www.mojeek.com/search?q={0}'
}
function Search-CveWeb([string]$Cve, $Settings = $null, [scriptblock]$Step = $null) {
    $res = [pscustomobject]@{ Links = New-Object System.Collections.ArrayList; Kbs = @(); Versions = @(); Trail = New-Object System.Collections.ArrayList; Text = ''; Product = $null }
    $about = New-Object System.Text.StringBuilder
    $q = [Uri]::EscapeDataString("$Cve fix patch")
    $kbs = New-Object System.Collections.Generic.List[string]; $vers = New-Object System.Collections.Generic.List[string]
    $engines = [ordered]@{}; foreach ($k in $script:CveWebEngines.Keys) { $engines[$k] = $script:CveWebEngines[$k] }
    if ($Settings -and $Settings.SearxUrl) { $engines['SearXNG'] = "$(([string]$Settings.SearxUrl).TrimEnd('/'))/search?q={0}&format=html" }
    foreach ($name in $engines.Keys) {
        if ($Step) { & $Step $null "Web: $name" 'searching' }
        try {
            $html = Invoke-FreeGet ($engines[$name] -f $q) 72 -Raw
            $engineHost = ([Uri]($engines[$name] -f 'x')).Host -replace '^(www|html)\.', ''
            $n = 0
            foreach ($m in [regex]::Matches($html, '<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>', 'Singleline')) {
                $href = [Net.WebUtility]::HtmlDecode($m.Groups[1].Value)
                $u = [regex]::Match($href, '[?&](uddg|u)=([^&]+)'); if ($u.Success -and $href -notmatch '^https?://') { $href = [Uri]::UnescapeDataString($u.Groups[2].Value) }
                if ($href -notmatch '^https?://' -or $href -match [regex]::Escape($engineHost) -or $href -match '(?i)bing\.com|microsofttranslator|duckduckgo|mojeek|go\.microsoft\.com/fwlink|javascript:') { continue }
                $text = ([Net.WebUtility]::HtmlDecode(($m.Groups[2].Value -replace '<[^>]+>', ''))).Trim()
                if ($text.Length -lt 8) { continue }
                if (-not $res.Links.Contains($href)) { [void]$res.Links.Add($href); $n++ }
                if ($n -ge 10) { break }
            }
            $plain = [Net.WebUtility]::HtmlDecode(($html -replace '<script.*?</script>', ' ' -replace '<[^>]+>', ' '))
            # KB numbers on a results page are NOT used: pages about other CVEs mention random KBs. Only Microsoft (MSRC) gives KBs.
            # Only the sentences that name this exact CVE (result titles and snippets) tell which product it is: engines also
            # return pages about other CVEs (an Oracle or Android bulletin), and those must not decide the product.
            foreach ($sn in [regex]::Matches($plain, "[^.\r\n]{0,240}$([regex]::Escape($Cve))[^.\r\n]{0,240}", 'IgnoreCase')) { [void]$about.Append(" $($sn.Value)") }
            foreach ($v in [regex]::Matches($plain, '(?i)(?:fixed in|upgrade to|update to|patched in)\s+(?:version\s+)?v?(\d+(?:\.\d+){1,3})')) { if (-not $vers.Contains($v.Groups[1].Value)) { $vers.Add($v.Groups[1].Value) } }
            if (-not $n -and $html -match '(?i)captcha|unusual traffic|anomaly') { throw 'asked for a check (too many searches); try again later' }
            [void]$res.Trail.Add([pscustomobject]@{ Ok = [bool]$n; Source = "Web: $name"; Detail = "$n result(s)" })
        } catch { [void]$res.Trail.Add([pscustomobject]@{ Ok = $false; Source = "Web: $name"; Detail = $_.Exception.Message }) }
    }
    # Vendor advisories first (they say what fixes it), then the rest.
    $res.Links = New-Object System.Collections.ArrayList (, @($res.Links | Sort-Object { if ($_ -match '(?i)msrc\.microsoft|support\.microsoft|nvd\.nist|cisa\.gov|security|advisor|release|bulletin|cve\.org') { 0 } else { 1 } }))
    $res.Kbs = @(); $res.Versions = @($vers | Select-Object -First 5)
    $res.Text = $about.ToString(); $res.Product = Find-CveProductHint $res.Text
    $res
}
# Third-party products the tool knows: how to spot them in search results and vendor records (domains and names),
# the tool's own download for them (Std = Third-party apps, official vendor site) and the vendor's page.
$script:CveProducts = @(
    @{ Vendor = 'Google'; Product = 'Google Chrome'; Std = 'Chrome'; Strong = 'chromereleases\.googleblog\.com|issues\.chromium\.org|bugs\.chromium\.org|crbug\.com'; Rx = '\bGoogle Chrome\b|\bChrome\b|\bChromium\b'; Site = 'https://www.google.com/chrome/'; Browser = $true }
    @{ Vendor = 'Mozilla'; Product = 'Mozilla Firefox'; Std = 'Firefox'; Strong = 'mozilla\.org/[a-z-]*/?security/advisories|bugzilla\.mozilla\.org'; Rx = '\bFirefox\b|\bThunderbird\b'; Site = 'https://www.mozilla.org/firefox/'; Browser = $true }
    @{ Vendor = 'Microsoft'; Product = 'Microsoft Edge'; Std = 'Edge'; Strong = 'learn\.microsoft\.com/[a-z-]*/?deployedge/microsoft-edge-relnotes-security'; Rx = '\bMicrosoft Edge\b'; Site = 'https://www.microsoft.com/edge/business'; Browser = $true }
    @{ Vendor = 'Igor Pavlov'; Product = '7-Zip'; Std = '7Zip'; Strong = '7-zip\.org'; Rx = '\b7-?Zip\b'; Site = 'https://www.7-zip.org/' }
    @{ Vendor = 'RARLAB'; Product = 'WinRAR'; Std = 'WinRAR'; Strong = 'rarlab\.com|win-rar\.com'; Rx = '\bWinRAR\b'; Site = 'https://www.win-rar.com/' }
    @{ Vendor = 'WinSCP'; Product = 'WinSCP'; Std = 'WinSCP'; Strong = 'winscp\.net'; Rx = '\bWinSCP\b'; Site = 'https://winscp.net/' }
    @{ Vendor = 'Notepad++'; Product = 'Notepad++'; Std = 'NotepadPP'; Strong = 'notepad-plus-plus\.org'; Rx = 'Notepad\+\+'; Site = 'https://notepad-plus-plus.org/' }
    @{ Vendor = 'Adobe'; Product = 'Adobe Acrobat Reader'; Std = 'AcroReader'; Strong = 'helpx\.adobe\.com/security/products/acrobat'; Rx = '\bAcrobat\b|\bAdobe Reader\b'; Site = 'https://get.adobe.com/reader/enterprise/' }
    @{ Vendor = 'Oracle'; Product = 'Oracle Java SE'; Std = 'JavaJRE'; Strong = 'oracle\.com/security-alerts/cpu'; Rx = '\bJava SE\b|\bOracle Java\b|\bJRE\b'; Site = 'https://www.oracle.com/java/' }
    @{ Vendor = 'VMware'; Product = 'VMware Tools'; Std = 'VMwareTools'; Strong = 'support\.broadcom\.com.*VMware Tools'; Rx = '\bVMware Tools\b'; Site = 'https://www.vmware.com/' }
    @{ Vendor = 'VideoLAN'; Product = 'VLC media player'; Std = ''; Strong = 'videolan\.org/security'; Rx = '\bVLC\b'; Site = 'https://www.videolan.org/' }
    @{ Vendor = 'Zoom'; Product = 'Zoom Workplace'; Std = ''; Strong = 'zoom\.(us|com)/trust/security-bulletin'; Rx = '\bZoom (Workplace|Client|Meetings|Rooms)\b'; Site = 'https://zoom.us/download' }
    @{ Vendor = 'Simon Tatham'; Product = 'PuTTY'; Std = ''; Strong = 'chiark\.greenend\.org\.uk/~sgtatham'; Rx = '\bPuTTY\b'; Site = 'https://www.chiark.greenend.org.uk/~sgtatham/putty/' }
    @{ Vendor = 'Wireshark'; Product = 'Wireshark'; Std = ''; Strong = 'wireshark\.org/security'; Rx = '\bWireshark\b'; Site = 'https://www.wireshark.org/' }
)
# Which known product a text is about (search results, a CVE record, an advisory). A vendor domain counts 3, a name 1;
# at least 2 points are needed, so one stray word ("works in Chrome") is not enough.
function Find-CveProductHint([string]$Text) {
    if (-not $Text) { return $null }
    $best = $null; $bestScore = 0
    foreach ($p in $script:CveProducts) {
        $sc = 3 * [regex]::Matches($Text, $p.Strong, 'IgnoreCase').Count + [regex]::Matches($Text, $p.Rx, 'IgnoreCase').Count
        if ($sc -gt $bestScore) { $best = $p; $bestScore = $sc }
    }
    if ($bestScore -ge 2) { [pscustomobject]@{ Vendor = $best.Vendor; Product = $best.Product; Std = $best.Std; Site = $best.Site; Browser = [bool]$best.Browser; Score = $bestScore } } else { $null }
}
# The official CVE record (CVE.org / MITRE, filled by the vendor itself): description, vendor, product, the versions
# that are affected (and so the first fixed one), the kind of weakness (CWE), CVSS and the vendor's links.
function Get-CveOrgRecord([string]$Cve) {
    $j = Invoke-FreeGet "https://cveawg.mitre.org/api/cve/$Cve" 24
    $cna = $j.containers.cna
    if (-not $cna) { return $null }
    $o = [pscustomobject]@{ Vendor = ''; Product = ''; Description = ''; Title = [string]$cna.title; Fixed = ''; Affected = ''; Score = ''; Severity = ''; Cwe = ''; Links = @() }
    $o.Description = ([string](@(@($cna.descriptions) | Where-Object { "$($_.lang)" -like 'en*' })[0].value) -replace '\s+', ' ').Trim()
    $a = @(@($cna.affected) | Where-Object { $_.product -and $_.product -ne 'n/a' })[0]
    if ($a) { $o.Vendor = [string]$a.vendor; $o.Product = [string]$a.product }
    $aff = New-Object System.Collections.Generic.List[string]
    foreach ($x in @($cna.affected)) {
        foreach ($v in @($x.versions | Where-Object { $_.status -eq 'affected' })) {
            if ("$($v.lessThan)" -match '^\d') { if (-not $o.Fixed -or (Compare-AppVersion ([string]$v.lessThan) $o.Fixed) -gt 0) { $o.Fixed = [string]$v.lessThan }; $aff.Add("versions before $($v.lessThan)") }
            elseif ("$($v.lessThanOrEqual)" -match '^\d') { $aff.Add("versions up to $($v.lessThanOrEqual)") }
            elseif ("$($v.version)" -match '^\d') { $aff.Add("version $($v.version)") }
        }
    }
    $o.Affected = (@($aff | Select-Object -Unique | Select-Object -First 4) -join ', ')
    foreach ($m in @(@($cna.metrics) + @(@($j.containers.adp) | ForEach-Object { $_.metrics }))) {
        foreach ($k in 'cvssV4_0', 'cvssV3_1', 'cvssV3_0') { if ($m.$k -and $m.$k.baseScore -and -not $o.Score) { $o.Score = '{0:0.0}' -f [double]$m.$k.baseScore; $o.Severity = (Get-Culture).TextInfo.ToTitleCase(([string]$m.$k.baseSeverity).ToLower()) } }
    }
    $o.Cwe = [string](@(@($cna.problemTypes) | ForEach-Object { $_.descriptions } | Where-Object { $_.description } | ForEach-Object { $_.description })[0])
    $o.Links = @(@($cna.references) | ForEach-Object { [string]$_.url } | Where-Object { $_ } | Select-Object -Unique | Select-Object -First 8)
    $o
}
# Google Chrome: the Chrome Releases blog lists every fixed CVE with its severity and the Stable version that fixes it,
# usually days before NVD. Read through the blog's public feed (JSON), so no web page has to be scraped.
function Get-ChromeReleaseFix([string]$Cve) {
    $j = Invoke-FreeGet "https://chromereleases.googleblog.com/feeds/posts/default?alt=json&max-results=6&q=$Cve" 24
    $entries = @(@($j.feed.entry) | Where-Object { $_ } | Sort-Object { if ([string]$_.title.'$t' -match 'Desktop') { 0 } else { 1 } })
    foreach ($e in $entries) {
        $text = ([Net.WebUtility]::HtmlDecode(([string]$e.content.'$t' -replace '<[^>]+>', ' '))) -replace '\s+', ' '
        $m = [regex]::Match($text, "(?i)(?:\[\s*(\d{5,})\s*\]\s*)?(Critical|High|Medium|Low)\s+$([regex]::Escape($Cve))\s*:\s*(.+?)\.(?:\s+Reported|\s*\[|\s*$)")
        if (-not $m.Success) { continue }
        $v = [regex]::Match($text, '(?i)updated to\s+(\d+\.\d+\.\d+\.\d+)')
        $plat = [regex]::Match($text, '(?i)updated to\s+[\d./]+\s+for\s+([A-Za-z, ]+?)(?:\s+and\s+[\d.]+|\s+which|\.|,\s+which)')
        $url = [string](@(@($e.link) | Where-Object { $_.rel -eq 'alternate' })[0].href)
        return [pscustomobject]@{ Severity = (Get-Culture).TextInfo.ToTitleCase($m.Groups[2].Value.ToLower()); What = $m.Groups[3].Value.Trim()
            Fixed = $(if ($v.Success) { $v.Groups[1].Value } else { '' }); Platforms = $(if ($plat.Success) { $plat.Groups[1].Value.Trim() } else { '' })
            Post = [string]$e.title.'$t'; Date = ([string]$e.published.'$t' -replace 'T.*$', ''); Url = $url
            Bug = $(if ($m.Groups[1].Success) { "https://issues.chromium.org/issues/$($m.Groups[1].Value)" } else { '' }) }
    }
    $null
}
# OSV.dev (open source vulnerabilities, Google): a short description and the packages, when CVE.org and NVD have nothing yet.
function Get-OsvCve([string]$Cve) {
    try { $j = Invoke-FreeGet "https://api.osv.dev/v1/vulns/$Cve" 24 } catch { if ($_.Exception.Message -match 'not found') { return $null }; throw }
    if (-not $j.id) { return $null }
    [pscustomobject]@{ Summary = ([string]$(if ($j.summary) { $j.summary } else { $j.details }) -replace '\s+', ' ').Trim()
        Packages = @(@($j.affected) | ForEach-Object { "$($_.package.ecosystem) $($_.package.name)".Trim() } | Where-Object { $_ } | Select-Object -Unique | Select-Object -First 5)
        Links = @(@($j.references) | ForEach-Object { [string]$_.url } | Select-Object -First 5) }
}
# What a weakness lets an attacker do, in plain words (from the vulnerability's title).
function Get-CveImpactText([string]$What, [bool]$Browser) {
    $via = if ($Browser) { 'a crafted web page the user opens' } else { 'a crafted file or network request' }
    switch -regex ($What) {
        '(?i)use after free|heap|buffer overflow|out of bounds|type confusion|memory corruption|integer overflow|race' { "Memory corruption: $via can crash the program or run the attacker's code on the device (the usual first step of a takeover)."; break }
        '(?i)uninitiali[sz]ed|information disclosure|leak' { "Information disclosure: $via can read memory or data it should not see (for example to defeat other protections)."; break }
        '(?i)authori[sz]ation|policy|bypass|inappropriate implementation|insufficient validation|site ?isolation|sandbox|spoof|origin' { "Security boundary bypass: $via can get around a protection (site isolation, permissions, sandbox or same-origin rules) or show misleading content."; break }
        '(?i)remote code execution|code execution' { "Remote code execution: $via can run the attacker's code on the device."; break }
        '(?i)elevation of privilege|privilege escalation' { 'Elevation of privilege: a user or program on the device can get administrator / SYSTEM rights.'; break }
        '(?i)denial of service|crash' { 'Denial of service: the program or service can be made to crash or hang.'; break }
        default { '' }
    }
}
# The explanation shown on the CVE page: what it is, what it affects, how to fix it, step by step.
function Get-CveExplanation($o) {
    $t = New-Object System.Text.StringBuilder
    $line = { param($x) [void]$t.AppendLine($x) }
    & $line 'WHAT IT IS'
    & $line $(if ($o.Title) { [string]$o.Title } else { 'No description published yet.' })
    if ($o.Weakness) { & $line "Type of weakness: $($o.Weakness)" }
    & $line ("Severity: $(if ($o.Severity) { $o.Severity } else { 'not rated yet' })$(if ($o.Score) { " (CVSS $($o.Score))" })$(if ($o.Exploited) { ' - EXPLOITED in the wild, fix it first' })$(if ($o.KevDue) { "; CISA asks for the fix by $($o.KevDue)" })")
    $impact = Get-CveImpactText "$($o.Title) $($o.Weakness)" ([bool]$o.Browser)
    if ($impact) { & $line $impact }
    & $line ''
    & $line 'WHAT IT AFFECTS'
    & $line "Product: $(if ($o.Product) { $o.Product } else { 'not identified' })$(if ($o.Vendor -and $o.Product -notmatch [regex]::Escape([string]$o.Vendor)) { " ($($o.Vendor))" })"
    if ($o.Kbs) { & $line "Microsoft products: $((@($o.KbProducts.Values | ForEach-Object { $_ } | Select-Object -Unique | Select-Object -First 6)) -join '; ')" }
    elseif ($o.Affected) { & $line "Vulnerable: $($o.Affected)$(if ($o.Platforms) { " on $($o.Platforms)" })" }
    elseif ($o.FixedVersion) { & $line "Vulnerable: every version before $($o.FixedVersion)$(if ($o.Platforms) { " on $($o.Platforms)" })" }
    if ($o.AlsoEdge) { & $line 'Microsoft Edge is built on Chromium, so it is affected too: update Edge as well.' }
    & $line ''
    & $line 'HOW TO FIX IT'
    $n = 0; $step = { param($x) $script:CveStepN++; & $line "$($script:CveStepN). $x" }
    $script:CveStepN = 0
    if ($o.Kbs) {
        & $step "Install the Microsoft update(s): $((@($o.Kbs) | Select-Object -First 6) -join ', ')$(if (@($o.Kbs).Count -gt 6) { ' ...' }) (the one for each Windows / Office version you run)."
        & $step 'In this tool: Show Microsoft downloads, tick them, Download, then Send to SCCM and deploy to your collection.'
        & $step 'Restart the devices when the update asks for it, then check the result (Deployment status or a Tenable rescan).'
    } elseif ($o.Product -and ($o.FixedVersion -or $o.AppStd)) {
        $p = $o.Product
        & $step "Update $p to version $(if ($o.FixedVersion) { "$($o.FixedVersion) or later" } else { 'the latest' }) on every device (the latest version from the official site contains the fix)."
        & $step "In this tool: select this CVE and click 'Download latest version' (official vendor site$(if ($o.Site) { ": $($o.Site)" })), then 'Create package in SCCM'."
        & $step 'Deploy the new package to your collection (Publish to SCCM, option 2 or 3); tick Supersede so the old version is replaced.'
        if ($o.Browser) { & $step "Users must close and reopen $($p): a browser runs the old version until it restarts." }
        & $step "Check: Version scan (SCCM tools) shows devices still below $(if ($o.FixedVersion) { $o.FixedVersion } else { 'the new version' }); a Tenable rescan closes the finding."
    } elseif ($o.KevAction) {
        & $step "CISA: $($o.KevAction)"
        & $step 'Open the advisory for the exact update and versions.'
    } elseif ($o.AiFix) {
        & $step "AI suggestion (check it against the vendor first): $($o.AiFix)"
    } else {
        & $step 'No vendor fix was found yet. Open the advisory below; when the vendor publishes a fixed version, look the CVE up again.'
    }
    $links = @(@($o.Links) | Where-Object { $_ } | Select-Object -First 4)
    if ($links) { & $line ''; & $line 'SOURCES'; foreach ($u in $links) { & $line $u } }
    $t.ToString().TrimEnd()
}
# Step 1: everything the free sources know about one vulnerability. $Step logs each source (the search trail).
function Get-VulnIntel($Vuln, $Settings, [scriptblock]$Step) {
    $cves = @(Get-VulnCves $Vuln | Select-Object -First 10)
    $in = [pscustomobject]@{ Cves = $cves; Msrc = $null; Kev = $null; Fixed = $null; Links = New-Object System.Collections.ArrayList; Solution = ''; Web = @() }
    $addLink = { param($u) if ($u -and -not $in.Links.Contains([string]$u)) { [void]$in.Links.Add([string]$u) } }
    # Microsoft: which KBs fix these CVEs
    if ($cves) {
        try { $in.Msrc = Find-MsrcFix $Vuln; & $Step $true '1. Microsoft (MSRC)' "$(@($in.Msrc.Kbs).Count) update(s): $(@($in.Msrc.Kbs | Select-Object -First 4 | ForEach-Object { "KB$_" }) -join ', ')" }
        catch { & $Step $false '1. Microsoft (MSRC)' $_.Exception.Message }
    } else { & $Step $false '1. Microsoft (MSRC)' 'no CVE in the report' }
    # CISA KEV: exploited in the wild, and what CISA requires
    if ($cves) {
        try {
            $kev = Get-KevIndex
            $in.Kev = @($cves | ForEach-Object { $kev[$_] } | Where-Object { $_ })[0]
            if ($in.Kev) { & $Step $true '1. CISA KEV' "EXPLOITED in the wild ($($in.Kev.cveID)); fix by $($in.Kev.dueDate): $($in.Kev.requiredAction)" }
            else { & $Step $false '1. CISA KEV' 'not in the list of exploited vulnerabilities' }
        } catch { & $Step $false '1. CISA KEV' $_.Exception.Message }
    }
    # NVD: vendor patch links and the fixed version
    if ($cves) {
        $found = 0
        foreach ($c in @($cves | Select-Object -First 5)) {
            try {
                $rec = Get-NvdCve $c
                if (-not $rec) { continue }
                $f = Read-NvdFix $rec; $found++
                foreach ($u in @($f.Links | Select-Object -First 4)) { & $addLink $u }
                if ($f.Fixed -and (-not $in.Fixed -or (Compare-AppVersion $f.Fixed.Version $in.Fixed.Version) -gt 0)) { $in.Fixed = $f.Fixed }
            } catch { & $Step $false '1. NVD' "$($c): $($_.Exception.Message)"; break }
        }
        if ($found) { & $Step $true '1. NVD' "$found CVE record(s), $($in.Links.Count) vendor link(s)$(if ($in.Fixed) { "; fixed in $($in.Fixed.Product) $($in.Fixed.Version)" })" }
    } else { & $Step $false '1. NVD' 'no CVE in the report' }
    # Tenable plugin page: the solution text when the report had none
    try {
        $tp = Get-TenablePluginInfo ([string]$Vuln.PluginId)
        if ($tp) {
            $in.Solution = [string]$tp.Solution
            foreach ($u in @($tp.SeeAlso | Select-Object -First 4)) { & $addLink $u }
            & $Step ([bool]$tp.Solution) '1. Tenable plugin page' $(if ($tp.Solution) { ($tp.Solution -split "`n")[0].Trim() } else { 'no solution text' })
        } else { & $Step $false '1. Tenable plugin page' 'nothing found' }
    } catch { & $Step $false '1. Tenable plugin page' $_.Exception.Message }
    # Web search: the vendor's advisory
    if ($Settings.WebEngine -ne 'Off') {
        $short = ([string]$Vuln.Name -replace '\s*[(].*', '').Trim()
        $q = if ($cves) { $cves[0] + ' ' + $short + ' fix' } else { '"' + $Vuln.Name + '" remediation' }
        try {
            $in.Web = @(Search-FreeWeb $q $Settings)
            foreach ($w in @($in.Web | Select-Object -First 4)) { & $addLink $w.Url }
            & $Step ([bool]$in.Web) "1. Web search ($($Settings.WebEngine))" $(if ($in.Web) { "$($in.Web.Count) result(s), first: $($in.Web[0].Url)" } else { 'no results' })
        } catch { & $Step $false "1. Web search ($($Settings.WebEngine))" $_.Exception.Message }
    }
    $in
}
# The part of the AI prompt with what step 1 found.
function Format-VulnIntelForPrompt($Intel) {
    if (-not $Intel) { return '' }
    $l = @()
    if ($Intel.Kev) { $l += "- CISA KEV: actively exploited. Required action: $($Intel.Kev.requiredAction)" }
    if ($Intel.Fixed) { $l += "- NVD: fixed in $($Intel.Fixed.Product) $($Intel.Fixed.Version) (vendor $($Intel.Fixed.Vendor))" }
    if ($Intel.Solution) { $l += "- Tenable solution (plugin page): $(($Intel.Solution -replace '\s+', ' ').Trim())" }
    foreach ($u in @($Intel.Links | Select-Object -First 8)) { $l += "- Official link: $u" }
    if (-not $l) { return '' }
    "`nA search of free official sources found (use these, prefer the vendor's advisory):`n$($l -join "`n")"
}
# Key of a fix, to group vulnerabilities that share it (one KB set, one app upgrade, one template).
function Get-VulnFixKey($Fix, [string]$Id = '') {
    switch ([string]$Fix.Type) {
        'Windows update' { 'KB:' + ((@($Fix.Kbs) | Sort-Object) -join ',') }
        'App upgrade' { "APP:$($Fix.AppPattern)>=$($Fix.FixedVersion)" }
        default { if ($Fix.Source -eq 'Built-in' -and @($Fix.Sources | Where-Object { $_.Source -like 'Fix template:*' }).Count -or $Fix.Source -eq 'Your fix library') { "TPL:$($Fix.Action)" } else { "ONE:$Id" } }
    }
}
# Answers from earlier lookups (AppData\CustomizedPatchingTool\fix-cache.json): PluginId -> { Saved; Fix }.
function Get-VulnFixCachePath { Join-Path (Split-Path $script:AiSettingsPath) 'fix-cache.json' }
function Get-VulnFixCache([int]$Days = 7) {
    $c = @{}
    $p = Get-VulnFixCachePath
    if ($Days -le 0 -or -not (Test-Path -LiteralPath $p)) { return $c }
    try {
        $j = Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($pr in @($j.PSObject.Properties)) {
            $e = $pr.Value
            try { if (((Get-Date) - [datetime]::Parse([string]$e.Saved, [Globalization.CultureInfo]::InvariantCulture)).TotalDays -le $Days -and $e.Fix) { $c[$pr.Name] = $e } } catch { }
        }
    } catch { }
    $c
}
function Save-VulnFixCache([hashtable]$Fixes) {
    $p = Get-VulnFixCachePath
    $all = [ordered]@{}
    if (Test-Path -LiteralPath $p) { try { $j = Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json; foreach ($pr in @($j.PSObject.Properties)) { $all[$pr.Name] = $pr.Value } } catch { } }
    $now = (Get-Date).ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
    foreach ($k in @($Fixes.Keys)) { $all[[string]$k] = [pscustomobject]@{ Saved = $now; Fix = $Fixes[$k] } }
    New-Item -ItemType Directory -Force -Path (Split-Path $p) | Out-Null
    [pscustomobject]$all | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $p -Encoding UTF8
}
function Clear-VulnLookupCache {
    Remove-Item -LiteralPath (Get-VulnFixCachePath) -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Get-VulnCacheDir) -Recurse -Force -ErrorAction SilentlyContinue
    $script:KevIndex = $null; $script:MsrcDocs = @{}
}
# Is a provider usable for the chain? Returns '' when yes, else the reason.
function Get-AiReadyReason([string]$Provider, $Settings, [string]$Key) {
    if ($Provider -eq 'Ollama') {
        try { [void](Invoke-AiHttp 'Ollama' "$($Settings.OllamaUrl.TrimEnd('/'))/api/tags" @{} $null 'Get' 5); return '' } catch { return "not running on this PC ($($Settings.OllamaUrl))" }
    }
    if (-not $Key) { return "no key saved (free key at $($script:AiProviders[$Provider].Site))" }
    ''
}
# The whole chain for one vulnerability. Returns a fix object like Find-VulnFix, with the search trail in Sources.
# $Keys: provider -> API key (optional: missing ones are read with Get-AiApiKey). $Log: called with each step.
function Find-VulnFixChain($Vuln, $Settings, $Products = @(), $SccmApps = @(), [hashtable]$Keys = @{}, [scriptblock]$Log = $null) {
    $trail = New-Object System.Collections.ArrayList
    $step = { param($ok, $src, $detail) [void]$trail.Add([pscustomobject]@{ Ok = [bool]$ok; Source = [string]$src; Detail = [string]$detail }); if ($Log) { & $Log "$($src): $detail" } }
    $done = {
        param($Fix, [string]$Why)
        $all = New-Object System.Collections.ArrayList
        foreach ($t in $trail) { [void]$all.Add($t) }
        foreach ($s in $Fix.Sources) { if ($s -and -not ($s.Source -like '[0-9]. *')) { [void]$all.Add($s) } }
        $Fix.Sources = @($all)
        if ($Why) { $Fix.Note = (@($Why, [string]$Fix.Note) | Where-Object { $_ }) -join ' ' }
        $Fix
    }
    # 0. offline: a known fix (template, library, KB, app version) needs no search
    $base = Find-VulnFix $Vuln $Products $SccmApps
    if ($base.Type -ne 'Manual') { return $base }
    foreach ($s in $base.Sources) { & $step $s.Ok "0. $($s.Source)" $s.Detail }
    $intel = $null
    # 1. free open sources
    if ($Settings.FreeSources) {
        $intel = Get-VulnIntel $Vuln $Settings $step
        if ($intel.Msrc) { return (& $done $intel.Msrc '') }
        $sol = if ($intel.Fixed) { "Upgrade to $($intel.Fixed.Product) $($intel.Fixed.Version) or later." } elseif ($intel.Solution) { $intel.Solution } else { '' }
        if ($sol) {
            $v2 = $Vuln.PSObject.Copy(); $v2.Solution = "$sol`n$($Vuln.Solution)"
            $f = Find-VulnFix $v2 $Products $SccmApps
            if ($f.Type -ne 'Manual') {
                $f.Source = if ($intel.Fixed) { 'NVD (fixed version)' } else { 'Tenable plugin page' }
                if ($intel.Kev) { $f.Note = "Exploited in the wild (CISA KEV): fix by $($intel.Kev.dueDate)." }
                return (& $done $f '')
            }
        }
    } else { & $step $false '1. Free open sources' 'turned off in AI settings' }
    # 2. free AI, then 3. the API
    $order = @(@($Settings.FreeAi) | Where-Object { $_ }) + @($(if ($Settings.PaidApi) { $Settings.PaidApi }))
    $order = @($order | Select-Object -Unique)
    if (-not @($Settings.FreeAi).Count) { & $step $false '2. Free AI' 'turned off in AI settings' }
    foreach ($p in $order) {
        $isFree = @($Settings.FreeAi) -contains $p
        $label = "$(if ($isFree) { '2' } else { '3' }). $($script:AiProviders[$p].Short)$(if (-not $isFree) { ' (API)' })"
        $key = if ($Keys.ContainsKey($p)) { [string]$Keys[$p] } else { Get-AiApiKey $p }
        $why = Get-AiReadyReason $p $Settings $key
        if ($why) { & $step $false $label $why; continue }
        $s2 = $Settings.PSObject.Copy(); $s2.Provider = $p
        try {
            $f = Invoke-AiVulnFix $Vuln $s2 $key $intel
            & $step $true $label "answered: $(($f.Sources | Select-Object -First 1).Detail)"
            if ($isFree) { $f.Source = "$($script:AiProviders[$p].Short) (free AI)" }
            if ($intel -and $intel.Kev) { $f.Note = "Exploited in the wild (CISA KEV): fix by $($intel.Kev.dueDate). $($f.Note)" }
            return (& $done $f '')
        } catch { & $step $false $label $_.Exception.Message }
    }
    if (-not $Settings.PaidApi) { & $step $false '3. API' 'turned off in AI settings' }
    $base.Action = 'No source found a fix. Use Copy prompt for an AI chat in your browser, or write the fix yourself.'
    if ($intel -and $intel.Links.Count) { $base.Note = "Read the vendor links above. $(if ($intel.Kev) { "Exploited in the wild (CISA KEV): fix by $($intel.Kev.dueDate)." })" }
    & $done $base ''
}
# Short name of where a fix came from (the "Fix from" column and filter).
function Get-VulnFixSourceName($Fix) {
    if (-not $Fix -or $Fix.Type -eq 'Manual') { return 'None yet' }
    $s = [string]$Fix.Source
    if ($s -and $s -ne 'Built-in') { return $s }
    switch ([string]$Fix.Type) { 'Windows update' { 'Report (KB)' } 'App upgrade' { 'Report (version)' } default { 'Built-in template' } }
}

# ================================================================ vulnerability management (scan history, SLA, exceptions, ...)
# Everything below stays on this PC (tool folder). Host names and IP addresses are never sent to the internet:
# only to your own SCCM, your own SMTP server, your own Tenable and your own ManageEngine ServiceDesk Plus.
$script:VulnScansDir = Join-Path $script:CptData 'scans'
$script:VulnExceptionsPath = Join-Path $script:CptData 'vuln-exceptions.json'
$script:VulnSettingsPath = Join-Path $script:CptData 'vuln-settings.json'
function Get-InvariantDate([string]$Text) { try { [datetime]::Parse($Text, [Globalization.CultureInfo]::InvariantCulture) } catch { $null } }
function ConvertTo-InvariantDate([datetime]$Date, [string]$Format = 'yyyy-MM-dd HH:mm') { $Date.ToString($Format, [Globalization.CultureInfo]::InvariantCulture) }

# ---------------------------------------------------------------- settings (SLA, owners, ManageEngine, Tenable API)
function Get-VulnSettings {
    $s = [pscustomobject]@{
        Sla = [pscustomobject]@{ Critical = 15; High = 30; Medium = 90; Low = 180 }; AlertBeforeDays = 7; SlaAlerts = $false
        Owners = @()   # @{ Team; Email; Match = 'SRV-SQL*;10.1.2.*' }
        Ticket = [pscustomobject]@{ Url = ''; Cloud = $false; Requester = ''; Group = ''; Category = ''; Technician = ''; ClientId = ''; Dc = 'com' }
        Tenable = [pscustomobject]@{ Kind = 'io'; Url = 'https://cloud.tenable.com'; Severities = @('critical', 'high', 'medium', 'low'); ScanId = '' }
    }
    if (Test-Path -LiteralPath $script:VulnSettingsPath) {
        try {
            $j = Get-Content -LiteralPath $script:VulnSettingsPath -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($k in 'Critical', 'High', 'Medium', 'Low') { if ($j.Sla.$k -ge 1) { $s.Sla.$k = [int]$j.Sla.$k } }
            if ($j.PSObject.Properties['AlertBeforeDays']) { $s.AlertBeforeDays = [int]$j.AlertBeforeDays }
            if ($j.PSObject.Properties['SlaAlerts']) { $s.SlaAlerts = [bool]$j.SlaAlerts }
            if ($j.PSObject.Properties['Owners']) { $s.Owners = @(@($j.Owners) | Where-Object { $_.Team }) }
            foreach ($k in @($s.Ticket.PSObject.Properties.Name)) { if ($j.Ticket -and $j.Ticket.PSObject.Properties[$k]) { $s.Ticket.$k = $j.Ticket.$k } }
            foreach ($k in @($s.Tenable.PSObject.Properties.Name)) { if ($j.Tenable -and $j.Tenable.PSObject.Properties[$k]) { $s.Tenable.$k = $j.Tenable.$k } }
        } catch { }
    }
    $s
}
function Save-VulnSettings($Settings) { $Settings | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $script:VulnSettingsPath -Encoding UTF8 }
# Secrets (Tenable keys, ManageEngine key / OAuth client secret) per Windows user, encrypted with DPAPI.
function Get-VulnSecretPath([string]$Name) { Join-Path (Split-Path $script:ClaudeKeyPath) "$Name.key" }
function Save-VulnSecret([string]$Name, [string]$Value) {
    $p = Get-VulnSecretPath $Name
    New-Item -ItemType Directory -Force -Path (Split-Path $p) | Out-Null
    ConvertTo-SecureString $Value -AsPlainText -Force | ConvertFrom-SecureString | Set-Content -LiteralPath $p -Encoding ASCII
}
function Get-VulnSecret([string]$Name) {
    $p = Get-VulnSecretPath $Name
    if (-not (Test-Path -LiteralPath $p)) { return '' }
    try { $s = (Get-Content -LiteralPath $p -Raw).Trim() | ConvertTo-SecureString; [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)) } catch { '' }
}
function Remove-VulnSecret([string]$Name) { Remove-Item -LiteralPath (Get-VulnSecretPath $Name) -Force -ErrorAction SilentlyContinue }

# ---------------------------------------------------------------- 1. scan history and rescan comparison
# Each imported report is one scan: scans\<id>.csv (PluginId, Host, Name, Severity) + scans\index.json.
# Host = IP address (or server name); '*' when the report has no hosts (then the comparison is per vulnerability).
function Get-VulnScanIndex {
    $p = Join-Path $script:VulnScansDir 'index.json'
    if (-not (Test-Path -LiteralPath $p)) { return @() }
    try { @(Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json | ForEach-Object { $_ } | Sort-Object { Get-InvariantDate $_.Date }) } catch { @() }
}
function Get-VulnScanRows([string]$Id) {
    $p = Join-Path $script:VulnScansDir "$Id.csv"
    if (-not (Test-Path -LiteralPath $p)) { return @() }
    @(Import-Csv -LiteralPath $p -Encoding UTF8)
}
# Records a scan from a Tenable file (.csv / .nessus / .xlsx). The same file twice is recorded once.
function Add-VulnScan([string]$Path, [string]$Label = '', $Date = $null) {
    New-Item -ItemType Directory -Force -Path $script:VulnScansDir | Out-Null
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA1).Hash
    $idx = @(Get-VulnScanIndex)
    $same = @($idx | Where-Object { $_.Hash -eq $hash })[0]
    if ($same) { return $same }
    $rep = $null; try { $rep = Import-TenableReport $Path } catch { }
    $sev = @{}; $names = @{}
    if ($rep) { foreach ($v in @($rep.Vulnerabilities)) { $sev[[string]$v.PluginId] = $v.Severity; $names[[string]$v.PluginId] = $v.Name } }
    $hosts = @(); try { $hosts = @(Import-VulnHostList $Path) } catch { }
    $rows = New-Object System.Collections.ArrayList
    $seen = New-Object System.Collections.Generic.HashSet[string]
    foreach ($h in $hosts) {
        $id = [string]$h.PluginId; if (-not $id) { continue }
        $hk = if ($h.IP) { [string]$h.IP } else { Get-ShortHostName ([string]$h.Name) }
        if (-not $seen.Add("$id|$hk")) { continue }
        [void]$rows.Add([pscustomobject]@{ PluginId = $id; Host = $hk; HostName = [string]$h.Name; Name = $(if ($names[$id]) { $names[$id] } else { [string]$h.Vulnerability }); Severity = [string]$sev[$id] })
    }
    $hostLevel = $rows.Count -gt 0
    if (-not $hostLevel -and $rep) { foreach ($v in @($rep.Vulnerabilities)) { [void]$rows.Add([pscustomobject]@{ PluginId = [string]$v.PluginId; Host = '*'; HostName = ''; Name = $v.Name; Severity = $v.Severity }) } }
    if (-not $rows.Count) { throw 'No vulnerabilities found in this file.' }
    $when = if ($Date) { [datetime]$Date } else { Get-Date }
    $id = $when.ToString('yyyyMMdd-HHmmss', [Globalization.CultureInfo]::InvariantCulture)
    while (Test-Path -LiteralPath (Join-Path $script:VulnScansDir "$id.csv")) { $id += 'b' }
    $rows | Export-Csv -LiteralPath (Join-Path $script:VulnScansDir "$id.csv") -NoTypeInformation -Encoding UTF8
    $entry = [pscustomobject]@{ Id = $id; Date = (ConvertTo-InvariantDate $when); File = [IO.Path]::GetFileName($Path); Label = $Label; Hash = $hash; HostLevel = $hostLevel
        Findings = $rows.Count; Vulns = @($rows | ForEach-Object PluginId | Select-Object -Unique).Count; Hosts = $(if ($hostLevel) { @($rows | ForEach-Object Host | Select-Object -Unique).Count } else { 0 }) }
    $idx = @($idx) + @($entry)
    # keep the newest 60 scans
    $drop = @($idx | Sort-Object { Get-InvariantDate $_.Date } | Select-Object -SkipLast 60)
    foreach ($d in $drop) { Remove-Item -LiteralPath (Join-Path $script:VulnScansDir "$($d.Id).csv") -Force -ErrorAction SilentlyContinue }
    $idx = @($idx | Where-Object { @($drop.Id) -notcontains $_.Id })
    Update-VulnFirstSeen $rows $when
    ConvertTo-Json -InputObject @($idx) -Depth 4 | Set-Content -LiteralPath (Join-Path $script:VulnScansDir 'index.json') -Encoding UTF8
    $entry
}
# First time each vulnerability (PluginId|*) and each finding (PluginId|Host) was seen: scans\firstseen.csv.
function Get-VulnFirstSeen {
    $p = Join-Path $script:VulnScansDir 'firstseen.csv'
    $t = @{}
    if (Test-Path -LiteralPath $p) { foreach ($r in @(Import-Csv -LiteralPath $p)) { $t[[string]$r.Key] = Get-InvariantDate $r.FirstSeen } }
    $t
}
function Update-VulnFirstSeen($Rows, [datetime]$When) {
    $t = Get-VulnFirstSeen; $changed = $false
    foreach ($r in @($Rows)) {
        foreach ($k in @("$($r.PluginId)|*", "$($r.PluginId)|$($r.Host)")) { if (-not $t.ContainsKey($k) -or $t[$k] -gt $When) { $t[$k] = $When; $changed = $true } }
    }
    if ($changed) {
        New-Item -ItemType Directory -Force -Path $script:VulnScansDir | Out-Null
        @($t.Keys | ForEach-Object { [pscustomobject]@{ Key = $_; FirstSeen = (ConvertTo-InvariantDate $t[$_]) } }) | Export-Csv -LiteralPath (Join-Path $script:VulnScansDir 'firstseen.csv') -NoTypeInformation -Encoding UTF8
    }
}
# Old scan -> new scan: Fixed, Still open, New, Reopened (fixed once, back now). Per server when both scans have hosts.
function Compare-VulnScans([string]$OldId, [string]$NewId) {
    $idx = @(Get-VulnScanIndex)
    $o = @($idx | Where-Object Id -eq $OldId)[0]; $n = @($idx | Where-Object Id -eq $NewId)[0]
    if (-not $o -or -not $n) { throw 'Scan not found.' }
    $perHost = [bool]$o.HostLevel -and [bool]$n.HostLevel
    $key = if ($perHost) { { param($x) "$($x.PluginId)|$($x.Host)" } } else { { param($x) "$($x.PluginId)|*" } }
    $old = @{}; foreach ($r in @(Get-VulnScanRows $OldId)) { $old[(& $key $r)] = $r }
    $new = @{}; foreach ($r in @(Get-VulnScanRows $NewId)) { $new[(& $key $r)] = $r }
    $before = New-Object System.Collections.Generic.HashSet[string]
    foreach ($e in @($idx | Where-Object { (Get-InvariantDate $_.Date) -lt (Get-InvariantDate $o.Date) })) { foreach ($r in @(Get-VulnScanRows $e.Id)) { [void]$before.Add((& $key $r)) } }
    $first = Get-VulnFirstSeen
    $nd = Get-InvariantDate $n.Date
    $out = foreach ($k in @(@($old.Keys) + @($new.Keys) | Select-Object -Unique)) {
        $r = if ($new.ContainsKey($k)) { $new[$k] } else { $old[$k] }
        $st = if ($old.ContainsKey($k) -and $new.ContainsKey($k)) { 'Still open' } elseif ($old.ContainsKey($k)) { 'Fixed' } elseif ($before.Contains($k)) { 'Reopened' } else { 'New' }
        $fs = $first[$k]
        [pscustomobject]@{ PluginId = $r.PluginId; Vulnerability = $r.Name; Severity = $r.Severity; Host = $(if ($perHost) { $r.Host } else { '' }); HostName = $(if ($perHost) { $r.HostName } else { '' }); Status = $st
            FirstSeen = $(if ($fs) { ConvertTo-InvariantDate $fs 'yyyy-MM-dd' } else { '' }); DaysOpen = $(if ($fs -and $st -ne 'Fixed') { [int]($nd - $fs).TotalDays } else { '' }) }
    }
    $out = @($out | Sort-Object @{ e = { @{ 'Reopened' = 0; 'New' = 1; 'Still open' = 2; 'Fixed' = 3 }[$_.Status] } }, @{ e = { $script:SeverityRank[[string]$_.Severity] }; Descending = $true }, PluginId)
    [pscustomobject]@{ PerHost = $perHost; Rows = $out; Old = $o; New = $n
        Counts = [pscustomobject]@{ Fixed = @($out | Where-Object Status -eq 'Fixed').Count; Open = @($out | Where-Object Status -eq 'Still open').Count; New = @($out | Where-Object Status -eq 'New').Count; Reopened = @($out | Where-Object Status -eq 'Reopened').Count } }
}
# Mean time to remediate (days): for every finding that disappeared, from first seen to the first scan without it.
function Get-VulnMttr {
    $idx = @(Get-VulnScanIndex); if ($idx.Count -lt 2) { return $null }
    $first = Get-VulnFirstSeen; $days = New-Object System.Collections.Generic.List[double]
    for ($i = 1; $i -lt $idx.Count; $i++) {
        if ([bool]$idx[$i - 1].HostLevel -ne [bool]$idx[$i].HostLevel) { continue }
        $k = if ($idx[$i].HostLevel) { { param($x) "$($x.PluginId)|$($x.Host)" } } else { { param($x) "$($x.PluginId)|*" } }
        $now = New-Object System.Collections.Generic.HashSet[string]; foreach ($r in @(Get-VulnScanRows $idx[$i].Id)) { [void]$now.Add((& $k $r)) }
        $when = Get-InvariantDate $idx[$i].Date
        foreach ($r in @(Get-VulnScanRows $idx[$i - 1].Id)) { $key = & $k $r; if (-not $now.Contains($key) -and $first[$key]) { $days.Add([Math]::Max(0, ($when - $first[$key]).TotalDays)) } }
    }
    if (-not $days.Count) { return $null }
    [Math]::Round(($days | Measure-Object -Average).Average, 1)
}

# ---------------------------------------------------------------- 2. SLA due dates
# Due = first seen + the SLA days of the severity. A vulnerability with an active exception has no due date.
function Get-VulnDue([string]$PluginId, [string]$Severity, $Settings = $null, $FirstSeen = $null, $Exceptions = $null) {
    if (-not $Settings) { $Settings = Get-VulnSettings }
    if ($null -eq $FirstSeen) { $FirstSeen = Get-VulnFirstSeen }
    $ex = Get-VulnActiveException $PluginId $Exceptions
    if ($ex) { return [pscustomobject]@{ FirstSeen = $null; Due = $null; DaysLeft = $null; State = 'Exception'; Text = "exception until $($ex.Expires)" } }
    $fs = $FirstSeen["$PluginId|*"]
    $days = $Settings.Sla.$Severity
    if (-not $fs -or -not $days) { return [pscustomobject]@{ FirstSeen = $fs; Due = $null; DaysLeft = $null; State = ''; Text = '' } }
    $due = $fs.Date.AddDays([int]$days); $left = [int][Math]::Floor(($due - (Get-Date).Date).TotalDays)
    $st = if ($left -lt 0) { 'Overdue' } elseif ($left -le [int]$Settings.AlertBeforeDays) { 'Due soon' } else { 'On time' }
    [pscustomobject]@{ FirstSeen = $fs; Due = $due; DaysLeft = $left; State = $st; Text = $(if ($left -lt 0) { "$(ConvertTo-InvariantDate $due 'yyyy-MM-dd') ($(-$left)d late)" } else { "$(ConvertTo-InvariantDate $due 'yyyy-MM-dd') ($($left)d)" }) }
}
# The open vulnerabilities of the newest scan that are overdue or due soon (for the alert e-mail).
function Get-VulnSlaRows($Settings = $null) {
    if (-not $Settings) { $Settings = Get-VulnSettings }
    $last = @(Get-VulnScanIndex) | Select-Object -Last 1
    if (-not $last) { return @() }
    $first = Get-VulnFirstSeen; $ex = Get-VulnExceptions; $state = Read-VulnState
    foreach ($g in @(Get-VulnScanRows $last.Id | Group-Object PluginId)) {
        $r = $g.Group[0]
        $d = Get-VulnDue $g.Name $r.Severity $Settings $first $ex
        if ($d.State -notin 'Overdue', 'Due soon') { continue }
        $hosts = @($g.Group | Where-Object { $_.Host -ne '*' } | ForEach-Object { if ($_.HostName) { Get-ShortHostName $_.HostName } else { $_.Host } })
        [pscustomobject]@{ PluginId = $g.Name; Vulnerability = $r.Name; Severity = $r.Severity; State = $d.State; Due = (ConvertTo-InvariantDate $d.Due 'yyyy-MM-dd'); DaysLeft = $d.DaysLeft
            Servers = $hosts; Fix = $(if ($state.ContainsKey($g.Name)) { "$($state[$g.Name].Status): $($state[$g.Name].Fix.Action)" } else { 'No fix approved yet' }) }
    }
}

# ---------------------------------------------------------------- 3. exceptions (risk acceptance)
function Get-VulnExceptions {
    if (-not (Test-Path -LiteralPath $script:VulnExceptionsPath)) { return @() }
    try { @(Get-Content -LiteralPath $script:VulnExceptionsPath -Raw -Encoding UTF8 | ConvertFrom-Json | ForEach-Object { $_ }) } catch { @() }
}
function Save-VulnExceptions($List) { ConvertTo-Json -InputObject @($List) -Depth 4 | Set-Content -LiteralPath $script:VulnExceptionsPath -Encoding UTF8 }
function Add-VulnException([string]$PluginId, [string]$Name, [string]$Reason, [string]$ApprovedBy, [datetime]$Expires, [string]$Scope = 'All servers') {
    if (-not $Reason.Trim()) { throw 'Write the reason for the exception.' }
    if (-not $ApprovedBy.Trim()) { throw 'Write who approved the exception.' }
    if ($Expires.Date -le (Get-Date).Date) { throw 'The expiry date must be in the future.' }
    $e = [pscustomobject]@{ Id = [guid]::NewGuid().ToString('n').Substring(0, 8); PluginId = $PluginId; Name = $Name; Scope = $Scope; Reason = $Reason.Trim(); ApprovedBy = $ApprovedBy.Trim()
        Expires = (ConvertTo-InvariantDate $Expires 'yyyy-MM-dd'); Created = (ConvertTo-InvariantDate (Get-Date)); CreatedBy = "$env:USERDOMAIN\$env:USERNAME"; Revoked = '' }
    Save-VulnExceptions (@(Get-VulnExceptions) + @($e))
    $e
}
function Revoke-VulnException([string]$Id) {
    $l = @(Get-VulnExceptions)
    foreach ($e in $l) { if ($e.Id -eq $Id -and -not $e.Revoked) { $e.Revoked = "$(ConvertTo-InvariantDate (Get-Date)) by $env:USERDOMAIN\$env:USERNAME" } }
    Save-VulnExceptions $l
}
# The exception in force for a vulnerability today (not expired, not revoked), else $null.
function Get-VulnActiveException([string]$PluginId, $List = $null) {
    if ($null -eq $List) { $List = Get-VulnExceptions }
    $today = (Get-Date).Date
    @($List | Where-Object { [string]$_.PluginId -eq $PluginId -and -not $_.Revoked -and (Get-InvariantDate $_.Expires) -ge $today } | Sort-Object { Get-InvariantDate $_.Expires } -Descending)[0]
}
function Get-VulnExceptionState($E) {
    if ($E.Revoked) { 'Revoked' } elseif ((Get-InvariantDate $E.Expires) -lt (Get-Date).Date) { 'Expired' } elseif (((Get-InvariantDate $E.Expires) - (Get-Date).Date).TotalDays -le 14) { 'Expires soon' } else { 'Active' }
}

# ---------------------------------------------------------------- 7. server owners
# Owners: Team, Email, Match = patterns for server names or IP addresses (SRV-SQL*;10.1.2.*). First match wins.
function Get-VulnOwner([string]$HostName, [string]$Ip, $Settings = $null) {
    if (-not $Settings) { $Settings = Get-VulnSettings }
    $short = if ($HostName) { Get-ShortHostName $HostName } else { '' }
    foreach ($o in @($Settings.Owners)) {
        foreach ($p in @(([string]$o.Match) -split '[;,]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
            if (($short -and ($short -like $p -or $HostName -like $p)) -or ($Ip -and $Ip -like $p)) { return $o }
        }
    }
    $null
}
# Rows (IP, Name, PluginId, Vulnerability) -> one group per team; servers with no owner go to the group ''.
function Group-VulnByOwner($HostRows, $Settings = $null) {
    if (-not $Settings) { $Settings = Get-VulnSettings }
    $g = [ordered]@{}
    foreach ($r in @($HostRows)) {
        $o = Get-VulnOwner ([string]$r.Name) ([string]$r.IP) $Settings
        $t = if ($o) { [string]$o.Team } else { '' }
        if (-not $g.Contains($t)) { $g[$t] = [pscustomobject]@{ Team = $t; Email = $(if ($o) { [string]$o.Email } else { '' }); Rows = New-Object System.Collections.ArrayList } }
        [void]$g[$t].Rows.Add($r)
    }
    @($g.Values)
}
# One e-mail through the SMTP server of Settings > Reports and alerts.
function Send-VulnMail([string]$To, [string]$Subject, [string]$Html) {
    $n = Get-NotifySettings
    if (-not $n.SmtpServer -or -not $n.From) { throw 'Set the SMTP server and the From address first (Settings > Reports and alerts).' }
    if (-not $To) { throw 'No recipient.' }
    $msg = New-Object Net.Mail.MailMessage
    $msg.From = $n.From
    foreach ($a in ($To -split '[;,\s]+' | Where-Object { $_ })) { $msg.To.Add($a) }
    $msg.Subject = $Subject; $msg.IsBodyHtml = $true; $msg.Body = $Html
    $smtp = New-Object Net.Mail.SmtpClient($n.SmtpServer, [int]$n.SmtpPort)
    $smtp.EnableSsl = [bool]$n.UseSsl; $smtp.Timeout = 30000
    if ($n.UseCredential) { $c = Get-NotifyCredential; if (-not $c) { throw 'The SMTP account is not saved for this user (Settings > Reports and alerts).' }; $smtp.Credentials = $c.GetNetworkCredential() } else { $smtp.UseDefaultCredentials = $true }
    try { $smtp.Send($msg) } finally { $msg.Dispose(); $smtp.Dispose() }
}
function ConvertTo-VulnHtmlTable([string[]]$Head, $Rows) {
    $e = { param($t) [Net.WebUtility]::HtmlEncode([string]$t) }
    $h = '<table style="border-collapse:collapse;font-family:Segoe UI,Arial;font-size:13px"><tr>' + (@($Head | ForEach-Object { "<th style=""background:#1F4E79;color:#fff;padding:5px 8px;text-align:left"">$(& $e $_)</th>" }) -join '') + '</tr>'
    foreach ($r in @($Rows)) { $h += '<tr>' + (@($r | ForEach-Object { "<td style=""border:1px solid #ccc;padding:5px 8px;vertical-align:top"">$(& $e $_)</td>" }) -join '') + '</tr>' }
    $h + '</table>'
}
# SLA alert: one e-mail to the alert recipients (all), and one per owner team (its own servers only).
function Send-VulnSlaAlert($Settings = $null, [switch]$WhatIf) {
    if (-not $Settings) { $Settings = Get-VulnSettings }
    $rows = @(Get-VulnSlaRows $Settings)
    $out = New-Object System.Collections.Generic.List[object]
    if (-not $rows) { $out.Add('SLA: nothing overdue or due soon, no e-mail sent'); return $out }
    $mk = { param($list) ConvertTo-VulnHtmlTable @('Plugin', 'Vulnerability', 'Severity', 'SLA', 'Due', 'Servers', 'Fix') @($list | ForEach-Object { , @($_.PluginId, $_.Vulnerability, $_.Severity, $_.State, $_.Due, ((@($_.Servers) | Select-Object -First 30) -join ', '), $_.Fix) }) }
    $intro = "<p style=""font-family:Segoe UI,Arial"">$(@($rows | Where-Object State -eq 'Overdue').Count) vulnerability(ies) overdue and $(@($rows | Where-Object State -eq 'Due soon').Count) due within $($Settings.AlertBeforeDays) day(s). SLA days: Critical $($Settings.Sla.Critical), High $($Settings.Sla.High), Medium $($Settings.Sla.Medium), Low $($Settings.Sla.Low).</p>"
    $n = Get-NotifySettings
    $mails = @()
    if ($n.To) { $mails += [pscustomobject]@{ To = $n.To; Subject = "[Vulnerabilities] SLA: $(@($rows | Where-Object State -eq 'Overdue').Count) overdue, $(@($rows | Where-Object State -eq 'Due soon').Count) due soon"; Html = $intro + (& $mk $rows) } }
    foreach ($o in @($Settings.Owners | Where-Object Email)) {
        $mine = @(foreach ($r in $rows) {
            $srv = @($r.Servers | Where-Object { Get-VulnOwner $_ $_ $Settings | Where-Object { $_.Team -eq $o.Team } })
            if ($srv) { $c = $r.PSObject.Copy(); $c.Servers = $srv; $c }
        })
        if ($mine) { $mails += [pscustomobject]@{ To = $o.Email; Subject = "[Vulnerabilities] $($o.Team): $($mine.Count) vulnerability(ies) need your servers fixed"; Html = "<p style=""font-family:Segoe UI,Arial"">Team $([Net.WebUtility]::HtmlEncode($o.Team)): the servers below have vulnerabilities past or near their SLA date.</p>" + (& $mk $mine) } }
    }
    foreach ($m in $mails) {
        if ($WhatIf) { $out.Add($m); continue }
        try { Send-VulnMail $m.To $m.Subject $m.Html; $out.Add("SLA e-mail sent to $($m.To)") } catch { $out.Add("SLA e-mail to $($m.To) FAILED: $($_.Exception.Message)") }
    }
    $out
}
# The owner e-mail from tab 2: every team gets the list of its servers and their vulnerabilities.
function Send-VulnOwnerMails($HostRows, $Vulns, $Settings = $null, [switch]$WhatIf) {
    if (-not $Settings) { $Settings = Get-VulnSettings }
    $names = @{}; foreach ($v in @($Vulns)) { $names[[string]$v.PluginId] = $v }
    $first = Get-VulnFirstSeen; $ex = Get-VulnExceptions
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($g in @(Group-VulnByOwner $HostRows $Settings)) {
        if (-not $g.Email) { $out.Add("$(@($g.Rows).Count) finding(s) on servers without an owner (add them under Owners)"); continue }
        $rows = foreach ($r in @($g.Rows | Sort-Object Name, IP)) {
            $v = $names[[string]$r.PluginId]; $sev = if ($v) { $v.Severity } else { '' }
            $d = Get-VulnDue ([string]$r.PluginId) $sev $Settings $first $ex
            , @($(if ($r.Name) { Get-ShortHostName $r.Name } else { $r.IP }), $r.IP, $r.PluginId, $(if ($v) { $v.Name } else { $r.Vulnerability }), $sev, $d.Text)
        }
        $html = "<p style=""font-family:Segoe UI,Arial"">Team $([Net.WebUtility]::HtmlEncode($g.Team)): $(@($g.Rows).Count) finding(s) on your servers from the latest Tenable scan.</p>" + (ConvertTo-VulnHtmlTable @('Server', 'IP address', 'Plugin', 'Vulnerability', 'Severity', 'Due') $rows)
        $m = [pscustomobject]@{ To = $g.Email; Subject = "[Vulnerabilities] $($g.Team): $(@($g.Rows).Count) finding(s) on your servers"; Html = $html }
        if ($WhatIf) { $out.Add($m); continue }
        try { Send-VulnMail $m.To $m.Subject $m.Html; $out.Add("Sent to $($g.Team) ($($g.Email))") } catch { $out.Add("$($g.Team) FAILED: $($_.Exception.Message)") }
    }
    $out
}

# ---------------------------------------------------------------- 6. import from Tenable Vulnerability Management (cloud) or Security Center
# Keys: Tenable access key and secret key (DPAPI). The findings are written to a Tenable-style CSV that the window imports
# like a manual export (tab 1 reads it without hosts, tab 2 with hosts).
function Invoke-TenableApi([string]$Method, [string]$Uri, $Body = $null, [int]$TimeoutSec = 120) {
    $s = Get-VulnSettings
    $ak = Get-VulnSecret 'tenable-access'; $sk = Get-VulnSecret 'tenable-secret'
    if (-not $ak -or -not $sk) { throw 'Set the Tenable access key and secret key first (Tenable API settings).' }
    $h = if ($s.Tenable.Kind -eq 'sc') { @{ 'x-apikey' = "accesskey=$ak; secretkey=$sk;" } } else { @{ 'X-ApiKeys' = "accessKey=$ak;secretKey=$sk" } }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    try { [Net.WebRequest]::DefaultWebProxy.Credentials = [Net.CredentialCache]::DefaultNetworkCredentials } catch { }
    $p = @{ Uri = $Uri; Method = $Method; Headers = $h; UseBasicParsing = $true; TimeoutSec = $TimeoutSec; ContentType = 'application/json' }
    if ($null -ne $Body) { $p.Body = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 10 -Compress)) }
    try { $r = Invoke-WebRequest @p; [Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray()) | ConvertFrom-Json }
    catch {
        $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch { }
        $why = switch ($code) { 401 { 'Tenable did not accept the API keys.' } 403 { 'The Tenable API keys have no permission for this.' } 404 { 'Not found on the Tenable server (check the address).' } 429 { 'Tenable rate limit: wait a minute.' } 0 { "This PC could not reach $(([Uri]$Uri).Host)." } default { "Tenable returned HTTP $code." } }
        throw "$why ($($_.Exception.Message))"
    }
}
$script:TenableCsvColumns = @('Plugin ID', 'CVE', 'CVSS v3.0 Base Score', 'Risk', 'Host', 'DNS Name', 'NetBIOS Name', 'Protocol', 'Port', 'Name', 'Synopsis', 'Description', 'Solution', 'See Also')
function New-TenableCsvRow($Id, $Cve, $Cvss, $Risk, $Ip, $Dns, $Nb, $Proto, $Port, $Name, $Syn, $Desc, $Sol, $See) {
    [pscustomobject][ordered]@{ 'Plugin ID' = [string]$Id; 'CVE' = [string]$Cve; 'CVSS v3.0 Base Score' = [string]$Cvss; 'Risk' = [string]$Risk; 'Host' = [string]$Ip; 'DNS Name' = [string]$Dns; 'NetBIOS Name' = [string]$Nb
        'Protocol' = [string]$Proto; 'Port' = [string]$Port; 'Name' = [string]$Name; 'Synopsis' = [string]$Syn; 'Description' = [string]$Desc; 'Solution' = [string]$Sol; 'See Also' = [string]$See }
}
function Import-TenableFromApi([string]$OutCsv, [scriptblock]$Progress = $null) {
    $s = Get-VulnSettings
    $sev = @(@($s.Tenable.Severities) | ForEach-Object { ([string]$_).ToLower() } | Where-Object { $_ -in 'critical', 'high', 'medium', 'low' })
    if (-not $sev) { $sev = @('critical', 'high', 'medium', 'low') }
    $rows = New-Object System.Collections.ArrayList
    $say = { param($t) if ($Progress) { & $Progress $t } }
    if ($s.Tenable.Kind -eq 'sc') {
        $base = ([string]$s.Tenable.Url).TrimEnd('/'); if ($base -notmatch '^https://') { throw 'Type the Security Center address (https://...).' }
        $map = @{ critical = 4; high = 3; medium = 2; low = 1 }
        $start = 0; $total = 1
        while ($start -lt $total) {
            & $say "Tenable Security Center: findings $start..."
            $b = @{ type = 'vuln'; sourceType = 'cumulative'; query = @{ type = 'vuln'; tool = 'vulndetails'; sourceType = 'cumulative'; startOffset = $start; endOffset = $start + 1000
                    filters = @(@{ filterName = 'severity'; operator = '='; value = (@($sev | ForEach-Object { $map[$_] }) -join ',') }) }; startOffset = $start; endOffset = $start + 1000 }
            $r = Invoke-TenableApi 'Post' "$base/rest/analysis" $b 300
            if ($r.error_code -and [int]$r.error_code -ne 0) { throw "Security Center: $($r.error_msg)" }
            $total = [int]$r.response.totalRecords
            foreach ($x in @($r.response.results)) {
                [void]$rows.Add((New-TenableCsvRow $x.pluginID $x.cve $x.cvssV3BaseScore $x.severity.name $x.ip $x.dnsName $x.netbiosName $x.protocol $x.port $x.pluginName $x.synopsis $x.description $x.solution $x.seeAlso))
            }
            if (-not @($r.response.results).Count) { break }
            $start += 1000
        }
    } else {
        $base = if ($s.Tenable.Url) { ([string]$s.Tenable.Url).TrimEnd('/') } else { 'https://cloud.tenable.com' }
        & $say 'Tenable: asking for an export of the open findings...'
        $ex = Invoke-TenableApi 'Post' "$base/vulns/export" @{ num_assets = 500; filters = @{ severity = $sev; state = @('OPEN', 'REOPENED') } }
        $uuid = [string]$ex.export_uuid; if (-not $uuid) { throw 'Tenable did not start the export.' }
        $done = New-Object System.Collections.Generic.HashSet[int]
        for ($i = 0; $i -lt 360; $i++) {
            $st = Invoke-TenableApi 'Get' "$base/vulns/export/$uuid/status"
            foreach ($c in @($st.chunks_available)) {
                if (-not $done.Add([int]$c)) { continue }
                & $say "Tenable: reading part $c ($($rows.Count) findings so far)..."
                foreach ($x in @(Invoke-TenableApi 'Get' "$base/vulns/export/$uuid/chunks/$c" $null 300)) {
                    $a = $x.asset; $p = $x.plugin
                    [void]$rows.Add((New-TenableCsvRow $p.id (@($p.cve) -join ', ') $(if ($p.cvss3_base_score) { $p.cvss3_base_score } else { $p.cvss_base_score }) $x.severity $a.ipv4 $(if ($a.fqdn) { @($a.fqdn)[0] } else { $a.hostname }) $a.netbios_name $x.port.protocol $x.port.port $p.name $p.synopsis $p.description $p.solution (@($p.see_also) -join "`n")))
                }
            }
            if ($st.status -eq 'FINISHED' -and @($st.chunks_available).Count -le $done.Count) { break }
            if ($st.status -in 'ERROR', 'CANCELLED') { throw "Tenable export $($st.status)." }
            if (-not $script:TenableNoWait) { Start-Sleep -Seconds 5 }
        }
    }
    if (-not $rows.Count) { throw 'Tenable returned no open findings for these severities.' }
    $rows | Export-Csv -LiteralPath $OutCsv -NoTypeInformation -Encoding UTF8
    [pscustomobject]@{ File = $OutCsv; Findings = $rows.Count }
}
# Ask Tenable (cloud) to scan the fixed servers again with one of its scans.
function Get-TenableScans { $s = Get-VulnSettings; if ($s.Tenable.Kind -eq 'sc') { throw 'Rescan from the tool works with Tenable Vulnerability Management (cloud). In Security Center start the scan there.' }
    $base = if ($s.Tenable.Url) { ([string]$s.Tenable.Url).TrimEnd('/') } else { 'https://cloud.tenable.com' }
    @((Invoke-TenableApi 'Get' "$base/scans").scans | ForEach-Object { [pscustomobject]@{ Id = [string]$_.id; Name = [string]$_.name; Status = [string]$_.status } }) }
function Start-TenableRescan([string]$ScanId, [string[]]$Targets) {
    $s = Get-VulnSettings
    $base = if ($s.Tenable.Url) { ([string]$s.Tenable.Url).TrimEnd('/') } else { 'https://cloud.tenable.com' }
    $t = @($Targets | Where-Object { $_ } | Select-Object -Unique)
    if (-not $t) { throw 'No servers to scan.' }
    $r = Invoke-TenableApi 'Post' "$base/scans/$ScanId/launch" @{ alt_targets = $t }
    [pscustomobject]@{ ScanId = $ScanId; Targets = $t.Count; ScanUuid = [string]$r.scan_uuid }
}

# ---------------------------------------------------------------- 9. tickets in ManageEngine ServiceDesk Plus
# On-premises: https://sdp.company.local:8080 with a technician API key (header authtoken).
# Cloud: https://sdpondemand.manageengine.<dc>/app/<portal> with OAuth (Zoho): client ID + client secret + refresh token.
function Get-SdpHeaders($Settings) {
    $t = $Settings.Ticket
    $h = @{ Accept = 'application/vnd.manageengine.sdp.v3+json' }
    if ($t.Cloud) {
        $cs = Get-VulnSecret 'sdp-client-secret'; $rt = Get-VulnSecret 'sdp-refresh-token'
        if (-not $t.ClientId -or -not $cs -or -not $rt) { throw 'ServiceDesk Plus Cloud needs the OAuth client ID, client secret and refresh token (Tickets settings).' }
        $dc = if ($t.Dc) { [string]$t.Dc } else { 'com' }
        $tok = Invoke-RestMethod -Method Post -UseBasicParsing -Uri "https://accounts.zoho.$dc/oauth/v2/token" -Body @{ refresh_token = $rt; grant_type = 'refresh_token'; client_id = $t.ClientId; client_secret = $cs }
        if (-not $tok.access_token) { throw "Zoho did not give an access token ($($tok.error))." }
        $h['Authorization'] = "Zoho-oauthtoken $($tok.access_token)"
    } else {
        $k = Get-VulnSecret 'sdp-key'
        if (-not $k) { throw 'Set the ServiceDesk Plus technician API key first (Tickets settings).' }
        $h['authtoken'] = $k
    }
    $h
}
# The ticket text for one vulnerability (subject, description in HTML, priority from the severity).
function New-VulnTicketData($Vuln, $Fix, $HostRows = @(), $Due = $null) {
    $e = { param($t) [Net.WebUtility]::HtmlEncode([string]$t) }
    $srv = @($HostRows | Where-Object { [string]$_.PluginId -eq [string]$Vuln.PluginId } | ForEach-Object { if ($_.Name) { "$(Get-ShortHostName $_.Name) ($($_.IP))" } else { $_.IP } } | Select-Object -Unique)
    $desc = "<p><b>Tenable plugin $(& $e $Vuln.PluginId): $(& $e $Vuln.Name)</b></p><p>Severity: $(& $e $Vuln.Severity)$(if ($Vuln.Cvss) { ", CVSS $(& $e $Vuln.Cvss)" })$(if ($Vuln.CveText) { "<br>CVE: $(& $e $Vuln.CveText)" })$(if ($Due -and $Due.Due) { "<br>Due (SLA): $(& $e $Due.Text)" })</p>" +
        "<p>$(& $e (Remove-HostData ([string]$Vuln.Synopsis)))</p><p><b>Fix:</b> $(& $e $(if ($Fix) { $Fix.Action } else { $Vuln.Solution }))</p>" +
        $(if ($srv) { "<p><b>Servers ($($srv.Count)):</b><br>$(@($srv | Select-Object -First 200 | ForEach-Object { & $e $_ }) -join '<br>')</p>" } else { '' }) +
        '<p>Created by Customized Patching Tool.</p>'
    $prio = switch ($Vuln.Severity) { 'Critical' { 'High' } 'High' { 'High' } 'Medium' { 'Medium' } default { 'Low' } }
    [pscustomobject]@{ Subject = "Vulnerability $($Vuln.PluginId): $($Vuln.Name)"; Description = $desc; Priority = $prio; Servers = $srv.Count }
}
function New-SdpTicket($Data, $Settings = $null) {
    if (-not $Settings) { $Settings = Get-VulnSettings }
    $t = $Settings.Ticket
    $base = ([string]$t.Url).TrimEnd('/'); if ($base -notmatch '^https?://') { throw 'Type the ServiceDesk Plus address first (Tickets settings).' }
    $req = [ordered]@{ subject = $Data.Subject; description = $Data.Description; priority = @{ name = $Data.Priority } }
    if ($t.Requester) { $req.requester = @{ name = [string]$t.Requester } }
    if ($t.Group) { $req.group = @{ name = [string]$t.Group } }
    if ($t.Category) { $req.category = @{ name = [string]$t.Category } }
    if ($t.Technician) { $req.technician = @{ name = [string]$t.Technician } }
    $json = @{ request = $req } | ConvertTo-Json -Depth 6 -Compress
    $h = Get-SdpHeaders $Settings
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    try {
        $r = Invoke-RestMethod -Method Post -Uri "$base/api/v3/requests" -Headers $h -UseBasicParsing -ContentType 'application/x-www-form-urlencoded' -Body ('input_data=' + [Uri]::EscapeDataString($json))
    } catch {
        $msg = $_.Exception.Message
        try { $sr = New-Object IO.StreamReader($_.Exception.Response.GetResponseStream()); $j = $sr.ReadToEnd() | ConvertFrom-Json; if ($j.response_status.messages) { $msg = (@($j.response_status.messages | ForEach-Object { "$($_.field) $($_.message)".Trim() }) -join '; ') } } catch { }
        throw "ServiceDesk Plus did not create the request: $msg"
    }
    if ($r.response_status -and [string]$r.response_status.status -ne 'success') { throw "ServiceDesk Plus: $(@($r.response_status.messages | ForEach-Object { $_.message }) -join '; ')" }
    [pscustomobject]@{ Id = [string]$r.request.id; Url = "$base/WorkOrder.do?woMode=viewWO&woID=$($r.request.id)" }
}
# Tickets created for each vulnerability (vuln-tickets.json): PluginId -> Id, Url, Created.
$script:VulnTicketsPath = Join-Path $script:CptData 'vuln-tickets.json'
function Get-VulnTickets {
    $t = @{}
    if (Test-Path -LiteralPath $script:VulnTicketsPath) { try { foreach ($x in (Get-Content -LiteralPath $script:VulnTicketsPath -Raw -Encoding UTF8 | ConvertFrom-Json)) { $t[[string]$x.PluginId] = $x } } catch { } }
    $t
}
function Save-VulnTicket([string]$PluginId, [string]$Id, [string]$Url) {
    $t = Get-VulnTickets
    $t[$PluginId] = [pscustomobject]@{ PluginId = $PluginId; Id = $Id; Url = $Url; Created = (ConvertTo-InvariantDate (Get-Date)); By = "$env:USERDOMAIN\$env:USERNAME" }
    ConvertTo-Json -InputObject @($t.Values) -Depth 3 | Set-Content -LiteralPath $script:VulnTicketsPath -Encoding UTF8
    $t[$PluginId]
}

# ---------------------------------------------------------------- 8. maintenance windows (before a deployment)
# Per device: the maintenance windows of every collection it is in. No window = a required deployment installs at
# the deadline at any hour; windows = it waits for the next window (unless the deployment ignores them).
$script:SccmMwRemote = {
    param($S)   # Names
    $ErrorActionPreference = 'Stop'
    $cache = @{}
    foreach ($n in @($S.Names | Where-Object { $_ } | Select-Object -Unique)) {
        $d = @(Invoke-CMWmiQuery -Query "SELECT ResourceID, Name FROM SMS_R_System WHERE Name = '$($n -replace "'", "''")'" -Option Fast)[0]
        if (-not $d) { [pscustomobject]@{ Name = $n; Found = $false; Windows = @() }; continue }
        $wins = New-Object System.Collections.Generic.List[object]
        foreach ($m in @(Invoke-CMWmiQuery -Query "SELECT CollectionID FROM SMS_FullCollectionMembership WHERE ResourceID = $($d.ResourceID)" -Option Fast)) {
            $cid = [string]$m.CollectionID
            if (-not $cache.ContainsKey($cid)) {
                $cache[$cid] = @(try { @(Get-CMMaintenanceWindow -CollectionId $cid -ErrorAction Stop) | Where-Object { $_.IsEnabled } | ForEach-Object {
                    $c = Get-CMCollection -Id $cid
                    [pscustomobject]@{ Collection = [string]$c.Name; Name = [string]$_.Name; Description = [string]$_.Description; Start = [string]$_.StartTime; Minutes = [int]$_.Duration; Type = [int]$_.ServiceWindowType }
                } } catch { })
            }
            foreach ($w in $cache[$cid]) { $wins.Add($w) }
        }
        [pscustomobject]@{ Name = $n; Found = $true; Windows = @($wins) }
    }
}
# Plain text of the check for one device. Type 1 = all deployments, 4 = software updates, 5 = task sequences.
function Format-VulnMw($Row) {
    if (-not $Row.Found) { return 'Not found in SCCM' }
    $w = @($Row.Windows | Where-Object { $_.Type -in 1, 4 })
    if (-not $w) { return 'No maintenance window: installs at the deadline, any hour' }
    (@($w | ForEach-Object { "$($_.Description) [$($_.Collection)]" } | Select-Object -Unique) -join '; ')
}

# ---------------------------------------------------------------- 5. management report (HTML, one file)
# KPIs, trend of the last 12 scans, top open risks, SLA, exceptions and remediation runs. No host names unless
# $WithServers; nothing leaves this PC.
function New-VulnReport([string]$Path, $Settings = $null, $Risk = @{}) {
    if (-not $Settings) { $Settings = Get-VulnSettings }
    $e = { param($t) [Net.WebUtility]::HtmlEncode([string]$t) }
    $idx = @(Get-VulnScanIndex)
    if (-not $idx) { throw 'No scan recorded yet: import a Tenable report first.' }
    $last = $idx[-1]; $rows = @(Get-VulnScanRows $last.Id)
    $first = Get-VulnFirstSeen; $ex = @(Get-VulnExceptions); $state = Read-VulnState; $runs = @(Read-VulnRuns)
    $vul = @($rows | Group-Object PluginId | ForEach-Object {
        $r = $_.Group[0]; $d = Get-VulnDue $_.Name $r.Severity $Settings $first $ex
        $rk = $Risk[[string]$_.Name]
        [pscustomobject]@{ PluginId = $_.Name; Name = $r.Name; Severity = $r.Severity; Servers = @($_.Group | Where-Object { $_.Host -ne '*' }).Count; Due = $d
            Kev = [bool]($rk -and $rk.Kev); Fix = $(if ($state.ContainsKey($_.Name)) { [string]$state[$_.Name].Status } else { 'No fix yet' }) }
    })
    $bySev = [ordered]@{}; foreach ($s in 'Critical', 'High', 'Medium', 'Low') { $bySev[$s] = @($vul | Where-Object Severity -eq $s).Count }
    $overdue = @($vul | Where-Object { $_.Due.State -eq 'Overdue' }).Count
    $cmp = if ($idx.Count -ge 2) { try { Compare-VulnScans $idx[-2].Id $last.Id } catch { $null } } else { $null }
    $mttr = Get-VulnMttr
    $active = @($ex | Where-Object { (Get-VulnExceptionState $_) -in 'Active', 'Expires soon' })
    $kpi = { param($label, $value, $color) "<div class=""k""><div class=""v"" style=""color:$color"">$(& $e $value)</div><div class=""l"">$(& $e $label)</div></div>" }
    $h = New-Object System.Text.StringBuilder
    [void]$h.Append("<!doctype html><html><head><meta charset=""utf-8""><title>Vulnerability report</title><style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222}h1{color:#1F4E79;margin:0}h2{color:#1F4E79;border-bottom:2px solid #1F4E79;padding-bottom:4px;margin-top:28px}.s{color:#666}.ks{display:flex;flex-wrap:wrap;gap:12px;margin-top:16px}.k{border:1px solid #ddd;border-radius:8px;padding:12px 16px;min-width:130px}.v{font-size:28px;font-weight:600}.l{color:#555;font-size:13px}table{border-collapse:collapse;font-size:13px;margin-top:8px}th{background:#1F4E79;color:#fff;padding:6px 8px;text-align:left}td{border:1px solid #ddd;padding:5px 8px}</style></head><body>")
    [void]$h.Append("<h1>Vulnerability report</h1><div class=""s"">Latest scan $(& $e $last.Date) ($(& $e $last.File)), $($idx.Count) scan(s) recorded. Made $(& $e (ConvertTo-InvariantDate (Get-Date))) by Customized Patching Tool.</div><div class=""ks"">")
    [void]$h.Append((& $kpi 'Critical' $bySev.Critical '#B00020') + (& $kpi 'High' $bySev.High '#D35400') + (& $kpi 'Medium' $bySev.Medium '#B7950B') + (& $kpi 'Low' $bySev.Low '#2E7D32'))
    [void]$h.Append((& $kpi 'Overdue (SLA)' $overdue $(if ($overdue) { '#B00020' } else { '#2E7D32' })) + (& $kpi 'Exploited (CISA KEV)' @($vul | Where-Object Kev).Count '#B00020'))
    if ($cmp) { [void]$h.Append((& $kpi 'Fixed since last scan' $cmp.Counts.Fixed '#2E7D32') + (& $kpi 'New since last scan' $cmp.Counts.New '#D35400') + (& $kpi 'Reopened' $cmp.Counts.Reopened '#B00020')) }
    [void]$h.Append((& $kpi 'Mean days to fix' $(if ($null -ne $mttr) { $mttr } else { '-' }) '#1F4E79') + (& $kpi 'Active exceptions' $active.Count '#555') + '</div>')
    # trend: findings per scan (stacked by severity), inline SVG
    $tr = @($idx | Select-Object -Last 12); $max = 1
    $counts = foreach ($t in $tr) { $g = @{}; foreach ($r in @(Get-VulnScanRows $t.Id)) { $g[[string]$r.Severity] = 1 + [int]$g[[string]$r.Severity] }; $sum = 0; foreach ($v in $g.Values) { $sum += $v }; if ($sum -gt $max) { $max = $sum }; [pscustomobject]@{ Scan = $t; G = $g; Sum = $sum } }
    $colors = [ordered]@{ Low = '#2E7D32'; Medium = '#B7950B'; High = '#D35400'; Critical = '#B00020' }
    $bw = 46; $svgW = [Math]::Max(300, @($counts).Count * ($bw + 14) + 20)
    [void]$h.Append("<h2>Trend (findings per scan)</h2><svg width=""$svgW"" height=""220"" role=""img"" aria-label=""Findings per scan"">")
    $x = 10
    foreach ($c in @($counts)) {
        $y = 180
        foreach ($s in $colors.Keys) { $n = [int]$c.G[$s]; if (-not $n) { continue }; $hgt = [Math]::Max(1, [int](160 * $n / $max)); $y -= $hgt; [void]$h.Append("<rect x=""$x"" y=""$y"" width=""$bw"" height=""$hgt"" fill=""$($colors[$s])""><title>$s $n</title></rect>") }
        [void]$h.Append("<text x=""$($x + $bw / 2)"" y=""$($y - 4)"" font-size=""11"" text-anchor=""middle"">$($c.Sum)</text><text x=""$($x + $bw / 2)"" y=""196"" font-size=""10"" text-anchor=""middle"">$(& $e (([string]$c.Scan.Date).Substring(0, [Math]::Min(10, ([string]$c.Scan.Date).Length))))</text>")
        $x += $bw + 14
    }
    [void]$h.Append('</svg><div class="s">Red = Critical, orange = High, yellow = Medium, green = Low.</div>')
    $top = @($vul | Sort-Object @{ e = { [int]$_.Kev }; Descending = $true }, @{ e = { $script:SeverityRank[[string]$_.Severity] }; Descending = $true }, @{ e = { [int]$_.Servers }; Descending = $true } | Select-Object -First 15)
    [void]$h.Append('<h2>Top open risks</h2>' + (ConvertTo-VulnHtmlTable @('Plugin', 'Vulnerability', 'Severity', 'Exploited', 'Servers', 'SLA due', 'Fix') @($top | ForEach-Object { , @($_.PluginId, $_.Name, $_.Severity, $(if ($_.Kev) { 'Yes (CISA KEV)' } else { '' }), $_.Servers, $_.Due.Text, $_.Fix) })))
    $od = @($vul | Where-Object { $_.Due.State -in 'Overdue', 'Due soon' } | Sort-Object { $_.Due.DaysLeft })
    if ($od) { [void]$h.Append('<h2>Overdue and due soon</h2>' + (ConvertTo-VulnHtmlTable @('Plugin', 'Vulnerability', 'Severity', 'State', 'Due') @($od | ForEach-Object { , @($_.PluginId, $_.Name, $_.Severity, $_.Due.State, $_.Due.Text) }))) }
    if ($ex) { [void]$h.Append('<h2>Exceptions (accepted risk)</h2>' + (ConvertTo-VulnHtmlTable @('Plugin', 'Vulnerability', 'Reason', 'Approved by', 'Expires', 'State') @($ex | ForEach-Object { , @($_.PluginId, $_.Name, $_.Reason, $_.ApprovedBy, $_.Expires, (Get-VulnExceptionState $_)) }))) }
    if ($runs) { [void]$h.Append('<h2>Remediation runs</h2>' + (ConvertTo-VulnHtmlTable @('Plugin', 'Vulnerability', 'Fix', 'Servers', 'Status', 'Started') @($runs | Sort-Object Created -Descending | Select-Object -First 30 | ForEach-Object { , @($_.PluginId, $_.Name, $_.FixType, @($_.Devices).Count, $_.Status, $_.Created) }))) }
    [void]$h.Append("<h2>SLA rules</h2><div>Critical $($Settings.Sla.Critical) days, High $($Settings.Sla.High), Medium $($Settings.Sla.Medium), Low $($Settings.Sla.Low), counted from the first scan that found the vulnerability.</div></body></html>")
    Set-Content -LiteralPath $Path -Value $h.ToString() -Encoding UTF8
    [pscustomobject]@{ File = $Path; Open = @($vul).Count; Overdue = $overdue }
}

# ---------------------------------------------------------------- CVE lookup page (modern window)
# What fixes one CVE, from free public sources (no key, no account; only the CVE number is sent):
#   Microsoft (api.msrc.microsoft.com): title, severity, exploited, and the KBs per product;
#   other vendors (NVD): description, CVSS, the first fixed version of the application and the vendor's advisory;
#   CISA KEV: exploited in the wild, and the date CISA wants it fixed by.
$script:CveRank = @{ Critical = 4; High = 3; Important = 3; Medium = 2; Moderate = 2; Low = 1 }
function ConvertTo-CveList([string]$Text) { @([regex]::Matches([string]$Text, '(?i)CVE-\d{4}-\d{4,7}') | ForEach-Object { $_.Value.ToUpper() } | Select-Object -Unique) }
# Search order: 1. the free web search engines (they also tell which product it is), 2. Microsoft (MSRC: the only source
# of KB numbers), 3. the official CVE record (CVE.org), 4. the vendor's own release notes (Google Chrome Releases),
# 5. NVD, 6. OSV, 7. CISA, then 8. free AI and your AI API, only when nothing above found a fix. $Step gets each source.
function Find-CveInfo([string]$Cve, $Settings = $null, [scriptblock]$Step = $null) {
    $Cve = $Cve.ToUpper()
    $o = [pscustomobject]@{ Cve = $Cve; Vendor = ''; Product = ''; Title = ''; Severity = ''; Score = ''; Exploited = $false; KevDue = ''; KevAction = ''
        Kbs = @(); KbProducts = @{}; FixedVersion = ''; FixedProduct = ''; Links = @(); Source = ''; Errors = @(); WebKbs = @(); WebLinks = @(); AiFix = ''; AiSource = ''; Trail = @()
        Affected = ''; Platforms = ''; Weakness = ''; AppStd = ''; Site = ''; Browser = $false; AlsoEdge = $false; Explain = '' }
    $errs = New-Object System.Collections.Generic.List[string]
    $trail = New-Object System.Collections.Generic.List[object]
    $links = New-Object System.Collections.Generic.List[string]
    $addLinks = { param($l) foreach ($u in @($l)) { if ($u -and -not $links.Contains([string]$u)) { $links.Add([string]$u) } } }
    $say = { param($ok, $src, $detail) $trail.Add([pscustomobject]@{ Ok = [bool]$ok; Source = [string]$src; Detail = [string]$detail }); if ($Step) { & $Step $ok $src $detail } }
    $setProduct = { param($h) if ($h) { $o.Vendor = $h.Vendor; $o.Product = $h.Product; $o.AppStd = [string]$h.Std; $o.Site = [string]$h.Site; $o.Browser = [bool]$h.Browser } }
    if (-not $Settings) { try { $Settings = Get-AiSettings } catch { } }
    $hint = $null
    # 1. The web search engines
    if (-not $Settings -or $Settings.FreeSources) {
        $web = Search-CveWeb $Cve $Settings $Step
        foreach ($t in $web.Trail) { $trail.Add($t); if ($Step) { & $Step $t.Ok $t.Source $t.Detail } }
        $o.WebLinks = @($web.Links | Select-Object -First 8)
        $hint = $web.Product
        if ($hint) { & $say $true 'Web: product' "the results are about $($hint.Product)" }
        if (-not @($web.Trail | Where-Object Ok).Count) { $errs.Add("Web search: $((@($web.Trail | ForEach-Object { "$($_.Source -replace '^Web: ', ''): $($_.Detail)" })) -join '; ')") }
    } else { & $say $false 'Web search' 'free open sources are turned off in AI settings' }
    # 2. Microsoft
    if ($Step) { & $Step $null 'Microsoft (MSRC)' 'asking which updates fix it' }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    try { [Net.WebRequest]::DefaultWebProxy.Credentials = [Net.CredentialCache]::DefaultNetworkCredentials } catch { }
    $u = $null; $msTitle = ''
    try { $u = Invoke-RestMethod -Uri "https://api.msrc.microsoft.com/cvrf/v3.0/updates('$Cve')" -Headers @{ Accept = 'application/json' } -UseBasicParsing -TimeoutSec 60 }
    catch { $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch { }; if ($code -ne 404 -and "$($_.Exception.Message)" -notmatch '404') { $errs.Add("Microsoft (api.msrc.microsoft.com): $($_.Exception.Message)") } }
    foreach ($doc in @(@($u.value) | ForEach-Object { [string]$_.ID } | Where-Object { $_ } | Select-Object -Unique)) {
        try { $d = Get-MsrcDoc $doc } catch { $errs.Add("Microsoft release $($doc): $($_.Exception.Message)"); continue }
        $names = @{}; foreach ($p in @($d.ProductTree.FullProductName)) { $names[[string]$p.ProductID] = [string]$p.Value }
        foreach ($v in @($d.Vulnerability | Where-Object { [string]$_.CVE -eq $Cve })) {
            if (-not $msTitle) { $msTitle = [string]$v.Title.Value }
            foreach ($t in @($v.Threats | Where-Object { $_.Type -eq 3 })) { $s = [string]$t.Description.Value; if ($script:CveRank[$s] -gt [int]$script:CveRank[$o.Severity]) { $o.Severity = $s } }
            if (@($v.Threats | Where-Object { $_.Type -eq 1 -and [string]$_.Description.Value -match 'Exploited:Yes' }).Count) { $o.Exploited = $true }
            $sc = @(@($v.CVSSScoreSets) | ForEach-Object { [double]$_.BaseScore } | Sort-Object -Descending)[0]; if ($sc) { $o.Score = '{0:0.0}' -f $sc }
            foreach ($r in @($v.Remediations | Where-Object { $_.Type -eq 2 })) {
                $kb = [string]$r.Description.Value
                if ($kb -notmatch '^\d{6,8}$') { continue }
                $kb = "KB$kb"
                if (-not $o.KbProducts.ContainsKey($kb)) { $o.KbProducts[$kb] = New-Object System.Collections.Generic.List[string] }
                foreach ($p in @(@($r.ProductID) | ForEach-Object { $names[[string]$_] } | Where-Object { $_ })) { if (-not $o.KbProducts[$kb].Contains($p)) { $o.KbProducts[$kb].Add($p) } }
            }
        }
    }
    # Chromium CVEs are also listed by Microsoft for Edge (no KB): they are Google Chrome CVEs, Edge is affected too.
    if ($msTitle -match '^\s*Chromium\b') { $o.AlsoEdge = $true; if (-not $hint) { $hint = Find-CveProductHint 'chromereleases.googleblog.com Google Chrome' } }
    if ($o.KbProducts.Count) {
        $o.Source = 'Microsoft'; $o.Vendor = 'Microsoft'; $o.Title = $msTitle
        & $addLinks "https://msrc.microsoft.com/update-guide/vulnerability/$Cve"
        # Windows first, then the rest; the products in short ("Windows Server 2022, Windows 11 ...").
        $o.Kbs = @($o.KbProducts.Keys | Sort-Object { if (@($o.KbProducts[$_]) -match 'Windows Server') { 0 } elseif (@($o.KbProducts[$_]) -match 'Windows') { 1 } else { 2 } }, { $_ })
        $fam = @($o.KbProducts.Values | ForEach-Object { $_ } | ForEach-Object { ($_ -replace '\s+(for|on)\s+.*$', '' -replace '\s+\(.*$', '').Trim() } | Select-Object -Unique)
        $o.Product = (@($fam | Select-Object -First 3) -join ', ') + $(if ($fam.Count -gt 3) { " and $($fam.Count - 3) more" })
    } elseif ($msTitle -and -not $o.AlsoEdge) { $o.Source = 'Microsoft'; $o.Vendor = 'Microsoft'; $o.Title = $msTitle; & $addLinks "https://msrc.microsoft.com/update-guide/vulnerability/$Cve" }
    & $say ([bool]$o.Kbs) 'Microsoft (MSRC)' $(if ($o.Kbs) { "$($o.Kbs.Count) update(s)" } elseif ($o.AlsoEdge) { 'a Chromium (Google Chrome) CVE; Microsoft Edge is affected too' } elseif ($msTitle) { 'a Microsoft CVE without a KB (cloud or app fix: see the link)' } else { 'not a Microsoft CVE' })
    $other = -not $o.Kbs -and $o.Source -ne 'Microsoft'; $notChrome = $false
    if ($other) {
        # 3. The official CVE record (the vendor writes it: product, affected versions, weakness)
        if ($Step) { & $Step $null 'CVE.org' 'reading the official CVE record' }
        try {
            $rec = Get-CveOrgRecord $Cve
            if ($rec) {
                $o.Source = 'CVE.org'
                if ($rec.Description) { $o.Title = $rec.Description }
                $h2 = Find-CveProductHint "$($rec.Vendor) $($rec.Product) $($rec.Description) $(@($rec.Links) -join ' ')"
                if ($rec.Product -and -not ($h2 -and $h2.Std -eq 'Chrome')) { $notChrome = $true }
                if ($h2) { $hint = $h2 } elseif ($rec.Product) { $o.Vendor = $rec.Vendor; $o.Product = $(if ($rec.Vendor -and $rec.Product -notmatch [regex]::Escape($rec.Vendor)) { "$($rec.Vendor) $($rec.Product)" } else { $rec.Product }) }
                if ($rec.Fixed) { $o.FixedVersion = $rec.Fixed }
                $o.Affected = $rec.Affected; $o.Weakness = $rec.Cwe
                if ($rec.Score) { $o.Score = $rec.Score; $o.Severity = $rec.Severity }
                & $addLinks $rec.Links
            }
            & $say ([bool]$rec) 'CVE.org' $(if (-not $rec) { 'no record yet' } elseif ($o.FixedVersion) { "$($rec.Vendor) $($rec.Product): fixed in $($o.FixedVersion)" } else { "$($rec.Vendor) $($rec.Product)".Trim() })
        } catch { $m = $_.Exception.Message; if ($m -match 'not found') { & $say $false 'CVE.org' 'not published yet' } else { $errs.Add("CVE.org: $m"); & $say $false 'CVE.org' $m } }
        & $setProduct $hint
        # 4. The vendor's own release notes: Google Chrome, unless the official CVE record names another product
        #    (Chrome fixes many CVEs a week, and the feed answers in a second; the web guess alone does not decide).
        if (-not $notChrome) {
            if ($Step) { & $Step $null 'Vendor: Google Chrome Releases' 'is it in a Chrome security fix?' }
            try {
                $cr = Get-ChromeReleaseFix $Cve
                if ($cr) {
                    & $setProduct (Find-CveProductHint 'chromereleases.googleblog.com Google Chrome')
                    $o.Source = 'Google Chrome Releases'
                    if (-not $o.Title -or $o.Title -match '^\s*$') { $o.Title = "$($cr.What) in Google Chrome." }
                    if (-not $o.Severity) { $o.Severity = $cr.Severity }
                    if ($cr.Fixed -and (-not $o.FixedVersion -or (Compare-AppVersion $cr.Fixed $o.FixedVersion) -gt 0)) { $o.FixedVersion = $cr.Fixed }
                    $o.Platforms = $cr.Platforms
                    if (-not $o.Affected -and $cr.Fixed) { $o.Affected = "Google Chrome before $($cr.Fixed)" }
                    if (-not $o.Weakness) { $o.Weakness = $cr.What }
                    $l2 = @($cr.Url, $cr.Bug) + $links.ToArray(); $links.Clear(); & $addLinks $l2
                }
                & $say ([bool]$cr) 'Vendor: Google Chrome Releases' $(if ($cr) { "$($cr.Severity): $($cr.What); fixed in Chrome $($cr.Fixed) ($($cr.Post), $($cr.Date))" } else { 'not in the Chrome release notes' })
            } catch { $errs.Add("Google Chrome Releases: $($_.Exception.Message)"); & $say $false 'Vendor: Google Chrome Releases' $_.Exception.Message }
        }
        # 5. NVD (when the fixed version is still unknown)
        if (-not $o.FixedVersion) {
            if ($Step) { & $Step $null 'NVD' 'asking for the fixed version' }
            try {
                $rec = Get-NvdCve $Cve
                if ($rec) {
                    if (-not $o.Source -or $o.Source -eq 'CVE.org') { $o.Source = 'NVD' }
                    $d = [string](@($rec.descriptions | Where-Object { $_.lang -eq 'en' })[0].value); if ($d -and -not $o.Title) { $o.Title = $d }
                    if (-not $o.Score) {
                        foreach ($k in 'cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2') {
                            $m = @($rec.metrics.$k)[0]
                            if ($m) { $o.Score = '{0:0.0}' -f [double]$m.cvssData.baseScore; $o.Severity = [string](@(@([string]$m.cvssData.baseSeverity, [string]$m.baseSeverity) | Where-Object { $_ })[0]); break }
                        }
                        if ($o.Severity) { $o.Severity = (Get-Culture).TextInfo.ToTitleCase($o.Severity.ToLower()) }
                    }
                    if ($rec.cisaExploitAdd) { $o.Exploited = $true }
                    $f = Read-NvdFix $rec
                    & $addLinks @($f.Links | Select-Object -First 6)
                    if ($f.Fixed) { $o.FixedProduct = $f.Fixed.Product; $o.FixedVersion = $f.Fixed.Version; if (-not $o.Product) { $o.Vendor = $f.Fixed.Vendor; $o.Product = $f.Fixed.Product } }
                    elseif (-not $o.Product) {
                        $cpe = @(@($rec.configurations) | ForEach-Object { $_.nodes } | ForEach-Object { $_.cpeMatch } | Where-Object { $_.vulnerable } | ForEach-Object { ([string]$_.criteria).Split(':') } | Select-Object -First 5)
                        if ($cpe.Count -ge 5) { $o.Vendor = $cpe[3]; $o.Product = ($cpe[4] -replace '_', ' ') }
                    }
                    if (-not $hint) { $hint = Find-CveProductHint "$($o.Vendor) $($o.Product) $($o.Title) $(@($f.Links) -join ' ')"; if ($hint -and -not $o.AppStd) { $o.AppStd = [string]$hint.Std; $o.Site = $hint.Site; $o.Browser = $hint.Browser } }
                }
                & $say ([bool]$rec) 'NVD' $(if ($o.FixedVersion -and $rec) { "fixed in $($o.Product) $($o.FixedVersion)" } elseif ($rec) { 'found, no fixed version' } else { 'not found' })
            } catch { $errs.Add("NVD: $($_.Exception.Message)"); & $say $false 'NVD' $_.Exception.Message }
        }
        # 6. OSV (only for the description / product when nothing above had them)
        if (-not $o.Title -or -not $o.Product) {
            if ($Step) { & $Step $null 'OSV' 'open source vulnerability database' }
            try {
                $os = Get-OsvCve $Cve
                if ($os) {
                    if (-not $o.Title) { $o.Title = $os.Summary }
                    if (-not $o.Product) { $h3 = Find-CveProductHint "$($os.Summary) $(@($os.Packages) -join ' ') $(@($os.Links) -join ' ')"; if ($h3) { & $setProduct $h3 } elseif ($os.Packages) { $o.Product = @($os.Packages)[0] } }
                    & $addLinks $os.Links
                    if (-not $o.Source) { $o.Source = 'OSV' }
                }
                & $say ([bool]$os) 'OSV' $(if ($os) { "$(@($os.Packages) -join ', ')" } else { 'not found' })
            } catch { & $say $false 'OSV' $_.Exception.Message }
        }
    }
    # 7. CISA KEV
    if ($Step) { & $Step $null 'CISA KEV' 'is it exploited in the wild?' }
    try {
        $k = (Get-KevIndex)[$Cve]
        if ($k) { $o.Exploited = $true; $o.KevDue = [string]$k.dueDate; $o.KevAction = [string]$k.requiredAction; if (-not $o.Product) { $o.Vendor = [string]$k.vendorProject; $o.Product = [string]$k.product } }
        & $say ([bool]$k) 'CISA KEV' $(if ($k) { "exploited; fix by $($k.dueDate)" } else { 'not in the list' })
    } catch { $errs.Add("CISA KEV: $($_.Exception.Message)"); & $say $false 'CISA KEV' $_.Exception.Message }
    # A product found only by the web search: still say which product and send the user to its latest version.
    if (-not $o.Product -and $hint) { & $setProduct $hint }
    if (-not $o.AppStd -and $o.Product) { $h4 = Find-CveProductHint "$($o.Product) $($o.Product)"; if ($h4) { $o.AppStd = [string]$h4.Std; $o.Site = $h4.Site; $o.Browser = $h4.Browser } }
    # 8. free AI, then your AI API: only when nothing above says what fixes it (same chain as Find fix in the Tenable window).
    if (-not $o.Kbs -and -not $o.FixedVersion -and -not $o.KevAction -and -not $o.AppStd -and $Settings -and (Get-Command Find-VulnFixChain -ErrorAction SilentlyContinue)) {
        if ($Step) { & $Step $null 'AI' 'nothing found yet: asking the free AI, then your AI API' }
        try {
            $v = [pscustomobject]@{ PluginId = ''; Name = "$Cve $($o.Title)".Trim(); CveText = $Cve; Solution = ''; Synopsis = [string]$o.Title; Description = [string]$o.Title; Severity = [string]$o.Severity; Hosts = @(); Output = '' }
            $s2 = $Settings.PSObject.Copy(); $s2.FreeSources = $false
            $f = Find-VulnFixChain $v $s2 @() @() @{} { param($l) }
            foreach ($t in @($f.Sources | Where-Object { $_.Source -match '^[23]\. ' })) { & $say $t.Ok $t.Source $t.Detail }
            # KB numbers from AI are not used: only Microsoft (MSRC) confirms KBs.
            if ($f.Type -ne 'Manual' -and $f.Action) { $o.AiFix = [string]$f.Action; $o.AiSource = [string]$f.Source; if (-not $o.Source) { $o.Source = 'AI' } }
        } catch { & $say $false 'AI' $_.Exception.Message }
    }
    if (-not $o.Source -and ($o.Product -or $o.WebLinks)) { $o.Source = 'Web search' }
    & $addLinks $o.WebLinks
    $o.Links = @($links | Select-Object -First 10)
    $o.Trail = $trail.ToArray()
    if (-not $o.Source -and -not $errs.Count) { $o.Source = 'Not found' }
    $o.Errors = @($errs)
    try { $o.Explain = Get-CveExplanation $o } catch { $o.Explain = "Could not build the explanation: $($_.Exception.Message)" }
    $o
}

# Whole lookup (background runspace of the modern window). $Sync.CveResult = one object per CVE,
# $Sync.CveItems = the Microsoft Update Catalog entries of their KBs (x64, ready for the Windows updates page).
function Start-CveLookupRun([hashtable]$Sync, [string[]]$Cves, [string]$TargetFolder, [string]$LogFolder, [bool]$Catalog = $true) {
    $script:Sync = $Sync; $script:TargetFolder = $TargetFolder
    $out = New-Object System.Collections.Generic.List[object]; $items = New-Object System.Collections.Generic.List[object]
    try {
        $logDir = if ($LogFolder) { $LogFolder } elseif ($TargetFolder) { Join-Path $TargetFolder 'Logs' } else { Get-CptDataFolder 'Logs' }
        New-Item -ItemType Directory -Force -Path $logDir | Out-Null
        $script:LogFile = Join-Path $logDir ("CveLookup_{0:yyyy-MM-dd_HHmmss}.log" -f (Get-Date)); $Sync.LogFile = $script:LogFile
        # Progress: every source of every CVE is a step (search engines, Microsoft, NVD, CISA, AI).
        $ai0 = $null; try { $ai0 = Get-AiSettings } catch { }
        $per = $script:CveWebEngines.Count + $(if ($ai0 -and $ai0.SearxUrl) { 1 } else { 0 }) + 7; $ci = 0
        $Sync.Steps = @($Cves).Count * $per + $(if ($Catalog) { 1 } else { 0 })
        Set-Status 'Starting the lookup'
        foreach ($c in @($Cves)) {
            Assert-NotCancelled
            $ai = $null; try { $ai = Get-AiSettings } catch { }
            $ci++
            $i = Find-CveInfo $c $ai {
                param($ok, $src, $detail)
                if ($null -eq $ok) {
                    Assert-NotCancelled
                    $type = Get-CveSourceType $src
                    $Sync.Where = "$type - $($src -replace '^Web: ', '')"
                    Set-Status "$c ($ci of $(@($Cves).Count)): $($Sync.Where): $detail"
                } else {
                    $Sync.Step = [Math]::Min($Sync.Step + 1, $ci * $per)
                    Write-Log "$($c): [$(Get-CveSourceType $src)] $($src -replace '^Web: ', ''): $detail" $(if ($ok) { 'OK' } else { 'INFO' })
                }
            }
            $out.Add($i)
            $what = if ($i.Kbs) { "Microsoft: $(@($i.Kbs).Count) update(s) ($((@($i.Kbs) | Select-Object -First 4) -join ', ')$(if (@($i.Kbs).Count -gt 4) { ', ...' }))" } elseif ($i.FixedVersion) { "$($i.Product): fixed in version $($i.FixedVersion)" } elseif ($i.AppStd -or ($i.Product -and $i.Source -eq 'Web search')) { "$($i.Product): update to the latest version (fixed version not published yet)" } elseif ($i.AiFix) { "AI ($($i.AiSource)): $($i.AiFix)" } elseif ($i.Source -eq 'Not found') { 'not found by the web search, Microsoft, NVD, CISA or AI' } else { "$($i.Product) $(if ($i.Links) { '(see the vendor advisory)' })".Trim() }
            Write-Log "$($c): $what$(if ($i.Exploited) { '; EXPLOITED in the wild' })" $(if ($i.Errors) { 'WARN' } elseif ($i.Source -eq 'Not found') { 'WARN' } else { 'OK' })
            foreach ($e in $i.Errors) { Write-Log "$($c): $e" 'WARN' }
            $Sync.Step = $ci * $per   # sources that were not needed (NVD after Microsoft, AI after a fix) count as done
        }
        if ($Catalog) {
            $Sync.Where = 'Microsoft Update Catalog - downloads'
            $kbs = @($out | ForEach-Object { $_.Kbs } | Where-Object { $_ } | Select-Object -Unique | Select-Object -First 30)   # Microsoft-confirmed KBs only
            $n = 0
            foreach ($kb in $kbs) {
                Assert-NotCancelled
                $n++; Set-Status "$($kb): finding the download in the Microsoft Update Catalog ($n of $($kbs.Count))"
                $cv = @($out | Where-Object { $_.Kbs -contains $kb })
                try {
                    $hits = @(Search-MsCatalog $kb | Where-Object { $_.KB -eq $kb -and -not (Test-CatalogNot $_.Title) -and $_.Title -notmatch '(?i)\bx86\b|32-bit|ARM64' } | Sort-Object Date -Descending | Select-Object -First 12)
                    foreach ($h in $hits) {
                        $prod = (($h.Products -split ',')[0]).Trim(); if (-not $prod) { $prod = 'Microsoft' }
                        $sev = @($cv | ForEach-Object Severity | Sort-Object { [int]$script:CveRank[$_] } -Descending)[0]
                        $items.Add([pscustomobject]@{ Group = $prod; Name = $prod; KB = $kb; Title = $h.Title; Version = $kb; Date = $h.Date; Size = $h.Size; CatalogId = $h.Id; Urls = $null; Sha512 = $null; Kind = 'catalog'
                            Severity = [string]$sev; Cves = (@($cv | ForEach-Object Cve) -join ', '); CveCount = $cv.Count; Exploited = [bool]@($cv | Where-Object Exploited).Count
                            SeverityText = "$sev ($($cv.Count) CVE$(if ($cv.Count -ne 1) { 's' }) looked up)"; Downloaded = $false })
                    }
                    if (-not $hits) { Write-Log "$($kb): no x64 download in the Microsoft Update Catalog (it may be an Office / Click-to-Run or cloud fix: see the Microsoft link)" 'WARN' }
                } catch { Write-Log "$($kb): $($_.Exception.Message)" 'WARN' }
            }
            if ($TargetFolder) { foreach ($i in $items) { try { $i.Downloaded = [bool](Test-WindowsUpdateDownloaded $i) } catch { } } }
            $Sync.Step++
        }
        $Sync.Status = if ($Sync.Cancel) { 'Cancelled' } elseif (@($out | Where-Object { $_.Errors }).Count) { 'Finished with errors' } else { 'Finished' }
    } catch {
        if ($Sync.Cancel) { $Sync.Status = 'Cancelled'; Write-Log "Search stopped by you; $($out.Count) CVE(s) done" 'WARN' }
        else { $Sync.Status = "Failed: $($_.Exception.Message)"; Write-Log $_.Exception.Message 'ERROR' }
    } finally {
        $Sync.Where = ''
        $Sync.CveResult = @($out.ToArray()); $Sync.CveItems = @($items.ToArray())
        $Sync.Done = $true
    }
}
