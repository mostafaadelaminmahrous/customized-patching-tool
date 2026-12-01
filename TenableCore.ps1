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

$script:VulnStatePath = Join-Path $PSScriptRoot 'vulnerabilities.json'
$script:VulnRunsPath = Join-Path $PSScriptRoot 'remediation.json'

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
function New-SchannelTemplate([string]$Title, [string[]]$Protocols, [string[]]$Ciphers) {
    $pList = ($Protocols | ForEach-Object { "'$_'" }) -join ', '
    $cList = ($Ciphers | ForEach-Object { "'$_'" }) -join ', '
    $detect = $script:RegHelper + @"

`$bad = @()
foreach (`$p in @($pList)) { if (`$p) { `$v = Get-RegValue "SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\`$p\Server" 'Enabled'; if (`$v -ne 0) { `$bad += "`$p server enabled" } } }
foreach (`$c in @($cList)) { if (`$c) { `$v = Get-RegValue "SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\`$c" 'Enabled'; if (`$v -ne 0) { `$bad += "`$c enabled" } } }
if (`$bad) { "AFFECTED: `$(`$bad -join ', ')"; exit 1 }
'NOT AFFECTED'; exit 0
"@
    $fix = $script:RegHelper + @"

foreach (`$p in @($pList)) { if (`$p) { foreach (`$side in 'Server', 'Client') {
    Set-RegValue "SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\`$p\`$side" 'Enabled' 0
    Set-RegValue "SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\`$p\`$side" 'DisabledByDefault' 1 } } }
foreach (`$c in @($cList)) { if (`$c) { Set-RegValue "SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\`$c" 'Enabled' 0 } }
'$($Title): done. A restart is needed before it takes effect.'
exit 3010
"@
    @{ Detect = $detect; Fix = $fix; Reboot = $true }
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
       Fix = $script:RegHelper + @'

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
       Fix = $script:RegHelper + @'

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
       Fix = $script:RegHelper + @'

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
       Fix = @'
$n = 0
foreach ($s in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
    $p = (Get-ItemProperty -LiteralPath $s.PSPath -Name ImagePath -ErrorAction SilentlyContinue).ImagePath
    if ($p -and $p -notmatch '^\s*"' -and $p -match '^\s*(?<exe>[^"]*?\.exe)(?<rest>.*)$' -and $Matches.exe -match ' ' -and $Matches.exe -notmatch '^\s*(\\\?\?\\|\\SystemRoot|%)') {
        $new = '"' + $Matches.exe.Trim() + '"' + $Matches.rest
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
    Reboot = $true; Note = 'Old clients and apps that only speak TLS 1.0/1.1 (old SQL clients, old .NET apps) stop connecting. Test on the pilot first.'; Detect = $t.Detect; Fix = $t.Fix }
$t = New-SchannelTemplate 'SSL 2.0/3.0 off' @('SSL 2.0', 'SSL 3.0') @()
$script:VulnTemplates += @{ Key = 'ssl-legacy'; Ids = @('20007', '78479'); Match = 'SSL Version 2 and 3|SSLv3|POODLE'; Type = 'Disable protocol'; Action = 'Turn off SSL 2.0 and SSL 3.0 (SCHANNEL)'
    Reboot = $true; Note = ''; Detect = $t.Detect; Fix = $t.Fix }
$t = New-SchannelTemplate 'Triple DES off' @() @('Triple DES 168')
$script:VulnTemplates += @{ Key = 'sweet32'; Ids = @('42873'); Match = 'SWEET32|Medium Strength Cipher'; Type = 'Config hardening'; Action = 'Turn off the Triple DES cipher (SWEET32)'
    Reboot = $true; Note = 'Very old clients (Windows XP / Server 2003) may no longer connect.'; Detect = $t.Detect; Fix = $t.Fix }
$t = New-SchannelTemplate 'RC4 off' @() @('RC4 128/128', 'RC4 64/128', 'RC4 56/128', 'RC4 40/128')
$script:VulnTemplates += @{ Key = 'rc4'; Ids = @('65821'); Match = '\bRC4\b'; Type = 'Config hardening'; Action = 'Turn off the RC4 ciphers'
    Reboot = $true; Note = ''; Detect = $t.Detect; Fix = $t.Fix }
Remove-Variable t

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

# Finds the fix for one vulnerability without any API. $Products: the tool's products (Key, AppName, Pattern, Version)
# and $SccmApps: application names in SCCM (to deliver an upgrade). Returns a fix object.
function Find-VulnFix($Vuln, $Products = @(), $SccmApps = @()) {
    $text = "$($Vuln.Name)`n$($Vuln.Solution)`n$($Vuln.Synopsis)"
    $sources = New-Object System.Collections.Generic.List[object]
    $src = { param($ok, $name, $detail) $sources.Add([pscustomobject]@{ Ok = [bool]$ok; Source = $name; Detail = $detail }) }
    if ($Vuln.Solution) { & $src $true 'Tenable Solution field' (($Vuln.Solution -split "`n")[0].Trim()) }
    $fix = [pscustomobject]@{ PluginId = $Vuln.PluginId; Type = 'Manual'; Action = ''; Detect = ''; Fix = ''; Kbs = @(); App = ''; AppPattern = ''; FixedVersion = ''
        Reboot = $false; Note = ''; Confidence = 'Needs review'; Source = 'Built-in'; Sources = $sources }

    # 1. A template from the library (by plugin ID first, then by name).
    $tpl = @($script:VulnTemplates | Where-Object { $_.Ids -contains [string]$Vuln.PluginId })[0]
    if (-not $tpl) { $tpl = @($script:VulnTemplates | Where-Object { $Vuln.Name -match $_.Match })[0] }
    if ($tpl) {
        $fix.Type = $tpl.Type; $fix.Action = $tpl.Action; $fix.Detect = $tpl.Detect; $fix.Fix = $tpl.Fix; $fix.Reboot = $tpl.Reboot; $fix.Note = $tpl.Note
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
        $fix.Detect = New-KbDetect $kbs; $fix.Reboot = $true; $fix.Confidence = 'High'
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
    $fix.Action = 'Read the Tenable solution, or use Copy prompt to ask Claude'
    $fix
}

# The text for Claude (browser, no API): vulnerability details only, never hosts or IPs.
function New-VulnPrompt($Vuln) {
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

Check the vendor's official guidance online, then give me exactly two Windows PowerShell 5.1 scripts that run as SYSTEM without any user interaction:

1. A detection script in a code block marked ``````detect``````: it prints one line and exits 1 when this server is affected, or prints one line and exits 0 when it is not.
2. A fix script in a code block marked ``````fix``````: it applies the vendor's fix, is safe to run twice, prints what it did, and exits 0 (or 3010 when a restart is needed). Do not restart the server.

After the two blocks, list in a few lines: the source you used, what could break, and whether a restart is needed.
"@ -replace '``````', '```'
}
# Reads the detect/fix code blocks from Claude's answer (pasted back).
function Read-VulnScriptsFromText([string]$Text) {
    $r = @{ Detect = ''; Fix = '' }
    foreach ($m in [regex]::Matches($Text, '```(?<tag>[\w\-]*)\s*\r?\n(?<code>[\s\S]*?)```')) {
        $tag = $m.Groups['tag'].Value.ToLower(); $code = $m.Groups['code'].Value.TrimEnd()
        if ($tag -match 'detect' -and -not $r.Detect) { $r.Detect = $code }
        elseif ($tag -match 'fix|remed' -and -not $r.Fix) { $r.Fix = $code }
    }
    if (-not $r.Detect -and -not $r.Fix) {
        $blocks = @([regex]::Matches($Text, '```[\w\-]*\s*\r?\n([\s\S]*?)```') | ForEach-Object { $_.Groups[1].Value.TrimEnd() })
        if ($blocks.Count -ge 2) { $r.Detect = $blocks[0]; $r.Fix = $blocks[1] }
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
    param($S)   # AppName, ContentFolder, Detect, Reboot, DPGroup, Folder
    $ErrorActionPreference = 'Stop'
    $out = New-Object System.Collections.Generic.List[string]
    if (Get-CMApplication -Name $S.AppName -Fast) { $out.Add("Application '$($S.AppName)' already exists, reused"); return $out }
    New-CMApplication -Name $S.AppName -Publisher 'Customized Patching Tool' -SoftwareVersion (Get-Date -Format 'yyyy.MM.dd') -Description "Vulnerability fix created by Customized Patching Tool on $(Get-Date -Format 'yyyy-MM-dd')" -AutoInstall $true | Out-Null
    $p = @{ ApplicationName = $S.AppName; DeploymentTypeName = "$($S.AppName) - script"; ContentLocation = $S.ContentFolder
            InstallCommand = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File fix.ps1'; InstallationBehaviorType = 'InstallForSystem'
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
                    # SCCM script detection: "installed" when the script writes something and exits 0 = not affected.
                    $detect = @"
`$ErrorActionPreference = 'SilentlyContinue'
`$f = Join-Path `$env:TEMP ('cpt-detect-' + [guid]::NewGuid().ToString('n') + '.ps1')
Set-Content -LiteralPath `$f -Encoding UTF8 -Value @'
$($it.Fix.Detect -replace "(?m)^'@", " '@")
'@
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File `$f | Out-Null
`$code = `$LASTEXITCODE
Remove-Item -LiteralPath `$f -Force
if (`$code -eq 0) { 'Not affected' }
"@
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
function Invoke-ClaudeVulnFix($Vuln, [string]$ApiKey, [string]$Model = 'claude-opus-5-5', [bool]$WebSearch = $true) {
    if (-not $ApiKey) { throw 'No Claude API key. Set it with "Claude API...".' }
    $prompt = New-VulnPrompt $Vuln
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
    $p = Read-VulnScriptsFromText $all
    if (-not $p.Detect -and -not $p.Fix) { throw 'Claude''s answer has no detect and fix code blocks. Try again, or use Copy prompt.' }
    $notes = ([regex]::Replace($all, '```[\s\S]*?```', '')).Trim()
    foreach ($u in [regex]::Matches($notes, 'https?://[^\s\)\]>"]+')) { $x = $u.Value.TrimEnd('.', ',', ';', ':'); if (-not $urls.Contains($x)) { [void]$urls.Add($x) } }
    $sources = New-Object System.Collections.ArrayList
    [void]$sources.Add([pscustomobject]@{ Ok = $true; Source = 'Claude (API)'; Detail = "$served, $inTok input + $outTok output tokens$(if ($WebSearch) { ', with web search' })" })
    foreach ($u in @($urls | Select-Object -First 6)) { [void]$sources.Add([pscustomobject]@{ Ok = $true; Source = 'Source'; Detail = $u }) }
    if ($notes.Length -gt 1200) { $notes = $notes.Substring(0, 1200) + ' ...' }
    [pscustomobject]@{ PluginId = $Vuln.PluginId; Type = 'Script'; Action = 'Run the fix script from Claude (application in SCCM)'; Detect = $p.Detect; Fix = $p.Fix; Kbs = @(); App = ''; AppPattern = ''; FixedVersion = ''
        Reboot = ($p.Fix -match 'exit\s+3010'); Note = ($notes -replace '\s+', ' '); Confidence = 'Needs review'; Source = 'Claude (API)'; Sources = @($sources) }
}
