# DetectionCore.ps1 - SCCM detection methods: choose, preview, test and fix them.
# Dot-sourced by SccmCore.ps1 (so the Publish to SCCM screen, the scheduled run and the tests all have it).
#
# A detection rule is a small hashtable (saved as JSON, one per app, in detection-rules.json):
#   Type Auto        what the tool did before: MSI = product code made by SCCM, EXE = the built-in rule
#   Type MsiCode     ProductCode, CheckVersion (and Operator + Version on the MSI ProductVersion)
#   Type File        Path, File, Operator, Version (file version), Is64
#   Type FileExists  Path, File (empty = the folder Path itself), Is64
#   Type Registry    Hive, Key, ValueName (empty = key exists), DataType Version|String|Integer,
#                    Operator (Exists = the value exists), Value, Is64
#   Type Arp         Programs and Features entry: Name, Match Exact|StartsWith|Contains, Version (empty = any), Publisher
#   Type Script      Text (PowerShell; prints something and exits 0 = installed), Language
#   Type Multi       Connector And|Or, Rules (several rules of the types above)
# A Version or Value may contain {version}: it becomes the downloaded version when publishing
# ({update} = the update number of versions like 8u471, for Oracle Java 8 paths).
#
# How SCCM evaluates a rule is copied in $DetectionProbe, which runs on this PC or on any device
# through PowerShell remoting, so a rule can be tested before it goes to SCCM.

$script:DetectionTypes = [ordered]@{
    Auto       = 'Automatic'
    MsiCode    = 'MSI product code'
    File       = 'File version'
    FileExists = 'File or folder exists'
    Registry   = 'Registry value'
    Arp        = 'Programs and Features entry'
    Script     = 'PowerShell script'
}
$script:DetectionOperators = [ordered]@{ GreaterEquals = '≥'; IsEquals = '='; GreaterThan = '>'; LessEquals = '≤'; LessThan = '<'; NotEquals = '≠' }
$script:DetectionOperatorNames = [ordered]@{ GreaterEquals = 'Greater than or equal'; IsEquals = 'Equals'; GreaterThan = 'Greater than'; LessEquals = 'Less than or equal'; LessThan = 'Less than'; NotEquals = 'Not equal' }
# Apps that update themselves between deployments: their MSI product code changes, so a product-code
# rule says "not installed" after the app updated itself, and SCCM installs it again (or reports failures).
$script:SelfUpdatingApps = 'Chrome|Edge|Firefox|Zoom|Teams|Webex|Brave|Opera|Vivaldi|Slack|Dropbox|Spotify|OneDrive|Discord|Notion|Postman|Thunderbird'

# ---------------------------------------------------------------- saved rules (one per app)
function Get-DetectionRulesPath {
    $dir = if (Get-Command Get-CptDataFolder -ErrorAction SilentlyContinue) { Get-CptDataFolder } elseif ($env:CPT_DATA) { $env:CPT_DATA } else { $PSScriptRoot }
    Join-Path $dir 'detection-rules.json'
}
# A rule from JSON (PSCustomObject) or a hashtable, as a plain hashtable (Rules inside too).
function ConvertTo-DetectionRule($Rule) {
    if ($null -eq $Rule) { return $null }
    $h = [ordered]@{}
    if ($Rule -is [Collections.IDictionary]) { foreach ($k in @($Rule.Keys)) { $h[[string]$k] = $Rule[$k] } }
    else { foreach ($p in $Rule.PSObject.Properties) { $h[$p.Name] = $p.Value } }
    if ($h.Contains('Rules') -and $h.Rules) {
        # One rule alone must not be taken apart (@() would list the entries of an ordered dictionary).
        $list = if ($h.Rules -is [Collections.IDictionary]) { , $h.Rules } else { $h.Rules }
        $h.Rules = [object[]]@(foreach ($x in $list) { , (ConvertTo-DetectionRule $x) })
    }
    if ($h.Contains('LastTest') -and $h.LastTest -and $h.LastTest -isnot [Collections.IDictionary]) { $h.LastTest = ConvertTo-DetectionRule $h.LastTest }
    $h
}
function Read-DetectionRules {
    $p = Get-DetectionRulesPath
    $all = [ordered]@{}
    if (Test-Path -LiteralPath $p) {
        try {
            $j = Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($x in $j.PSObject.Properties) { $all[$x.Name] = ConvertTo-DetectionRule $x.Value }
        } catch { }
    }
    $all
}
function Get-DetectionRule([string]$Product) {
    $all = Read-DetectionRules
    if ($all.Contains($Product)) { $all[$Product] } else { $null }
}
function Save-DetectionRule([string]$Product, $Rule) {
    $all = Read-DetectionRules
    if ($null -eq $Rule -or ([string](ConvertTo-DetectionRule $Rule).Type) -in '', 'Auto') {
        # Automatic: keep only the last test result.
        $last = if ($all.Contains($Product)) { $all[$Product].LastTest } else { $null }
        if ($last) { $all[$Product] = [ordered]@{ Type = 'Auto'; LastTest = $last } } else { $all.Remove($Product) }
    } else {
        $r = ConvertTo-DetectionRule $Rule
        if (-not $r.Contains('LastTest') -and $all.Contains($Product) -and $all[$Product].LastTest -and [string]$all[$Product].LastTest.Key -eq (Get-DetectionKey $r)) { $r.LastTest = $all[$Product].LastTest }
        $r.Changed = (Get-Date).ToString('yyyy-MM-dd HH:mm')
        $all[$Product] = $r
    }
    $all | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Get-DetectionRulesPath) -Encoding UTF8
}
# Remembers the last test of an app's rule (shown in the Publish list and checked by Pre-flight).
function Save-DetectionTest([string]$Product, $Rule, $Rows) {
    $all = Read-DetectionRules
    $r = if ($all.Contains($Product)) { $all[$Product] } else { [ordered]@{ Type = 'Auto' } }
    $rows = @($Rows)
    $r.LastTest = [ordered]@{
        When = (Get-Date).ToString('yyyy-MM-dd HH:mm'); Key = (Get-DetectionKey $Rule)
        Detected = @($rows | Where-Object Detected | ForEach-Object Device) -join ', '
        NotDetected = @($rows | Where-Object { -not $_.Detected -and -not $_.Error } | ForEach-Object Device) -join ', '
        Errors = @($rows | Where-Object Error | ForEach-Object Device) -join ', '
    }
    $all[$Product] = $r
    $all | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Get-DetectionRulesPath) -Encoding UTF8
}
# What makes two rules the same (a test result belongs to the rule it tested).
function Get-DetectionKey($Rule) {
    $r = ConvertTo-DetectionRule $Rule
    if (-not $r) { return '' }
    $c = [ordered]@{}
    foreach ($k in @($r.Keys | Sort-Object)) { if ($k -notin 'LastTest', 'Changed', 'LogicalNames', 'Source') { $c[$k] = $r[$k] } }
    if ($c.Contains('Rules')) { $c.Rules = @(@($c.Rules) | ForEach-Object { Get-DetectionKey $_ }) }
    $c | ConvertTo-Json -Depth 8 -Compress
}

# ---------------------------------------------------------------- versions and text
function ConvertTo-DetectionVersion([string]$Version) {
    if (Get-Command ConvertTo-DetectVersion -ErrorAction SilentlyContinue) { return ConvertTo-DetectVersion $Version 4 }
    $v = (($Version -split '[^\d]+' | Where-Object { $_ } | Select-Object -First 4 | ForEach-Object { [long]$_ }) -join '.')
    if ($v -notmatch '\.') { $v += '.0' }
    $v
}
# The rule for one version: {version} replaced, Automatic left as it is.
function Resolve-DetectionRule($Rule, [string]$Version) {
    $r = ConvertTo-DetectionRule $Rule
    if (-not $r) { return $null }
    $v = if ($Version) { ConvertTo-DetectionVersion $Version } else { '' }
    $upd = if ($Version -match '\du(\d+)') { $Matches[1] } else { '' }      # Oracle Java 8: 8u471 -> {update} = 471
    foreach ($k in 'Version', 'Value', 'Text', 'Path', 'File', 'Key', 'Name') {
        if ($r.Contains($k) -and $r[$k] -is [string] -and $r[$k] -match '\{version\}') {
            if (-not $v) { throw "The rule uses {version} but there is no version to put in" }
            $r[$k] = $r[$k].Replace('{version}', $v)
        }
        if ($r.Contains($k) -and $r[$k] -is [string] -and $r[$k] -match '\{update\}') {
            if (-not $upd) { throw "The rule uses {update} but the version '$Version' has no update number (like 8u471)" }
            $r[$k] = $r[$k].Replace('{update}', $upd)
        }
    }
    if ($r.Rules) { $r.Rules = [object[]]@(foreach ($x in $r.Rules) { , (Resolve-DetectionRule $x $Version) }) }
    $r.Remove('LastTest'); $r.Remove('Changed')
    $r
}
function Get-DetectionOpSign([string]$Op) { if ($script:DetectionOperators.Contains($Op)) { $script:DetectionOperators[$Op] } elseif ($Op) { $Op } else { '≥' } }
function Get-DetectionPathText($r) { $p = ([string]$r.Path).TrimEnd('\'); if ($r.File) { "$p\$($r.File)" } else { $p } }
# Short text for the list: @(title, detail).
function Get-DetectionSummary($Rule) {
    $r = ConvertTo-DetectionRule $Rule
    if (-not $r) { return @('Automatic', '') }
    $bits = if ($r.Is64 -eq $false -and $r.Type -in 'File', 'FileExists', 'Registry') { ' (32-bit view)' } else { '' }
    switch ([string]$r.Type) {
        'MsiCode' {
            $t = if ($r.CheckVersion) { "MSI product code + version $(Get-DetectionOpSign $r.Operator) $($r.Version)" } else { 'MSI product code' }
            return @($t, [string]$r.ProductCode)
        }
        'File' { return @("File version $(Get-DetectionOpSign $r.Operator) $($r.Version)", "$(Get-DetectionPathText $r)$bits") }
        'FileExists' { return @($(if ($r.File) { 'File exists' } else { 'Folder exists' }), "$(Get-DetectionPathText $r)$bits") }
        'Registry' {
            $hive = if ($r.Hive -and $r.Hive -ne 'LocalMachine') { $r.Hive } else { 'HKLM' }
            if (-not $r.ValueName) { return @('Registry key exists', "$hive\$($r.Key)$bits") }
            if ($r.Operator -eq 'Exists') { return @("Registry value $($r.ValueName) exists", "$hive\$($r.Key)$bits") }
            return @("Registry $($r.ValueName) $(Get-DetectionOpSign $r.Operator) $($r.Value)", "$hive\$($r.Key) ($($r.DataType))$bits")
        }
        'Arp' {
            $m = switch ([string]$r.Match) { 'Exact' { 'exact name' } 'Contains' { 'name contains' } default { 'name starts with' } }
            $t = "Programs and Features: `"$($r.Name)`"$(if ($r.Version) { " $(Get-DetectionOpSign $r.Operator) $($r.Version)" } else { ' (any version)' })"
            return @($t, "$m$(if ($r.Publisher) { ", publisher $($r.Publisher)" }); 64-bit and 32-bit uninstall keys")
        }
        'Script' {
            $first = @(([string]$r.Text -split "`r?`n") | Where-Object { $_.Trim() -and $_.Trim() -notlike '#*' } | Select-Object -First 1)
            $lang = if ($r.Language -and $r.Language -ne 'PowerShell') { "$($r.Language) script" } else { 'PowerShell script' }
            return @($lang, $(if ($first) { [string]$first[0] } else { '(empty)' }))
        }
        'Multi' {
            $parts = @(@($r.Rules) | ForEach-Object { (Get-DetectionSummary $_)[0] })
            return @("$($parts.Count) rules ($(if ($r.Connector -eq 'Or') { 'any' } else { 'all' }) must match)", ($parts -join " $(([string]$r.Connector).ToUpper()) "))
        }
        default { return @('Automatic', [string]$r.Note) }
    }
}

# What is wrong or missing in a rule (it cannot be saved or published like this).
function Get-DetectionErrors($Rule) {
    $r = ConvertTo-DetectionRule $Rule
    $e = @()
    $ver = { param($v) if (-not $v) { 'no version' } elseif ($v -notmatch '\{version\}' -and $v -notmatch '^\d+(\.\d+)*$') { "'$v' is not a version (use numbers and dots, or {version})" } }
    switch ([string]$r.Type) {
        'MsiCode' { if ([string]$r.ProductCode -notmatch '^\{?[0-9A-Fa-f]{8}-([0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}?$') { $e += 'The product code must look like {01234567-89AB-CDEF-0123-456789ABCDEF}' }
                    if ($r.CheckVersion) { $x = & $ver $r.Version; if ($x) { $e += "Version: $x" } } }
        'File' { if (-not $r.Path) { $e += 'No folder' }; if (-not $r.File) { $e += 'No file name' }; $x = & $ver $r.Version; if ($x) { $e += "Version: $x" } }
        'FileExists' { if (-not $r.Path) { $e += 'No folder' } }
        'Registry' {
            if (-not $r.Key) { $e += 'No registry key' }
            if ($r.ValueName -and $r.Operator -ne 'Exists') {
                if ([string]$r.Value -eq '') { $e += 'No value to compare with' }
                elseif ($r.DataType -eq 'Version') { $x = & $ver $r.Value; if ($x) { $e += "Value: $x" } }
                elseif ($r.DataType -eq 'Integer' -and [string]$r.Value -notmatch '^-?\d+$') { $e += 'The value must be a whole number' }
            }
        }
        'Arp' { if (([string]$r.Name).Trim().Length -lt 2) { $e += 'No display name' }; if ($r.Version) { $x = & $ver $r.Version; if ($x) { $e += "Version: $x" } } }
        'Script' { if (-not ([string]$r.Text).Trim()) { $e += 'The script is empty' } }
        'Multi' { if (@($r.Rules).Count -lt 1) { $e += 'No rules' }; foreach ($s in @($r.Rules)) { $e += @(Get-DetectionErrors $s) } }
    }
    @($e)
}

# Known causes of a wrong detection method. $AppName decides "updates itself".
function Get-DetectionWarnings($Rule, [string]$AppName = '') {
    $r = ConvertTo-DetectionRule $Rule
    $w = @()
    if (-not $r) { return @() }
    $self = $AppName -and $AppName -match "\b($script:SelfUpdatingApps)\b"
    $op = [string]$r.Operator
    switch ([string]$r.Type) {
        'Auto' { }
        'MsiCode' {
            if ($self) { $w += "$(($AppName -split '\s+\d')[0]) updates itself: its MSI product code changes, then SCCM says `"not installed`" and installs again. Use File version or Programs and Features with ≥." }
            if ($r.CheckVersion -and $op -eq 'IsEquals') { $w += 'Exact version (=): any newer version counts as not installed. Use ≥.' }
        }
        'File' { if ($op -eq 'IsEquals') { $w += 'Exact version (=): when the app updates itself, SCCM says not installed. Use ≥.' } }
        'FileExists' { if ((Get-DetectionPathText $r) -notmatch '\d+\.\d+') { $w += 'No version check: an older version also counts as installed, so the new version never installs where an old one is. Use File version ≥.' } }
        'Registry' {
            if (-not $r.ValueName -or $op -eq 'Exists') { if ((([string]$r.Key) -notmatch '\d+\.\d+')) { $w += 'No version check: an older version also counts as installed. Compare a version value (for example DisplayVersion ≥).' } }
            elseif ($op -eq 'IsEquals' -and $r.DataType -in 'Version', 'String') { $w += 'Exact value (=): any update breaks it. Use Version ≥.' }
            if ($r.DataType -eq 'String' -and $op -in 'GreaterEquals', 'GreaterThan', 'LessThan', 'LessEquals' -and [string]$r.Value -match '^\d+(\.\d+)+$') { $w += 'Compared as text: "10.0" is smaller than "9.0" as text. Set the data type to Version.' }
            if ($r.Is64 -eq $false -and [string]$r.Key -match '(?i)WOW6432Node') { $w += 'The key already has WOW6432Node and 64-bit is off: SCCM looks under WOW6432Node twice. Remove WOW6432Node from the key.' }
        }
        'Arp' {
            if (([string]$r.Name).Trim().Length -lt 4 -or $r.Match -eq 'Contains') { $w += 'The name is short or "contains": it can match another app too. Test it on a device and make the name longer if needed.' }
            if (-not $r.Version) { $w += 'No version check: an older version also counts as installed.' }
            if ($op -eq 'IsEquals') { $w += 'Exact version (=): any update breaks it. Use ≥.' }
        }
        'Script' {
            if (([string]$r.Text) -notmatch "(?im)^\s*(Write-(Output|Host)|'[^']*'\s*$|`"[^`"]*`"\s*$|return\b|\`$true\b)" -and ([string]$r.Language) -in '', 'PowerShell') { $w += 'The script may never print anything: SCCM counts an app as installed only when the script writes output and exits 0.' }
            if (([string]$r.Text) -match '(?i)Write-Host') { $w += 'Write-Host does not count as output for SCCM in Windows PowerShell 4 and older: use Write-Output or just the text.' }
        }
        'Multi' { foreach ($s in @($r.Rules)) { $w += @(Get-DetectionWarnings $s $AppName) } }
    }
    if ($r.Type -in 'File', 'FileExists' -and $r.Is64 -eq $false -and [string]$r.Path -match '(?i)^%ProgramFiles%') { $w += '64-bit is off: on 64-bit Windows SCCM reads %ProgramFiles% as C:\Program Files (x86). Turn 64-bit on for a 64-bit app.' }
    @($w | Select-Object -Unique)
}

# A better rule for the usual mistakes, or $null. $Version = the app's version in SCCM.
function Get-SuggestedDetectionFix($Rule, [string]$AppName, [string]$Version) {
    $r = ConvertTo-DetectionRule $Rule
    if (-not $r) { return $null }
    $v = if ($Version -and $Version -match '\d') { ConvertTo-DetectionVersion $Version } else { $null }
    $base = ($AppName -replace '\s*\(.*?\)\s*$', '' -replace '\s+v?\d+(\.\d+)+\S*$', '').Trim()
    $self = $AppName -match "\b($script:SelfUpdatingApps)\b"
    switch ([string]$r.Type) {
        'MsiCode' {
            if ($self -and $v -and $base) { return [ordered]@{ Type = 'Arp'; Name = $base; Match = 'StartsWith'; Operator = 'GreaterEquals'; Version = $v } }
            if ($r.CheckVersion -and $r.Operator -eq 'IsEquals') { $n = ConvertTo-DetectionRule $r; $n.Operator = 'GreaterEquals'; return $n }
        }
        'File' { if ($r.Operator -eq 'IsEquals') { $n = ConvertTo-DetectionRule $r; $n.Operator = 'GreaterEquals'; return $n } }
        'FileExists' {
            if ($r.File -and $v -and (Get-DetectionPathText $r) -notmatch '\d+\.\d+') {
                return [ordered]@{ Type = 'File'; Path = $r.Path; File = $r.File; Operator = 'GreaterEquals'; Version = $v; Is64 = [bool]$r.Is64 }
            }
        }
        'Registry' {
            if ((-not $r.ValueName -or $r.Operator -eq 'Exists') -and $v -and [string]$r.Key -match '(?i)\\Uninstall\\') {
                return [ordered]@{ Type = 'Registry'; Hive = $(if ($r.Hive) { $r.Hive } else { 'LocalMachine' }); Key = $r.Key; ValueName = 'DisplayVersion'; DataType = 'Version'; Operator = 'GreaterEquals'; Value = $v; Is64 = [bool]$r.Is64 }
            }
            if ($r.ValueName -and $r.Operator -eq 'IsEquals' -and $r.DataType -in 'Version', 'String' -and [string]$r.Value -match '^\d+(\.\d+)+$') {
                $n = ConvertTo-DetectionRule $r; $n.Operator = 'GreaterEquals'; $n.DataType = 'Version'; return $n
            }
            if ($r.DataType -eq 'String' -and [string]$r.Value -match '^\d+(\.\d+)+$' -and $r.Operator -in 'GreaterEquals', 'GreaterThan') { $n = ConvertTo-DetectionRule $r; $n.DataType = 'Version'; return $n }
            if ($r.Is64 -eq $false -and [string]$r.Key -match '(?i)WOW6432Node\\') { $n = ConvertTo-DetectionRule $r; $n.Key = $r.Key -replace '(?i)WOW6432Node\\', ''; return $n }
        }
        'Arp' {
            if (-not $r.Version -and $v) { $n = ConvertTo-DetectionRule $r; $n.Operator = 'GreaterEquals'; $n.Version = $v; return $n }
            if ($r.Operator -eq 'IsEquals') { $n = ConvertTo-DetectionRule $r; $n.Operator = 'GreaterEquals'; return $n }
        }
    }
    if ($r.Type -in 'File', 'FileExists' -and $r.Is64 -eq $false -and [string]$r.Path -match '(?i)^%ProgramFiles\(x86\)%') {
        # %ProgramFiles(x86)% with 64-bit off is not expanded by a 32-bit SCCM check: use %ProgramFiles%.
        $n = ConvertTo-DetectionRule $r; $n.Path = $r.Path -replace '(?i)^%ProgramFiles\(x86\)%', '%ProgramFiles%'; return $n
    }
    $null
}

# ---------------------------------------------------------------- PowerShell equivalent (preview, script rules, tests)
function ConvertTo-PsLiteral([string]$s) { "'" + $s.Replace("'", "''") + "'" }
function Get-DetectionPsOp([string]$Op) { switch ($Op) { 'IsEquals' { '-eq' } 'NotEquals' { '-ne' } 'GreaterThan' { '-gt' } 'LessThan' { '-lt' } 'LessEquals' { '-le' } default { '-ge' } } }
# The registry path as PowerShell sees it in a 64-bit process ($Is64 = $false: the 32-bit view).
function Get-DetectionRegPath($r) {
    $hive = switch ([string]$r.Hive) { 'CurrentUser' { 'HKCU:' } 'ClassesRoot' { 'Registry::HKEY_CLASSES_ROOT' } 'Users' { 'Registry::HKEY_USERS' } 'CurrentConfig' { 'Registry::HKEY_CURRENT_CONFIG' } default { 'HKLM:' } }
    $k = ([string]$r.Key).Trim('\')
    if ($r.Is64 -eq $false -and $k -match '(?i)^SOFTWARE\\' -and $k -notmatch '(?i)^SOFTWARE\\WOW6432Node') { $k = 'SOFTWARE\WOW6432Node\' + $k.Substring(9) }
    "$hive\$k"
}
function Get-DetectionFilePathExpr($r) {
    $p = Get-DetectionPathText $r
    if ($r.Is64 -eq $false) { $p = $p -replace '(?i)%ProgramFiles%', '%ProgramFiles(x86)%' -replace '(?i)%CommonProgramFiles%', '%CommonProgramFiles(x86)%' }
    "[Environment]::ExpandEnvironmentVariables($(ConvertTo-PsLiteral $p))"
}
# PowerShell that sets $<Var> to $true when the rule matches (one rule; Multi joins several).
function Get-DetectionScriptPart($r, [string]$Var) {
    $L = New-Object System.Collections.Generic.List[string]
    $L.Add("`$$Var = `$false")
    switch ([string]$r.Type) {
        'MsiCode' {
            $code = '{' + ([string]$r.ProductCode).Trim('{', '}').ToUpper() + '}'
            $L.Add("foreach (`$k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$code', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\$code') {")
            if ($r.CheckVersion) { $L.Add("    `$e = Get-ItemProperty -LiteralPath `$k -ErrorAction SilentlyContinue"); $L.Add("    if (`$e -and (V `$e.DisplayVersion) $(Get-DetectionPsOp $r.Operator) [version]'$(ConvertTo-DetectionVersion $r.Version)') { `$$Var = `$true }") }
            else { $L.Add("    if (Test-Path -LiteralPath `$k) { `$$Var = `$true }") }
            $L.Add('}')
        }
        'File' {
            $L.Add("`$f = $(Get-DetectionFilePathExpr $r)")
            $L.Add("if (Test-Path -LiteralPath `$f -PathType Leaf) {")
            $L.Add("    `$i = (Get-Item -LiteralPath `$f).VersionInfo")
            $L.Add("    `$$Var = [version]('{0}.{1}.{2}.{3}' -f `$i.FileMajorPart, `$i.FileMinorPart, `$i.FileBuildPart, `$i.FilePrivatePart) $(Get-DetectionPsOp $r.Operator) [version]'$(ConvertTo-DetectionVersion $r.Version)'")
            $L.Add('}')
        }
        'FileExists' { $L.Add("`$$Var = Test-Path -LiteralPath ($(Get-DetectionFilePathExpr $r))$(if ($r.File) { ' -PathType Leaf' } else { ' -PathType Container' })") }
        'Registry' {
            $p = ConvertTo-PsLiteral (Get-DetectionRegPath $r)
            if (-not $r.ValueName) { $L.Add("`$$Var = Test-Path -LiteralPath $p") }
            else {
                $L.Add("`$v = (Get-ItemProperty -LiteralPath $p -ErrorAction SilentlyContinue).$(ConvertTo-PsLiteral $r.ValueName)")
                if ($r.Operator -eq 'Exists') { $L.Add("`$$Var = `$null -ne `$v") }
                elseif ($r.DataType -eq 'Version') { $L.Add("if (`$null -ne `$v) { `$$Var = (V `$v) $(Get-DetectionPsOp $r.Operator) [version]'$(ConvertTo-DetectionVersion $r.Value)' }") }
                elseif ($r.DataType -eq 'Integer') { $L.Add("if (`$null -ne `$v) { `$$Var = [long]`$v $(Get-DetectionPsOp $r.Operator) [long]$([long]$r.Value) }") }
                else { $L.Add("if (`$null -ne `$v) { `$$Var = [string]`$v $(Get-DetectionPsOp $r.Operator) $(ConvertTo-PsLiteral ([string]$r.Value)) }") }
            }
        }
        'Arp' {
            $n = ([string]$r.Name).Replace("'", "''")
            $cond = switch ([string]$r.Match) { 'Exact' { "`$_.DisplayName -eq '$n'" } 'Contains' { "`$_.DisplayName -like '*$n*'" } default { "`$_.DisplayName -like '$n*'" } }
            if ($r.Publisher) { $cond += " -and `$_.Publisher -like '$(([string]$r.Publisher).Replace("'", "''"))*'" }
            $L.Add("foreach (`$e in @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $cond })) {")
            if ($r.Version) { $L.Add("    if ((V `$e.DisplayVersion) $(Get-DetectionPsOp $r.Operator) [version]'$(ConvertTo-DetectionVersion $r.Version)') { `$$Var = `$true }") }
            else { $L.Add("    `$$Var = `$true") }
            $L.Add('}')
        }
        'Script' { $L.Add("`$$Var = [bool](& { $([string]$r.Text) } 2>`$null)") }
    }
    $L.ToArray()
}
# A complete detection script: prints "Installed" when the app is there (SCCM: output + exit 0 = installed).
function Get-DetectionScriptText($Rule) {
    $r = ConvertTo-DetectionRule $Rule
    if ($r.Type -eq 'Script') { return [string]$r.Text }
    $rules = New-Object System.Collections.ArrayList
    if ($r.Type -eq 'Multi') { foreach ($x in $r.Rules) { [void]$rules.Add($x) } } else { [void]$rules.Add($r) }
    $out = New-Object System.Collections.Generic.List[string]
    $out.Add("# Detection: $((Get-DetectionSummary $r)[0])")
    $out.Add('function V($s) { $p = @(([string]$s -split ''[^\d]+'') | Where-Object { $_ } | Select-Object -First 4); if ($p.Count -lt 2) { $p += ''0'' }; try { [version]($p -join ''.'') } catch { [version]''0.0'' } }')
    $vars = @()
    for ($i = 0; $i -lt $rules.Count; $i++) {
        $vn = "d$($i + 1)"; $vars += "`$$vn"
        foreach ($l in (Get-DetectionScriptPart $rules[$i] $vn)) { $out.Add($l) }
    }
    $join = if ($r.Type -eq 'Multi' -and $r.Connector -eq 'Or') { ' -or ' } else { ' -and ' }
    $out.Add("if ($($vars -join $join)) { 'Installed' }")
    $out -join "`r`n"
}
# What SCCM gets, in words (the preview in the detection window).
function Get-DetectionClausePreview($Rule) {
    $r = ConvertTo-DetectionRule $Rule
    $one = {
        param($x)
        $b64 = if ($x.Is64 -eq $false) { 'No (32-bit view)' } else { 'Yes' }
        switch ([string]$x.Type) {
            'MsiCode' { "Type      : Windows Installer`r`nProduct   : $($x.ProductCode)`r`n" + $(if ($x.CheckVersion) { "Property  : ProductVersion $(Get-DetectionOpSign $x.Operator) $($x.Version)" } else { 'Check     : product is installed' }) }
            'File' { "Type      : File`r`nPath      : $($x.Path)`r`nFile      : $($x.File)`r`nProperty  : Version $(Get-DetectionOpSign $x.Operator) $($x.Version)`r`n64-bit    : $b64" }
            'FileExists' { if ($x.File) { "Type      : File`r`nPath      : $($x.Path)`r`nFile      : $($x.File)`r`nCheck     : exists`r`n64-bit    : $b64" } else { "Type      : Folder`r`nPath      : $(Split-Path ([string]$x.Path) -Parent)`r`nFolder    : $(Split-Path ([string]$x.Path) -Leaf)`r`nCheck     : exists`r`n64-bit    : $b64" } }
            'Registry' {
                $h = "Type      : Registry`r`nHive      : $(if ($x.Hive) { $x.Hive } else { 'LocalMachine' })`r`nKey       : $($x.Key)`r`n"
                if (-not $x.ValueName) { $h + "Check     : key exists`r`n64-bit    : $b64" }
                elseif ($x.Operator -eq 'Exists') { $h + "Value     : $($x.ValueName)`r`nCheck     : value exists`r`n64-bit    : $b64" }
                else { $h + "Value     : $($x.ValueName) ($($x.DataType))`r`nCheck     : $(Get-DetectionOpSign $x.Operator) $($x.Value)`r`n64-bit    : $b64" }
            }
        }
    }
    if (Test-DetectionNeedsScript $r) { return "Type      : Script (PowerShell, 64-bit)`r`nRule      : $((Get-DetectionSummary $r)[0])`r`nInstalled : the script prints something and exits 0`r`n(see the script next to this)" }
    if ($r.Type -eq 'Multi') { return (@(@($r.Rules) | ForEach-Object { & $one $_ }) -join "`r`n   $(([string]$r.Connector).ToUpper())`r`n") }
    & $one $r
}
# Programs and Features and own scripts have no SCCM clause: they go to SCCM as a script.
function Test-DetectionNeedsScript($Rule) {
    $r = ConvertTo-DetectionRule $Rule
    if ($r.Type -eq 'Multi') { return [bool](@($r.Rules | Where-Object { $_.Type -in 'Arp', 'Script' }).Count) }
    $r.Type -in 'Arp', 'Script'
}

# ---------------------------------------------------------------- SCCM clauses (runs on the SCCM server)
# Text of a scriptblock that runs in the SCCM remote session (Configuration Manager module loaded):
# returns @{ Clauses; Connectors; Groups } for -AddDetectionClause, or @{ ScriptText } for a script rule.
$script:DetectionClauseBuilder = {
    param($R, [string]$ScriptText)
    if ($ScriptText) { return @{ ScriptText = $ScriptText } }
    $one = {
        param($r)
        $op = if ($r.Operator) { [string]$r.Operator } else { 'GreaterEquals' }
        $p = @{}
        switch ([string]$r.Type) {
            'MsiCode' {
                $code = '{' + ([string]$r.ProductCode).Trim('{', '}') + '}'
                if ($r.CheckVersion) { New-CMDetectionClauseWindowsInstaller -ProductCode $code -Value -PropertyType ProductVersion -ExpressionOperator $op -ExpectedValue ([string]$r.Version) }
                else { New-CMDetectionClauseWindowsInstaller -ProductCode $code -Existence }
            }
            'File' {
                $p = @{ Path = [string]$r.Path; FileName = [string]$r.File; PropertyType = 'Version'; ExpressionOperator = $op; ExpectedValue = [string]$r.Version; Value = $true }
                if ($r.Is64 -ne $false) { $p.Is64Bit = $true }
                New-CMDetectionClauseFile @p
            }
            'FileExists' {
                if ($r.File) { $p = @{ Path = [string]$r.Path; FileName = [string]$r.File; Existence = $true } ; if ($r.Is64 -ne $false) { $p.Is64Bit = $true }; New-CMDetectionClauseFile @p }
                else {
                    $full = ([string]$r.Path).TrimEnd('\')
                    $p = @{ Path = (Split-Path $full -Parent); DirectoryName = (Split-Path $full -Leaf); Existence = $true }; if ($r.Is64 -ne $false) { $p.Is64Bit = $true }
                    New-CMDetectionClauseDirectory @p
                }
            }
            'Registry' {
                $p = @{ Hive = $(if ($r.Hive) { [string]$r.Hive } else { 'LocalMachine' }); KeyName = ([string]$r.Key).Trim('\') }
                if ($r.Is64 -ne $false) { $p.Is64Bit = $true }
                if (-not $r.ValueName) { New-CMDetectionClauseRegistryKey @p -Existence }
                elseif ($op -eq 'Exists') { New-CMDetectionClauseRegistryKeyValue @p -ValueName ([string]$r.ValueName) -PropertyType String -Existence }
                else { New-CMDetectionClauseRegistryKeyValue @p -ValueName ([string]$r.ValueName) -PropertyType ([string]$r.DataType) -ExpressionOperator $op -ExpectedValue ([string]$r.Value) -Value }
            }
            default { throw "Detection type '$($r.Type)' has no SCCM clause" }
        }
    }
    if ($R.Type -eq 'Multi') {
        $cl = @(foreach ($x in @($R.Rules)) { & $one $x })
        $con = @(); for ($i = 1; $i -lt $cl.Count; $i++) { $con += @{ LogicalName = $cl[$i].Setting.LogicalName; Connector = $(if ($R.Connector -eq 'Or') { 'Or' } else { 'And' }) } }
        return @{ Clauses = $cl; Connectors = $con }
    }
    @{ Clauses = @(& $one $R); Connectors = @() }
}
# What the SCCM server needs for a rule: the rule itself plus a script when SCCM has no clause for it.
function Get-DetectionSpec($Rule) {
    $r = ConvertTo-DetectionRule $Rule
    $r.Remove('LastTest'); $r.Remove('Changed')
    @{ Rule = $r; ScriptText = $(if (Test-DetectionNeedsScript $r) { Get-DetectionScriptText $r } else { '' }); Builder = $script:DetectionClauseBuilder.ToString(); Text = ((Get-DetectionSummary $r) -join ': ') }
}

# ---------------------------------------------------------------- reading the detection of apps in SCCM
# $Raw: what the SCCM server sends for one deployment type (Provider, MethodBody, ScriptBody, ScriptType, ProductCode).
# Returns a rule (Type Unknown when it cannot be read), with LogicalNames = the clause names to remove when it is replaced.
function ConvertFrom-SccmDetection($Raw) {
    $prov = [string]$Raw.Provider
    if ($prov -eq 'MSI') { return [ordered]@{ Type = 'MsiCode'; ProductCode = [string]$Raw.ProductCode; CheckVersion = $false; Source = 'Default MSI detection' } }
    if ($prov -eq 'Script') {
        $lang = switch ([string]$Raw.ScriptType) { '1' { 'VBScript' } '2' { 'JScript' } default { 'PowerShell' } }
        return [ordered]@{ Type = 'Script'; Language = $lang; Text = [string]$Raw.ScriptBody }
    }
    if (-not $Raw.MethodBody) { return [ordered]@{ Type = 'Unknown'; Note = "Detection provider '$prov' is not known to the tool" } }
    try { $x = [xml]([string]$Raw.MethodBody) } catch { return [ordered]@{ Type = 'Unknown'; Note = 'The detection XML could not be read' } }
    $settings = @{}
    foreach ($n in @($x.SelectNodes("//*[local-name()='Settings']/*"))) { if ($n.LogicalName) { $settings[[string]$n.LogicalName] = $n } }
    $expr = $x.SelectSingleNode("//*[local-name()='Rule']/*[local-name()='Expression']")
    if (-not $expr) { return [ordered]@{ Type = 'Unknown'; Note = 'No detection rule in the XML' } }
    $names = New-Object System.Collections.Generic.List[string]
    $leaf = $null
    $leaf = {
        param($e)
        $op = [string]$e.SelectSingleNode("*[local-name()='Operator']").InnerText
        $ops = @($e.SelectNodes("*[local-name()='Operands']/*"))
        if ($op -in 'And', 'Or') {
            $subs = @(foreach ($o in $ops) { if ($o.LocalName -eq 'Expression') { & $leaf $o } })
            return [ordered]@{ Type = 'Multi'; Connector = $op; Rules = $subs }
        }
        $ref = $ops | Where-Object { $_.LocalName -eq 'SettingReference' } | Select-Object -First 1
        $con = $ops | Where-Object { $_.LocalName -eq 'ConstantValue' } | Select-Object -First 1
        if (-not $ref) { return [ordered]@{ Type = 'Unknown'; Note = 'A rule without a setting' } }
        $sn = [string]$ref.SettingLogicalName; $names.Add($sn)
        $s = $settings[$sn]
        $count = [string]$ref.Method -eq 'Count'
        $cop = if ($op -eq 'Equals') { 'IsEquals' } else { $op }
        $val = if ($con) { [string]$con.Value } else { '' }
        $is64 = if ($s -and $s.Attributes['Is64Bit']) { [string]$s.Is64Bit -eq 'true' } else { $true }
        $child = { param($name) if ($s) { $c = $s.SelectSingleNode(".//*[local-name()='$name']"); if ($c) { [string]$c.InnerText } } }
        switch ([string]$ref.SettingSourceType) {
            'File' {
                if ($count) { return [ordered]@{ Type = 'FileExists'; Path = (& $child 'Path'); File = (& $child 'Filter'); Is64 = $is64 } }
                if ([string]$ref.PropertyPath -eq 'Version') { return [ordered]@{ Type = 'File'; Path = (& $child 'Path'); File = (& $child 'Filter'); Operator = $cop; Version = $val; Is64 = $is64 } }
                return [ordered]@{ Type = 'Unknown'; Note = "File $($ref.PropertyPath) rule (not version): edit it in the SCCM console" }
            }
            'Folder' {
                $p = ([string](& $child 'Path')).TrimEnd('\') + '\' + (& $child 'Filter')
                if ($count) { return [ordered]@{ Type = 'FileExists'; Path = $p; File = ''; Is64 = $is64 } }
                return [ordered]@{ Type = 'Unknown'; Note = 'Folder date rule: edit it in the SCCM console' }
            }
            'MSI' {
                $code = & $child 'ProductCode'
                if ($count) { return [ordered]@{ Type = 'MsiCode'; ProductCode = $code; CheckVersion = $false } }
                return [ordered]@{ Type = 'MsiCode'; ProductCode = $code; CheckVersion = $true; Operator = $cop; Version = $val }
            }
            { $_ -in 'Registry', 'RegistryKey' } {
                $src = if ($s) { $s.SelectSingleNode(".//*[local-name()='RegistryDiscoverySource']") }
                $hive = switch ([string]$(if ($src) { $src.Hive } elseif ($s) { $s.Hive })) { 'HKEY_CURRENT_USER' { 'CurrentUser' } 'HKEY_CLASSES_ROOT' { 'ClassesRoot' } 'HKEY_USERS' { 'Users' } 'HKEY_CURRENT_CONFIG' { 'CurrentConfig' } default { 'LocalMachine' } }
                if ($src -and $src.Attributes['Is64Bit']) { $is64 = [string]$src.Is64Bit -eq 'true' }
                $key = & $child 'Key'
                $vn = & $child 'ValueName'
                if ($ref.SettingSourceType -eq 'RegistryKey' -or -not $vn) { return [ordered]@{ Type = 'Registry'; Hive = $hive; Key = $key; ValueName = ''; Is64 = $is64 } }
                if ($count) { return [ordered]@{ Type = 'Registry'; Hive = $hive; Key = $key; ValueName = $vn; DataType = 'String'; Operator = 'Exists'; Is64 = $is64 } }
                $dt = switch ([string]$ref.DataType) { 'Version' { 'Version' } { $_ -in 'Int64', 'Integer', 'Int32' } { 'Integer' } default { 'String' } }
                return [ordered]@{ Type = 'Registry'; Hive = $hive; Key = $key; ValueName = $vn; DataType = $dt; Operator = $cop; Value = $val; Is64 = $is64 }
            }
            default { return [ordered]@{ Type = 'Unknown'; Note = "$($ref.SettingSourceType) rule: edit it in the SCCM console" } }
        }
    }
    $rule = & $leaf $expr
    $rule.LogicalNames = @($names | Select-Object -Unique)
    $rule
}

# ---------------------------------------------------------------- testing on a device
# Evaluates one rule the way the SCCM client does (64-bit or 32-bit view, version compare) and returns
# Detected and Found (what is on the device). Self-contained: it also runs on other devices via remoting.
$script:DetectionProbe = {
    param($R)
    function NormV($s) { $p = @(([string]$s -split '[^\d]+') | Where-Object { $_ } | Select-Object -First 4); if (-not $p.Count) { return $null }; if ($p.Count -lt 2) { $p += '0' }; try { [version](($p | ForEach-Object { [int]([long]$_ % 2147483647) }) -join '.') } catch { $null } }
    function Cmp($a, $b, [string]$op, [string]$type) {
        if ($type -eq 'Version') { $x = NormV $a; $y = NormV $b; if (-not $x -or -not $y) { return $false }; $c = $x.CompareTo($y) }
        elseif ($type -eq 'Integer') { try { $c = ([long]$a).CompareTo([long]$b) } catch { return $false } }
        else { $c = [string]::Compare([string]$a, [string]$b, $true) }
        switch ($op) { 'IsEquals' { $c -eq 0 } 'NotEquals' { $c -ne 0 } 'GreaterThan' { $c -gt 0 } 'LessThan' { $c -lt 0 } 'LessEquals' { $c -le 0 } default { $c -ge 0 } }
    }
    function PathOf($r) {
        $p = ([string]$r.Path).TrimEnd('\'); if ($r.File) { $p = "$p\$($r.File)" }
        if ($r.Is64 -eq $false -and [Environment]::Is64BitOperatingSystem) {
            $p = $p -replace '(?i)%ProgramFiles%', $(if (${env:ProgramFiles(x86)}) { ${env:ProgramFiles(x86)} } else { '%ProgramFiles%' }) -replace '(?i)%CommonProgramFiles%', $(if (${env:CommonProgramFiles(x86)}) { ${env:CommonProgramFiles(x86)} } else { '%CommonProgramFiles%' }) -replace '(?i)\\System32(\\|$)', '\SysWOW64$1'
        }
        [Environment]::ExpandEnvironmentVariables($p)
    }
    function RegOpen($r) {
        $hive = switch ([string]$r.Hive) { 'CurrentUser' { 'CurrentUser' } 'ClassesRoot' { 'ClassesRoot' } 'Users' { 'Users' } 'CurrentConfig' { 'CurrentConfig' } default { 'LocalMachine' } }
        $view = if ($r.Is64 -eq $false) { 'Registry32' } else { 'Registry64' }
        $b = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]$hive, [Microsoft.Win32.RegistryView]$view)
        $b.OpenSubKey(([string]$r.Key).Trim('\'))
    }
    function Arp {
        foreach ($view in 'Registry64', 'Registry32') {
            $b = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', [Microsoft.Win32.RegistryView]$view)
            $u = $b.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
            if (-not $u) { continue }
            foreach ($n in $u.GetSubKeyNames()) {
                $k = $u.OpenSubKey($n); if (-not $k) { continue }
                $dn = [string]$k.GetValue('DisplayName')
                if ($dn) { [pscustomobject]@{ Name = $dn; Version = [string]$k.GetValue('DisplayVersion'); Publisher = [string]$k.GetValue('Publisher'); Key = $n; View = $view } }
                $k.Close()
            }
        }
    }
    function One($r) {
        $op = if ($r.Operator) { [string]$r.Operator } else { 'GreaterEquals' }
        switch ([string]$r.Type) {
            'File' {
                $f = PathOf $r
                if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { return @{ Detected = $false; Found = "file not found: $f" } }
                $i = (Get-Item -LiteralPath $f).VersionInfo
                $v = '{0}.{1}.{2}.{3}' -f $i.FileMajorPart, $i.FileMinorPart, $i.FileBuildPart, $i.FilePrivatePart
                return @{ Detected = (Cmp $v $r.Version $op 'Version'); Found = "$(Split-Path $f -Leaf) $v" }
            }
            'FileExists' {
                $f = PathOf $r
                $ok = Test-Path -LiteralPath $f -PathType $(if ($r.File) { 'Leaf' } else { 'Container' })
                return @{ Detected = $ok; Found = $(if ($ok) { "found: $f" } else { "not found: $f" }) }
            }
            'Registry' {
                $k = RegOpen $r
                $where = "$(if ($r.Is64 -eq $false) { '32-bit ' })registry"
                if (-not $k) { return @{ Detected = $false; Found = "key not found in the $where" } }
                if (-not $r.ValueName) { $k.Close(); return @{ Detected = $true; Found = 'key found' } }
                $v = $k.GetValue([string]$r.ValueName); $k.Close()
                if ($null -eq $v) { return @{ Detected = $false; Found = "value $($r.ValueName) not found" } }
                if ($op -eq 'Exists') { return @{ Detected = $true; Found = "$($r.ValueName) = $v" } }
                return @{ Detected = (Cmp $v $r.Value $op ([string]$r.DataType)); Found = "$($r.ValueName) = $v" }
            }
            'MsiCode' {
                $code = '{' + ([string]$r.ProductCode).Trim('{', '}').ToUpper() + '}'
                $hit = @(Arp | Where-Object { $_.Key -eq $code }) | Select-Object -First 1
                if (-not $hit) { return @{ Detected = $false; Found = "product $code not installed" } }
                if (-not $r.CheckVersion) { return @{ Detected = $true; Found = "$($hit.Name) $($hit.Version)" } }
                return @{ Detected = (Cmp $hit.Version $r.Version $op 'Version'); Found = "$($hit.Name) $($hit.Version)" }
            }
            'Arp' {
                $n = [string]$r.Name
                # (not a switch inside Where-Object: in a switch, $_ is the switch value)
                $m = [string]$r.Match
                $all = @(Arp | Where-Object { $e = $_; if ($m -eq 'Exact') { $e.Name.Trim() -eq $n.Trim() } elseif ($m -eq 'Contains') { $e.Name -like "*$n*" } else { $e.Name -like "$n*" } } | Where-Object { -not $r.Publisher -or $_.Publisher -like "$($r.Publisher)*" })
                if (-not $all.Count) { return @{ Detected = $false; Found = "no Programs and Features entry `"$n`"" } }
                $ok = @($all | Where-Object { -not $r.Version -or (Cmp $_.Version $r.Version $op 'Version') })
                $txt = (@($all | Select-Object -First 3 | ForEach-Object { "$($_.Name) $($_.Version)" }) -join '; ') + $(if ($all.Count -gt 3) { " (+$($all.Count - 3) more)" })
                return @{ Detected = [bool]$ok.Count; Found = $txt; Matches = $all.Count }
            }
            'Script' {
                if ($r.Language -and $r.Language -ne 'PowerShell') { return @{ Detected = $false; Found = "$($r.Language) script: not tested by the tool"; Skipped = $true } }
                $tmp = Join-Path $env:TEMP ("cpt-detect-{0}.ps1" -f [guid]::NewGuid().ToString('N'))
                [IO.File]::WriteAllText($tmp, [string]$r.Text, (New-Object Text.UTF8Encoding($true)))
                try {
                    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
                    if (-not (Test-Path -LiteralPath $ps)) { $ps = 'powershell.exe' }
                    $o = & $ps -NoProfile -NonInteractive -Command "& ([scriptblock]::Create([IO.File]::ReadAllText('$tmp')))" 2>$null
                    $code = $LASTEXITCODE
                } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
                $txt = (@($o) | Where-Object { "$_".Trim() } | Select-Object -First 2) -join ' / '
                return @{ Detected = ($code -eq 0 -and [bool]$txt); Found = "exit $code$(if ($txt) { ", output: $txt" } else { ', no output' })" }
            }
            'Multi' {
                $res = @(foreach ($x in @($r.Rules)) { One $x })
                $ok = if ($r.Connector -eq 'Or') { [bool](@($res | Where-Object { $_.Detected }).Count) } else { -not @($res | Where-Object { -not $_.Detected }).Count }
                return @{ Detected = $ok; Found = (@($res | ForEach-Object { $_.Found }) -join ' | ') }
            }
            default { return @{ Detected = $false; Found = "rule type '$($r.Type)' cannot be tested"; Skipped = $true } }
        }
    }
    $o = One $R
    [pscustomobject]@{ Detected = [bool]$o.Detected; Found = [string]$o.Found; Matches = $o.Matches; Skipped = [bool]$o.Skipped }
}
# Programs and Features entries of a device, with the main program file when the entry names one.
$script:InstalledAppsProbe = {
    param([string]$Filter)
    foreach ($view in 'Registry64', 'Registry32') {
        $b = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', [Microsoft.Win32.RegistryView]$view)
        $u = $b.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
        if (-not $u) { continue }
        foreach ($n in $u.GetSubKeyNames()) {
            $k = $u.OpenSubKey($n); if (-not $k) { continue }
            $dn = [string]$k.GetValue('DisplayName')
            if ($dn -and (-not $Filter -or $dn -like "*$Filter*") -and -not $k.GetValue('SystemComponent') -and -not $k.GetValue('ParentKeyName')) {
                $exe = ''; $ev = ''
                $icon = ([string]$k.GetValue('DisplayIcon')) -replace '^"|"?,\s*-?\d+$|"$', ''
                if ($icon -match '(?i)\.exe$' -and $icon -notmatch '(?i)\\(unins\w*|uninst\w*|setup|installer)\.exe$' -and (Test-Path -LiteralPath $icon)) { $exe = $icon }
                $loc = ([string]$k.GetValue('InstallLocation')).Trim('"').TrimEnd('\')
                if (-not $exe -and $loc -and (Test-Path -LiteralPath $loc)) {
                    $c = @(Get-ChildItem -LiteralPath $loc -Filter *.exe -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '(?i)^(unins|uninst|update|setup|crash|helper)' } | Sort-Object Length -Descending | Select-Object -First 1)
                    if ($c) { $exe = $c[0].FullName }
                }
                if ($exe) { try { $i = (Get-Item -LiteralPath $exe).VersionInfo; $ev = '{0}.{1}.{2}.{3}' -f $i.FileMajorPart, $i.FileMinorPart, $i.FileBuildPart, $i.FilePrivatePart } catch { } }
                [pscustomobject]@{ Name = $dn; Version = [string]$k.GetValue('DisplayVersion'); Publisher = [string]$k.GetValue('Publisher'); Key = $n
                    Is64 = ($view -eq 'Registry64'); Msi = ($n -match '^\{[0-9A-Fa-f\-]{36}\}$' -and [int]$k.GetValue('WindowsInstaller', 0) -eq 1); Exe = $exe; ExeVersion = $ev }
            }
            $k.Close()
        }
    }
}
function Test-DetectionLocal([string]$Name) { -not $Name -or $Name -in '.', 'localhost', 'this pc', $env:COMPUTERNAME -or $Name -like "$env:COMPUTERNAME.*" }
function ConvertTo-DetectionDeviceList([string]$Text) { @((($Text -replace '(?i)\bthis PC\b', '.') -split '[,;\s]+') | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique) }
# Runs a probe on devices: this PC directly, the others with PowerShell remoting (WinRM, admin rights on them).
function Invoke-DetectionOnDevices([scriptblock]$Probe, [object[]]$Arguments, [string[]]$Computers, [pscredential]$Credential) {
    $runner = { param([string]$ProbeText, [object[]]$ArgList) $p = [scriptblock]::Create($ProbeText); foreach ($a in $ArgList) { try { & $p $a } catch { [pscustomobject]@{ Detected = $false; Found = "error: $($_.Exception.Message)"; Error = $true } } } }
    $out = @()
    foreach ($c in @($Computers)) {
        $dev = if (Test-DetectionLocal $c) { $env:COMPUTERNAME } else { $c }
        try {
            # @() around the whole if: one result must stay a list (Windows PowerShell 5.1 has no .Count on one object).
            $res = @(if (Test-DetectionLocal $c) { & $runner $Probe.ToString() $Arguments }
                   else {
                       $p = @{ ComputerName = $c; ScriptBlock = $runner; ArgumentList = @($Probe.ToString(), $Arguments); ErrorAction = 'Stop' }
                       if ($Credential) { $p.Credential = $Credential }
                       Invoke-Command @p
                   })
            for ($i = 0; $i -lt $res.Count; $i++) { $out += [pscustomobject]@{ Device = $dev; Index = $i; Result = $res[$i]; Error = [bool]$res[$i].Error } }
        } catch {
            $m = $_.Exception.Message
            $why = if ($m -match '(?i)access is denied|AccessDenied') { 'access denied: needs admin rights on the device (or the saved SCCM account)' }
                   elseif ($m -match '(?i)WinRM cannot complete|cannot connect|server name cannot be resolved|network path') { 'cannot reach it with PowerShell remoting (WinRM 5985): is it on and is WinRM enabled?' }
                   else { $m }
            for ($i = 0; $i -lt @($Arguments).Count; $i++) { $out += [pscustomobject]@{ Device = $dev; Index = $i; Result = [pscustomobject]@{ Detected = $false; Found = $why }; Error = $true } }
        }
    }
    $out
}
# Tests one rule on devices. Rows: Device, Detected, Found, Why, Error.
function Test-DetectionRule($Rule, [string[]]$Computers, [pscredential]$Credential = $null, [string]$Version = '') {
    $r = ConvertTo-DetectionRule $Rule
    $r.Remove('LastTest'); $r.Remove('Changed'); $r.Remove('LogicalNames')
    $hash = @{}; foreach ($k in $r.Keys) { $hash[$k] = $r[$k] }
    if ($hash.Rules) { $hash.Rules = @(@($hash.Rules) | ForEach-Object { $h = @{}; foreach ($k in $_.Keys) { $h[$k] = $_[$k] }; $h }) }
    foreach ($x in @(Invoke-DetectionOnDevices $script:DetectionProbe @(, $hash) $Computers $Credential)) {
        $res = $x.Result
        $why = if ($x.Error) { 'could not test' }
               elseif ($res.Skipped) { 'not tested' }
               elseif ($res.Detected) { if ($res.Matches -gt 1) { "detected, but $($res.Matches) entries match the name: make it more exact" } else { 'detected: SCCM will say Installed and will not install it here' } }
               else { 'not detected: SCCM will install it here (correct if the app is missing or older)' }
        [pscustomobject]@{ Device = $x.Device; Detected = [bool]$res.Detected; Found = [string]$res.Found; Why = $why; Error = [bool]$x.Error }
    }
}
# Tests many rules on one device (Detection check). Returns one row per rule, in the same order.
function Test-DetectionRules([object[]]$Rules, [string]$Computer, [pscredential]$Credential = $null) {
    $list = @(foreach ($rule in $Rules) {
        $r = ConvertTo-DetectionRule $rule
        $h = @{}; foreach ($k in $r.Keys) { if ($k -notin 'LastTest', 'LogicalNames') { $h[$k] = $r[$k] } }
        if ($h.Rules) { $h.Rules = @(@($h.Rules) | ForEach-Object { $s = @{}; foreach ($k in $_.Keys) { $s[$k] = $_[$k] }; $s }) }
        $h
    })
    if (-not $list.Count) { return @() }
    @(Invoke-DetectionOnDevices $script:DetectionProbe $list @($Computer) $Credential | Sort-Object Index | ForEach-Object { [pscustomobject]@{ Detected = [bool]$_.Result.Detected; Found = [string]$_.Result.Found; Error = [bool]$_.Error; Skipped = [bool]$_.Result.Skipped } })
}
function Get-InstalledAppsOnDevice([string]$Computer, [string]$Filter, [pscredential]$Credential = $null) {
    if (Test-DetectionLocal $Computer) { return @(& $script:InstalledAppsProbe $Filter) }
    $p = @{ ComputerName = $Computer; ScriptBlock = $script:InstalledAppsProbe; ArgumentList = @($Filter); ErrorAction = 'Stop' }
    if ($Credential) { $p.Credential = $Credential }
    @(Invoke-Command @p | Select-Object Name, Version, Publisher, Key, Is64, Msi, Exe, ExeVersion)
}

# ---------------------------------------------------------------- rules from an installer or from an installed app
# Reads an MSI (product code, version, name) or an EXE (file version, product name).
function Read-InstallerDetection([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Installer not found: $Path" }
    if ($Path -match '(?i)\.msi$') {
        $wi = New-Object -ComObject WindowsInstaller.Installer
        $db = $wi.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $wi, @($Path, 0))
        $get = {
            param($name)
            $v = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @("SELECT Value FROM Property WHERE Property = '$name'"))
            [void]$v.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $v, $null)
            $rec = $v.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $v, $null)
            $val = if ($rec) { $rec.GetType().InvokeMember('StringData', 'GetProperty', $null, $rec, 1) } else { '' }
            [void]$v.GetType().InvokeMember('Close', 'InvokeMethod', $null, $v, $null)
            [string]$val
        }
        $o = [pscustomobject]@{ Kind = 'Msi'; ProductCode = (& $get 'ProductCode'); Version = (& $get 'ProductVersion'); Name = (& $get 'ProductName'); Publisher = (& $get 'Manufacturer') }
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($db); [void][Runtime.InteropServices.Marshal]::ReleaseComObject($wi)
        return $o
    }
    $i = (Get-Item -LiteralPath $Path).VersionInfo
    [pscustomobject]@{ Kind = 'Exe'; ProductCode = ''; Version = $(if ($i.ProductVersion) { $i.ProductVersion } else { $i.FileVersion }); Name = $(if ($i.ProductName) { $i.ProductName.Trim() } else { [IO.Path]::GetFileNameWithoutExtension($Path) }); Publisher = [string]$i.CompanyName }
}
# A rule from what the installer says. Self-updating MSIs get Programs and Features (their product code changes).
function New-DetectionRuleFromInstaller($Info, [string]$AppName = '') {
    if ($Info.Kind -eq 'Msi' -and $Info.ProductCode -and -not ("$AppName $($Info.Name)" -match "\b($script:SelfUpdatingApps)\b")) {
        return [ordered]@{ Type = 'MsiCode'; ProductCode = $Info.ProductCode; CheckVersion = $true; Operator = 'GreaterEquals'; Version = '{version}' }
    }
    $n = ([string]$Info.Name -replace '\s+v?\d+(\.\d+)+.*$', '' -replace '\s*\((x64|64-bit|x86|32-bit)\)\s*$', '').Trim()
    [ordered]@{ Type = 'Arp'; Name = $n; Match = 'StartsWith'; Operator = 'GreaterEquals'; Version = '{version}'; Publisher = '' }
}
# C:\Program Files\X -> %ProgramFiles%\X (64-bit), C:\Program Files (x86)\X -> %ProgramFiles%\X (32-bit view).
function ConvertTo-DetectionPath([string]$Path) {
    $pf = if ($env:ProgramW6432) { $env:ProgramW6432 } else { 'C:\Program Files' }
    $pf86 = if (${env:ProgramFiles(x86)}) { ${env:ProgramFiles(x86)} } else { 'C:\Program Files (x86)' }
    if ($Path.StartsWith($pf86 + '\', 'OrdinalIgnoreCase')) { return @(('%ProgramFiles%' + $Path.Substring($pf86.Length)), $false) }
    if ($Path.StartsWith($pf + '\', 'OrdinalIgnoreCase')) { return @(('%ProgramFiles%' + $Path.Substring($pf.Length)), $true) }
    if ($Path -match '(?i)^[A-Z]:\\Program Files \(x86\)\\') { return @(('%ProgramFiles%' + $Path.Substring(22)), $false) }
    if ($Path -match '(?i)^[A-Z]:\\Program Files\\') { return @(('%ProgramFiles%' + $Path.Substring(16)), $true) }
    @($Path, $true)
}
# A rule from an app installed on a device: the program file's version when there is one (best),
# otherwise the Programs and Features entry.
function New-DetectionRuleFromInstalled($App, [ValidateSet('File', 'Arp', 'MsiCode')][string]$Prefer = 'File') {
    if ($Prefer -eq 'File' -and $App.Exe -and $App.ExeVersion) {
        $pp = ConvertTo-DetectionPath (Split-Path $App.Exe -Parent)
        return [ordered]@{ Type = 'File'; Path = $pp[0]; File = (Split-Path $App.Exe -Leaf); Operator = 'GreaterEquals'; Version = '{version}'; Is64 = [bool]$pp[1] }
    }
    if ($Prefer -eq 'MsiCode' -and $App.Msi) { return [ordered]@{ Type = 'MsiCode'; ProductCode = $App.Key; CheckVersion = $true; Operator = 'GreaterEquals'; Version = '{version}' } }
    $n = ([string]$App.Name -replace '\s+v?\d+(\.\d+)+.*$', '').Trim()
    [ordered]@{ Type = 'Arp'; Name = $n; Match = 'StartsWith'; Operator = 'GreaterEquals'; Version = '{version}'; Publisher = '' }
}

# ---------------------------------------------------------------- what "Automatic" does for each app
function Get-AutoDetectionRule([string]$Product, $Meta, $Pkg = $null) {
    if (-not $Meta) { return [ordered]@{ Type = 'Auto'; Note = 'not downloaded yet' } }
    if ($Meta.Kind -eq 'Msi') { return [ordered]@{ Type = 'Auto'; Note = 'MSI product code of the installer (made by SCCM)'; Like = 'MsiCode' } }
    if ($Meta.Kind -eq 'Office') { return [ordered]@{ Type = 'Auto'; Note = 'registry ClickToRun VersionToReport ≥ the build'; Like = 'Registry' } }
    if ($Meta.DetectKind -eq 'Registry') { return [ordered]@{ Type = 'Auto'; Note = "registry Uninstall\$(Split-Path ([string]$Meta.DetectKey) -Leaf) DisplayVersion ≥ version"; Like = 'Registry' } }
    if ($Meta.DetectKind -eq 'Script') { return [ordered]@{ Type = 'Auto'; Note = 'script: Programs and Features name starts with the app name, version ≥'; Like = 'Arp' } }
    if ($Meta.DetectPath) { return [ordered]@{ Type = 'Auto'; Note = "$(if ($Meta.DetectExists) { 'file exists' } else { 'file version ≥' }) $($Meta.DetectPath)\$($Meta.DetectFile)"; Like = $(if ($Meta.DetectExists) { 'FileExists' } else { 'File' }) } }
    [ordered]@{ Type = 'Auto'; Note = 'set by the tool' }
}
# The automatic rule written as a real rule, so it can be edited and tested (the dialog starts from it).
function ConvertTo-ExplicitDetectionRule([string]$Product, $Meta, $Pkg = $null) {
    if (-not $Meta) { return $null }
    if ($Meta.Kind -eq 'Msi') {
        if ($Pkg -and $Pkg.Path -match '(?i)\.msi$') { try { return New-DetectionRuleFromInstaller (Read-InstallerDetection $Pkg.Path) $Meta.AppName } catch { } }
        return [ordered]@{ Type = 'Arp'; Name = $Meta.AppName; Match = 'StartsWith'; Operator = 'GreaterEquals'; Version = '{version}' }
    }
    if ($Meta.Kind -eq 'Office') { return [ordered]@{ Type = 'Registry'; Hive = 'LocalMachine'; Key = 'SOFTWARE\Microsoft\Office\ClickToRun\Configuration'; ValueName = 'VersionToReport'; DataType = 'Version'; Operator = 'GreaterEquals'; Value = '{version}'; Is64 = $true } }
    if ($Meta.DetectKind -eq 'Registry') { return [ordered]@{ Type = 'Registry'; Hive = 'LocalMachine'; Key = $Meta.DetectKey; ValueName = 'DisplayVersion'; DataType = 'Version'; Operator = 'GreaterEquals'; Value = '{version}'; Is64 = [bool]$Meta.Is64 } }
    if ($Meta.DetectKind -eq 'Script') { return [ordered]@{ Type = 'Arp'; Name = $(if ($Pkg -and $Pkg.Info -and $Pkg.Info.ArpName) { [string]$Pkg.Info.ArpName } else { $Meta.AppName }); Match = 'StartsWith'; Operator = 'GreaterEquals'; Version = '{version}' } }
    if ($Meta.DetectPath) {
        $p = [string]$Meta.DetectPath
        if ($Meta.DetectExists) { return [ordered]@{ Type = 'FileExists'; Path = $p; File = $Meta.DetectFile; Is64 = $true } }
        return [ordered]@{ Type = 'File'; Path = $p; File = $Meta.DetectFile; Operator = 'GreaterEquals'; Version = '{version}'; Is64 = $true }
    }
    $null
}

# ---------------------------------------------------------------- Detection check: apps already in SCCM
# Reads the detection method of the deployment types of the apps whose name matches (runs on the SCCM server).
$script:SccmDetectReadRemote = {
    param($S)
    $ErrorActionPreference = 'Stop'
    $read = {
        param($dt)
        $x = [xml]$dt.SDMPackageXML
        $inst = $x.AppMgmtDigest.DeploymentType.Installer
        $da = $inst.DetectAction
        $a = @{}; foreach ($g in @($da.Args.Arg)) { if ($g) { $a[[string]$g.Name] = [string]$g.'#text' } }
        $pc = if ($a.ProductCode) { $a.ProductCode } elseif ($inst.CustomData -and $inst.CustomData.ProductCode) { [string]$inst.CustomData.ProductCode } else { '' }
        @{ Provider = [string]$da.Provider; MethodBody = $a.MethodBody; ScriptBody = $a.ScriptBody; ScriptType = $a.ScriptType; ProductCode = $pc; Technology = [string]$inst.Technology }
    }
    $name = if ($S.Name) { [string]$S.Name } else { '*' }
    $apps = @(Get-CMApplication -Name $name -Fast | Where-Object { -not $_.IsExpired })
    if ($S.Folder) { $f = '/' + ([string]$S.Folder).Trim('\', '/').Replace('\', '/'); $apps = @($apps | Where-Object { $_.PSObject.Properties['ObjectPath'] -and ([string]$_.ObjectPath).TrimEnd('/') -like "$f*" }) }
    if ($S.NewestOnly) {
        $apps = @($apps | Group-Object { ([string]$_.LocalizedDisplayName -replace '\s*\(.*?\)\s*$', '' -replace '\s+v?\d+(\.\d+)+\S*$', '').Trim() } |
            ForEach-Object { $_.Group | Sort-Object DateCreated -Descending | Select-Object -First 1 })
    }
    $max = if ($S.Max) { [int]$S.Max } else { 400 }
    foreach ($app in @($apps | Sort-Object LocalizedDisplayName | Select-Object -First $max)) {
        foreach ($dt in @(Get-CMDeploymentType -ApplicationName $app.LocalizedDisplayName)) {
            $r = $null
            try { $r = & $read $dt } catch { $r = @{ Provider = 'Error'; Technology = ''; Error = $_.Exception.Message } }
            [pscustomobject]@{ App = [string]$app.LocalizedDisplayName; AppVersion = [string]$app.SoftwareVersion; Deployed = [bool]$app.IsDeployed
                DT = [string]$dt.LocalizedDisplayName; Technology = $r.Technology; Provider = $r.Provider; MethodBody = $r.MethodBody; ScriptBody = $r.ScriptBody
                ScriptType = $r.ScriptType; ProductCode = $r.ProductCode; Error = $r.Error; Folder = $(if ($app.PSObject.Properties['ObjectPath']) { [string]$app.ObjectPath } else { '' }) }
        }
    }
}
# Replaces the detection method of deployment types (runs on the SCCM server). Content and deployments stay.
$script:SccmDetectFixRemote = {
    param($S)
    $ErrorActionPreference = 'Stop'
    $mk = [scriptblock]::Create([string]$S.Builder)
    foreach ($it in @($S.Items)) {
        try {
            $d = & $mk $it.Rule ([string]$it.ScriptText)
            $p = @{ ApplicationName = [string]$it.App; DeploymentTypeName = [string]$it.DT }
            if ($d.ScriptText) { $p.ScriptLanguage = 'PowerShell'; $p.ScriptText = [string]$d.ScriptText }
            else {
                $p.AddDetectionClause = @($d.Clauses)
                if (@($d.Connectors).Count) { $p.DetectionClauseConnector = @($d.Connectors) }
                if (@($it.RemoveNames).Count) { $p.RemoveDetectionClause = @($it.RemoveNames) }
            }
            if ([string]$it.Technology -eq 'MSI') { Set-CMMsiDeploymentType @p | Out-Null } else { Set-CMScriptDeploymentType @p | Out-Null }
            $dt = Get-CMDeploymentType -ApplicationName $it.App -DeploymentTypeName $it.DT
            $x = [xml]$dt.SDMPackageXML
            $da = $x.AppMgmtDigest.DeploymentType.Installer.DetectAction
            $a = @{}; foreach ($g in @($da.Args.Arg)) { if ($g) { $a[[string]$g.Name] = [string]$g.'#text' } }
            [pscustomobject]@{ App = $it.App; DT = $it.DT; Status = 'Changed'; Detail = ''
                After = @{ Provider = [string]$da.Provider; MethodBody = $a.MethodBody; ScriptBody = $a.ScriptBody; ScriptType = $a.ScriptType; ProductCode = $a.ProductCode } }
        } catch {
            [pscustomobject]@{ App = $it.App; DT = $it.DT; Status = 'FAILED'; Detail = $_.Exception.Message; After = $null }
        }
    }
}
# The rows of the Detection check: what SCCM has now, what is wrong, and a suggested rule.
function ConvertTo-DetectionCheckRows($Raw) {
    foreach ($x in @($Raw)) {
        $rule = if ($x.Provider -eq 'Error') { [ordered]@{ Type = 'Unknown'; Note = "could not be read: $($x.Error)" } } else { ConvertFrom-SccmDetection $x }
        $warn = @(Get-DetectionWarnings $rule $x.App)
        if ($rule.Type -eq 'Unknown') { $warn = @("Not read by the tool: $($rule.Note)") }
        $fix = if ($rule.Type -ne 'Unknown' -and [string]$x.Technology -in 'MSI', 'Script') { Get-SuggestedDetectionFix $rule $x.App $x.AppVersion } else { $null }
        if ($fix) { $fix = ConvertTo-DetectionRule $fix }
        $sum = Get-DetectionSummary $rule
        [pscustomobject]@{
            App = $x.App; AppVersion = $x.AppVersion; DT = $x.DT; Technology = $x.Technology; Deployed = [bool]$x.Deployed; Folder = $x.Folder
            Rule = $rule; Now = $(if ($rule.Type -eq 'Unknown') { 'Not read' } else { $sum[0] }); NowDetail = $sum[1]
            Problem = $(if ($warn.Count) { $warn[0] } else { '' }); Problems = $warn; Level = $(if ($rule.Type -eq 'Unknown') { 'Info' } elseif ($warn.Count) { 'Warn' } else { 'Ok' })
            Fix = $fix; FixText = $(if ($fix) { (Get-DetectionSummary $fix) -join ' - ' } else { '' })
            Test = $null
        }
    }
}
function Invoke-DetectionRead($Session, $Spec) {
    Set-Status "Reading the detection methods of '$($Spec.Name)' from SCCM"
    $raw = @(Invoke-Sccm $Session $script:SccmDetectReadRemote @(,@{ Name = $Spec.Name; Folder = $Spec.Folder; NewestOnly = [bool]$Spec.NewestOnly; Max = $Spec.Max }))
    $rows = @(ConvertTo-DetectionCheckRows $raw)
    Write-Log "Detection check: $($rows.Count) deployment type(s) read, $(@($rows | Where-Object Level -eq 'Warn').Count) with a problem" 'OK'
    $rows
}
# $Spec.Items: App, DT, Technology, Rule (the new one), Old (the old rule, for the backup).
function Invoke-DetectionFix($Session, $Cfg, $Spec) {
    $items = @(foreach ($it in @($Spec.Items)) {
        $r = ConvertTo-DetectionRule $it.Rule
        $old = ConvertTo-DetectionRule $it.Old
        $h = @{}; foreach ($k in $r.Keys) { if ($k -notin 'LastTest', 'Changed', 'LogicalNames', 'Source') { $h[$k] = $r[$k] } }
        if ($h.Rules) { $h.Rules = @(@($h.Rules) | ForEach-Object { $s = @{}; foreach ($k in $_.Keys) { $s[$k] = $_[$k] }; $s }) }
        @{ App = [string]$it.App; DT = [string]$it.DT; Technology = [string]$it.Technology; Rule = $h
           ScriptText = $(if (Test-DetectionNeedsScript $r) { Get-DetectionScriptText $r } else { '' })
           RemoveNames = @($(if ($old -and $old.LogicalNames) { $old.LogicalNames })) }
    })
    # Backup of the old rules next to the log, so each change can be put back by hand.
    try {
        $bk = Join-Path (Split-Path $script:LogFile -Parent) ("detection-backup-{0:yyyy-MM-dd_HHmmss}.json" -f (Get-Date))
        @($Spec.Items | ForEach-Object { [ordered]@{ App = $_.App; DT = $_.DT; Old = $_.Old; OldText = ((Get-DetectionSummary $_.Old) -join ': '); New = $_.Rule } }) | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $bk -Encoding UTF8
        Write-Log "Old detection methods saved to $bk"
    } catch { Write-Log "The backup of the old detection methods could not be written: $($_.Exception.Message)" 'WARN' }
    Set-Status "Changing the detection method of $($items.Count) deployment type(s)"
    $res = @(Invoke-Sccm $Session $script:SccmDetectFixRemote @(,@{ Builder = $script:DetectionClauseBuilder.ToString(); Items = $items }))
    foreach ($x in $res) {
        $want = $Spec.Items | Where-Object { $_.App -eq $x.App -and $_.DT -eq $x.DT } | Select-Object -First 1
        $note = ''
        if ($x.Status -eq 'Changed') {
            $now = ConvertFrom-SccmDetection $x.After
            $a = (Get-DetectionSummary $now)[0]; $b = (Get-DetectionSummary $want.Rule)[0]
            if (Test-DetectionNeedsScript $want.Rule) { $ok = $now.Type -eq 'Script' } else { $ok = $a -eq $b }
            $note = if ($ok) { "now: $a" } else { "SCCM now shows '$a' (expected '$b'): check it in the console" }
            if (-not $ok) { $x.Status = 'Check in console' }
        }
        Write-Log "$($x.App) / $($x.DT): $($x.Status) $(if ($note) { "- $note" } else { "- $($x.Detail)" })" $(if ($x.Status -eq 'Changed') { 'OK' } elseif ($x.Status -eq 'FAILED') { 'ERROR' } else { 'WARN' })
        [pscustomobject]@{ Product = $x.App; Current = ''; Version = $x.DT; Result = $x.Status; File = $(if ($note) { $note } else { $x.Detail }); Reason = $x.Detail; Fix = ''; Detail = $x.Detail; Note = $(if ($note) { $note } else { $x.Detail }) }
    }
}
