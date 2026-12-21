# ScriptsCore.ps1 - SCCM Run Scripts: the script library (built-in + yours), parameters, safety check, versions,
# signing, export/import, "describe a problem" (same search order as Find fix), and publish / approve / run / results
# in SCCM (Software Library > Scripts). Dot-sourced by SccmExtras.ps1 after TenableCore.ps1.
#
# A library script: Id, Name (for a vulnerability: exactly the name Tenable publishes), Category, Ids (Tenable plugin
# IDs), Aliases (names / IDs in Qualys, Rapid7, OpenVAS), Cves, Severity, Description, Detect (exit 1 = needs the fix,
# 0 = fine), Fix, Rollback, Reboot, ReadOnly (diagnostics: safe to run anywhere), Note, Source, Version.

# Saved files (settings, sign-ins, branding, libraries) live in %ProgramData%\CustomizedPatchingTool (ToolHost.ps1),
# so the tool's own folder can be Program Files. A copy without ToolHost.ps1 keeps them next to its scripts.
if (-not (Get-Command Get-CptDataFolder -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'ToolHost.ps1'))) { . (Join-Path $PSScriptRoot 'ToolHost.ps1') }
$script:CptData = if (Get-Command Get-CptDataFolder -ErrorAction SilentlyContinue) { Get-CptDataFolder } else { $PSScriptRoot }
$script:ScriptLibPath = Join-Path $script:CptData 'script-library'
$script:ScriptCategories = @('Vulnerability fix', 'CIS hardening', 'Diagnostics', 'Maintenance', 'My scripts')
$script:ScriptPackFormat = 'CustomizedPatchingTool-Scripts/1'

function New-LibScript($E) {
    $g = { param($n, $d = '') if ($E -is [hashtable]) { if ($E.ContainsKey($n) -and $null -ne $E[$n]) { $E[$n] } else { $d } } elseif ($E.PSObject.Properties[$n] -and $null -ne $E.$n) { $E.$n } else { $d } }
    $al = & $g 'Aliases' $null
    [pscustomobject][ordered]@{
        Id = [string](& $g 'Id'); Name = [string](& $g 'Name'); Category = [string](& $g 'Category' 'My scripts')
        Ids = @(@(& $g 'Ids' @()) | Where-Object { $_ } | ForEach-Object { [string]$_ })
        Aliases = [pscustomobject]@{ Qualys = [string]$(if ($al) { $al.Qualys }); Rapid7 = [string]$(if ($al) { $al.Rapid7 }); OpenVAS = [string]$(if ($al) { $al.OpenVAS }) }
        Cves = @(@(& $g 'Cves' @()) | Where-Object { $_ } | ForEach-Object { [string]$_ })
        Severity = [string](& $g 'Severity'); Description = [string](& $g 'Description')
        Detect = [string](& $g 'Detect'); Fix = [string](& $g 'Fix'); Rollback = [string](& $g 'Rollback')
        Match = [string](& $g 'Match'); Reg = @(& $g 'Reg' @()); Audit = [string](& $g 'Audit'); Service = [string](& $g 'Service'); Scope = [string](& $g 'Scope'); Level = [int](& $g 'Level' 0); Reboot = [bool](& $g 'Reboot' $false); ReadOnly = [bool](& $g 'ReadOnly' $false); Note = [string](& $g 'Note')
        Source = [string](& $g 'Source' 'Built-in'); Version = [int](& $g 'Version' 1); Updated = [string](& $g 'Updated'); Author = [string](& $g 'Author')
    }
}
function ConvertTo-ScriptId([string]$Text) { $s = ($Text.ToLowerInvariant() -replace '[^a-z0-9]+', '-').Trim('-'); if ($s.Length -gt 60) { $s = $s.Substring(0, 60).Trim('-') }; $s }

# ---------------------------------------------------------------- the library
# Built-in: the fix templates of the Vulnerabilities window + ScriptLibrary.ps1 (loaded once).
function Get-BuiltInScripts {
    if ($script:BuiltInScriptCache) { return $script:BuiltInScriptCache }
    $list = New-Object System.Collections.Generic.List[object]
    $seen = New-Object System.Collections.Generic.HashSet[string]
    $lib = Join-Path $PSScriptRoot 'ScriptLibrary.ps1'
    if (Test-Path -LiteralPath $lib) { . $lib }
    foreach ($e in @($script:LibraryEntries)) { $x = New-LibScript $e; if ($x.Id -and $seen.Add($x.Id)) { $list.Add($x) } }
    foreach ($t in @($script:VulnTemplates)) {
        $id = "tpl-$($t.Key)"
        if (-not $seen.Add($id)) { continue }
        $list.Add((New-LibScript @{ Id = $id; Name = $t.Action; Category = 'Vulnerability fix'; Ids = $t.Ids; Description = "Tenable: $($t.Match -replace '\\', '')"; Match = $t.Match
            Detect = $t.Detect; Fix = $t.Fix; Rollback = $t.Rollback; Reboot = $t.Reboot; Note = $t.Note; Severity = '' }))
    }
    $script:BuiltInScriptCache = $list.ToArray()
    $script:BuiltInScriptCache
}
function Get-UserScripts {
    if (-not (Test-Path -LiteralPath $script:ScriptLibPath)) { return @() }
    @(Get-ChildItem -LiteralPath $script:ScriptLibPath -Filter '*.json' -File -ErrorAction SilentlyContinue | ForEach-Object {
        try { $x = New-LibScript (Get-Content -LiteralPath $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json); if ($x.Id) { $x } } catch { }
    })
}
# Everything: your scripts replace a built-in one with the same Id.
function Get-ScriptLibrary {
    $mine = @(Get-UserScripts)
    $ids = @($mine | ForEach-Object Id)
    @(@(Get-BuiltInScripts | Where-Object { $ids -notcontains $_.Id }) + $mine)
}
# Search by name, plugin ID, alias, CVE or Id. Several words must all match.
function Find-LibraryScripts([string]$Text = '', [string]$Category = '', $Library = $null) {
    if ($null -eq $Library) { $Library = Get-ScriptLibrary }
    $words = @($Text -split '\s+' | Where-Object { $_ })
    @($Library | Where-Object {
        if ($Category -and $Category -ne 'All' -and $_.Category -ne $Category) { return $false }
        $hay = "$($_.Id) $($_.Name) $($_.Ids -join ' ') $($_.Aliases.Qualys) $($_.Aliases.Rapid7) $($_.Aliases.OpenVAS) $($_.Cves -join ' ') $($_.Description)"
        foreach ($w in $words) { if ($hay -notlike "*$w*") { return $false } }
        $true
    })
}
# The library script for a vulnerability: plugin ID first, then the exact Tenable name, then an alias.
function Find-ScriptForVuln([string]$PluginId, [string]$Name, $Library = $null) {
    if ($null -eq $Library) { $Library = Get-ScriptLibrary }
    $hit = @($Library | Where-Object { $PluginId -and $_.Ids -contains $PluginId })[0]
    if (-not $hit -and $Name) { $hit = @($Library | Where-Object { $_.Name -eq $Name -or $_.Aliases.Qualys -eq $Name -or $_.Aliases.Rapid7 -eq $Name -or $_.Aliases.OpenVAS -eq $Name })[0] }
    if (-not $hit -and $Name) { $hit = @($Library | Where-Object { $_.Match -and $Name -match $_.Match })[0] }
    $hit
}

# ---------------------------------------------------------------- your scripts: save, versions, delete, export / import
function Get-ScriptVersionDir([string]$Id) { Join-Path (Join-Path $script:ScriptLibPath 'versions') $Id }
function Save-UserScript($Entry) {
    $e = New-LibScript $Entry
    if (-not $e.Name.Trim()) { throw 'Give the script a name (for a vulnerability: the name exactly as Tenable publishes it).' }
    if (-not $e.Fix.Trim() -and -not $e.Detect.Trim()) { throw 'The script is empty.' }
    foreach ($p in @(@('Detection', $e.Detect), @('Script', $e.Fix), @('Rollback', $e.Rollback))) {
        if (-not ([string]$p[1]).Trim()) { continue }
        $bad = @(Test-RunScript $p[1] | Where-Object Level -eq 'Error')
        if ($bad) { throw "$($p[0]): $(@($bad | ForEach-Object Text) -join ' ')" }
    }
    if (-not $e.Id) { $e.Id = 'my-' + (ConvertTo-ScriptId $e.Name) }
    if ($e.Category -notin $script:ScriptCategories) { $e.Category = 'My scripts' }
    New-Item -ItemType Directory -Force -Path $script:ScriptLibPath | Out-Null
    $file = Join-Path $script:ScriptLibPath "$($e.Id).json"
    $e.Version = 1
    if (Test-Path -LiteralPath $file) {
        $old = New-LibScript (Get-Content -LiteralPath $file -Raw -Encoding UTF8 | ConvertFrom-Json)
        $vd = Get-ScriptVersionDir $e.Id; New-Item -ItemType Directory -Force -Path $vd | Out-Null
        Copy-Item -LiteralPath $file -Destination (Join-Path $vd "$($old.Version).json") -Force
        $e.Version = $old.Version + 1
    } else {
        $b = @(Get-BuiltInScripts | Where-Object Id -eq $e.Id)[0]; if ($b) { $e.Version = $b.Version + 1 }
    }
    if ($e.Source -eq 'Built-in') { $e.Source = 'Yours (changed built-in)' } elseif (-not $e.Source -or $e.Source -notlike 'Imported*') { $e.Source = 'Yours' }
    $e.Updated = (Get-Date).ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
    $e.Author = "$env:USERDOMAIN\$env:USERNAME"
    $e | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $file -Encoding UTF8
    $e
}
function Get-UserScriptVersions([string]$Id) {
    $vd = Get-ScriptVersionDir $Id
    if (-not (Test-Path -LiteralPath $vd)) { return @() }
    @(Get-ChildItem -LiteralPath $vd -Filter '*.json' -File | ForEach-Object { try { $x = New-LibScript (Get-Content -LiteralPath $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json); $x | Add-Member -NotePropertyName File -NotePropertyValue $_.FullName -PassThru } catch { } } | Sort-Object Version -Descending)
}
# Puts an older version back (as a new version, so nothing is lost).
function Restore-UserScriptVersion([string]$Id, [int]$Version) {
    $v = @(Get-UserScriptVersions $Id | Where-Object Version -eq $Version)[0]
    if (-not $v) { throw "Version $Version of '$Id' not found." }
    $v.PSObject.Properties.Remove('File')
    Save-UserScript $v
}
# Removing one of your scripts keeps a copy in versions\<Id>\removed-<time>.json (a built-in one comes back).
function Remove-UserScript([string]$Id) {
    $file = Join-Path $script:ScriptLibPath "$Id.json"
    if (-not (Test-Path -LiteralPath $file)) { throw 'Only your own scripts can be removed.' }
    $vd = Get-ScriptVersionDir $Id; New-Item -ItemType Directory -Force -Path $vd | Out-Null
    Move-Item -LiteralPath $file -Destination (Join-Path $vd "removed-$(Get-Date -Format 'yyyyMMdd-HHmmss').json") -Force
}
function Export-ScriptLibrary([string]$Path, [string[]]$Ids = @()) {
    $all = @(Get-ScriptLibrary | Where-Object { -not $Ids -or $Ids -contains $_.Id })
    [pscustomobject]@{ Format = $script:ScriptPackFormat; Exported = (Get-Date).ToString('yyyy-MM-dd HH:mm'); By = "$env:USERDOMAIN\$env:USERNAME"; Scripts = $all } |
        ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $Path -Encoding UTF8
    $all.Count
}
# Imports a pack (or a single .ps1 file as one script). Every imported script is checked and saved as yours.
function Import-ScriptLibrary([string]$Path) {
    $out = New-Object System.Collections.Generic.List[string]
    if ($Path -match '\.ps1$') {
        $code = Get-Content -LiteralPath $Path -Raw
        $e = Save-UserScript @{ Name = [IO.Path]::GetFileNameWithoutExtension($Path); Category = 'My scripts'; Fix = $code; Source = "Imported from $([IO.Path]::GetFileName($Path))" }
        $out.Add("Imported $($e.Name)"); return $out
    }
    $j = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($j.Format -ne $script:ScriptPackFormat) { throw 'This is not a script pack of this tool.' }
    foreach ($s in @($j.Scripts)) {
        try { $x = New-LibScript $s; $x.Source = "Imported from $($j.By)"; $null = Save-UserScript $x; $out.Add("Imported $($x.Name)") }
        catch { $out.Add("Skipped $($s.Name): $($_.Exception.Message)") }
    }
    $out
}

# ---------------------------------------------------------------- parameters and safety
# The param() block of a script: Name, Type, Default, Mandatory, Help (the comment on the line above).
function Get-ScriptParams([string]$Code) {
    $tok = $null; $err = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($Code, [ref]$tok, [ref]$err)
    if (-not $ast.ParamBlock) { return @() }
    $lines = $Code -split "`r?`n"
    @(foreach ($p in $ast.ParamBlock.Parameters) {
        $mand = $false
        foreach ($a in $p.Attributes) { if ($a.TypeName.Name -eq 'Parameter') { foreach ($n in $a.NamedArguments) { if ($n.ArgumentName -eq 'Mandatory') { $mand = $true } } } }
        $ln = $p.Extent.StartLineNumber - 2
        $help = if ($ln -ge 0 -and $lines[$ln] -match '^\s*#\s*(.+)$') { $Matches[1] } else { '' }
        [pscustomobject]@{ Name = $p.Name.VariablePath.UserPath; Type = $(if ($p.StaticType) { $p.StaticType.Name } else { 'Object' }); Default = $(if ($p.DefaultValue) { $p.DefaultValue.Extent.Text.Trim("'", '"') } else { '' }); Mandatory = $mand; Help = $help }
    })
}
# Checks a script before it is saved, published or run: errors stop it, warnings are shown.
function Test-RunScript([string]$Code) {
    $r = New-Object System.Collections.Generic.List[object]
    foreach ($p in @(Test-VulnScript $Code)) { $r.Add([pscustomobject]@{ Level = 'Error'; Text = $p }) }
    $warn = [ordered]@{ 'Read-Host|Get-Credential|Out-GridView|Pause\b' = 'waits for a user (Run Scripts has no user: it would hang until the time-out)'
        'Write-Host' = 'uses Write-Host: Run Scripts shows only the output stream (use Write-Output or a plain string)'
        'Set-ExecutionPolicy' = 'changes the execution policy'; 'Disable-WindowsOptionalFeature|Uninstall-WindowsFeature|Remove-WindowsFeature' = 'removes a Windows feature (test on one server first)'
        'Stop-Service|Set-Service.+Disabled' = 'stops or disables a service'; 'net\s+user|New-LocalUser|Add-LocalGroupMember' = 'changes local accounts' }
    foreach ($k in $warn.Keys) { if ($Code -match "(?i)$k") { $r.Add([pscustomobject]@{ Level = 'Warning'; Text = "It $($warn[$k])." }) } }
    if ($Code.Length -gt 200000) { $r.Add([pscustomobject]@{ Level = 'Error'; Text = 'It is too long for SCCM Run Scripts.' }) }
    $r.ToArray()
}
# Runs a script on this PC in a separate Windows PowerShell (only detections and read-only scripts are offered for this).
# The script is written to %ProgramData%\CustomizedPatchingTool\work (not %TEMP%), signed when the tool is signed,
# and started with -ExecutionPolicy Bypass only when the execution policy would refuse it (ToolHost.ps1).
function Invoke-ScriptHere([string]$Code, [hashtable]$Params = @{}, [int]$TimeoutSec = 120) {
    $w = New-CptWorkScript $Code 'cpt-script'
    $f = $w.Path
    $args2 = @(Get-CptPowerShellArgs -NonInteractive -Bypass $w.Bypass) + @('-File', $f)
    foreach ($k in $Params.Keys) { $args2 += "-$k"; $args2 += [string]$Params[$k] }
    $psi = New-Object Diagnostics.ProcessStartInfo -Property @{ FileName = (Join-Path $PSHOME 'powershell.exe'); UseShellExecute = $false; RedirectStandardOutput = $true; RedirectStandardError = $true; CreateNoWindow = $true }
    if (-not (Test-Path -LiteralPath $psi.FileName)) { $psi.FileName = 'powershell.exe' }
    $psi.Arguments = ($args2 | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
    try {
        $p = [Diagnostics.Process]::Start($psi)
        $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit($TimeoutSec * 1000)) { try { $p.Kill() } catch { }; return [pscustomobject]@{ Code = -1; Out = "Stopped after $TimeoutSec seconds."; Err = '' } }
        [pscustomobject]@{ Code = $p.ExitCode; Out = $o.Result.Trim(); Err = $e.Result.Trim() }
    } finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
}
# Signs the script text with a code-signing certificate (for clients with the AllSigned execution policy).
function Set-ScriptTextSignature([string]$Code, $Certificate, [string]$TimestampServer = '') {
    if (-not $Certificate) { throw 'No code-signing certificate.' }
    $f = New-CptWorkFile 'cpt-sign' '.ps1'
    $clean = [regex]::Replace($Code, '(?s)\r?\n# SIG # Begin signature block.*$', '')
    Set-Content -LiteralPath $f -Value $clean -Encoding UTF8
    try {
        $p = @{ FilePath = $f; Certificate = $Certificate; HashAlgorithm = 'SHA256' }
        if ($TimestampServer) { $p.TimestampServer = $TimestampServer }
        $s = Set-AuthenticodeSignature @p
        if ($s.Status -ne 'Valid') { throw "Signing failed: $($s.StatusMessage)" }
        Get-Content -LiteralPath $f -Raw
    } finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
}
function Get-CodeSigningCerts { @(Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert -ErrorAction SilentlyContinue | Where-Object { $_.NotAfter -gt (Get-Date) -and $_.HasPrivateKey }) }

# The text that goes to SCCM for one part of a library script. Fix / Rollback scripts first run the detection
# (when there is one) and do nothing on a server that does not need it.
function New-RunScriptText($S, [string]$Part = 'Fix') {
    $head = "# $($S.Name) - $Part`r`n# Customized Patching Tool script library: $($S.Id), version $($S.Version)$(if ($S.Ids) { ", Tenable plugin $($S.Ids -join ', ')" })`r`n"
    switch ($Part) {
        'Detect' { return $head + $S.Detect }
        'Rollback' { if (-not $S.Rollback.Trim()) { throw "'$($S.Name)' has no rollback script." }; return $head + $S.Rollback }
        default {
            if (-not $S.Fix.Trim()) { return $head + $S.Detect }
            if (-not $S.Detect.Trim() -or $S.ReadOnly -or (Get-ScriptParams $S.Fix).Count -or $S.Fix -like '# Hardening pick-list*') { return $head + $S.Fix }
            $det = $S.Detect -replace "(?m)^'@", " '@"
            $fix = $S.Fix -replace "(?m)^'@", " '@"
            return $head + @"
`$ErrorActionPreference = 'Continue'
`$d = Join-Path `$env:TEMP ('cpt-' + [guid]::NewGuid().ToString('n'))
New-Item -ItemType Directory -Path `$d -Force | Out-Null
Set-Content -LiteralPath (Join-Path `$d 'detect.ps1') -Encoding UTF8 -Value @'
$det
'@
Set-Content -LiteralPath (Join-Path `$d 'fix.ps1') -Encoding UTF8 -Value @'
$fix
'@
`$before = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path `$d 'detect.ps1'); `$bc = `$LASTEXITCODE
if (`$bc -eq 0) { Remove-Item -LiteralPath `$d -Recurse -Force; "Not needed: `$((@(`$before) -join ' ').Trim())"; exit 0 }
`$out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path `$d 'fix.ps1'); `$fc = `$LASTEXITCODE
`$after = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path `$d 'detect.ps1'); `$ac = `$LASTEXITCODE
Remove-Item -LiteralPath `$d -Recurse -Force
"Fix: `$((@(`$out) -join ' ').Trim()) | After: `$((@(`$after) -join ' ').Trim())"
if (`$fc -eq 3010) { exit 3010 } elseif (`$ac -eq 0) { exit 0 } else { exit 1 }
"@
        }
    }
}

# ---------------------------------------------------------------- describe a problem -> a script (same search order)
# The problem text goes to the free sources and AI after host names / IP addresses are removed.
function New-ProblemPrompt([string]$Problem, $Intel = $null) {
    @"
You are helping a Windows server administrator who manages servers with Microsoft SCCM (Run Scripts).

The problem: $(Remove-HostData $Problem)
$(Format-VulnIntelForPrompt $Intel)

Check the vendor's official guidance online, then give me Windows PowerShell 5.1 scripts that run as SYSTEM through SCCM Run Scripts, with no user interaction and no Write-Host:

1. A detection script in a code block marked ``````detect``````: it prints one line and exits 1 when this server has the problem, or prints one line and exits 0 when it does not.
2. A fix script in a code block marked ``````fix``````: it fixes the problem, is safe to run twice, prints what it did, and exits 0 (or 3010 when a restart is needed). Do not restart the server. Before changing anything, it saves the old values (only the first time) to a JSON file under %ProgramData%\CustomizedPatchingTool\rollback\.
3. A rollback script in a code block marked ``````rollback``````: it reads that JSON file and puts the old values back, and prints 'Nothing to roll back' when the file is missing.

If the problem only needs information (a diagnostic), give one read-only script in a block marked ``````fix`````` and say so. After the blocks, list in a few lines: the source you used, what could break, and whether a restart is needed.
"@ -replace '``````', '```'
}
function Find-ProblemScript([string]$Problem, $Settings = $null, [hashtable]$Keys = @{}, [scriptblock]$Log = $null) {
    if (-not $Problem.Trim()) { throw 'Describe the problem first.' }
    if (-not $Settings) { $Settings = Get-AiSettings }
    # 0. offline: the library
    $words = @(($Problem -replace '[^\w\.\- ]', ' ') -split '\s+' | Where-Object { $_.Length -ge 4 } | Select-Object -First 6)
    $lib = @(Get-ScriptLibrary)
    $hits = @($lib | ForEach-Object { $s = $_; $hay = "$($s.Name) $($s.Description) $($s.Ids -join ' ') $($s.Cves -join ' ')"; $n = @($words | Where-Object { $hay -like "*$_*" }).Count; if ($n -ge [Math]::Max(1, [Math]::Ceiling($words.Count * 0.6))) { [pscustomobject]@{ S = $s; N = $n } } } | Sort-Object N -Descending | Select-Object -First 5 | ForEach-Object S)
    if ($Log) { & $Log "0. Script library: $(if ($hits) { "$($hits.Count) match(es)" } else { 'no match' })" }
    # 1-3. the Find fix chain, with the problem as the "vulnerability"
    $cves = @([regex]::Matches($Problem, '(?i)CVE-\d{4}-\d{4,7}') | ForEach-Object { $_.Value.ToUpper() } | Select-Object -Unique)
    $v = [pscustomobject]@{ PluginId = ''; Name = (Remove-HostData (($Problem -split "`n")[0])).Trim(); Severity = ''; Cvss = ''; CveText = ($cves -join ', '); Cves = $cves; Synopsis = ''; Description = (Remove-HostData $Problem); Solution = ''; SeeAlso = ''; Findings = ''
        Prompt = (New-ProblemPrompt $Problem) }
    $fix = Find-VulnFixChain $v $Settings @() @() $Keys $Log
    [pscustomobject]@{ Library = $hits; Fix = $fix }
}

# ---------------------------------------------------------------- SCCM (Software Library > Scripts)
# Creates the script (or reuses one with the same name and text) and approves it when the site allows the author to.
$script:SccmRunScriptPublishRemote = {
    param($S)   # Name, Text, Description, Approve, Comment
    $ErrorActionPreference = 'Stop'
    $msgs = New-Object System.Collections.Generic.List[string]
    $name = $S.Name
    $same = $null
    foreach ($x in @(Get-CMScript -ScriptName $name -Fast)) {
        $t = ''; try { $t = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String([string]$x.Script)) } catch { }
        if ($t.TrimStart([char]0xFEFF).Trim() -eq ([string]$S.Text).Trim()) { $same = $x; break }
    }
    if ($same) { $sc = $same; $msgs.Add("Script '$name' already in SCCM with the same text, reused") }
    else {
        if (@(Get-CMScript -ScriptName $name -Fast).Count) { $name = "$name ($(Get-Date -Format 'yyyy-MM-dd HHmm'))" }
        $sc = New-CMScript -ScriptName $name -ScriptText $S.Text -Fast
        $msgs.Add("Script '$name' created in SCCM (Software Library > Scripts)")
    }
    $guid = [string]$sc.ScriptGuid
    $approved = [int]$sc.ApprovalState -eq 3
    if ($S.Approve -and -not $approved) {
        try { Approve-CMScript -ScriptGuid $guid -Comment $S.Comment; $approved = $true; $msgs.Add('Approved') }
        catch { $msgs.Add("Not approved yet: $($_.Exception.Message). Another administrator approves it in Software Library > Scripts, or allow script authors to approve their own scripts in the hierarchy settings.") }
    }
    [pscustomobject]@{ Guid = $guid; Name = $name; Approved = $approved; Messages = @($msgs) }
}
# Runs an approved script on devices (names) or on a collection. Returns the client operation ID.
$script:SccmRunScriptRunRemote = {
    param($S)   # Guid, Collection, Devices, Params (hashtable)
    $ErrorActionPreference = 'Stop'
    $p = @{ ScriptGuid = $S.Guid; PassThru = $true }
    if ($S.Params -and $S.Params.Count) { $p.ScriptParameter = $S.Params }
    $missing = @()
    if ($S.Collection) {
        $c = Get-CMCollection -Name $S.Collection
        if (-not $c) { throw "Collection '$($S.Collection)' not found." }
        $op = Invoke-CMScript @p -CollectionId $c.CollectionID
        $targets = [int]$c.MemberCount
    } else {
        $devs = @(foreach ($n in @($S.Devices)) { $d = Get-CMDevice -Name $n -Fast; if ($d) { $d } else { $missing += $n } })
        if (-not $devs) { throw 'None of these devices is in SCCM.' }
        $op = Invoke-CMScript @p -Device $devs
        $targets = $devs.Count
    }
    $id = 0; foreach ($n in 'OperationID', 'OperationId', 'ID', 'ClientOperationID') { try { if ($op.$n) { $id = [int64]$op.$n; break } } catch { } }
    if (-not $id) {
        $last = @(Invoke-CMWmiQuery -Query "SELECT * FROM SMS_ClientOperation WHERE Type = 135 ORDER BY ID DESC" -Option Fast)[0]
        if ($last) { $id = [int64]$last.ID }
    }
    [pscustomobject]@{ OperationId = $id; Targets = $targets; Missing = $missing }
}
# Results per device: exit code and output (from SMS_ScriptsExecutionStatus).
$script:SccmRunScriptStatusRemote = {
    param($S)   # OperationId
    $ErrorActionPreference = 'Stop'
    foreach ($r in @(Invoke-CMWmiQuery -Query "SELECT * FROM SMS_ScriptsExecutionStatus WHERE ClientOperationId = $([int64]$S.OperationId)" -Option Fast)) {
        $name = ''; foreach ($n in 'DeviceName', 'ResourceName') { try { if ($r.$n) { $name = [string]$r.$n; break } } catch { } }
        if (-not $name) { $d = @(Invoke-CMWmiQuery -Query "SELECT Name FROM SMS_R_System WHERE ResourceID = $([int]$r.ResourceId)" -Option Fast)[0]; if ($d) { $name = [string]$d.Name } }
        $code = $null; try { $code = [int]$r.ScriptExitCode } catch { }
        $out = ''; try { $out = [string]$r.ScriptOutput } catch { }
        try { $j = $out | ConvertFrom-Json -ErrorAction Stop; if ($j -is [string]) { $out = $j } elseif ($j) { $out = (@($j) | ForEach-Object { [string]$_ }) -join ' ' } } catch { }
        [pscustomobject]@{ Device = $name; ResourceId = [int]$r.ResourceId; ExitCode = $code; Output = $out.Trim()
            State = $(if ($null -eq $code) { 'Running' } elseif ($code -eq 0) { 'Succeeded' } elseif ($code -eq 3010) { 'Succeeded (restart needed)' } elseif ($code -eq 1) { 'Needs the fix / failed' } else { 'Failed' }) }
    }
}
# One publish + optional run, called by the SCCM job (SccmExtras.ps1, action RunScript).
function Invoke-RunScriptJob($Session, $Spec) {
    $res = New-Object System.Collections.Generic.List[object]
    Set-Status "SCCM Run Scripts: '$($Spec.Name)'"
    $pub = Invoke-Sccm $Session $script:SccmRunScriptPublishRemote @(,@{ Name = $Spec.Name; Text = $Spec.Text; Approve = [bool]$Spec.Approve; Comment = "Customized Patching Tool: $($Spec.Comment)" })
    foreach ($m in @($pub.Messages)) { Write-Log "$($pub.Name): $m" 'OK' }
    $run = $null
    if ($Spec.Run) {
        if (-not $pub.Approved) { throw "'$($pub.Name)' is not approved yet, so it cannot run. $(@($pub.Messages)[-1])" }
        Assert-NotCancelled
        $run = Invoke-Sccm $Session $script:SccmRunScriptRunRemote @(,@{ Guid = $pub.Guid; Collection = $Spec.Collection; Devices = @($Spec.Devices); Params = $Spec.Params })
        Write-Log "$($pub.Name): started on $($run.Targets) device(s)$(if ($Spec.Collection) { " of '$($Spec.Collection)'" }) (operation $($run.OperationId))$(if (@($run.Missing).Count) { "; not in SCCM: $(@($run.Missing) -join ', ')" })" 'OK'
    }
    [pscustomobject]@{ Publish = $pub; Run = $run }
}
# Run history (script-runs.json in %ProgramData%\CustomizedPatchingTool): what ran where, to read the results later.
$script:ScriptRunsPath = Join-Path $script:CptData 'script-runs.json'
function Read-ScriptRuns { if (Test-Path -LiteralPath $script:ScriptRunsPath) { try { @(Get-Content -LiteralPath $script:ScriptRunsPath -Raw -Encoding UTF8 | ConvertFrom-Json | ForEach-Object { $_ }) } catch { @() } } else { @() } }
function Add-ScriptRun($Run) {
    $all = @(@(Read-ScriptRuns) + @($Run) | Select-Object -Last 200)
    ConvertTo-Json -InputObject @($all) -Depth 5 | Set-Content -LiteralPath $script:ScriptRunsPath -Encoding UTF8
}

# ---------------------------------------------------------------- AI: explain a script, or why it failed (same order: free AI, then the API)
# The script, exit code and output go to the AI after host names / IP addresses are removed.
function New-ExplainPrompt([string]$Code, [string]$ExitCode = '', [string]$Output = '') {
    $failed = ($ExitCode -ne '' -and $ExitCode -ne '0') -or $Output.Trim()
    $t = "You are helping a Windows server administrator who runs PowerShell 5.1 scripts on servers through Microsoft SCCM Run Scripts (as SYSTEM, no user interaction).`n`n"
    $t += "The script:`n``````powershell`n$(Remove-HostData $Code)`n```````n`n"
    if ($failed) {
        $o = Remove-HostData $Output; if ($o.Length -gt 6000) { $o = $o.Substring(0, 6000) + "`n..." }
        $t += "It ran on a server and returned exit code $(if ($ExitCode) { $ExitCode } else { '(none)' }) with this output:`n```````n$o`n```````n`n"
        $t += "Explain in plain words why it failed, and what to check on the server. Then give a corrected full script in one code block marked ``````fix`````` that is safe to run twice, keeps the same purpose, and does not restart the server. If the script is right and the server itself must be fixed, say so and give no code block."
    } else {
        $t += "Explain in plain words, in a few short lines: what this script does, what it changes on the server, whether it needs a restart, and anything risky in it. Do not rewrite it. If you see a real bug, give a corrected full script in one code block marked ``````fix``````."
    }
    $t -replace '``````', '```'
}
function Invoke-AiScriptHelp([string]$Prompt, $Settings = $null, [hashtable]$Keys = @{}, [scriptblock]$Log = $null) {
    if (-not $Settings) { $Settings = Get-AiSettings }
    $order = @(@(@($Settings.FreeAi) | Where-Object { $_ }) + @($(if ($Settings.PaidApi) { $Settings.PaidApi })) | Select-Object -Unique)
    if (-not $order.Count) { throw 'Free AI and the API are both turned off in AI settings.' }
    $v = [pscustomobject]@{ PluginId = ''; Name = 'Script help'; Severity = ''; Cvss = ''; CveText = ''; Cves = @(); Synopsis = ''; Description = ''; Solution = ''; SeeAlso = ''; Findings = ''; Prompt = $Prompt }
    $why = New-Object System.Collections.ArrayList
    foreach ($p in $order) {
        $isFree = @($Settings.FreeAi) -contains $p
        $label = "$($script:AiProviders[$p].Short)$(if ($isFree) { ' (free AI)' } else { ' (API)' })"
        $key = if ($Keys.ContainsKey($p)) { [string]$Keys[$p] } else { Get-AiApiKey $p }
        $no = Get-AiReadyReason $p $Settings $key
        if ($no) { [void]$why.Add("$($label): $no"); if ($Log) { & $Log "$($label): $no" }; continue }
        if ($Log) { & $Log "Asking $label..." }
        $s2 = $Settings.PSObject.Copy(); $s2.Provider = $p
        $script:AiLastText = ''; $f = $null
        try { $f = Invoke-AiVulnFix $v $s2 $key $null } catch { if (-not $script:AiLastText) { [void]$why.Add("$($label): $($_.Exception.Message)"); if ($Log) { & $Log "$($label): $($_.Exception.Message)" }; continue } }
        $text = [string]$script:AiLastText
        $notes = ([regex]::Replace($text, '```(?:fix|detect|rollback)[\s\S]*?```', '')).Trim()
        return [pscustomobject]@{ Source = $label; Text = $notes; Fix = $(if ($f) { [string]$f.Fix } else { [string](Read-VulnScriptsFromText $text).Fix }) }
    }
    throw "No AI answered. $($why -join '; ')"
}

# ---------------------------------------------------------------- hardening pick-list (CIS settings chosen one by one)
# The settings that can go into one combined script: registry values, audit subcategories and services.
function Get-HardeningItems($Library = $null) {
    if ($null -eq $Library) { $Library = Get-ScriptLibrary }
    @($Library | Where-Object { $_.Category -eq 'CIS hardening' -and (@($_.Reg).Count -or $_.Audit -or $_.Service) })
}
# One SCCM script for the chosen settings. Detect: lists what is not set (exit 1 when something is). Fix: saves the
# old values (the same rollback files as the single scripts) and sets them (exit 3010 when one needs a restart).
# Rollback: puts every saved value back. Settings for member servers only / domain controllers only are skipped
# on the other kind of server.
function New-HardeningScript($Items, [string]$Part = 'Fix') {
    $Items = @($Items | Where-Object { $_ })
    if (-not $Items.Count) { throw 'Choose at least one setting.' }
    $q = { param($t) "'" + ([string]$t -replace "'", "''") + "'" }
    $rows = foreach ($e in $Items) {
        $kind = if (@($e.Reg).Count) { 'Reg' } elseif ($e.Audit) { 'Audit' } else { 'Service' }
        $set = '@()'
        if ($kind -eq 'Reg') {
            $parts = @(foreach ($r in @($e.Reg)) { $v = if ($r[2] -is [string]) { & $q $r[2] } else { [string]$r[2] }; "@($(& $q $r[0]), $(& $q $r[1]), $v, $(& $q $(if (@($r).Count -gt 3) { $r[3] } else { 'DWord' })))" })
            $set = '@(' + $(if ($parts.Count -eq 1) { ', ' }) + ($parts -join ', ') + ')'
        }
        "    @{ Id = $(& $q $e.Id); Name = $(& $q $e.Name); Kind = '$kind'; Scope = $(& $q $e.Scope); Reboot = `$$([bool]$e.Reboot); Set = $set; Audit = $(& $q $e.Audit); Service = $(& $q $e.Service) }"
    }
    $head = "# Hardening pick-list - $($Part): $($Items.Count) setting(s) (CIS Microsoft Windows Server benchmark)`r`n# Customized Patching Tool, built $(Get-Date -Format 'yyyy-MM-dd HH:mm')`r`n"
    $common = $script:RegHelper + "`n" + $script:RegBackupHelper + "`n" + @'
function Get-AuditMap {
    $f = Join-Path $env:TEMP ('cpt-audit-' + [guid]::NewGuid().ToString('n') + '.csv')
    & auditpol.exe /backup "/file:$f" | Out-Null
    $m = @{}; foreach ($r in @(Import-Csv -LiteralPath $f -ErrorAction SilentlyContinue)) { if ($r.'Subcategory GUID' -and "$($r.'Setting Value')" -match '^\d+$') { $m[$r.'Subcategory GUID'.ToUpper()] = [int]$r.'Setting Value' } }
    Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
    $m
}
function Set-AuditValue([string]$Guid, [int]$Value) {
    & auditpol.exe /set "/subcategory:$Guid" "/success:$(if ($Value -band 1) { 'enable' } else { 'disable' })" "/failure:$(if ($Value -band 2) { 'enable' } else { 'disable' })" | Out-Null
    $LASTEXITCODE
}
function Get-BackupFile([string]$Id) { Join-Path $env:ProgramData "CustomizedPatchingTool\rollback\$Id.json" }
function Test-Item($e) {
    switch ($e.Kind) {
        'Reg' { @(foreach ($w in $e.Set) { $v = Get-RegValue $w[0] $w[1]; if ("$v" -ne "$($w[2])") { $w[1] } }).Count -eq 0 }
        'Audit' { $g, $want = $e.Audit -split '\|'; $cur = [int]$script:Audit[$g.ToUpper()]; ($cur -band [int]$want) -eq [int]$want }
        'Service' { $s = Get-CimInstance Win32_Service -Filter "Name='$($e.Service)'" -ErrorAction SilentlyContinue; (-not $s) -or ($s.StartMode -eq 'Disabled' -and $s.State -ne 'Running') }
    }
}
$isDc = [bool](Get-Service NTDS -ErrorAction SilentlyContinue)
$script:Audit = Get-AuditMap
$lines = New-Object System.Collections.Generic.List[string]
$list = @(
'@ + "`n" + ($rows -join "`n") + "`n)`n" + '$list = @($list | Where-Object { -not (($_.Scope -eq ''MS'' -and $isDc) -or ($_.Scope -eq ''DC'' -and -not $isDc)) })' + "`n"
    $body = switch ($Part) {
        'Detect' { @'
$need = @($list | Where-Object { -not (Test-Item $_) })
foreach ($e in $need) { $lines.Add("NEEDED: $($e.Name)") }
"$($need.Count) of $($list.Count) setting(s) need the change."
$lines
if ($need.Count) { exit 1 } else { exit 0 }
'@ }
        'Rollback' { @'
$n = 0
foreach ($e in $list) {
    try {
        switch ($e.Kind) {
            'Reg' { if (Restore-RegBackup $e.Id) { $n++; $lines.Add("Back: $($e.Name)") } }
            'Audit' { $f = Get-BackupFile $e.Id; if (Test-Path -LiteralPath $f) { $b = Get-Content -LiteralPath $f -Raw | ConvertFrom-Json; [void](Set-AuditValue $b.Guid ([int]$b.Value)); Remove-Item -LiteralPath $f -Force; $n++; $lines.Add("Back: $($e.Name)") } }
            'Service' { $f = Get-BackupFile $e.Id; if (Test-Path -LiteralPath $f) { $b = Get-Content -LiteralPath $f -Raw | ConvertFrom-Json; $mode = switch ([string]$b.StartMode) { 'Auto' { 'Automatic' } 'Manual' { 'Manual' } default { 'Disabled' } }; Set-Service -Name $e.Service -StartupType $mode; if ($b.State -eq 'Running') { Start-Service -Name $e.Service -ErrorAction SilentlyContinue }; Remove-Item -LiteralPath $f -Force; $n++; $lines.Add("Back: $($e.Name)") } }
        }
    } catch { $lines.Add("Failed: $($e.Name): $($_.Exception.Message)") }
}
"$n of $($list.Count) setting(s) put back (the others had no backup on this server)."
$lines
exit 0
'@ }
        default { @'
$changed = 0; $failed = 0; $reboot = $false
foreach ($e in $list) {
    if (Test-Item $e) { continue }
    try {
        switch ($e.Kind) {
            'Reg' { Save-RegBackup $e.Id $e.Set; foreach ($w in $e.Set) { Set-RegValue $w[0] $w[1] $w[2] $w[3] } }
            'Audit' {
                $g, $want = $e.Audit -split '\|'; $cur = [int]$script:Audit[$g.ToUpper()]; $f = Get-BackupFile $e.Id
                if (-not (Test-Path -LiteralPath $f)) { New-Item -ItemType Directory -Force -Path (Split-Path $f) | Out-Null; ConvertTo-Json -InputObject @{ Guid = $g; Value = $cur } | Set-Content -LiteralPath $f -Encoding UTF8 }
                if ((Set-AuditValue $g ($cur -bor [int]$want)) -ne 0) { throw 'auditpol failed' }
            }
            'Service' {
                $s = Get-CimInstance Win32_Service -Filter "Name='$($e.Service)'"; $f = Get-BackupFile $e.Id
                if (-not (Test-Path -LiteralPath $f)) { New-Item -ItemType Directory -Force -Path (Split-Path $f) | Out-Null; ConvertTo-Json -InputObject @{ StartMode = [string]$s.StartMode; State = [string]$s.State } | Set-Content -LiteralPath $f -Encoding UTF8 }
                Stop-Service -Name $e.Service -Force -ErrorAction SilentlyContinue; Set-Service -Name $e.Service -StartupType Disabled
            }
        }
        $changed++; if ($e.Reboot) { $reboot = $true }; $lines.Add("Set: $($e.Name)")
    } catch { $failed++; $lines.Add("Failed: $($e.Name): $($_.Exception.Message)") }
}
$script:Audit = Get-AuditMap
$still = @($list | Where-Object { -not (Test-Item $_) }).Count
"$changed setting(s) changed, $failed failed, $still of $($list.Count) still not as wanted$(if ($reboot) { ' (a restart is needed)' }). A Group Policy that sets other values wins at the next refresh."
$lines
if ($failed -or $still) { exit 1 } elseif ($reboot) { exit 3010 } else { exit 0 }
'@ }
    }
    $head + $common + $body
}
