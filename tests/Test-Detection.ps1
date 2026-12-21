# Test-Detection.ps1 - detection methods: rules, SCCM XML reading, warnings, fixes, scripts and the
# test on this PC (no SCCM needed). Also opens the Detection window and the Detection check window offline.
# Run with Windows PowerShell 5.1:  powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\tests\Test-Detection.ps1
# Writes tests\results\detection-results.txt (and screenshots detection-*.png on Windows).
param([switch]$Print)
$ErrorActionPreference = 'Stop'
$tmpBase = if ($env:TEMP) { $env:TEMP } else { '/tmp' }
$env:CPT_DATA = Join-Path $tmpBase ("cpt-data-" + [IO.Path]::GetFileNameWithoutExtension($PSCommandPath) + "-$PID")
New-Item -ItemType Directory -Force -Path $env:CPT_DATA | Out-Null
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $PSScriptRoot 'results'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$log = New-Object System.Collections.Generic.List[string]
$fail = 0
function Say([string]$t) { $log.Add($t); Write-Host $t }
function Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
    if ($Ok) { Say "PASS  $Name" } else { $script:fail++; Say "FAIL  $Name  $Detail" }
}
$onWindows = $PSVersionTable.PSVersion.Major -le 5 -or $IsWindows
Say "PowerShell $($PSVersionTable.PSVersion) on $([Environment]::OSVersion.VersionString)"

foreach ($f in 'DetectionCore.ps1', 'SccmCore.ps1', 'SccmPublisher-GUI.ps1', 'SccmExtras.ps1', 'SccmExtras-GUI.ps1', 'Detection-GUI.ps1') {
    $tok = $null; $err = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root $f), [ref]$tok, [ref]$err)
    Check "parse $f" (-not $err) (($err | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }) -join ' | ')
}
. (Join-Path $root 'PatchingCore.ps1')
. (Join-Path $root 'SccmCore.ps1')

# 1. {version}, summaries, errors.
$file = [ordered]@{ Type = 'File'; Path = '%ProgramFiles%\Google\Chrome\Application'; File = 'chrome.exe'; Operator = 'GreaterEquals'; Version = '{version}'; Is64 = $true }
$r = Resolve-DetectionRule $file '143.0.7499.40'
Check 'resolve {version}' ($r.Version -eq '143.0.7499.40') $r.Version
Check 'resolve keeps the saved rule' ($file.Version -eq '{version}')
Check 'resolve 26.002.22031 -> 26.2.22031' ((Resolve-DetectionRule $file '26.002.22031').Version -eq '26.2.22031')
$java = Resolve-DetectionRule ([ordered]@{ Type = 'FileExists'; Path = '%ProgramFiles%\Java\jre1.8.0_{update}\bin'; File = 'java.exe' }) '8u471'
Check 'resolve {update} (Oracle Java 8u471)' ($java.Path -eq '%ProgramFiles%\Java\jre1.8.0_471\bin') $java.Path
Check 'summary file version' ((Get-DetectionSummary $r)[0] -eq 'File version ≥ 143.0.7499.40') (Get-DetectionSummary $r)[0]
Check 'no errors in a good rule' (@(Get-DetectionErrors $file).Count -eq 0) (@(Get-DetectionErrors $file) -join '; ')
Check 'error: bad product code' (@(Get-DetectionErrors ([ordered]@{ Type = 'MsiCode'; ProductCode = 'abc' })).Count -eq 1)
Check 'error: version text' (@(Get-DetectionErrors ([ordered]@{ Type = 'File'; Path = 'x'; File = 'y.exe'; Version = 'latest' })).Count -eq 1)
Check 'error: empty script' (@(Get-DetectionErrors ([ordered]@{ Type = 'Script'; Text = ' ' })).Count -eq 1)
$one = ConvertTo-DetectionRule ([ordered]@{ Type = 'Multi'; Connector = 'And'; Rules = [ordered]@{ Type = 'File'; Path = 'a'; File = 'b.exe'; Version = '1.0' } })
Check 'a Multi rule with one rule stays one rule' (@($one.Rules).Count -eq 1 -and $one.Rules[0].Type -eq 'File')

# 2. Saved per app; a test result belongs to the rule it tested.
Save-DetectionRule 'Chrome' $file
Check 'saved rule read back' ((Get-DetectionRule 'Chrome').Path -eq $file.Path)
Save-DetectionTest 'Chrome' $file @([pscustomobject]@{ Device = 'PC-IT-014'; Detected = $true; Error = $false }, [pscustomobject]@{ Device = 'SRV-APP-02'; Detected = $false; Error = $false })
$t = (Get-DetectionRule 'Chrome').LastTest
Check 'last test saved' ($t.Detected -eq 'PC-IT-014' -and $t.NotDetected -eq 'SRV-APP-02' -and $t.Key -eq (Get-DetectionKey $file))
Save-DetectionRule 'Chrome' $file
Check 'saving the same rule keeps the test' ((Get-DetectionRule 'Chrome').LastTest.Detected -eq 'PC-IT-014')
$file2 = ConvertTo-DetectionRule $file; $file2.Version = '1.0'
Check 'a changed rule has another key' ((Get-DetectionKey $file2) -ne (Get-DetectionKey $file))
Save-DetectionRule 'Chrome' $null
Check 'Automatic keeps only the test' ((Get-DetectionRule 'Chrome').Type -eq 'Auto')

# 3. Warnings and suggested fixes.
$msi = [ordered]@{ Type = 'MsiCode'; ProductCode = '{6C3B1234-1111-2222-3333-444455556666}' }
Check 'warn: product code on a self-updating app' (@(Get-DetectionWarnings $msi 'Google Chrome 142.0.7444.176').Count -ge 1)
Check 'no warning: product code on 7-Zip' (@(Get-DetectionWarnings $msi '7-Zip 24.09').Count -eq 0)
$fx = Get-SuggestedDetectionFix $msi 'Google Chrome 142.0.7444.176' '142.0.7444.176'
Check 'fix: Chrome -> Programs and Features ≥' ($fx.Type -eq 'Arp' -and $fx.Name -eq 'Google Chrome' -and $fx.Version -eq '142.0.7444.176') ($fx | ConvertTo-Json -Compress)
$ex = [ordered]@{ Type = 'FileExists'; Path = '%ProgramFiles%\Notepad++'; File = 'notepad++.exe'; Is64 = $true }
Check 'warn: exists without version' (@(Get-DetectionWarnings $ex 'Notepad++ 8.8.7').Count -ge 1)
$fx = Get-SuggestedDetectionFix $ex 'Notepad++ 8.8.7' '8.8.7'
Check 'fix: exists -> file version ≥' ($fx.Type -eq 'File' -and $fx.Version -eq '8.8.7' -and $fx.Operator -eq 'GreaterEquals')
$eq = [ordered]@{ Type = 'Registry'; Hive = 'LocalMachine'; Key = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{26A24AE4-039D-4CA4-87B4-2F64180471F0}'; ValueName = 'DisplayVersion'; DataType = 'Version'; Operator = 'IsEquals'; Value = '8.0.4610.11'; Is64 = $true }
Check 'warn: exact version' (@(Get-DetectionWarnings $eq 'Oracle Java 8 Update 461').Count -ge 1)
Check 'fix: = -> ≥' ((Get-SuggestedDetectionFix $eq 'Oracle Java 8 Update 461' '8u461').Operator -eq 'GreaterEquals')
$str = [ordered]@{ Type = 'Registry'; Key = 'SOFTWARE\X'; ValueName = 'Version'; DataType = 'String'; Operator = 'GreaterEquals'; Value = '10.0' }
Check 'warn: version compared as text' (@(Get-DetectionWarnings $str 'X').Count -ge 1)
Check 'fix: text -> Version' ((Get-SuggestedDetectionFix $str 'X' '').DataType -eq 'Version')
$x86 = [ordered]@{ Type = 'File'; Path = '%ProgramFiles%\WinRAR'; File = 'WinRAR.exe'; Operator = 'GreaterEquals'; Version = '7.12'; Is64 = $false }
Check 'warn: 64-bit off with %ProgramFiles%' (@(Get-DetectionWarnings $x86 'WinRAR 7.12').Count -ge 1)
$arp = [ordered]@{ Type = 'Arp'; Name = 'Zoom'; Match = 'StartsWith' }
Check 'warn: Programs and Features without version' (@(Get-DetectionWarnings $arp 'Zoom Workplace 6.5.9').Count -ge 1)
Check 'fix: add version ≥' ((Get-SuggestedDetectionFix $arp 'Zoom Workplace 6.5.9' '6.5.9').Version -eq '6.5.9')

# 4. Reading what SCCM has (the detection XML of a deployment type).
$ns = 'xmlns="http://schemas.microsoft.com/SystemsCenterConfigurationManager/2009/07/10/DesiredConfiguration"'
$rulesNs = 'xmlns="http://schemas.microsoft.com/SystemsCenterConfigurationManager/2009/06/14/Rules"'
function New-Edm([string]$Settings, [string]$Expr) { "<?xml version=`"1.0`" encoding=`"utf-16`"?><EnhancedDetectionMethod xmlns=`"http://schemas.microsoft.com/SystemCenterConfigurationManager/2009/AppMgmtDigest`"><Settings xmlns=`"http://schemas.microsoft.com/SystemCenterConfigurationManager/2009/AppMgmtDigest`">$Settings</Settings><Rule id=`"x`" Severity=`"Informational`" NonCompliantWhenSettingIsNotFound=`"false`" $rulesNs><Annotation/>$Expr</Rule></EnhancedDetectionMethod>" }
function New-Leaf([string]$Op, [string]$Setting, [string]$Source, [string]$Method, [string]$Path, [string]$Type, [string]$Value) {
    "<Expression><Operator>$Op</Operator><Operands><SettingReference AuthoringScopeId=`"S`" LogicalName=`"DT`" Version=`"1`" DataType=`"$Type`" SettingLogicalName=`"$Setting`" SettingSourceType=`"$Source`" Method=`"$Method`" PropertyPath=`"$Path`" Changeable=`"false`"/><ConstantValue Value=`"$Value`" DataType=`"$Type`"/></Operands></Expression>"
}
$fileSet = "<File Is64Bit=`"true`" LogicalName=`"File_1`" $ns><Annotation/><Path>%ProgramFiles%\Google\Chrome\Application</Path><Filter>chrome.exe</Filter></File>"
$p = ConvertFrom-SccmDetection @{ Provider = 'Local'; MethodBody = (New-Edm $fileSet (New-Leaf 'GreaterEquals' 'File_1' 'File' 'Value' 'Version' 'Version' '142.0.7444.176')) }
Check 'read: file version ≥' ($p.Type -eq 'File' -and $p.File -eq 'chrome.exe' -and $p.Version -eq '142.0.7444.176' -and $p.Operator -eq 'GreaterEquals' -and $p.Is64) ($p | ConvertTo-Json -Compress)
Check 'read: clause name kept for removal' (@($p.LogicalNames) -contains 'File_1')
$p = ConvertFrom-SccmDetection @{ Provider = 'Local'; MethodBody = (New-Edm $fileSet (New-Leaf 'NotEquals' 'File_1' 'File' 'Count' '' 'Int64' '0')) }
Check 'read: file exists' ($p.Type -eq 'FileExists' -and $p.File -eq 'chrome.exe') ($p | ConvertTo-Json -Compress)
$regSet = "<SimpleSetting LogicalName=`"Reg_1`" DataType=`"Version`" $ns><Annotation/><RegistryDiscoverySource Hive=`"HKEY_LOCAL_MACHINE`" Depth=`"Base`" Is64Bit=`"false`" CreateMissingPath=`"true`"><Key>SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{26A24AE4}</Key><ValueName>DisplayVersion</ValueName></RegistryDiscoverySource></SimpleSetting>"
$p = ConvertFrom-SccmDetection @{ Provider = 'Local'; MethodBody = (New-Edm $regSet (New-Leaf 'Equals' 'Reg_1' 'Registry' 'Value' 'RegistryValue' 'Version' '8.0.4610.11')) }
Check 'read: registry = version, 32-bit' ($p.Type -eq 'Registry' -and $p.Operator -eq 'IsEquals' -and $p.DataType -eq 'Version' -and $p.ValueName -eq 'DisplayVersion' -and $p.Is64 -eq $false) ($p | ConvertTo-Json -Compress)
$msiSet = "<MSI LogicalName=`"MSI_1`" $ns><Annotation/><ProductCode>{23170F69-40C1-2702-2501-000001000000}</ProductCode></MSI>"
$p = ConvertFrom-SccmDetection @{ Provider = 'Local'; MethodBody = (New-Edm $msiSet (New-Leaf 'GreaterEquals' 'MSI_1' 'MSI' 'Value' 'ProductVersion' 'Version' '25.01')) }
Check 'read: MSI code + version' ($p.Type -eq 'MsiCode' -and $p.CheckVersion -and $p.Version -eq '25.01') ($p | ConvertTo-Json -Compress)
$and = "<Expression><Operator>Or</Operator><Operands>$(New-Leaf 'GreaterEquals' 'File_1' 'File' 'Value' 'Version' 'Version' '1.0')$(New-Leaf 'NotEquals' 'MSI_1' 'MSI' 'Count' '' 'Int64' '0')</Operands></Expression>"
$p = ConvertFrom-SccmDetection @{ Provider = 'Local'; MethodBody = (New-Edm ($fileSet + $msiSet) $and) }
Check 'read: two rules with OR' ($p.Type -eq 'Multi' -and $p.Connector -eq 'Or' -and @($p.Rules).Count -eq 2 -and @($p.LogicalNames).Count -eq 2) ($p | ConvertTo-Json -Compress -Depth 5)
$p = ConvertFrom-SccmDetection @{ Provider = 'MSI'; ProductCode = '{6C3B1234-1111-2222-3333-444455556666}' }
Check 'read: default MSI detection' ($p.Type -eq 'MsiCode' -and -not $p.CheckVersion)
$p = ConvertFrom-SccmDetection @{ Provider = 'Script'; ScriptType = '0'; ScriptBody = "if (Test-Path 'C:\x') { 'Installed' }" }
Check 'read: script' ($p.Type -eq 'Script' -and $p.Language -eq 'PowerShell')
$p = ConvertFrom-SccmDetection @{ Provider = 'Local'; MethodBody = '<broken' }
Check 'read: broken XML -> Unknown' ($p.Type -eq 'Unknown')
$rows = @(ConvertTo-DetectionCheckRows @(
    [pscustomobject]@{ App = 'Google Chrome 142.0.7444.176'; AppVersion = '142.0.7444.176'; DT = 'Google Chrome - Msi'; Technology = 'MSI'; Provider = 'MSI'; ProductCode = '{6C3B1234-1111-2222-3333-444455556666}' },
    [pscustomobject]@{ App = '7-Zip 24.09'; AppVersion = '24.09'; DT = '7-Zip - Msi'; Technology = 'MSI'; Provider = 'MSI'; ProductCode = '{23170F69-40C1-2702-2409-000001000000}' }))
Check 'check rows: Chrome has a problem and a fix' ($rows[0].Level -eq 'Warn' -and $rows[0].Fix.Type -eq 'Arp')
Check 'check rows: 7-Zip is OK' ($rows[1].Level -eq 'Ok' -and -not $rows[1].Fix)

# 5. PowerShell script and SCCM preview.
$s = Get-DetectionScriptText (Resolve-DetectionRule $file '143.0.7499.40')
Check 'script text parses' ($null -ne [scriptblock]::Create($s)) $s
$multi = [ordered]@{ Type = 'Multi'; Connector = 'Or'; Rules = @($r, [ordered]@{ Type = 'Arp'; Name = "O'Brien Tool"; Match = 'Exact'; Operator = 'GreaterEquals'; Version = '1.2' }) }
Check 'Multi with Programs and Features goes as a script' (Test-DetectionNeedsScript $multi)
$s = Get-DetectionScriptText $multi
Check 'Multi script parses (quotes in names)' ($null -ne [scriptblock]::Create($s) -and $s -match '-or') $s
foreach ($x in @($r, $ex, $eq, $msi, $arp)) { $ps = Get-DetectionScriptText $x; try { [void][scriptblock]::Create($ps); $ok = $true } catch { $ok = $false }; Check "script parses: $($x.Type)" $ok $ps }
Check 'preview for a clause' ((Get-DetectionClausePreview $r) -match 'Path\s+: %ProgramFiles%\\Google')
Check 'Get-DetectionSpec: clause rule has no script' (-not (Get-DetectionSpec $r).ScriptText -and (Get-DetectionSpec $r).Builder)
Check 'Get-DetectionSpec: Programs and Features has a script' ([bool](Get-DetectionSpec $arp).ScriptText)
$b = [scriptblock]::Create((Get-DetectionSpec $r).Builder)
Check 'clause builder parses' ($null -ne $b)
Check 'path conversion x86' ((ConvertTo-DetectionPath 'C:\Program Files (x86)\WinRAR')[0] -eq '%ProgramFiles%\WinRAR' -and -not (ConvertTo-DetectionPath 'C:\Program Files (x86)\WinRAR')[1])
Check 'path conversion x64' ((ConvertTo-DetectionPath 'C:\Program Files\7-Zip')[0] -eq '%ProgramFiles%\7-Zip' -and (ConvertTo-DetectionPath 'C:\Program Files\7-Zip')[1])

# 6. Testing on this PC (Windows only: files, registry, Programs and Features, a script).
if ($onWindows) {
    $np = Join-Path $env:SystemRoot 'System32\notepad.exe'
    $i = (Get-Item $np).VersionInfo; $nv = '{0}.{1}.{2}.{3}' -f $i.FileMajorPart, $i.FileMinorPart, $i.FileBuildPart, $i.FilePrivatePart
    $t = @(Test-DetectionRule ([ordered]@{ Type = 'File'; Path = '%windir%\System32'; File = 'notepad.exe'; Operator = 'GreaterEquals'; Version = $nv; Is64 = $true }) @('.'))
    Check "test here: notepad.exe ≥ $nv detected" ($t.Count -eq 1 -and $t[0].Detected -and $t[0].Found -like "notepad.exe $nv") ($t | ConvertTo-Json -Compress)
    $t = @(Test-DetectionRule ([ordered]@{ Type = 'File'; Path = '%windir%\System32'; File = 'notepad.exe'; Operator = 'GreaterEquals'; Version = '999.0'; Is64 = $true }) @('.'))
    Check 'test here: notepad.exe ≥ 999 not detected' (-not $t[0].Detected)
    $t = @(Test-DetectionRule ([ordered]@{ Type = 'FileExists'; Path = '%ProgramFiles%\NoSuchApp-cpt'; File = ''; Is64 = $true }) @('localhost'))
    Check 'test here: missing folder' (-not $t[0].Detected -and $t[0].Found -like 'not found*')
    $build = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuild
    $t = @(Test-DetectionRule ([ordered]@{ Type = 'Registry'; Hive = 'LocalMachine'; Key = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'; ValueName = 'CurrentBuild'; DataType = 'Integer'; Operator = 'GreaterEquals'; Value = $build; Is64 = $true }) @('.'))
    Check "test here: registry CurrentBuild ≥ $build" ($t[0].Detected) ($t | ConvertTo-Json -Compress)
    $t = @(Test-DetectionRule ([ordered]@{ Type = 'Registry'; Key = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'; ValueName = 'NoSuchValueCpt'; DataType = 'String'; Operator = 'Exists'; Is64 = $true }) @('.'))
    Check 'test here: missing registry value' (-not $t[0].Detected)
    $apps = @(Get-InstalledAppsOnDevice '.' '')
    Check "installed apps on this PC: $($apps.Count)" ($apps.Count -gt 0)
    if ($apps.Count) {
        $a = $apps | Where-Object { $_.Version } | Select-Object -First 1
        $rule = [ordered]@{ Type = 'Arp'; Name = $a.Name; Match = 'Exact'; Operator = 'GreaterEquals'; Version = (ConvertTo-DetectionVersion $a.Version) }
        $t = @(Test-DetectionRule $rule @('.'))
        Check "test here: Programs and Features '$($a.Name)' detected" ($t[0].Detected) ($t | ConvertTo-Json -Compress)
        $sc = Get-DetectionScriptText $rule
        $t = @(Test-DetectionRule ([ordered]@{ Type = 'Script'; Text = $sc }) @('.'))
        Check 'test here: the generated script finds the same app' ($t[0].Detected) ($t | ConvertTo-Json -Compress)
        $withExe = $apps | Where-Object { $_.Exe -and $_.ExeVersion -and $_.ExeVersion -ne '0.0.0.0' } | Select-Object -First 1
        if ($withExe) {
            $fr = Resolve-DetectionRule (New-DetectionRuleFromInstalled $withExe) $withExe.ExeVersion
            $t = @(Test-DetectionRule $fr @('.'))
            Check "rule from installed app '$($withExe.Name)' ($((Get-DetectionSummary $fr) -join ' ')) detected" ($t[0].Detected) ($t | ConvertTo-Json -Compress)
        }
    }
    $t = @(Test-DetectionRule ([ordered]@{ Type = 'Script'; Text = "exit 0" }) @('.'))
    Check 'test here: a script without output is not detected' (-not $t[0].Detected)
    $t = @(Test-DetectionRules @([ordered]@{ Type = 'File'; Path = '%windir%\System32'; File = 'notepad.exe'; Operator = 'GreaterEquals'; Version = '1.0'; Is64 = $true }, [ordered]@{ Type = 'FileExists'; Path = '%windir%\NoSuchFolderCpt'; File = '' }) '.')
    Check 'test many rules at once (Detection check)' ($t.Count -eq 2 -and $t[0].Detected -and -not $t[1].Detected) ($t | ConvertTo-Json -Compress)
    $t = @(Test-DetectionRule $r @('no-such-device-cpt-test'))
    Check 'unreachable device gives an error row, not a crash' ($t.Count -eq 1 -and $t[0].Error) ($t | ConvertTo-Json -Compress)
    $msiFile = Get-ChildItem (Join-Path $env:SystemRoot 'Installer') -Filter *.msi -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($msiFile) {
        $info = Read-InstallerDetection $msiFile.FullName
        Check "read MSI $($msiFile.Name): $($info.Name) $($info.Version)" ($info.ProductCode -match '^\{[0-9A-F\-]{36}\}$') ($info | ConvertTo-Json -Compress)
    }
    $info = Read-InstallerDetection (Join-Path $env:SystemRoot 'System32\notepad.exe')
    Check 'read EXE version info' ($info.Kind -eq 'Exe' -and $info.Version)
} else { Say 'SKIP  tests on this PC (not Windows)' }

# 7. Windows: the Detection window and the Detection check window open offline (screenshots).
if ($onWindows -and [Threading.Thread]::CurrentThread.ApartmentState -eq 'STA') {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()
    function Save-Shot($ctl, [string]$name) {
        $bmp = New-Object Drawing.Bitmap($ctl.Width, $ctl.Height)
        $ctl.DrawToBitmap($bmp, (New-Object Drawing.Rectangle(0, 0, $ctl.Width, $ctl.Height)))
        $p = Join-Path $out $name; $bmp.Save($p, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose(); Say "screenshot $p"
        if ($Print) {
            $b = New-Object Drawing.Bitmap($p); $ms = New-Object IO.MemoryStream
            $jp = [Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object MimeType -eq 'image/jpeg'
            $ep = New-Object Drawing.Imaging.EncoderParameters(1); $ep.Param[0] = New-Object Drawing.Imaging.EncoderParameter([Drawing.Imaging.Encoder]::Quality, [long]75)
            $b.Save($ms, $jp, $ep); $b.Dispose(); $s64 = [Convert]::ToBase64String($ms.ToArray())
            Write-Host "IMG-BEGIN $name"; for ($i = 0; $i -lt $s64.Length; $i += 4000) { Write-Host ("IMG " + $s64.Substring($i, [Math]::Min(4000, $s64.Length - $i))) }; Write-Host 'IMG-END'
        }
    }
    function Get-Overlaps($parent) {
        $c = @($parent.Controls | Where-Object Visible)
        for ($i = 0; $i -lt $c.Count; $i++) { for ($j = $i + 1; $j -lt $c.Count; $j++) { $x = [Drawing.Rectangle]::Intersect($c[$i].Bounds, $c[$j].Bounds); if ($x.Width -gt 1 -and $x.Height -gt 1) { "$($c[$i].GetType().Name) '$($c[$i].Text)' / $($c[$j].GetType().Name) '$($c[$j].Text)'" } } }
    }
    $host1 = New-Object Windows.Forms.Form -Property @{ Size = New-Object Drawing.Size(1100, 920); StartPosition = 'Manual'; Location = New-Object Drawing.Point(-3000, 0); ShowInTaskbar = $false }
    $tabs = New-Object Windows.Forms.TabControl -Property @{ Dock = 'Fill' }
    $page = New-Object Windows.Forms.TabPage -Property @{ Text = 'SCCM' }
    $tabs.TabPages.Add($page); $host1.Controls.Add($tabs)
    try {
        . (Join-Path $root 'SccmPublisher-GUI.ps1') -HostPage $page
        $host1.Show(); [Windows.Forms.Application]::DoEvents()
        Check 'Publish list has a Detection column' ($grid.Columns['Detection'] -and $grid.Columns['Detection'].Visible)
        $row = @($grid.Rows | Where-Object { [string]$_.Tag -eq 'WinRAR' })[0]
        Check 'WinRAR detection shows the automatic rule' ([string]$row.Cells['Detection'].Value -like 'Automatic*') ([string]$row.Cells['Detection'].Value)
        Save-DetectionRule 'Chrome' ([ordered]@{ Type = 'MsiCode'; ProductCode = '{6C3B1234-1111-2222-3333-444455556666}'; CheckVersion = $false })
        Update-DetectionCells
        $crow = @($grid.Rows | Where-Object { [string]$_.Tag -eq 'Chrome' })[0]
        Check 'Chrome product code rule shows a warning in the list' ([string]$crow.Cells['Detection'].Value -like '⚠*') ([string]$crow.Cells['Detection'].Value)
        $script:DetectionDialogProbe = {
            param($dlg, $D)
            $dlg.Show(); [Windows.Forms.Application]::DoEvents()
            $D.Types['File'].Checked = $true; [Windows.Forms.Application]::DoEvents()
            $D.F.Path.Text = '%ProgramFiles%\Google\Chrome\Application'; $D.F.File.Text = 'chrome.exe'; $D.F.Version.Text = '{version}'
            [Windows.Forms.Application]::DoEvents()
            Check 'dialog: preview follows the fields' ($D.Preview.Text -match 'chrome\.exe') $D.Preview.Text
            Check 'dialog: no warning for file version ≥' (-not $D.Warn.Visible -or -not $D.Warn.Text) $D.Warn.Text
            Check 'dialog: nothing overlaps (right side)' (-not @(Get-Overlaps $D.Right).Count) (@(Get-Overlaps $D.Right) -join '; ')
            Save-Shot $dlg 'detection-1-dialog.png'
            $D.Types['MsiCode'].Checked = $true; $D.F.ProductCode.Text = '{6C3B1234-1111-2222-3333-444455556666}'; [Windows.Forms.Application]::DoEvents()
            Check 'dialog: warning for product code on Chrome' ($D.Warn.Visible -and $D.Warn.Text -match 'updates itself') $D.Warn.Text
            Save-Shot $dlg 'detection-2-dialog-warning.png'
            $D.Types['File'].Checked = $true
            $dlg.DialogResult = 'OK'
            'OK'
        }
        Show-DetectionDialog $crow
        Check 'dialog: saved rule is File version' ((Get-DetectionRule 'Chrome').Type -eq 'File') ((Get-DetectionRule 'Chrome') | ConvertTo-Json -Compress)
        Check 'dialog: list cell updated' ([string]$crow.Cells['Detection'].Value -like 'File version*') ([string]$crow.Cells['Detection'].Value)
        $script:DetectCheckProbe = {
            param($dlg, $D)
            $script:DetectRows = @(ConvertTo-DetectionCheckRows @(
                [pscustomobject]@{ App = 'Google Chrome 142.0.7444.176'; AppVersion = '142.0.7444.176'; DT = 'Google Chrome 142.0.7444.176 - Msi'; Technology = 'MSI'; Provider = 'MSI'; ProductCode = '{6C3B1234-1111-2222-3333-444455556666}' },
                [pscustomobject]@{ App = 'Notepad++ 8.8.7'; AppVersion = '8.8.7'; DT = 'Notepad++ 8.8.7 - Exe'; Technology = 'Script'; Provider = 'Local'; MethodBody = (New-Edm "<File Is64Bit=`"true`" LogicalName=`"File_2`" $ns><Path>%ProgramFiles%\Notepad++</Path><Filter>notepad++.exe</Filter></File>" (New-Leaf 'NotEquals' 'File_2' 'File' 'Count' '' 'Int64' '0')) },
                [pscustomobject]@{ App = '7-Zip 24.09'; AppVersion = '24.09'; DT = '7-Zip 24.09 - Msi'; Technology = 'MSI'; Provider = 'MSI'; ProductCode = '{23170F69-40C1-2702-2409-000001000000}' }))
            & $script:DetectCheckShow
            $dlg.Show(); [Windows.Forms.Application]::DoEvents()
            Check 'check window: 3 rows, 2 problems ticked' ($D.Lv.Items.Count -eq 3 -and @($D.Lv.Items | Where-Object Checked).Count -eq 2) "$($D.Lv.Items.Count) rows"
            Check 'check window: Apply names the count' ($D.Apply.Text -match '2') $D.Apply.Text
            Save-Shot $dlg 'detection-3-check.png'
            $dlg.Close()
        }
        Show-DetectionCheckDialog
    } catch {
        Check 'windows open' $false "$($_.Exception.Message) at $($_.InvocationInfo.ScriptLineNumber): $($_.InvocationInfo.Line)"
    } finally { try { $host1.Close() } catch { } }
} elseif ($onWindows) { Say 'SKIP  windows (run with -STA)' }

$log.Add(''); $log.Add("Failures: $fail")
$log | Set-Content -LiteralPath (Join-Path $out 'detection-results.txt') -Encoding UTF8
Write-Host "Failures: $fail"
exit $fail
