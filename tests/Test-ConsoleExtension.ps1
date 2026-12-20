# Test-ConsoleExtension.ps1 - checks the SCCM console menu (Install-ConsoleExtension.ps1) without an SCCM console.
# Run with Windows PowerShell 5.1:  powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\tests\Test-ConsoleExtension.ps1
# The menu files are written to a temporary fake console folder, checked, then removed.
$ErrorActionPreference = 'Stop'
# Saved files of this test run go to a temporary folder, not this PC's %ProgramData%\CustomizedPatchingTool.
$env:CPT_DATA = Join-Path $env:TEMP ("cpt-data-" + [IO.Path]::GetFileNameWithoutExtension($PSCommandPath) + "-$PID")
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $PSScriptRoot 'results'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$log = New-Object System.Collections.Generic.List[string]
$fail = 0
function Say([string]$t) { $log.Add($t); Write-Host $t }
function Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
    if ($Ok) { Say "PASS  $Name" } else { $script:fail++; Say "FAIL  $Name  $Detail" }
}
Say "PowerShell $($PSVersionTable.PSVersion) on $([Environment]::OSVersion.VersionString)"
$fake = Join-Path ([IO.Path]::GetTempPath()) ("cpt-console-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
try {
    $inst = Join-Path $root 'Install-ConsoleExtension.ps1'
    $tok = $null; $err = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($inst, [ref]$tok, [ref]$err)
    Check 'parse Install-ConsoleExtension.ps1' (-not $err) (($err | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }) -join ' | ')
    Check 'Install-ConsoleExtension.ps1 is plain ASCII' (-not @([IO.File]::ReadAllBytes($inst) | Where-Object { $_ -gt 127 }))

    New-Item -ItemType Directory -Force -Path $fake | Out-Null
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    & $ps -NoProfile -ExecutionPolicy Bypass -File $inst -ConsolePath $fake -ToolPath $root -Quiet
    Check 'install: exit code 0' ($LASTEXITCODE -eq 0) "exit $LASTEXITCODE"
    $apps = Join-Path $fake 'XmlStorage\Extensions\Actions\968164ab-76f9-41f6-9b1f-9b5ae3d9ab7d\CustomizedPatchingTool.xml'
    $cols = Join-Path $fake 'XmlStorage\Extensions\Actions\a92615d6-9df3-49ba-a8c9-6ecb0e8b956b\CustomizedPatchingTool.xml'
    Check 'install: application and collection menus written' ((Test-Path $apps) -and (Test-Path $cols))
    $xa = [xml](Get-Content -LiteralPath $apps -Raw); $xc = [xml](Get-Content -LiteralPath $cols -Raw)
    Check 'menu: one group named Customized Patching Tool' ($xa.ActionDescription.Class -eq 'Group' -and $xa.ActionDescription.DisplayName -eq 'Customized Patching Tool')
    $aa = @($xa.ActionDescription.ActionGroups.ActionDescription); $ca = @($xc.ActionDescription.ActionGroups.ActionDescription)
    Check 'menu: 3 actions on applications, 3 on collections' ($aa.Count -eq 3 -and $ca.Count -eq 3)
    Check 'menu: right-click and ribbon' (@($aa[0].ShowOn.string) -contains 'ContextMenu' -and @($aa[0].ShowOn.string) -contains 'DefaultHomeTab')
    $p = [string]$aa[0].Executable.Parameters
    Check 'application: Version scan gets the application name' ($p -match '-Page Scan' -and $p -match '-App "##SUB:LocalizedDisplayName##"' -and $p -match [regex]::Escape((Join-Path $root 'ModernUI.ps1')))
    Check 'application: starts Windows PowerShell with STA' ([string]$aa[0].Executable.FilePath -like '*powershell.exe' -and $p -match '-STA')
    $p = [string]$ca[0].Executable.Parameters
    Check 'collection: members gets the collection name' ($p -match '-Page Members' -and $p -match '-Collection "##SUB:Name##"')
    Check 'menu: site server and namespace passed' ($p -match '##SUB:__Server##' -and $p -match '##SUB:__Namespace##')

    # Every -Page in the menu is a parameter value ModernUI.ps1 knows.
    $pages = @($aa + $ca | ForEach-Object { if ([string]$_.Executable.Parameters -match '-Page (\w+)') { $Matches[1] } })
    $mui = [IO.File]::ReadAllText((Join-Path $root 'ModernUI.ps1'))
    Check 'menu pages are known to the modern window' (@($pages | Where-Object { $mui -notmatch "\b$_ = 'Nav" }).Count -eq 0) ($pages -join ', ')

    & $ps -NoProfile -ExecutionPolicy Bypass -File $inst -ConsolePath $fake -ToolPath $root -Uninstall -Quiet
    Check 'uninstall: exit code 0 and menus removed' ($LASTEXITCODE -eq 0 -and -not (Test-Path $apps) -and -not (Test-Path $cols))
    if (-not $env:SMS_ADMIN_UI_PATH) {
        & $ps -NoProfile -ExecutionPolicy Bypass -File $inst -ConsolePath (Join-Path $fake 'missing') -Quiet
        Check 'no console: exit code 2 with a message' ($LASTEXITCODE -eq 2 -or (Test-Path 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\ConfigMgr10\Setup')) "exit $LASTEXITCODE"
    }

    # The application name from the console picks the right product in Version scan.
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'SccmExtras-GUI.ps1'), [ref]$null, [ref]$null)
    foreach ($fn in 'Get-AppBaseName', 'Select-VersionScanApp') {
        $def = $ast.Find({ param($a) $a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $fn }, $true)
        . ([scriptblock]::Create($def.Extent.Text))
    }
    Check 'name: version removed' ((Get-AppBaseName 'Google Chrome 131.0.6778.86') -eq 'Google Chrome' -and (Get-AppBaseName 'VMware Tools v13.0.5') -eq 'VMware Tools' -and (Get-AppBaseName '7-Zip 24.09 (x64)') -eq '7-Zip')
    Add-Type -AssemblyName System.Windows.Forms
    $V = @{ Prod = New-Object Windows.Forms.ComboBox; Pattern = New-Object Windows.Forms.TextBox
        Items = @([pscustomobject]@{ Name = 'Mozilla Firefox' }, [pscustomobject]@{ Name = 'Google Chrome' }) }
    foreach ($x in 'Mozilla Firefox', 'Google Chrome', 'Other application') { [void]$V.Prod.Items.Add($x) }
    Select-VersionScanApp $V 'Google Chrome 131.0.6778.86'
    Check 'version scan: a downloaded product is picked' ($V.Prod.SelectedIndex -eq 1)
    Select-VersionScanApp $V 'Notepad++ 8.7.1'
    Check 'version scan: another application gets its name typed in' ($V.Prod.SelectedIndex -eq 2 -and $V.Pattern.Text -eq 'Notepad++*')
} catch {
    $fail++; Say "FAIL  unexpected error: $($_.Exception.Message) at $($_.InvocationInfo.PositionMessage)"
} finally {
    Remove-Item -LiteralPath $fake -Recurse -Force -ErrorAction SilentlyContinue
}
Say ''
Say "$(@($log | Where-Object { $_ -like 'PASS*' }).Count) passed, $fail failed"
$log | Set-Content -LiteralPath (Join-Path $out 'console-results.txt') -Encoding UTF8
exit $(if ($fail) { 1 } else { 0 })
