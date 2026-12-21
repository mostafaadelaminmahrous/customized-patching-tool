# Test-VersionScan.ps1 - offline checks for the Version scan feature (no SCCM needed).
# Run with Windows PowerShell 5.1:  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-VersionScan.ps1
# Writes tests\results\verscan-results.txt and screenshots tests\results\*.png.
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

# 1. Every script parses.
foreach ($f in Get-ChildItem -LiteralPath $root -Filter *.ps1) {
    $tok = $null; $err = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tok, [ref]$err)
    Check "parse $($f.Name)" (-not $err) (($err | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }) -join ' | ')
}

# 2. Version logic.
. (Join-Path $root 'PatchingCore.ps1')
. (Join-Path $root 'SccmCore.ps1')
$cases = @(
    @('12.1.0.20219665', '13.0.5', -1), @('13.0.5.24524321', '13.0.5', 0), @('13.1.0', '13.0.5', 1),
    @('25.01.00.0', '25.01', 0), @('24.09', '25.01', -1), @('142.0.3595.80', '143.0.3650.41', -1),
    @('143.0.3650.41', '143.0.3650.41', 0), @('8.8.7', '8.8.8', -1), @('9.0', '10.0', -1),
    @('10.3.26', '9.9.9', 1), @('', '13.0.5', $null), @('abc', '13.0.5', $null), @('16.0.17932.20290', '16.0.17932.20328', -1)
)
foreach ($c in $cases) {
    $r = Compare-AppVersion $c[0] $c[1]
    Check "Compare-AppVersion '$($c[0])' vs '$($c[1])' = $($c[2])" ($r -eq $c[2] -and ($null -eq $r) -eq ($null -eq $c[2])) "got '$r'"
}
$raw = @(
    [pscustomobject]@{ ResourceId = 1; Name = 'SRV-SQL-01'; OS = 'Microsoft Windows NT Server 10.0'; Products = 'VMware Tools'; Versions = @('12.1.0.20219665'); LastInventory = (Get-Date).AddDays(-1) }
    [pscustomobject]@{ ResourceId = 2; Name = 'SRV-APP-07'; OS = 'Microsoft Windows NT Advanced Server 10.0'; Products = 'VMware Tools'; Versions = @('13.0.5.24524321'); LastInventory = (Get-Date).AddDays(-2) }
    [pscustomobject]@{ ResourceId = 3; Name = 'WS-IT-0012'; OS = 'Microsoft Windows NT Workstation 10.0'; Products = 'VMware Tools'; Versions = @('11.3.5', '12.5.2'); LastInventory = (Get-Date).AddDays(-30) }
    [pscustomobject]@{ ResourceId = 4; Name = 'SRV-NEW-01'; OS = 'Microsoft Windows NT Server 10.0'; Products = 'VMware Tools'; Versions = @('13.1.0'); LastInventory = $null }
    [pscustomobject]@{ ResourceId = 5; Name = 'SRV-ODD-02'; OS = ''; Products = 'VMware Tools'; Versions = @(''); LastInventory = $null }
)
$rows = @(ConvertTo-VersionScanRows $raw '13.0.5')
$by = @{}; foreach ($r in $rows) { $by[$r.Name] = $r }
Check 'rows: one per device' ($rows.Count -eq 5) "got $($rows.Count)"
Check 'SRV-SQL-01 needs update, server' ($by['SRV-SQL-01'].Status -eq 'Needs update' -and $by['SRV-SQL-01'].Type -eq 'Server')
Check 'SRV-APP-07 up to date' ($by['SRV-APP-07'].Status -eq 'Up to date')
Check 'WS-IT-0012 newest of two (12.5.2), workstation, stale' ($by['WS-IT-0012'].Installed -eq '12.5.2' -and $by['WS-IT-0012'].Type -eq 'Workstation' -and $by['WS-IT-0012'].Stale)
Check 'SRV-NEW-01 newer' ($by['SRV-NEW-01'].Status -eq 'Newer')
Check 'SRV-ODD-02 unknown version' ($by['SRV-ODD-02'].Status -eq 'Unknown version')
Check 'ARP names cover every standard product' (@($script:SccmProducts.Keys | Where-Object { -not $script:ArpNames.Contains($_) }).Count -eq 0) (@($script:SccmProducts.Keys | Where-Object { -not $script:ArpNames.Contains($_) }) -join ', ')
Check 'VerScan and VerCollection are SCCM actions' (($script:SccmExtraActions -contains 'VerScan') -and ($script:SccmExtraActions -contains 'VerCollection'))

# 3. The window: build the SCCM tab inside a tab page, open the Version scan dialog with sample data, screenshot it.
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
$host1 = New-Object Windows.Forms.Form -Property @{ Size = New-Object Drawing.Size(1100, 900); StartPosition = 'Manual'; Location = New-Object Drawing.Point(-3000, 0); ShowInTaskbar = $false }
$tabs = New-Object Windows.Forms.TabControl -Property @{ Dock = 'Fill' }
$page = New-Object Windows.Forms.TabPage -Property @{ Text = 'SCCM' }
$tabs.TabPages.Add($page); $host1.Controls.Add($tabs)
function Save-Shot($ctl, [string]$name) {
    $bmp = New-Object Drawing.Bitmap($ctl.Width, $ctl.Height)
    $ctl.DrawToBitmap($bmp, (New-Object Drawing.Rectangle(0, 0, $ctl.Width, $ctl.Height)))
    $p = Join-Path $out $name; $bmp.Save($p, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
    Say "screenshot $p"
}
try {
    . (Join-Path $root 'SccmPublisher-GUI.ps1') -HostPage $page
    Check 'SCCM tab builds' ($null -ne (Get-Variable btnVerScan -ValueOnly -ErrorAction SilentlyContinue))
    Check 'Version scan button is on the tab' ($btnVerScan.Parent -eq $form -and $btnVerScan.Text -eq 'Version scan...')
    $host1.Show(); [Windows.Forms.Application]::DoEvents()
    Save-Shot $host1 'sccm-tab.png'
    $script:Lists = [pscustomobject]@{ Collections = @('All Systems', 'All Servers', 'Pilot - IT Devices'); Apps = @('VMware Tools 13.0.5', 'Mozilla Firefox 146.0'); DPGroups = @('All DPs') }
    $script:DialogProbe = {
        param($dlg, $name)
        $V = $script:VerDlg
        $V.Pattern.Text = 'VMware Tools'; $V.Latest.Text = '13.0.5'
        $script:VerScanned = [pscustomobject]@{ Pattern = 'VMware Tools'; Latest = '13.0.5' }
        $V.Rows = $rows
        & $script:VerFill
        $dlg.StartPosition = 'Manual'; $dlg.Location = New-Object Drawing.Point(-3000, 0)
        $dlg.Show(); [Windows.Forms.Application]::DoEvents()
        Check 'dialog hides up-to-date devices by default (4 shown)' ($V.Lv.Items.Count -eq 4) "got $($V.Lv.Items.Count)"
        Check 'the 2 outdated rows are ticked' (@($V.Lv.CheckedItems).Count -eq 2) "got $(@($V.Lv.CheckedItems).Count)"
        Check 'Create collection enabled after a scan' ($V.Create.Enabled)
        Save-Shot $dlg 'verscan-all.png'
        $V.Srv.Checked = $true; [Windows.Forms.Application]::DoEvents()
        Check 'servers filter hides the workstation' (@($V.Lv.Items | Where-Object { $_.Text -eq 'WS-IT-0012' }).Count -eq 0)
        $V.ShowOk.Checked = $true; [Windows.Forms.Application]::DoEvents()
        Check 'show up-to-date adds SRV-APP-07' (@($V.Lv.Items | Where-Object { $_.Text -eq 'SRV-APP-07' }).Count -eq 1)
        $V.Deploy.Checked = $true
        Check 'deploy app preselected' ($V.App.Enabled)
        Save-Shot $dlg 'verscan-servers.png'
        $dlg.Close(); $dlg.Dispose()
    }
    Show-VersionScanDialog
} catch {
    $script:fail++; Say "FAIL  GUI: $($_.Exception.Message) at $($_.InvocationInfo.ScriptName):$($_.InvocationInfo.ScriptLineNumber)"
} finally { try { $host1.Close() } catch { } }

Say ''
Say $(if ($fail) { "RESULT: $fail check(s) failed" } else { 'RESULT: all checks passed' })
$log | Set-Content -LiteralPath (Join-Path $out 'verscan-results.txt') -Encoding UTF8
exit [int]($fail -gt 0)
