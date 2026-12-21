# Test-Layout.ps1 - opens the classic window and its dialogs with sample data, saves a screenshot of each
# (tests\results\layout-<Tag>-*.png) and lists text that is cut, overlapping or outside the window.
# Run with Windows PowerShell 5.1:  powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\tests\Test-Layout.ps1 [-Tag 100]
# The Publish to SCCM screen is photographed for reference only.
param([string]$Tag = '', [double]$FontScale = 1, [switch]$NoFail, [string]$UseDir = '', [switch]$DpiAware, [string]$Print = '')
$ErrorActionPreference = 'Stop'
# Saved files of this test run go to a temporary folder, not this PC's %ProgramData%\CustomizedPatchingTool.
$env:CPT_DATA = Join-Path $env:TEMP ("cpt-data-" + [IO.Path]::GetFileNameWithoutExtension($PSCommandPath) + "-$PID")
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $PSScriptRoot 'results'
New-Item -ItemType Directory -Force -Path $out | Out-Null
. (Join-Path $PSScriptRoot 'LayoutAudit.ps1')
$log = New-Object System.Collections.Generic.List[string]
$script:fail = 0
function Say([string]$t) { $log.Add($t); Write-Host $t }

Add-Type -Namespace LT -Name Dpi -MemberDefinition @'
[DllImport("user32.dll")] public static extern int GetDpiForSystem();
[DllImport("user32.dll")] public static extern bool IsProcessDPIAware();
[DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
[DllImport("user32.dll")] public static extern System.IntPtr GetForegroundWindow();
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassName(System.IntPtr h, System.Text.StringBuilder s, int n);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(System.IntPtr h, System.Text.StringBuilder s, int n);
[DllImport("user32.dll")] public static extern System.IntPtr PostMessage(System.IntPtr h, int m, System.IntPtr w, System.IntPtr l);
'@
# -DpiAware: like the modern window, which makes the process DPI aware (the classic screens are then not enlarged by Windows).
if ($DpiAware) { [void][LT.Dpi]::SetProcessDPIAware() }
$g = [Drawing.Graphics]::FromHwnd([IntPtr]::Zero)
$dpi = [int]$g.DpiX; $g.Dispose()
if (-not $Tag) { $Tag = [string][Math]::Round($dpi * 100 / 96 * $FontScale) }
if ($DpiAware -and $Tag -notmatch 'aware') { $Tag += '-aware' }
Say "PowerShell $($PSVersionTable.PSVersion); system DPI $([LT.Dpi]::GetDpiForSystem()); this process sees $dpi DPI; DPI aware: $([LT.Dpi]::IsProcessDPIAware()); screen $([Windows.Forms.Screen]::PrimaryScreen.Bounds.Size); tag $Tag"

$env:SPT_TEST = 'nomutex'
$work = Join-Path ([IO.Path]::GetTempPath()) ("spt-layout-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force -Path $work | Out-Null
Copy-Item -Path (Join-Path $root '*') -Destination $work -Recurse -Exclude 'tests', '.git'   # the window writes settings next to itself
if ($UseDir) { Copy-Item -Path (Join-Path $UseDir '*') -Destination $work -Force; Say "using the files in $UseDir" }   # e.g. older files, to compare

$script:Shots = New-Object System.Collections.Generic.List[string]
$script:Pending = $null; $script:Seen = 0
# -FontScale 1.25 / 1.5 shows what a 125% / 150% display does to this DPI-aware window: the text grows, fixed sizes stay.
function Set-FontScale($ctl) {
    if ($FontScale -eq 1 -or $script:Scaled.Contains($ctl)) { return }
    foreach ($k in @($ctl.Controls)) { Set-FontScale $k }
    [void]$script:Scaled.Add($ctl)
    $f = $ctl.Font; $ctl.Font = New-Object Drawing.Font($f.FontFamily, [float]($f.SizeInPoints * $FontScale), $f.Style)
}
$script:Scaled = New-Object 'System.Collections.Generic.HashSet[object]'
function Grab($ctl, [string]$name, [switch]$Reference) {
    if ($FontScale -ne 1) { Set-FontScale $ctl; [Windows.Forms.Application]::DoEvents() }
    $p = Join-Path $out "layout-$Tag-$name.png"
    try { Save-LayoutShot $ctl $p; $script:Shots.Add($p); Say "screenshot $p" } catch { Say "screenshot $name failed: $($_.Exception.Message)" }
    if ($Print -and $name -match $Print -and (Test-Path $p)) {
        # (temporary, while the CI artifact store cannot be reached) the picture as JPEG text in the log
        $b = New-Object Drawing.Bitmap($p); $ms = New-Object IO.MemoryStream
        $jp = [Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object MimeType -eq 'image/jpeg'
        $ep = New-Object Drawing.Imaging.EncoderParameters(1); $ep.Param[0] = New-Object Drawing.Imaging.EncoderParameter([Drawing.Imaging.Encoder]::Quality, [long]75)
        $b.Save($ms, $jp, $ep); $b.Dispose(); $s = [Convert]::ToBase64String($ms.ToArray())
        Write-Host "IMG-BEGIN layout-$Tag-$name.png"; for ($i = 0; $i -lt $s.Length; $i += 4000) { Write-Host ("IMG " + $s.Substring($i, [Math]::Min(4000, $s.Length - $i))) }; Write-Host 'IMG-END'
    }
    if ($Reference) { return }
    $ctl.PerformLayout(); [Windows.Forms.Application]::DoEvents()
    $iss = Get-LayoutIssues $ctl $name
    if ($iss.Count) { $script:fail += $iss.Count; foreach ($i in $iss) { Say "  $i" } } else { Say "  OK    $($name): nothing cut or overlapping" }
}

$sampleLists = [pscustomobject]@{ Collections = @('All Systems', 'All Servers', 'Pilot - IT Devices'); Apps = @('Mozilla Firefox 146.0', 'VMware Tools 13.0.5'); DPGroups = @('All DPs') }
# Each step: Name, Run (scriptblock). A step that opens a dialog sets Dialog = the name its screenshot gets.
$script:Steps = New-Object System.Collections.Queue
function Step([string]$Name, [scriptblock]$Run, [string]$Dialog = '') { $script:Steps.Enqueue([pscustomobject]@{ Name = $Name; Run = $Run; Dialog = $Dialog }) }

Step 'main window, Windows updates' { $mainTabs.SelectedIndex = 0; $tabs.SelectedIndex = 0; [Windows.Forms.Application]::DoEvents(); Grab $form 'classic-1-windows-updates' }
Step 'main window, third-party apps' { $tabs.SelectedIndex = 1; [Windows.Forms.Application]::DoEvents(); Grab $form 'classic-2-third-party' }
Step 'branding' { [void](Show-BrandingDialog $form) } 'classic-3-branding'
Step 'reports and alerts' { Show-NotifyDialog } 'classic-4-reports-alerts'
Step 'schedule' { Show-ScheduleDialog } 'classic-5-schedule'
Step 'SCCM tab' { $mainTabs.SelectedIndex = 1; [Windows.Forms.Application]::DoEvents(); Grab $form 'classic-6-sccm-tab' }
Step 'deploy existing packages' { & $script:SccmModule { param($l) $script:Lists = $l; Show-DeployDialog } $sampleLists } 'sccm-0-deploy'
Step 'agent health tab' {
    if (-not (Get-Variable pageHealth -ErrorAction SilentlyContinue)) { Say '  (no agent health tab in this version)'; return }
    $mainTabs.SelectedTab = $pageHealth; [Windows.Forms.Application]::DoEvents()
    $ht = @($pageHealth.Controls | ForEach-Object { $_; $_.Controls } | Where-Object { $_ -is [Windows.Forms.TabControl] }) | Select-Object -First 1
    if (-not $ht) { Grab $form 'classic-7-health'; return }
    for ($i = 0; $i -lt $ht.TabPages.Count; $i++) { $ht.SelectedIndex = $i; [Windows.Forms.Application]::DoEvents(); Grab $form "classic-7-health-tab$($i + 1)" }
}
Step 'collection members' { & $script:SccmModule { param($l) $script:Lists = $l; Show-CollectionMembersDialog } $sampleLists } 'sccm-1-members'
Step 'deployment status' { & $script:SccmModule { Show-DeploymentStatusDialog } } 'sccm-2-status'
Step 'pilot rollouts' { & $script:SccmModule { Show-RolloutsDialog } } 'sccm-3-rollouts'
Step 'version scan' { & $script:SccmModule { Show-VersionScanDialog 'Mozilla Firefox' } } 'sccm-4-version-scan'
Step 'vulnerabilities' { & $script:SccmModule { $script:VulnNoNetwork = $true; Show-VulnerabilitiesDialog } } 'tenable-1-window'
Step 'vulnerability settings' { & $script:SccmModule { param($f) Show-VulnSettingsDialog $f } $form } 'tenable-2-settings'
Step 'AI settings' { & $script:SccmModule { Show-AiSettingsDialog } } 'tenable-3-ai-settings'
Step 'run scripts' { & $script:SccmModule { if (Get-Command Show-RunScriptsDialog -ErrorAction SilentlyContinue) { Show-RunScriptsDialog } } } 'scripts-1-window'
Step 'close' { $script:Done = $true; $form.Close() }

$script:Done = $false
$script:Started = Get-Date
$timer = New-Object Windows.Forms.Timer -Property @{ Interval = 700 }
$timer.Add_Tick({
    try {
        if (((Get-Date) - $script:Started).TotalSeconds -gt 300) {
            Say 'TIMEOUT'; $log | Set-Content -Path (Join-Path $out "layout-$Tag-results.txt") -Encoding UTF8; [Environment]::Exit(1)
        }
        # a message box (not a form of ours): note its text and close it
        $fg = [LT.Dpi]::GetForegroundWindow(); $sb = New-Object Text.StringBuilder 256
        [void][LT.Dpi]::GetClassName($fg, $sb, 256)
        if ($sb.ToString() -eq '#32770' -and -not @([Windows.Forms.Application]::OpenForms | Where-Object { $_.Handle -eq $fg })) {
            $tb = New-Object Text.StringBuilder 512; [void][LT.Dpi]::GetWindowText($fg, $tb, 512)
            Say "  message box '$($tb.ToString())' closed"; [void][LT.Dpi]::PostMessage($fg, 0x10, [IntPtr]::Zero, [IntPtr]::Zero); return
        }
        $open = @([Windows.Forms.Application]::OpenForms | Where-Object { $_.Visible })
        $top = if ($open.Count) { $open[-1] } else { $null }
        if ($top -and $top -ne $form) {
            # a dialog is open: give it one tick to lay out, then photograph and close it
            $script:Seen++
            if ($script:Seen -lt 2) { return }
            $name = if ($script:Pending) { $script:Pending } else { 'unexpected-' + ($top.Text -replace '[^A-Za-z0-9]+', '-') }
            Grab $top $name
            # tabbed dialogs: photograph every tab
            $tc = @($top.Controls | Where-Object { $_ -is [Windows.Forms.TabControl] }) + @($top.Controls | ForEach-Object { $_.Controls } | Where-Object { $_ -is [Windows.Forms.TabControl] })
            foreach ($t in $tc | Select-Object -First 1) {
                for ($i = 1; $i -lt $t.TabPages.Count; $i++) { $t.SelectedIndex = $i; [Windows.Forms.Application]::DoEvents(); Grab $top "$name-tab$($i + 1)" }
            }
            $script:Pending = $null; $script:Seen = 0
            $top.Close()
            return
        }
        if ($script:Done -or $script:InStep) { return }
        if ($script:Steps.Count -eq 0) { return }
        $s = $script:Steps.Dequeue()
        Say "-- $($s.Name)"
        $script:Pending = $s.Dialog; $script:Seen = 0
        $script:InStep = -not $s.Dialog
        try { & $s.Run } catch { Say "  ERROR in step $($s.Name): $($_.Exception.Message)"; $script:fail++ } finally { $script:InStep = $false }
    } catch { Say "tick error: $($_.Exception.Message)" }
})
try { [Windows.Forms.Application]::SetUnhandledExceptionMode([Windows.Forms.UnhandledExceptionMode]::CatchException) } catch { }
[Windows.Forms.Application]::add_ThreadException({ param($s, $e) Say "window error: $($e.Exception.Message)" })
$timer.Start()
try {
    if ((Get-Content (Join-Path $work 'PatchingTool-GUI.ps1') -Raw) -match '\[switch\]\$Classic') { . (Join-Path $work 'PatchingTool-GUI.ps1') -Classic } else { . (Join-Path $work 'PatchingTool-GUI.ps1') }   # the classic window (the modern one is tested by Test-ModernUI.ps1)
} catch { Say "ERROR: $($_.Exception.Message) $($_.InvocationInfo.PositionMessage)"; $script:fail++ }
$timer.Stop()
Say "$($script:Shots.Count) screenshot(s), $($script:fail) layout problem(s) at $Tag%"
$log | Set-Content -Path (Join-Path $out "layout-$Tag-results.txt") -Encoding UTF8
Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
if ($script:fail -and -not $NoFail) { exit 1 }
exit 0
