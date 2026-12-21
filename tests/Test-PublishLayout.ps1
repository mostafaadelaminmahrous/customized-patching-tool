# Test-PublishLayout.ps1 - the redesigned "Publish to SCCM" screen (no SCCM needed).
# Run with Windows PowerShell 5.1:  powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\tests\Test-PublishLayout.ps1
# Writes tests\results\publish-results.txt and screenshots tests\results\publish-*.png.
# -DpiAware: like inside the modern window (125% / 150% displays). -Print: screenshots as text in the log (CI).
param([switch]$DpiAware, [string]$Tag = '', [switch]$Print)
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
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
if ($DpiAware) { Add-Type -Namespace PL -Name Dpi -MemberDefinition '[DllImport("user32.dll")] public static extern bool SetProcessDPIAware();'; [void][PL.Dpi]::SetProcessDPIAware() }
$gr = [Drawing.Graphics]::FromHwnd([IntPtr]::Zero); $uiScale = $gr.DpiX / 96; $gr.Dispose()
$pre = if ($Tag) { "publish-$Tag-" } else { 'publish-' }
Say "DPI aware: $([bool]$DpiAware); scale $uiScale"
function Save-Shot($ctl, [string]$name) {
    $bmp = New-Object Drawing.Bitmap($ctl.Width, $ctl.Height)
    $ctl.DrawToBitmap($bmp, (New-Object Drawing.Rectangle(0, 0, $ctl.Width, $ctl.Height)))
    $name = $name -replace '^publish-', $pre
    $p = Join-Path $out $name; $bmp.Save($p, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
    Say "screenshot $p"
    if ($Print) {
        $b = New-Object Drawing.Bitmap($p); $ms = New-Object IO.MemoryStream
        $jp = [Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object MimeType -eq 'image/jpeg'
        $ep = New-Object Drawing.Imaging.EncoderParameters(1); $ep.Param[0] = New-Object Drawing.Imaging.EncoderParameter([Drawing.Imaging.Encoder]::Quality, [long]75)
        $b.Save($ms, $jp, $ep); $b.Dispose(); $s64 = [Convert]::ToBase64String($ms.ToArray())
        Write-Host "IMG-BEGIN $name"; for ($i = 0; $i -lt $s64.Length; $i += 4000) { Write-Host ("IMG " + $s64.Substring($i, [Math]::Min(4000, $s64.Length - $i))) }; Write-Host 'IMG-END'
    }
}
# Visible children of a container that overlap each other (segmented buttons share a 1 px border).
function Get-Overlaps($parent) {
    $c = @($parent.Controls | Where-Object Visible)
    for ($i = 0; $i -lt $c.Count; $i++) { for ($j = $i + 1; $j -lt $c.Count; $j++) { $x = [Drawing.Rectangle]::Intersect($c[$i].Bounds, $c[$j].Bounds); if ($x.Width -gt 1 -and $x.Height -gt 1) { "$($c[$i].GetType().Name) '$($c[$i].Text)' / $($c[$j].GetType().Name) '$($c[$j].Text)'" } } }
}
# Buttons whose text does not fit.
function Get-Clipped($parent) {
    foreach ($c in @($parent.Controls | Where-Object Visible)) {
        if (($c -is [Windows.Forms.ButtonBase]) -and $c.Text -and -not $c.AutoSize) {
            $w = [Windows.Forms.TextRenderer]::MeasureText($c.Text, $c.Font).Width
            if ($w -gt $c.Width - 6) { "'$($c.Text)' needs $w px, has $($c.Width)" }
        }
        if ($c.Controls.Count -and $c -isnot [Windows.Forms.DataGridView]) { Get-Clipped $c }
    }
}
$host1 = New-Object Windows.Forms.Form -Property @{ Size = New-Object Drawing.Size(1100, 920); StartPosition = 'Manual'; Location = New-Object Drawing.Point(-3000, 0); ShowInTaskbar = $false }
$tabs = New-Object Windows.Forms.TabControl -Property @{ Dock = 'Fill' }
$page = New-Object Windows.Forms.TabPage -Property @{ Text = 'SCCM' }
$tabs.TabPages.Add($page); $host1.Controls.Add($tabs)
try {
    . (Join-Path $root 'SccmPublisher-GUI.ps1') -HostPage $page
    $host1.Show(); [Windows.Forms.Application]::DoEvents()
    Check 'screen builds' ($null -ne $btnRun -and $grid.Rows.Count -ge 13) "$($grid.Rows.Count) rows"
    $ov = @(Get-Overlaps $form)
    Check 'main screen: no visible controls overlap' (-not $ov.Count) ($ov -join ' | ')
    $cl = @(Get-Clipped $form)
    Check 'main screen: every button text fits' (-not $cl.Count) ($cl -join ' | ')
    Check 'old button rows are hidden, still on the screen' (-not $btnPublish.Visible -and -not $btnVerScan.Visible -and $btnVerScan.Parent -eq $form)
    Check 'connection box moved to its window' (-not $grpConn.Visible -and $txtServer.Parent -eq $pnlConn -and $txtDl.Parent -eq $pnlConn)
    Check 'Tools menu: 8 tools + sync + log' (@($script:ToolItems).Count -eq 10) "$(@($script:ToolItems).Count)"
    Check 'options 1, 2, 3 keep their numbers' ((@($script:OptButtons | ForEach-Object Text) -join '|') -eq '1 · Create packages only|2 · Create + deploy to collection|3 · Deploy existing package')

    # Status column from Downloaded vs In SCCM.
    $tr = @($grid.Rows)   # (not $r: the screen has its own $R and $r)
    $grid.Rows | ForEach-Object { $_.Cells['Publish'].Value = $false }
    $tr[0].Cells['AppName'].Value = 'TestApp'; $tr[0].Cells['Downloaded'].Value = '7.13'; $tr[0].Cells['InSccm'].Value = 'TestApp 7.12'
    $tr[1].Cells['AppName'].Value = 'TestApp2'; $tr[1].Cells['Downloaded'].Value = '21.0.9'; $tr[1].Cells['InSccm'].Value = 'TestApp2 21.0.9'
    $tr[2].Cells['Downloaded'].Value = '8.8.8'; $tr[2].Cells['InSccm'].Value = '(none)'
    $tr[3].Cells['Downloaded'].Value = '-'
    Check 'status: update available' ($tr[0].Cells['Status'].Value -eq 'Update available') "$($tr[0].Cells['Status'].Value)"
    Check 'status: up to date' ($tr[1].Cells['Status'].Value -eq 'Up to date') "$($tr[1].Cells['Status'].Value)"
    Check 'status: new in SCCM' ($tr[2].Cells['Status'].Value -eq 'New in SCCM')
    Check 'status: not downloaded' ($tr[3].Cells['Status'].Value -eq 'Not downloaded')
    $tr[0].Cells['Publish'].Value = $true; $tr[2].Cells['Publish'].Value = $true
    Check 'Run text follows the ticks (option 1)' ($btnRun.Text -match 'Run 1 .* 2 package') $btnRun.Text
    $script:OptButtons[1].Checked = $true; [Windows.Forms.Application]::DoEvents()
    Check 'Run text follows the option (2)' ($btnRun.Text -match 'Run 2') $btnRun.Text
    Check 'plan lists the collections for option 2' ($lblPlan.Text -match 'Deploys to') $lblPlan.Text
    @($script:FilterButtons | Where-Object Tag -eq 'Update')[0].Checked = $true; [Windows.Forms.Application]::DoEvents()
    Check 'filter: update available shows 2 rows' (@($grid.Rows | Where-Object Visible).Count -eq 2) "$(@($grid.Rows | Where-Object Visible).Count)"
    @($script:FilterButtons | Where-Object Tag -eq 'All')[0].Checked = $true
    $txtFind.Text = 'TestApp2'; [Windows.Forms.Application]::DoEvents()
    Check 'find box filters' (@($grid.Rows | Where-Object Visible).Count -eq 1)
    $txtFind.Text = ''; [Windows.Forms.Application]::DoEvents()
    Check 'all rows back' (@($grid.Rows | Where-Object Visible).Count -eq $grid.Rows.Count)
    $btnPublish.Enabled = $false; Check 'Run follows the busy state' (-not $btnRun.Enabled); $btnPublish.Enabled = $true
    Save-Shot $host1 'publish-main.png'

    # (Height only: the CI screen at 100% can be narrower than the page.)
    # A short window (like the main window with its progress panel open): the 1/2/3 buttons, Pre-flight, Cancel, Save and Run stay visible.
    $host1.ClientSize = New-Object Drawing.Size([int](1100 * $uiScale), [int](700 * $uiScale)); [Windows.Forms.Application]::DoEvents()
    $pageRect = $page.RectangleToScreen($page.ClientRectangle)
    $hidden = @(foreach ($c in @($script:OptButtons) + @($btnPre, $btnCancel, $btnSave, $btnRun)) { $r2 = $c.RectangleToScreen($c.ClientRectangle); if ($r2.Bottom -gt $pageRect.Bottom -or $r2.Top -lt $pageRect.Top) { "'$($c.Text)'" } })
    Check 'short window: the 1/2/3, Pre-flight, Cancel, Save and Run buttons are visible' (-not $hidden.Count) ($hidden -join ', ')
    $ov = @(Get-Overlaps $form); Check 'short window: no visible controls overlap' (-not $ov.Count) ($ov -join ' | ')
    Check 'short window: the right column needs no scroll bar' (-not (Get-Variable pnlRight -ErrorAction SilentlyContinue) -and $cardHow.Bottom -le $cardPlan.Top -and $btnRun.Parent -eq $cardPlan)
    Check 'short window: the grid still shows rows' ($grid.Height -ge 150) "$($grid.Height)"
    Save-Shot $host1 'publish-short.png'
    $host1.Size = New-Object Drawing.Size(1100, 920); [Windows.Forms.Application]::DoEvents()

    # Row details window.
    $script:RowDialogProbe = { param($dlg, $boxes) $boxes['AppName'].Text = 'Renamed App'; $boxes['Supersede'].Checked = $false; 'OK' }
    Show-RowDetails $tr[4]
    Check 'row details: values written back' ($tr[4].Cells['AppName'].Value -eq 'Renamed App' -and $tr[4].Cells['Supersede'].Value -eq $false)
    $script:RowDialogProbe = $null

    # Connection window.
    $script:ConnDialogProbe = {
        param($dlg)
        $dlg.StartPosition = 'Manual'; $dlg.Location = New-Object Drawing.Point(-3000, 0); $dlg.Show(); [Windows.Forms.Application]::DoEvents()
        $o = @(Get-Overlaps $pnlConn); Check 'connection window: no overlaps' (-not $o.Count) ($o -join ' | ')
        $c2 = @(Get-Clipped $pnlConn); Check 'connection window: button texts fit' (-not $c2.Count) ($c2 -join ' | ')
        $outside = @($pnlConn.Controls | Where-Object { $_.Right -gt $dlg.ClientSize.Width -or $_.Bottom -gt $dlg.ClientSize.Height } | ForEach-Object Text)
        Check 'connection window: everything inside' (-not $outside.Count) ($outside -join ', ')
        $labels = @($pnlConn.Controls | Where-Object { $_ -is [Windows.Forms.Label] -and $_.Left -lt 20 -and $_.Visible })
        $under = @(foreach ($l in $labels) { foreach ($c in @($pnlConn.Controls | Where-Object { $_.Visible -and $_ -ne $l -and $_ -isnot [Windows.Forms.Label] })) { if ($l.Bounds.IntersectsWith($c.Bounds)) { "'$($l.Text)' under $($c.GetType().Name)" } } })
        Check 'connection window: every label is left of its box' (-not $under.Count) ($under -join ' | ')
        Check 'connection window: modern look' ($dlg.BackColor.ToArgb() -eq [Drawing.Color]::White.ToArgb() -and $btnTest.FlatStyle -eq 'Flat') "$($dlg.BackColor) / $($btnTest.FlatStyle)"
        Save-Shot $dlg 'publish-connection.png'
        $dlg.Close()
    }
    Show-ConnectionDialog
    Check 'connection controls stay alive after the window closes' ($txtServer.Parent -eq $pnlConn -and -not $txtServer.IsDisposed)
    $script:ConnDialogProbe = $null

    # Pre-flight (nothing set up: server missing, share missing).
    $script:PreFlightProbe = {
        param($dlg, $res)
        $dlg.StartPosition = 'Manual'; $dlg.Location = New-Object Drawing.Point(-3000, 0); $dlg.Show(); [Windows.Forms.Application]::DoEvents()
        Check 'pre-flight: server missing is a problem' (@($res | Where-Object { $_.Check -eq 'SCCM server and site' -and $_.Level -eq 'Bad' }).Count -eq 1)
        Check 'pre-flight: not connected is a warning' (@($res | Where-Object { $_.Check -eq 'Connection' -and $_.Level -eq 'Warn' }).Count -eq 1)
        Check 'pre-flight: a line per ticked app' (@($res | Where-Object { $_.Check -eq [string]$tr[0].Cells['Product'].Value }).Count -eq 1) (($res | ForEach-Object Check) -join ', ')
        Save-Shot $dlg 'publish-preflight.png'
        $dlg.Close()
    }
    Show-PreFlight
    Check 'pre-flight summary on the screen' ($lblPlan.Text -match 'Pre-flight')
    Save-Shot $host1 'publish-after-preflight.png'
} catch {
    $script:fail++; Say "FAIL  GUI: $($_.Exception.Message) at $($_.InvocationInfo.ScriptName):$($_.InvocationInfo.ScriptLineNumber)"
} finally { try { $host1.Close() } catch { } }

# A branded window taller than the screen: it must open scrolled to the top (the top row was hidden under the header).
try {
    $tall = New-Object Windows.Forms.Form -Property @{ ClientSize = New-Object Drawing.Size(600, 2400); StartPosition = 'Manual'; Location = New-Object Drawing.Point(-3000, 0); ShowInTaskbar = $false }
    $topLbl = New-Object Windows.Forms.Label -Property @{ Text = 'Profile'; Location = '10,10'; AutoSize = $true }
    $lowBox = New-Object Windows.Forms.TextBox -Property @{ Location = '10,2000'; Width = 200 }
    $tall.Controls.AddRange(@($topLbl, $lowBox)); $tall.ActiveControl = $lowBox
    Set-Branding $tall 'Scroll test'
    $tall.Show(); [Windows.Forms.Application]::DoEvents()
    $pnl = @($tall.Controls | Where-Object { $_ -is [Windows.Forms.Panel] -and $_.AutoScroll })[0]
    Check 'branded window opens scrolled to the top' ($pnl.AutoScrollPosition.Y -eq 0 -and $topLbl.Top -ge 0) "scroll $($pnl.AutoScrollPosition) label top $($topLbl.Top)"
    $tall.Close()
} catch { $script:fail++; Say "FAIL  scroll test: $($_.Exception.Message)" }

Say ''
Say $(if ($fail) { "RESULT: $fail check(s) failed" } else { 'RESULT: all checks passed' })
$log | Set-Content -LiteralPath (Join-Path $out 'publish-results.txt') -Encoding UTF8
exit [int]($fail -gt 0)
