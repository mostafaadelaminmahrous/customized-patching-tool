# Test-ModernUI.ps1 - checks the modern window (ModernUI.ps1 + ModernUI.xaml) without SCCM and without downloading.
# Run with Windows PowerShell 5.1:  powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\tests\Test-ModernUI.ps1
# The window opens off screen with sample data, every page is saved as tests\results\modern-*.png, then it closes.
# The tool's own settings are not changed (the window writes to the results folder in test mode).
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
Say "PowerShell $($PSVersionTable.PSVersion) on $([Environment]::OSVersion.VersionString), apartment $([Threading.Thread]::CurrentThread.ApartmentState)"
try {
foreach ($f in 'ModernUI.ps1', 'MainDialogs-GUI.ps1', 'PatchingTool-GUI.ps1', 'SccmExtras-GUI.ps1', 'SccmPublisher-GUI.ps1') {
    $tok = $null; $err = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root $f), [ref]$tok, [ref]$err)
    Check "parse $f" (-not $err) (($err | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }) -join ' | ')
}
foreach ($f in 'ModernUI.ps1', 'ModernMotion.ps1', 'MainDialogs-GUI.ps1', 'ModernUI.xaml', 'CustomizedPatchingTool-Modern.cmd') {
    $b = [IO.File]::ReadAllBytes((Join-Path $root $f))
    Check "$f is plain ASCII" (-not @($b | Where-Object { $_ -gt 127 }))
}
# The classic window still has its schedule and alert windows (now in MainDialogs-GUI.ps1).
$classic = [IO.File]::ReadAllText((Join-Path $root 'PatchingTool-GUI.ps1'))
Check 'classic window loads MainDialogs-GUI.ps1' ($classic -match "MainDialogs-GUI\.ps1" -and $classic -notmatch 'function Show-ScheduleDialog')

$env:SPT_TEST = 'nomutex'
$sampleWin = @(
    [pscustomobject]@{ KB = 'KB5070001'; Title = '2026-11 Cumulative Update for Windows Server 2022'; Name = 'Windows Server 2022'; Severity = 'Critical'; Exploited = $true; Cves = 'CVE-2026-1001, CVE-2026-1002, CVE-2026-1003'; SeverityText = 'Critical (3 CVEs, exploited)'; Size = 512MB; Downloaded = $false; Result = $null }
    [pscustomobject]@{ KB = 'KB5070002'; Title = '2026-11 Cumulative Update for Windows 11 24H2'; Name = 'Windows 11 24H2 (x64)'; Severity = 'Important'; Exploited = $false; Cves = 'CVE-2026-2001'; SeverityText = 'Important (1 CVE)'; Size = 800MB; Downloaded = $false; Result = $null }
    [pscustomobject]@{ KB = 'KB5070003'; Title = '2026-11 .NET Framework 4.8.1 update'; Name = 'Windows Server 2019'; Severity = 'Important'; Exploited = $false; Cves = ''; SeverityText = 'Important'; Size = 90MB; Downloaded = $true; Result = $null }
    [pscustomobject]@{ KB = ''; Title = 'Microsoft Defender antivirus definitions'; Name = 'Defender'; Severity = ''; Exploited = $false; Cves = ''; SeverityText = 'Definitions'; Size = 120MB; Downloaded = $false; Result = $null }
)
$script:ModernProbe = {
    Check 'window: 18 pages in the sidebar' (@($script:Pages.Keys).Count -eq 18) "$(@($script:Pages.Keys).Count)"
    Check 'window: footer credit is fixed' ($El.FooterCredit.Text -eq 'Developed by Mostafa Adel Amin')
    Check 'window: every named element was found' (-not @($El.Keys | Where-Object { -not $El[$_] })) (@($El.Keys | Where-Object { -not $El[$_] }) -join ', ')
    Check 'window: standard applications listed' (@($script:StdRows).Count -eq @($ProductInfo.Keys).Count -and @($script:StdRows).Count -gt 5)

    # Windows updates with sample results
    $script:WinChecked = $true
    Show-WinUpdItems $sampleWin
    Show-Page 'NavWinUpd'
    Check 'windows: 4 updates shown, 3 not downloaded ticked' (@($El.WinGrid.ItemsSource).Count -eq 4 -and $El.WinSelText.Text -eq '3 selected') "$(@($El.WinGrid.ItemsSource).Count) / $($El.WinSelText.Text)"
    Check 'windows: exploited update has a red Exploited pill' ($script:WinRows[0].Sev -eq 'Exploited' -and $script:WinRows[0].SevKind -eq 'bad' -and $script:WinRows[0].Cves -eq 'CVE-2026-1001 +2')
    $El.SevExploited.IsChecked = $true
    Check 'windows: Exploited filter shows 1' (@($El.WinGrid.ItemsSource).Count -eq 1)
    $El.SevAll.IsChecked = $true
    $El.WinFind.Text = '5070002'
    Check 'windows: search by KB' (@($El.WinGrid.ItemsSource).Count -eq 1)
    $El.WinFind.Text = ''
    Check 'windows: filter buttons count the ticks' ($El.WinOsBtn.Content -match '^Windows versions \(\d+\)$')
    Save-ModernShot 'modern-winupd.png' | Out-Null

    # Third-party apps with sample check results
    $k = @($ProductInfo.Keys)
    $sum = @(
        [pscustomobject]@{ Product = $k[0]; Current = '146.0'; Version = '146.0'; Result = 'Up to date' }
        [pscustomobject]@{ Product = $k[1]; Current = '1.2'; Version = '1.3'; Result = 'Update available' }
        [pscustomobject]@{ Product = $k[2]; Current = ''; Version = ''; Result = 'FAILED'; Reason = 'The vendor site did not answer.'; Fix = 'Try again later.'; Detail = 'timeout' }
    )
    Show-AppResults $sum
    Show-Page 'NavApps'
    Check 'apps: results shown with pills' ($script:StdRows[0].Pill -eq 'Up to date' -and $script:StdRows[1].PillKind -eq 'warn' -and $script:StdRows[2].PillKind -eq 'bad')
    Save-ModernShot 'modern-apps.png' | Out-Null
    $El.TabList.IsChecked = $true
    Check 'apps: your Windows app list is searchable' (@($El.ListGrid.ItemsSource).Count -gt 0 -and $El.ListPanel.Visibility -eq 'Visible')
    $first = @($script:ListRows | Where-Object { $_.Item.WingetId })[0]
    Save-ModernShot 'modern-apps-list.png' | Out-Null
    if ($first) {
        Add-CatalogApp $first.Item; Update-ListGrid; $El.TabAdded.IsChecked = $true
        Check 'apps: added application appears ticked on Added by you' (@($El.AppsGrid.ItemsSource).Count -eq 1 -and $script:Added[0].Pick -and $El.TabAdded.Content -eq 'Added by you (1)')
    }
    $El.TabStd.IsChecked = $true

    # CVE lookup with sample answers (the lookup itself is tested offline below)
    Show-Page 'NavCve'
    $El.CveInput.Text = 'Please fix CVE-2026-1001 and cve-2026-5555, CVE-2026-1001 again'
    Check 'cve: numbers found in pasted text, no duplicates' ($El.CveCount.Text -eq '2 CVE number(s) found in the text') $El.CveCount.Text
    $kbp = @{ KB5070001 = @('Windows Server 2022') }
    $res = @(
        [pscustomobject]@{ Cve = 'CVE-2026-1001'; Vendor = 'Microsoft'; Product = 'Windows Server 2022'; Title = 'Windows TCP/IP Remote Code Execution Vulnerability'; Severity = 'Critical'; Score = '9.8'; Exploited = $true; KevDue = '2026-12-20'; KevAction = ''; Kbs = @('KB5070001'); KbProducts = $kbp; FixedVersion = ''; FixedProduct = ''; Links = @('https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-1001'); Source = 'Microsoft'; Errors = @() }
        [pscustomobject]@{ Cve = 'CVE-2026-5555'; Vendor = 'google'; Product = 'chrome'; Title = 'Heap overflow in WebP in Google Chrome'; Severity = 'High'; Score = '8.8'; Exploited = $false; KevDue = ''; KevAction = ''; Kbs = @(); KbProducts = @{}; FixedVersion = '140.0.7339.80'; FixedProduct = 'chrome'; Links = @('https://chromereleases.googleblog.com/'); Source = 'NVD'; Errors = @() }
        [pscustomobject]@{ Cve = 'CVE-2026-7777'; Vendor = ''; Product = ''; Title = ''; Severity = ''; Score = ''; Exploited = $false; KevDue = ''; KevAction = ''; Kbs = @(); KbProducts = @{}; FixedVersion = ''; FixedProduct = ''; Links = @(); Source = 'Not found'; Errors = @() }
    )
    $items = @([pscustomobject]@{ Group = 'Windows Server 2022'; Name = 'Windows Server 2022'; KB = 'KB5070001'; Title = '2026-11 Cumulative Update for Microsoft server operating system version 21H2 for x64-based Systems (KB5070001)'; Version = 'KB5070001'; Date = Get-Date; Size = 400MB; CatalogId = '00000000-0000-0000-0000-000000000001'; Urls = $null; Sha512 = $null; Kind = 'catalog'; Severity = 'Critical'; Cves = 'CVE-2026-1001'; CveCount = 1; Exploited = $true; SeverityText = 'Critical (1 CVE looked up)'; Downloaded = $false })
    Show-CveResult $res $items
    Check 'cve: 3 rows, exploited first with a red pill' (@($El.CveGrid.ItemsSource).Count -eq 3 -and $script:CveRows[0].Cve -eq 'CVE-2026-1001' -and $script:CveRows[0].SevKind -eq 'bad') "$(@($El.CveGrid.ItemsSource).Count) $($script:CveRows[0].Cve) $($script:CveRows[0].SevKind)"
    Check 'cve: Microsoft row shows the KB and its download' ($script:CveRows[0].Fix -eq 'KB5070001' -and $script:CveRows[0].Pill -eq '1 Microsoft download(s)') "$($script:CveRows[0].Fix) / $($script:CveRows[0].Pill)"
    $chrome = @($script:CveRows | Where-Object Cve -eq 'CVE-2026-5555')[0]
    Check 'cve: Chrome CVE maps to the Chrome download' ($chrome.App.Std -eq 'Chrome' -and $chrome.Fix -eq 'Version 140.0.7339.80 or later') "$($chrome.App.Std) / $($chrome.Fix)"
    Check 'cve: unknown CVE says not found' (@($script:CveRows | Where-Object Cve -eq 'CVE-2026-7777')[0].Pill -eq 'Not found')
    Check 'cve: the explanation panel shows the selected CVE' ($El.CveDetailCard.Visibility -eq 'Visible' -and $El.CveDetailHead.Text -like 'CVE-2026-1001*' -and $El.CveDetailActions.Visibility -eq 'Collapsed') "$($El.CveDetailCard.Visibility) $($El.CveDetailHead.Text)"
    $El.CveGrid.SelectedItem = $chrome
    Check 'cve: a Chrome CVE offers Download latest and Create package in SCCM' ($El.CveDetailActions.Visibility -eq 'Visible' -and $El.CveSccm.IsEnabled -and "$($El.CveDlApp.Content)" -like 'Download latest*') "$($El.CveDetailActions.Visibility) $($El.CveDlApp.Content)"
    $El.CveGrid.SelectedIndex = 0
    Save-ModernShot 'modern-cve.png' | Out-Null
    foreach ($x in $script:StdRows) { if ($x.Id -eq 'Chrome') { $x.Pick = $false } }
    $El.CveApps.RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.Controls.Button]::ClickEvent)))
    Check 'cve: Add apps ticks Chrome on Third-party apps' ($script:CurrentNav -eq 'NavApps' -and @($script:StdRows | Where-Object { $_.Id -eq 'Chrome' -and $_.Pick }).Count -eq 1)
    $El.CveWin.RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.Controls.Button]::ClickEvent)))
    Check 'cve: Microsoft downloads open on the Windows updates page' ($script:CurrentNav -eq 'NavWinUpd' -and @($El.WinGrid.ItemsSource).Count -eq 1 -and $script:WinRows[0].Key -eq 'KB5070001')
    Show-WinUpdItems $sampleWin

    # Run Scripts: the way from a script to SCCM as numbered steps
    Show-Page 'NavScripts'
    Check 'run scripts: 6 numbered steps with arrows' ($El.ToolFlowCard.Visibility -eq 'Visible' -and $El.ToolFlow.Children.Count -eq 11) "$($El.ToolFlow.Children.Count)"
    Save-ModernShot 'modern-scripts.png' | Out-Null
    Show-Page 'NavPilot'
    Check 'other tool pages have no step flow' ($El.ToolFlowCard.Visibility -eq 'Collapsed')

    Show-Page 'NavDashboard'
    Check 'dashboard: attention lists new apps and Windows updates' (@($El.AttnGrid.ItemsSource).Count -ge 5) "$(@($El.AttnGrid.ItemsSource).Count)"
    Check 'dashboard: new card counts apps and updates' ($El.CardNew.Text -eq '4') $El.CardNew.Text
    Check 'windows: severity bar over the list (3 kinds)' ($El.WinStrip.Visibility -eq 'Visible' -and $El.WinStrip.Children.Count -eq 3 -and $El.WinStrip.Children[2].Children.Count -eq 3)
    Check 'apps: status bar under the title' ($El.AppsStrip.Visibility -eq 'Visible' -and $El.AppsStrip.Children.Count -eq 3)
    Check 'cve: severity bar under the title' ($El.CveStrip.Visibility -eq 'Visible')
    Check 'tool pages: number cards have the accent stripe' (@($El.ToolCards.Children).Count -eq 3 -and $El.ToolCards.Children[0].Child.Children[0].Height -eq 3)
    Check 'dashboard: ring chart drawn with its legend' ($El.DashDonut.Children.Count -eq 3 -and $El.DashDonutLegend.Children.Count -eq 3)
    Check 'dashboard: 14 columns in the published chart' ($El.DashChart.ColumnDefinitions.Count -eq 14) "$($El.DashChart.ColumnDefinitions.Count)"
    Check 'motion: off while testing, so pages show their end state' (-not (Test-Motion))
    Save-ModernShot 'modern-dashboard.png' | Out-Null
    # The motion itself: run every animation once with motion on and let it finish.
    $saveTest = $env:SPT_TEST; $env:SPT_TEST = ''
    $motionErr = ''
    try {
        $probeOn = [bool](Test-Motion)
        Show-Page 'NavWinUpd'; Show-Page 'NavDashboard'
        $tb = New-Object Windows.Controls.TextBlock; Set-CountUp $tb 42
        # Let the window run for 1.5 s so the timers and storyboards finish.
        $frame = New-Object Windows.Threading.DispatcherFrame
        $wt = New-Object Windows.Threading.DispatcherTimer -Property @{ Interval = [TimeSpan]::FromMilliseconds(1500); Tag = $frame }
        $wt.Add_Tick({ param($s) $s.Stop(); $s.Tag.Continue = $false })
        $wt.Start(); [Windows.Threading.Dispatcher]::PushFrame($frame)
        Check 'motion: a number counts up to its value' (-not $probeOn -or $tb.Text -eq '42') $tb.Text
        Check 'motion: the ring and cards end in place' ($El.DashDonut.Children.Count -eq 3 -and $El.PageDashboard.Opacity -eq 1)
        Check 'motion: page entrance leaves the page fully visible' ([Math]::Abs($El.PageDashboard.RenderTransform.Y) -lt 0.5 -or -not $probeOn)
    } catch { $motionErr = $_.Exception.Message }
    $env:SPT_TEST = $saveTest
    Check 'motion: animations run without errors' (-not $motionErr) $motionErr
    $El.SetMotion.IsChecked = $false; $El.SetMotion.RaiseEvent((New-Object Windows.RoutedEventArgs([Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
    Check 'motion: the switch is saved and turns the shine off' ($Pref.Motion -eq $false -and $win.Resources['ShineOpacity'] -eq 0)
    $El.SetMotion.IsChecked = $true; $El.SetMotion.RaiseEvent((New-Object Windows.RoutedEventArgs([Windows.Controls.Primitives.ButtonBase]::ClickEvent)))

    Show-Page 'NavPublish'
    Check 'publish: the SCCM screen is hosted in the window' ([bool]$script:SccmModule -and $script:SccmPanel.Controls.Count -gt 0) $script:SccmError
    # The modern page: sample versions so the statuses differ, then the page reads the SCCM screen.
    & $script:SccmModule {
        $i = 0
        foreach ($r in $grid.Rows) {
            $an = [string]$r.Cells['AppName'].Value
            switch ($i % 4) { 0 { $r.Cells['Downloaded'].Value = '125.0.1'; $r.Cells['InSccm'].Value = "$an 124.0" } 1 { $r.Cells['Downloaded'].Value = '8.2'; $r.Cells['InSccm'].Value = "$an 8.2" } 2 { $r.Cells['Downloaded'].Value = '3.1'; $r.Cells['InSccm'].Value = '(none)' } default { } }
            $r.Cells['Publish'].Value = ($i -lt 3)
            if ($i -lt 3) { $r.Cells['Collection'].Value = 'All Workstations'; $r.Cells['Purpose'].Value = 'Required' }
            $i++
        }
        Update-AllStatus
    }
    Update-PubPage -Force
    $mRows = & $script:SccmModule { $grid.Rows.Count }
    Check 'publish: the modern grid shows every row of the SCCM screen' ($mRows -gt 0 -and @($El.PubGrid.ItemsSource).Count -eq $mRows) "$(@($El.PubGrid.ItemsSource).Count) of $mRows"
    Check 'publish: status pills and detection cells' (@($El.PubGrid.ItemsSource | Where-Object { $_.Pill -eq 'Update available' -and $_.PillBg }).Count -ge 1 -and @($El.PubGrid.ItemsSource | Where-Object { $_.Detection }).Count -eq $mRows)
    Check 'publish: packages bar drawn' ($El.PubStrip.Children.Count -ge 2)
    $k = @($El.PubGrid.ItemsSource)[3].Key
    Set-PubCells @($k) 'Publish' $true; Update-PubPage
    Check 'publish: a tick here ticks the row on the SCCM screen' ((& $script:SccmModule { param($k) @($grid.Rows | Where-Object { [string]$_.Tag -eq $k })[0].Cells['Publish'].Value } $k) -eq $true -and "$($El.PubRun.Content)" -like '*4 package*') "$($El.PubRun.Content)"
    $El.PubOpt2.IsChecked = $true
    Check 'publish: option 2 changes the Run button' ("$($El.PubRun.Content)" -like '*create + deploy 4*' -and $El.PubPlan.Text -like '*All Workstations*') "$($El.PubRun.Content)"
    $El.PubFTicked.IsChecked = $true
    Check 'publish: the Ticked chip filters the list' (@($El.PubGrid.ItemsSource).Count -eq 4) "$(@($El.PubGrid.ItemsSource).Count)"
    $El.PubFAll.IsChecked = $true
    # Saves a picture of one of the page's own windows (shown off screen for a moment).
    $script:SaveWinShot = { param($w, [string]$Name)
        $w.WindowStartupLocation = 'Manual'; $w.Left = -4000; $w.Top = 0; $w.Show(); $w.UpdateLayout()
        [void]$w.Dispatcher.Invoke([Action]{ }, [Windows.Threading.DispatcherPriority]::ApplicationIdle)
        $c = $w.Content; $rtb = New-Object Windows.Media.Imaging.RenderTargetBitmap([int]$c.ActualWidth, [int]$c.ActualHeight, 96, 96, [Windows.Media.PixelFormats]::Pbgra32); $rtb.Render($c)
        $enc = New-Object Windows.Media.Imaging.PngBitmapEncoder; $enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($rtb))
        $fs = [IO.File]::Create((Join-Path $Probe $Name)); $enc.Save($fs); $fs.Close(); $w.Hide()
    }
    $script:PubEditorProbe = { param($w, $boxes) & $script:SaveWinShot $w 'modern-publish-settings.png'; $boxes['AppName'].Text = 'Probe App'; $boxes['Folder'].Text = 'Third-party\Probe'; $true }
    Show-PubRowEditor (@($El.PubGrid.ItemsSource)[0])
    $m = & $script:SccmModule { @($grid.Rows)[0] }
    Check 'publish: the package settings window writes back' ([string]$m.Cells['AppName'].Value -eq 'Probe App' -and [string]$m.Cells['Folder'].Value -eq 'Third-party\Probe') "$($m.Cells['AppName'].Value)"
    $script:PubEditorProbe = { param($w, $boxes) & $script:SaveWinShot $w 'modern-publish-preflight.png'; $null }
    $pfErr = ''; try { Show-PubPreFlight } catch { $pfErr = $_.Exception.Message }
    Check 'publish: pre-flight runs in a modern window' (-not $pfErr -and @($script:PubPreRows).Count -gt 0 -and $El.PubPlan.Text -like '*Pre-flight*') "$pfErr $(@($script:PubPreRows).Count)"
    $script:PubEditorProbe = $null
    & $script:SccmModule { $script:OptButtons[1].Checked = $true }
    Update-PubPage -Force; $El.Toast.Visibility = 'Collapsed'
    # Product stays (frozen); scroll right so the picture shows the status and detection pills.
    $win.UpdateLayout(); $El.PubGrid.ScrollIntoView(@($El.PubGrid.ItemsSource)[0], $El.PubGrid.Columns[6]); $win.UpdateLayout()
    Save-ModernShot 'modern-publish.png' | Out-Null

    # Updates to SCCM: Windows updates and applications as normal software updates
    $El.Toast.Visibility = 'Collapsed'; Show-Page 'NavWinToSccm'
    Check 'updates to SCCM: its own page, 4 Windows updates listed, 3 ticked' ($El.PageSwUpd.Visibility -eq 'Visible' -and @($El.SwGrid.ItemsSource).Count -eq 4 -and $El.SwPublish.Content -eq 'Publish 3 to Software Updates') "$($El.PageSwUpd.Visibility) $(@($El.SwGrid.ItemsSource).Count) $($El.SwPublish.Content)"
    Check 'updates to SCCM: an item without a KB number says why it cannot go' (@($script:SwWinRows | Where-Object { -not $_.Ok -and $_.Tip }).Count -eq 1)
    Check 'updates to SCCM: names with the month' ($El.SwSug.Text -match '^Security updates \d{4}-\d\d$' -and $El.SwPkg.Text -match '^Security updates \d{4}$') "$($El.SwSug.Text) / $($El.SwPkg.Text)"
    Check 'updates to SCCM: updates keep the restart suppressed by default' ([bool]$El.SwNoReboot.IsChecked)
    $sp = Get-SwSpec
    Check 'updates to SCCM: the run gets the ticked updates and may import them' (@($sp.Items).Count -eq 3 -and -not @($sp.Products).Count -and $sp.Import -and $sp.AllowCategories -and $sp.Deadline -gt $sp.Available)
    Save-ModernShot 'modern-wintosccm-start.png' | Out-Null
    $id = '11111111-1111-1111-1111-111111111111'; $script:SwWinRows[0].Id = $id
    Show-SwState ([pscustomobject]@{ Site = [pscustomobject]@{ Wsus = 'SUP01.lab.local'; State = 6702; LastSuccess = [datetime]'2026-12-21 06:10' }; WsusError = ''; Products = @(); InSccm = @([pscustomobject]@{ Id = $id; Deployed = $true })
        Wsus = [pscustomobject]@{ Computer = 'SUP01'; Admin = $true; Cert = ''; CertExpires = $null; CertTrusted = $false } })
    Check 'updates to SCCM: no signing certificate shows the one-time setup button' ($El.SwSetup.Visibility -eq 'Visible' -and $El.SwCertText.Text -like 'not set up*' -and $El.SwSupText.Text -like 'SUP01.lab.local, synced 2026-12-21*')
    Check 'updates to SCCM: an update SCCM deployed already is marked, the others will be added' ($script:SwWinRows[0].Pill -eq 'Deployed' -and $script:SwWinRows[1].Pill -eq 'Will be added') "$($script:SwWinRows[0].Pill) $($script:SwWinRows[1].Pill)"
    $El.SwTabApps.IsChecked = $true
    Check 'updates to SCCM: the applications tab has its own names and classification' ($El.SwSug.Text -like 'Third-party updates *' -and $El.SwClassBox.Visibility -eq 'Visible' -and $El.SwInternet.Visibility -eq 'Collapsed') $El.SwSug.Text
    $appRow = [pscustomobject]@{ RowKey = 'a:7Zip'; Pick = $true; Ok = $true; Title = '7-Zip'; Key = '25.01'; Id = ''; Product = '7Zip'; Item = $null; Tip = '' }; Set-SwRowState $appRow
    $script:SwAppRows = @($appRow); Show-SwTab
    $sp = Get-SwSpec
    Check 'updates to SCCM: the applications run gets products, not Windows updates' (@($sp.Products) -join ',' -eq '7Zip' -and -not @($sp.Items).Count -and $sp.Classification -eq 'Security Updates' -and -not $sp.FromInternet)
    Save-ModernShot 'modern-wintosccm-apps.png' | Out-Null
    $script:SwJob = [pscustomobject]@{ Action = 'WinUpd'; Sync = @{ Stage = 'Sync'; Status = 'Waiting for SCCM to synchronize: writing to the site database (round 1)'; Done = $false; Total = 0; Bytes = 0 } }
    $El.SwStatus.Visibility = 'Visible'; Update-SwButtons; & $script:SwTick
    Check 'updates to SCCM: the running step is step 3, Cancel is there' ($script:SwActive -eq 3 -and $El.SwCancel.Visibility -eq 'Visible' -and -not $El.SwPublish.IsEnabled -and $El.SwStatus.Text -like 'Waiting for SCCM*')
    Save-ModernShot 'modern-wintosccm-running.png' | Out-Null
    $s = $script:SwJob.Sync; $s.Stage = 'Deployed'; $s.Done = $true
    $s.Summary = @([pscustomobject]@{ Product = '7-Zip 25.01'; Result = 'Published into WSUS'; Detail = 'offered to devices that have an older version'; Reason = '' }, [pscustomobject]@{ Product = 'Google Chrome 131.0'; Result = 'FAILED'; Detail = 'SHA256 mismatch'; Reason = 'SHA256 mismatch' }
        [pscustomobject]@{ Product = 'Third-party updates 2026-12'; Result = 'Update group created'; Detail = '1 update(s)'; Reason = '' }, [pscustomobject]@{ Product = 'Third-party updates 2026-12'; Result = 'Deployed'; Detail = "to 'Pilot devices' as Required"; Reason = '' })
    & $script:SwTick
    Check 'updates to SCCM: the result tab lists every step, one failed' ($El.SwResult.Visibility -eq 'Visible' -and @($El.SwResult.ItemsSource).Count -eq 4 -and $El.SwStatus.Text -like '1 item(s) failed*' -and -not $script:SwJob) $El.SwStatus.Text
    $El.Toast.Visibility = 'Collapsed'; Save-ModernShot 'modern-wintosccm.png' | Out-Null
    $El.SwTabWin.IsChecked = $true
    foreach ($n in 'NavScan', 'NavDetect', 'NavStatus', 'NavPilot', 'NavMembers', 'NavVuln', 'NavScripts', 'NavSchedule') {
        Show-Page $n
        Check "page $($n.Substring(3)): title, buttons, steps and cards" ($El.ToolTitle.Text -and $El.ToolButtons.Children.Count -ge 1 -and $El.ToolSteps.Children.Count -ge 3 -and $El.ToolCards.Children.Count -eq 3)
        Save-ModernShot "modern-$($n.Substring(3).ToLower()).png" | Out-Null
    }
    Show-Page 'NavHealth'
    Check 'client health: the section is hosted in the window' ([bool]$script:HealthModule -and $El.HealthHost.Child.Controls.Count -gt 0)
    Check 'agent health: opens on the All agents tab' ((& $script:HealthModule { $chTabs.SelectedIndex }) -eq 0)
    & $script:HealthModule { $script:AgRows = @([pscustomobject]@{ Name = 'PC1'; Level = 'Ok'; Status = 'Healthy'; Issues = @(); OS = 'Windows Server 2022'; Online = 'Yes' }, [pscustomobject]@{ Name = 'PC2'; Level = 'Ok'; Status = 'Healthy'; Issues = @(); OS = 'Windows 11'; Online = 'Yes' }, [pscustomobject]@{ Name = 'PC3'; Level = 'Bad'; Status = 'No agent'; Fix = 'Install the SCCM client, then check the ports'; Issues = @([pscustomobject]@{ Status = 'No agent' }) }) }
    Update-HealthStrip; Update-HealthAgents
    Check 'agent health: modern All agents view with ring, chart and list' ($El.HealthAgents.Visibility -eq 'Visible' -and $El.HealthHostBox.Visibility -eq 'Collapsed' -and $El.AgDonut.Children.Count -eq 3 -and $El.AgChart.Children.Count -eq 5 -and @($El.AgGrid.ItemsSource).Count -eq 1 -and $El.AgTotal.Text -eq '3') "$(@($El.AgGrid.ItemsSource).Count) / $($El.AgTotal.Text)"
    $El.AgProblemsOnly.IsChecked = $false; Update-HealthAgents
    Check 'agent health: Problems only off shows every agent' (@($El.AgGrid.ItemsSource).Count -eq 3 -and $El.AgShown.Text -eq 'Agents (3 of 3 shown)') $El.AgShown.Text
    Check 'agent health: site settings copied into the modern form' ($El.AgPolicy.Text -match '^\d+$' -and $El.AgAccount.Text -like 'Account:*')
    Check 'agent health: health bar in the header' ($El.HealthStrip.Visibility -eq 'Visible' -and $El.HealthStrip.Children[0].Text -eq '3 device(s): 1 no agent') $El.HealthStrip.Children[0].Text
    Save-ModernShot 'modern-health.png' | Out-Null
    & $script:HealthModule { $script:AgRows = @() }
    # Live check view with sample results
    $liveItems = @(
        [pscustomobject]@{ Raw = [pscustomobject]@{ Name = 'WS-FIN-014'; Host = 'WS-FIN-014'; IP = '10.20.4.14'; ClientVersion = '5.00.9132.1000'; SiteCode = 'PS1'; CcmWmiOk = $true; MpPing = $true; DiskFreeGB = 40; DiskFreePercent = 35; RebootPending = $false }; Verdict = [pscustomobject]@{ Level = 'Ok'; Status = 'Healthy'; Issues = @() } }
        [pscustomobject]@{ Raw = [pscustomobject]@{ Name = 'WS-HR-022'; Host = 'WS-HR-022'; IP = '10.20.5.22'; CcmWmiOk = $false }; Verdict = [pscustomobject]@{ Level = 'Bad'; Status = 'Client WMI broken'; Issues = @([pscustomobject]@{ Status = 'Client WMI broken'; Fix = 'Repair the client' }) } }
        [pscustomobject]@{ Raw = [pscustomobject]@{ Name = 'WS-SAL-031'; Host = 'WS-SAL-031'; IP = '' }; Verdict = [pscustomobject]@{ Level = 'Offline'; Status = 'Offline'; Issues = @([pscustomobject]@{ Status = 'Offline'; Fix = 'Turn it on' }) } })
    & $script:HealthModule { param($i) $script:ChItems.Clear(); foreach ($x in $i) { $script:ChItems.Add($x) } } $liveItems
    $El.HTabLive.IsChecked = $true
    Check 'live check: modern view with a result bar and 3 machines' ($El.HealthLive.Visibility -eq 'Visible' -and (& $script:HealthModule { $chTabs.SelectedIndex }) -eq 1 -and @($El.LiveGrid.ItemsSource).Count -eq 3 -and $El.LiveStrip.Children.Count -eq 3 -and $El.LiveRepair.IsEnabled) "$(@($El.LiveGrid.ItemsSource).Count)"
    Save-ModernShot 'modern-health-live.png' | Out-Null
    $El.LiveProblemsOnly.IsChecked = $true; Update-HealthLive
    Check 'live check: Problems only hides the healthy machine' (@($El.LiveGrid.ItemsSource).Count -eq 2)
    & $script:HealthModule { $script:ChItems.Clear() }
    Show-Page 'NavHealthPorts'
    $pPorts = @(& $script:HealthModule { @($script:ServerToClientPorts | Where-Object Default) })
    $pRows = @([pscustomobject]@{ Host = 'WS-FIN-014'; Name = 'WS-FIN-014'; IP = '10.20.4.14'; Resolved = $true; Problem = ''; From = 'CM01'; FromIP = '10.10.1.20'; Ports = @{} }, [pscustomobject]@{ Host = 'WS-HR-022'; Name = 'WS-HR-022'; IP = '10.20.5.22'; Resolved = $true; Problem = ''; From = 'CM01'; FromIP = '10.10.1.20'; Ports = @{} })
    foreach ($p in $pPorts) { $pRows[0].Ports[$p.Key] = @{ Status = 'Open'; Detail = '' }; $pRows[1].Ports[$p.Key] = @{ Status = $(if ($p.Kind -eq 'Icmp') { 'Open' } else { 'Closed' }); Detail = 'No answer' } }
    & $script:HealthModule { param($r, $p) $script:PtPorts = $p; $script:PtRows = @($r); Show-PtRows } $pRows $pPorts
    Check 'port check: modern heat grid, one column per port' ($El.HealthPorts.Visibility -eq 'Visible' -and @($El.PortGrid.ItemsSource).Count -eq 2 -and $El.PortGrid.Columns.Count -eq ($pPorts.Count + 3) -and $El.PortStrip.Children.Count -eq 3 -and $El.PortTicket.Text -and $El.PortList.Children.Count -ge $pPorts.Count) "$(@($El.PortGrid.ItemsSource).Count) rows, $($El.PortGrid.Columns.Count) columns"
    Check 'agent health: the Port check menu item opens the port tab' ((& $script:HealthModule { $chTabs.SelectedIndex }) -eq 2 -and $El.NavHealthPorts.IsChecked)
    Save-ModernShot 'modern-health-ports.png' | Out-Null
    & $script:HealthModule { $chTabs.SelectedIndex = 0 }
    Check 'agent health: picking the first tab by hand lights Agent health' ($script:CurrentNav -eq 'NavHealth' -and $El.NavHealth.IsChecked)
    Show-Page 'NavSettings'
    Check 'settings: folders filled' ($El.SetTarget.Text -and $El.SetOffice.Text)
    Save-ModernShot 'modern-settings.png' | Out-Null

    $El.ThemeDark.IsChecked = $true
    Check 'theme: dark colors applied' ($win.Resources['Bg'].Color.ToString() -eq '#FF1E1F22' -and $script:WinRows[0].SevBg -eq '#42242A')
    Show-Page 'NavDashboard'; Save-ModernShot 'modern-dashboard-dark.png' | Out-Null
    Show-Page 'NavWinUpd'; Save-ModernShot 'modern-winupd-dark.png' | Out-Null
    Show-Page 'NavWinToSccm'; Save-ModernShot 'modern-wintosccm-dark.png' | Out-Null
    $El.ThemeLight.IsChecked = $true

    # Requests from the SCCM console's right-click menu
    Check 'console: unresolved ##SUB## values are ignored' ((Get-ConsoleValue '##SUB:Name##') -eq '' -and (Get-ConsoleValue ' Servers ') -eq 'Servers')
    $f = Write-ConsoleRequest ([pscustomobject]@{ Page = 'Pilot'; App = 'Google Chrome 131.0'; Collection = '' })
    $r = Read-ConsoleRequest
    Check 'console: a request is handed over through a file and removed' ($r.Page -eq 'Pilot' -and $r.App -eq 'Google Chrome 131.0' -and -not (Test-Path -LiteralPath $f))
    Invoke-ConsoleRequest $r
    Check 'console: the request opens its page' ($script:CurrentNav -eq 'NavPilot' -and $El.ToolTitle.Text -eq 'Pilot rollouts')
    Invoke-ConsoleRequest ([pscustomobject]@{ Page = 'Dashboard' })
    Check 'console: dashboard request' ($script:CurrentNav -eq 'NavDashboard')
    Check 'settings: Add to SCCM console button' ($El.SetConsole -and $El.SetConsoleCab)
    # The SCCM console card in each state (pictures), and its two moving pictures.
    foreach ($st in @{ S = 'NoConsole'; D = 0 }, @{ S = 'None'; D = 1 }, @{ S = 'Installed'; D = 2 }) {
        Show-Page 'NavSettings'; Update-ConsoleCard $st.S
        $done = @(1..3 | Where-Object { $El["ConNum$_"].Text -eq [string][char]0x2713 }).Count
        Check "console card: $($st.S) shows $($st.D) steps done" ($done -eq $st.D -and $El.ConText.Text) "$done"
        Save-ModernShot "modern-console-$($st.S.ToLower()).png" | Out-Null
    }
    $El.SetConsoleCab.RaiseEvent((New-Object Windows.RoutedEventArgs([Windows.Controls.Button]::ClickEvent)))
    Check 'console card: the extension file is made' ($El.ConNoteText.Text -like 'The file is ready*') $El.ConNoteText.Text
    Save-ModernShot 'modern-console-file.png' | Out-Null
    try { $script:ConsoleDemo.Begin($win, $true); $script:ConsoleDemo.Seek($win, [TimeSpan]::FromSeconds(6), 'BeginTime'); $script:ConsoleDemo.Pause($win); $win.UpdateLayout(); [void]$win.Dispatcher.Invoke([Action]{ }, 'ApplicationIdle'); $m = $El.ConTool.Opacity; Save-ModernShot 'modern-console-motion.png' | Out-Null; $script:ConsoleDemo.Stop($win); $script:ConsoleBusy.Begin($win, $true); $script:ConsoleBusy.Stop($win); $e1 = '' } catch { $e1 = "$_"; $m = -1 }
    Check 'console card: the animation plays (the tool window is open at 6 s)' ($m -gt 0.9) "$m $e1"
    $Pref.Theme = 'Dark'; Set-Theme; Update-ConsoleCard 'Installed'; Save-ModernShot 'modern-console-dark.png' | Out-Null; $Pref.Theme = 'Light'; Set-Theme
    foreach ($pg in 'Health', 'Cve', 'WinUpd', 'Apps') { Check "console: page $pg is known" ($script:Pages.Contains($script:ConsolePages[$pg])) }

    Save-Settings
    $saved = Get-Content -LiteralPath $SettingsFile.Save -Raw | ConvertFrom-Json
    Check 'settings saved in the same format as the classic window' ($saved.TargetFolder -and @($saved.WinOS).Count -ge 1 -and $saved.PSObject.Properties.Name -contains 'KeepPrevious' -and @($saved.Catalog).Count -eq @($script:Added).Count)
}
. (Join-Path $root 'ModernUI.ps1') -Probe $out
if ($script:ProbeError) { Check 'window ran without errors' $false "$($script:ProbeError) at $($script:ProbeError.InvocationInfo.PositionMessage)" }
else { Check 'window ran without errors' $true }
# CVE lookup core without internet: Microsoft, NVD and CISA answers are replaced by samples.
& {
    . (Join-Path $root 'PatchingCore.ps1'); . (Join-Path $root 'SccmExtras.ps1')
    $script:Sync = New-PatchSync
    function Invoke-RestMethod { param($Uri) if ($Uri -match 'CVE-2026-1001') { [pscustomobject]@{ value = @([pscustomobject]@{ ID = '2026-Nov' }) } } else { $e = New-Object Net.WebException('404'); throw $e } }
    function Get-MsrcDoc { param($Id) [pscustomobject]@{ ProductTree = [pscustomobject]@{ FullProductName = @([pscustomobject]@{ ProductID = '1'; Value = 'Windows Server 2022' }, [pscustomobject]@{ ProductID = '2'; Value = 'Windows 11 Version 24H2 for x64-based Systems' }) }
        Vulnerability = @([pscustomobject]@{ CVE = 'CVE-2026-1001'; Title = [pscustomobject]@{ Value = 'Windows TCP/IP RCE' }; CVSSScoreSets = @([pscustomobject]@{ BaseScore = 9.8 })
            Threats = @([pscustomobject]@{ Type = 3; Description = [pscustomobject]@{ Value = 'Critical' } }, [pscustomobject]@{ Type = 1; Description = [pscustomobject]@{ Value = 'Publicly Disclosed:No;Exploited:Yes' } })
            Remediations = @([pscustomobject]@{ Type = 2; Description = [pscustomobject]@{ Value = '5070001' }; ProductID = @('1') }, [pscustomobject]@{ Type = 2; Description = [pscustomobject]@{ Value = '5070002' }; ProductID = @('2') }) }) } }
    function Get-NvdCve { param($Cve) [pscustomobject]@{ id = $Cve; descriptions = @([pscustomobject]@{ lang = 'en'; value = 'Heap overflow in Google Chrome' }); metrics = [pscustomobject]@{ cvssMetricV31 = @([pscustomobject]@{ cvssData = [pscustomobject]@{ baseScore = 8.8; baseSeverity = 'HIGH' } }) }
        references = @([pscustomobject]@{ url = 'https://chromereleases.googleblog.com/x'; tags = @('Vendor Advisory') }); configurations = @([pscustomobject]@{ nodes = @([pscustomobject]@{ cpeMatch = @([pscustomobject]@{ vulnerable = $true; criteria = 'cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*'; versionEndExcluding = '140.0.7339.80' }) }) }) } }
    function Get-KevIndex { @{ 'CVE-2026-5555' = [pscustomobject]@{ cveID = 'CVE-2026-5555'; dueDate = '2026-12-24'; requiredAction = 'Apply updates per vendor instructions.'; vendorProject = 'Google'; product = 'Chromium' } } }
    # The web search engines come first (their pages are replaced by a sample), then Microsoft, NVD, CISA, then AI.
    # A Chrome CVE (CVE-2026-141680): the results point to the Chrome Releases blog, whose feed lists the CVE and the fixed version.
    $script:ChromePost = '<div>The Stable channel has been updated to 158.0.8127.107/.108 for Windows and Mac and 158.0.8127.107 to Linux which will roll out over the coming days.</div><div>[N/A][<a href="https://issues.chromium.org/issues/586171393">586171393</a>] High CVE-2026-141680: Incorrect authorization in SiteIsolation. Reported by Google on 2026-11-15</div><div>[N/A][<a href="https://issues.chromium.org/issues/551017142">551017142</a>] High CVE-2026-141763: Uninitialized resource in WebGL. Reported by Google on 2026-08-22</div>'
    function Invoke-FreeGet { param($Uri, $Hours, [switch]$Raw)
        if ($Uri -match 'bing') { throw 'www.bing.com could not be reached (test)' }
        if ($Uri -match 'chromereleases') { if ($Uri -match '14168|141763') { return [pscustomobject]@{ feed = [pscustomobject]@{ entry = @([pscustomobject]@{ title = [pscustomobject]@{ '$t' = 'Stable Channel Update for Desktop' }; published = [pscustomobject]@{ '$t' = '2026-12-01T10:00:00.000-08:00' }; content = [pscustomobject]@{ '$t' = $script:ChromePost }; link = @([pscustomobject]@{ rel = 'alternate'; href = 'https://chromereleases.googleblog.com/2026/12/stable-channel-update-for-desktop.html' }) }) } } }; return [pscustomobject]@{ feed = [pscustomobject]@{} } }
        if ($Uri -match 'cveawg|osv\.dev') { throw "not found at $(([Uri]$Uri).Host)" }
        if ($Uri -match 'CVE-2026-141680') { return '<html><a class="result__a" href="https://chromereleases.googleblog.com/2026/12/stable-channel-update-for-desktop.html">Chrome Releases: Stable Channel Update for Desktop</a> <p>High CVE-2026-141680: Incorrect authorization in SiteIsolation (Google Chrome). See KB5070009.</p></html>' }
        '<html><a class="result__a" href="https://example-vendor.com/security/advisory-1">Vendor advisory for the CVE, fixed in version 9.1.2</a> see KB5070009</html>' }
    function Find-VulnFixChain { param($Vuln, $Settings) $script:AiAsked = $Settings.FreeSources; [pscustomobject]@{ Type = 'App upgrade'; Action = 'Upgrade ExampleApp to 9.1.2 or later.'; Kbs = @(); Source = 'Gemini (free AI)'; Sources = @([pscustomobject]@{ Ok = $true; Source = '2. Gemini'; Detail = 'answered' }) } }
    $script:AiAsked = 'not asked'
    $ms = Find-CveInfo 'cve-2026-1001'
    Check 'cve core: the web search engines are asked first, then Microsoft' ((@($ms.Trail)[0].Source -like 'Web: *') -and (@($ms.Trail | ForEach-Object Source) -join '|') -match '^Web: .*\|Microsoft \(MSRC\)') ((@($ms.Trail | ForEach-Object Source) -join ' > '))
    Check 'cve core: one engine down does not stop the others' (@($ms.Trail | Where-Object { $_.Source -eq 'Web: Bing' -and -not $_.Ok }).Count -eq 1 -and @($ms.Trail | Where-Object { $_.Source -eq 'Web: DuckDuckGo' -and $_.Ok }).Count -eq 1) ((@($ms.Trail | ForEach-Object { "$($_.Source)=$($_.Ok)" }) -join ' '))
    Check 'cve core: Microsoft found the fix, so no AI' ($script:AiAsked -eq 'not asked') "$script:AiAsked"
    ${function:Get-NvdCve2} = ${function:Get-NvdCve}
    function Get-NvdCve { param($Cve) if ($Cve -eq 'CVE-2026-8888') { $null } else { Get-NvdCve2 $Cve } }
    $un = Find-CveInfo 'CVE-2026-8888'
    Check 'cve core: nothing found by web/Microsoft/NVD/CISA, so the free AI then the API are asked' ($un.AiFix -eq 'Upgrade ExampleApp to 9.1.2 or later.' -and $script:AiAsked -eq $false -and $un.WebLinks -contains 'https://example-vendor.com/security/advisory-1') "$($un.AiFix) / $script:AiAsked / $(@($un.WebLinks) -join ',')"
    Check 'cve core: KBs a web page mentions are NOT proposed (only Microsoft confirms KBs)' (@($un.WebKbs).Count -eq 0 -and @($un.Kbs).Count -eq 0) (@($un.WebKbs) -join ',')
    $gc = Find-CveInfo 'CVE-2026-141680'
    Check 'cve core: a Chrome CVE is identified as Google Chrome from the results and Chrome Releases' ($gc.Product -eq 'Google Chrome' -and $gc.AppStd -eq 'Chrome' -and $gc.FixedVersion -eq '158.0.8127.107' -and $gc.Severity -eq 'High' -and $gc.Source -eq 'Google Chrome Releases' -and @($gc.Kbs).Count -eq 0) "$($gc.Product) / $($gc.AppStd) / $($gc.FixedVersion) / $($gc.Severity) / $($gc.Source) / kbs=$(@($gc.Kbs) -join ',') / $((@($gc.Trail) | ForEach-Object { "$($_.Source): $($_.Detail)" }) -join ' ; ')"
    Check 'cve core: the Chrome CVE has an explanation (what it is, what it affects, how to fix)' ($gc.Explain -match 'WHAT IT IS' -and $gc.Explain -match 'WHAT IT AFFECTS' -and $gc.Explain -match 'HOW TO FIX IT' -and $gc.Explain -match '158\.0\.8127\.107' -and $gc.Explain -match 'Create package in SCCM' -and $gc.Explain -match 'SiteIsolation') $gc.Explain
    Check 'cve core: the Chrome Releases link comes first' (@($gc.Links)[0] -like 'https://chromereleases.googleblog.com/*') (@($gc.Links) -join ' ')
    Check 'cve core: one stray word is not enough to name a product' ($null -eq (Find-CveProductHint 'this page works best in Chrome') -and (Find-CveProductHint 'chromereleases.googleblog.com').Std -eq 'Chrome')
    Check 'cve core: Microsoft CVE gives KBs, severity, exploited' ($ms.Source -eq 'Microsoft' -and (@($ms.Kbs) -join ',') -eq 'KB5070001,KB5070002' -and $ms.Severity -eq 'Critical' -and $ms.Exploited -and $ms.Score -eq '9.8') "$($ms.Source) $(@($ms.Kbs) -join ',') $($ms.Severity) $($ms.Exploited) $($ms.Score)"
    $ch = Find-CveInfo 'CVE-2026-5555'
    Check 'cve core: other vendor gives fixed version, CISA exploited' ($ch.Source -eq 'NVD' -and $ch.FixedVersion -eq '140.0.7339.80' -and $ch.Product -eq 'chrome' -and $ch.Severity -eq 'High' -and $ch.Exploited -and $ch.KevDue -eq '2026-12-24') "$($ch.Source) $($ch.FixedVersion) $($ch.Product) $($ch.Severity) $($ch.Exploited) $(@($ch.Errors) -join ' | ')"
}
# The real lookup in a background runspace, like the window does it (internet needed): it must finish, never hang.
try {
    $sync = & { . (Join-Path $root 'PatchingCore.ps1'); New-PatchSync }
    $rs = [runspacefactory]::CreateRunspace(); $rs.ApartmentState = 'STA'; $rs.Open()
    $ps = [powershell]::Create(); $ps.Runspace = $rs
    # The exact background script of the window (ModernUI.ps1), with the Update Catalog box ticked like the user's.
    $mt = [IO.File]::ReadAllText((Join-Path $root 'ModernUI.ps1'))
    $body = [regex]::Match($mt, '(?s)Start-Engine ''Cve'' [^{]*\{(.*?)\n    \} @\(\$CorePath').Groups[1].Value
    Check 'cve live: the window''s background script was found' ([bool]$body) ''
    [void]$ps.AddScript([scriptblock]::Create($body))
    foreach ($a in @((Join-Path $root 'PatchingCore.ps1'), $sync, @('CVE-2024-38063'), '', '', $true)) { [void]$ps.AddArgument($a) }
    $h = $ps.BeginInvoke(); $t0 = Get-Date
    while (-not $h.IsCompleted -and ((Get-Date) - $t0).TotalSeconds -lt 240) { Start-Sleep -Milliseconds 500 }
    $errs = @($ps.Streams.Error | ForEach-Object { $_.ToString() })
    $r1 = @($sync.CveResult)[0]
    Check 'cve live: the background lookup finishes (no hang)' ($h.IsCompleted -and $sync.Done) "done=$($sync.Done) status=$($sync.Status) errors=$($errs -join ' | ')"
    Check 'cve live: CVE-2024-38063 gets its Microsoft KBs' ($r1 -and @($r1.Kbs).Count -gt 0) "$(if ($r1) { "$($r1.Source) kbs=$(@($r1.Kbs).Count) trail=$((@($r1.Trail) | ForEach-Object { "$($_.Source): $($_.Detail)" }) -join ' ; ') errors=$(@($r1.Errors) -join ' | ')" } else { "no result; status=$($sync.Status)" })"
    Say "      trail: $(if ($r1) { (@($r1.Trail) | ForEach-Object { "$($_.Source)=$($_.Ok) ($($_.Detail))" }) -join ' > ' })"
    Check 'cve live: progress counts every source (search engines, Microsoft, NVD, CISA, AI)' ($sync.Steps -ge 7 -and $sync.Step -eq $sync.Steps) "$($sync.Step) of $($sync.Steps)"
    $ps.Dispose(); $rs.Close()
    # The user's two Google Chrome CVEs (December 2026 Stable update): product, fixed version, no Microsoft KB.
    $sync3 = & { . (Join-Path $root 'PatchingCore.ps1'); New-PatchSync }
    $rs = [runspacefactory]::CreateRunspace(); $rs.ApartmentState = 'STA'; $rs.Open(); $ps = [powershell]::Create(); $ps.Runspace = $rs
    [void]$ps.AddScript({ param($CorePath, $Sync, $Cves) . $CorePath; . (Join-Path (Split-Path $CorePath) 'SccmExtras.ps1'); Start-CveLookupRun -Sync $Sync -Cves $Cves -TargetFolder '' -LogFolder '' -Catalog $true })
    [void]$ps.AddArgument((Join-Path $root 'PatchingCore.ps1')); [void]$ps.AddArgument($sync3); [void]$ps.AddArgument(@('CVE-2026-141680', 'CVE-2026-141763'))
    $h = $ps.BeginInvoke(); $t0 = Get-Date
    while (-not $h.IsCompleted -and ((Get-Date) - $t0).TotalSeconds -lt 300) { Start-Sleep -Milliseconds 500 }
    foreach ($g in @($sync3.CveResult)) {
        Say "      $($g.Cve): product=$($g.Product) app=$($g.AppStd) fixed=$($g.FixedVersion) sev=$($g.Severity) source=$($g.Source) kbs=$(@($g.Kbs) -join ',')"
        Say "      trail: $((@($g.Trail) | ForEach-Object { "$($_.Source)=$($_.Ok) ($($_.Detail))" }) -join ' > ')"
        Say "      explain: $(([string]$g.Explain) -replace '\r?\n', ' | ')"
        Check "cve live: $($g.Cve) is Google Chrome, with the Chrome download and no Microsoft KB" ($g.AppStd -eq 'Chrome' -and $g.Product -match 'Chrome' -and @($g.Kbs).Count -eq 0) "$($g.Product) / $($g.AppStd) / $(@($g.Kbs) -join ',')"
    }
    Check 'cve live: both Chrome CVEs were looked up' (@($sync3.CveResult).Count -eq 2 -and $sync3.Done) "$(@($sync3.CveResult).Count) $($sync3.Status)"
    $ps.Dispose(); $rs.Close()
    # Stop the search: a stopped run ends as Cancelled, quickly.
    $sync2 = & { . (Join-Path $root 'PatchingCore.ps1'); New-PatchSync }; $sync2.Cancel = $true
    $rs = [runspacefactory]::CreateRunspace(); $rs.ApartmentState = 'STA'; $rs.Open(); $ps = [powershell]::Create(); $ps.Runspace = $rs
    [void]$ps.AddScript({ param($CorePath, $Sync, $Cves) . $CorePath; . (Join-Path (Split-Path $CorePath) 'SccmExtras.ps1'); Start-CveLookupRun -Sync $Sync -Cves $Cves -TargetFolder '' -LogFolder '' -Catalog $true })
    [void]$ps.AddArgument((Join-Path $root 'PatchingCore.ps1')); [void]$ps.AddArgument($sync2); [void]$ps.AddArgument(@('CVE-2024-38063', 'CVE-2023-4863'))
    $h = $ps.BeginInvoke(); $t0 = Get-Date
    while (-not $h.IsCompleted -and ((Get-Date) - $t0).TotalSeconds -lt 120) { Start-Sleep -Milliseconds 300 }
    Check 'cve live: Stop the search ends the run as Cancelled' ($sync2.Done -and $sync2.Status -eq 'Cancelled') "$($sync2.Status)"
    $ps.Dispose(); $rs.Close()
} catch { Check 'cve live: background lookup' $false $_.Exception.Message }
foreach ($p in 'modern-dashboard.png', 'modern-winupd.png', 'modern-apps.png', 'modern-publish.png', 'modern-vuln.png', 'modern-settings.png', 'modern-dashboard-dark.png') {
    $f = Join-Path $out $p
    Check "screenshot $p" ((Test-Path $f) -and (Get-Item $f).Length -gt 10KB)
}
# The new pages as pictures in the log (to look at without downloading the artifact).
foreach ($p in 'modern-dashboard.png', 'modern-winupd.png', 'modern-apps.png', 'modern-apps-list.png', 'modern-cve.png', 'modern-publish.png', 'modern-publish-settings.png', 'modern-publish-preflight.png', 'modern-wintosccm-start.png', 'modern-wintosccm-apps.png', 'modern-wintosccm-running.png', 'modern-wintosccm.png', 'modern-wintosccm-dark.png', 'modern-scan.png', 'modern-status.png', 'modern-pilot.png', 'modern-members.png', 'modern-vuln.png', 'modern-scripts.png', 'modern-schedule.png', 'modern-health.png', 'modern-health-live.png', 'modern-health-ports.png', 'modern-settings.png', 'modern-dashboard-dark.png') {
    $f = Join-Path $out $p; if (-not (Test-Path $f)) { continue }
    try {
        $b = New-Object Drawing.Bitmap($f); $ms = New-Object IO.MemoryStream
        $jp = [Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object MimeType -eq 'image/jpeg'
        $ep = New-Object Drawing.Imaging.EncoderParameters(1); $ep.Param[0] = New-Object Drawing.Imaging.EncoderParameter([Drawing.Imaging.Encoder]::Quality, [long]90)
        $b.Save($ms, $jp, $ep); $b.Dispose()
        $s64 = [Convert]::ToBase64String($ms.ToArray()); Write-Host "IMG-BEGIN $($p -replace '\.png$', '.jpg')"
        for ($i = 0; $i -lt $s64.Length; $i += 4000) { Write-Host ("IMG " + $s64.Substring($i, [Math]::Min(4000, $s64.Length - $i))) }
        Write-Host 'IMG-END'
    } catch { }
}
} catch {
    $fail++; Say "FAIL  unexpected error: $($_.Exception.Message) at $($_.InvocationInfo.PositionMessage)"
}
Say ''
Say "$(@($log | Where-Object { $_ -like 'PASS*' }).Count) passed, $fail failed"
$log | Set-Content -LiteralPath (Join-Path $out 'modern-results.txt') -Encoding UTF8
exit $(if ($fail) { 1 } else { 0 })
