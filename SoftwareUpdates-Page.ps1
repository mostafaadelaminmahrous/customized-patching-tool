# SoftwareUpdates-Page.ps1 - "Updates to SCCM" page of the modern window (dot-sourced by ModernUI.ps1).
# Windows updates and applications go into SCCM's Software Updates; the work itself is in SoftwareUpdatesCore.ps1 and
# runs in the SCCM screen's background job (Start-SccmJob), so the server, account and share set there are used.

$script:SwWinRows = @(); $script:SwAppRows = @(); $script:SwState = $null; $script:SwJob = $null; $script:SwReady = $false; $script:SwKind = ''
$script:SwNodes = @{ Prepare = 1; Check = 1; Wsus = 2; Sync = 3; Group = 4; Deployed = 5 }
$script:SwDeadlines = [ordered]@{ 'As soon as possible' = 0; 'After 1 day' = 24; 'After 3 days' = 72; 'After 7 days' = 168; 'After 14 days' = 336 }
foreach ($x in $script:SwDeadlines.Keys) { [void]$El.SwDeadline.Items.Add($x) }
foreach ($x in 'Required', 'Available') { [void]$El.SwPurpose.Items.Add($x) }
foreach ($x in 'Security Updates', 'Critical Updates', 'Updates') { [void]$El.SwClass.Items.Add($x) }
$El.SwDeadline.SelectedIndex = 3; $El.SwPurpose.SelectedIndex = 0; $El.SwClass.SelectedIndex = 0

# ---------------------------------------------------------------- motion
$script:SwMotion = [bool][Windows.SystemParameters]::ClientAreaAnimation -and -not $Probe
function New-SwAnimation([double]$From, [double]$To, [int]$Ms, [switch]$Loop) {
    $a = New-Object Windows.Media.Animation.DoubleAnimation($From, $To, (New-Object Windows.Duration([TimeSpan]::FromMilliseconds($Ms))))
    $a.EasingFunction = New-Object Windows.Media.Animation.CubicEase -Property @{ EasingMode = 'EaseOut' }
    if ($Loop) { $a.RepeatBehavior = [Windows.Media.Animation.RepeatBehavior]::Forever }
    $a
}
# Steps before $Active are done (green), $Active is running (it pulses), the rest wait. -1 = nothing yet, 6 = all done.
function Set-SwPipeline([int]$Active, [string]$Problem = '') {
    $script:SwActive = $Active
    for ($i = 1; $i -le 5; $i++) {
        $node = $El["SwNode$i"]; $icon = $El["SwIcon$i"]; $pulse = $El["SwPulse$i"]
        $scale = [Windows.Media.ScaleTransform]::ScaleXProperty, [Windows.Media.ScaleTransform]::ScaleYProperty
        foreach ($s in $scale) { $pulse.RenderTransform.BeginAnimation($s, $null) }
        $pulse.BeginAnimation([Windows.UIElement]::OpacityProperty, $null); $pulse.Opacity = 0
        if ($i -lt $Active) { $node.Background = ConvertTo-Brush '#2E7D32'; $node.BorderBrush = $node.Background; $icon.Foreground = [Windows.Media.Brushes]::White }
        elseif ($i -eq $Active -and $Problem) { $node.Background = ConvertTo-Brush '#C62828'; $node.BorderBrush = $node.Background; $icon.Foreground = [Windows.Media.Brushes]::White }
        elseif ($i -eq $Active) {
            $node.SetResourceReference([Windows.Controls.Border]::BackgroundProperty, 'Accent'); $node.SetResourceReference([Windows.Controls.Border]::BorderBrushProperty, 'Accent'); $icon.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty, 'AccentText')
            if ($script:SwMotion) { foreach ($s in $scale) { $pulse.RenderTransform.BeginAnimation($s, (New-SwAnimation 1 1.7 1300 -Loop)) }; $pulse.BeginAnimation([Windows.UIElement]::OpacityProperty, (New-SwAnimation 0.45 0 1300 -Loop)) }
        } else { $node.SetResourceReference([Windows.Controls.Border]::BackgroundProperty, 'Surface'); $node.SetResourceReference([Windows.Controls.Border]::BorderBrushProperty, 'Line'); $icon.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty, 'SubText') }
        if ($i -lt 5) {
            $line = $El["SwLine$i"].RenderTransform; $to = if ($i -lt $Active) { 1.0 } else { 0.0 }
            $from = $line.ScaleX; $line.BeginAnimation([Windows.Media.ScaleTransform]::ScaleXProperty, $null); $line.ScaleX = $to
            if ($script:SwMotion -and $from -ne $to) { $line.BeginAnimation([Windows.Media.ScaleTransform]::ScaleXProperty, (New-SwAnimation $from $to 600)) }
        }
    }
}
function Start-SwEntrance {
    if (-not $script:SwMotion) { return }
    $t = New-Object Windows.Media.TranslateTransform; $El.PageSwUpd.RenderTransform = $t
    $t.BeginAnimation([Windows.Media.TranslateTransform]::YProperty, (New-SwAnimation 14 0 320))
    $El.PageSwUpd.BeginAnimation([Windows.UIElement]::OpacityProperty, (New-SwAnimation 0 1 320))
}

# ---------------------------------------------------------------- lists
function Get-SwMonth { try { ([datetime](Get-WinSelection).Month).ToString('yyyy-MM') } catch { (Get-Date).ToString('yyyy-MM') } }
function Expand-SwName([string]$Pattern) { $m = Get-SwMonth; $Pattern -replace '\{month\}', $m -replace '\{year\}', $m.Substring(0, 4) }
function Set-SwRowState($Row) {
    $st = $script:SwState
    if (-not $Row.Ok) { Set-Pill $Row 'Not possible' 'none'; return }
    if (-not $st) { Set-Pill $Row 'Not checked' 'none'; return }
    $id = if ($Row.Id) { $Row.Id } else { [string]@($st.Products | Where-Object Key -eq $Row.Product | ForEach-Object Id)[0] }
    $u = if ($id) { @($st.InSccm | Where-Object { $_.Id -eq $id })[0] }
    if ($u -and $u.Deployed) { Set-Pill $Row 'Deployed' 'good' } elseif ($u) { Set-Pill $Row 'In SCCM' 'good' } else { Set-Pill $Row 'Will be added' 'info' }
}
function Update-SwRows {
    $keep = @{}; foreach ($r in @($script:SwWinRows) + @($script:SwAppRows)) { if ($r) { $keep[$r.RowKey] = [bool]$r.Pick } }
    $script:SwWinRows = @(foreach ($i in @($script:WinItems | Where-Object { $_ })) {
        $cat = -not $i.Kind -or $i.Kind -eq 'catalog'; $ok = $true; $why = ''
        if ($cat -and -not $i.KB) { $ok = $false; $why = 'It has no KB number, so SCCM cannot list it as an update.' }
        elseif (-not $cat -and $i.Group -notin '.NET', 'SQL drivers') { $ok = $false; $why = if ($i.Group -eq 'Defender') { 'Defender definitions come through SCCM''s own automatic deployment rule.' } else { 'A full installer: publish it as an application.' } }
        elseif (-not $cat -and -not ($i.Downloaded -or $i.Result -eq 'Downloaded')) { $ok = $false; $why = 'Download it on the Windows updates page first.' }
        $k = "w:$($i.CatalogId)$($i.KB)$($i.Name)"
        $o = [pscustomobject]@{ RowKey = $k; Pick = $(if (-not $ok) { $false } elseif ($keep.ContainsKey($k)) { $keep[$k] } else { $true }); Ok = $ok; Title = $i.Title; Key = $(if ($i.KB) { $i.KB } else { $i.Version }); Id = ([string]$i.CatalogId).ToLowerInvariant(); Product = ''; Item = $i; Tip = $(if ($why) { $why } else { $i.Title }) }
        Set-SwRowState $o; $o })
    $ids = @(@($script:StdRows) + @($script:Added) | Where-Object { $_ } | ForEach-Object Id)
    $info = @()
    if ($script:SccmModule) {
        $info = @(& $script:SccmModule { param($list, $dl) foreach ($p in $list) {
            if (-not (Get-LocalPackage $dl $p)) { continue }
            try { $k = Get-UpdatePackage $dl $p; [pscustomobject]@{ Product = $p; Name = $k.Name; Version = $k.Version; Ok = $true; Why = '' } }
            catch { [pscustomobject]@{ Product = $p; Name = (Get-CatalogDisplayName $p); Version = (Get-LocalPackage $dl $p).Version; Ok = $false; Why = $_.Exception.Message } } } } $ids $El.SetTarget.Text.Trim())
    }
    $script:SwAppRows = @(foreach ($a in $info) {
        $k = "a:$($a.Product)"
        $o = [pscustomobject]@{ RowKey = $k; Pick = $(if ($keep.ContainsKey($k)) { $keep[$k] -and $a.Ok } else { $false }); Ok = $a.Ok; Title = $a.Name; Key = $a.Version; Id = ''; Product = $a.Product; Item = $null; Tip = $(if ($a.Why) { $a.Why } else { "Offered to devices that have an older version of $($a.Name)" }) }
        Set-SwRowState $o; $o })
    $El.SwTabWin.Content = "Windows updates ($($script:SwWinRows.Count))"; $El.SwTabApps.Content = "Applications ($($script:SwAppRows.Count))"
    Show-SwTab
}
function Get-SwTabKind { if ($El.SwTabApps.IsChecked) { 'Apps' } elseif ($El.SwTabResult.IsChecked) { 'Result' } else { 'Win' } }
function Show-SwTab {
    $kind = Get-SwTabKind
    $rows = @(if ($kind -eq 'Apps') { $script:SwAppRows } elseif ($kind -eq 'Win') { $script:SwWinRows })
    $El.SwGrid.ItemsSource = @($rows)
    $El.SwGrid.Visibility = if ($kind -eq 'Result') { 'Collapsed' } else { 'Visible' }
    $El.SwResult.Visibility = if ($kind -eq 'Result') { 'Visible' } else { 'Collapsed' }
    $El.SwEmpty.Visibility = if ($kind -ne 'Result' -and -not $rows) { 'Visible' } else { 'Collapsed' }
    $El.SwEmptyText.Text = if ($kind -eq 'Apps') { 'No application is downloaded yet. Download the new versions first, then publish them from here.' } else { 'No Windows update is listed yet. Pick the month on the Windows updates page and click Check for updates.' }
    $El.SwEmptyGo.Content = if ($kind -eq 'Apps') { 'Open Third-party apps' } else { 'Open Windows updates' }
    if ($kind -ne 'Result' -and $script:SwKind -ne $kind) {
        Save-SwNames; $script:SwKind = $kind; $apps = $kind -eq 'Apps'
        $El.SwSug.Text = Expand-SwName $(if ($apps) { Get-PrefValue 'SwAppSug' 'Third-party updates {month}' } else { $script:SwWinSug })
        $El.SwPkg.Text = Expand-SwName $(if ($apps) { Get-PrefValue 'SwAppPkg' 'Third-party updates {year}' } else { $script:SwWinPkg })
        $El.SwClassBox.Visibility = if ($apps) { 'Visible' } else { 'Collapsed' }
        $El.SwInternet.Visibility = if ($apps) { 'Collapsed' } else { 'Visible' }; $El.SwSched.Visibility = $El.SwInternet.Visibility
    }
    Update-SwButtons
}
function Update-SwButtons {
    $busy = [bool]$script:SwJob; $kind = Get-SwTabKind
    $n = @(if ($kind -eq 'Apps') { $script:SwAppRows } elseif ($kind -eq 'Win') { $script:SwWinRows }) | Where-Object { $_.Pick -and $_.Ok }
    $El.SwPublish.Content = if (@($n).Count) { "Publish $(@($n).Count) to Software Updates" } else { 'Publish to Software Updates' }
    $El.SwPublish.IsEnabled = -not $busy -and [bool]@($n).Count; $El.SwCheck.IsEnabled = -not $busy; $El.SwSetup.IsEnabled = -not $busy
    $El.SwCancel.Visibility = if ($busy) { 'Visible' } else { 'Collapsed' }
}
# {month} and {year} keep the names right next month.
function Compress-SwName([string]$Text) { $m = Get-SwMonth; $Text.Trim().Replace($m, '{month}').Replace($m.Substring(0, 4), '{year}') }
function Save-SwNames {
    if (-not $script:SwKind -or -not $El.SwSug.Text.Trim() -or -not $El.SwPkg.Text.Trim()) { return }
    $s = Compress-SwName $El.SwSug.Text; $p = Compress-SwName $El.SwPkg.Text
    if ($script:SwKind -eq 'Apps') { Set-PrefValue 'SwAppSug' $s; Set-PrefValue 'SwAppPkg' $p } else { $script:SwWinSug = $s; $script:SwWinPkg = $p }
}
$script:SwWinSug = 'Security updates {month}'; $script:SwWinPkg = 'Security updates {year}'
function Show-SwUpdPage {
    if (Initialize-Sccm) {
        if (-not $script:SwReady) {
            $w = & $script:SccmModule { $script:Extra.WinUpd }
            if ($w) {
                if ($w.SugPattern) { $script:SwWinSug = [string]$w.SugPattern }; if ($w.PackagePattern) { $script:SwWinPkg = [string]$w.PackagePattern }
                $El.SwInternet.IsChecked = [bool]$w.FromInternet; $El.SwCol.Text = [string]$w.Collection; $El.SwSched.IsChecked = [bool]$w.Scheduled
                if ($w.Purpose -eq 'Available') { $El.SwPurpose.SelectedIndex = 1 }
                if ($null -ne $w.DeadlineHours) { $i = @($script:SwDeadlines.Values).IndexOf([int]$w.DeadlineHours); if ($i -ge 0) { $El.SwDeadline.SelectedIndex = $i } }
            }
            $El.SwNoReboot.IsChecked = if ($w -and $w.PSObject.Properties['SuppressRestart']) { [bool]$w.SuppressRestart } else { $true }
            $El.SwAllowCat.IsChecked = if ($w -and $w.PSObject.Properties['AllowCategories']) { [bool]$w.AllowCategories } else { $true }
            $c = [string](Get-PrefValue 'SwAppClass' 'Security Updates'); if ($El.SwClass.Items.Contains($c)) { $El.SwClass.SelectedItem = $c }
            $script:SwReady = $true
        }
        $lists = & $script:SccmModule { $script:Lists }
        if ($lists -and -not $El.SwCol.Items.Count) { $t = $El.SwCol.Text; foreach ($x in @($lists.Collections | Where-Object { $_ })) { [void]$El.SwCol.Items.Add($x) }; $El.SwCol.Text = $t }
    }
    Update-SwRows
    if (-not $script:SwJob) { Set-SwPipeline -1 }
    Start-SwEntrance
}

# ---------------------------------------------------------------- the readiness line
function Set-SwChip([string]$Name, [string]$Text, [string]$Kind) {
    $El["Sw${Name}Text"].Text = $Text; $El["Sw${Name}Text"].ToolTip = $Text
    $El["Sw${Name}Dot"].Fill = ConvertTo-Brush $(switch ($Kind) { 'good' { '#2E7D32' } 'warn' { '#EF6C00' } 'bad' { '#C62828' } default { '#9AA0A6' } })
}
function Show-SwState($State) {
    $script:SwState = $State
    if (-not $State) { return }
    $s = $State.Site
    $bad = $s.State -eq 6703
    Set-SwChip 'Sup' $(if ($bad) { "$($s.Wsus): last synchronization failed" } else { "$($s.Wsus)$(if ($s.LastSuccess) { ", synchronized $(([datetime]$s.LastSuccess).ToString('yyyy-MM-dd HH:mm'))" })" }) $(if ($bad) { 'bad' } else { 'good' })
    $w = $State.Wsus
    if ($w) {
        Set-SwChip 'Wsus' $(if ($w.Admin) { "ready on $($w.Computer)" } else { "the account is not an administrator on $($w.Computer)" }) $(if ($w.Admin) { 'good' } else { 'warn' })
        $exp = if ($w.CertExpires) { [datetime]$w.CertExpires } else { $null }
        if (-not $w.Cert) { Set-SwChip 'Cert' 'not set up (needed for applications only)' 'warn' }
        elseif ($exp -lt (Get-Date)) { Set-SwChip 'Cert' "expired $($exp.ToString('yyyy-MM-dd'))" 'bad' }
        elseif (-not $w.CertTrusted) { Set-SwChip 'Cert' "not trusted on $($w.Computer)" 'warn' }
        else { Set-SwChip 'Cert' "valid until $($exp.ToString('yyyy-MM-dd'))" $(if ($exp -lt (Get-Date).AddDays(60)) { 'warn' } else { 'good' }) }
        $El.SwSetup.Visibility = if ($w.Cert) { 'Collapsed' } else { 'Visible' }
    } else { Set-SwChip 'Wsus' $State.WsusError 'bad'; Set-SwChip 'Cert' 'unknown' '' }
    foreach ($r in @($script:SwWinRows) + @($script:SwAppRows)) { if ($r) { Set-SwRowState $r } }
    $El.SwGrid.Items.Refresh()
}

# ---------------------------------------------------------------- runs
$script:SwTimer = New-Object Windows.Threading.DispatcherTimer -Property @{ Interval = [TimeSpan]::FromMilliseconds(400) }
function Start-SwJob([string]$Action, $Spec, [bool]$NeedShare) {
    Save-Settings
    $ok = $false
    try { $ok = [bool](& $script:SccmModule { param($a, $s, $n, $dl) if ($dl -and $txtDl.Text -ne $dl) { $txtDl.Text = $dl }; Start-SccmJob $a $s { } $null $n } $Action $Spec $NeedShare $El.SetTarget.Text.Trim()) }
    catch { Show-Toast 'That did not start' $_.Exception.Message 'bad' }
    if (-not $ok) { return }
    $script:SwJob = [pscustomobject]@{ Action = $Action; Sync = (& $script:SccmModule { $script:JobSync }) }
    $El.SwStatus.Visibility = 'Visible'; $El.SwStatus.Text = 'Starting...'
    Set-SwPipeline 1; Update-SwButtons; $script:SwTimer.Start()
}
$script:SwTick = {
    $j = $script:SwJob; if (-not $j) { $script:SwTimer.Stop(); return }
    $s = $j.Sync
    $n = $script:SwNodes[[string]$s.Stage]; if ($n -and $n -ne $script:SwActive) { Set-SwPipeline $n }
    $El.SwStatus.Text = if ($s.Total -gt 0) { "$($s.Status)  ($(Format-Size $s.Bytes) of $(Format-Size $s.Total))" } else { [string]$s.Status }
    if ($s.Done) { Complete-SwJob }
}
$script:SwTimer.Add_Tick({ try { & $script:SwTick } catch { $script:SwTimer.Stop(); $script:SwJob = $null; Update-SwButtons; Show-Toast 'The page could not show the result' $_.Exception.Message 'bad' } })
function Complete-SwJob {
    $j = $script:SwJob; $s = $j.Sync; $script:SwJob = $null; $script:SwTimer.Stop()
    if ($s.Failure) { Set-SwPipeline ([Math]::Max(1, $script:SwActive)) 'x'; $El.SwStatus.Text = "$($s.Failure.Reason) $($s.Failure.Fix)"; Update-SwButtons; return }
    $bad = @($s.Summary | Where-Object Result -eq 'FAILED')
    switch ($j.Action) {
        'SwUpdCheck' {
            if ($bad) { Set-SwPipeline 1 'x'; $El.SwStatus.Text = "$($bad[0].Reason) $($bad[0].Fix)" }
            else { Set-SwPipeline -1; $El.SwStatus.Visibility = 'Collapsed'; Show-SwState $s.Result }
        }
        'SwUpdSetup' {
            if ($bad) { Set-SwPipeline 1 'x'; $El.SwStatus.Text = "$($bad[0].Reason) $($bad[0].Fix)" }
            else { Set-SwPipeline -1; $El.SwStatus.Text = 'Third-party updates are turned on. SCCM makes the signing certificate during the synchronization that just started; click Check in SCCM in a few minutes.'; Show-Toast 'Third-party updates turned on' ((@($s.Summary) | ForEach-Object Detail) -join "`n") 'good' }
        }
        default { Show-SwResult $s }
    }
    Update-SwButtons
}
function Show-SwResult($Sync) {
    $rows = @(foreach ($r in @($Sync.Summary | Where-Object { $_ })) {
        $o = [pscustomobject]@{ Title = $r.Product; Detail = $(if ($r.Detail) { $r.Detail } else { $r.Reason }) }
        Set-Pill $o $(if ($r.Result -eq 'FAILED') { 'Failed' } else { [string]$r.Result }) $(switch -Regex ($r.Result) { 'FAILED' { 'bad' } 'Skipped|Cancelled|Check' { 'warn' } 'Already|Found' { 'info' } default { 'good' } }); $o })
    $El.SwResult.ItemsSource = @($rows)
    $El.SwTabResult.Visibility = 'Visible'; $El.SwTabResult.IsChecked = $true
    $bad = @($Sync.Summary | Where-Object Result -eq 'FAILED'); $group = @($Sync.Summary | Where-Object { $_.Result -like 'Update group*' }).Count
    $dep = @($Sync.Summary | Where-Object { $_.Result -in 'Deployed', 'Already deployed' }).Count
    if (-not $group) { Set-SwPipeline ([Math]::Max(1, $script:SwActive)) 'x' } elseif ($bad -and @($bad | Where-Object Product -eq 'WinUpd')) { Set-SwPipeline 4 'x' } elseif ($dep) { Set-SwPipeline 6 } else { Set-SwPipeline 5; $El.SwPulse5.BeginAnimation([Windows.UIElement]::OpacityProperty, $null); $El.SwPulse5.Opacity = 0; $El.SwNode5.SetResourceReference([Windows.Controls.Border]::BackgroundProperty, 'Surface'); $El.SwNode5.SetResourceReference([Windows.Controls.Border]::BorderBrushProperty, 'Line'); $El.SwIcon5.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty, 'SubText') }
    $El.SwStatus.Text = if (-not $group) { 'Nothing was put into an update group. The reasons are listed below.' } elseif ($bad) { "$($bad.Count) item(s) failed; the rest is in SCCM. The reasons are listed below." } elseif ($dep) { 'Done: the updates are in SCCM''s Software Updates and deployed.' } else { 'Done: the updates are in SCCM''s Software Updates. Nothing is deployed, because no collection was picked.' }
    Show-Toast 'Updates to SCCM' $El.SwStatus.Text $(if ($bad) { 'warn' } else { 'good' })
    Add-Activity "Updates to SCCM: $($El.SwStatus.Text)" $(if ($bad) { 'bad' } else { 'good' })
}

# ---------------------------------------------------------------- buttons
Register-PickColumn $El.SwGrid { foreach ($r in @($El.SwGrid.ItemsSource)) { if (-not $r.Ok) { $r.Pick = $false } }; $El.SwGrid.Items.Refresh(); Update-SwButtons }
foreach ($t in 'SwTabWin', 'SwTabApps', 'SwTabResult') { $El[$t].Add_Checked({ if ($script:SwReady -or $script:CurrentNav -eq 'NavWinToSccm') { Show-SwTab } }) }
$El.SwEmptyGo.Add_Click({ Show-Page $(if ($El.SwTabApps.IsChecked) { 'NavApps' } else { 'NavWinUpd' }) })
$El.AppsSwUpd.Add_Click({ $El.SwTabApps.IsChecked = $true; Show-Page 'NavWinToSccm' })
$El.SwPurpose.Add_SelectionChanged({ $El.SwDeadline.IsEnabled = $El.SwPurpose.SelectedIndex -eq 0 })
$El.SwCancel.Add_Click({ if ($script:SwJob) { $script:SwJob.Sync.Cancel = $true; $El.SwStatus.Text = 'Cancelling...' } })
$El.SwCheck.Add_Click({
    if (-not (Initialize-Sccm)) { Show-Toast 'The SCCM screen is not available' $script:SccmError 'bad'; return }
    Update-SwRows
    Start-SwJob 'SwUpdCheck' ([pscustomobject]@{ Ids = @($script:SwWinRows | Where-Object { $_.Ok -and $_.Id } | ForEach-Object Id); Products = @($script:SwAppRows | Where-Object Ok | ForEach-Object Product) }) $false
})
$El.SwSetup.Add_Click({
    if (-not (Ask "This changes SCCM for the whole site, once:`n`n- Third-party software updates are turned on for the software update point, and SCCM makes and manages the signing certificate.`n- Third-party software updates are turned on in the default client settings, so all clients trust that certificate.`n- A synchronization starts.`n`nIt is needed only for applications; Windows updates work without it. Continue?" 'Set up third-party updates')) { return }
    Start-SwJob 'SwUpdSetup' ([pscustomobject]@{ HasCert = [bool]$script:SwState.Wsus.Cert }) $false
})
function Get-SwSpec {
    $kind = Get-SwTabKind; $apps = $kind -eq 'Apps'
    $sel = @(if ($apps) { $script:SwAppRows } else { $script:SwWinRows }) | Where-Object { $_.Pick -and $_.Ok }
    $now = Get-Date
    [pscustomobject]@{
        Items = @(if (-not $apps) { $sel | ForEach-Object Item }); Products = @(if ($apps) { $sel | ForEach-Object Product })
        Classification = [string]$El.SwClass.SelectedItem; Severity = 'Important'; Import = $true; AllowCategories = [bool]$El.SwAllowCat.IsChecked
        SugName = $El.SwSug.Text.Trim(); PackageName = $El.SwPkg.Text.Trim(); FromInternet = (-not $apps -and [bool]$El.SwInternet.IsChecked); Collection = $El.SwCol.Text.Trim(); Purpose = [string]$El.SwPurpose.SelectedItem
        Available = $now; Deadline = $now.AddHours([double]$script:SwDeadlines[[string]$El.SwDeadline.SelectedItem]); SuppressRestart = [bool]$El.SwNoReboot.IsChecked
        UserNotification = (& $script:SccmModule { @($script:SccmNotifyOptions.Keys)[[Math]::Max(0, $cmbNotify.SelectedIndex)] })
    }
}
function Save-SwPrefs {
    Save-SwNames; Set-PrefValue 'SwAppClass' ([string]$El.SwClass.SelectedItem); if (-not $Probe) { Save-Pref }
    & $script:SccmModule { param($w) $script:Extra.WinUpd = $w } ([pscustomobject]@{
        SugPattern = $script:SwWinSug; PackagePattern = $script:SwWinPkg; FromInternet = [bool]$El.SwInternet.IsChecked; Collection = $El.SwCol.Text.Trim(); Purpose = [string]$El.SwPurpose.SelectedItem
        SuppressRestart = [bool]$El.SwNoReboot.IsChecked; Scheduled = [bool]$El.SwSched.IsChecked; AllowCategories = [bool]$El.SwAllowCat.IsChecked; DeadlineHours = $script:SwDeadlines[[string]$El.SwDeadline.SelectedItem] })
}
$El.SwPublish.Add_Click({
    if (-not (Initialize-Sccm)) { Show-Toast 'The SCCM screen is not available' $script:SccmError 'bad'; return }
    $spec = Get-SwSpec; $msg = @()
    if (-not $spec.SugName) { $msg += 'Enter a name for the software update group.' }
    if (-not $spec.PackageName) { $msg += 'Enter a name for the deployment package.' }
    if ($spec.Collection -and $El.SwCol.Items.Count -and -not $El.SwCol.Items.Contains($spec.Collection)) { $msg += "'$($spec.Collection)' is not a collection in SCCM. Pick it from the list." }
    if (-not $spec.FromInternet) { $nd = @($spec.Items | Where-Object { -not ($_.Downloaded -or $_.Result -eq 'Downloaded') }); if ($nd) { $msg += "Not downloaded yet: $(($nd | ForEach-Object KB) -join ', '). Download them on the Windows updates page, or tick 'SCCM downloads the files from Microsoft'." } }
    if ($msg) { Show-Message ($msg -join "`n`n") 'Updates to SCCM' 'Warning'; return }
    $n = @($spec.Items).Count + @($spec.Products).Count
    $t = "$n update(s) go into SCCM's Software Updates.`n`nUpdate group: $($spec.SugName)`nDeployment package: $($spec.PackageName)`n"
    $t += if ($spec.Collection) { "Deployed to '$($spec.Collection)' as $($spec.Purpose)$(if ($spec.Purpose -eq 'Required') { ", deadline $($spec.Deadline.ToString('yyyy-MM-dd HH:mm'))" }), restarts $(if ($spec.SuppressRestart) { 'suppressed' } else { 'allowed' })." } else { 'Not deployed (no collection).' }
    $t += "`n`nUpdates SCCM does not list yet are added to WSUS, and SCCM is synchronized."
    if ($spec.AllowCategories) { $t += ' If SCCM does not synchronize their product or classification, it is ticked; SCCM then lists the other updates of that product too.' }
    if (-not (Ask "$t`n`nContinue?" 'Updates to SCCM')) { return }
    Save-SwPrefs
    Start-SwJob 'WinUpd' $spec $true
})
