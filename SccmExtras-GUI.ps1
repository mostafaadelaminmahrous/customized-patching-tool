# SccmExtras-GUI.ps1 - windows for the extra SCCM work on the "Publish to SCCM" tab.
# Dot-sourced by SccmPublisher-GUI.ps1 (same scope: it uses that screen's form, settings and log).
#
#   Collection members...           paste server names, add them to / remove them from a device collection
#   Deployment status...            installed / in progress / failed per deployment, and the failed devices
#   Pilot rollouts and clean-up...  pilot collection first, promotion, and retiring older versions
#   Windows updates to SCCM...      software update group + deployment package + deployment (also from tab 1)
#   Version scan...                 which devices run an older version of an app; make a collection of them and deploy
#   Vulnerabilities (Tenable)...    fix per vulnerability (no API), collections of the affected servers by IP, before/after (Tenable-GUI.ps1)
#
# The engine for all of these is in SccmExtras.ps1.

# Options saved in the server profile (and in sccm-settings.<PC>.json).
$script:ExtraFields = 'PilotEnabled', 'PilotCollection', 'PilotDays', 'PilotMaxFailPercent', 'RetireOld', 'KeepVersions', 'WinUpd'
$script:Extra = [ordered]@{ PilotEnabled = $false; PilotCollection = ''; PilotDays = 3; PilotMaxFailPercent = 5; RetireOld = $false; KeepVersions = 2; WinUpd = $null }
function Set-ExtraFrom($src) {
    foreach ($k in $script:ExtraFields) { if ($src -and $src.PSObject.Properties[$k] -and $src.$k -ne $null) { $script:Extra[$k] = $src.$k } }
    Update-ExtraLabel
}

# ---------------------------------------------------------------- buttons on the tab (a second row above the main buttons)
$grid.Height -= 36
$lblOptions.Top = $grid.Bottom + 4
$btnMembers = Add-Control $form Button @{ Text = 'Collection members...'; Location = "12,$($grid.Bottom + 26)"; Size = '145,30' }
$btnStatus = Add-Control $form Button @{ Text = 'Deployment status...'; Location = "161,$($grid.Bottom + 26)"; Size = '138,30' }
$btnRollouts = Add-Control $form Button @{ Text = 'Pilot rollouts and clean-up...'; Location = "303,$($grid.Bottom + 26)"; Size = '186,30' }
$btnWinUpd = Add-Control $form Button @{ Text = 'Windows updates...'; Location = "493,$($grid.Bottom + 26)"; Size = '130,30' }
$btnVerScan = Add-Control $form Button @{ Text = 'Version scan...'; Location = "627,$($grid.Bottom + 26)"; Size = '108,30' }
$btnVuln = Add-Control $form Button @{ Text = 'Vulnerabilities (Tenable)...'; Location = "739,$($grid.Bottom + 26)"; Size = '178,30' }
$lblExtra = Add-Control $form Label @{ Text = ''; Location = "921,$($grid.Bottom + 33)"; Size = '131,18'; ForeColor = 'Gray'; Anchor = $LR; AutoEllipsis = $true }
$script:ExtraButtons = @($btnMembers, $btnStatus, $btnRollouts, $btnWinUpd, $btnVerScan, $btnVuln)
$tipDl.SetToolTip($btnMembers, 'Paste a list of server names and add them to, or remove them from, a device collection.')
$tipDl.SetToolTip($btnStatus, 'How each deployment is doing: installed, in progress, failed; and which devices failed.')
$tipDl.SetToolTip($btnRollouts, 'Deploy to a pilot collection first and promote to the target collection later; retire older versions after publishing.')
$tipDl.SetToolTip($btnVerScan, 'Find the devices that run an older version of an application than the one you downloaded, then make a collection of them and deploy to it.')
$tipDl.SetToolTip($btnVuln, 'Import a Tenable report: find and test the fix for each vulnerability (no API needed), then remediate the affected servers by IP with one SCCM collection per vulnerability, and see the result before and after.')
$tipDl.SetToolTip($btnWinUpd, 'Windows updates to SCCM: put the Windows security updates from tab 1 into a software update group, a deployment package and a deployment.')
function Update-ExtraLabel {
    $p = if ($script:Extra.PilotEnabled -and $script:Extra.PilotCollection) { "Pilot: $($script:Extra.PilotCollection), $($script:Extra.PilotDays) day(s)" } else { 'Pilot: off' }
    $r = if ($script:Extra.RetireOld) { "Clean-up: keep newest $($script:Extra.KeepVersions)" } else { 'Clean-up: off' }
    $waiting = @(Read-Rollouts | Where-Object { $_.Status -in 'Waiting', 'Held' }).Count
    $lblExtra.Text = "$p  |  $r$(if ($waiting) { "  |  $waiting rollout(s) open" })"
    $tipDl.SetToolTip($lblExtra, $lblExtra.Text)
    $lblExtra.ForeColor = if ($script:Extra.PilotEnabled -or $script:Extra.RetireOld) { [Drawing.Color]::DarkGreen } else { [Drawing.Color]::Gray }
}
Set-ExtraFrom $cfg

# ---------------------------------------------------------------- background job for one SCCM action
# Same engine as Publish (Start-SccmRun in a background runspace); the log goes to this tab's log box.
$script:JobSync = $null
$script:JobTimer = New-Object Windows.Forms.Timer -Property @{ Interval = 300 }
function Start-SccmJob([string]$Action, $Spec, [scriptblock]$OnDone, $StatusLabel = $null, [bool]$NeedShare = $false) {
    if (($script:JobSync -and -not $script:JobSync.Done) -or ($script:sync -and -not $script:sync.Done)) {
        [Windows.Forms.MessageBox]::Show('Other SCCM work is still running. Wait until it has finished.', 'SCCM', 'OK', 'Information') | Out-Null; return $false
    }
    $grid.EndEdit() | Out-Null
    if (-not (Test-Inputs $NeedShare)) { return $false }
    Save-Cfg
    $script:JobSync = New-PatchSync
    $script:JobOnDone = $OnDone; $script:JobLabel = $StatusLabel
    $rs = [runspacefactory]::CreateRunspace(); $rs.ApartmentState = 'STA'; $rs.Open()
    $script:JobPs = [powershell]::Create(); $script:JobPs.Runspace = $rs
    [void]$script:JobPs.AddScript({
        param($CorePath, $SccmCorePath, $Sync, $Cfg, $Action, $Spec)
        . $CorePath; . $SccmCorePath
        Start-SccmRun -Sync $Sync -Cfg $Cfg -Action $Action -Products @() -Maps $Cfg.Products -Available (Get-Date) -Deploy $Spec
    }).AddArgument($CorePath).AddArgument($SccmCorePath).AddArgument($script:JobSync).AddArgument((Get-Cfg)).AddArgument($Action).AddArgument($Spec)
    $script:JobHandle = $script:JobPs.BeginInvoke()
    foreach ($b in $script:ExtraButtons + @($btnPublish, $btnPublishDeploy, $btnDeploy, $btnTest)) { $b.Enabled = $false }
    $btnLog.Enabled = $true
    $script:JobTimer.Start()
    $true
}
$script:JobTimer.Add_Tick({
    try {
        $s = $script:JobSync
        if (-not $s) { return }
        $line = $null
        while ($s.LogQueue.TryDequeue([ref]$line)) { Add-LogLine $line }
        $text = if ($s.Total -gt 0) { '{0}  ({1} of {2})' -f $s.Status, (Format-Size $s.Bytes), (Format-Size $s.Total) } else { $s.Status }
        $lblCurrent.Text = $text
        if ($script:JobLabel) { try { $script:JobLabel.Text = $text } catch { } }
        if (-not $s.Done) { return }
        $script:JobTimer.Stop()
        try { $script:JobPs.EndInvoke($script:JobHandle) | Out-Null } catch { }
        try { $script:JobPs.Runspace.Close(); $script:JobPs.Dispose() } catch { }
        foreach ($b in $script:ExtraButtons + @($btnPublish, $btnPublishDeploy, $btnDeploy, $btnTest)) { $b.Enabled = $true }
        $script:sync = $s   # "Open log" opens this job's log
        if ($s.Failure) {
            $f = $s.Failure
            [Windows.Forms.MessageBox]::Show("Could not connect to SCCM.`n`nWhy: $($f.Reason)`n`nWhat to do: $($f.Fix)`n`nTechnical details:`n$($f.Detail)", 'SCCM', 'OK', 'Warning') | Out-Null
        }
        if ($script:JobOnDone) { & $script:JobOnDone $s }
        Update-ExtraLabel
    } catch {
        $script:JobTimer.Stop()
        foreach ($b in $script:ExtraButtons + @($btnPublish, $btnPublishDeploy, $btnDeploy, $btnTest)) { $b.Enabled = $true }
        try { Add-LogLine ('{0:yyyy-MM-dd HH:mm:ss} [ERROR] Window update failed: {1}' -f (Get-Date), $_.Exception.Message) } catch { }
    }
})
function Assert-ListsLoaded([string]$Title) {
    if ($script:Lists) { return $true }
    [Windows.Forms.MessageBox]::Show('Click "Test connection and load SCCM lists" first, so the collections can be shown.', $Title, 'OK', 'Information') | Out-Null
    $false
}
function New-Dialog([string]$Title, [int]$W, [int]$H) {
    $f = New-Object Windows.Forms.Form -Property @{ Text = $Title; Size = New-Object Drawing.Size($W, $H); StartPosition = 'CenterParent'; Font = $form.Font
        FormBorderStyle = 'FixedDialog'; MaximizeBox = $false; MinimizeBox = $false; ShowInTaskbar = $false }
    if (Get-Command Register-UiScale -ErrorAction SilentlyContinue) { [void](Register-UiScale $f) }
    $f
}
function Export-ListViewCsv($Lv, [string]$Name) {
    $d = New-Object Windows.Forms.SaveFileDialog -Property @{ Filter = 'CSV file (*.csv)|*.csv'; FileName = $Name }
    if ($d.ShowDialog() -ne 'OK') { return }
    $cols = @($Lv.Columns | ForEach-Object { $_.Text })
    $rows = foreach ($it in $Lv.Items) {
        $o = [ordered]@{}
        for ($i = 0; $i -lt $cols.Count; $i++) { $o[$cols[$i]] = $it.SubItems[$i].Text }
        [pscustomobject]$o
    }
    @($rows) | Export-Csv -LiteralPath $d.FileName -NoTypeInformation -Encoding UTF8
    $lblCurrent.Text = "Saved $($Lv.Items.Count) row(s) to $($d.FileName)"
}

# ================================================================ 1. Collection members
function Show-CollectionMembersDialog([string]$Collection = '') {
    if (-not (Assert-ListsLoaded 'Collection members')) { return }
    $dlg = New-Dialog 'Collection members - add or remove devices' 900 690
    $M = @{}; $script:MemDlg = $M
    $add = { param($t, $p) $c = New-Object "Windows.Forms.$t" -Property $p; $dlg.Controls.Add($c); $c }
    & $add Label @{ Text = 'Pick a device collection, paste the server names (one per line, or separated by commas or spaces), then Check names to see what will happen, and Apply.'; Location = '12,10'; Size = '860,34'; ForeColor = 'Gray' } | Out-Null
    & $add Label @{ Text = 'Device collection:'; Location = '12,52'; AutoSize = $true } | Out-Null
    $M.Col = & $add ComboBox @{ Location = '130,48'; Width = 380; DropDownStyle = 'DropDown'; AutoCompleteMode = 'SuggestAppend'; AutoCompleteSource = 'ListItems'; MaxDropDownItems = 20 }
    $M.Col.Items.AddRange(@($script:Lists.Collections | Where-Object { $_ }))
    if ($Collection) { $M.Col.Text = $Collection } elseif ($script:LastMemberCollection) { $M.Col.Text = $script:LastMemberCollection }
    $M.Add = & $add RadioButton @{ Text = 'Add to the collection'; Location = '526,50'; AutoSize = $true; Checked = $true }
    $M.Remove = & $add RadioButton @{ Text = 'Remove from the collection'; Location = '682,50'; AutoSize = $true }

    & $add Label @{ Text = 'Server names:'; Location = '12,84'; AutoSize = $true; Font = New-Object Drawing.Font('Segoe UI', 9, [Drawing.FontStyle]::Bold) } | Out-Null
    $M.Text = & $add TextBox @{ Location = '12,104'; Size = '300,420'; Multiline = $true; ScrollBars = 'Vertical'; AcceptsReturn = $true; WordWrap = $false; Font = New-Object Drawing.Font('Consolas', 9.5); MaxLength = 2000000 }
    $M.Count = & $add Label @{ Text = '0 names'; Location = '12,530'; Size = '300,18'; ForeColor = 'Gray' }
    $M.Load = & $add Button @{ Text = 'Load from .txt...'; Location = '12,552'; Size = '120,28' }
    $M.Clear = & $add Button @{ Text = 'Clear'; Location = '138,552'; Size = '70,28' }
    & $add Label @{ Text = 'DOMAIN\name, name.domain.com and name$ become NAME. Duplicates and # lines are skipped.'; Location = '12,586'; Size = '300,34'; ForeColor = 'Gray' } | Out-Null

    & $add Label @{ Text = 'Result:'; Location = '326,84'; AutoSize = $true; Font = New-Object Drawing.Font('Segoe UI', 9, [Drawing.FontStyle]::Bold) } | Out-Null
    $M.Lv = & $add ListView @{ Location = '326,104'; Size = '546,420'; View = 'Details'; FullRowSelect = $true; GridLines = $true }
    foreach ($c in @(@('Server', 130), @('Result', 170), @('Resource ID', 80), @('Details', 160))) { [void]$M.Lv.Columns.Add($c[0], $c[1]) }
    $M.Lv.ShowItemToolTips = $true
    $M.Summary = & $add Label @{ Text = ''; Location = '326,530'; Size = '546,36' }
    $M.Refresh = & $add CheckBox @{ Text = 'Update the collection membership right away (refresh)'; Location = '326,568'; AutoSize = $true; Checked = $true }

    $M.Check = & $add Button @{ Text = 'Check names (no change)'; Location = '326,604'; Size = '170,32' }
    $M.Apply = & $add Button @{ Text = 'Apply'; Location = '502,604'; Size = '100,32' }
    $M.Export = & $add Button @{ Text = 'Export...'; Location = '608,604'; Size = '80,32'; Enabled = $false }
    $M.CopyNF = & $add Button @{ Text = 'Copy not found'; Location = '694,604'; Size = '100,32'; Enabled = $false }
    $M.Close = & $add Button @{ Text = 'Close'; Location = '800,604'; Size = '72,32'; DialogResult = 'Cancel' }
    $dlg.CancelButton = $M.Close
    $M.Status = & $add Label @{ Text = ''; Location = '12,642'; Size = '860,18'; ForeColor = 'Gray' }   # below the buttons, not over them

    $M.Text.Add_TextChanged({
        $l = ConvertTo-DeviceNameList $script:MemDlg.Text.Text
        $bad = @($l | Where-Object { -not $_.Valid }).Count
        $script:MemDlg.Count.Text = "$(@($l).Count) name(s)$(if ($bad) { ", $bad not valid" })"
        $script:MemDlg.Count.ForeColor = if ($bad) { [Drawing.Color]::DarkOrange } else { [Drawing.Color]::Gray }
    })
    $M.Load.Add_Click({
        $d = New-Object Windows.Forms.OpenFileDialog -Property @{ Filter = 'Text or CSV (*.txt;*.csv)|*.txt;*.csv|All files (*.*)|*.*' }
        if ($d.ShowDialog() -eq 'OK') { $script:MemDlg.Text.Text = (Get-Content -LiteralPath $d.FileName -Raw) }
    })
    $M.Clear.Add_Click({ $script:MemDlg.Text.Clear(); $script:MemDlg.Lv.Items.Clear(); $script:MemDlg.Summary.Text = '' })
    $M.Export.Add_Click({ Export-ListViewCsv $script:MemDlg.Lv ("collection-$(($script:MemDlg.Col.Text) -replace '[^\w\-]', '_')-$(Get-Date -Format 'yyyyMMdd-HHmm').csv") })
    $M.CopyNF.Add_Click({
        $nf = @($script:MemDlg.Lv.Items | Where-Object { $_.SubItems[1].Text -in 'Not found in SCCM', 'Invalid name' } | ForEach-Object { $_.Text })
        if ($nf) { [Windows.Forms.Clipboard]::SetDataObject(($nf -join "`r`n"), $true, 10, 100); $script:MemDlg.Status.Text = "$($nf.Count) name(s) copied to the clipboard" }
    })
    $run = {
        param([bool]$DryRun)
        $M = $script:MemDlg
        $col = $M.Col.Text.Trim()
        $list = @(ConvertTo-DeviceNameList $M.Text.Text)
        $valid = @($list | Where-Object Valid | ForEach-Object Name)
        $msg = @()
        if (-not $col) { $msg += 'Choose a device collection.' } elseif ($script:Lists.Collections -notcontains $col) { $msg += "'$col' is not a device collection in SCCM. Pick it from the dropdown." }
        if (-not $valid) { $msg += 'Paste at least one valid server name.' }
        if ($msg) { [Windows.Forms.MessageBox]::Show(($msg -join "`n"), 'Collection members', 'OK', 'Warning') | Out-Null; return }
        $action = if ($M.Add.Checked) { 'Add' } else { 'Remove' }
        if (-not $DryRun) {
            $verb = if ($action -eq 'Add') { "Add $($valid.Count) device(s) to" } else { "Remove $($valid.Count) device(s) from" }
            if ([Windows.Forms.MessageBox]::Show("$verb the collection '$col'?`n`n(Names not found in SCCM are skipped. Only direct members can be removed.)", 'Collection members', 'YesNo', 'Question') -ne 'Yes') { return }
        }
        $script:LastMemberCollection = $col
        $script:MemInvalid = @($list | Where-Object { -not $_.Valid })
        $M.Lv.Items.Clear(); $M.Summary.Text = 'Working...'
        $M.Check.Enabled = $false; $M.Apply.Enabled = $false
        $spec = [pscustomobject]@{ Collection = $col; Names = $valid; Action = $action; DryRun = $DryRun; Refresh = $M.Refresh.Checked }
        $ok = Start-SccmJob 'Members' $spec {
            param($s)
            $M = $script:MemDlg
            try { if ($M.Lv.IsDisposed) { return } } catch { return }
            $M.Check.Enabled = $true; $M.Apply.Enabled = $true
            $r = $s.Result
            $M.Lv.BeginUpdate()
            foreach ($x in @($r.Results) + @($script:MemInvalid | ForEach-Object { [pscustomobject]@{ Name = $_.Input; Status = 'Invalid name'; ResourceId = ''; Detail = 'Not a valid computer name' } })) {
                if (-not $x) { continue }
                $it = New-Object Windows.Forms.ListViewItem([string]$x.Name)
                [void]$it.SubItems.Add([string]$x.Status); [void]$it.SubItems.Add([string]$x.ResourceId); [void]$it.SubItems.Add([string]$x.Detail)
                $it.ToolTipText = [string]$x.Detail
                $it.ForeColor = switch -Regex ($x.Status) { '^(Added|Removed)$' { [Drawing.Color]::Green } '^Will be' { [Drawing.Color]::DarkBlue } '^(Already|Not a member)' { [Drawing.Color]::Teal } 'FAILED|Not found|Invalid' { [Drawing.Color]::Red } default { [Drawing.Color]::DarkOrange } }
                [void]$M.Lv.Items.Add($it)
            }
            $M.Lv.EndUpdate()
            if ($r) {
                $g = @($M.Lv.Items | Group-Object { $_.SubItems[1].Text } | Sort-Object Count -Descending | ForEach-Object { "$($_.Count) $($_.Name.ToLower())" })
                $M.Summary.Text = "'$($r.Collection)' ($($r.CollectionId)): $($g -join ', ')$(if ($r.Refreshed) { '. Membership update started.' })"
                $M.Summary.ForeColor = if (@($r.Results | Where-Object Status -eq 'FAILED').Count) { [Drawing.Color]::Red } else { [Drawing.Color]::DarkGreen }
            } else { $M.Summary.Text = $s.Status; $M.Summary.ForeColor = [Drawing.Color]::Red }
            $M.Export.Enabled = $M.Lv.Items.Count -gt 0
            $M.CopyNF.Enabled = @($M.Lv.Items | Where-Object { $_.SubItems[1].Text -in 'Not found in SCCM', 'Invalid name' }).Count -gt 0
        } $M.Status
        if (-not $ok) { $M.Check.Enabled = $true; $M.Apply.Enabled = $true; $M.Summary.Text = '' }
    }
    $script:MemRun = $run
    $M.Check.Add_Click({ & $script:MemRun $true })
    $M.Apply.Add_Click({ & $script:MemRun $false })
    Set-Branding $dlg 'Collection members' -FooterOnly
    if ($script:DialogProbe) { & $script:DialogProbe $dlg 'members'; return }
    [void]$dlg.ShowDialog((Get-OwnerForm))
}

# ================================================================ 2. Deployment status (compliance)
function Show-DeploymentStatusDialog([string]$Filter = '') {
    if ($Filter) { $script:LastStatusFilter = $Filter }
    $dlg = New-Dialog 'Deployment status' 1060 700
    $D = @{}; $script:StatDlg = $D
    $add = { param($t, $p) $c = New-Object "Windows.Forms.$t" -Property $p; $dlg.Controls.Add($c); $c }
    & $add Label @{ Text = 'Filter (application, update group or collection):'; Location = '12,16'; AutoSize = $true } | Out-Null
    $D.Filter = & $add TextBox @{ Location = '290,12'; Width = 260; Text = [string]$script:LastStatusFilter }
    $D.Kind = & $add ComboBox @{ Location = '560,12'; Width = 150; DropDownStyle = 'DropDownList' }
    $D.Kind.Items.AddRange(@('All deployments', 'Applications', 'Windows updates')); $D.Kind.SelectedIndex = 0
    $D.Load = & $add Button @{ Text = 'Load'; Location = '720,10'; Size = '80,27' }
    $D.OnlyErr = & $add CheckBox @{ Text = 'Only with errors'; Location = '810,14'; AutoSize = $true }
    $D.Lv = & $add ListView @{ Location = '12,46'; Size = '1020,360'; View = 'Details'; FullRowSelect = $true; GridLines = $true; MultiSelect = $false }
    foreach ($c in @(@('Application / update group', 230), @('Collection', 160), @('Type', 72), @('Purpose', 64), @('Targeted', 58), @('Installed', 58), @('In progress', 68), @('Errors', 46), @('Unknown', 56), @('Compliance', 72), @('Summarized', 110))) { [void]$D.Lv.Columns.Add($c[0], $c[1]) }
    foreach ($i in 4..9) { $D.Lv.Columns[$i].TextAlign = 'Right' }
    $D.Totals = & $add Label @{ Text = 'Click Load to read the deployments from SCCM.'; Location = '12,412'; Size = '1020,18' }
    & $add Label @{ Text = 'Counts come from SCCM''s deployment summary, which SCCM refreshes on its own schedule (see Summarized).'; Location = '12,432'; Size = '1020,18'; ForeColor = 'Gray' } | Out-Null
    & $add Label @{ Text = 'Failed devices of the selected deployment:'; Location = '12,460'; AutoSize = $true; Font = New-Object Drawing.Font('Segoe UI', 9, [Drawing.FontStyle]::Bold) } | Out-Null
    $D.Failed = & $add ListView @{ Location = '12,480'; Size = '520,140'; View = 'Details'; FullRowSelect = $true; GridLines = $true }
    foreach ($c in @(@('Device', 260), @('Error code', 140))) { [void]$D.Failed.Columns.Add($c[0], $c[1]) }
    $D.ShowFailed = & $add Button @{ Text = 'Show failed devices'; Location = '544,480'; Size = '150,30' }
    $D.CopyFailed = & $add Button @{ Text = 'Copy device names'; Location = '544,516'; Size = '150,30' }
    & $add Label @{ Text = 'Tip: paste the copied names into Collection members to move them to a remediation collection.'; Location = '544,552'; Size = '260,48'; ForeColor = 'Gray' } | Out-Null
    $D.Export = & $add Button @{ Text = 'Export CSV...'; Location = '840,580'; Size = '100,30'; Enabled = $false }
    $D.Close = & $add Button @{ Text = 'Close'; Location = '946,580'; Size = '86,30'; DialogResult = 'Cancel' }
    $dlg.CancelButton = $D.Close
    $D.Status = & $add Label @{ Text = ''; Location = '12,626'; Size = '1020,18'; ForeColor = 'Gray' }

    $script:StatShow = {
        $D = $script:StatDlg
        $rows = @($script:StatRows | Where-Object { -not $D.OnlyErr.Checked -or $_.Errors -gt 0 })
        $D.Lv.BeginUpdate(); $D.Lv.Items.Clear()
        foreach ($r in $rows) {
            $it = New-Object Windows.Forms.ListViewItem([string]$r.Software)
            foreach ($v in @($r.Collection, $r.Type, $r.Purpose, $r.Targeted, $r.Success, $r.InProgress, $r.Errors, $r.Unknown, ('{0:N1} %' -f $r.Compliance), $(if ($r.Summarized) { ([datetime]$r.Summarized).ToString('yyyy-MM-dd HH:mm') } else { '' }))) { [void]$it.SubItems.Add([string]$v) }
            $it.Tag = $r
            $it.ForeColor = if ($r.Errors -gt 0) { [Drawing.Color]::Red } elseif ($r.Targeted -and $r.Compliance -ge 100) { [Drawing.Color]::Green } else { [Drawing.Color]::Black }
            [void]$D.Lv.Items.Add($it)
        }
        $D.Lv.EndUpdate()
        $t = ($rows | Measure-Object Targeted -Sum).Sum; $ok = ($rows | Measure-Object Success -Sum).Sum; $er = ($rows | Measure-Object Errors -Sum).Sum
        $D.Totals.Text = "$($rows.Count) deployment(s), $t device(s) targeted, $ok installed ($(if ($t) { '{0:N1}' -f (100 * $ok / $t) } else { 0 }) %), $er error(s)"
        $D.Totals.ForeColor = if ($er) { [Drawing.Color]::Red } else { [Drawing.Color]::DarkGreen }
        $D.Export.Enabled = $rows.Count -gt 0
    }
    $D.OnlyErr.Add_CheckedChanged({ & $script:StatShow })
    $D.Load.Add_Click({
        $D = $script:StatDlg
        $script:LastStatusFilter = $D.Filter.Text.Trim()
        $kind = @('All', 'Apps', 'Updates')[$D.Kind.SelectedIndex]
        $D.Load.Enabled = $false
        $ok = Start-SccmJob 'Status' ([pscustomobject]@{ Filter = $D.Filter.Text.Trim(); Kind = $kind }) {
            param($s)
            $D = $script:StatDlg
            try { if ($D.Lv.IsDisposed) { return } } catch { return }
            $D.Load.Enabled = $true
            $script:StatRows = @($s.Result)
            & $script:StatShow
        } $D.Status
        if (-not $ok) { $D.Load.Enabled = $true }
    })
    $D.ShowFailed.Add_Click({
        $D = $script:StatDlg
        $r = if ($D.Lv.SelectedItems.Count) { $D.Lv.SelectedItems[0].Tag }
        if (-not $r) { [Windows.Forms.MessageBox]::Show('Select a deployment in the list first.', 'Deployment status') | Out-Null; return }
        if (-not $r.Errors) { $D.Failed.Items.Clear(); $D.Status.Text = 'This deployment has no failed devices.'; return }
        $ok = Start-SccmJob 'FailedDevices' ([pscustomobject]@{ AssignmentId = $r.AssignmentId; FeatureType = $r.FeatureType; Software = $r.Software; Collection = $r.Collection }) {
            param($s)
            $D = $script:StatDlg
            try { if ($D.Failed.IsDisposed) { return } } catch { return }
            $D.Failed.BeginUpdate(); $D.Failed.Items.Clear()
            foreach ($x in @($s.Result)) { $it = New-Object Windows.Forms.ListViewItem([string]$x.Name); [void]$it.SubItems.Add([string]$x.Error); [void]$D.Failed.Items.Add($it) }
            $D.Failed.EndUpdate()
            $D.Status.Text = "$($D.Failed.Items.Count) failed device(s)"
        } $D.Status
    })
    $D.CopyFailed.Add_Click({
        $n = @($script:StatDlg.Failed.Items | ForEach-Object { $_.Text } | Where-Object { $_ })
        if ($n) { [Windows.Forms.Clipboard]::SetDataObject(($n -join "`r`n"), $true, 10, 100); $script:StatDlg.Status.Text = "$($n.Count) device name(s) copied" }
    })
    $D.Export.Add_Click({ Export-ListViewCsv $script:StatDlg.Lv ("deployment-status-$(Get-Date -Format 'yyyyMMdd-HHmm').csv") })
    Set-Branding $dlg 'Deployment status' -FooterOnly
    if ($script:DialogProbe) { & $script:DialogProbe $dlg 'status'; return }
    if ($Filter) { $dlg.Add_Shown({ $script:StatDlg.Load.PerformClick() }) }
    [void]$dlg.ShowDialog((Get-OwnerForm))
}

# ================================================================ 3. Pilot rollouts and clean-up
function Show-RolloutsDialog {
    $dlg = New-Dialog 'Pilot rollouts and clean-up' 980 760
    $R = @{}; $script:RollDlg = $R
    $add = { param($t, $p, $parent = $dlg) $c = New-Object "Windows.Forms.$t" -Property $p; $parent.Controls.Add($c); $c }
    $g1 = & $add GroupBox @{ Text = "Pilot first (server profile: $($script:ActiveProfile.Name))"; Location = '12,8'; Size = '600,150' }
    $R.PilotOn = & $add CheckBox @{ Text = 'Deploy to a pilot collection first (option 2 and scheduled runs)'; Location = '12,24'; AutoSize = $true; Checked = [bool]$script:Extra.PilotEnabled } $g1
    & $add Label @{ Text = 'Pilot collection:'; Location = '12,56'; AutoSize = $true } $g1 | Out-Null
    $R.PilotCol = & $add ComboBox @{ Location = '130,52'; Width = 300; DropDownStyle = 'DropDown'; AutoCompleteMode = 'SuggestAppend'; AutoCompleteSource = 'ListItems'; MaxDropDownItems = 20; Text = [string]$script:Extra.PilotCollection } $g1
    if ($script:Lists) { $R.PilotCol.Items.AddRange(@($script:Lists.Collections | Where-Object { $_ })) }
    & $add Label @{ Text = 'Promote after:'; Location = '12,88'; AutoSize = $true } $g1 | Out-Null
    $R.Days = & $add NumericUpDown @{ Location = '130,85'; Width = 60 } $g1
    $R.Days.Maximum = 60; $R.Days.DecimalPlaces = 1; $R.Days.Increment = 0.5; $R.Days.Value = [decimal][Math]::Min(60, [Math]::Max(0, [double]$script:Extra.PilotDays))
    & $add Label @{ Text = 'day(s), if no more than'; Location = '196,88'; AutoSize = $true } $g1 | Out-Null
    $R.Fail = & $add NumericUpDown @{ Location = '336,85'; Width = 55 } $g1
    $R.Fail.Maximum = 100; $R.Fail.Value = [decimal][Math]::Min(100, [Math]::Max(0, [double]$script:Extra.PilotMaxFailPercent))
    & $add Label @{ Text = '% of the pilot devices failed'; Location = '396,88'; AutoSize = $true } $g1 | Out-Null
    & $add Label @{ Text = 'At least one pilot device must have installed it. Rows keep their Target collection; it gets the deployment when promoted.'; Location = '12,114'; Size = '580,32'; ForeColor = 'Gray' } $g1 | Out-Null

    $g2 = & $add GroupBox @{ Text = 'Clean-up after publishing'; Location = '624,8'; Size = '330,150' }
    $R.RetireOn = & $add CheckBox @{ Text = 'Retire older versions in SCCM'; Location = '12,24'; AutoSize = $true; Checked = [bool]$script:Extra.RetireOld } $g2
    & $add Label @{ Text = 'Keep the newest'; Location = '12,56'; AutoSize = $true } $g2 | Out-Null
    $R.Keep = & $add NumericUpDown @{ Location = '120,53'; Width = 50 } $g2
    $R.Keep.Minimum = 1; $R.Keep.Maximum = 10; $R.Keep.Value = [decimal][Math]::Min(10, [Math]::Max(1, [int]$script:Extra.KeepVersions))
    & $add Label @{ Text = 'version(s)'; Location = '174,56'; AutoSize = $true } $g2 | Out-Null
    & $add Label @{ Text = 'Counting the new one. Older versions lose their deployments and are retired (they stay in the console and can be reinstated).'; Location = '12,84'; Size = '310,48'; ForeColor = 'Gray' } $g2 | Out-Null
    $R.SaveOpt = & $add Button @{ Text = 'Save options'; Location = '12,166'; Size = '110,30' }
    $R.Saved = & $add Label @{ Text = ''; Location = '130,173'; AutoSize = $true; ForeColor = 'Green' }

    & $add Label @{ Text = 'Rollouts (apps that went to the pilot collection first):'; Location = '12,210'; AutoSize = $true; Font = New-Object Drawing.Font('Segoe UI', 9, [Drawing.FontStyle]::Bold) } | Out-Null
    $R.Lv = & $add ListView @{ Location = '12,230'; Size = '942,330'; View = 'Details'; FullRowSelect = $true; GridLines = $true }
    foreach ($c in @(@('Application', 205), @('Pilot', 130), @('Target', 140), @('Status', 70), @('Promote after', 120), @('Note', 270))) { [void]$R.Lv.Columns.Add($c[0], $c[1]) }
    $R.Lv.ShowItemToolTips = $true
    $R.Check = & $add Button @{ Text = 'Check the pilots now'; Location = '12,570'; Size = '170,32' }
    $R.Now = & $add Button @{ Text = 'Send selected to Target now'; Location = '188,570'; Size = '200,32' }
    $R.Cancel = & $add Button @{ Text = 'Stop selected rollout'; Location = '394,570'; Size = '160,32' }
    $R.Clean = & $add Button @{ Text = 'Clear finished rows'; Location = '560,570'; Size = '150,32' }
    $tip = New-Object Windows.Forms.ToolTip -Property @{ AutoPopDelay = 20000 }
    $tip.SetToolTip($R.Check, 'Does now what the scheduled run does: for each app whose waiting days are over, checks the pilot devices. Few failures: deploys it to its Target collection. Too many: holds it for you.')
    $tip.SetToolTip($R.Now, 'Deploys the selected app to its Target collection now, without waiting for the days and without checking the pilot devices.')
    $tip.SetToolTip($R.Cancel, 'The selected app will not go to its Target collection. The pilot deployment stays as it is.')
    $tip.SetToolTip($R.Clean, 'Removes the rows that are done (promoted or stopped) from this list. Nothing changes in SCCM.')
    $R.Close = & $add Button @{ Text = 'Close'; Location = '868,570'; Size = '86,32'; DialogResult = 'Cancel' }
    $dlg.CancelButton = $R.Close
    $R.Status = & $add Label @{ Text = 'Each row is an app on its pilot collection, waiting to go to its Target collection. Scheduled runs check them by themselves; hover a button to see what it does.'; Location = '12,612'; Size = '942,18'; ForeColor = 'Gray' }

    $script:RollShow = {
        $R = $script:RollDlg
        $R.Lv.BeginUpdate(); $R.Lv.Items.Clear()
        foreach ($r in @(Read-Rollouts | Sort-Object Created -Descending)) {
            $it = New-Object Windows.Forms.ListViewItem([string]$r.App)
            foreach ($v in @($r.Pilot, $r.Target, $r.Status, $(try { ([datetime]$r.PromoteAfter).ToString('yyyy-MM-dd HH:mm') } catch { '' }), $r.Note)) { [void]$it.SubItems.Add([string]$v) }
            $it.Tag = $r; $it.ToolTipText = [string]$r.Note
            $it.ForeColor = switch ($r.Status) { 'Promoted' { [Drawing.Color]::Green } 'Held' { [Drawing.Color]::Red } 'Cancelled' { [Drawing.Color]::Gray } default { [Drawing.Color]::DarkOrange } }
            [void]$R.Lv.Items.Add($it)
        }
        $R.Lv.EndUpdate()
    }
    & $script:RollShow
    $R.SaveOpt.Add_Click({
        $R = $script:RollDlg
        if ($R.PilotOn.Checked -and -not $R.PilotCol.Text.Trim()) { [Windows.Forms.MessageBox]::Show('Choose the pilot collection.', 'Pilot rollouts', 'OK', 'Warning') | Out-Null; return }
        if ($R.PilotOn.Checked -and $script:Lists -and $script:Lists.Collections -notcontains $R.PilotCol.Text.Trim()) { [Windows.Forms.MessageBox]::Show("'$($R.PilotCol.Text)' is not a collection in SCCM. Pick it from the dropdown.", 'Pilot rollouts', 'OK', 'Warning') | Out-Null; return }
        $script:Extra.PilotEnabled = $R.PilotOn.Checked; $script:Extra.PilotCollection = $R.PilotCol.Text.Trim()
        $script:Extra.PilotDays = [double]$R.Days.Value; $script:Extra.PilotMaxFailPercent = [double]$R.Fail.Value
        $script:Extra.RetireOld = $R.RetireOn.Checked; $script:Extra.KeepVersions = [int]$R.Keep.Value
        $grid.EndEdit() | Out-Null; Save-Cfg; Update-ExtraLabel
        $R.Saved.Text = "Saved in the server profile '$($script:ActiveProfile.Name)'"
    })
    $rollJob = {
        param($Ids, [bool]$Force)
        $ok = Start-SccmJob 'Rollouts' ([pscustomobject]@{ Ids = @($Ids); Force = $Force; Cancel = $false }) {
            param($s)
            try { if ($script:RollDlg.Lv.IsDisposed) { return } } catch { return }
            & $script:RollShow
            $res = @($s.Result)
            $script:RollDlg.Status.Text = if ($res) { (@($res | Group-Object Result | ForEach-Object { "$($_.Count) $($_.Name.ToLower())" }) -join ', ') } else { 'No rollout is due.' }
        } $script:RollDlg.Status
    }
    $script:RollJob = $rollJob
    $R.Check.Add_Click({ & $script:RollJob @() $false })
    $R.Now.Add_Click({
        $sel = @($script:RollDlg.Lv.SelectedItems | ForEach-Object { $_.Tag } | Where-Object { $_.Status -in 'Waiting', 'Held' })
        if (-not $sel) { [Windows.Forms.MessageBox]::Show('Select waiting or held rollouts first.', 'Pilot rollouts') | Out-Null; return }
        if ([Windows.Forms.MessageBox]::Show("Deploy to the target collection now, without waiting and without the pilot checks?`n`n$(($sel | ForEach-Object { "$($_.App) -> $($_.Target)" }) -join "`n")", 'Pilot rollouts', 'YesNo', 'Question') -ne 'Yes') { return }
        & $script:RollJob @($sel | ForEach-Object Id) $true
    })
    $R.Cancel.Add_Click({
        $ids = @($script:RollDlg.Lv.SelectedItems | ForEach-Object { $_.Tag } | Where-Object { $_.Status -in 'Waiting', 'Held' } | ForEach-Object Id)
        if (-not $ids) { return }
        if ([Windows.Forms.MessageBox]::Show("Stop $($ids.Count) rollout(s)? The pilot deployments stay; the target collections will not get them.", 'Pilot rollouts', 'YesNo', 'Question') -ne 'Yes') { return }
        $all = @(Read-Rollouts); foreach ($r in $all) { if ($ids -contains $r.Id) { $r.Status = 'Cancelled'; $r.Note = "Cancelled $(Get-Date -Format 'yyyy-MM-dd HH:mm')" } }
        Write-Rollouts $all; & $script:RollShow; Update-ExtraLabel
    })
    $R.Clean.Add_Click({ Write-Rollouts @(Read-Rollouts | Where-Object { $_.Status -in 'Waiting', 'Held' }); & $script:RollShow; Update-ExtraLabel })
    # What this window does, in steps, above everything else.
    foreach ($c in @($dlg.Controls)) { $c.Top += 70 }
    & $add Label @{ Text = 'How a pilot rollout works'; Location = '12,10'; AutoSize = $true; Font = New-Object Drawing.Font('Segoe UI', 10, [Drawing.FontStyle]::Bold) } | Out-Null
    & $add Label @{ Text = '1. Publish with option 2 (or a scheduled run)   >   2. The app is deployed only to the pilot collection   >   3. After the days below, the tool checks the pilot devices   >   4. Few failures: it is deployed to the Target collection. Too many: it is held for you.'; Location = '12,34'; Size = '942,36'; ForeColor = [Drawing.Color]::FromArgb(95, 102, 112) } | Out-Null
    $R.SaveOpt.Font = New-Object Drawing.Font($dlg.Font, [Drawing.FontStyle]::Bold)
    Set-Branding $dlg 'Pilot rollouts and clean-up' -FooterOnly
    if ($script:DialogProbe) { & $script:DialogProbe $dlg 'rollouts'; return }
    [void]$dlg.ShowDialog((Get-OwnerForm))
}

# ================================================================ 4. Windows updates to SCCM
# $Items: the list from tab 1 (Windows security updates); $Month: the month picked there.
function Show-WinUpdPublishDialog($Items, $Month) {
    $Items = @($Items | Where-Object { $_ })
    if (-not $Items -and $script:GetWinItemsHook) { $h = & $script:GetWinItemsHook; $Items = @($h[0] | Where-Object { $_ }); $Month = $h[1] }
    if (-not $Items) {
        [Windows.Forms.MessageBox]::Show("No Windows updates are listed yet.`n`nOn tab 1, page 'Windows security updates': tick the Windows versions and update types, click 'Check for updates' and 'Download ticked'. Then come back here.", 'Windows updates to SCCM', 'OK', 'Information') | Out-Null
        return
    }
    if (-not $Month) { $Month = Get-Date }
    $ym = ([datetime]$Month).ToString('yyyy-MM')
    $w = $script:Extra.WinUpd
    $dlg = New-Dialog 'Windows updates to SCCM' 860 720
    $U = @{}; $script:WuDlg = $U
    $add = { param($t, $p) $c = New-Object "Windows.Forms.$t" -Property $p; $dlg.Controls.Add($c); $c }
    $c = Get-Cfg
    & $add Label @{ Text = "Puts the ticked updates in a software update group, adds their files to a deployment package, sends it to the distribution point group '$($c.DPGroup)' and, if you pick a collection, deploys it. Server profile: $($script:ActiveProfile.Name) ($($c.Server), site $($c.SiteCode))."; Location = '12,8'; Size = '820,36'; ForeColor = 'Gray' } | Out-Null
    $U.Lv = & $add ListView @{ Location = '12,48'; Size = '820,250'; View = 'Details'; FullRowSelect = $true; GridLines = $true; CheckBoxes = $true }
    foreach ($col in @(@('KB', 104), @('Update', 406), @('Severity', 150), @('On this PC', 140))) { [void]$U.Lv.Columns.Add($col[0], $col[1]) }
    $U.Lv.ShowItemToolTips = $true
    foreach ($i in $Items) {
        $isCat = $i.Kind -eq 'catalog' -and $i.KB
        $it = New-Object Windows.Forms.ListViewItem($(if ($i.KB) { [string]$i.KB } else { '-' }))
        [void]$it.SubItems.Add([string]$i.Title); [void]$it.SubItems.Add($(if ($i.SeverityText) { [string]$i.SeverityText } else { '-' }))
        [void]$it.SubItems.Add($(if (-not $isCat) { 'not a Windows Update item' } elseif ($i.Downloaded -or $i.Result -eq 'Downloaded') { 'downloaded' } else { 'not downloaded' }))
        $it.Checked = $isCat; $it.Tag = $i
        if (-not $isCat) { $it.ForeColor = [Drawing.Color]::Gray; $it.ToolTipText = 'Not in the Windows Update catalog (for example .NET runtimes, drivers, SSMS): publish it as an application. Defender definitions: use an automatic deployment rule.' }
        elseif ($i.Exploited) { $it.ForeColor = [Drawing.Color]::Red; $it.ToolTipText = "Fixes vulnerabilities that are being exploited. $($i.Cves)" }
        elseif ($i.Cves) { $it.ToolTipText = [string]$i.Cves }
        [void]$U.Lv.Items.Add($it)
    }
    $U.Lv.Add_ItemCheck({ param($s, $e) if (-not ($script:WuDlg.Lv.Items[$e.Index].Tag.Kind -eq 'catalog')) { $e.NewValue = 'Unchecked' } })

    $pattern = { param($p, $def) $x = if ($p) { [string]$p } else { $def }; $x -replace '\{month\}', $ym -replace '\{year\}', $ym.Substring(0, 4) }
    & $add Label @{ Text = 'Software update group:'; Location = '12,312'; AutoSize = $true } | Out-Null
    $U.Sug = & $add TextBox @{ Location = '170,308'; Width = 330; Text = (& $pattern $w.SugPattern 'Security updates {month}') }
    & $add Label @{ Text = 'Deployment package:'; Location = '12,342'; AutoSize = $true } | Out-Null
    $U.Pkg = & $add TextBox @{ Location = '170,338'; Width = 330; Text = (& $pattern $w.PackagePattern 'Security updates {year}') }
    & $add Label @{ Text = '(an existing group or package is reused)'; Location = '510,312'; AutoSize = $true; ForeColor = 'Gray' } | Out-Null
    & $add Label @{ Text = 'Content:'; Location = '12,374'; AutoSize = $true } | Out-Null
    $U.Local = & $add RadioButton @{ Text = "Files downloaded by this tool (copied to $($c.Share)\WindowsUpdates)"; Location = '170,372'; Size = '660,22'; Checked = -not [bool]$w.FromInternet }
    $U.Net = & $add RadioButton @{ Text = 'SCCM downloads them from Microsoft Update (the site server needs internet)'; Location = '170,396'; Size = '660,22'; Checked = [bool]$w.FromInternet }

    & $add Label @{ Text = 'Deploy to collection:'; Location = '12,432'; AutoSize = $true } | Out-Null
    $U.Col = & $add ComboBox @{ Location = '170,428'; Width = 330; DropDownStyle = 'DropDown'; AutoCompleteMode = 'SuggestAppend'; AutoCompleteSource = 'ListItems'; MaxDropDownItems = 20; Text = [string]$w.Collection }
    if ($script:Lists) { $U.Col.Items.AddRange(@(@('') + @($script:Lists.Collections | Where-Object { $_ }))) }
    & $add Label @{ Text = '(empty = create the group and package only)'; Location = '510,432'; AutoSize = $true; ForeColor = 'Gray' } | Out-Null
    & $add Label @{ Text = 'Purpose:'; Location = '12,464'; AutoSize = $true } | Out-Null
    $U.Pur = & $add ComboBox @{ Location = '170,460'; Width = 120; DropDownStyle = 'DropDownList' }
    $U.Pur.Items.AddRange(@('Required', 'Available')); $U.Pur.SelectedIndex = $(if ($w.Purpose -eq 'Available') { 1 } else { 0 })
    & $add Label @{ Text = 'Available from:'; Location = '12,496'; AutoSize = $true } | Out-Null
    $U.Avail = New-WhenBox $dlg 170 492 $dtAvail.Value; $U.Avail.Asap.Checked = $true
    & $add Label @{ Text = 'Deadline:'; Location = '12,528'; AutoSize = $true } | Out-Null
    $U.Dead = New-WhenBox $dlg 170 524 ($dtAvail.Value.AddHours($(if ($w.DeadlineHours) { [double]$w.DeadlineHours } else { 168 })))
    $U.Pur.Add_SelectedIndexChanged({ $script:WuDlg.Dead.Enabled = $script:WuDlg.Pur.Text -eq 'Required' })
    $U.Dead.Enabled = $U.Pur.Text -eq 'Required'
    $U.NoReboot = & $add CheckBox @{ Text = 'Suppress restarts (servers and workstations restart in their maintenance window / by the admin)'; Location = '12,560'; AutoSize = $true; Checked = $(if ($w -and $w.PSObject.Properties['SuppressRestart']) { [bool]$w.SuppressRestart } else { $chkNoReboot.Checked }) }
    $U.Sched = & $add CheckBox @{ Text = 'Scheduled runs: put new Windows updates into this month''s group with these settings'; Location = '12,586'; AutoSize = $true; Checked = [bool]$w.Scheduled }
    $U.Go = & $add Button @{ Text = 'Publish to SCCM'; Location = '616,618'; Size = '120,32' }
    $U.Close = & $add Button @{ Text = 'Close'; Location = '746,618'; Size = '86,32'; DialogResult = 'Cancel' }
    $dlg.CancelButton = $U.Close
    $U.Go.Add_Click({
        $U = $script:WuDlg
        $sel = @($U.Lv.CheckedItems | ForEach-Object { $_.Tag })
        $msg = @()
        if (-not $sel) { $msg += 'Tick at least one update.' }
        if (-not $U.Sug.Text.Trim()) { $msg += 'Enter a name for the software update group.' }
        if (-not $U.Pkg.Text.Trim()) { $msg += 'Enter a name for the deployment package.' }
        if ($U.Col.Text.Trim() -and $script:Lists -and $script:Lists.Collections -notcontains $U.Col.Text.Trim()) { $msg += "'$($U.Col.Text)' is not a collection in SCCM. Pick it from the dropdown." }
        if ($U.Local.Checked) { $nd = @($sel | Where-Object { -not ($_.Downloaded -or $_.Result -eq 'Downloaded') }); if ($nd) { $msg += "Not downloaded yet: $(($nd | ForEach-Object KB) -join ', '). Download them on tab 1 first, or choose 'SCCM downloads them from Microsoft Update'." } }
        if ($U.Pur.Text -eq 'Required' -and $U.Col.Text.Trim() -and -not $U.Dead.Asap.Checked -and -not $U.Avail.Asap.Checked -and $U.Dead.Value -lt $U.Avail.Value) { $msg += 'The deadline must be after the available time.' }
        if ($msg) { [Windows.Forms.MessageBox]::Show(($msg -join "`n`n"), 'Windows updates to SCCM', 'OK', 'Warning') | Out-Null; return }
        $col = $U.Col.Text.Trim()
        $dep = if ($col) { "`nDeploy as $($U.Pur.Text) to '$col' (available $($U.Avail.Text)$(if ($U.Pur.Text -eq 'Required') { ", deadline $($U.Dead.Text)" }))" } else { "`nNo deployment (group and package only)" }
        if ([Windows.Forms.MessageBox]::Show("Software update group: $($U.Sug.Text)`nDeployment package: $($U.Pkg.Text)`n$($sel.Count) update(s)$dep`n`nContinue?", 'Windows updates to SCCM', 'YesNo', 'Question') -ne 'Yes') { return }
        # Remember the settings ({month}/{year} keep the names right next month).
        $allowCat = [bool]$script:Extra.WinUpd.AllowCategories   # set on the Updates to SCCM page of the modern window
        $script:Extra.WinUpd = [pscustomobject]@{ AllowCategories = $allowCat
            SugPattern = $U.Sug.Text.Trim().Replace($script:WuYm, '{month}'); PackagePattern = $U.Pkg.Text.Trim().Replace($script:WuYm.Substring(0, 4), '{year}')
            FromInternet = $U.Net.Checked; Collection = $col; Purpose = $U.Pur.Text; SuppressRestart = $U.NoReboot.Checked; Scheduled = $U.Sched.Checked
            DeadlineHours = [Math]::Max(0, [Math]::Round(($U.Dead.Value - $U.Avail.Value).TotalHours, 2))
        }
        $spec = [pscustomobject]@{
            Items = @($sel | ForEach-Object { [pscustomobject]@{ KB = $_.KB; Title = $_.Title; Name = $_.Name; Group = $_.Group; CatalogId = $_.CatalogId } })
            SugName = $U.Sug.Text.Trim(); PackageName = $U.Pkg.Text.Trim(); FromInternet = $U.Net.Checked; Collection = $col; Purpose = $U.Pur.Text
            Import = $true; AllowCategories = $allowCat
            Available = $U.Avail.Value; Deadline = $U.Dead.Value; SuppressRestart = $U.NoReboot.Checked; UserNotification = @($script:SccmNotifyOptions.Keys)[[Math]::Max(0, $cmbNotify.SelectedIndex)]
        }
        $ok = Start-SccmJob 'WinUpd' $spec {
            param($s)
            $res = @($s.Result)
            $failed = @($res | Where-Object Status -eq 'FAILED')
            $text = ($res | ForEach-Object { "$($_.Item): $($_.Status)$(if ($_.Detail) { ' - ' + $_.Detail })" }) -join "`n"
            if ($s.Failure -and -not $res) { return }
            [Windows.Forms.MessageBox]::Show("$($s.Status).`n`n$text`n`nLog: $($s.LogFile)", 'Windows updates to SCCM', 'OK', $(if ($failed -or $s.Status -ne 'Finished') { 'Warning' } else { 'Information' })) | Out-Null
        } $null $true
        if ($ok) { $script:WuDlgResult = 'started'; $script:WuDlgForm.Close() }
    })
    $script:WuYm = $ym; $script:WuDlgForm = $dlg
    Set-Branding $dlg 'Windows updates to SCCM' -FooterOnly
    if ($script:DialogProbe) { & $script:DialogProbe $dlg 'winupd'; return }
    [void]$dlg.ShowDialog((Get-OwnerForm))
}

# ================================================================ 5. Version scan
# Which devices have the application (SCCM hardware inventory, Programs and Features), which version they run,
# and which are older than the downloaded version (shown in red). Then: a collection of those devices, and a
# deployment of the application to it.
function Get-VersionScanProducts {
    foreach ($row in $grid.Rows) {
        $k = [string]$row.Tag
        if (-not $k) { continue }
        $name = [string]$row.Cells['AppName'].Value
        if (-not $name) { $name = $k }
        $pkg = $null; try { $pkg = Get-LocalPackage $txtDl.Text.Trim() $k } catch { }
        $pattern = if ($script:ArpNames.Contains($k)) { $script:ArpNames[$k] } else { "$name*" }
        [pscustomobject]@{ Key = $k; Name = $name; Version = $(if ($pkg) { [string]$pkg.Version } else { '' }); Pattern = $pattern
            Display = "$name$(if ($pkg) { "  (downloaded $($pkg.Version))" } else { '  (not downloaded yet)' })" }
    }
}
# Opened from the SCCM console with an application name, e.g. "Google Chrome 131.0.6778.86":
# pick the downloaded product with that name, or "Other application" with the name typed in.
function Get-AppBaseName([string]$Name) { ($Name -replace '\s*\(.*?\)\s*$', '' -replace '\s+v?\d+(\.\d+)+\S*$', '').Trim() }
function Select-VersionScanApp($V, [string]$AppName) {
    $base = Get-AppBaseName $AppName
    if (-not $base) { return }
    for ($i = 0; $i -lt $V.Items.Count; $i++) {
        $n = [string]$V.Items[$i].Name
        if ($n -and ($n -eq $base -or $base -like "$n*" -or $n -like "$base*")) { $V.Prod.SelectedIndex = $i; return }
    }
    $V.Prod.SelectedIndex = $V.Prod.Items.Count - 1
    $V.Pattern.Text = "$base*"
}
function Show-VersionScanDialog([string]$AppName = '') {
    if (-not (Assert-ListsLoaded 'Version scan')) { return }
    $dlg = New-Dialog 'Version scan - who needs the update' 1080 780
    $V = @{}; $script:VerDlg = $V
    $add = { param($t, $p) $c = New-Object "Windows.Forms.$t" -Property $p; $dlg.Controls.Add($c); $c }
    $bold = New-Object Drawing.Font('Segoe UI', 9, [Drawing.FontStyle]::Bold)
    & $add Label @{ Text = 'Finds every device in SCCM that has the application (from hardware inventory, Programs and Features) and marks in red the ones older than the version you downloaded. Nothing changes in SCCM until you click Create collection.'; Location = '12,8'; Size = '1040,34'; ForeColor = 'Gray' } | Out-Null

    & $add Label @{ Text = 'Application:'; Location = '12,52'; AutoSize = $true } | Out-Null
    $V.Prod = & $add ComboBox @{ Location = '96,48'; Width = 330; DropDownStyle = 'DropDownList'; MaxDropDownItems = 20 }
    $V.Items = @(Get-VersionScanProducts)
    foreach ($i in $V.Items) { [void]$V.Prod.Items.Add($i.Display) }
    [void]$V.Prod.Items.Add('Other application (type the name)')
    & $add Label @{ Text = 'Name in Programs and Features:'; Location = '440,52'; AutoSize = $true } | Out-Null
    $V.Pattern = & $add TextBox @{ Location = '630,48'; Width = 230 }
    & $add Label @{ Text = 'Latest version:'; Location = '872,52'; AutoSize = $true } | Out-Null
    $V.Latest = & $add TextBox @{ Location = '966,48'; Width = 90 }
    & $add Label @{ Text = '* = any text, e.g. "Mozilla Firefox*". Latest = the downloaded version (you can change it).'; Location = '440,74'; Size = '616,18'; ForeColor = 'Gray' } | Out-Null

    & $add Label @{ Text = 'Show:'; Location = '12,104'; AutoSize = $true } | Out-Null
    $V.All = & $add RadioButton @{ Text = 'All devices'; Location = '60,102'; AutoSize = $true; Checked = $true }
    $V.Srv = & $add RadioButton @{ Text = 'Servers only'; Location = '160,102'; AutoSize = $true }
    $V.Wks = & $add RadioButton @{ Text = 'Workstations only'; Location = '270,102'; AutoSize = $true }
    $V.ShowOk = & $add CheckBox @{ Text = 'Also show devices that are up to date'; Location = '420,102'; AutoSize = $true }
    $V.Scan = & $add Button @{ Text = 'Scan SCCM'; Location = '936,96'; Size = '120,30' }

    $V.Summary = & $add Label @{ Text = 'Pick the application and click Scan SCCM.'; Location = '12,134'; Size = '1044,20'; Font = $bold }
    $V.Lv = & $add ListView @{ Location = '12,158'; Size = '1044,320'; View = 'Details'; FullRowSelect = $true; GridLines = $true; CheckBoxes = $true }
    foreach ($c in @(@('Device', 150), @('Operating system', 215), @('Type', 85), @('Installed version', 140), @('Latest', 90), @('Status', 110), @('Last inventory', 110), @('Name in Programs and Features', 125))) { [void]$V.Lv.Columns.Add($c[0], $c[1]) }
    $V.Lv.ShowItemToolTips = $true
    $V.SelAll = & $add Button @{ Text = 'Tick all red'; Location = '12,484'; Size = '100,26' }
    $V.SelNone = & $add Button @{ Text = 'Untick all'; Location = '118,484'; Size = '90,26' }
    $V.Export = & $add Button @{ Text = 'Export CSV...'; Location = '214,484'; Size = '100,26'; Enabled = $false }
    $V.Copy = & $add Button @{ Text = 'Copy ticked names'; Location = '320,484'; Size = '130,26'; Enabled = $false }
    $V.Ticked = & $add Label @{ Text = ''; Location = '460,489'; Size = '596,18'; ForeColor = 'Gray' }

    $grp = New-Object Windows.Forms.GroupBox -Property @{ Text = 'Make a collection from the ticked devices'; Location = '12,516'; Size = '1044,170' }
    $dlg.Controls.Add($grp)
    $g = { param($t, $p) $c = New-Object "Windows.Forms.$t" -Property $p; $grp.Controls.Add($c); $c }
    & $g Label @{ Text = 'Collection name:'; Location = '12,26'; AutoSize = $true } | Out-Null
    $V.ColName = & $g TextBox @{ Location = '130,22'; Width = 390 }
    & $g Label @{ Text = 'Limiting collection:'; Location = '536,26'; AutoSize = $true } | Out-Null
    $V.Limit = & $g ComboBox @{ Location = '660,22'; Width = 370; DropDownStyle = 'DropDown'; AutoCompleteMode = 'SuggestAppend'; AutoCompleteSource = 'ListItems'; MaxDropDownItems = 20 }
    $V.Limit.Items.AddRange(@($script:Lists.Collections | Where-Object { $_ }))
    $V.Limit.Text = if ($script:Lists.Collections -contains 'All Systems') { 'All Systems' } else { [string]@($script:Lists.Collections)[0] }
    & $g Label @{ Text = 'Membership:'; Location = '12,58'; AutoSize = $true } | Out-Null
    $V.Fixed = & $g RadioButton @{ Text = 'Fixed list (the ticked devices)'; Location = '130,56'; AutoSize = $true; Checked = $true }
    $V.Query = & $g RadioButton @{ Text = 'Automatic (query rule: devices with an older version; they drop out once updated)'; Location = '340,56'; AutoSize = $true }
    $V.Deploy = & $g CheckBox @{ Text = 'Then deploy this application to it:'; Location = '12,92'; AutoSize = $true }
    $V.App = & $g ComboBox @{ Location = '240,88'; Width = 420; DropDownStyle = 'DropDown'; AutoCompleteMode = 'SuggestAppend'; AutoCompleteSource = 'ListItems'; MaxDropDownItems = 20; Enabled = $false }
    $V.App.Items.AddRange(@($script:Lists.Apps | Where-Object { $_ }))
    & $g Label @{ Text = 'Purpose:'; Location = '676,92'; AutoSize = $true } | Out-Null
    $V.Purpose = & $g ComboBox @{ Location = '736,88'; Width = 110; DropDownStyle = 'DropDownList'; Enabled = $false }
    $V.Purpose.Items.AddRange(@('Available', 'Required')); $V.Purpose.SelectedIndex = 0
    & $g Label @{ Text = 'Available, deadline, user notifications and restarts come from the Publish to SCCM tab. The application must already be in SCCM (option 1).'; Location = '12,124'; Size = '760,34'; ForeColor = 'Gray' } | Out-Null
    $V.Create = & $g Button @{ Text = 'Create collection'; Location = '850,126'; Size = '180,32'; Enabled = $false }
    $V.Status = & $add Label @{ Text = ''; Location = '12,696'; Size = '930,18'; ForeColor = 'Gray' }
    $V.Close = & $add Button @{ Text = 'Close'; Location = '956,692'; Size = '100,30'; DialogResult = 'Cancel' }
    $dlg.CancelButton = $V.Close

    $V.Rows = @()
    $script:VerFill = {
        $V = $script:VerDlg
        $V.Lv.BeginUpdate(); $V.Lv.Items.Clear()
        $type = if ($V.Srv.Checked) { 'Server' } elseif ($V.Wks.Checked) { 'Workstation' } else { '' }
        $shown = @($V.Rows | Where-Object { (-not $type -or $_.Type -eq $type) -and ($V.ShowOk.Checked -or $_.Status -ne 'Up to date') } |
            Sort-Object @{ e = { @{ 'Needs update' = 0; 'Unknown version' = 1; 'Newer' = 2; 'Up to date' = 3 }[$_.Status] } }, Name)
        foreach ($r in $shown) {
            $it = New-Object Windows.Forms.ListViewItem([string]$r.Name)
            $last = if ($r.LastInventory -is [datetime]) { $r.LastInventory.ToString('yyyy-MM-dd') } else { '' }
            foreach ($x in @($r.OS, $r.Type, $r.Installed, $r.Latest, $r.Status, $last, $r.Products)) { [void]$it.SubItems.Add([string]$x) }
            $it.Tag = $r
            $it.ToolTipText = "Installed: $($r.AllVersions)$(if ($r.Stale) { "`nHardware inventory is older than 14 days: the version may be out of date." })"
            switch ($r.Status) {
                'Needs update' { $it.ForeColor = [Drawing.Color]::FromArgb(196, 43, 28); $it.BackColor = [Drawing.Color]::FromArgb(253, 236, 234); $it.Checked = $true }
                'Up to date' { $it.ForeColor = [Drawing.Color]::DarkGreen }
                'Newer' { $it.ForeColor = [Drawing.Color]::Teal }
                default { $it.ForeColor = [Drawing.Color]::DarkOrange }
            }
            if ($r.Stale) { $it.SubItems[6].Text = "$last (old)" }
            [void]$V.Lv.Items.Add($it)
        }
        $V.Lv.EndUpdate()
        $sel = if ($type) { @($V.Rows | Where-Object Type -eq $type) } else { @($V.Rows) }
        $old = @($sel | Where-Object Status -eq 'Needs update').Count
        $ok = @($sel | Where-Object Status -eq 'Up to date').Count
        $srv = @($sel | Where-Object { $_.Status -eq 'Needs update' -and $_.Type -eq 'Server' }).Count
        $V.Summary.Text = "$($sel.Count) device(s) have it  |  $old need the update ($srv server(s))  |  $ok up to date$(if (@($sel | Where-Object Stale).Count) { "  |  $(@($sel | Where-Object Stale).Count) with inventory older than 14 days" })"
        $V.Summary.ForeColor = if ($old) { [Drawing.Color]::FromArgb(196, 43, 28) } else { [Drawing.Color]::DarkGreen }
        $V.Export.Enabled = $V.Lv.Items.Count -gt 0
        & $script:VerTicked
    }
    $script:VerTicked = {
        $V = $script:VerDlg
        $n = @($V.Lv.CheckedItems).Count
        $V.Ticked.Text = "$n device(s) ticked"
        $V.Copy.Enabled = $n -gt 0
        $V.Create.Enabled = $V.Rows.Count -gt 0 -and ($n -gt 0 -or $V.Query.Checked)
    }
    $V.Lv.Add_ItemChecked({ & $script:VerTicked })
    foreach ($c in @($V.All, $V.Srv, $V.Wks, $V.ShowOk)) { $c.Add_CheckedChanged({ if ($this.Checked -or $this -eq $script:VerDlg.ShowOk) { & $script:VerFill } }) }
    $V.Query.Add_CheckedChanged({ & $script:VerTicked })
    $V.Deploy.Add_CheckedChanged({ $script:VerDlg.App.Enabled = $this.Checked; $script:VerDlg.Purpose.Enabled = $this.Checked })
    $V.Prod.Add_SelectedIndexChanged({
        $V = $script:VerDlg
        $i = $V.Prod.SelectedIndex
        if ($i -ge 0 -and $i -lt $V.Items.Count) {
            $p = $V.Items[$i]
            $V.Pattern.Text = $p.Pattern; $V.Latest.Text = $p.Version
            $app = "$($p.Name) $($p.Version)"
            if ($p.Version -and $script:Lists.Apps -contains $app) { $V.App.Text = $app } else { $V.App.Text = '' }
        } else { $V.Pattern.Text = ''; $V.Latest.Text = ''; $V.Pattern.Focus() | Out-Null }
        $V.Rows = @(); $V.Lv.Items.Clear(); $V.Create.Enabled = $false
        $V.Summary.Text = 'Click Scan SCCM.'; $V.Summary.ForeColor = [Drawing.SystemColors]::ControlText
    })
    $V.SelAll.Add_Click({ foreach ($it in $script:VerDlg.Lv.Items) { $it.Checked = $it.Tag.Status -eq 'Needs update' } })
    $V.SelNone.Add_Click({ foreach ($it in $script:VerDlg.Lv.Items) { $it.Checked = $false } })
    $V.Export.Add_Click({ Export-ListViewCsv $script:VerDlg.Lv ("version-scan-$(($script:VerDlg.Pattern.Text) -replace '[^\w\-]', '_')-$(Get-Date -Format 'yyyyMMdd-HHmm').csv") })
    $V.Copy.Add_Click({
        $n = @($script:VerDlg.Lv.CheckedItems | ForEach-Object { $_.Text })
        if ($n) { [Windows.Forms.Clipboard]::SetDataObject(($n -join "`r`n"), $true, 10, 100); $script:VerDlg.Status.Text = "$($n.Count) device name(s) copied" }
    })
    $V.Scan.Add_Click({
        $V = $script:VerDlg
        $pat = $V.Pattern.Text.Trim(); $latest = $V.Latest.Text.Trim()
        $msg = @()
        if (-not $pat) { $msg += 'Type the name as it shows in Programs and Features (use * for any text).' } elseif ($pat -replace '\*', '' -eq '' -or ($pat -replace '\*', '').Length -lt 3) { $msg += 'The name is too short: give at least 3 letters.' }
        if (-not (ConvertTo-AppVersion $latest)) { $msg += 'Type the latest version (for example 13.0.5), or download the application first.' }
        if ($msg) { [Windows.Forms.MessageBox]::Show(($msg -join "`n"), 'Version scan', 'OK', 'Warning') | Out-Null; return }
        $V.Scan.Enabled = $false; $V.Create.Enabled = $false; $V.Lv.Items.Clear()
        $V.Summary.Text = 'Scanning SCCM...'; $V.Summary.ForeColor = [Drawing.SystemColors]::ControlText
        $script:VerScanned = [pscustomobject]@{ Pattern = $pat; Latest = $latest }
        $ok = Start-SccmJob 'VerScan' ([pscustomobject]@{ Pattern = $pat; Latest = $latest }) {
            param($s)
            $V = $script:VerDlg
            try { if ($V.Lv.IsDisposed) { return } } catch { return }
            $V.Scan.Enabled = $true
            if ($s.Failure -or $null -eq $s.Result) { $V.Summary.Text = "Scan failed: $($s.Status)"; $V.Summary.ForeColor = [Drawing.Color]::Red; return }
            $V.Rows = @($s.Result)
            if (-not $V.Rows) { $V.Summary.Text = "No device in SCCM has '$($script:VerScanned.Pattern)' in Programs and Features. Check the name, or wait for hardware inventory."; $V.Summary.ForeColor = [Drawing.Color]::DarkOrange; return }
            $base = ($script:VerScanned.Pattern -replace '\*', '').Trim()
            $V.ColName.Text = "$base older than $($script:VerScanned.Latest) - $(Get-Date -Format 'yyyy-MM-dd')"
            & $script:VerFill
        } $V.Status
        if (-not $ok) { $V.Scan.Enabled = $true; $V.Summary.Text = '' }
    })
    $V.Create.Add_Click({
        $V = $script:VerDlg
        $name = $V.ColName.Text.Trim(); $lim = $V.Limit.Text.Trim()
        $ids = @($V.Lv.CheckedItems | ForEach-Object { $_.Tag.ResourceId })
        $app = $V.App.Text.Trim()
        $type = if ($V.Srv.Checked) { 'Server' } elseif ($V.Wks.Checked) { 'Workstation' } else { 'All' }
        $msg = @()
        if (-not $name) { $msg += 'Type a collection name.' } elseif ($script:Lists.Collections -contains $name) { $msg += "A collection named '$name' already exists. Choose another name." }
        if (-not $lim) { $msg += 'Choose a limiting collection.' } elseif ($script:Lists.Collections -notcontains $lim) { $msg += "'$lim' is not a collection in SCCM. Pick it from the dropdown." }
        if ($V.Fixed.Checked -and -not $ids) { $msg += 'Tick at least one device.' }
        if ($V.Deploy.Checked) { if (-not $app) { $msg += 'Choose the application to deploy.' } elseif ($script:Lists.Apps -notcontains $app) { $msg += "'$app' is not an application in SCCM yet. Create it first with option 1, then click Test connection to reload the lists." } }
        if ($msg) { [Windows.Forms.MessageBox]::Show(($msg -join "`n"), 'Version scan', 'OK', 'Warning') | Out-Null; return }
        $c = Get-Cfg
        $current = @($V.Rows | Where-Object { $_.Status -in 'Up to date', 'Newer' } | ForEach-Object { $_.AllVersions -split ', ' } | Where-Object { $_ } | Select-Object -Unique)
        $what = if ($V.Fixed.Checked) { "with the $($ids.Count) ticked device(s)" } else { "with a query rule: devices with '$($script:VerScanned.Pattern)' older than $($script:VerScanned.Latest)$(if ($type -ne 'All') { " ($($type.ToLower())s only)" })" }
        $dep = if ($V.Deploy.Checked) { "`n`nThen deploy '$app' to it as $($V.Purpose.Text), available $($dtAvail.Text)$(if ($V.Purpose.Text -eq 'Required') { ", deadline $($dtDeadline.Text)" })." } else { '' }
        if ([Windows.Forms.MessageBox]::Show("Create the device collection '$name' (limited to '$lim') $what?$dep", 'Version scan', 'YesNo', 'Question') -ne 'Yes') { return }
        $spec = [pscustomobject]@{ Name = $name; Limiting = $lim; Mode = $(if ($V.Fixed.Checked) { 'Fixed' } else { 'Query' }); Ids = $ids
            Pattern = $script:VerScanned.Pattern; Latest = $script:VerScanned.Latest; CurrentVersions = $current; DeviceType = $type
            DeployApp = $(if ($V.Deploy.Checked) { $app } else { '' }); Purpose = $V.Purpose.Text; Available = $dtAvail.Value; Deadline = $dtDeadline.Value
            SuppressRestart = $c.SuppressRestart; UserNotification = $c.UserNotification }
        $V.Create.Enabled = $false; $V.Scan.Enabled = $false
        $ok = Start-SccmJob 'VerCollection' $spec {
            param($s)
            $V = $script:VerDlg
            try { if ($V.Lv.IsDisposed) { return } } catch { return }
            $V.Scan.Enabled = $true; & $script:VerTicked
            $r = $s.Result
            if ($r -and $r.Collection) {
                $script:Lists.Collections = @(@($script:Lists.Collections) + $r.Collection.Name | Sort-Object -Unique)
                $txt = "Collection '$($r.Collection.Name)' ($($r.Collection.CollectionId)) created$(if ($r.Collection.Mode -eq 'Fixed') { " with $($r.Collection.Added) device(s)" } else { ' with a query rule' })."
                if (@($r.Collection.Failed).Count) { $txt += " $(@($r.Collection.Failed).Count) device(s) could not be added." }
                if ($r.Deploy) { $txt += "`n`nDeployment: $($r.Deploy)" }
                $icon = if ("$($r.Deploy)" -like 'FAILED*') { 'Warning' } else { 'Information' }
                $V.Status.Text = $txt -replace "`n", ' '
                [Windows.Forms.MessageBox]::Show($txt, 'Version scan', 'OK', $icon) | Out-Null
            } elseif (-not $s.Failure) {
                $why = @($s.Summary | Where-Object Result -eq 'FAILED' | ForEach-Object { "$($_.Reason) $($_.Fix)" }) -join "`n"
                [Windows.Forms.MessageBox]::Show("The collection was not created.`n`n$why", 'Version scan', 'OK', 'Warning') | Out-Null
            }
        } $V.Status
        if (-not $ok) { $V.Scan.Enabled = $true; & $script:VerTicked }
    })
    # Start with the first downloaded application.
    $first = 0; for ($i = 0; $i -lt $V.Items.Count; $i++) { if ($V.Items[$i].Version) { $first = $i; break } }
    if ($V.Prod.Items.Count) { $V.Prod.SelectedIndex = $first }
    if ($AppName) { Select-VersionScanApp $V $AppName }
    Set-Branding $dlg 'Version scan' -FooterOnly
    if ($script:DialogProbe) { & $script:DialogProbe $dlg 'verscan'; return }
    [void]$dlg.ShowDialog((Get-OwnerForm))
}

# Started from the SCCM console's right-click menu (Install-ConsoleExtension.ps1).
function Invoke-ConsoleAction([string]$Kind, [string]$App = '', [string]$Collection = '') {
    switch ($Kind) {
        'Scan' { Show-VersionScanDialog -AppName $App }
        'Members' { Show-CollectionMembersDialog -Collection $Collection }
        'Status' { Show-DeploymentStatusDialog -Filter $(if ($App) { $App } else { $Collection }) }
    }
}

$btnMembers.Add_Click({ Show-CollectionMembersDialog })
$btnStatus.Add_Click({ Show-DeploymentStatusDialog })
$btnRollouts.Add_Click({ Show-RolloutsDialog; Update-ExtraLabel })
$btnWinUpd.Add_Click({ Show-WinUpdPublishDialog @() $null })
$btnVerScan.Add_Click({ Show-VersionScanDialog })
. (Join-Path $PSScriptRoot 'Tenable-GUI.ps1')
. (Join-Path $PSScriptRoot 'Scripts-GUI.ps1')
$btnVuln.Add_Click({ Show-VulnerabilitiesDialog })
