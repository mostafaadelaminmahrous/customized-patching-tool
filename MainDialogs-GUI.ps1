# MainDialogs-GUI.ps1 - the Schedule window and the Reports and alerts window.
# Dot-sourced by the classic window (PatchingTool-GUI.ps1) and the modern window (ModernUI.ps1).
# The caller provides: $form (owner window with a Font), $Root (tool folder), Save-Settings and Add-LogLine.
# Alerts after runs started here (only when "also after runs started in the window" is ticked).
function Send-ManualRunAlert([string]$Title, $Rows, [string]$ReportPath) {
    $n = Get-NotifySettings
    if (-not $n.AfterManualRuns -or -not ($n.EmailEnabled -or $n.TeamsEnabled)) { return }
    try { foreach ($m in @(Send-RunNotification -Title $Title -Rows $Rows -ReportPath $ReportPath -Settings $n)) { Add-LogLine ('{0:yyyy-MM-dd HH:mm:ss} [{1}] {2}' -f (Get-Date), $(if ($m -match 'FAILED') { 'WARN' } else { 'OK' }), $m) } }
    catch { Add-LogLine ('{0:yyyy-MM-dd HH:mm:ss} [WARN] Alert not sent: {1}' -f (Get-Date), $_.Exception.Message) }
}

# Reports and alerts window: email (SMTP) and Microsoft Teams, saved in notify-settings.json in the tool folder.
function Show-NotifyDialog {
    $n = Get-NotifySettings
    $dlg = New-Object Windows.Forms.Form -Property @{ Text = 'Reports and alerts'; Size = New-Object Drawing.Size(640, 610)
        StartPosition = 'CenterParent'; Font = $form.Font; FormBorderStyle = 'FixedDialog'; MaximizeBox = $false; MinimizeBox = $false; ShowInTaskbar = $false }
    $add = { param($t, $p, $parent = $dlg) $c = New-Object "Windows.Forms.$t" -Property $p; $parent.Controls.Add($c); $c }
    & $add Label @{ Text = 'Every run writes a report (HTML page + CSV) to the Reports folder inside the log folder. Scheduled runs can also send it by email and to a Teams channel.'; Location = '12,10'; Size = '600,34'; ForeColor = 'Gray' } | Out-Null
    $g1 = & $add GroupBox @{ Text = 'Email'; Location = '12,48'; Size = '600,200' }
    $chkMail = & $add CheckBox @{ Text = 'Send an email'; Location = '12,22'; AutoSize = $true; Checked = [bool]$n.EmailEnabled } $g1
    & $add Label @{ Text = 'SMTP server:'; Location = '12,54'; AutoSize = $true } $g1 | Out-Null
    $txtSmtp = & $add TextBox @{ Location = '110,50'; Width = 250; Text = [string]$n.SmtpServer } $g1
    & $add Label @{ Text = 'Port:'; Location = '372,54'; AutoSize = $true } $g1 | Out-Null
    $numPort = & $add NumericUpDown @{ Location = '410,50'; Width = 70 } $g1
    $numPort.Maximum = 65535; $numPort.Minimum = 1; $numPort.Value = [decimal]$(if ($n.SmtpPort) { $n.SmtpPort } else { 25 })
    $chkSsl = & $add CheckBox @{ Text = 'TLS (SSL)'; Location = '494,52'; AutoSize = $true; Checked = [bool]$n.UseSsl } $g1
    & $add Label @{ Text = 'From:'; Location = '12,86'; AutoSize = $true } $g1 | Out-Null
    $txtFrom = & $add TextBox @{ Location = '110,82'; Width = 470; Text = [string]$n.From } $g1
    & $add Label @{ Text = 'To:'; Location = '12,118'; AutoSize = $true } $g1 | Out-Null
    $txtTo = & $add TextBox @{ Location = '110,114'; Width = 470; Text = [string]$n.To } $g1
    & $add Label @{ Text = '(several: separate with ;)'; Location = '110,138'; AutoSize = $true; ForeColor = 'Gray' } $g1 | Out-Null
    $chkAuth = & $add CheckBox @{ Text = 'The SMTP server needs an account:'; Location = '12,164'; AutoSize = $true; Checked = [bool]$n.UseCredential } $g1
    $btnAcct = & $add Button @{ Text = 'SMTP account...'; Location = '250,160'; Size = '120,26' } $g1
    $lblAcct = & $add Label @{ Location = '378,158'; Size = '214,34'; ForeColor = 'Gray' } $g1   # two lines when the account name is long
    $showAcct = { $c = Get-NotifyCredential; $lblAcct.Text = if ($c) { "$($c.UserName) (saved encrypted)" } else { 'none saved (uses this Windows account)' } }
    & $showAcct
    $btnAcct.Add_Click({ $c = $host.UI.PromptForCredential('SMTP account', 'Account for the SMTP server. Saved encrypted for you on this PC only.', '', ''); if ($c) { Save-NotifyCredential $c; & $showAcct; $chkAuth.Checked = $true } })

    $g2 = & $add GroupBox @{ Text = 'Microsoft Teams'; Location = '12,256'; Size = '600,122' }
    $chkTeams = & $add CheckBox @{ Text = 'Post to a Teams channel'; Location = '12,22'; AutoSize = $true; Checked = [bool]$n.TeamsEnabled } $g2
    & $add Label @{ Text = 'Webhook URL:'; Location = '12,54'; AutoSize = $true } $g2 | Out-Null
    $txtHook = & $add TextBox @{ Location = '110,50'; Width = 470; Text = [string]$n.TeamsWebhook } $g2
    & $add Label @{ Text = 'In Teams: channel > Workflows > "Post to a channel when a webhook request is received", then paste its URL here.'; Location = '12,78'; Size = '580,36'; ForeColor = 'Gray' } $g2 | Out-Null

    $chkOnly = & $add CheckBox @{ Text = 'Only when something was new or failed (no message for "nothing new")'; Location = '12,388'; AutoSize = $true; Checked = [bool]$n.OnlyWhenSomething }
    $chkManual = & $add CheckBox @{ Text = 'Also after runs started in this window (not only scheduled runs)'; Location = '12,412'; AutoSize = $true; Checked = [bool]$n.AfterManualRuns }
    $chkCsv = & $add CheckBox @{ Text = 'Attach the CSV report to the email'; Location = '12,436'; AutoSize = $true; Checked = [bool]$n.AttachCsv }
    $lblTest = & $add Label @{ Location = '12,466'; Size = '600,36' }
    $btnTest = & $add Button @{ Text = 'Send test'; Location = '12,510'; Size = '100,30' }
    $btnOk = & $add Button @{ Text = 'Save'; Location = '420,510'; Size = '90,30' }
    $btnX = & $add Button @{ Text = 'Close'; Location = '522,510'; Size = '90,30'; DialogResult = 'Cancel' }
    $dlg.CancelButton = $btnX
    $collect = {
        [pscustomobject]@{ EmailEnabled = $chkMail.Checked; SmtpServer = $txtSmtp.Text.Trim(); SmtpPort = [int]$numPort.Value; UseSsl = $chkSsl.Checked; UseCredential = $chkAuth.Checked
            From = $txtFrom.Text.Trim(); To = $txtTo.Text.Trim(); TeamsEnabled = $chkTeams.Checked; TeamsWebhook = $txtHook.Text.Trim()
            OnlyWhenSomething = $chkOnly.Checked; AfterManualRuns = $chkManual.Checked; AttachCsv = $chkCsv.Checked }
    }
    $btnOk.Add_Click({
        $v = & $collect
        if ($v.EmailEnabled -and (-not $v.SmtpServer -or $v.From -notmatch '@' -or $v.To -notmatch '@')) { [Windows.Forms.MessageBox]::Show('For email, fill in the SMTP server, From and To.', 'Reports and alerts', 'OK', 'Warning') | Out-Null; return }
        if ($v.TeamsEnabled -and $v.TeamsWebhook -notmatch '^https://') { [Windows.Forms.MessageBox]::Show('For Teams, paste the webhook URL (https://...).', 'Reports and alerts', 'OK', 'Warning') | Out-Null; return }
        try { Save-NotifySettings $v; $lblTest.ForeColor = 'Green'; $lblTest.Text = "Saved to $script:NotifyPath" } catch { $lblTest.ForeColor = 'Red'; $lblTest.Text = "Not saved: $($_.Exception.Message)" }
    })
    $btnTest.Add_Click({
        $v = & $collect
        $dlg.Cursor = 'WaitCursor'
        try {
            $rows = @((New-ReportRow 'Test' 'Customized Patching Tool' '' '' 'Test' "Test message from $env:COMPUTERNAME"))
            $res = @(Send-RunNotification -Title 'Test message' -Rows $rows -Force -Settings $v)
            $lblTest.Text = if ($res) { $res -join "`n" } else { 'Tick Email and/or Teams first.' }
            $lblTest.ForeColor = if ($res -match 'FAILED') { 'Red' } else { 'Green' }
        } finally { $dlg.Cursor = 'Default' }
    })
    Set-Branding $dlg 'Reports and alerts' -FooterOnly
    [void]$dlg.ShowDialog($form)
}

# Schedule window: run the tool unattended (Run-Scheduled.ps1) daily, weekly or once.
function Show-ScheduleDialog {
    Save-Settings   # the unattended run uses this window's saved folders and ticked products
    $dlg = New-Object Windows.Forms.Form -Property @{ Text = 'Schedule the Customized Patching Tool'; Size = New-Object Drawing.Size(600, 560)
        StartPosition = 'CenterParent'; Font = $form.Font; FormBorderStyle = 'FixedDialog'; MaximizeBox = $false; MinimizeBox = $false }
    $add = { param($t, $p) $c = New-Object "Windows.Forms.$t" -Property $p; $dlg.Controls.Add($c); $c }
    $lblNow = & $add Label @{ Location = '12,12'; Size = '560,52' }
    $grpWhen = & $add GroupBox @{ Text = 'When'; Location = '12,68'; Size = '560,150' }
    $rbOnce = New-Object Windows.Forms.RadioButton -Property @{ Text = 'Once'; Location = '14,24'; AutoSize = $true }
    $rbDaily = New-Object Windows.Forms.RadioButton -Property @{ Text = 'Daily'; Location = '90,24'; AutoSize = $true }
    $rbWeekly = New-Object Windows.Forms.RadioButton -Property @{ Text = 'Weekly on:'; Location = '166,24'; AutoSize = $true; Checked = $true }
    $grpWhen.Controls.AddRange(@($rbOnce, $rbDaily, $rbWeekly))
    $dayBoxes = [ordered]@{}; $x = 14
    foreach ($d in [DayOfWeek]::Monday, [DayOfWeek]::Tuesday, [DayOfWeek]::Wednesday, [DayOfWeek]::Thursday, [DayOfWeek]::Friday, [DayOfWeek]::Saturday, [DayOfWeek]::Sunday) {
        $cb = New-Object Windows.Forms.CheckBox -Property @{ Text = $d.ToString().Substring(0, 3); Location = "$x,54"; Size = '70,22' }
        $grpWhen.Controls.Add($cb); $dayBoxes[$d] = $cb; $x += 76
    }
    $lblDate = New-Object Windows.Forms.Label -Property @{ Text = 'Date:'; Location = '14,92'; AutoSize = $true }
    $dtDate = New-Object Windows.Forms.DateTimePicker -Property @{ Location = '60,88'; Width = 130; Format = 'Custom'; CustomFormat = 'yyyy-MM-dd' }
    $lblTime = New-Object Windows.Forms.Label -Property @{ Text = 'Time:'; Location = '220,92'; AutoSize = $true }
    $dtTime = New-Object Windows.Forms.DateTimePicker -Property @{ Location = '264,88'; Width = 90; Format = 'Custom'; CustomFormat = 'HH:mm'; ShowUpDown = $true; Value = (Get-Date).Date.AddHours(2) }
    $grpWhen.Controls.AddRange(@($lblDate, $dtDate, $lblTime, $dtTime))
    $updateWhen = { foreach ($cb in $dayBoxes.Values) { $cb.Enabled = $rbWeekly.Checked }; $dtDate.Enabled = $rbOnce.Checked; $lblDate.Enabled = $rbOnce.Checked }
    foreach ($rb in $rbOnce, $rbDaily, $rbWeekly) { $rb.Add_CheckedChanged($updateWhen) }

    $chkPub = & $add CheckBox @{ Text = 'After downloading, publish the new versions to SCCM (saved SCCM settings and Publish ticks)'; Location = '12,228'; Size = '570,22' }
    & $add Label @{ Text = 'Downloads: the products ticked in the main window, saved to its installers folder. Only new versions are downloaded.'; Location = '12,252'; Size = '560,34'; ForeColor = 'Gray' } | Out-Null
    # Windows security updates too: the items ticked on the Windows page, newest Patch Tuesday month.
    foreach ($c in @($dlg.Controls)) { if ($c.Top -ge 252) { $c.Top += 26 } }
    $dlg.Height += 26
    $chkWinUpd = & $add CheckBox @{ Text = 'Also download Windows security updates (ticked on the Windows page, newest Patch Tuesday)'; Location = '12,252'; Size = '570,22' }

    $grpAs = & $add GroupBox @{ Text = 'Run as'; Location = '12,316'; Size = '560,150' }
    $me = "$env:USERDOMAIN\$env:USERNAME"
    $rbMeOn = New-Object Windows.Forms.RadioButton -Property @{ Text = "Me ($me), only while I am signed in"; Location = '14,24'; AutoSize = $true; Checked = $true }
    $rbMeAlways = New-Object Windows.Forms.RadioButton -Property @{ Text = "Me ($me), also when I am signed out (asks for my password)"; Location = '14,50'; AutoSize = $true }
    $rbOther = New-Object Windows.Forms.RadioButton -Property @{ Text = 'Another account (for example a service account), asks for its password:'; Location = '14,76'; AutoSize = $true }
    $txtUser = New-Object Windows.Forms.TextBox -Property @{ Location = '34,100'; Width = 300; Text = 'DOMAIN\account' ; Enabled = $false }
    $grpAs.Controls.AddRange(@($rbMeOn, $rbMeAlways, $rbOther, $txtUser))
    $rbOther.Add_CheckedChanged({ $txtUser.Enabled = $rbOther.Checked })
    & $add Label @{ Text = 'Publishing uses the SCCM credential saved by the account the task runs as. For another account, sign in as it once and click "Set credential...", or choose "My current Windows account" in the SCCM screen. Each run writes a report and sends alerts set up in Settings > Reports and alerts.'; Location = '12,470'; Size = '560,48'; ForeColor = 'Gray' } | Out-Null

    $btnSave = & $add Button @{ Text = 'Save schedule'; Location = '12,522'; Size = '110,30' }
    $btnRun = & $add Button @{ Text = 'Run now'; Location = '128,522'; Size = '90,30' }
    $btnDel = & $add Button @{ Text = 'Remove schedule'; Location = '224,522'; Size = '120,30' }
    $btnClose = & $add Button @{ Text = 'Close'; Location = '482,522'; Size = '90,30'; DialogResult = 'Cancel' }
    $dlg.Height = 610
    $dlg.CancelButton = $btnClose

    $refresh = {
        $sch = Get-ToolSchedule $Root
        if ($sch) {
            $when = switch ($sch.Kind) {
                'Once' { "once on $($sch.At.ToString('yyyy-MM-dd HH:mm'))" }
                'Daily' { "daily at $($sch.At.ToString('HH:mm'))" }
                'Weekly' { "weekly on $(($sch.Days | ForEach-Object { $_.ToString().Substring(0, 3) }) -join ', ') at $($sch.At.ToString('HH:mm'))" }
            }
            $next = if ($sch.Next) { "next run $($sch.Next.ToString('yyyy-MM-dd HH:mm')), " } else { '' }
            $lblNow.Text = "Current schedule: $when as $($sch.User)$(if ($sch.WindowsUpdates) { ', with Windows updates' })$(if ($sch.Publish) { ', then publish to SCCM' }).`n$next$($sch.LastResult)."
            $lblNow.ForeColor = 'DarkGreen'
            switch ($sch.Kind) { 'Once' { $rbOnce.Checked = $true } 'Daily' { $rbDaily.Checked = $true } 'Weekly' { $rbWeekly.Checked = $true } }
            if ($sch.At) { $dtDate.Value = $sch.At.Date; $dtTime.Value = $sch.At }
            foreach ($d in $dayBoxes.Keys) { $dayBoxes[$d].Checked = $sch.Days -contains $d }
            $chkPub.Checked = $sch.Publish; $chkWinUpd.Checked = $sch.WindowsUpdates
            if ($sch.User -and $sch.User -notlike "*$env:USERNAME") { $rbOther.Checked = $true; $txtUser.Text = $sch.User }
            elseif ($sch.WhenSignedOut) { $rbMeAlways.Checked = $true } else { $rbMeOn.Checked = $true }
            $btnRun.Enabled = $true; $btnDel.Enabled = $true
        } else {
            $lblNow.Text = "No schedule yet for this tool folder.`n$Root"; $lblNow.ForeColor = 'Gray'
            $dayBoxes[[DayOfWeek]::Monday].Checked = $true
            $btnRun.Enabled = $false; $btnDel.Enabled = $false
        }
        & $updateWhen
    }

    $btnSave.Add_Click({
        $kind = if ($rbOnce.Checked) { 'Once' } elseif ($rbDaily.Checked) { 'Daily' } else { 'Weekly' }
        $days = @($dayBoxes.Keys | Where-Object { $dayBoxes[$_].Checked })
        if ($kind -eq 'Weekly' -and -not $days) { [Windows.Forms.MessageBox]::Show('Tick at least one day.', 'Schedule', 'OK', 'Warning') | Out-Null; return }
        $at = $dtDate.Value.Date.Add($dtTime.Value.TimeOfDay)
        if ($kind -ne 'Once') { $at = (Get-Date).Date.Add($dtTime.Value.TimeOfDay) }
        elseif ($at -lt (Get-Date)) { [Windows.Forms.MessageBox]::Show('The date and time are in the past.', 'Schedule', 'OK', 'Warning') | Out-Null; return }
        $user = $me; $pw = $null
        if ($rbOther.Checked) {
            $user = $txtUser.Text.Trim()
            if ($user -notmatch '\\|@') { [Windows.Forms.MessageBox]::Show('Enter the account as DOMAIN\account.', 'Schedule', 'OK', 'Warning') | Out-Null; return }
        }
        if (-not $rbMeOn.Checked) {
            $c = $host.UI.PromptForCredential('Schedule account', "Password for $user, so the task can run while nobody is signed in. Windows stores it in Task Scheduler.", $user, '')
            if (-not $c) { return }
            $user = $c.UserName; $pw = $c.Password
        }
        try {
            Set-ToolSchedule -Root $Root -Kind $kind -At $at -Days $days -Publish $chkPub.Checked -User $user -Password $pw -WindowsUpdates $chkWinUpd.Checked
            & $refresh
            Add-LogLine ('{0:yyyy-MM-dd HH:mm:ss} [OK] Schedule saved: {1}' -f (Get-Date), ($lblNow.Text -replace "`n", ' '))
            [Windows.Forms.MessageBox]::Show("Schedule saved.`n`n$($lblNow.Text)`n`nEach run is logged in ScheduledRuns.log in the log folder.", 'Schedule', 'OK', 'Information') | Out-Null
        } catch {
            $fe = Get-FriendlyError $_
            [Windows.Forms.MessageBox]::Show("The schedule was not saved.`n`nWhy: $($fe.Reason)`n`nWhat to do: $($fe.Fix)`n`nDetails: $($fe.Detail)", 'Schedule', 'OK', 'Warning') | Out-Null
        }
    })
    $btnRun.Add_Click({
        try { Start-ScheduledTask -TaskName (Get-ToolTaskName $Root) -ErrorAction Stop
              [Windows.Forms.MessageBox]::Show('The scheduled run has started in the background. Its result appears in ScheduledRuns.log in the log folder.', 'Schedule', 'OK', 'Information') | Out-Null
              & $refresh }
        catch { [Windows.Forms.MessageBox]::Show("Could not start it: $($_.Exception.Message)", 'Schedule', 'OK', 'Warning') | Out-Null }
    })
    $btnDel.Add_Click({
        if ([Windows.Forms.MessageBox]::Show('Remove the schedule for this tool folder?', 'Schedule', 'YesNo', 'Question') -ne 'Yes') { return }
        try { Remove-ToolSchedule $Root; & $refresh; Add-LogLine ('{0:yyyy-MM-dd HH:mm:ss} [OK] Schedule removed' -f (Get-Date)) }
        catch { [Windows.Forms.MessageBox]::Show("Could not remove it: $($_.Exception.Message)", 'Schedule', 'OK', 'Warning') | Out-Null }
    })
    & $refresh
    Set-Branding $dlg 'Schedule' -FooterOnly
    [void]$dlg.ShowDialog($form)
}
