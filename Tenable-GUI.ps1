# Tenable-GUI.ps1 - the "Vulnerabilities (Tenable)..." window on the "Publish to SCCM" tab.
# Dot-sourced by SccmExtras-GUI.ps1 (same scope: it uses that screen's form, settings, lists and Start-SccmJob).
#
#   1. Find the fixes   : Tenable report without IPs -> the fix for every vulnerability (built-in, no API), or a prompt
#                         for Claude in the browser and its answer pasted back. Test the detection here, then approve.
#   2. Remediate        : the IP list (.xlsx/.csv/.nessus) -> SCCM devices -> one collection per vulnerability (pilot
#                         servers first) -> the approved fix (script application, Windows update group, or app upgrade).
#   3. Results          : before / after per server, and adding the remaining servers after the pilot.
# The engine is in TenableCore.ps1.

$script:VulnMono = New-Object Drawing.Font('Consolas', 9)
$script:VulnColors = @{
    Red = [Drawing.Color]::FromArgb(196, 43, 28); RedBg = [Drawing.Color]::FromArgb(253, 236, 234)
    Orange = [Drawing.Color]::FromArgb(176, 96, 0); Green = [Drawing.Color]::FromArgb(16, 124, 16); Gray = [Drawing.Color]::Gray
}
function Get-VulnSeverityColor([string]$Sev) {
    switch ($Sev) { 'Critical' { $script:VulnColors.Red } 'High' { [Drawing.Color]::FromArgb(202, 80, 16) } 'Medium' { $script:VulnColors.Orange } default { [Drawing.Color]::FromArgb(0, 90, 158) } }
}
# The fix the window shows for a vulnerability: the saved (approved / edited) one, else the suggested one.
function Get-VulnFixFor($Vuln) {
    $T = $script:VulnDlg
    $id = [string]$Vuln.PluginId
    if ($T.State.ContainsKey($id) -and $T.State[$id].Fix) { return $T.State[$id].Fix }
    if (-not $T.Suggested.ContainsKey($id)) {
        $prods = @($T.Products | ForEach-Object { [pscustomobject]@{ Key = $_.Key; AppName = $_.Name; Pattern = $_.Pattern; Version = $_.Version } })
        $T.Suggested[$id] = Find-VulnFix $Vuln $prods @($script:Lists.Apps | Where-Object { $_ })
    }
    $T.Suggested[$id]
}
function Get-VulnApproval([string]$Id) {
    $T = $script:VulnDlg
    if ($T.State.ContainsKey($Id)) { [string]$T.State[$Id].Status } else { '' }
}

function Show-VulnerabilitiesDialog {
    $dlg = New-Dialog 'Vulnerabilities (Tenable) - find the fix, then remediate with SCCM' 1180 800
    $T = @{ Dlg = $dlg; Vulns = @(); Suggested = @{}; State = (Read-VulnState); HostRows = @(); Matched = $null; Products = @(Get-VersionScanProducts) }
    $script:VulnDlg = $T
    $bold = New-Object Drawing.Font('Segoe UI', 9, [Drawing.FontStyle]::Bold)
    $tabs = New-Object Windows.Forms.TabControl -Property @{ Location = '12,8'; Size = '1150,704' }
    $dlg.Controls.Add($tabs); $T.Tabs = $tabs
    $pA = New-Object Windows.Forms.TabPage -Property @{ Text = '1. Find the fixes (report without IPs)' }
    $pB = New-Object Windows.Forms.TabPage -Property @{ Text = '2. Remediate (IP list + SCCM)' }
    $pC = New-Object Windows.Forms.TabPage -Property @{ Text = '3. Results (before / after)' }
    $tabs.TabPages.AddRange(@($pA, $pB, $pC))
    $mk = { param($parent, $t, $p) $c = New-Object "Windows.Forms.$t" -Property $p; $parent.Controls.Add($c); $c }

    # ============================================================ tab 1: find the fixes
    & $mk $pA Label @{ Text = 'Import the Tenable report (CSV or .nessus). Host names and IP addresses in it are not read. Each vulnerability gets a fix from the built-in library, the KB numbers in the report, or the applications this tool packages; for the rest, Copy prompt asks Claude in your browser. Nothing runs on a server until you approve the fix.'; Location = '10,6'; Size = '1124,34'; ForeColor = 'Gray' } | Out-Null
    $T.Import = & $mk $pA Button @{ Text = 'Import Tenable report...'; Location = '10,44'; Size = '170,28' }
    $T.File = & $mk $pA Label @{ Text = 'No report imported yet.'; Location = '188,50'; Size = '418,18'; AutoEllipsis = $true }
    $T.ApiSet = & $mk $pA Button @{ Text = 'Claude API...'; Location = '612,44'; Size = '110,28' }
    & $mk $pA Label @{ Text = 'Search:'; Location = '736,50'; AutoSize = $true } | Out-Null
    $T.Search = & $mk $pA TextBox @{ Location = '790,46'; Width = 226 }
    $T.ExportA = & $mk $pA Button @{ Text = 'Export CSV...'; Location = '1024,44'; Size = '110,28'; Enabled = $false }
    $T.Lv = & $mk $pA ListView @{ Location = '10,80'; Size = '1124,226'; View = 'Details'; FullRowSelect = $true; GridLines = $true; HideSelection = $false; MultiSelect = $true }
    foreach ($c in @(@('Plugin', 66), @('Vulnerability', 350), @('Severity', 70), @('CVSS', 46), @('Found', 50), @('Fix', 120), @('Confidence', 90), @('Approval', 100), @('CVE', 205))) { [void]$T.Lv.Columns.Add($c[0], $c[1]) }
    $T.Lv.ShowItemToolTips = $true
    $T.Action = & $mk $pA Label @{ Text = 'Select a vulnerability to see its fix.'; Location = '10,312'; Size = '1124,20'; Font = $bold; AutoEllipsis = $true }
    $T.Sources = & $mk $pA TextBox @{ Location = '10,334'; Size = '1124,56'; Multiline = $true; ReadOnly = $true; ScrollBars = 'Vertical'; BackColor = [Drawing.SystemColors]::Window }
    & $mk $pA Label @{ Text = 'Detection script (exit 1 = affected, exit 0 = not affected):'; Location = '10,396'; AutoSize = $true } | Out-Null
    & $mk $pA Label @{ Text = 'Fix script (runs as SYSTEM through SCCM; exit 0, or 3010 = restart needed):'; Location = '578,396'; AutoSize = $true } | Out-Null
    $T.Detect = & $mk $pA TextBox @{ Location = '10,414'; Size = '556,170'; Multiline = $true; ScrollBars = 'Both'; WordWrap = $false; Font = $script:VulnMono; AcceptsTab = $true }
    $T.Fix = & $mk $pA TextBox @{ Location = '578,414'; Size = '556,170'; Multiline = $true; ScrollBars = 'Both'; WordWrap = $false; Font = $script:VulnMono; AcceptsTab = $true }
    $T.TestHere = & $mk $pA Button @{ Text = 'Test detection on this PC'; Location = '10,590'; Size = '170,28'; Enabled = $false }
    $T.Prompt = & $mk $pA Button @{ Text = 'Copy prompt for Claude'; Location = '186,590'; Size = '160,28'; Enabled = $false }
    $T.Paste = & $mk $pA Button @{ Text = "Paste Claude's answer"; Location = '352,590'; Size = '160,28'; Enabled = $false }
    $T.Check = & $mk $pA Button @{ Text = 'Check scripts'; Location = '518,590'; Size = '110,28'; Enabled = $false }
    $T.Reset = & $mk $pA Button @{ Text = 'Back to suggested fix'; Location = '634,590'; Size = '150,28'; Enabled = $false }
    $T.AskAi = & $mk $pA Button @{ Text = 'Ask Claude (API)'; Location = '790,590'; Size = '114,28'; Enabled = $false }
    $T.Reject = & $mk $pA Button @{ Text = 'Reject'; Location = '910,590'; Size = '90,28'; Enabled = $false }
    $T.Approve = & $mk $pA Button @{ Text = 'Approve fix'; Location = '1006,590'; Size = '128,28'; Enabled = $false; Font = $bold }
    $T.Note = & $mk $pA Label @{ Text = ''; Location = '10,624'; Size = '1124,46'; ForeColor = 'Gray' }

    # ============================================================ tab 2: remediate
    & $mk $pB Label @{ Text = 'Import the list of affected servers with their IP addresses (Excel .xlsx, CSV, or the .nessus file). Match to SCCM finds each server by IP, then by name. Tick the vulnerabilities to remediate: each gets its own collection (pilot servers first) and its approved fix. This list stays on this PC.'; Location = '10,6'; Size = '1124,34'; ForeColor = 'Gray' } | Out-Null
    $T.ImportB = & $mk $pB Button @{ Text = 'Import IP list...'; Location = '10,44'; Size = '150,28' }
    $T.HostFile = & $mk $pB Label @{ Text = 'No list imported yet.'; Location = '170,50'; Size = '680,18'; AutoEllipsis = $true }
    $T.Match = & $mk $pB Button @{ Text = 'Match to SCCM'; Location = '1004,44'; Size = '130,28'; Enabled = $false }
    $T.Groups = & $mk $pB ListView @{ Location = '10,80'; Size = '1124,200'; View = 'Details'; FullRowSelect = $true; GridLines = $true; CheckBoxes = $true; HideSelection = $false; MultiSelect = $false }
    foreach ($c in @(@('Plugin', 66), @('Vulnerability', 360), @('Severity', 70), @('Servers', 60), @('In SCCM', 64), @('Not found', 70), @('Fix', 130), @('Approval', 110), @('Fix action', 170))) { [void]$T.Groups.Columns.Add($c[0], $c[1]) }
    $T.Groups.ShowItemToolTips = $true
    $T.HostsTitle = & $mk $pB Label @{ Text = 'Servers of the selected vulnerability:'; Location = '10,286'; Size = '1124,18' }
    $T.Hosts = & $mk $pB ListView @{ Location = '10,304'; Size = '1124,170'; View = 'Details'; FullRowSelect = $true; GridLines = $true }
    foreach ($c in @(@('IP address', 120), @('Name in the report', 260), @('SCCM device', 200), @('Matched by', 170), @('SCCM client', 90))) { [void]$T.Hosts.Columns.Add($c[0], $c[1]) }
    $grp = New-Object Windows.Forms.GroupBox -Property @{ Text = 'Remediate the ticked vulnerabilities'; Location = '10,480'; Size = '1124,160' }
    $pB.Controls.Add($grp)
    & $mk $grp Label @{ Text = 'Limiting collection:'; Location = '12,28'; AutoSize = $true } | Out-Null
    $T.Limit = & $mk $grp ComboBox @{ Location = '136,24'; Width = 330; DropDownStyle = 'DropDown'; AutoCompleteMode = 'SuggestAppend'; AutoCompleteSource = 'ListItems'; MaxDropDownItems = 20 }
    & $mk $grp Label @{ Text = 'Pilot: first'; Location = '490,28'; AutoSize = $true } | Out-Null
    $T.Pilot = & $mk $grp NumericUpDown @{ Location = '560,24'; Width = 56; Minimum = 0; Maximum = 500; Value = 2 }
    & $mk $grp Label @{ Text = 'server(s) of each vulnerability (0 = all at once); the rest from tab 3'; Location = '622,28'; AutoSize = $true } | Out-Null
    & $mk $grp Label @{ Text = 'Purpose:'; Location = '12,62'; AutoSize = $true } | Out-Null
    $T.Purpose = & $mk $grp ComboBox @{ Location = '136,58'; Width = 110; DropDownStyle = 'DropDownList' }
    $T.Purpose.Items.AddRange(@('Required', 'Available')); $T.Purpose.SelectedIndex = 0
    & $mk $grp Label @{ Text = 'Available, deadline, user notifications and restarts come from the Publish to SCCM tab. Script fixes are copied to <share>\VulnerabilityFixes and become an application in the console folder "Vulnerability fixes".'; Location = '260,56'; Size = '850,34'; ForeColor = 'Gray' } | Out-Null
    $T.Ticked = & $mk $grp Label @{ Text = ''; Location = '12,112'; Size = '760,36'; ForeColor = 'Gray' }
    $T.Deploy = & $mk $grp Button @{ Text = 'Create collections and deploy'; Location = '880,110'; Size = '230,34'; Enabled = $false; Font = $bold }
    $T.StatusB = & $mk $pB Label @{ Text = ''; Location = '10,648'; Size = '1124,18'; ForeColor = 'Gray' }

    # ============================================================ tab 3: results
    & $mk $pC Label @{ Text = 'Before = affected in the Tenable list. After = what SCCM reports for the fix on that server now: Fixed (the detection script says not affected), Failed, In progress, or Waiting (still after the pilot). Run a new Tenable scan to confirm.'; Location = '10,6'; Size = '1124,34'; ForeColor = 'Gray' } | Out-Null
    $T.Refresh = & $mk $pC Button @{ Text = 'Refresh from SCCM'; Location = '10,44'; Size = '150,28' }
    $T.Summary = & $mk $pC Label @{ Text = ''; Location = '170,50'; Size = '964,18'; Font = $bold }
    $T.Res = & $mk $pC ListView @{ Location = '10,80'; Size = '1124,500'; View = 'Details'; FullRowSelect = $true; GridLines = $true }
    foreach ($c in @(@('Plugin', 66), @('Vulnerability', 300), @('Server', 150), @('IP address', 110), @('Before', 120), @('After', 140), @('Error', 90), @('Collection', 130))) { [void]$T.Res.Columns.Add($c[0], $c[1]) }
    $T.Promote = & $mk $pC Button @{ Text = 'Add the remaining servers (after the pilot)...'; Location = '10,588'; Size = '290,28'; Enabled = $false }
    $T.ExportC = & $mk $pC Button @{ Text = 'Export CSV...'; Location = '306,588'; Size = '110,28'; Enabled = $false }
    $T.StatusC = & $mk $pC Label @{ Text = ''; Location = '10,624'; Size = '1124,36'; ForeColor = 'Gray' }

    $T.Close = & $mk $dlg Button @{ Text = 'Close'; Location = '1062,718'; Size = '100,30'; DialogResult = 'Cancel' }
    $dlg.CancelButton = $T.Close

    # ------------------------------------------------------------ tab 1 logic
    $script:VulnFillA = {
        $T = $script:VulnDlg
        $q = $T.Search.Text.Trim()
        $sel = if ($T.Lv.SelectedItems.Count) { [string]$T.Lv.SelectedItems[0].Tag.PluginId } else { '' }
        $T.Lv.BeginUpdate(); $T.Lv.Items.Clear()
        foreach ($v in @($T.Vulns)) {
            if ($q -and "$($v.PluginId) $($v.Name) $($v.CveText)" -notlike "*$q*") { continue }
            $f = Get-VulnFixFor $v
            $ap = Get-VulnApproval ([string]$v.PluginId)
            $it = New-Object Windows.Forms.ListViewItem([string]$v.PluginId)
            foreach ($x in @($v.Name, $v.Severity, $v.Cvss, $v.Findings, $f.Type, $f.Confidence, $(if ($ap) { $ap } else { 'Not reviewed' }), $v.CveText)) { [void]$it.SubItems.Add([string]$x) }
            $it.UseItemStyleForSubItems = $false
            $it.SubItems[2].ForeColor = Get-VulnSeverityColor $v.Severity
            $it.SubItems[6].ForeColor = switch ($f.Confidence) { 'High' { $script:VulnColors.Green } 'Medium' { $script:VulnColors.Orange } default { $script:VulnColors.Red } }
            $it.SubItems[7].ForeColor = switch ($ap) { 'Approved' { $script:VulnColors.Green } 'Rejected' { $script:VulnColors.Red } default { $script:VulnColors.Gray } }
            $it.ToolTipText = [string]$v.Synopsis
            $it.Tag = $v
            [void]$T.Lv.Items.Add($it)
            if ([string]$v.PluginId -eq $sel) { $it.Selected = $true }
        }
        $T.Lv.EndUpdate()
        $T.ExportA.Enabled = $T.Lv.Items.Count -gt 0
    }
    $script:VulnShowA = {
        $T = $script:VulnDlg
        $on = $T.Lv.SelectedItems.Count -gt 0
        foreach ($b in @($T.TestHere, $T.Prompt, $T.Paste, $T.Check, $T.Reset, $T.Reject, $T.Approve)) { $b.Enabled = $on }
        $T.AskAi.Enabled = $on -and -not ($script:AiSync -and -not $script:AiSync.Done)
        $T.AskAi.Text = if ($T.Lv.SelectedItems.Count -gt 1) { "Ask Claude ($($T.Lv.SelectedItems.Count))" } else { 'Ask Claude (API)' }
        if (-not $on) { $T.Current = $null; return }
        $v = $T.Lv.SelectedItems[0].Tag; $T.Current = $v
        $f = Get-VulnFixFor $v
        $T.Action.Text = "$($v.PluginId)  $($v.Name):  $(if ($f.Action) { $f.Action } else { 'no fix found' })"
        $lines = @(foreach ($s in $f.Sources) { "$(if ($s.Ok) { '[found]' } else { '[none] ' })  $($s.Source): $($s.Detail)" })
        if ($f.Note) { $lines += "Note: $($f.Note)" }
        if ($f.Reboot) { $lines += 'A restart is needed after the fix (SCCM restarts according to the deployment settings).' }
        $T.Sources.Text = $lines -join "`r`n"
        $T.Detect.Text = ([string]$f.Detect) -replace "(?<!`r)`n", "`r`n"
        $T.Fix.Text = ([string]$f.Fix) -replace "(?<!`r)`n", "`r`n"
        $T.Fix.ReadOnly = $f.Type -in 'Windows update', 'App upgrade'
        $T.Fix.BackColor = if ($T.Fix.ReadOnly) { [Drawing.SystemColors]::Control } else { [Drawing.SystemColors]::Window }
        if ($T.Fix.ReadOnly) { $T.Fix.Text = if ($f.Type -eq 'Windows update') { "# No script: SCCM deploys $(@($f.Kbs | ForEach-Object { "KB$_" }) -join ', ') as a software update group." } else { "# No script: SCCM deploys $(if ($f.App) { "'$($f.App)'" } else { "the new version of $($f.AppPattern -replace '\*$', '') (publish it first with option 1)" })." } }
        $ap = Get-VulnApproval ([string]$v.PluginId)
        $T.Note.Text = if ($ap -eq 'Approved') { "Approved by $($T.State[[string]$v.PluginId].ApprovedBy) on $($T.State[[string]$v.PluginId].Approved). It can be remediated in tab 2." } elseif ($ap -eq 'Rejected') { 'Rejected: it will not be remediated.' } else { 'Not reviewed yet. Read the scripts, test the detection on a server or this PC, then Approve fix.' }
        $T.Note.ForeColor = if ($ap -eq 'Approved') { $script:VulnColors.Green } else { $script:VulnColors.Gray }
    }
    $script:VulnLoadReport = {
        param([string]$Path)
        $T = $script:VulnDlg
        $r = Import-TenableReport $Path
        $T.Vulns = @($r.Vulnerabilities); $T.Suggested = @{}
        & $script:VulnFillA
        $auto = @($T.Vulns | Where-Object { (Get-VulnFixFor $_).Confidence -eq 'High' }).Count
        $T.File.Text = "$([IO.Path]::GetFileName($Path)): $($T.Vulns.Count) vulnerabilities, $($r.Findings) findings, $auto fixed automatically"
        if ($T.Lv.Items.Count) { $T.Lv.Items[0].Selected = $true }
    }
    $T.Import.Add_Click({
        $d = New-Object Windows.Forms.OpenFileDialog -Property @{ Filter = 'Tenable report (*.csv;*.nessus)|*.csv;*.nessus|All files (*.*)|*.*'; Title = 'Tenable report (export without hosts is fine)' }
        if ($d.ShowDialog() -ne 'OK') { return }
        try { & $script:VulnLoadReport $d.FileName } catch { [Windows.Forms.MessageBox]::Show("The report could not be read.`n`n$($_.Exception.Message)", 'Tenable', 'OK', 'Warning') | Out-Null }
    })
    $T.Search.Add_TextChanged({ & $script:VulnFillA })
    $T.Lv.Add_SelectedIndexChanged({ & $script:VulnShowA })
    $T.ExportA.Add_Click({ Export-ListViewCsv $script:VulnDlg.Lv "tenable-fixes-$(Get-Date -Format 'yyyyMMdd-HHmm').csv" })
    $T.Prompt.Add_Click({
        $T = $script:VulnDlg; if (-not $T.Current) { return }
        [Windows.Forms.Clipboard]::SetText((New-VulnPrompt $T.Current))
        $T.Note.Text = 'Prompt copied (no host names or IP addresses in it). Paste it into Claude in your browser, copy the whole answer, then click "Paste Claude''s answer".'
        $T.Note.ForeColor = [Drawing.SystemColors]::ControlText
    })
    $T.Paste.Add_Click({
        $T = $script:VulnDlg; if (-not $T.Current) { return }
        $txt = [Windows.Forms.Clipboard]::GetText()
        $r = Read-VulnScriptsFromText $txt
        if (-not $r.Detect -and -not $r.Fix) { [Windows.Forms.MessageBox]::Show('The clipboard has no code blocks marked detect and fix. Copy the whole answer from Claude and try again.', 'Tenable', 'OK', 'Information') | Out-Null; return }
        $T.Detect.Text = $r.Detect -replace "(?<!`r)`n", "`r`n"; $T.Fix.ReadOnly = $false; $T.Fix.BackColor = [Drawing.SystemColors]::Window
        $T.Fix.Text = $r.Fix -replace "(?<!`r)`n", "`r`n"
        $T.PastedFor = [string]$T.Current.PluginId
        $T.Action.Text = "$($T.Current.PluginId)  $($T.Current.Name):  scripts from Claude (pasted) - review them before approving"
        $T.Note.Text = 'Scripts pasted from Claude. Read them, click Check scripts and Test detection, then Approve fix.'
        $T.Note.ForeColor = $script:VulnColors.Orange
    })
    $script:VulnCheck = {
        $T = $script:VulnDlg
        $msgs = @()
        if ($T.Detect.Text.Trim()) { foreach ($p in @(Test-VulnScript $T.Detect.Text)) { $msgs += "Detection: $p" } } else { $msgs += 'Detection: the script is empty.' }
        if (-not $T.Fix.ReadOnly) { foreach ($p in @(Test-VulnScript $T.Fix.Text)) { $msgs += "Fix: $p" } }
        , $msgs
    }
    $T.Check.Add_Click({
        $T = $script:VulnDlg
        $m = & $script:VulnCheck
        $T.Note.Text = if ($m) { $m -join '  |  ' } else { 'Both scripts are valid PowerShell and use no blocked commands (restart, download, Invoke-Expression, disk or folder deletion).' }
        $T.Note.ForeColor = if ($m) { $script:VulnColors.Red } else { $script:VulnColors.Green }
    })
    $T.TestHere.Add_Click({
        $T = $script:VulnDlg
        $m = @(Test-VulnScript $T.Detect.Text)
        if ($m) { $T.Note.Text = "Not run: $($m -join '  |  ')"; $T.Note.ForeColor = $script:VulnColors.Red; return }
        $T.Note.Text = 'Running the detection script on this PC...'; $T.Note.Refresh()
        $f = Join-Path $env:TEMP ("cpt-detect-$PID.ps1")
        try {
            Set-Content -LiteralPath $f -Value $T.Detect.Text -Encoding UTF8
            $out = @(& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $f 2>&1 | ForEach-Object { "$_" })
            $code = $LASTEXITCODE
        } finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
        $what = switch ($code) { 1 { 'AFFECTED' } 0 { 'not affected' } default { "unexpected exit code $code" } }
        $T.Note.Text = "Detection on this PC ($env:COMPUTERNAME): exit $code = $what.  Output: $(($out | Select-Object -First 3) -join ' / ')"
        $T.Note.ForeColor = if ($code -in 0, 1) { [Drawing.SystemColors]::ControlText } else { $script:VulnColors.Red }
    })
    $T.Reset.Add_Click({
        $T = $script:VulnDlg; if (-not $T.Current) { return }
        $id = [string]$T.Current.PluginId
        if ($T.State.ContainsKey($id)) { $T.State.Remove($id); Write-VulnState $T.State }
        $T.Suggested.Remove($id); $T.PastedFor = ''
        & $script:VulnFillA; & $script:VulnShowA
    })
    $script:VulnApprove = {
        param([string]$Status)
        $T = $script:VulnDlg; $v = $T.Current; if (-not $v) { return }
        $id = [string]$v.PluginId
        $base = Get-VulnFixFor $v
        $fix = [pscustomobject]@{ PluginId = $id; Type = $base.Type; Action = $base.Action; Detect = $T.Detect.Text; Fix = ''; Kbs = @($base.Kbs); App = $base.App; AppPattern = $base.AppPattern
            FixedVersion = $base.FixedVersion; Reboot = [bool]$base.Reboot; Note = $base.Note; Confidence = $base.Confidence; Source = $base.Source; Sources = @(foreach ($x in $base.Sources) { $x }) }
        if (-not $T.Fix.ReadOnly) {
            $fix.Fix = $T.Fix.Text
            if ($fix.Type -in 'Manual', '') { $fix.Type = 'Script'; $fix.Action = 'Run the fix script (application in SCCM)'; $fix.Reboot = $T.Fix.Text -match 'exit\s+3010' }
            if ($T.PastedFor -eq $id) { $fix.Source = 'Claude (pasted)'; $fix.Type = 'Script'; $fix.Action = 'Run the fix script from Claude (application in SCCM)'; $fix.Reboot = $T.Fix.Text -match 'exit\s+3010' }
        }
        if ($Status -eq 'Approved') {
            $m = & $script:VulnCheck
            if ($fix.Type -eq 'Script' -and -not $fix.Fix.Trim()) { $m += 'Fix: the script is empty.' }
            if ($fix.Type -eq 'App upgrade' -and -not $fix.App) { $m += "Fix: no package of the new version in SCCM yet. Publish it with option 1, click Test connection, then approve." }
            if ($m) { [Windows.Forms.MessageBox]::Show("Not approved:`n`n$($m -join "`n")", 'Tenable', 'OK', 'Warning') | Out-Null; return }
            if (-not $script:VulnNoConfirm -and [Windows.Forms.MessageBox]::Show("Approve this fix for plugin $id?`n`n$($fix.Action)`n`nAfter approval it can be deployed to the affected servers in tab 2.", 'Tenable', 'YesNo', 'Question') -ne 'Yes') { return }
        }
        $T.State[$id] = [pscustomobject]@{ PluginId = $id; Name = $v.Name; Severity = $v.Severity; Status = $Status; Fix = $fix; ApprovedBy = "$env:USERDOMAIN\$env:USERNAME"; Approved = (Get-Date).ToString('yyyy-MM-dd HH:mm') }
        Write-VulnState $T.State
        & $script:VulnFillA; & $script:VulnShowA; & $script:VulnFillB
    }
    $T.Approve.Add_Click({ & $script:VulnApprove 'Approved' })
    $T.Reject.Add_Click({ & $script:VulnApprove 'Rejected' })

    # ------------------------------------------------------------ tab 1: Claude API (optional, AI mode)
    $T.ApiSet.Add_Click({ Show-ClaudeApiDialog })
    $script:VulnApplyAi = {
        param([string]$Id, $Fix)
        $T = $script:VulnDlg
        $T.Suggested[$Id] = $Fix
        if ($T.State.ContainsKey($Id) -and $T.State[$Id].Status -ne 'Approved') { $T.State.Remove($Id); Write-VulnState $T.State }
    }
    $T.AskAi.Add_Click({
        $T = $script:VulnDlg
        $key = Get-ClaudeApiKey
        if (-not $key) { Show-ClaudeApiDialog; $key = Get-ClaudeApiKey; if (-not $key) { return } }
        $vulns = @($T.Lv.SelectedItems | ForEach-Object { $_.Tag } | Where-Object { (Get-VulnApproval ([string]$_.PluginId)) -ne 'Approved' })
        if (-not $vulns) { $T.Note.Text = 'Approved fixes are not sent again. Click Back to suggested fix first to ask Claude about an approved one.'; return }
        $cs = Get-ClaudeSettings
        $msg = "Send $($vulns.Count) vulnerability description(s) to Claude ($($cs.Model)$(if ($cs.WebSearch) { ', with web search' }))?`n`nOnly the Tenable texts (name, CVE, synopsis, description, solution) are sent, with IP addresses and host names removed. Claude's scripts must still be reviewed, tested and approved before anything runs."
        if (-not $script:VulnNoConfirm -and [Windows.Forms.MessageBox]::Show($msg, 'Claude API', 'YesNo', 'Question') -ne 'Yes') { return }
        $script:AiSync = [hashtable]::Synchronized(@{ Done = $false; Index = 0; Total = $vulns.Count; Current = ''; Results = @{}; Errors = @{} })
        $rs = [runspacefactory]::CreateRunspace(); $rs.Open()
        $script:AiPs = [powershell]::Create(); $script:AiPs.Runspace = $rs
        [void]$script:AiPs.AddScript({
            param($CorePath, $Sync, $Vulns, $Key, $Model, $Web)
            try {
                . $CorePath
                foreach ($v in $Vulns) {
                    $Sync.Index++; $Sync.Current = "$($v.PluginId) $($v.Name)"
                    try { $Sync.Results[[string]$v.PluginId] = Invoke-ClaudeVulnFix $v $Key $Model $Web } catch { $Sync.Errors[[string]$v.PluginId] = $_.Exception.Message }
                }
            } finally { $Sync.Done = $true }
        }).AddArgument((Join-Path $PSScriptRoot 'TenableCore.ps1')).AddArgument($script:AiSync).AddArgument($vulns).AddArgument($key).AddArgument($cs.Model).AddArgument([bool]$cs.WebSearch)
        $script:AiHandle = $script:AiPs.BeginInvoke()
        $T.AskAi.Enabled = $false
        $script:AiTimer.Start()
    })
    $script:AiTimer = New-Object Windows.Forms.Timer -Property @{ Interval = 500 }
    $script:AiTimer.Add_Tick({
        $T = $script:VulnDlg; $s = $script:AiSync
        try { if ($T.Lv.IsDisposed) { $script:AiTimer.Stop(); return } } catch { return }
        if (-not $s.Done) { $T.Note.Text = "Asking Claude: $($s.Index) of $($s.Total) ($($s.Current)). This can take a minute or two each..."; $T.Note.ForeColor = [Drawing.SystemColors]::ControlText; return }
        $script:AiTimer.Stop()
        try { $script:AiPs.EndInvoke($script:AiHandle) | Out-Null; $script:AiPs.Runspace.Close(); $script:AiPs.Dispose() } catch { }
        foreach ($k in @($s.Results.Keys)) { & $script:VulnApplyAi $k $s.Results[$k] }
        & $script:VulnFillA; & $script:VulnShowA
        $err = @($s.Errors.Keys | ForEach-Object { "$_ - $($s.Errors[$_])" })
        $T.Note.Text = "Claude answered $($s.Results.Count) of $($s.Total). Read each fix, Test detection, then Approve.$(if ($err) { "  Failed: $($err -join ' | ')" })"
        $T.Note.ForeColor = if ($err) { $script:VulnColors.Red } else { $script:VulnColors.Orange }
    })

    # ------------------------------------------------------------ tab 2 logic
    $script:VulnFillB = {
        $T = $script:VulnDlg
        $rows = if ($T.Matched) { @($T.Matched) } else { @($T.HostRows) }
        $checked = @($T.Groups.CheckedItems | ForEach-Object { $_.Tag.Key })
        $T.Groups.BeginUpdate(); $T.Groups.Items.Clear()
        $groups = @($rows | Group-Object { if ($_.PluginId) { [string]$_.PluginId } else { [string]$_.Vulnerability } })
        foreach ($g in $groups) {
            $id = [string]$g.Name
            $first = $g.Group[0]
            $vuln = @($T.Vulns | Where-Object { [string]$_.PluginId -eq $id })[0]
            $st = if ($T.State.ContainsKey($id)) { $T.State[$id] } else { $null }
            $name = if ($vuln) { $vuln.Name } elseif ($st) { $st.Name } else { [string]$first.Vulnerability }
            $sev = if ($vuln) { $vuln.Severity } elseif ($st) { $st.Severity } else { '' }
            $servers = @($g.Group | ForEach-Object { if ($_.IP) { $_.IP } else { Get-ShortHostName $_.Name } } | Select-Object -Unique).Count
            $inS = if ($T.Matched) { @($g.Group | Where-Object Device | ForEach-Object Device | Select-Object -Unique).Count } else { '?' }
            $notF = if ($T.Matched) { @($g.Group | Where-Object { -not $_.Device }).Count } else { '?' }
            $ap = if ($st) { [string]$st.Status } else { 'Not reviewed' }
            $fix = if ($st -and $st.Fix) { $st.Fix } elseif ($vuln) { Get-VulnFixFor $vuln } else { $null }
            $it = New-Object Windows.Forms.ListViewItem($id)
            foreach ($x in @($name, $sev, $servers, $inS, $notF, $(if ($fix) { $fix.Type } else { 'Not analyzed' }), $ap, $(if ($fix) { $fix.Action } else { 'Import the report in tab 1' }))) { [void]$it.SubItems.Add([string]$x) }
            $it.UseItemStyleForSubItems = $false
            $it.SubItems[2].ForeColor = Get-VulnSeverityColor $sev
            $it.SubItems[7].ForeColor = if ($ap -eq 'Approved') { $script:VulnColors.Green } elseif ($ap -eq 'Rejected') { $script:VulnColors.Red } else { $script:VulnColors.Gray }
            if ($T.Matched -and $notF -gt 0) { $it.SubItems[5].ForeColor = $script:VulnColors.Red }
            $it.ToolTipText = if ($ap -ne 'Approved') { 'Approve the fix in tab 1 first.' } else { [string]$fix.Action }
            $it.Tag = [pscustomobject]@{ Key = $id; Name = $name; Severity = $sev; Rows = @($g.Group); Approved = ($ap -eq 'Approved'); Fix = $(if ($st) { $st.Fix } else { $null }) }
            if ($checked -contains $id -and $ap -eq 'Approved') { $it.Checked = $true }
            [void]$T.Groups.Items.Add($it)
        }
        $T.Groups.EndUpdate()
        & $script:VulnTickedB
    }
    $script:VulnTickedB = {
        $T = $script:VulnDlg
        $sel = @($T.Groups.CheckedItems | ForEach-Object { $_.Tag })
        $devs = @($sel | ForEach-Object { $_.Rows } | Where-Object Device | ForEach-Object Device | Select-Object -Unique).Count
        $T.Ticked.Text = if ($sel) { "$($sel.Count) vulnerability(ies) ticked, $devs SCCM device(s). Collection per vulnerability: VULN-<plugin> <name> - <date>." } else { 'Tick approved vulnerabilities to remediate them.' }
        $T.Deploy.Enabled = [bool]($sel -and $T.Matched -and $devs)
    }
    $script:VulnShowHosts = {
        $T = $script:VulnDlg
        $T.Hosts.BeginUpdate(); $T.Hosts.Items.Clear()
        if ($T.Groups.SelectedItems.Count) {
            $g = $T.Groups.SelectedItems[0].Tag
            $T.HostsTitle.Text = "Servers of plugin $($g.Key) $($g.Name):"
            foreach ($r in @($g.Rows)) {
                $it = New-Object Windows.Forms.ListViewItem([string]$r.IP)
                $dev = if ($T.Matched) { if ($r.Device) { $r.Device } else { 'Not found in SCCM' } } else { '(click Match to SCCM)' }
                foreach ($x in @($(if ($r.HostName) { $r.HostName } else { $r.Name }), $dev, $r.MatchedBy, $(if ($T.Matched -and $r.Device) { if ($r.Client) { 'Yes' } else { 'No' } } else { '' }))) { [void]$it.SubItems.Add([string]$x) }
                if ($T.Matched -and -not $r.Device) { $it.ForeColor = $script:VulnColors.Red } elseif ($T.Matched -and -not $r.Client) { $it.ForeColor = $script:VulnColors.Orange }
                [void]$T.Hosts.Items.Add($it)
            }
        }
        $T.Hosts.EndUpdate()
    }
    $script:VulnLoadHosts = {
        param([string]$Path)
        $T = $script:VulnDlg
        $T.HostRows = @(Import-VulnHostList $Path); $T.Matched = $null
        $ips = @($T.HostRows | Where-Object IP | ForEach-Object IP | Select-Object -Unique).Count
        $T.HostFile.Text = "$([IO.Path]::GetFileName($Path)): $($T.HostRows.Count) row(s), $ips IP address(es), $(@($T.HostRows | Group-Object PluginId).Count) vulnerability(ies)"
        $T.Match.Enabled = $T.HostRows.Count -gt 0
        & $script:VulnFillB
        if ($T.Groups.Items.Count) { $T.Groups.Items[0].Selected = $true }
    }
    $T.ImportB.Add_Click({
        $d = New-Object Windows.Forms.OpenFileDialog -Property @{ Filter = 'IP list (*.xlsx;*.csv;*.nessus)|*.xlsx;*.csv;*.nessus|All files (*.*)|*.*'; Title = 'Affected servers with IP addresses' }
        if ($d.ShowDialog() -ne 'OK') { return }
        try { & $script:VulnLoadHosts $d.FileName } catch { [Windows.Forms.MessageBox]::Show("The list could not be read.`n`n$($_.Exception.Message)", 'Tenable', 'OK', 'Warning') | Out-Null }
    })
    $T.Groups.Add_SelectedIndexChanged({ & $script:VulnShowHosts })
    $T.Groups.Add_ItemCheck({
        param($s, $e)
        $tag = $s.Items[$e.Index].Tag
        if ($e.NewValue -eq 'Checked' -and -not $tag.Approved) { $e.NewValue = 'Unchecked'; $script:VulnDlg.StatusB.Text = "Plugin $($tag.Key): approve its fix in tab 1 first."; $script:VulnDlg.StatusB.ForeColor = $script:VulnColors.Red }
    })
    $T.Groups.Add_ItemChecked({ & $script:VulnTickedB })
    $T.Match.Add_Click({
        $T = $script:VulnDlg
        if (-not (Assert-ListsLoaded 'Tenable')) { return }
        $T.Match.Enabled = $false; $T.StatusB.ForeColor = [Drawing.SystemColors]::ControlText
        $hosts = @($T.HostRows | ForEach-Object { [pscustomobject]@{ IP = $_.IP; Name = $_.Name; PluginId = $_.PluginId; Vulnerability = $_.Vulnerability } })
        $ok = Start-SccmJob 'VulnMatch' ([pscustomobject]@{ Hosts = $hosts }) {
            param($s)
            $T = $script:VulnDlg
            try { if ($T.Groups.IsDisposed) { return } } catch { return }
            $T.Match.Enabled = $true
            if ($s.Failure -or $null -eq $s.Result) { $T.StatusB.Text = "Match failed: $($s.Status)"; $T.StatusB.ForeColor = $script:VulnColors.Red; return }
            $T.Matched = @($s.Result)
            $nf = @($T.Matched | Where-Object { -not $_.Device }).Count
            $T.StatusB.Text = "$(@($T.Matched | Where-Object Device).Count) of $($T.Matched.Count) row(s) matched to SCCM devices$(if ($nf) { "; $nf not found (red): they have no SCCM client or another IP" })."
            & $script:VulnFillB; & $script:VulnShowHosts
        } $T.StatusB
        if (-not $ok) { $T.Match.Enabled = $true }
    })
    $T.Deploy.Add_Click({
        $T = $script:VulnDlg
        $lim = $T.Limit.Text.Trim()
        if (-not $lim -or $script:Lists.Collections -notcontains $lim) { [Windows.Forms.MessageBox]::Show('Pick the limiting collection from the dropdown.', 'Tenable', 'OK', 'Warning') | Out-Null; return }
        $items = foreach ($g in @($T.Groups.CheckedItems | ForEach-Object { $_.Tag })) {
            $devs = @($g.Rows | Where-Object Device | Group-Object Device | ForEach-Object { [pscustomobject]@{ Name = $_.Name; ResourceId = $_.Group[0].ResourceId; IP = $_.Group[0].IP } })
            if (-not $devs) { continue }
            [pscustomobject]@{ PluginId = $g.Key; Name = $g.Name; Severity = $g.Severity; Fix = $g.Fix; Devices = $devs; Pilot = [int]$T.Pilot.Value }
        }
        $items = @($items)
        if (-not $items) { return }
        $lines = @($items | ForEach-Object { "- $($_.PluginId) $($_.Name): $($_.Fix.Type), $(@($_.Devices).Count) server(s)$(if ($_.Pilot -gt 0 -and @($_.Devices).Count -gt $_.Pilot) { ", first $($_.Pilot) (pilot)" })" })
        $c = Get-Cfg
        if (-not $script:VulnNoConfirm -and [Windows.Forms.MessageBox]::Show("Create one collection per vulnerability (limited to '$lim') and deploy the approved fix as $($T.Purpose.Text), available $($dtAvail.Text)$(if ($T.Purpose.Text -eq 'Required') { ", deadline $($dtDeadline.Text)" })?`n`n$($lines -join "`n")", 'Tenable', 'YesNo', 'Question') -ne 'Yes') { return }
        $spec = [pscustomobject]@{ Items = $items; Limiting = $lim; Purpose = $T.Purpose.Text; Available = $dtAvail.Value; Deadline = $dtDeadline.Value; SuppressRestart = $c.SuppressRestart; UserNotification = $c.UserNotification }
        $T.Deploy.Enabled = $false
        $ok = Start-SccmJob 'VulnDeploy' $spec {
            param($s)
            $T = $script:VulnDlg
            try { if ($T.Groups.IsDisposed) { return } } catch { return }
            & $script:VulnTickedB
            $sum = @($s.Summary)
            $bad = @($sum | Where-Object Result -eq 'FAILED')
            $txt = @($sum | ForEach-Object { "- $($_.Product): $($_.Result)$(if ($_.Result -eq 'FAILED') { " - $($_.Reason) $($_.Fix)" } else { " - $($_.Note)" })" }) -join "`n"
            if (-not $s.Failure) { [Windows.Forms.MessageBox]::Show("$(if ($bad) { 'Finished with errors.' } else { 'Done.' })`n`n$txt`n`nFollow the result in tab 3.", 'Tenable', 'OK', $(if ($bad) { 'Warning' } else { 'Information' })) | Out-Null }
            & $script:VulnFillC $null
            $T.Tabs.SelectedIndex = 2
        } $T.StatusB $true
        if (-not $ok) { & $script:VulnTickedB }
    })

    # ------------------------------------------------------------ tab 3 logic
    $script:VulnFillC = {
        param($Rows)
        $T = $script:VulnDlg
        if ($null -eq $Rows) {   # only what this PC knows: the runs, not yet checked in SCCM
            $Rows = foreach ($r in @(Read-VulnRuns)) {
                foreach ($d in @($r.Devices)) {
                    [pscustomobject]@{ PluginId = $r.PluginId; Vulnerability = $r.Name; Server = $d.Name; IP = $d.IP; Before = 'Affected (Tenable)'
                        After = $(if (@($r.Waiting) -contains $d.Name) { 'Waiting (after pilot)' } else { 'Not checked yet' }); Error = ''; Collection = $r.Collection; RunId = $r.Id }
                }
            }
        }
        $Rows = @($Rows)
        $T.Res.BeginUpdate(); $T.Res.Items.Clear()
        foreach ($r in $Rows) {
            $it = New-Object Windows.Forms.ListViewItem([string]$r.PluginId)
            foreach ($x in @($r.Vulnerability, $r.Server, $r.IP, $r.Before, $r.After, $r.Error, $r.Collection)) { [void]$it.SubItems.Add([string]$x) }
            $it.UseItemStyleForSubItems = $false
            $it.SubItems[4].ForeColor = $script:VulnColors.Red
            $it.SubItems[5].ForeColor = switch -Wildcard ($r.After) { 'Fixed' { $script:VulnColors.Green } 'Failed' { $script:VulnColors.Red } 'Waiting*' { $script:VulnColors.Gray } 'In progress' { $script:VulnColors.Orange } default { [Drawing.SystemColors]::ControlText } }
            $it.Tag = $r
            [void]$T.Res.Items.Add($it)
        }
        $T.Res.EndUpdate()
        $fixed = @($Rows | Where-Object After -eq 'Fixed').Count; $failed = @($Rows | Where-Object After -eq 'Failed').Count; $wait = @($Rows | Where-Object { $_.After -like 'Waiting*' }).Count
        $T.Summary.Text = if ($Rows) { "$($Rows.Count) server result(s): before = all affected  |  after: $fixed fixed, $failed failed, $wait waiting for the pilot, $($Rows.Count - $fixed - $failed - $wait) other" } else { 'Nothing remediated yet.' }
        $T.Summary.ForeColor = if ($failed) { $script:VulnColors.Red } elseif ($Rows -and $fixed -eq $Rows.Count) { $script:VulnColors.Green } else { [Drawing.SystemColors]::ControlText }
        $T.ExportC.Enabled = $Rows.Count -gt 0
        $T.Promote.Enabled = $wait -gt 0
    }
    $T.Refresh.Add_Click({
        $T = $script:VulnDlg
        if (-not @(Read-VulnRuns).Count) { $T.StatusC.Text = 'Nothing remediated yet.'; return }
        $T.Refresh.Enabled = $false
        $ok = Start-SccmJob 'VulnStatus' ([pscustomobject]@{}) {
            param($s)
            $T = $script:VulnDlg
            try { if ($T.Res.IsDisposed) { return } } catch { return }
            $T.Refresh.Enabled = $true
            if ($s.Failure -or $null -eq $s.Result) { $T.StatusC.Text = "Refresh failed: $($s.Status)"; return }
            & $script:VulnFillC @($s.Result)
            $T.StatusC.Text = "Read from SCCM at $(Get-Date -Format 'HH:mm'). SCCM shows a result after the client has run the deployment and sent its state (can take an hour)."
        } $T.StatusC
        if (-not $ok) { $T.Refresh.Enabled = $true }
    })
    $T.ExportC.Add_Click({ Export-ListViewCsv $script:VulnDlg.Res "remediation-before-after-$(Get-Date -Format 'yyyyMMdd-HHmm').csv" })
    $T.Promote.Add_Click({
        $T = $script:VulnDlg
        $runs = @(Read-VulnRuns | Where-Object { @($_.Waiting).Count })
        if (-not $runs) { return }
        $lines = @($runs | ForEach-Object { "- $($_.Collection): $(@($_.Waiting).Count) more server(s)" })
        if ([Windows.Forms.MessageBox]::Show("Add the servers still waiting to their vulnerability's collection (they get the same deployment)?`n`nCheck the pilot servers' results first.`n`n$($lines -join "`n")", 'Tenable', 'YesNo', 'Question') -ne 'Yes') { return }
        $T.Promote.Enabled = $false
        $ok = Start-SccmJob 'VulnPromote' ([pscustomobject]@{ Ids = @($runs | ForEach-Object Id) }) {
            param($s)
            $T = $script:VulnDlg
            try { if ($T.Res.IsDisposed) { return } } catch { return }
            $bad = @($s.Summary | Where-Object Result -eq 'FAILED')
            $T.StatusC.Text = if ($bad) { "Some servers could not be added: $(@($bad | ForEach-Object { "$($_.Product): $($_.Reason)" }) -join '; ')" } else { 'The remaining servers were added. Click Refresh from SCCM later to see their result.' }
            & $script:VulnFillC $null
        } $T.StatusC
        if (-not $ok) { $T.Promote.Enabled = $true }
    })

    # ------------------------------------------------------------ start
    if ($script:Lists) {
        $T.Limit.Items.AddRange(@($script:Lists.Collections | Where-Object { $_ }))
        $T.Limit.Text = if ($script:Lists.Collections -contains 'All Systems') { 'All Systems' } else { [string]@($script:Lists.Collections)[0] }
    }
    # Approved fixes from earlier sessions show up in tab 1 until a report is imported.
    $T.Vulns = @($T.State.Values | Sort-Object { -$script:SeverityRank[[string]$_.Severity] }, Name | ForEach-Object {
        [pscustomobject]@{ PluginId = $_.PluginId; Name = $_.Name; Severity = $_.Severity; Cvss = ''; Findings = ''; CveText = ''; Synopsis = ''; Description = ''; Solution = ''; SeeAlso = '' } })
    if ($T.Vulns) { $T.File.Text = "$($T.Vulns.Count) reviewed vulnerability(ies) from earlier. Import a report to see all."; & $script:VulnFillA }
    & $script:VulnFillB
    & $script:VulnFillC $null
    Set-Branding $dlg 'Vulnerabilities' -FooterOnly
    if ($script:DialogProbe) { & $script:DialogProbe $dlg 'tenable'; return }
    [void]$dlg.ShowDialog((Get-OwnerForm))
}

# Claude API key, model and web search (the AI mode is optional: everything else works without it).
function Show-ClaudeApiDialog {
    $d = New-Dialog 'Claude API (optional AI mode)' 560 330
    $cs = Get-ClaudeSettings
    $add = { param($t, $p) $c = New-Object "Windows.Forms.$t" -Property $p; $d.Controls.Add($c); $c }
    & $add Label @{ Text = 'With an API key from console.anthropic.com, "Ask Claude (API)" gets the detection and fix scripts directly, without copy and paste. Only the vulnerability texts are sent, never host names or IP addresses. The key is stored encrypted for your Windows account on this PC only.'; Location = '12,10'; Size = '520,62'; ForeColor = 'Gray' } | Out-Null
    & $add Label @{ Text = 'API key:'; Location = '12,86'; AutoSize = $true } | Out-Null
    $key = & $add TextBox @{ Location = '110,82'; Width = 420; UseSystemPasswordChar = $true }
    $have = [bool](Get-ClaudeApiKey)
    $state = & $add Label @{ Text = $(if ($have) { 'A key is saved. Leave the box empty to keep it.' } else { 'No key saved yet.' }); Location = '110,108'; Size = '420,18'; ForeColor = $(if ($have) { 'DarkGreen' } else { 'Gray' }) }
    & $add Label @{ Text = 'Model:'; Location = '12,140'; AutoSize = $true } | Out-Null
    $model = & $add ComboBox @{ Location = '110,136'; Width = 200; DropDownStyle = 'DropDownList' }
    $model.Items.AddRange($script:ClaudeModels); $model.SelectedItem = $(if ($script:ClaudeModels -contains $cs.Model) { $cs.Model } else { 'claude-opus-5-5' })
    & $add Label @{ Text = 'Opus = best fixes; Sonnet / Haiku = cheaper.'; Location = '320,140'; AutoSize = $true; ForeColor = 'Gray' } | Out-Null
    $web = & $add CheckBox @{ Text = 'Let Claude search the web for the vendor''s official fix (recommended)'; Location = '110,168'; AutoSize = $true; Checked = [bool]$cs.WebSearch }
    $test = & $add Button @{ Text = 'Test key'; Location = '12,214'; Size = '90,28' }
    $remove = & $add Button @{ Text = 'Remove key'; Location = '108,214'; Size = '100,28'; Enabled = $have }
    $ok = & $add Button @{ Text = 'Save'; Location = '352,214'; Size = '86,28'; DialogResult = 'OK' }
    & $add Button @{ Text = 'Cancel'; Location = '444,214'; Size = '86,28'; DialogResult = 'Cancel' } | Out-Null
    $d.AcceptButton = $ok
    $script:ClaudeDlg = @{ Key = $key; State = $state; Model = $model }
    $test.Add_Click({
        $D = $script:ClaudeDlg
        $k = if ($D.Key.Text.Trim()) { $D.Key.Text.Trim() } else { Get-ClaudeApiKey }
        if (-not $k) { $D.State.Text = 'Type the key first.'; return }
        $D.State.Text = 'Testing...'; $D.State.ForeColor = [Drawing.SystemColors]::ControlText; $D.State.Refresh()
        try {
            $r = Invoke-ClaudeApi ([ordered]@{ model = [string]$D.Model.SelectedItem; max_tokens = 64; output_config = @{ effort = 'low' }; messages = @(@{ role = 'user'; content = 'Reply with the word OK.' }) }) $k
            $D.State.Text = "The key works ($($r.model))."; $D.State.ForeColor = [Drawing.Color]::DarkGreen
        } catch { $D.State.Text = $_.Exception.Message; $D.State.ForeColor = [Drawing.Color]::Red }
    })
    $remove.Add_Click({ Remove-ClaudeApiKey; $script:ClaudeDlg.State.Text = 'Key removed.'; $this.Enabled = $false })
    Set-Branding $d 'Claude API' -FooterOnly
    if ($script:DialogProbe) { & $script:DialogProbe $d 'claudeapi'; return }
    if ($d.ShowDialog((Get-OwnerForm)) -eq 'OK') {
        if ($key.Text.Trim()) { Save-ClaudeApiKey $key.Text.Trim() }
        Save-ClaudeSettings ([pscustomobject]@{ Model = [string]$model.SelectedItem; WebSearch = $web.Checked })
    }
}
