# Tenable-GUI.ps1 - the "Vulnerabilities (Tenable)..." window on the "Publish to SCCM" tab.
# Dot-sourced by SccmExtras-GUI.ps1 (same scope: it uses that screen's form, settings, lists and Start-SccmJob).
#
#   1. Find the fixes   : Tenable report without IPs -> the fix for every vulnerability: built-in templates, your own fix
#                         library, KBs in the report, Microsoft lookup by CVE (no key), a prompt for an AI chat in the
#                         browser (no key), or an AI API (Claude, ChatGPT, Gemini, local Ollama). Test, then approve.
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

# Settings of the vulnerability management features: SLA days and alerts, server owners, Tenable API, ManageEngine tickets.
# Keys are saved per Windows user with DPAPI (never in the settings file). Returns $true when saved.
function Show-VulnSettingsDialog($Owner) {
    $vs = Get-VulnSettings
    $f = New-Dialog 'Vulnerabilities - settings' 720 610
    $tabs = New-Object Windows.Forms.TabControl -Property @{ Location = '10,10'; Size = '684,510' }; $f.Controls.Add($tabs)
    $W = @{ F = $f; Tabs = $tabs }
    $mk = { param($parent, $t, $p) $c = New-Object "Windows.Forms.$t" -Property $p; $parent.Controls.Add($c); $c }
    $lbl = { param($parent, $text, $y, $x = 14) & $mk $parent Label @{ Text = $text; Location = "$x,$($y + 4)"; AutoSize = $true } | Out-Null }
    $gray = { param($parent, $text, $y, $h = 34) & $mk $parent Label @{ Text = $text; Location = "14,$y"; Size = "640,$h"; ForeColor = 'Gray' } | Out-Null }
    # --- SLA
    $p1 = New-Object Windows.Forms.TabPage -Property @{ Text = 'SLA and alerts' }; $tabs.TabPages.Add($p1)
    & $gray $p1 'Days to fix a vulnerability, counted from the first scan that found it. Overdue and due-soon vulnerabilities show in red/orange in tab 4 and in the alert e-mail.' 10
    $y = 54
    foreach ($s in 'Critical', 'High', 'Medium', 'Low') {
        & $lbl $p1 "$($s):" $y
        $W["Sla$s"] = & $mk $p1 NumericUpDown @{ Location = "120,$y"; Width = 70; Minimum = 1; Maximum = 730; Value = [int]$vs.Sla.$s }
        & $lbl $p1 'days' $y 196
        $y += 32
    }
    & $lbl $p1 'Due soon = within' $y; $W.Before = & $mk $p1 NumericUpDown @{ Location = "140,$y"; Width = 60; Minimum = 0; Maximum = 60; Value = [int]$vs.AlertBeforeDays }; & $lbl $p1 'days of the due date' $y 206
    $y += 40
    $W.Auto = & $mk $p1 CheckBox @{ Text = 'Send the SLA alert e-mail after every scheduled run (to the alert recipients and to each owner team)'; Location = "14,$y"; Size = '640,22'; Checked = [bool]$vs.SlaAlerts }
    & $gray $p1 'The e-mail uses the SMTP server of Settings > Reports and alerts. Only overdue and due-soon vulnerabilities are sent; nothing is sent when there are none.' ($y + 26)
    # --- owners
    $p2 = New-Object Windows.Forms.TabPage -Property @{ Text = 'Server owners' }; $tabs.TabPages.Add($p2)
    & $gray $p2 'One row per team. Servers: names or IP addresses with * wildcards, separated by ; (for example SRV-SQL*;10.1.2.*). The first matching row wins. Each team gets an e-mail with only its own servers.' 10
    $W.Grid = & $mk $p2 DataGridView @{ Location = '14,50'; Size = '646,410'; AllowUserToAddRows = $true; AllowUserToDeleteRows = $true; RowHeadersWidth = 24; AutoSizeColumnsMode = 'Fill'; BackgroundColor = [Drawing.SystemColors]::Window }
    foreach ($c in @(@('Team', 'Team', 25), @('Email', 'E-mail', 30), @('Match', 'Servers (names / IPs)', 45))) { $col = New-Object Windows.Forms.DataGridViewTextBoxColumn -Property @{ Name = $c[0]; HeaderText = $c[1]; FillWeight = $c[2] }; [void]$W.Grid.Columns.Add($col) }
    foreach ($o in @($vs.Owners)) { [void]$W.Grid.Rows.Add([string]$o.Team, [string]$o.Email, [string]$o.Match) }
    # --- Tenable API
    $p3 = New-Object Windows.Forms.TabPage -Property @{ Text = 'Tenable API' }; $tabs.TabPages.Add($p3)
    & $gray $p3 'Read the open findings straight from Tenable (tab 2: From Tenable API) instead of exporting a file, and start a rescan of fixed servers (tab 4). Use API keys of a Tenable user with read access to the scans.' 10
    & $lbl $p3 'Tenable:' 54; $W.Kind = & $mk $p3 ComboBox @{ Location = '150,54'; Width = 380; DropDownStyle = 'DropDownList' }
    $W.Kind.Items.AddRange(@('Tenable Vulnerability Management (cloud)', 'Tenable Security Center (on premises)')); $W.Kind.SelectedIndex = $(if ($vs.Tenable.Kind -eq 'sc') { 1 } else { 0 })
    & $lbl $p3 'Address:' 88; $W.TUrl = & $mk $p3 TextBox @{ Location = '150,88'; Width = 380; Text = [string]$vs.Tenable.Url }
    & $lbl $p3 'Access key:' 122; $W.Ak = & $mk $p3 TextBox @{ Location = '150,122'; Width = 380; UseSystemPasswordChar = $true }
    & $lbl $p3 'Secret key:' 156; $W.Sk = & $mk $p3 TextBox @{ Location = '150,156'; Width = 380; UseSystemPasswordChar = $true }
    $hasT = [bool](Get-VulnSecret 'tenable-access')
    & $gray $p3 $(if ($hasT) { 'Keys are saved for this Windows user (encrypted). Leave the boxes empty to keep them.' } else { 'No keys saved yet.' }) 188 18
    & $lbl $p3 'Severities:' 216
    $W.Sev = @{}; $x = 150
    foreach ($s in 'critical', 'high', 'medium', 'low') { $W.Sev[$s] = & $mk $p3 CheckBox @{ Text = (Get-Culture).TextInfo.ToTitleCase($s); Location = "$x,216"; AutoSize = $true; Checked = (@($vs.Tenable.Severities) -contains $s) }; $x += 90 }
    & $lbl $p3 'Rescan with scan ID:' 250; $W.ScanId = & $mk $p3 TextBox @{ Location = '150,250'; Width = 120; Text = [string]$vs.Tenable.ScanId }
    & $gray $p3 'Optional: the scan picked first when you click Rescan in Tenable (cloud only).' 278 18
    $W.TRemove = & $mk $p3 Button @{ Text = 'Remove saved keys'; Location = '150,310'; Size = '150,28'; Enabled = $hasT }
    $W.TRemove.Add_Click({ Remove-VulnSecret 'tenable-access'; Remove-VulnSecret 'tenable-secret'; $this.Enabled = $false; $this.Text = 'Keys removed' })
    $W.Kind.Add_SelectedIndexChanged({ $w = $script:VulnSetDlg; if ($w.Kind.SelectedIndex -eq 0 -and -not $w.TUrl.Text.Trim()) { $w.TUrl.Text = 'https://cloud.tenable.com' } elseif ($w.Kind.SelectedIndex -eq 1 -and $w.TUrl.Text -eq 'https://cloud.tenable.com') { $w.TUrl.Text = 'https://' } })
    # --- tickets
    $p4 = New-Object Windows.Forms.TabPage -Property @{ Text = 'Tickets (ServiceDesk Plus)' }; $tabs.TabPages.Add($p4)
    & $gray $p4 'ManageEngine ServiceDesk Plus: tab 4 creates one request per vulnerability with its fix, servers and SLA date. On premises: the address (https://sdp.company.local:8080) and a technician API key. Cloud: the portal address and a Zoho OAuth client (self client) with its refresh token.' 10 48
    & $lbl $p4 'Address:' 64; $W.Url = & $mk $p4 TextBox @{ Location = '170,64'; Width = 470; Text = [string]$vs.Ticket.Url }
    $W.Cloud = & $mk $p4 CheckBox @{ Text = 'ServiceDesk Plus Cloud (OAuth)'; Location = '170,94'; AutoSize = $true; Checked = [bool]$vs.Ticket.Cloud }
    & $lbl $p4 'Technician API key:' 124; $W.Key = & $mk $p4 TextBox @{ Location = '170,124'; Width = 300; UseSystemPasswordChar = $true }
    & $lbl $p4 'OAuth client ID:' 158; $W.Cid = & $mk $p4 TextBox @{ Location = '170,158'; Width = 300; Text = [string]$vs.Ticket.ClientId }
    & $lbl $p4 'Client secret:' 192; $W.Csec = & $mk $p4 TextBox @{ Location = '170,192'; Width = 300; UseSystemPasswordChar = $true }
    & $lbl $p4 'Refresh token:' 226; $W.Rt = & $mk $p4 TextBox @{ Location = '170,226'; Width = 300; UseSystemPasswordChar = $true }
    & $lbl $p4 'Zoho data center:' 260; $W.Dc = & $mk $p4 ComboBox @{ Location = '170,260'; Width = 90; DropDownStyle = 'DropDownList' }
    $W.Dc.Items.AddRange(@('com', 'eu', 'in', 'com.au', 'jp', 'ca', 'sa', 'uk', 'com.cn')); $W.Dc.SelectedItem = $(if ($vs.Ticket.Dc) { [string]$vs.Ticket.Dc } else { 'com' }); if ($W.Dc.SelectedIndex -lt 0) { $W.Dc.SelectedIndex = 0 }
    & $gray $p4 $(if (Get-VulnSecret 'sdp-key') { 'A technician API key is saved for this Windows user. Leave the key boxes empty to keep what is saved.' } elseif (Get-VulnSecret 'sdp-refresh-token') { 'An OAuth client secret and refresh token are saved for this Windows user. Leave the boxes empty to keep them.' } else { 'No key saved yet.' }) 290 18
    & $lbl $p4 'Requester:' 320; $W.Req = & $mk $p4 TextBox @{ Location = '170,320'; Width = 200; Text = [string]$vs.Ticket.Requester }
    & $lbl $p4 'Group:' 354; $W.Grp = & $mk $p4 TextBox @{ Location = '170,354'; Width = 200; Text = [string]$vs.Ticket.Group }
    & $lbl $p4 'Category:' 388; $W.Cat = & $mk $p4 TextBox @{ Location = '170,388'; Width = 200; Text = [string]$vs.Ticket.Category }
    & $lbl $p4 'Technician:' 422; $W.Tech = & $mk $p4 TextBox @{ Location = '170,422'; Width = 200; Text = [string]$vs.Ticket.Technician }
    & $gray $p4 'Names exactly as in ServiceDesk Plus; leave empty for its defaults.' 452 18
    $cloudSync = { $w = $script:VulnSetDlg; $c = $w.Cloud.Checked; $w.Key.Enabled = -not $c; foreach ($x in @($w.Cid, $w.Csec, $w.Rt, $w.Dc)) { $x.Enabled = $c } }
    $W.Cloud.Add_CheckedChanged($cloudSync)
    $W.Save = & $mk $f Button @{ Text = 'Save'; Location = '504,530'; Size = '90,30' }
    $cn = & $mk $f Button @{ Text = 'Cancel'; Location = '604,530'; Size = '90,30'; DialogResult = 'Cancel' }
    $f.CancelButton = $cn
    $script:VulnSetDlg = $W
    & $cloudSync
    $W.Save.Add_Click({
        $w = $script:VulnSetDlg; $vs = Get-VulnSettings
        $tu = $w.TUrl.Text.Trim(); $su = $w.Url.Text.Trim()
        if ($tu -and $tu -ne 'https://' -and $tu -notmatch '^https://[\w\.\-]+(:\d+)?(/.*)?$') { [Windows.Forms.MessageBox]::Show('The Tenable address must start with https://', 'Tenable', 'OK', 'Warning') | Out-Null; $w.Tabs.SelectedIndex = 2; return }
        if ($su -and $su -notmatch '^https?://[\w\.\-]+(:\d+)?(/.*)?$') { [Windows.Forms.MessageBox]::Show('The ServiceDesk Plus address must start with https://', 'Tenable', 'OK', 'Warning') | Out-Null; $w.Tabs.SelectedIndex = 3; return }
        $owners = @(foreach ($r in $w.Grid.Rows) { if ($r.IsNewRow) { continue }; $t = [string]$r.Cells['Team'].Value; if (-not $t.Trim()) { continue }; [pscustomobject]@{ Team = $t.Trim(); Email = ([string]$r.Cells['Email'].Value).Trim(); Match = ([string]$r.Cells['Match'].Value).Trim() } })
        foreach ($s in 'Critical', 'High', 'Medium', 'Low') { $vs.Sla.$s = [int]$w["Sla$s"].Value }
        $vs.AlertBeforeDays = [int]$w.Before.Value; $vs.SlaAlerts = $w.Auto.Checked; $vs.Owners = $owners
        $vs.Tenable.Kind = if ($w.Kind.SelectedIndex -eq 1) { 'sc' } else { 'io' }; $vs.Tenable.Url = $(if ($tu -eq 'https://') { '' } else { $tu }); $vs.Tenable.ScanId = $w.ScanId.Text.Trim()
        $vs.Tenable.Severities = @($w.Sev.Keys | Where-Object { $w.Sev[$_].Checked })
        $vs.Ticket.Url = $su; $vs.Ticket.Cloud = $w.Cloud.Checked; $vs.Ticket.ClientId = $w.Cid.Text.Trim(); $vs.Ticket.Dc = [string]$w.Dc.SelectedItem
        $vs.Ticket.Requester = $w.Req.Text.Trim(); $vs.Ticket.Group = $w.Grp.Text.Trim(); $vs.Ticket.Category = $w.Cat.Text.Trim(); $vs.Ticket.Technician = $w.Tech.Text.Trim()
        Save-VulnSettings $vs
        if ($w.Ak.Text.Trim()) { Save-VulnSecret 'tenable-access' $w.Ak.Text.Trim() }
        if ($w.Sk.Text.Trim()) { Save-VulnSecret 'tenable-secret' $w.Sk.Text.Trim() }
        if ($w.Key.Text.Trim()) { Save-VulnSecret 'sdp-key' $w.Key.Text.Trim() }
        if ($w.Csec.Text.Trim()) { Save-VulnSecret 'sdp-client-secret' $w.Csec.Text.Trim() }
        if ($w.Rt.Text.Trim()) { Save-VulnSecret 'sdp-refresh-token' $w.Rt.Text.Trim() }
        $w.F.DialogResult = 'OK'; $w.F.Close()
    })
    if ($script:VulnSettingsHook) { & $script:VulnSettingsHook $W }
    $ok = $f.ShowDialog($Owner) -eq 'OK'
    $f.Dispose()
    $ok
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
    $pD = New-Object Windows.Forms.TabPage -Property @{ Text = '4. Track (scans, SLA, exceptions)' }
    $tabs.TabPages.AddRange(@($pA, $pB, $pC, $pD))
    $mk = { param($parent, $t, $p) $c = New-Object "Windows.Forms.$t" -Property $p; $parent.Controls.Add($c); $c }

    # ============================================================ tab 1: find the fixes
    & $mk $pA Label @{ Text = 'Import the Tenable report (CSV or .nessus): host names and IP addresses in it are not read. Find fix looks for each fix in this order: your fix library and the built-in fixes, then free open sources (Microsoft, NVD, CISA, Tenable, web search), then free AI, then your AI API (AI settings). Nothing runs on a server until you approve the fix.'; Location = '10,4'; Size = '1124,32'; ForeColor = 'Gray' } | Out-Null
    # row 1: report, library, settings, find all
    $row1 = & $mk $pA FlowLayoutPanel @{ Location = '6,36'; Size = '1132,34'; WrapContents = $false }
    $fb = { param($panel, $text, [int]$min = 100, $more = @{}) $p = @{ Text = $text; AutoSize = $true; AutoSizeMode = 'GrowAndShrink'; MinimumSize = New-Object Drawing.Size($min, 28); Padding = New-Object Windows.Forms.Padding(6, 0, 6, 0) }; foreach ($k in $more.Keys) { $p[$k] = $more[$k] }; & $mk $panel Button $p }
    $T.Import = & $fb $row1 'Import Tenable report...' 150
    $T.File = & $mk $row1 Label @{ Text = 'No report imported yet.'; Size = '330,28'; AutoEllipsis = $true; TextAlign = 'MiddleLeft' }
    $T.FindAll = & $fb $row1 'Find fixes for all' 130 @{ Enabled = $false; Font = $bold }
    $T.Stop = & $fb $row1 'Stop' 60 @{ Visible = $false }
    $T.Lib = & $fb $row1 'Fix library...' 100
    $T.ApiSet = & $fb $row1 'AI settings...' 100
    $T.ExportA = & $fb $row1 'Export CSV...' 100 @{ Enabled = $false }
    $T.RunScripts = & $fb $row1 'SCCM Run Scripts...' 120
    # row 2: search and filters
    $row2 = & $mk $pA FlowLayoutPanel @{ Location = '6,70'; Size = '1132,30'; WrapContents = $false }
    $lbl = { param($t) & $mk $row2 Label @{ Text = $t; AutoSize = $true; Margin = New-Object Windows.Forms.Padding(6, 7, 2, 0) } | Out-Null }
    & $lbl 'Search:'; $T.Search = & $mk $row2 TextBox @{ Width = 190 }
    & $lbl 'Severity:'; $T.FSev = & $mk $row2 ComboBox @{ Width = 90; DropDownStyle = 'DropDownList' }
    $T.FSev.Items.AddRange(@('All', 'Critical', 'High', 'Medium', 'Low'))
    & $lbl 'Status:'; $T.FStat = & $mk $row2 ComboBox @{ Width = 170; DropDownStyle = 'DropDownList' }
    $T.FStat.Items.AddRange(@('All', 'No fix yet', 'Fix found, not reviewed', 'Approved', 'Rejected', 'Exploited (CISA KEV)', 'Overdue (SLA)', 'Accepted risk (exception)'))
    & $lbl 'Fix from:'; $T.FSrc = & $mk $row2 ComboBox @{ Width = 170; DropDownStyle = 'DropDownList' }
    $T.FSrc.Items.Add('All') | Out-Null
    $T.GroupFix = & $mk $row2 CheckBox @{ Text = 'Group by fix'; AutoSize = $true; Margin = New-Object Windows.Forms.Padding(12, 5, 2, 0) }
    $T.FSev.SelectedIndex = 0; $T.FStat.SelectedIndex = 0; $T.FSrc.SelectedIndex = 0
    $T.Lv = & $mk $pA ListView @{ Location = '10,102'; Size = '1124,194'; View = 'Details'; FullRowSelect = $true; GridLines = $true; HideSelection = $false; MultiSelect = $true }
    foreach ($c in @(@('Plugin', 62), @('Vulnerability', 236), @('Severity', 64), @('CVSS', 44), @('Found', 46), @('Exploited', 72), @('EPSS', 50), @('Fix', 96), @('Fix from', 108), @('Confidence', 80), @('Approval', 86), @('CVE', 80), @('SLA due', 100))) { [void]$T.Lv.Columns.Add($c[0], $c[1]) }
    $T.Lv.ShowItemToolTips = $true
    $T.Action = & $mk $pA Label @{ Text = 'Select a vulnerability to see its fix.'; Location = '10,300'; Size = '1124,18'; Font = $bold; AutoEllipsis = $true }
    $T.Sources = & $mk $pA TextBox @{ Location = '10,320'; Size = '1124,58'; Multiline = $true; ReadOnly = $true; ScrollBars = 'Vertical'; BackColor = [Drawing.SystemColors]::Window }
    & $mk $pA Label @{ Text = 'Detection script (exit 1 = affected, exit 0 = not affected):'; Location = '10,380'; AutoSize = $true } | Out-Null
    $T.Detect = & $mk $pA TextBox @{ Location = '10,400'; Size = '556,148'; Multiline = $true; ScrollBars = 'Both'; WordWrap = $false; Font = $script:VulnMono; AcceptsTab = $true }
    # Fix and rollback scripts on two tabs: the rollback puts back what the fix changed (saved by the fix on each server).
    $T.FixTabs = & $mk $pA TabControl @{ Location = '578,378'; Size = '556,170' }
    $T.FixPage = & $mk $T.FixTabs TabPage @{ Text = 'Fix script (SYSTEM; exit 0, or 3010 = restart)' }
    $T.RollPage = & $mk $T.FixTabs TabPage @{ Text = 'Rollback script (undo the fix)' }
    $T.Fix = & $mk $T.FixPage TextBox @{ Dock = 'Fill'; Multiline = $true; ScrollBars = 'Both'; WordWrap = $false; Font = $script:VulnMono; AcceptsTab = $true }
    $T.Rollback = & $mk $T.RollPage TextBox @{ Dock = 'Fill'; Multiline = $true; ScrollBars = 'Both'; WordWrap = $false; Font = $script:VulnMono; AcceptsTab = $true }
    # row A: find the fix (left). Row B: review (left) and decide (right). Buttons size to their text.
    $rowA = & $mk $pA FlowLayoutPanel @{ Location = '6,552'; Size = '1132,32'; WrapContents = $false }
    & $mk $rowA Label @{ Text = 'Find the fix:'; AutoSize = $true; Margin = New-Object Windows.Forms.Padding(4, 8, 4, 0); Font = $bold } | Out-Null
    $T.FindFix = & $fb $rowA 'Find fix (free sources first)' 190 @{ Enabled = $false; Font = $bold }
    $T.More = & $fb $rowA 'One source...' 110 @{ Enabled = $false }
    $T.Prompt = & $fb $rowA 'Copy prompt for AI chat...' 160 @{ Enabled = $false }
    $T.Paste = & $fb $rowA 'Paste AI answer' 120 @{ Enabled = $false }
    $rowB = & $mk $pA FlowLayoutPanel @{ Location = '6,586'; Size = '700,32'; WrapContents = $false }
    & $mk $rowB Label @{ Text = 'Review:'; AutoSize = $true; Margin = New-Object Windows.Forms.Padding(4, 8, 4, 0); Font = $bold } | Out-Null
    $T.Check = & $fb $rowB 'Check scripts' 100 @{ Enabled = $false }
    $T.TestHere = & $fb $rowB 'Test detection on this PC' 160 @{ Enabled = $false }
    $T.Reset = & $fb $rowB 'Back to suggested' 120 @{ Enabled = $false }
    $rowC = & $mk $pA FlowLayoutPanel @{ Location = '710,586'; Size = '428,32'; WrapContents = $false; FlowDirection = 'RightToLeft' }
    $T.Approve = & $fb $rowC 'Approve fix' 130 @{ Enabled = $false; Font = $bold }
    $T.Reject = & $fb $rowC 'Reject' 80 @{ Enabled = $false }
    $T.AsScript = & $fb $rowC 'Run as SCCM script...' 140 @{ Enabled = $false }
    $tipA = New-Object Windows.Forms.ToolTip
    $tipA.SetToolTip($T.FindFix, 'Looks for the fix of the selected vulnerabilities: free open sources first (Microsoft, NVD, CISA, Tenable, web search), then free AI, then your AI API. Change the order in AI settings.')
    $tipA.SetToolTip($T.FindAll, 'Find fix for every vulnerability that has no fix yet (in the background; you can keep working)')
    $tipA.SetToolTip($T.AsScript, 'Run this fix right away with SCCM Run Scripts (no application): the Run Scripts window opens with the detection, fix and rollback filled in.')
    $tipA.SetToolTip($T.More, 'Ask one source only: Microsoft lookup, or one AI provider')
    $tipA.SetToolTip($T.Prompt, 'Copies the question (no host names or IPs) and opens ChatGPT, Gemini, Claude or Copilot in your browser: no API key needed')
    $tipA.SetToolTip($T.Paste, 'Reads the detect and fix code blocks of the AI chat answer you copied')
    $tipA.SetToolTip($T.Lib, 'Your own fixes: save an approved fix, or share the library with colleagues (export / import)')
    $tipA.SetToolTip($T.Sources, 'The search trail: every source that was asked and what it said. Double-click a line with a link to open it.')
    $tipA.SetToolTip($T.GroupFix, 'One row per fix: vulnerabilities fixed by the same updates or the same change are approved together')
    $T.Note = & $mk $pA Label @{ Text = ''; Location = '10,622'; Size = '1124,48'; ForeColor = 'Gray' }

    # ============================================================ tab 2: remediate
    & $mk $pB Label @{ Text = 'Import the list of affected servers with their IP addresses (Excel .xlsx, CSV, or the .nessus file). Match to SCCM finds each server by IP, then by name. Tick the vulnerabilities to remediate: each gets its own collection (pilot servers first) and its approved fix. This list stays on this PC.'; Location = '10,6'; Size = '1124,34'; ForeColor = 'Gray' } | Out-Null
    $T.ImportB = & $mk $pB Button @{ Text = 'Import IP list...'; Location = '10,44'; Size = '150,28' }
    $T.HostFile = & $mk $pB Label @{ Text = 'No list imported yet.'; Location = '170,50'; Size = '330,18'; AutoEllipsis = $true }
    $rowB0 = & $mk $pB FlowLayoutPanel @{ Location = '504,40'; Size = '634,34'; WrapContents = $false; FlowDirection = 'RightToLeft' }
    $T.Match = & $fb $rowB0 'Match to SCCM' 110 @{ Enabled = $false; Font = $bold }
    $T.MwCheck = & $fb $rowB0 'Check maintenance windows' 100 @{ Enabled = $false }
    $T.Owners = & $fb $rowB0 'Email owners...' 100 @{ Enabled = $false }
    $T.FromApi = & $fb $rowB0 'From Tenable API...' 100
    $T.Groups = & $mk $pB ListView @{ Location = '10,80'; Size = '1124,200'; View = 'Details'; FullRowSelect = $true; GridLines = $true; CheckBoxes = $true; HideSelection = $false; MultiSelect = $false }
    foreach ($c in @(@('Plugin', 66), @('Vulnerability', 360), @('Severity', 70), @('Servers', 60), @('In SCCM', 64), @('Not found', 70), @('Fix', 130), @('Approval', 110), @('Fix action', 170))) { [void]$T.Groups.Columns.Add($c[0], $c[1]) }
    $T.Groups.ShowItemToolTips = $true
    $T.HostsTitle = & $mk $pB Label @{ Text = 'Servers of the selected vulnerability:'; Location = '10,286'; Size = '1124,18' }
    $T.Hosts = & $mk $pB ListView @{ Location = '10,304'; Size = '1124,170'; View = 'Details'; FullRowSelect = $true; GridLines = $true }
    foreach ($c in @(@('IP address', 110), @('Name in the report', 190), @('SCCM device', 160), @('Matched by', 100), @('SCCM client', 76), @('Owner', 110), @('Maintenance window', 370))) { [void]$T.Hosts.Columns.Add($c[0], $c[1]) }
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
    $T.UndoFix = & $mk $pC Button @{ Text = 'Roll back the selected fix(es)...'; Location = '422,588'; Size = '230,28'; Enabled = $false }
    $T.Res.MultiSelect = $true
    $T.StatusC = & $mk $pC Label @{ Text = ''; Location = '10,624'; Size = '1124,36'; ForeColor = 'Gray' }

    # ============================================================ tab 4: track (scan history, SLA, exceptions, tickets)
    & $mk $pD Label @{ Text = 'Every imported report is kept as a scan (on this PC). Compare two scans to see what was fixed, what is new and what came back. SLA due dates count from the first scan that found a vulnerability. An exception (accepted risk) stops the SLA until it expires.'; Location = '10,6'; Size = '1124,34'; ForeColor = 'Gray' } | Out-Null
    $rowD = & $mk $pD FlowLayoutPanel @{ Location = '6,40'; Size = '1132,34'; WrapContents = $false }
    & $mk $rowD Label @{ Text = 'Compare scan'; AutoSize = $true; Margin = New-Object Windows.Forms.Padding(3, 9, 3, 0) } | Out-Null
    $T.OldScan = & $mk $rowD ComboBox @{ Width = 300; DropDownStyle = 'DropDownList'; Margin = New-Object Windows.Forms.Padding(3, 5, 3, 0) }
    & $mk $rowD Label @{ Text = 'with'; AutoSize = $true; Margin = New-Object Windows.Forms.Padding(3, 9, 3, 0) } | Out-Null
    $T.NewScan = & $mk $rowD ComboBox @{ Width = 300; DropDownStyle = 'DropDownList'; Margin = New-Object Windows.Forms.Padding(3, 5, 3, 0) }
    $T.Compare = & $fb $rowD 'Compare' 90 @{ Font = $bold }
    & $mk $rowD Label @{ Text = 'Show:'; AutoSize = $true; Margin = New-Object Windows.Forms.Padding(12, 9, 3, 0) } | Out-Null
    $T.FTrack = & $mk $rowD ComboBox @{ Width = 170; DropDownStyle = 'DropDownList'; Margin = New-Object Windows.Forms.Padding(3, 5, 3, 0) }
    $T.FTrack.Items.AddRange(@('All', 'Reopened', 'New', 'Still open', 'Fixed', 'Overdue (SLA)', 'Due soon (SLA)', 'Accepted risk (exception)')); $T.FTrack.SelectedIndex = 0
    $T.TrackSum = & $mk $pD Label @{ Text = 'No scan recorded yet: import a Tenable report in tab 1 or 2.'; Location = '10,78'; Size = '1124,18'; Font = $bold }
    $T.Trk = & $mk $pD ListView @{ Location = '10,98'; Size = '1124,440'; View = 'Details'; FullRowSelect = $true; GridLines = $true; HideSelection = $false }
    foreach ($c in @(@('Plugin', 62), @('Vulnerability', 270), @('Severity', 64), @('Server', 130), @('Status', 80), @('First seen', 80), @('Days open', 66), @('SLA due', 130), @('Owner', 100), @('Exception', 90), @('Ticket', 60))) { [void]$T.Trk.Columns.Add($c[0], $c[1]) }
    $rowD2 = & $mk $pD FlowLayoutPanel @{ Location = '6,544'; Size = '1132,34'; WrapContents = $false }
    $T.Except = & $fb $rowD2 'Accept risk (exception)...' 100
    $T.Revoke = & $fb $rowD2 'Revoke exception' 100
    $T.Ticket = & $fb $rowD2 'Create ticket (ServiceDesk Plus)' 100
    $T.Rescan = & $fb $rowD2 'Rescan in Tenable...' 100
    $T.ExportD = & $fb $rowD2 'Export CSV...' 90
    $rowD3 = & $mk $pD FlowLayoutPanel @{ Location = '6,580'; Size = '1132,34'; WrapContents = $false }
    $T.Report = & $fb $rowD3 'Management report...' 100 @{ Font = $bold }
    $T.SlaNow = & $fb $rowD3 'Send SLA alert now' 100
    $T.VSettings = & $fb $rowD3 'Settings: SLA, owners, Tenable API, tickets...' 100
    $T.StatusD = & $mk $pD Label @{ Text = ''; Location = '10,620'; Size = '1124,36'; ForeColor = 'Gray' }
    $tipD = New-Object Windows.Forms.ToolTip
    $tipD.SetToolTip($T.Except, 'Accept the risk of the selected vulnerability until a date (reason and approver are required). It has no SLA while the exception is active.')
    $tipD.SetToolTip($T.Ticket, 'Creates a request in ManageEngine ServiceDesk Plus with the vulnerability, its fix, the servers and the SLA date')
    $tipD.SetToolTip($T.Rescan, 'Asks Tenable Vulnerability Management (cloud) to scan the selected servers again with one of your scans')
    $tipD.SetToolTip($T.Report, 'One HTML page for management: open vulnerabilities, overdue, exploited, fixed since the last scan, trend, mean time to fix, exceptions. No server names.')

    $T.Close = & $mk $dlg Button @{ Text = 'Close'; Location = '1062,718'; Size = '100,30'; DialogResult = 'Cancel' }
    $dlg.CancelButton = $T.Close

    # ------------------------------------------------------------ tab 1 logic
    $T.Risk = @{}; $T.Members = @{}; $T.SortCol = -1; $T.SortDesc = $false
    # The rows of tab 1: one per vulnerability, or one per fix with Group by fix. Filtered and sorted.
    $script:VulnFillA = {
        $T = $script:VulnDlg
        $q = $T.Search.Text.Trim(); $fs = [string]$T.FSev.SelectedItem; $fst = [string]$T.FStat.SelectedItem; $fsrc = [string]$T.FSrc.SelectedItem
        $sel = if ($T.Lv.SelectedItems.Count) { [string]$T.Lv.SelectedItems[0].Tag.PluginId } else { '' }
        $rows = New-Object System.Collections.ArrayList; $srcs = New-Object System.Collections.Generic.HashSet[string]
        $slaSet = Get-VulnSettings; $slaFirst = Get-VulnFirstSeen; $slaEx = @(Get-VulnExceptions)
        foreach ($v in @($T.Vulns)) {
            $id = [string]$v.PluginId
            $f = Get-VulnFixFor $v
            $ap = Get-VulnApproval $id
            $rk = $T.Risk[$id]
            $src = Get-VulnFixSourceName $f
            $due = Get-VulnDue $id ([string]$v.Severity) $slaSet $slaFirst $slaEx
            [void]$srcs.Add($src)
            if ($q -and "$($v.PluginId) $($v.Name) $($v.CveText)" -notlike "*$q*") { continue }
            if ($fs -and $fs -ne 'All' -and $v.Severity -ne $fs) { continue }
            if ($fsrc -and $fsrc -ne 'All' -and $src -ne $fsrc) { continue }
            $ok = switch ($fst) {
                'No fix yet' { $f.Type -eq 'Manual' -and -not $ap }
                'Fix found, not reviewed' { $f.Type -ne 'Manual' -and -not $ap }
                'Approved' { $ap -eq 'Approved' }
                'Rejected' { $ap -eq 'Rejected' }
                'Exploited (CISA KEV)' { $rk -and $rk.Kev }
                'Overdue (SLA)' { $due.State -eq 'Overdue' }
                'Accepted risk (exception)' { $due.State -eq 'Exception' }
                default { $true }
            }
            if (-not $ok) { continue }
            [void]$rows.Add([pscustomobject]@{ V = $v; F = $f; Ap = $ap; Rk = $rk; Src = $src; Due = $due; Key = (Get-VulnFixKey $f $id); Members = @($v) })
        }
        # Group by fix: vulnerabilities with the same fix become one row (the first is the row's vulnerability).
        $T.Members = @{}
        if ($T.GroupFix.Checked) {
            $g = New-Object System.Collections.ArrayList
            foreach ($grp in @($rows | Group-Object Key)) {
                $r = $grp.Group | Sort-Object { -$script:SeverityRank[[string]$_.V.Severity] } | Select-Object -First 1
                $r = $r.PSObject.Copy(); $r.Members = @($grp.Group | ForEach-Object { $_.V })
                if ($r.Members.Count -gt 1) { $T.Members[[string]$r.V.PluginId] = $r.Members }
                [void]$g.Add($r)
            }
            $rows = $g
        }
        # Sort: the clicked column, else risk (exploited first, then severity, then EPSS).
        $key = switch ($T.SortCol) {
            0 { { [int64]("0$($_.V.PluginId)" -replace '\D', '') } } 1 { { [string]$_.V.Name } } 2 { { $script:SeverityRank[[string]$_.V.Severity] } }
            3 { { [double]("0$($_.V.Cvss)" -replace '[^\d\.]', '') } } 4 { { [int]("0$($_.V.Findings)" -replace '\D', '') } } 5 { { [int][bool]($_.Rk -and $_.Rk.Kev) } }
            6 { { if ($_.Rk -and $null -ne $_.Rk.Epss) { [double]$_.Rk.Epss } else { -1 } } } 7 { { [string]$_.F.Type } } 8 { { [string]$_.Src } }
            9 { { [string]$_.F.Confidence } } 10 { { [string]$_.Ap } } 11 { { [string]$_.V.CveText } } 12 { { if ($null -ne $_.Due.DaysLeft) { [int]$_.Due.DaysLeft } else { 99999 } } }
            default { $null }
        }
        $sorted = if ($key) { @($rows | Sort-Object $key -Descending:$T.SortDesc) }
                  else { @($rows | Sort-Object @{ Expression = { [int][bool]($_.Rk -and $_.Rk.Kev) }; Descending = $true }, @{ Expression = { $script:SeverityRank[[string]$_.V.Severity] }; Descending = $true }, @{ Expression = { if ($_.Rk -and $null -ne $_.Rk.Epss) { [double]$_.Rk.Epss } else { -1 } }; Descending = $true }) }
        $T.Lv.BeginUpdate(); $T.Lv.Items.Clear()
        foreach ($r in $sorted) {
            $v = $r.V; $f = $r.F; $rk = $r.Rk; $n = @($r.Members).Count
            $it = New-Object Windows.Forms.ListViewItem($(if ($n -gt 1) { "$n plugins" } else { [string]$v.PluginId }))
            $name = if ($n -gt 1) { "$($v.Name)  (+$($n - 1) more with the same fix)" } else { $v.Name }
            $found = if ($n -gt 1) { (@($r.Members | ForEach-Object { [int]("0$($_.Findings)" -replace '\D', '') }) | Measure-Object -Sum).Sum } else { $v.Findings }
            $kev = if ($rk -and $rk.Kev) { if ($rk.Ransomware) { 'YES, ransomware' } else { 'YES' } } elseif ($rk) { 'no' } else { '' }
            $epss = if ($rk -and $null -ne $rk.Epss) { '{0:0.#}%' -f ($rk.Epss * 100) } else { '' }
            $cve = if ($n -gt 1) { (@($r.Members | ForEach-Object { $_.CveText } | Where-Object { $_ }) -join ', ') } else { $v.CveText }
            foreach ($x in @($name, $v.Severity, $v.Cvss, $found, $kev, $epss, $f.Type, $r.Src, $f.Confidence, $(if ($r.Ap) { $r.Ap } else { 'Not reviewed' }), $cve, $(if ($r.Due.State -eq 'Exception') { 'Exception' } else { $r.Due.Text }))) { [void]$it.SubItems.Add([string]$x) }
            if ($r.Due.State -eq 'Overdue') { $it.SubItems[12].ForeColor = $script:VulnColors.Red } elseif ($r.Due.State -eq 'Due soon') { $it.SubItems[12].ForeColor = $script:VulnColors.Orange } elseif ($r.Due.State -eq 'Exception') { $it.SubItems[12].ForeColor = $script:VulnColors.Gray }
            $it.UseItemStyleForSubItems = $false
            $it.SubItems[2].ForeColor = Get-VulnSeverityColor $v.Severity
            if ($rk -and $rk.Kev) { $it.SubItems[5].ForeColor = $script:VulnColors.Red; $it.SubItems[5].BackColor = $script:VulnColors.RedBg }
            if ($rk -and $rk.Epss -ge 0.1) { $it.SubItems[6].ForeColor = $script:VulnColors.Red }
            $it.SubItems[9].ForeColor = switch ($f.Confidence) { 'High' { $script:VulnColors.Green } 'Medium' { $script:VulnColors.Orange } default { $script:VulnColors.Red } }
            $it.SubItems[10].ForeColor = switch ($r.Ap) { 'Approved' { $script:VulnColors.Green } 'Rejected' { $script:VulnColors.Red } default { $script:VulnColors.Gray } }
            $it.ToolTipText = if ($n -gt 1) { "Same fix for: $(@($r.Members | ForEach-Object { $_.PluginId }) -join ', ')" } elseif ($rk -and $rk.Kev) { "Exploited in the wild (CISA KEV). CISA due date: $($rk.KevDue). $($v.Synopsis)" } else { [string]$v.Synopsis }
            $it.Tag = $v
            [void]$T.Lv.Items.Add($it)
            if ([string]$v.PluginId -eq $sel) { $it.Selected = $true }
        }
        $T.Lv.EndUpdate()
        # the "Fix from" filter lists the sources seen
        $cur = [string]$T.FSrc.SelectedItem
        $want = @('All') + @($srcs | Sort-Object)
        if ((@($T.FSrc.Items) -join '|') -ne ($want -join '|')) {
            $T.FSrcBusy = $true; $T.FSrc.Items.Clear(); $T.FSrc.Items.AddRange([object[]]$want)
            $T.FSrc.SelectedIndex = [Math]::Max(0, [array]::IndexOf($want, $cur)); $T.FSrcBusy = $false
        }
        $T.ExportA.Enabled = $T.Lv.Items.Count -gt 0
        $T.FindAll.Enabled = @($T.Vulns).Count -gt 0 -and -not ($script:AiSync -and -not $script:AiSync.Done)
    }
    # The vulnerabilities a click acts on: the selected rows, with all members of grouped rows.
    $script:VulnSelected = {
        $T = $script:VulnDlg
        @($T.Lv.SelectedItems | ForEach-Object { $id = [string]$_.Tag.PluginId; if ($T.Members.ContainsKey($id)) { $T.Members[$id] } else { $_.Tag } })
    }
    $script:VulnShowA = {
        $T = $script:VulnDlg
        $on = $T.Lv.SelectedItems.Count -gt 0
        foreach ($b in @($T.TestHere, $T.Prompt, $T.Paste, $T.Check, $T.Reset, $T.Reject, $T.Approve, $T.AsScript)) { $b.Enabled = $on }
        $idle = -not ($script:AiSync -and -not $script:AiSync.Done)
        $T.FindFix.Enabled = $on -and $idle; $T.More.Enabled = $on -and $idle
        $nSel = @(& $script:VulnSelected).Count
        $T.FindFix.Text = if ($nSel -gt 1) { "Find fix for $nSel (free sources first)" } else { 'Find fix (free sources first)' }
        if (-not $on) { $T.Current = $null; return }
        $v = $T.Lv.SelectedItems[0].Tag; $T.Current = $v
        $f = Get-VulnFixFor $v
        $mem = $T.Members[[string]$v.PluginId]
        $T.Action.Text = "$(if ($mem) { "$(@($mem).Count) vulnerabilities, same fix" } else { "$($v.PluginId)  $($v.Name)" }):  $(if ($f.Action) { $f.Action } else { 'no fix found' })"
        $rk = $T.Risk[[string]$v.PluginId]
        $lines = @()
        if ($rk -and $rk.Kev) { $lines += "EXPLOITED IN THE WILD (CISA KEV)$(if ($rk.Ransomware) { ', used by ransomware' }). CISA due date $($rk.KevDue): $($rk.KevAction)" }
        $lines += @(foreach ($s in $f.Sources) { "$(if ($s.Ok) { '[found]' } else { '[none] ' })  $($s.Source): $($s.Detail)" })
        if ($f.Note) { $lines += "Note: $($f.Note)" }
        if ($f.Reboot) { $lines += 'A restart is needed after the fix (SCCM restarts according to the deployment settings).' }
        if ($mem) { $lines += "Same fix: $(@($mem | ForEach-Object { "$($_.PluginId) $($_.Name)" }) -join ' | ')" }
        $T.Sources.Text = $lines -join "`r`n"
        $T.Detect.Text = ([string]$f.Detect) -replace "(?<!`r)`n", "`r`n"
        $T.Fix.Text = ([string]$f.Fix) -replace "(?<!`r)`n", "`r`n"
        $T.Fix.ReadOnly = $f.Type -in 'Windows update', 'App upgrade'
        $T.Fix.BackColor = if ($T.Fix.ReadOnly) { [Drawing.SystemColors]::Control } else { [Drawing.SystemColors]::Window }
        $T.Rollback.Text = ([string]$f.Rollback) -replace "(?<!`r)`n", "`r`n"
        $T.Rollback.ReadOnly = $f.Type -eq 'App upgrade'
        $T.Rollback.BackColor = if ($T.Rollback.ReadOnly) { [Drawing.SystemColors]::Control } else { [Drawing.SystemColors]::Window }
        if ($f.Type -eq 'App upgrade') { $T.Rollback.Text = '# No rollback script: to go back, deploy the older version of the application again.' }
        $T.RollPage.Text = if ($T.Rollback.Text.Trim() -and -not $T.Rollback.ReadOnly) { 'Rollback script (undo the fix)' } else { 'Rollback script (none yet)' }
        if ($T.Fix.ReadOnly) { $T.Fix.Text = if ($f.Type -eq 'Windows update') { "# No script: SCCM deploys $(@($f.Kbs | ForEach-Object { "KB$_" }) -join ', ') as a software update group." } else { "# No script: SCCM deploys $(if ($f.App) { "'$($f.App)'" } else { "the new version of $($f.AppPattern -replace '\*$', '') (publish it first with option 1)" })." } }
        $ap = Get-VulnApproval ([string]$v.PluginId)
        $T.Note.Text = if ($ap -eq 'Approved') { "Approved by $($T.State[[string]$v.PluginId].ApprovedBy) on $($T.State[[string]$v.PluginId].Approved). It can be remediated in tab 2." } elseif ($ap -eq 'Rejected') { 'Rejected: it will not be remediated.' } elseif ($f.Type -eq 'Manual') { 'No fix yet. Click Find fix: it asks the free sources first, then free AI, then your AI API.' } else { 'Not reviewed yet. Read the scripts, test the detection on a server or this PC, then Approve fix.' }
        $T.Note.ForeColor = if ($ap -eq 'Approved') { $script:VulnColors.Green } else { $script:VulnColors.Gray }
    }
    $script:VulnLoadReport = {
        param([string]$Path)
        $T = $script:VulnDlg
        $r = Import-TenableReport $Path
        $T.Vulns = @($r.Vulnerabilities); $T.Suggested = @{}; $T.Risk = @{}
        & $script:VulnRecordScan $Path
        # answers of earlier lookups (kept CacheDays days) for the vulnerabilities without a built-in fix
        $ai = Get-AiSettings
        $cache = Get-VulnFixCache $ai.CacheDays; $fromCache = 0
        foreach ($v in $T.Vulns) {
            $id = [string]$v.PluginId
            if ($cache.ContainsKey($id) -and (Get-VulnFixFor $v).Type -eq 'Manual') {
                $cf = $cache[$id].Fix
                $cf.Sources = @(@([pscustomobject]@{ Ok = $true; Source = 'Cache'; Detail = "found on $($cache[$id].Saved) (Find fix again to refresh)" }) + @($cf.Sources))
                $T.Suggested[$id] = $cf; $fromCache++
            }
        }
        & $script:VulnFillA
        $auto = @($T.Vulns | Where-Object { (Get-VulnFixFor $_).Type -ne 'Manual' }).Count
        $T.File.Text = "$([IO.Path]::GetFileName($Path)): $($T.Vulns.Count) vulnerabilities, $($r.Findings) findings, $auto with a fix$(if ($fromCache) { " ($fromCache from earlier searches)" })"
        if ($T.Lv.Items.Count) { $T.Lv.Items[0].Selected = $true }
        if ($ai.FreeSources -and -not $script:VulnNoNetwork) { & $script:VulnStartRisk }
    }
    $T.Lv.Add_ColumnClick({
        param($s, $e)
        $T = $script:VulnDlg
        if ($T.SortCol -eq $e.Column) { $T.SortDesc = -not $T.SortDesc } else { $T.SortCol = $e.Column; $T.SortDesc = $e.Column -in 2, 3, 4, 5, 6 }
        & $script:VulnFillA
    })
    foreach ($c in @($T.FSev, $T.FStat)) { $c.Add_SelectedIndexChanged({ & $script:VulnFillA }) }
    $T.FSrc.Add_SelectedIndexChanged({ if (-not $script:VulnDlg.FSrcBusy) { & $script:VulnFillA } })
    $T.GroupFix.Add_CheckedChanged({ & $script:VulnFillA; & $script:VulnShowA })
    $T.Sources.Add_DoubleClick({
        $tb = $script:VulnDlg.Sources
        $ln = $tb.GetLineFromCharIndex($tb.SelectionStart)
        $m = [regex]::Match([string]@($tb.Lines)[$ln], 'https?://\S+')
        if ($m.Success) { try { Start-Process $m.Value.TrimEnd('.', ',', ')') } catch { } }
    })
    $T.Import.Add_Click({
        $d = New-Object Windows.Forms.OpenFileDialog -Property @{ Filter = 'Tenable report (*.csv;*.nessus)|*.csv;*.nessus|All files (*.*)|*.*'; Title = 'Tenable report (export without hosts is fine)' }
        if ($d.ShowDialog() -ne 'OK') { return }
        try { & $script:VulnLoadReport $d.FileName } catch { [Windows.Forms.MessageBox]::Show("The report could not be read.`n`n$($_.Exception.Message)", 'Tenable', 'OK', 'Warning') | Out-Null }
    })
    $T.Search.Add_TextChanged({ & $script:VulnFillA })
    $T.Lv.Add_SelectedIndexChanged({ & $script:VulnShowA })
    $T.ExportA.Add_Click({ Export-ListViewCsv $script:VulnDlg.Lv "tenable-fixes-$(Get-Date -Format 'yyyyMMdd-HHmm').csv" })
    # Copy prompt (no API, no key): copy the question, open an AI chat in the browser, paste the answer back.
    $script:VulnCopyPrompt = {
        param([string]$Site)
        $T = $script:VulnDlg; if (-not $T.Current) { return }
        $prompt = New-VulnPrompt $T.Current
        try { [Windows.Forms.Clipboard]::SetDataObject($prompt, $true, 10, 100) }
        catch {
            # Another program holds the clipboard: show the prompt so it can be copied by hand.
            $T.Note.Text = 'The clipboard is busy (another program is using it). The prompt is shown in a window: press Ctrl+A, then Ctrl+C.'
            $T.Note.ForeColor = [Drawing.Color]::DarkOrange
            if (-not $script:VulnNoConfirm) {
                $pd = New-Dialog 'Prompt for the AI chat' 700 520
                $pt = New-Object Windows.Forms.TextBox -Property @{ Multiline = $true; ScrollBars = 'Vertical'; ReadOnly = $true; Text = ($prompt -replace "`r?`n", "`r`n"); Location = '12,12'; Size = '660,420'; Font = New-Object Drawing.Font('Consolas', 9) }
                $pd.Controls.Add($pt); $pd.Add_Shown({ $pt.SelectAll(); $pt.Focus() })
                [void]$pd.ShowDialog((Get-OwnerForm))
            }
            return
        }
        if ($Site -and $script:AiChatSites.Contains($Site)) { try { Start-Process $script:AiChatSites[$Site] } catch { } }
        $T.Note.Text = "Prompt copied (no host names or IP addresses in it).$(if ($Site) { " $Site is opening in your browser:" }) paste it there, copy the whole answer, then click Paste AI answer."
        $T.Note.ForeColor = [Drawing.SystemColors]::ControlText
    }
    $T.PromptMenu = New-Object Windows.Forms.ContextMenuStrip
    foreach ($site in @($script:AiChatSites.Keys)) { $mi = $T.PromptMenu.Items.Add("Copy and open $site"); $mi.Tag = $site; $mi.Add_Click({ & $script:VulnCopyPrompt ([string]$this.Tag) }) }
    [void]$T.PromptMenu.Items.Add('-')
    [void]$T.PromptMenu.Items.Add('Copy only (paste it into any AI chat)', $null, { & $script:VulnCopyPrompt '' })
    $T.Prompt.Add_Click({ $T = $script:VulnDlg; $T.PromptMenu.Show($T.Prompt, (New-Object Drawing.Point(0, $T.Prompt.Height))) })
    $T.Paste.Add_Click({
        $T = $script:VulnDlg; if (-not $T.Current) { return }
        $txt = ''; for ($i = 0; $i -lt 10; $i++) { try { $txt = [Windows.Forms.Clipboard]::GetText(); break } catch { Start-Sleep -Milliseconds 100 } }
        $r = Read-VulnScriptsFromText $txt
        if (-not $r.Detect -and -not $r.Fix) { [Windows.Forms.MessageBox]::Show('The clipboard has no code blocks marked detect and fix. Copy the whole answer from the AI chat and try again.', 'Tenable', 'OK', 'Information') | Out-Null; return }
        $T.Detect.Text = $r.Detect -replace "(?<!`r)`n", "`r`n"; $T.Fix.ReadOnly = $false; $T.Fix.BackColor = [Drawing.SystemColors]::Window
        $T.Fix.Text = $r.Fix -replace "(?<!`r)`n", "`r`n"
        $T.Rollback.ReadOnly = $false; $T.Rollback.BackColor = [Drawing.SystemColors]::Window
        $T.Rollback.Text = ([string]$r.Rollback) -replace "(?<!`r)`n", "`r`n"
        $T.PastedFor = [string]$T.Current.PluginId
        $T.Action.Text = "$($T.Current.PluginId)  $($T.Current.Name):  scripts from an AI chat (pasted) - review them before approving"
        $T.Note.Text = 'Scripts pasted from the AI chat. Read them, click Check scripts and Test detection, then Approve fix.'
        $T.Note.ForeColor = $script:VulnColors.Orange
    })
    $script:VulnCheck = {
        $T = $script:VulnDlg
        $msgs = @()
        if ($T.Detect.Text.Trim()) { foreach ($p in @(Test-VulnScript $T.Detect.Text)) { $msgs += "Detection: $p" } } else { $msgs += 'Detection: the script is empty.' }
        if (-not $T.Fix.ReadOnly) { foreach ($p in @(Test-VulnScript $T.Fix.Text)) { $msgs += "Fix: $p" } }
        if (-not $T.Rollback.ReadOnly -and $T.Rollback.Text.Trim()) { foreach ($p in @(Test-VulnScript $T.Rollback.Text)) { $msgs += "Rollback: $p" } }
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
        $w = New-CptWorkScript $T.Detect.Text 'cpt-detect'   # %ProgramData%\CustomizedPatchingTool\work, signed when the tool is
        $f = $w.Path
        try {
            $psArgs = @(Get-CptPowerShellArgs -NonInteractive -Bypass $w.Bypass) + @('-File', $f)
            $out = @(& powershell.exe @psArgs 2>&1 | ForEach-Object { "$_" })
            $code = $LASTEXITCODE
        } finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
        $what = switch ($code) { 1 { 'AFFECTED' } 0 { 'not affected' } default { "unexpected exit code $code" } }
        $T.Note.Text = "Detection on this PC ($env:COMPUTERNAME): exit $code = $what.  Output: $(($out | Select-Object -First 3) -join ' / ')"
        $T.Note.ForeColor = if ($code -in 0, 1) { [Drawing.SystemColors]::ControlText } else { $script:VulnColors.Red }
    })
    $T.Reset.Add_Click({
        $T = $script:VulnDlg; if (-not $T.Current) { return }
        $id = [string]$T.Current.PluginId
        foreach ($tv in @(if ($T.Members.ContainsKey($id)) { $T.Members[$id] } else { $T.Current })) {
            $tid = [string]$tv.PluginId
            if ($T.State.ContainsKey($tid)) { $T.State.Remove($tid) }
            $T.Suggested.Remove($tid)
        }
        Write-VulnState $T.State; $T.PastedFor = ''
        & $script:VulnFillA; & $script:VulnShowA
    })
    $script:VulnApprove = {
        param([string]$Status)
        $T = $script:VulnDlg; $v = $T.Current; if (-not $v) { return }
        $id = [string]$v.PluginId
        $base = Get-VulnFixFor $v
        $fix = [pscustomobject]@{ PluginId = $id; Type = $base.Type; Action = $base.Action; Detect = $T.Detect.Text; Fix = ''; Rollback = $(if ($T.Rollback.ReadOnly) { '' } else { $T.Rollback.Text }); Kbs = @($base.Kbs); App = $base.App; AppPattern = $base.AppPattern
            FixedVersion = $base.FixedVersion; Reboot = [bool]$base.Reboot; Note = $base.Note; Confidence = $base.Confidence; Source = $base.Source; Sources = @(foreach ($x in $base.Sources) { $x }) }
        if (-not $T.Fix.ReadOnly) {
            $fix.Fix = $T.Fix.Text
            if ($fix.Type -in 'Manual', '') { $fix.Type = 'Script'; $fix.Action = 'Run the fix script (application in SCCM)'; $fix.Reboot = $T.Fix.Text -match 'exit\s+3010' }
            if ($T.PastedFor -eq $id) { $fix.Source = 'AI chat (pasted)'; $fix.Type = 'Script'; $fix.Action = 'Run the fix script from the AI chat (application in SCCM)'; $fix.Reboot = $T.Fix.Text -match 'exit\s+3010' }
        }
        if ($Status -eq 'Approved') {
            $m = & $script:VulnCheck
            if ($fix.Type -eq 'Script' -and -not $fix.Fix.Trim()) { $m += 'Fix: the script is empty.' }
            if ($fix.Type -eq 'App upgrade' -and -not $fix.App) { $m += "Fix: no package of the new version in SCCM yet. Publish it with option 1, click Test connection, then approve." }
            if ($m) { [Windows.Forms.MessageBox]::Show("Not approved:`n`n$($m -join "`n")", 'Tenable', 'OK', 'Warning') | Out-Null; return }
        }
        # Group by fix: the same fix is approved (or rejected) for every vulnerability of the row.
        $targets = @(if ($T.Members.ContainsKey($id)) { $T.Members[$id] } else { $v })
        $what = if ($targets.Count -gt 1) { "$($targets.Count) vulnerabilities ($(@($targets | ForEach-Object { $_.PluginId }) -join ', '))" } else { "plugin $id" }
        if ($Status -eq 'Approved' -and -not $script:VulnNoConfirm -and [Windows.Forms.MessageBox]::Show("Approve this fix for $($what)?`n`n$($fix.Action)`n`nAfter approval it can be deployed to the affected servers in tab 2.", 'Tenable', 'YesNo', 'Question') -ne 'Yes') { return }
        foreach ($tv in $targets) {
            $tid = [string]$tv.PluginId
            $tf = $fix.PSObject.Copy(); $tf.PluginId = $tid
            $T.State[$tid] = [pscustomobject]@{ PluginId = $tid; Name = $tv.Name; Severity = $tv.Severity; Status = $Status; Fix = $tf; ApprovedBy = "$env:USERDOMAIN\$env:USERNAME"; Approved = (Get-Date).ToString('yyyy-MM-dd HH:mm') }
        }
        Write-VulnState $T.State
        & $script:VulnFillA; & $script:VulnShowA; & $script:VulnFillB
    }
    $T.Approve.Add_Click({ & $script:VulnApprove 'Approved' })
    # The reviewed fix as an SCCM Run Script (instant, no application): opens the Run Scripts window filled in.
    $script:VulnAsScript = {
        $T = $script:VulnDlg; $v = $T.Current
        if (-not $v) { return $null }
        if (-not $T.Fix.Text.Trim()) { $T.Note.Text = 'This fix has no script (Windows update or app upgrade): use tab 2 to deploy it.'; return $null }
        $st = $T.State[[string]$v.PluginId]
        @{ Name = "$($v.Name)"; Category = 'Vulnerability fix'; Source = 'Yours'; Ids = @([string]$v.PluginId | Where-Object { $_ }); Cves = @($v.Cves)
           Description = "From the Vulnerabilities window$(if ($st -and $st.Status -eq 'Approved') { " (approved by $($st.ApprovedBy))" } else { ' (not approved yet)' })."
           Detect = $T.Detect.Text; Fix = $T.Fix.Text; Rollback = $T.Rollback.Text; Reboot = ($T.Fix.Text -match 'exit\s+3010') }
    }
    $T.RunScripts.Add_Click({ Show-RunScriptsDialog })
    $T.AsScript.Add_Click({ $p = & $script:VulnAsScript; if ($p) { Show-RunScriptsDialog $p } })
    $T.Reject.Add_Click({ & $script:VulnApprove 'Rejected' })

    # ------------------------------------------------------------ tab 1: your fix library (no API)
    $T.LibMenu = New-Object Windows.Forms.ContextMenuStrip
    [void]$T.LibMenu.Items.Add('Save the selected approved fix to my library', $null, {
        $T = $script:VulnDlg; $v = $T.Current
        if (-not $v) { return }
        $st = $T.State[[string]$v.PluginId]
        if (-not $st -or $st.Status -ne 'Approved') { [Windows.Forms.MessageBox]::Show('Approve the fix first: only approved fixes go into the library.', 'Fix library', 'OK', 'Information') | Out-Null; return }
        try { $f = Save-VulnLibraryEntry $st.Fix $v; $T.Note.Text = "Saved to your fix library: $f. Next time this vulnerability gets this fix automatically (still to approve)."; $T.Note.ForeColor = $script:VulnColors.Green }
        catch { [Windows.Forms.MessageBox]::Show($_.Exception.Message, 'Fix library', 'OK', 'Warning') | Out-Null }
    })
    [void]$T.LibMenu.Items.Add('Export the library (to share)...', $null, {
        $T = $script:VulnDlg
        $d = New-Object Windows.Forms.SaveFileDialog -Property @{ Filter = 'Fix library (*.json)|*.json'; FileName = "fix-library-$(Get-Date -Format 'yyyyMMdd').json" }
        if ($d.ShowDialog() -ne 'OK') { return }
        try { $n = Export-VulnLibrary $d.FileName $T.State; $T.Note.Text = "$n fix(es) exported to $($d.FileName) (scripts only: no host names or IP addresses)."; $T.Note.ForeColor = $script:VulnColors.Green }
        catch { [Windows.Forms.MessageBox]::Show($_.Exception.Message, 'Fix library', 'OK', 'Warning') | Out-Null }
    })
    [void]$T.LibMenu.Items.Add('Import a library file...', $null, {
        $T = $script:VulnDlg
        $d = New-Object Windows.Forms.OpenFileDialog -Property @{ Filter = 'Fix library (*.json)|*.json' }
        if ($d.ShowDialog() -ne 'OK') { return }
        try {
            $r = Import-VulnLibrary $d.FileName
            $T.Suggested = @{}; & $script:VulnFillA; & $script:VulnShowA
            $T.Note.Text = "$($r.Imported) fix(es) imported. Each still needs Approve before it is used.$(if ($r.Skipped) { "  Skipped (failed the safety check): $($r.Skipped -join ' | ')" })"
            $T.Note.ForeColor = if ($r.Skipped) { $script:VulnColors.Orange } else { $script:VulnColors.Green }
        } catch { [Windows.Forms.MessageBox]::Show("Not imported: $($_.Exception.Message)", 'Fix library', 'OK', 'Warning') | Out-Null }
    })
    [void]$T.LibMenu.Items.Add('Open the library folder', $null, { New-Item -ItemType Directory -Force -Path $script:VulnLibraryPath | Out-Null; Start-Process explorer.exe $script:VulnLibraryPath })
    $T.Lib.Add_Click({ $T = $script:VulnDlg; $T.LibMenu.Show($T.Lib, (New-Object Drawing.Point(0, $T.Lib.Height))) })

    # ------------------------------------------------------------ tab 1: Find fix (free sources -> free AI -> API), one source, risk
    $T.ApiSet.Add_Click({ Show-AiSettingsDialog; & $script:VulnFillA; & $script:VulnShowA })
    $script:VulnApplyAi = {
        param([string]$Id, $Fix)
        $T = $script:VulnDlg
        $T.Suggested[$Id] = $Fix
        if ($T.State.ContainsKey($Id) -and $T.State[$Id].Status -ne 'Approved') { $T.State.Remove($Id); Write-VulnState $T.State }
    }
    # Runs a script block in a background runspace with TenableCore loaded. Returns the PowerShell object.
    $script:VulnBackground = {
        param([scriptblock]$Work, $Sync, $Data)
        $rs = [runspacefactory]::CreateRunspace(); $rs.ApartmentState = 'STA'; $rs.Open()
        $ps = [powershell]::Create(); $ps.Runspace = $rs
        $fns = @{}; foreach ($n in @('ConvertTo-AppVersion', 'Compare-AppVersion')) { $c = Get-Command $n -ErrorAction SilentlyContinue; if ($c) { $fns[$n] = $c.ScriptBlock.ToString() } }
        $paths = @{ ClaudeKeyPath = $script:ClaudeKeyPath; ClaudeSettingsPath = $script:ClaudeSettingsPath; AiSettingsPath = $script:AiSettingsPath; VulnLibraryPath = $script:VulnLibraryPath; VulnSettingsPath = $script:VulnSettingsPath; VulnScansDir = $script:VulnScansDir; TenableNoWait = [bool]$script:TenableNoWait }
        [void]$ps.AddScript({
            param($CorePath, $Fns, $Paths, $WorkText, $Sync, $Data)
            try {
                . $CorePath
                foreach ($k in $Fns.Keys) { Set-Item -Path "function:script:$k" -Value ([scriptblock]::Create($Fns[$k])) }
                foreach ($k in $Paths.Keys) { Set-Variable -Scope Script -Name $k -Value $Paths[$k] }
                & ([scriptblock]::Create($WorkText)) $Sync $Data
            } catch { $Sync.Fatal = $_.Exception.Message } finally { $Sync.Done = $true }
        }).AddArgument((Join-Path $PSScriptRoot 'TenableCore.ps1')).AddArgument($fns).AddArgument($paths).AddArgument($Work.ToString()).AddArgument($Sync).AddArgument($Data)
        $h = $ps.BeginInvoke()
        @{ Ps = $ps; Handle = $h }
    }
    # Looks up the fix of $Vulns in the background. Mode: CHAIN (free sources first), MSRC, or AI:<provider>.
    $script:VulnStartLookup = {
        param([string]$Mode, $Vulns = $null)
        $T = $script:VulnDlg
        if ($script:AiSync -and -not $script:AiSync.Done) { return }
        $list = if ($null -ne $Vulns) { @($Vulns) } else { @(& $script:VulnSelected) }
        $list = @($list | Where-Object { (Get-VulnApproval ([string]$_.PluginId)) -ne 'Approved' })
        if (-not $list) { $T.Note.Text = 'Nothing to look up: approved fixes are not looked up again (click Back to suggested first).'; return }
        $ai = Get-AiSettings
        $keys = @{}; foreach ($k in $script:AiProviders.Keys) { $keys[$k] = Get-AiApiKey $k }
        $who = 'Microsoft'
        if ($Mode -eq 'CHAIN') {
            $who = 'Find fix'
            $aiList = @(@($ai.FreeAi) | Where-Object { $_ -eq 'Ollama' -or $keys[$_] } | ForEach-Object { "$($script:AiProviders[$_].Short) (free)" })
            if ($ai.PaidApi -and $keys[$ai.PaidApi]) { $aiList += "$($script:AiProviders[$ai.PaidApi].Short) (API)" }
            $msg = "Find the fix of $($list.Count) vulnerability(ies)?`n`nOrder: your library and built-in fixes, then $(if ($ai.FreeSources) { "free sources (Microsoft, NVD, CISA, Tenable, $($ai.WebEngine) search: CVE numbers and names only), then " })$(if ($aiList) { "AI: $($aiList -join ', ') (vulnerability texts only)" } else { 'no AI (none set up in AI settings)' }).`n`nHost names and IP addresses are never sent. Every fix must still be reviewed, tested and approved."
            if (-not $script:VulnNoConfirm -and [Windows.Forms.MessageBox]::Show($msg, 'Find fix', 'YesNo', 'Question') -ne 'Yes') { return }
        } elseif ($Mode -like 'AI:*') {
            $p = $Mode.Substring(3); $ai.Provider = $p; $who = $script:AiProviders[$p].Short
            if ($p -ne 'Ollama' -and -not $keys[$p]) { Show-AiSettingsDialog; $keys[$p] = Get-AiApiKey $p; if (-not $keys[$p]) { return } }
            $where = if ($p -eq 'Ollama') { "the local model on $($ai.OllamaUrl)" } else { $script:AiProviders[$p].Name }
            $msg = "Send $($list.Count) vulnerability description(s) to $where ($($ai.Models.$p))?`n`nOnly the Tenable texts (name, CVE, synopsis, description, solution) are sent, with IP addresses and host names removed. The scripts must still be reviewed, tested and approved before anything runs."
            if (-not $script:VulnNoConfirm -and [Windows.Forms.MessageBox]::Show($msg, 'AI', 'YesNo', 'Question') -ne 'Yes') { return }
        }
        $prods = @($T.Products | ForEach-Object { [pscustomobject]@{ Key = $_.Key; AppName = $_.Name; Pattern = $_.Pattern; Version = $_.Version } })
        $script:AiSync = [hashtable]::Synchronized(@{ Done = $false; Stop = $false; Index = 0; Total = $list.Count; Current = ''; Step = ''; Results = @{}; Errors = @{}; Mode = $Mode; Who = $who; Fatal = '' })
        $data = @{ Vulns = $list; Ai = $ai; Keys = $keys; Products = $prods; Apps = @($script:Lists.Apps | Where-Object { $_ }) }
        $script:AiJob = & $script:VulnBackground {
            param($Sync, $D)
            foreach ($v in $D.Vulns) {
                if ($Sync.Stop) { break }
                $Sync.Index++; $Sync.Current = "$($v.PluginId) $($v.Name)"; $Sync.Step = ''
                $id = [string]$v.PluginId
                try {
                    $Sync.Results[$id] = switch -Wildcard ($Sync.Mode) {
                        'MSRC' { Find-MsrcFix $v }
                        'AI:*' { Invoke-AiVulnFix $v $D.Ai $D.Keys[$Sync.Mode.Substring(3)] }
                        default { Find-VulnFixChain $v $D.Ai $D.Products $D.Apps $D.Keys { param($t) $Sync.Step = $t } }
                    }
                } catch { $Sync.Errors[$id] = $_.Exception.Message }
            }
        } $script:AiSync $data
        $T.FindFix.Enabled = $false; $T.More.Enabled = $false; $T.FindAll.Enabled = $false; $T.Stop.Visible = $true; $T.Stop.Enabled = $true
        $script:AiTimer.Start()
    }
    $T.FindFix.Add_Click({ & $script:VulnStartLookup 'CHAIN' })
    $T.FindAll.Add_Click({
        $T = $script:VulnDlg
        $todo = @($T.Vulns | Where-Object { (Get-VulnFixFor $_).Type -eq 'Manual' -and -not (Get-VulnApproval ([string]$_.PluginId)) })
        if (-not $todo) { $T.Note.Text = 'Every vulnerability already has a fix (or a decision). Select one and click Find fix to look again.'; $T.Note.ForeColor = $script:VulnColors.Green; return }
        & $script:VulnStartLookup 'CHAIN' $todo
    })
    $T.Stop.Add_Click({ if ($script:AiSync) { $script:AiSync.Stop = $true; $this.Enabled = $false; $script:VulnDlg.Note.Text = 'Stopping after the current vulnerability...' } })
    # One source only: Microsoft lookup, or one AI provider.
    $T.MoreMenu = New-Object Windows.Forms.ContextMenuStrip
    $T.More.Add_Click({
        $T = $script:VulnDlg; $m = $T.MoreMenu; $m.Items.Clear()
        $mi = $m.Items.Add('Microsoft lookup (CVE -> KB, free, no key)'); $mi.Add_Click({ & $script:VulnStartLookup 'MSRC' })
        [void]$m.Items.Add('-')
        foreach ($p in $script:AiProviders.Keys) {
            $have = $p -eq 'Ollama' -or [bool](Get-AiApiKey $p)
            $mi = $m.Items.Add("Ask $($script:AiProviders[$p].Name)$(if (-not $have) { ' - no key yet' })"); $mi.Tag = $p
            $mi.Add_Click({ & $script:VulnStartLookup "AI:$($this.Tag)" })
        }
        $m.Show($T.More, (New-Object Drawing.Point(0, $T.More.Height)))
    })
    $script:AiTimer = New-Object Windows.Forms.Timer -Property @{ Interval = 400 }
    $script:AiTimer.Add_Tick({
        $T = $script:VulnDlg; $s = $script:AiSync
        try { if ($T.Lv.IsDisposed) { $script:AiTimer.Stop(); return } } catch { return }
        if (-not $s.Done) { $T.Note.Text = "$($s.Who): $($s.Index) of $($s.Total) ($($s.Current))$(if ($s.Step) { "  -  $($s.Step)" })"; $T.Note.ForeColor = [Drawing.SystemColors]::ControlText; return }
        $script:AiTimer.Stop()
        try { $script:AiJob.Ps.EndInvoke($script:AiJob.Handle) | Out-Null; $script:AiJob.Ps.Runspace.Close(); $script:AiJob.Ps.Dispose() } catch { }
        & $script:VulnApplyResults $s
    })
    # Shows the answers of a lookup, keeps the good ones in the cache, and sums up where they came from.
    $script:VulnApplyResults = {
        param($s)
        $T = $script:VulnDlg
        $keep = @{}
        foreach ($k in @($s.Results.Keys)) {
            $f = $s.Results[$k]
            & $script:VulnApplyAi $k $f
            if ($f.Type -ne 'Manual') { $keep[$k] = $f }
        }
        if ($keep.Count) { try { Save-VulnFixCache $keep } catch { } }
        $T.Stop.Visible = $false
        & $script:VulnFillA; & $script:VulnShowA
        $by = @($keep.Values | Group-Object { Get-VulnFixSourceName $_ } | ForEach-Object { "$($_.Count) from $($_.Name)" })
        $none = @($s.Results.Keys | Where-Object { -not $keep.ContainsKey($_) }).Count
        $err = @($s.Errors.Keys | ForEach-Object { "$_ - $($s.Errors[$_])" })
        $T.Note.Text = "$($s.Who): $($keep.Count) fix(es) found for $($s.Index) vulnerability(ies)$(if ($by) { " ($($by -join ', '))" })$(if ($none) { "; $none without a fix (try Copy prompt)" })$(if ($s.Stop) { '; stopped' }). Read each fix, Test detection, then Approve.$(if ($err) { "  Failed: $($err -join ' | ')" })$(if ($s.Fatal) { "  Error: $($s.Fatal)" })"
        $T.Note.ForeColor = if ($err -or $s.Fatal) { $script:VulnColors.Red } else { $script:VulnColors.Orange }
    }
    # Risk: CISA KEV and EPSS for every vulnerability (free, CVE numbers only), in the background after an import.
    $script:VulnStartRisk = {
        $T = $script:VulnDlg
        if (-not @($T.Vulns).Count) { return }
        $script:RiskSync = [hashtable]::Synchronized(@{ Done = $false; Result = $null; Fatal = '' })
        $script:RiskJob = & $script:VulnBackground { param($Sync, $D) $Sync.Result = Get-VulnRisk $D.Vulns } $script:RiskSync @{ Vulns = @($T.Vulns) }
        $script:RiskTimer.Start()
    }
    $script:RiskTimer = New-Object Windows.Forms.Timer -Property @{ Interval = 500 }
    $script:RiskTimer.Add_Tick({
        $T = $script:VulnDlg; $s = $script:RiskSync
        try { if ($T.Lv.IsDisposed) { $script:RiskTimer.Stop(); return } } catch { return }
        if (-not $s.Done) { return }
        $script:RiskTimer.Stop()
        try { $script:RiskJob.Ps.EndInvoke($script:RiskJob.Handle) | Out-Null; $script:RiskJob.Ps.Runspace.Close(); $script:RiskJob.Ps.Dispose() } catch { }
        & $script:VulnApplyRisk $s.Result $s.Fatal
    })
    $script:VulnApplyRisk = {
        param($Result, [string]$Fatal)
        $T = $script:VulnDlg
        if ($Result) { $T.Risk = $Result.Risk }
        $kev = @($T.Risk.Values | Where-Object { $_.Kev }).Count
        $T.File.Text = ($T.File.Text -replace '  \|  .*$', '') + "  |  $(if ($kev) { "$kev exploited in the wild (CISA KEV)" } else { 'none in CISA KEV' })"
        $tip = @($(if ($Result) { $Result.Errors }) + @($(if ($Fatal) { $Fatal })) | Where-Object { $_ })
        if ($tip) { $T.File.Text += ' (risk data incomplete)'; $T.Note.Text = "Risk data: $($tip -join ' | ')"; $T.Note.ForeColor = $script:VulnColors.Orange }
        & $script:VulnFillA
    }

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
            $T.OwnSet = Get-VulnSettings
            $T.HostsTitle.Text = "Servers of plugin $($g.Key) $($g.Name):"
            foreach ($r in @($g.Rows)) {
                $it = New-Object Windows.Forms.ListViewItem([string]$r.IP)
                $dev = if ($T.Matched) { if ($r.Device) { $r.Device } else { 'Not found in SCCM' } } else { '(click Match to SCCM)' }
                $own = Get-VulnOwner ([string]$(if ($r.HostName) { $r.HostName } else { $r.Name })) ([string]$r.IP) $T.OwnSet
                $mw = if ($r.Device -and $T.Mw.ContainsKey([string]$r.Device)) { $T.Mw[[string]$r.Device] } else { '' }
                foreach ($x in @($(if ($r.HostName) { $r.HostName } else { $r.Name }), $dev, $r.MatchedBy, $(if ($T.Matched -and $r.Device) { if ($r.Client) { 'Yes' } else { 'No' } } else { '' }), $(if ($own) { $own.Team } else { '' }), $mw)) { [void]$it.SubItems.Add([string]$x) }
                if ($T.Matched -and -not $r.Device) { $it.ForeColor = $script:VulnColors.Red } elseif ($T.Matched -and -not $r.Client) { $it.ForeColor = $script:VulnColors.Orange }
                [void]$T.Hosts.Items.Add($it)
            }
        }
        $T.Hosts.EndUpdate()
    }
    $script:VulnLoadHosts = {
        param([string]$Path)
        $T = $script:VulnDlg
        $T.HostRows = @(Import-VulnHostList $Path); $T.Matched = $null; $T.Mw = @{}
        & $script:VulnRecordScan $Path
        $ips = @($T.HostRows | Where-Object IP | ForEach-Object IP | Select-Object -Unique).Count
        $T.HostFile.Text = "$([IO.Path]::GetFileName($Path)): $($T.HostRows.Count) row(s), $ips IP address(es), $(@($T.HostRows | Group-Object PluginId).Count) vulnerability(ies)"
        $T.Match.Enabled = $T.HostRows.Count -gt 0; $T.Owners.Enabled = $T.HostRows.Count -gt 0; $T.MwCheck.Enabled = $false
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
            $T.Matched = @($s.Result); $T.MwCheck.Enabled = @($T.Matched | Where-Object Device).Count -gt 0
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
        $allDev = @($items | ForEach-Object { $_.Devices } | ForEach-Object Name | Select-Object -Unique)
        if ($T.Purpose.Text -eq 'Required') {
            if (-not $T.Mw.Count) { $lines += ''; $lines += 'Maintenance windows not checked (Check maintenance windows): servers without a window install at the deadline at any hour.' }
            else { $noMw = @($allDev | Where-Object { $T.Mw[$_] -like 'No maintenance window*' }); if ($noMw) { $lines += ''; $lines += "WARNING: $($noMw.Count) server(s) have no maintenance window and install at the deadline at any hour: $(@($noMw | Select-Object -First 10) -join ', ')$(if ($noMw.Count -gt 10) { ', ...' })" } }
        }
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
                        After = $(if ($r.Status -eq 'Rolled back') { 'Rolled back' } elseif (@($r.Waiting) -contains $d.Name) { 'Waiting (after pilot)' } else { 'Not checked yet' }); Error = ''; Collection = $r.Collection; RunId = $r.Id }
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
    # Rollback: the runs of the selected rows that have an approved fix with a rollback script.
    $script:VulnRollbackItems = {
        $T = $script:VulnDlg
        $ids = @($T.Res.SelectedItems | ForEach-Object { [string]$_.Tag.RunId } | Where-Object { $_ } | Select-Object -Unique)
        @(foreach ($r in @(Read-VulnRuns | Where-Object { $ids -contains $_.Id -and $_.Status -ne 'Rolled back' })) {
            $st = $T.State[[string]$r.PluginId]
            if (-not $st -or -not $st.Fix -or -not ([string]$st.Fix.Rollback).Trim()) { continue }
            [pscustomobject]@{ RunId = $r.Id; PluginId = [string]$r.PluginId; Name = $r.Name; Collection = $r.Collection; Rollback = [string]$st.Fix.Rollback; Detect = [string]$st.Fix.Detect; Reboot = [bool]$st.Fix.Reboot }
        })
    }
    $T.Res.Add_SelectedIndexChanged({ $T = $script:VulnDlg; $T.UndoFix.Enabled = @(& $script:VulnRollbackItems).Count -gt 0 })
    $T.UndoFix.Add_Click({
        $T = $script:VulnDlg
        $items = @(& $script:VulnRollbackItems)
        if (-not $items) { $T.StatusC.Text = 'The selected rows have no fix with a rollback script.'; return }
        $lines = @($items | ForEach-Object { "- $($_.PluginId) $($_.Name) on '$($_.Collection)'" })
        if (-not $script:VulnNoConfirm -and [Windows.Forms.MessageBox]::Show("Roll back these fixes?`n`nThe fix deployment is removed from the collection, and the rollback script is deployed to the same servers as Required (now). The servers become affected again.`n`n$($lines -join "`n")", 'Tenable', 'YesNo', 'Warning') -ne 'Yes') { return }
        $c = Get-Cfg
        $T.UndoFix.Enabled = $false
        $ok = Start-SccmJob 'VulnRollback' ([pscustomobject]@{ Items = $items; SuppressRestart = $c.SuppressRestart; UserNotification = $c.UserNotification }) {
            param($s)
            $T = $script:VulnDlg
            try { if ($T.Res.IsDisposed) { return } } catch { return }
            $bad = @($s.Summary | Where-Object Result -eq 'FAILED')
            $T.StatusC.Text = if ($bad) { "Rollback failed for: $(@($bad | ForEach-Object { "$($_.Product): $($_.Reason)" }) -join '; ')" } else { 'Rollback deployed. Click Refresh from SCCM later; run a new Tenable scan to confirm.' }
            & $script:VulnFillC $null
        } $T.StatusC
        if (-not $ok) { $T.UndoFix.Enabled = $true }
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

    # ------------------------------------------------------------ tab 2: owners, maintenance windows, Tenable API
    $T.Mw = @{}
    $T.MwCheck.Add_Click({
        $T = $script:VulnDlg
        $names = @($T.Matched | Where-Object Device | ForEach-Object Device | Select-Object -Unique)
        if (-not $names) { return }
        $T.MwCheck.Enabled = $false
        $ok = Start-SccmJob 'VulnMwCheck' ([pscustomobject]@{ Names = $names }) {
            param($s)
            $T = $script:VulnDlg
            try { if ($T.Hosts.IsDisposed) { return } } catch { return }
            $T.MwCheck.Enabled = $true
            if ($s.Failure -or $null -eq $s.Result) { $T.StatusB.Text = "Maintenance window check failed: $($s.Status)"; $T.StatusB.ForeColor = $script:VulnColors.Red; return }
            $T.Mw = @{}; foreach ($r in @($s.Result)) { $T.Mw[[string]$r.Name] = Format-VulnMw $r }
            $no = @($T.Mw.Values | Where-Object { $_ -like 'No maintenance window*' }).Count
            $T.StatusB.Text = "Maintenance windows read for $($T.Mw.Count) server(s)$(if ($no) { "; $no without a window (a required deployment installs there at the deadline, any hour)" })."
            $T.StatusB.ForeColor = if ($no) { $script:VulnColors.Orange } else { $script:VulnColors.Green }
            & $script:VulnShowHosts
        } $T.StatusB
        if (-not $ok) { $T.MwCheck.Enabled = $true }
    })
    $T.Owners.Add_Click({
        $T = $script:VulnDlg
        $vs = Get-VulnSettings
        if (-not @($vs.Owners).Count) { $T.StatusB.Text = 'No owners yet: add the teams and their servers in tab 4 > Settings > Server owners.'; $T.StatusB.ForeColor = $script:VulnColors.Red; return }
        $prev = @(Send-VulnOwnerMails $T.HostRows $T.Vulns $vs -WhatIf)
        $mails = @($prev | Where-Object { $_ -isnot [string] })
        if (-not $mails) { $T.StatusB.Text = "Nothing to send: $(@($prev) -join ' ')"; return }
        if (-not $script:VulnNoConfirm -and [Windows.Forms.MessageBox]::Show("E-mail each team the list of its servers and their vulnerabilities?`n`n$(@($mails | ForEach-Object { "- $($_.To): $($_.Subject)" }) -join "`n")$(@($prev | Where-Object { $_ -is [string] } | ForEach-Object { "`n$_" }))", 'Tenable', 'YesNo', 'Question') -ne 'Yes') { return }
        $T.Dlg.Cursor = 'WaitCursor'
        try { $res = @(Send-VulnOwnerMails $T.HostRows $T.Vulns $vs) } finally { $T.Dlg.Cursor = 'Default' }
        $T.StatusB.Text = $res -join '; '
        $T.StatusB.ForeColor = if ($res -match 'FAILED') { $script:VulnColors.Red } else { $script:VulnColors.Green }
    })
    $T.FromApi.Add_Click({
        $T = $script:VulnDlg
        $vs = Get-VulnSettings
        if (-not (Get-VulnSecret 'tenable-access')) { $T.StatusB.Text = 'Set the Tenable API keys first: tab 4 > Settings > Tenable API.'; $T.StatusB.ForeColor = $script:VulnColors.Red; return }
        if (-not $script:VulnNoConfirm -and [Windows.Forms.MessageBox]::Show("Read the open findings ($(@($vs.Tenable.Severities) -join ', ')) from $(if ($vs.Tenable.Kind -eq 'sc') { 'Tenable Security Center' } else { 'Tenable Vulnerability Management' }) ($($vs.Tenable.Url))?`n`nThey fill tab 1 and tab 2 like an exported report. Large environments can take a few minutes.", 'Tenable', 'YesNo', 'Question') -ne 'Yes') { return }
        $out = Join-Path $script:VulnScansDir "tenable-api-$(Get-Date -Format 'yyyyMMdd-HHmmss').csv"
        New-Item -ItemType Directory -Force -Path $script:VulnScansDir | Out-Null
        $sync = [hashtable]::Synchronized(@{ Done = $false; Status = 'Starting...'; Result = $null; Fatal = '' })
        $T.FromApi.Enabled = $false
        $T.ApiJob = & $script:VulnBackground {
            param($Sync, $Data)
            $Sync.Result = Import-TenableFromApi $Data.Out { param($t) $Sync.Status = $t }
        } $sync @{ Out = $out }
        $T.ApiSync = $sync
        $tm = New-Object Windows.Forms.Timer -Property @{ Interval = 700 }
        $tm.Add_Tick({
            $T = $script:VulnDlg; $s = $T.ApiSync
            try { if ($T.Hosts.IsDisposed) { $this.Stop(); return } } catch { $this.Stop(); return }
            $T.StatusB.Text = $s.Status; $T.StatusB.ForeColor = [Drawing.SystemColors]::ControlText
            if (-not $s.Done) { return }
            $this.Stop(); $this.Dispose(); $T.FromApi.Enabled = $true
            try { $T.ApiJob.Ps.EndInvoke($T.ApiJob.Handle) } catch { }; try { $T.ApiJob.Ps.Runspace.Dispose(); $T.ApiJob.Ps.Dispose() } catch { }
            if ($s.Fatal -or -not $s.Result) { $T.StatusB.Text = "Tenable API: $($s.Fatal)"; $T.StatusB.ForeColor = $script:VulnColors.Red; return }
            try { & $script:VulnLoadReport $s.Result.File; & $script:VulnLoadHosts $s.Result.File; $T.StatusB.Text = "Tenable API: $($s.Result.Findings) open finding(s) read into tab 1 and tab 2."; $T.StatusB.ForeColor = $script:VulnColors.Green }
            catch { $T.StatusB.Text = "Tenable API: the findings could not be read: $($_.Exception.Message)"; $T.StatusB.ForeColor = $script:VulnColors.Red }
        })
        $tm.Start()
    })

    # ------------------------------------------------------------ tab 4 logic (track)
    $script:VulnScanLabel = { param($s) "$($s.Date)  $($s.File)  ($($s.Findings) findings$(if ($s.HostLevel) { ", $($s.Hosts) servers" }))" }
    # Records an imported report as a scan (once per file) and refreshes tab 4.
    $script:VulnRecordScan = {
        param([string]$Path)
        $T = $script:VulnDlg
        try { $null = Add-VulnScan $Path } catch { $T.StatusD.Text = "This report was not recorded as a scan: $($_.Exception.Message)" }
        & $script:VulnFillScans
    }
    $script:VulnFillScans = {
        $T = $script:VulnDlg
        $idx = @(Get-VulnScanIndex)
        $T.ScanIdx = $idx
        foreach ($cb in @($T.OldScan, $T.NewScan)) { $cb.Items.Clear(); foreach ($s in $idx) { [void]$cb.Items.Add((& $script:VulnScanLabel $s)) } }
        if ($idx.Count) { $T.NewScan.SelectedIndex = $idx.Count - 1; $T.OldScan.SelectedIndex = [Math]::Max(0, $idx.Count - 2); & $script:VulnCompare }
    }
    $script:VulnCompare = {
        $T = $script:VulnDlg
        if ($T.OldScan.SelectedIndex -lt 0 -or $T.NewScan.SelectedIndex -lt 0) { return }
        $o = $T.ScanIdx[$T.OldScan.SelectedIndex]; $n = $T.ScanIdx[$T.NewScan.SelectedIndex]
        try { $T.Cmp = Compare-VulnScans $o.Id $n.Id } catch { $T.TrackSum.Text = "Compare failed: $($_.Exception.Message)"; return }
        $T.VSet = Get-VulnSettings; $T.First = Get-VulnFirstSeen; $T.Ex = @(Get-VulnExceptions); $T.Tickets = Get-VulnTickets
        $c = $T.Cmp.Counts
        $T.TrackSum.Text = if ($o.Id -eq $n.Id) { "Scan $($n.Date): $(@($T.Cmp.Rows).Count) open finding(s). Import a newer report to compare." } else { "$($o.Date) -> $($n.Date): $($c.Fixed) fixed, $($c.Open) still open, $($c.New) new, $($c.Reopened) reopened$(if (-not $T.Cmp.PerHost) { ' (per vulnerability: one of the scans has no servers)' })$(if ($null -ne ($m = Get-VulnMttr)) { ".  Mean days to fix: $m" })" }
        & $script:VulnFillD
    }
    $script:VulnFillD = {
        $T = $script:VulnDlg
        if (-not $T.Cmp) { return }
        $f = [string]$T.FTrack.SelectedItem
        $T.Trk.BeginUpdate(); $T.Trk.Items.Clear()
        foreach ($r in @($T.Cmp.Rows)) {
            $d = if ($r.Status -eq 'Fixed') { $null } else { Get-VulnDue ([string]$r.PluginId) ([string]$r.Severity) $T.VSet $T.First $T.Ex }
            $ex = Get-VulnActiveException ([string]$r.PluginId) $T.Ex
            $ok = switch ($f) {
                'Overdue (SLA)' { $d -and $d.State -eq 'Overdue' } 'Due soon (SLA)' { $d -and $d.State -eq 'Due soon' } 'Accepted risk (exception)' { [bool]$ex }
                'All' { $true } default { $r.Status -eq $f }
            }
            if (-not $ok) { continue }
            $own = if ($r.Host) { Get-VulnOwner ([string]$r.HostName) ([string]$r.Host) $T.VSet } else { $null }
            $tk = $T.Tickets[[string]$r.PluginId]
            $it = New-Object Windows.Forms.ListViewItem([string]$r.PluginId)
            $srv = if ($r.HostName) { "$(Get-ShortHostName $r.HostName) ($($r.Host))" } else { [string]$r.Host }
            foreach ($x in @($r.Vulnerability, $r.Severity, $srv, $r.Status, $r.FirstSeen, $r.DaysOpen, $(if ($d) { $d.Text } else { '' }), $(if ($own) { $own.Team } else { '' }), $(if ($ex) { "until $($ex.Expires)" } else { '' }), $(if ($tk) { $tk.Id } else { '' }))) { [void]$it.SubItems.Add([string]$x) }
            $it.UseItemStyleForSubItems = $false
            $it.SubItems[2].ForeColor = Get-VulnSeverityColor $r.Severity
            $it.SubItems[4].ForeColor = switch ($r.Status) { 'Fixed' { $script:VulnColors.Green } 'Reopened' { $script:VulnColors.Red } 'New' { $script:VulnColors.Orange } default { [Drawing.SystemColors]::ControlText } }
            if ($d -and $d.State -eq 'Overdue') { $it.SubItems[7].ForeColor = $script:VulnColors.Red; $it.SubItems[7].BackColor = $script:VulnColors.RedBg } elseif ($d -and $d.State -eq 'Due soon') { $it.SubItems[7].ForeColor = $script:VulnColors.Orange }
            $it.Tag = $r
            [void]$T.Trk.Items.Add($it)
        }
        $T.Trk.EndUpdate()
        & $script:VulnShowD
    }
    $script:VulnShowD = {
        $T = $script:VulnDlg
        $sel = @($T.Trk.SelectedItems | ForEach-Object { $_.Tag })
        $one = $sel.Count -ge 1
        $T.Except.Enabled = $one; $T.Ticket.Enabled = $one; $T.Rescan.Enabled = $one -and @($sel | Where-Object Host).Count -gt 0
        $T.Revoke.Enabled = $one -and [bool](Get-VulnActiveException ([string]$sel[0].PluginId) $T.Ex)
        $T.ExportD.Enabled = $T.Trk.Items.Count -gt 0
    }
    $T.OldScan.Add_SelectionChangeCommitted({ & $script:VulnCompare })
    $T.NewScan.Add_SelectionChangeCommitted({ & $script:VulnCompare })
    $T.Compare.Add_Click({ & $script:VulnCompare })
    $T.FTrack.Add_SelectedIndexChanged({ & $script:VulnFillD })
    $T.Trk.Add_SelectedIndexChanged({ & $script:VulnShowD })
    $T.ExportD.Add_Click({ Export-ListViewCsv $script:VulnDlg.Trk "vulnerability-tracking-$(Get-Date -Format 'yyyyMMdd-HHmm').csv" })
    # Exception: reason, approver, expiry date (default 90 days).
    $T.Except.Add_Click({
        $T = $script:VulnDlg
        $r = @($T.Trk.SelectedItems | ForEach-Object { $_.Tag })[0]; if (-not $r) { return }
        $f = New-Dialog "Accept the risk: $($r.PluginId) $($r.Vulnerability)" 560 330
        $mkx = { param($t, $p) $c = New-Object "Windows.Forms.$t" -Property $p; $f.Controls.Add($c); $c }
        & $mkx Label @{ Text = "Plugin $($r.PluginId): $($r.Vulnerability)"; Location = '14,12'; Size = '520,34'; Font = $bold } | Out-Null
        & $mkx Label @{ Text = 'Reason (why it cannot be fixed now, what reduces the risk):'; Location = '14,52'; AutoSize = $true } | Out-Null
        $why = & $mkx TextBox @{ Location = '14,72'; Size = '520,70'; Multiline = $true; ScrollBars = 'Vertical' }
        & $mkx Label @{ Text = 'Approved by:'; Location = '14,156'; AutoSize = $true } | Out-Null
        $by = & $mkx TextBox @{ Location = '120,152'; Width = 250 }
        & $mkx Label @{ Text = 'Expires on:'; Location = '14,190'; AutoSize = $true } | Out-Null
        $exp = & $mkx DateTimePicker @{ Location = '120,186'; Width = 160; Format = 'Short'; Value = (Get-Date).AddDays(90); MinDate = (Get-Date).AddDays(1) }
        & $mkx Label @{ Text = 'It shows in the management report. When it expires, the SLA applies again.'; Location = '14,222'; Size = '520,18'; ForeColor = 'Gray' } | Out-Null
        $okb = & $mkx Button @{ Text = 'Save'; Location = '346,250'; Size = '90,30' }
        $cn = & $mkx Button @{ Text = 'Cancel'; Location = '444,250'; Size = '90,30'; DialogResult = 'Cancel' }
        $f.CancelButton = $cn
        $script:VulnExc = @{ F = $f; Why = $why; By = $by; Exp = $exp; R = $r }
        $okb.Add_Click({ $x = $script:VulnExc; try { $null = Add-VulnException ([string]$x.R.PluginId) ([string]$x.R.Vulnerability) $x.Why.Text $x.By.Text $x.Exp.Value; $x.F.DialogResult = 'OK'; $x.F.Close() } catch { [Windows.Forms.MessageBox]::Show($_.Exception.Message, 'Tenable', 'OK', 'Warning') | Out-Null } })
        if ($f.ShowDialog($T.Dlg) -eq 'OK') { $T.StatusD.Text = "Exception saved for plugin $($r.PluginId) until $($exp.Value.ToString('yyyy-MM-dd'))."; & $script:VulnCompare }
        $f.Dispose()
    })
    $T.Revoke.Add_Click({
        $T = $script:VulnDlg
        $r = @($T.Trk.SelectedItems | ForEach-Object { $_.Tag })[0]; if (-not $r) { return }
        $ex = Get-VulnActiveException ([string]$r.PluginId) $T.Ex; if (-not $ex) { return }
        if (-not $script:VulnNoConfirm -and [Windows.Forms.MessageBox]::Show("Revoke the exception of plugin $($r.PluginId) (approved by $($ex.ApprovedBy), until $($ex.Expires))? The SLA applies again.", 'Tenable', 'YesNo', 'Question') -ne 'Yes') { return }
        Revoke-VulnException $ex.Id
        $T.StatusD.Text = "Exception of plugin $($r.PluginId) revoked."
        & $script:VulnCompare
    })
    $T.Ticket.Add_Click({
        $T = $script:VulnDlg
        $ids = @($T.Trk.SelectedItems | ForEach-Object { [string]$_.Tag.PluginId } | Select-Object -Unique)
        if (-not $ids) { return }
        $vs = Get-VulnSettings
        if (-not ([string]$vs.Ticket.Url).Trim()) { $T.StatusD.Text = 'Set the ServiceDesk Plus address first (Settings > Tickets).'; $T.StatusD.ForeColor = $script:VulnColors.Red; return }
        $old = @($ids | Where-Object { $T.Tickets.ContainsKey($_) })
        if (-not $script:VulnNoConfirm -and [Windows.Forms.MessageBox]::Show("Create $($ids.Count) request(s) in ServiceDesk Plus ($($vs.Ticket.Url))?$(if ($old) { "`n`n$($old.Count) already have a ticket: $(@($old | ForEach-Object { "$_ -> $($T.Tickets[$_].Id)" }) -join ', ')" })", 'Tenable', 'YesNo', 'Question') -ne 'Yes') { return }
        $rows = @($T.Cmp.Rows | Where-Object { $_.Status -ne 'Fixed' })
        $msgs = foreach ($id in $ids) {
            $g = @($rows | Where-Object { [string]$_.PluginId -eq $id })
            $v = @($T.Vulns | Where-Object { [string]$_.PluginId -eq $id })[0]
            if (-not $v) { $v = [pscustomobject]@{ PluginId = $id; Name = @($T.Cmp.Rows | Where-Object { [string]$_.PluginId -eq $id })[0].Vulnerability; Severity = @($T.Cmp.Rows | Where-Object { [string]$_.PluginId -eq $id })[0].Severity; Cvss = ''; CveText = ''; Synopsis = ''; Solution = '' } }
            $fix = if ($T.State.ContainsKey($id)) { $T.State[$id].Fix } else { $null }
            $hr = @($g | Where-Object Host | ForEach-Object { [pscustomobject]@{ PluginId = $id; IP = $_.Host; Name = $_.HostName } })
            try {
                $T.Dlg.Cursor = 'WaitCursor'
                $tk = New-SdpTicket (New-VulnTicketData $v $fix $hr (Get-VulnDue $id ([string]$v.Severity) $T.VSet $T.First $T.Ex)) $vs
                $null = Save-VulnTicket $id $tk.Id $tk.Url
                "$id -> request $($tk.Id)"
            } catch { "$id FAILED: $($_.Exception.Message)" } finally { $T.Dlg.Cursor = 'Default' }
        }
        $T.StatusD.Text = "ServiceDesk Plus: $(@($msgs) -join '; ')"
        $T.StatusD.ForeColor = if (@($msgs) -match 'FAILED') { $script:VulnColors.Red } else { $script:VulnColors.Green }
        $T.Tickets = Get-VulnTickets; & $script:VulnFillD
    })
    $T.Rescan.Add_Click({
        $T = $script:VulnDlg
        $targets = @($T.Trk.SelectedItems | ForEach-Object { [string]$_.Tag.Host } | Where-Object { $_ -and $_ -ne '*' } | Select-Object -Unique)
        if (-not $targets) { return }
        $T.Dlg.Cursor = 'WaitCursor'
        try { $scans = @(Get-TenableScans) } catch { $T.Dlg.Cursor = 'Default'; [Windows.Forms.MessageBox]::Show("The Tenable scans could not be read.`n`n$($_.Exception.Message)", 'Tenable', 'OK', 'Warning') | Out-Null; return }
        $T.Dlg.Cursor = 'Default'
        if (-not $scans) { $T.StatusD.Text = 'Tenable has no scan you can start: create one in Tenable first.'; return }
        $f = New-Dialog 'Rescan in Tenable' 520 200
        $l = New-Object Windows.Forms.Label -Property @{ Text = "Scan $($targets.Count) server(s) again with:"; Location = '14,14'; AutoSize = $true }; $f.Controls.Add($l)
        $cb = New-Object Windows.Forms.ComboBox -Property @{ Location = '14,40'; Width = 480; DropDownStyle = 'DropDownList' }; $f.Controls.Add($cb)
        foreach ($s in $scans) { [void]$cb.Items.Add("$($s.Name)  [$($s.Status)]  #$($s.Id)") }
        $def = [string](Get-VulnSettings).Tenable.ScanId
        $cb.SelectedIndex = [Math]::Max(0, [array]::IndexOf(@($scans.Id), $def))
        $okb = New-Object Windows.Forms.Button -Property @{ Text = 'Start scan'; Location = '300,110'; Size = '96,30'; DialogResult = 'OK' }; $f.Controls.Add($okb)
        $cn = New-Object Windows.Forms.Button -Property @{ Text = 'Cancel'; Location = '402,110'; Size = '90,30'; DialogResult = 'Cancel' }; $f.Controls.Add($cn)
        $f.AcceptButton = $okb; $f.CancelButton = $cn
        if ($f.ShowDialog($T.Dlg) -ne 'OK' -or $cb.SelectedIndex -lt 0) { $f.Dispose(); return }
        $sid = $scans[$cb.SelectedIndex].Id; $f.Dispose()
        try { $r = Start-TenableRescan $sid $targets; $T.StatusD.Text = "Tenable scan $sid started for $($r.Targets) server(s). Import its report when it finishes to compare." ; $T.StatusD.ForeColor = $script:VulnColors.Green }
        catch { $T.StatusD.Text = "Rescan failed: $($_.Exception.Message)"; $T.StatusD.ForeColor = $script:VulnColors.Red }
    })
    $T.Report.Add_Click({
        $T = $script:VulnDlg
        if (-not @(Get-VulnScanIndex).Count) { $T.StatusD.Text = 'Import a Tenable report first.'; return }
        $d = New-Object Windows.Forms.SaveFileDialog -Property @{ Filter = 'Web page (*.html)|*.html'; FileName = "vulnerability-report-$(Get-Date -Format 'yyyy-MM-dd').html" }
        if ($d.ShowDialog() -ne 'OK') { return }
        try { $r = New-VulnReport $d.FileName (Get-VulnSettings) $T.Risk; $T.StatusD.Text = "Report saved: $($r.File) ($($r.Open) open, $($r.Overdue) overdue)."; try { Start-Process $r.File } catch { } }
        catch { [Windows.Forms.MessageBox]::Show("The report could not be made.`n`n$($_.Exception.Message)", 'Tenable', 'OK', 'Warning') | Out-Null }
    })
    $T.SlaNow.Add_Click({
        $T = $script:VulnDlg
        $prev = @(Send-VulnSlaAlert (Get-VulnSettings) -WhatIf)
        if (-not @($prev | Where-Object { $_ -isnot [string] })) { $T.StatusD.Text = "$(@($prev) -join ' ') (or no recipient: Settings > Reports and alerts)."; return }
        $to = @($prev | Where-Object { $_ -isnot [string] } | ForEach-Object To)
        if (-not $script:VulnNoConfirm -and [Windows.Forms.MessageBox]::Show("Send the SLA alert to: $($to -join '; ')?", 'Tenable', 'YesNo', 'Question') -ne 'Yes') { return }
        $T.Dlg.Cursor = 'WaitCursor'
        try { $T.StatusD.Text = (@(Send-VulnSlaAlert (Get-VulnSettings)) -join '; ') } finally { $T.Dlg.Cursor = 'Default' }
    })
    $T.VSettings.Add_Click({ if (Show-VulnSettingsDialog $script:VulnDlg.Dlg) { & $script:VulnCompare; & $script:VulnFillA } })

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
    & $script:VulnFillScans; & $script:VulnShowD
    Set-Branding $dlg 'Vulnerabilities' -FooterOnly
    if ($script:DialogProbe) { & $script:DialogProbe $dlg 'tenable'; return }
    [void]$dlg.ShowDialog((Get-OwnerForm))
}

# Short provider name for buttons: "Ask ChatGPT (API)".
function Get-AiShortName([string]$Provider) { switch ($Provider) { 'OpenAI' { 'ChatGPT' } 'Gemini' { 'Gemini' } 'Ollama' { 'local AI' } default { 'Claude' } } }

# AI settings: provider (Claude, ChatGPT, Gemini, local Ollama), its key, model and web search. All optional:
# everything else in the window works without AI, and Copy prompt uses AI chats in the browser without any key.
function Show-AiSettingsDialog {
    $d = New-Dialog 'AI settings and the Find fix search order' 640 690
    $ai = Get-AiSettings
    $add = { param($t, $p) $c = New-Object "Windows.Forms.$t" -Property $p; $d.Controls.Add($c); $c }
    & $add Label @{ Text = 'Set up a key for each AI you want to use (pick it in the list). Free keys: Gemini (aistudio.google.com), OpenRouter (free models) and Groq; Ollama runs on this PC without a key. Only the vulnerability texts are sent, never host names or IP addresses. Keys are stored encrypted for your Windows account on this PC only.'; Location = '12,10'; Size = '600,62'; ForeColor = 'Gray' } | Out-Null
    & $add Label @{ Text = 'AI provider:'; Location = '12,86'; AutoSize = $true } | Out-Null
    $prov = & $add ComboBox @{ Location = '120,82'; Width = 300; DropDownStyle = 'DropDownList' }
    foreach ($k in $script:AiProviders.Keys) { [void]$prov.Items.Add($script:AiProviders[$k].Name) }
    $lblKey = & $add Label @{ Text = 'API key:'; Location = '12,122'; AutoSize = $true }
    $key = & $add TextBox @{ Location = '120,118'; Width = 490; UseSystemPasswordChar = $true }
    $state = & $add Label @{ Text = ''; Location = '120,144'; Size = '490,34' }
    $lblUrl = & $add Label @{ Text = 'Ollama address:'; Location = '12,122'; AutoSize = $true; Visible = $false }
    $url = & $add TextBox @{ Location = '120,118'; Width = 300; Text = $ai.OllamaUrl; Visible = $false }
    & $add Label @{ Text = 'Model:'; Location = '12,186'; AutoSize = $true } | Out-Null
    $model = & $add ComboBox @{ Location = '120,182'; Width = 300; DropDownStyle = 'DropDown' }
    $refresh = & $add Button @{ Text = 'Refresh list'; Location = '428,181'; Size = '100,26' }
    & $add Label @{ Text = 'Type a model name, or click Refresh list to get the current models from the provider.'; Location = '120,210'; Size = '490,18'; ForeColor = 'Gray' } | Out-Null
    $web = & $add CheckBox @{ Text = 'Let the AI search the web for the vendor''s official fix (recommended)'; Location = '120,236'; AutoSize = $true; Checked = [bool]$ai.WebSearch }
    $test = & $add Button @{ Text = 'Test key'; Location = '120,262'; Size = '90,28' }
    $remove = & $add Button @{ Text = 'Remove key'; Location = '216,262'; Size = '100,28' }
    $site = & $add LinkLabel @{ Text = ''; Location = '326,269'; Size = '280,18' }
    # The Find fix search order
    $grp = New-Object Windows.Forms.GroupBox -Property @{ Text = 'Find fix: where it looks, in this order (it stops at the first fix)'; Location = '12,302'; Size = '600,300' }
    $d.Controls.Add($grp)
    $g = { param($t, $p) $c = New-Object "Windows.Forms.$t" -Property $p; $grp.Controls.Add($c); $c }
    & $g Label @{ Text = '0. Your fix library and the built-in fixes (always, offline).'; Location = '12,22'; AutoSize = $true } | Out-Null
    $free = & $g CheckBox @{ Text = '1. Free open sources, no key: Microsoft, NVD, CISA KEV, FIRST EPSS, Tenable plugin page'; Location = '12,44'; AutoSize = $true; Checked = [bool]$ai.FreeSources }
    & $g Label @{ Text = 'Web search:'; Location = '32,74'; AutoSize = $true } | Out-Null
    $eng = & $g ComboBox @{ Location = '110,70'; Width = 110; DropDownStyle = 'DropDownList' }
    $eng.Items.AddRange(@('DuckDuckGo', 'SearXNG', 'Off')); $eng.SelectedItem = [string]$ai.WebEngine
    & $g Label @{ Text = 'SearXNG address:'; Location = '232,74'; AutoSize = $true } | Out-Null
    $searx = & $g TextBox @{ Location = '340,70'; Width = 246; Text = [string]$ai.SearxUrl }
    & $g Label @{ Text = '2. Free AI, tried in this order (only the ones set up above: a key saved, or Ollama running):'; Location = '12,104'; AutoSize = $true } | Out-Null
    $fa = @{}; $x = 32
    foreach ($k in $script:FreeAiOrder) {
        $lab = switch ($k) { 'Ollama' { 'Local AI (Ollama)' } 'Gemini' { 'Gemini (free key)' } 'OpenRouter' { 'OpenRouter (free)' } default { 'Groq (free key)' } }
        $fa[$k] = & $g CheckBox @{ Text = $lab; Location = "$x,126"; AutoSize = $true; Checked = (@($ai.FreeAi) -contains $k) }; $x += 138
    }
    & $g Label @{ Text = '3. Then the AI API:'; Location = '12,162'; AutoSize = $true } | Out-Null
    $paid = & $g ComboBox @{ Location = '140,158'; Width = 250; DropDownStyle = 'DropDownList' }
    $paidKeys = @('') + @($script:AiProviders.Keys | Where-Object { $_ -ne 'Ollama' })
    foreach ($k in $paidKeys) { [void]$paid.Items.Add($(if ($k) { $script:AiProviders[$k].Name } else { 'Off (free sources and free AI only)' })) }
    $paid.SelectedIndex = [Math]::Max(0, [array]::IndexOf($paidKeys, [string]$ai.PaidApi))
    & $g Label @{ Text = 'Keep search results for'; Location = '12,198'; AutoSize = $true } | Out-Null
    $days = & $g NumericUpDown @{ Location = '160,194'; Width = 56; Minimum = 0; Maximum = 90; Value = [Math]::Min(90, [Math]::Max(0, [int]$ai.CacheDays)) }
    & $g Label @{ Text = 'days (0 = always search again)'; Location = '222,198'; AutoSize = $true } | Out-Null
    $clear = & $g Button @{ Text = 'Clear saved results'; Location = '430,192'; Size = '156,26' }
    & $g Label @{ Text = 'Free sources get only CVE numbers and the vulnerability name. Saved results make opening the same report again fast, without new requests or API cost. Every fix still needs your review and Approve.'; Location = '12,232'; Size = '574,56'; ForeColor = 'Gray' } | Out-Null
    $clear.Add_Click({ Clear-VulnLookupCache; $this.Text = 'Cleared'; $this.Enabled = $false })
    $ok = & $add Button @{ Text = 'Save'; Location = '432,612'; Size = '86,28' }
    & $add Button @{ Text = 'Cancel'; Location = '524,612'; Size = '86,28'; DialogResult = 'Cancel' } | Out-Null
    $d.AcceptButton = $ok
    $keys = @($script:AiProviders.Keys)
    # (not $D: PowerShell names ignore case, so $D would replace the window $d)
    $state0 = @{ Dlg = $d; Prov = $prov; Key = $key; State = $state; Model = $model; Url = $url; LblKey = $lblKey; LblUrl = $lblUrl; Web = $web; Remove = $remove; Site = $site; Keys = $keys
            Free = $free; Engine = $eng; Searx = $searx; FreeAi = $fa; Paid = $paid; PaidKeys = $paidKeys; Days = $days
            Models = @{}; Typed = @{}; Current = '' }
    foreach ($k in $keys) { $state0.Models[$k] = [string]$ai.Models.$k; $state0.Typed[$k] = '' }
    $script:AiDlg = $state0
    $script:AiDlgShow = {
        $D = $script:AiDlg
        if ($D.Current) { $D.Models[$D.Current] = $D.Model.Text.Trim(); $D.Typed[$D.Current] = $D.Key.Text }
        $p = $D.Keys[[Math]::Max(0, $D.Prov.SelectedIndex)]; $D.Current = $p
        $local = $p -eq 'Ollama'
        $D.Key.Visible = -not $local; $D.LblKey.Visible = -not $local; $D.Url.Visible = $local; $D.LblUrl.Visible = $local
        $D.Key.Text = $D.Typed[$p]
        $D.Model.Items.Clear(); $D.Model.Items.AddRange([object[]]@($script:AiProviders[$p].Models)); $D.Model.Text = $D.Models[$p]
        $D.Web.Enabled = $p -in 'Claude', 'OpenAI', 'Gemini'
        $have = [bool](Get-AiApiKey $p)
        $D.Remove.Enabled = $have -and -not $local
        $D.State.Text = if ($local) { 'No key, no internet: runs on this PC. Install Ollama (ollama.com), then run: ollama pull <model>. Local models write weaker scripts: review them.' }
                        elseif ($script:AiProviders[$p].Free -and -not $have) { "Free: sign up at $($script:AiProviders[$p].Site), create a key and paste it here. Free models write weaker scripts than the paid APIs: review them." }
                        elseif ($have) { 'A key is saved. Leave the box empty to keep it.' } else { "No key saved yet. Get one at $($script:AiProviders[$p].Site)." }
        $D.State.ForeColor = if ($have -and -not $local) { [Drawing.Color]::DarkGreen } else { [Drawing.Color]::Gray }
        $D.Site.Text = $script:AiProviders[$p].Site
    }
    $prov.Add_SelectedIndexChanged({ & $script:AiDlgShow })
    $site.Add_LinkClicked({ try { Start-Process "https://$($script:AiDlg.Site.Text)" } catch { } })
    $script:AiDlgCollect = {
        $D = $script:AiDlg
        $D.Models[$D.Current] = $D.Model.Text.Trim(); $D.Typed[$D.Current] = $D.Key.Text
        $m = [pscustomobject]@{}; foreach ($k in $D.Keys) { $m | Add-Member -NotePropertyName $k -NotePropertyValue $(if ($D.Models[$k]) { $D.Models[$k] } else { $script:AiProviders[$k].Models[0] }) }
        [pscustomobject]@{ Provider = $D.Current; Models = $m; WebSearch = [bool]$D.Web.Checked; OllamaUrl = $(if ($D.Url.Text.Trim()) { $D.Url.Text.Trim() } else { 'http://localhost:11434' })
            FreeSources = [bool]$D.Free.Checked; WebEngine = [string]$D.Engine.SelectedItem; SearxUrl = $D.Searx.Text.Trim()
            FreeAi = @($script:FreeAiOrder | Where-Object { $D.FreeAi[$_].Checked }); PaidApi = [string]$D.PaidKeys[[Math]::Max(0, $D.Paid.SelectedIndex)]; CacheDays = [int]$D.Days.Value }
    }
    $refresh.Add_Click({
        $D = $script:AiDlg; $s = & $script:AiDlgCollect; $p = $s.Provider
        $k = if ($D.Key.Text.Trim()) { $D.Key.Text.Trim() } else { Get-AiApiKey $p }
        if ($p -ne 'Ollama' -and -not $k) { $D.State.Text = 'Type the key first.'; return }
        $D.State.Text = 'Getting the model list...'; $D.State.Refresh()
        try {
            $l = @(Get-AiModelList $p $k $s)
            if (-not $l) { throw 'The provider returned no models.' }
            $cur = $D.Model.Text; $D.Model.Items.Clear(); $D.Model.Items.AddRange([object[]]$l); $D.Model.Text = if ($l -contains $cur) { $cur } else { $l[0] }
            $D.State.Text = "$($l.Count) model(s) available. Pick one."; $D.State.ForeColor = [Drawing.Color]::DarkGreen
        } catch { $D.State.Text = $_.Exception.Message; $D.State.ForeColor = [Drawing.Color]::Red }
    })
    $test.Add_Click({
        $D = $script:AiDlg; $s = & $script:AiDlgCollect; $p = $s.Provider
        $k = if ($D.Key.Text.Trim()) { $D.Key.Text.Trim() } else { Get-AiApiKey $p }
        if ($p -ne 'Ollama' -and -not $k) { $D.State.Text = 'Type the key first.'; return }
        $D.State.Text = 'Testing...'; $D.State.ForeColor = [Drawing.SystemColors]::ControlText; $D.State.Refresh()
        try { $D.State.Text = Test-AiKey $p $k $s; $D.State.ForeColor = [Drawing.Color]::DarkGreen } catch { $D.State.Text = $_.Exception.Message; $D.State.ForeColor = [Drawing.Color]::Red }
    })
    $remove.Add_Click({ $D = $script:AiDlg; Remove-AiApiKey $D.Current; $D.State.Text = 'Key removed.'; $this.Enabled = $false })
    $ok.Add_Click({
        $D = $script:AiDlg; $s = & $script:AiDlgCollect
        if ($s.WebEngine -eq 'SearXNG' -and $s.SearxUrl -notmatch '^https?://') { $D.State.Text = 'Type the SearXNG address (for example http://searx.company.local), or pick DuckDuckGo.'; $D.State.ForeColor = [Drawing.Color]::Red; return }
        try {
            foreach ($k in $D.Keys) { if ($k -ne 'Ollama' -and ([string]$D.Typed[$k]).Trim()) { Save-AiApiKey $k ([string]$D.Typed[$k]).Trim() } }
            Save-AiSettings $s
            $D.Dlg.DialogResult = 'OK'; $D.Dlg.Close()
        } catch { $D.State.Text = "Not saved: $($_.Exception.Message)"; $D.State.ForeColor = [Drawing.Color]::Red }
    })
    $prov.SelectedIndex = [Math]::Max(0, [array]::IndexOf($keys, [string]$ai.Provider))
    & $script:AiDlgShow
    Set-Branding $d 'AI settings' -FooterOnly
    if ($script:DialogProbe) { & $script:DialogProbe $d 'aisettings'; return }
    [void]$d.ShowDialog((Get-OwnerForm))
}
# Kept for the old button name: the Claude settings are now part of AI settings.
function Show-ClaudeApiDialog { Show-AiSettingsDialog }
