# Scripts-GUI.ps1 - the "SCCM Run Scripts" window. Dot-sourced by SccmExtras-GUI.ps1 after Tenable-GUI.ps1 (same scope:
# it uses New-Dialog, Start-SccmJob, the SCCM lists and the Vulnerabilities window's colours).
#
#   1. Library          : built-in scripts (vulnerability fixes named like Tenable, CIS hardening, diagnostics,
#                         maintenance) and your own. Edit, parameters, check, test on this PC, versions, export/import,
#                         then publish to SCCM (create + approve) and run on a few devices or a collection.
#   2. Describe a problem: the same search order as Find fix (library, free sources, free AI, your AI API) builds the
#                         detection, fix and rollback scripts.
#   3. Results          : each run, per device: exit code and output; export; AI explains a failure and fixes the script.
# The engine is in ScriptsCore.ps1.

function Show-RunScriptsDialog($Prefill = $null) {
    $dlg = New-Dialog 'SCCM Run Scripts - script library, publish and run' 1180 800
    $R = @{ Dlg = $dlg; Lib = @(); Cur = $null; Dirty = $false }
    $script:RsDlg = $R
    $bold = New-Object Drawing.Font('Segoe UI', 9, [Drawing.FontStyle]::Bold)
    $mono = New-Object Drawing.Font('Consolas', 9)
    $mk = { param($parent, $t, $p) $c = New-Object "Windows.Forms.$t" -Property $p; $parent.Controls.Add($c); $c }
    $fb = { param($panel, $text, [int]$min = 90, $more = @{}) $p = @{ Text = $text; AutoSize = $true; AutoSizeMode = 'GrowAndShrink'; MinimumSize = New-Object Drawing.Size($min, 28); Padding = New-Object Windows.Forms.Padding(6, 0, 6, 0) }; foreach ($k in $more.Keys) { $p[$k] = $more[$k] }; & $mk $panel Button $p }
    $tabs = New-Object Windows.Forms.TabControl -Property @{ Location = '12,8'; Size = '1150,704' }; $dlg.Controls.Add($tabs); $R.Tabs = $tabs
    $pA = New-Object Windows.Forms.TabPage -Property @{ Text = '1. Library and run' }
    $pB = New-Object Windows.Forms.TabPage -Property @{ Text = '2. Describe a problem' }
    $pC = New-Object Windows.Forms.TabPage -Property @{ Text = '3. Results' }
    $pD = New-Object Windows.Forms.TabPage -Property @{ Text = '4. Hardening pick-list (CIS)' }
    $tabs.TabPages.AddRange(@($pA, $pB, $pC, $pD))

    # ============================================================ tab 1: library
    $row1 = & $mk $pA FlowLayoutPanel @{ Location = '6,6'; Size = '1132,34'; WrapContents = $false }
    & $mk $row1 Label @{ Text = 'Find:'; AutoSize = $true; Margin = New-Object Windows.Forms.Padding(3, 9, 3, 0) } | Out-Null
    $R.Search = & $mk $row1 TextBox @{ Width = 300; Margin = New-Object Windows.Forms.Padding(3, 6, 3, 0) }
    & $mk $row1 Label @{ Text = 'Category:'; AutoSize = $true; Margin = New-Object Windows.Forms.Padding(9, 9, 3, 0) } | Out-Null
    $R.Cat = & $mk $row1 ComboBox @{ Width = 150; DropDownStyle = 'DropDownList'; Margin = New-Object Windows.Forms.Padding(3, 5, 3, 0) }
    $R.Cat.Items.Add('All') | Out-Null; $R.Cat.Items.AddRange($script:ScriptCategories); $R.Cat.SelectedIndex = 0
    $R.New = & $fb $row1 'New script' 90
    $R.Import = & $fb $row1 'Import...' 80
    $R.Export = & $fb $row1 'Export...' 80
    $R.Count = & $mk $row1 Label @{ Text = ''; AutoSize = $true; ForeColor = 'Gray'; Margin = New-Object Windows.Forms.Padding(9, 9, 3, 0) }
    $R.Lv = & $mk $pA ListView @{ Location = '10,44'; Size = '1124,190'; View = 'Details'; FullRowSelect = $true; GridLines = $true; HideSelection = $false; MultiSelect = $false }
    foreach ($c in @(@('Name', 420), @('Category', 120), @('Tenable plugin', 110), @('Severity', 70), @('Rollback', 66), @('Source', 150), @('Version', 56), @('Id', 120))) { [void]$R.Lv.Columns.Add($c[0], $c[1]) }
    $R.Lv.ShowItemToolTips = $true
    & $mk $pA Label @{ Text = 'Name (for a vulnerability: exactly as Tenable publishes it):'; Location = '10,240'; AutoSize = $true } | Out-Null
    $R.Name = & $mk $pA TextBox @{ Location = '10,258'; Width = 560 }
    & $mk $pA Label @{ Text = 'Category:'; Location = '580,240'; AutoSize = $true } | Out-Null
    $R.ECat = & $mk $pA ComboBox @{ Location = '580,258'; Width = 140; DropDownStyle = 'DropDownList' }; $R.ECat.Items.AddRange($script:ScriptCategories)
    & $mk $pA Label @{ Text = 'Tenable plugin IDs:'; Location = '730,240'; AutoSize = $true } | Out-Null
    $R.Ids = & $mk $pA TextBox @{ Location = '730,258'; Width = 130 }
    & $mk $pA Label @{ Text = 'Also known as (Qualys / Rapid7 / OpenVAS):'; Location = '870,240'; AutoSize = $true } | Out-Null
    $R.Alias = & $mk $pA TextBox @{ Location = '870,258'; Width = 264 }
    $R.Desc = & $mk $pA Label @{ Text = ''; Location = '10,284'; Size = '1124,32'; ForeColor = 'Gray' }
    $R.Parts = & $mk $pA TabControl @{ Location = '10,318'; Size = '760,240' }
    $R.Box = @{}
    foreach ($p in @(@('Fix', 'Script / fix (runs as SYSTEM)'), @('Detect', 'Detection (exit 1 = needed, 0 = fine)'), @('Rollback', 'Rollback (undo the fix)'))) {
        $pg = & $mk $R.Parts TabPage @{ Text = $p[1] }
        $R.Box[$p[0]] = & $mk $pg TextBox @{ Dock = 'Fill'; Multiline = $true; ScrollBars = 'Both'; WordWrap = $false; Font = $mono; AcceptsTab = $true }
        $R.Box[$p[0]].Add_TextChanged({ $script:RsDlg.Dirty = $true })
    }
    & $mk $pA Label @{ Text = 'Parameters of the script (values used when it runs):'; Location = '780,318'; AutoSize = $true } | Out-Null
    $R.Params = & $mk $pA DataGridView @{ Location = '780,336'; Size = '354,150'; AllowUserToAddRows = $false; AllowUserToDeleteRows = $false; RowHeadersVisible = $false; AutoSizeColumnsMode = 'Fill'; BackgroundColor = [Drawing.SystemColors]::Window }
    foreach ($c in @(@('Name', 'Parameter', 30, $true), @('Value', 'Value', 35, $false), @('Help', 'Help', 35, $true))) { $col = New-Object Windows.Forms.DataGridViewTextBoxColumn -Property @{ Name = $c[0]; HeaderText = $c[1]; FillWeight = $c[2]; ReadOnly = $c[3] }; [void]$R.Params.Columns.Add($col) }
    $R.Reboot = & $mk $pA CheckBox @{ Text = 'May need a restart (exit 3010)'; Location = '780,494'; AutoSize = $true }
    $R.ReadOnly = & $mk $pA CheckBox @{ Text = 'Read-only (diagnostic: changes nothing)'; Location = '780,516'; AutoSize = $true }
    $R.Note = & $mk $pA Label @{ Text = ''; Location = '780,538'; Size = '354,20'; ForeColor = 'Gray'; AutoEllipsis = $true }
    $rowE = & $mk $pA FlowLayoutPanel @{ Location = '6,562'; Size = '1132,34'; WrapContents = $false }
    $R.Check = & $fb $rowE 'Check scripts' 90
    $R.TestHere = & $fb $rowE 'Test on this PC' 90
    $R.Save = & $fb $rowE 'Save to my library' 100 @{ Font = $bold }
    $R.Versions = & $fb $rowE 'Versions...' 80
    $R.Remove = & $fb $rowE 'Remove mine' 80
    $R.Explain = & $fb $rowE 'Explain with AI' 90
    $grp = New-Object Windows.Forms.GroupBox -Property @{ Text = 'Run in SCCM (Software Library > Scripts)'; Location = '10,598'; Size = '1124,76' }; $pA.Controls.Add($grp)
    & $mk $grp Label @{ Text = 'Run:'; Location = '10,22'; AutoSize = $true } | Out-Null
    $R.Part = & $mk $grp ComboBox @{ Location = '50,18'; Width = 190; DropDownStyle = 'DropDownList' }
    $R.Part.Items.AddRange(@('Fix (only where needed)', 'Detection only', 'Rollback')); $R.Part.SelectedIndex = 0
    $R.ToDevices = & $mk $grp RadioButton @{ Text = 'Devices:'; Location = '252,20'; AutoSize = $true; Checked = $true }
    $R.Devices = & $mk $grp TextBox @{ Location = '330,18'; Width = 220 }
    $R.ToCol = & $mk $grp RadioButton @{ Text = 'Collection:'; Location = '562,20'; AutoSize = $true }
    $R.Col = & $mk $grp ComboBox @{ Location = '652,18'; Width = 200; DropDownStyle = 'DropDown'; AutoCompleteMode = 'SuggestAppend'; AutoCompleteSource = 'ListItems' }
    $R.Sign = & $mk $grp CheckBox @{ Text = 'Sign the script'; Location = '10,48'; AutoSize = $true }
    $R.Cert = & $mk $grp ComboBox @{ Location = '120,46'; Width = 300; DropDownStyle = 'DropDownList'; Enabled = $false }
    $R.Approve = & $mk $grp CheckBox @{ Text = 'Approve it (when SCCM allows the author to)'; Location = '432,48'; AutoSize = $true; Checked = $true }
    $R.Publish = & $mk $grp Button @{ Text = 'Publish only'; Location = '864,14'; Size = '110,28' }
    $R.Run = & $mk $grp Button @{ Text = 'Publish and run'; Location = '980,14'; Size = '136,28'; Font = $bold }
    $R.Status = & $mk $grp Label @{ Text = 'Tip: run on one device first (type its name), check tab 3, then on the collection.'; Location = '700,50'; Size = '416,18'; ForeColor = 'Gray'; AutoEllipsis = $true }
    $tip = New-Object Windows.Forms.ToolTip
    $tip.SetToolTip($R.TestHere, 'Runs the detection (or a read-only script) on this PC in a separate PowerShell. Fix scripts are never run here.')
    $tip.SetToolTip($R.Part, 'Fix: SCCM gets one script that runs the detection first and the fix only where it is needed, then checks again.')
    $tip.SetToolTip($R.Devices, 'Device names separated by commas, as they are in SCCM. Start with one.')
    $tip.SetToolTip($R.Save, 'Saves the script as yours (a new version each time; older versions stay under Versions...). Changing a built-in script makes your own copy.')

    # ============================================================ tab 2: describe a problem
    & $mk $pB Label @{ Text = 'Describe the problem in plain words (for example: "Disable SMBv1 on file servers" or "Clear the SCCM client cache when it is over 10 GB"). The tool looks in the library first, then free sources, free AI and your AI API, the same order as Find fix. Server names and IP addresses are removed before anything is sent.'; Location = '10,6'; Size = '1124,34'; ForeColor = 'Gray' } | Out-Null
    $R.Problem = & $mk $pB TextBox @{ Location = '10,44'; Size = '1000,70'; Multiline = $true; ScrollBars = 'Vertical' }
    $R.Find = & $mk $pB Button @{ Text = 'Find a script'; Location = '1018,44'; Size = '116,32'; Font = $bold }
    $R.FindStop = & $mk $pB Button @{ Text = 'Stop'; Location = '1018,82'; Size = '116,28'; Visible = $false }
    & $mk $pB Label @{ Text = 'In your library:'; Location = '10,120'; AutoSize = $true } | Out-Null
    $R.Hits = & $mk $pB ListView @{ Location = '10,138'; Size = '1124,96'; View = 'Details'; FullRowSelect = $true; GridLines = $true; MultiSelect = $false }
    foreach ($c in @(@('Name', 600), @('Category', 160), @('Tenable plugin', 140), @('Id', 200))) { [void]$R.Hits.Columns.Add($c[0], $c[1]) }
    $R.Trail = & $mk $pB TextBox @{ Location = '10,240'; Size = '1124,90'; Multiline = $true; ReadOnly = $true; ScrollBars = 'Vertical'; BackColor = [Drawing.SystemColors]::Window }
    $R.PParts = & $mk $pB TabControl @{ Location = '10,336'; Size = '1124,290' }
    $R.PBox = @{}
    foreach ($p in @(@('Fix', 'Script / fix'), @('Detect', 'Detection'), @('Rollback', 'Rollback'))) {
        $pg = & $mk $R.PParts TabPage @{ Text = $p[1] }
        $R.PBox[$p[0]] = & $mk $pg TextBox @{ Dock = 'Fill'; Multiline = $true; ScrollBars = 'Both'; WordWrap = $false; Font = $mono; AcceptsTab = $true }
    }
    $rowP = & $mk $pB FlowLayoutPanel @{ Location = '6,632'; Size = '1132,34'; WrapContents = $false }
    $R.UseIt = & $fb $rowP 'Open in the library tab (review, save, run)' 100 @{ Enabled = $false; Font = $bold }
    $R.PStatus = & $mk $rowP Label @{ Text = ''; AutoSize = $true; ForeColor = 'Gray'; Margin = New-Object Windows.Forms.Padding(9, 9, 3, 0) }

    # ============================================================ tab 3: results
    & $mk $pC Label @{ Text = 'Every run from this window. Select one and click Refresh from SCCM: each device shows its exit code and output (a device that is off shows its result when it comes back).'; Location = '10,6'; Size = '1124,34'; ForeColor = 'Gray' } | Out-Null
    $R.Runs = & $mk $pC ListView @{ Location = '10,44'; Size = '1124,180'; View = 'Details'; FullRowSelect = $true; GridLines = $true; HideSelection = $false; MultiSelect = $false }
    foreach ($c in @(@('Started', 130), @('Script', 420), @('Part', 90), @('Target', 300), @('Devices', 70), @('Operation', 90))) { [void]$R.Runs.Columns.Add($c[0], $c[1]) }
    $rowC = & $mk $pC FlowLayoutPanel @{ Location = '6,230'; Size = '1132,34'; WrapContents = $false }
    $R.Refresh = & $fb $rowC 'Refresh from SCCM' 110 @{ Font = $bold }
    $R.ExportC = & $fb $rowC 'Export CSV...' 90
    $R.Why = & $fb $rowC 'Why did it fail? (AI)' 100
    $R.RSum = & $mk $rowC Label @{ Text = ''; AutoSize = $true; Font = $bold; Margin = New-Object Windows.Forms.Padding(9, 9, 3, 0) }
    $R.Res = & $mk $pC ListView @{ Location = '10,268'; Size = '1124,330'; View = 'Details'; FullRowSelect = $true; GridLines = $true; HideSelection = $false; MultiSelect = $false }
    foreach ($c in @(@('Device', 170), @('Result', 170), @('Exit code', 70), @('Output', 700))) { [void]$R.Res.Columns.Add($c[0], $c[1]) }
    $R.StatusC = & $mk $pC Label @{ Text = ''; Location = '10,604'; Size = '1124,60'; ForeColor = 'Gray' }

    # ============================================================ tab 4: hardening pick-list
    & $mk $pD Label @{ Text = 'Tick only the CIS settings you want. They become one SCCM script with detection, fix and rollback (the old values are saved on each server). Settings for member servers only or domain controllers only are skipped on the other kind of server.'; Location = '10,6'; Size = '1124,34'; ForeColor = 'Gray' } | Out-Null
    $rowH = & $mk $pD FlowLayoutPanel @{ Location = '6,40'; Size = '1132,34'; WrapContents = $false }
    & $mk $rowH Label @{ Text = 'Find:'; AutoSize = $true; Margin = New-Object Windows.Forms.Padding(3, 9, 3, 0) } | Out-Null
    $R.HSearch = & $mk $rowH TextBox @{ Width = 260; Margin = New-Object Windows.Forms.Padding(3, 6, 3, 0) }
    $R.HLevel = & $mk $rowH ComboBox @{ Width = 90; DropDownStyle = 'DropDownList'; Margin = New-Object Windows.Forms.Padding(9, 5, 3, 0) }
    $R.HLevel.Items.AddRange(@('All levels', 'Level 1', 'Level 2')); $R.HLevel.SelectedIndex = 0
    $R.HScope = & $mk $rowH ComboBox @{ Width = 170; DropDownStyle = 'DropDownList'; Margin = New-Object Windows.Forms.Padding(3, 5, 3, 0) }
    $R.HScope.Items.AddRange(@('Member servers and DCs', 'Member servers', 'Domain controllers')); $R.HScope.SelectedIndex = 0
    $R.HAll = & $fb $rowH 'Tick all shown' 90
    $R.HNone = & $fb $rowH 'Untick all' 80
    $R.HCount = & $mk $rowH Label @{ Text = ''; AutoSize = $true; ForeColor = 'Gray'; Margin = New-Object Windows.Forms.Padding(9, 9, 3, 0) }
    $R.HLv = & $mk $pD ListView @{ Location = '10,78'; Size = '1124,520'; View = 'Details'; FullRowSelect = $true; GridLines = $true; CheckBoxes = $true; HideSelection = $false }
    foreach ($c in @(@('Setting', 700), @('Level', 50), @('Applies to', 120), @('Kind', 70), @('Restart', 56), @('This PC', 100))) { [void]$R.HLv.Columns.Add($c[0], $c[1]) }
    $R.HLv.ShowItemToolTips = $true
    $rowH2 = & $mk $pD FlowLayoutPanel @{ Location = '6,604'; Size = '1132,34'; WrapContents = $false }
    $R.HCheck = & $fb $rowH2 'Check the ticked settings on this PC' 120
    $R.HBuild = & $fb $rowH2 'Make one script of the ticked settings (open in tab 1)' 120 @{ Font = $bold }
    $R.HStatus = & $mk $pD Label @{ Text = ''; Location = '10,642'; Size = '1124,30'; ForeColor = 'Gray' }

    $R.Close = & $mk $dlg Button @{ Text = 'Close'; Location = '1062,718'; Size = '100,30'; DialogResult = 'Cancel' }
    $dlg.CancelButton = $R.Close

    # ------------------------------------------------------------ tab 1 logic
    $script:RsFill = {
        $R = $script:RsDlg
        $sel = if ($R.Cur) { $R.Cur.Id } else { '' }
        $rows = @(Find-LibraryScripts $R.Search.Text.Trim() ([string]$R.Cat.SelectedItem) $R.Lib | Sort-Object @{ e = { $script:ScriptCategories.IndexOf($_.Category) } }, Name)
        $R.Lv.BeginUpdate(); $R.Lv.Items.Clear()
        foreach ($s in $rows) {
            $it = New-Object Windows.Forms.ListViewItem([string]$s.Name)
            foreach ($x in @($s.Category, ($s.Ids -join ', '), $s.Severity, $(if ($s.Rollback.Trim()) { 'Yes' } elseif ($s.ReadOnly) { 'not needed' } else { '' }), $s.Source, $s.Version, $s.Id)) { [void]$it.SubItems.Add([string]$x) }
            $it.ToolTipText = [string]$s.Description
            if ($s.Source -like 'Yours*' -or $s.Source -like 'Imported*') { $it.ForeColor = [Drawing.Color]::FromArgb(0, 90, 158) }
            $it.Tag = $s
            [void]$R.Lv.Items.Add($it)
            if ($s.Id -eq $sel) { $it.Selected = $true }
        }
        $R.Lv.EndUpdate()
        $mine = @($R.Lib | Where-Object { $_.Source -notlike 'Built-in*' }).Count
        $R.Count.Text = "$($rows.Count) of $(@($R.Lib).Count) scripts ($mine yours)"
    }
    $script:RsLoad = { $R = $script:RsDlg; $R.Lib = @(Get-ScriptLibrary); & $script:RsFill }
    # Shows one script in the editor (a library entry, or a new / prefilled one).
    $script:RsShow = {
        param($S)
        $R = $script:RsDlg
        $R.Cur = $S
        $R.Name.Text = [string]$S.Name; $R.ECat.SelectedItem = $(if ($S.Category -in $script:ScriptCategories) { $S.Category } else { 'My scripts' })
        $R.Ids.Text = (@($S.Ids) -join ', '); $R.Alias.Text = (@($S.Aliases.Qualys, $S.Aliases.Rapid7, $S.Aliases.OpenVAS) | Where-Object { $_ }) -join ' | '
        $R.Desc.Text = "$($S.Description)$(if ($S.Note) { "  Note: $($S.Note)" })"
        foreach ($k in 'Fix', 'Detect', 'Rollback') { $R.Box[$k].Text = ([string]$S.$k) -replace "(?<!`r)`n", "`r`n" }
        $R.Reboot.Checked = [bool]$S.Reboot; $R.ReadOnly.Checked = [bool]$S.ReadOnly
        $R.Note.Text = "$($S.Source), version $($S.Version)$(if ($S.Updated) { ", $($S.Updated)" })$(if ($S.Author) { " by $($S.Author)" })"
        & $script:RsParams
        $R.Remove.Enabled = $S.Source -notlike 'Built-in*' -and $S.Id -and (Test-Path -LiteralPath (Join-Path $script:ScriptLibPath "$($S.Id).json"))
        $R.Versions.Enabled = $S.Id -and @(Get-UserScriptVersions $S.Id).Count -gt 0
        $R.Dirty = $false
    }
    $script:RsParams = {
        $R = $script:RsDlg
        $R.Params.Rows.Clear()
        $code = if ($R.Part.SelectedIndex -eq 1) { $R.Box.Detect.Text } elseif ($R.Part.SelectedIndex -eq 2) { $R.Box.Rollback.Text } else { $R.Box.Fix.Text }
        foreach ($p in @(Get-ScriptParams $code)) { [void]$R.Params.Rows.Add($p.Name, $p.Default, "$($p.Type)$(if ($p.Mandatory) { ', required' })$(if ($p.Help) { ": $($p.Help)" })") }
    }
    # The editor as a library entry (what Save, Check and Publish use).
    $script:RsCurrent = {
        $R = $script:RsDlg
        $al = @($R.Alias.Text -split '\|' | ForEach-Object { $_.Trim() })
        $base = if ($R.Cur) { $R.Cur } else { New-LibScript @{} }
        New-LibScript @{ Id = $base.Id; Name = $R.Name.Text.Trim(); Category = [string]$R.ECat.SelectedItem; Ids = @($R.Ids.Text -split '[,;\s]+' | Where-Object { $_ })
            Aliases = [pscustomobject]@{ Qualys = $(if ($al.Count -gt 0) { $al[0] }); Rapid7 = $(if ($al.Count -gt 1) { $al[1] }); OpenVAS = $(if ($al.Count -gt 2) { $al[2] }) }
            Cves = $base.Cves; Severity = $base.Severity; Description = $base.Description; Note = $base.Note
            Fix = $R.Box.Fix.Text; Detect = $R.Box.Detect.Text; Rollback = $R.Box.Rollback.Text; Reboot = $R.Reboot.Checked; ReadOnly = $R.ReadOnly.Checked
            Source = $base.Source; Version = $base.Version; Updated = $base.Updated; Author = $base.Author }
    }
    $script:RsCheck = {
        $R = $script:RsDlg
        $m = @()
        foreach ($k in 'Detect', 'Fix', 'Rollback') { if ($R.Box[$k].Text.Trim()) { foreach ($p in @(Test-RunScript $R.Box[$k].Text)) { $m += "$($k): $($p.Level): $($p.Text)" } } }
        if (-not $R.Box.Fix.Text.Trim() -and -not $R.Box.Detect.Text.Trim()) { $m += 'Script: empty.' }
        , $m
    }
    $R.Lv.Add_SelectedIndexChanged({ $R = $script:RsDlg; if ($R.Lv.SelectedItems.Count) { & $script:RsShow $R.Lv.SelectedItems[0].Tag } })
    $R.Search.Add_TextChanged({ & $script:RsFill })
    $R.Cat.Add_SelectedIndexChanged({ & $script:RsFill })
    $R.Part.Add_SelectedIndexChanged({ & $script:RsParams })
    $R.Box.Fix.Add_Leave({ & $script:RsParams })
    $R.New.Add_Click({ $R = $script:RsDlg; $R.Lv.SelectedItems.Clear(); & $script:RsShow (New-LibScript @{ Name = ''; Category = 'My scripts'; Source = 'Yours'; Fix = "# What it does, in one line.`r`nparam(`r`n    # Example parameter`r`n    [string]`$Name = 'value'`r`n)`r`n`r`n'Done'`r`nexit 0`r`n" }); $R.Name.Focus() })
    $R.Check.Add_Click({
        $R = $script:RsDlg; $m = & $script:RsCheck
        $R.Status.Text = if ($m) { $m -join '  ' } else { 'No problem found: the scripts parse and use nothing forbidden.' }
        $R.Status.ForeColor = if ($m -match ': Error:') { $script:VulnColors.Red } elseif ($m) { $script:VulnColors.Orange } else { $script:VulnColors.Green }
    })
    $R.TestHere.Add_Click({
        $R = $script:RsDlg
        $code = if ($R.Box.Detect.Text.Trim()) { $R.Box.Detect.Text } elseif ($R.ReadOnly.Checked) { $R.Box.Fix.Text } else { '' }
        if (-not $code) { $R.Status.Text = 'Nothing to test here: this script has no detection and is not read-only (fix scripts never run on this PC).'; return }
        $bad = @(Test-RunScript $code | Where-Object Level -eq 'Error'); if ($bad) { $R.Status.Text = "Not run: $(@($bad | ForEach-Object Text) -join ' ')"; $R.Status.ForeColor = $script:VulnColors.Red; return }
        $pv = @{}; foreach ($row in $R.Params.Rows) { if ([string]$row.Cells['Value'].Value) { $pv[[string]$row.Cells['Name'].Value] = [string]$row.Cells['Value'].Value } }
        if ($R.Box.Detect.Text.Trim()) { $pv = @{} }
        $R.Dlg.Cursor = 'WaitCursor'
        try { $hr = Invoke-ScriptHere $code $pv } finally { $R.Dlg.Cursor = 'Default' }
        $R.Status.Text = "This PC: exit $($hr.Code)$(if ($R.Box.Detect.Text.Trim()) { $(if ($hr.Code -eq 1) { ' (needs the fix)' } elseif ($hr.Code -eq 0) { ' (fine)' }) }) = $((($hr.Out + ' ' + $hr.Err).Trim()) -replace '\s+', ' ')"
        $R.Status.ForeColor = if ($hr.Code -in 0, 1) { [Drawing.SystemColors]::ControlText } else { $script:VulnColors.Red }
    })
    $R.Save.Add_Click({
        $R = $script:RsDlg
        try { $e = Save-UserScript (& $script:RsCurrent); & $script:RsLoad; $hit = @($R.Lib | Where-Object Id -eq $e.Id)[0]; if ($hit) { & $script:RsShow $hit; & $script:RsFill }; $R.Status.Text = "Saved: $($e.Name), version $($e.Version)."; $R.Status.ForeColor = $script:VulnColors.Green }
        catch { $R.Status.Text = "Not saved: $($_.Exception.Message)"; $R.Status.ForeColor = $script:VulnColors.Red }
    })
    $R.Remove.Add_Click({
        $R = $script:RsDlg; if (-not $R.Cur) { return }
        if (-not $script:VulnNoConfirm -and [Windows.Forms.MessageBox]::Show("Remove your script '$($R.Cur.Name)'? A copy stays under Versions.", 'Run Scripts', 'YesNo', 'Question') -ne 'Yes') { return }
        try { Remove-UserScript $R.Cur.Id; $R.Cur = $null; & $script:RsLoad; $R.Status.Text = 'Removed.' } catch { $R.Status.Text = $_.Exception.Message }
    })
    $R.Versions.Add_Click({
        $R = $script:RsDlg; if (-not $R.Cur) { return }
        $vs = @(Get-UserScriptVersions $R.Cur.Id); if (-not $vs) { return }
        $f = New-Dialog "Versions of $($R.Cur.Name)" 560 360
        $lv = New-Object Windows.Forms.ListView -Property @{ Location = '12,12'; Size = '520,250'; View = 'Details'; FullRowSelect = $true; GridLines = $true; MultiSelect = $false }; $f.Controls.Add($lv)
        foreach ($c in @(@('Version', 70), @('Saved', 140), @('By', 200))) { [void]$lv.Columns.Add($c[0], $c[1]) }
        foreach ($v in $vs) { $it = New-Object Windows.Forms.ListViewItem([string]$v.Version); [void]$it.SubItems.Add([string]$v.Updated); [void]$it.SubItems.Add([string]$v.Author); $it.Tag = $v; [void]$lv.Items.Add($it) }
        $ok = New-Object Windows.Forms.Button -Property @{ Text = 'Put this version back'; Location = '262,274'; Size = '170,30'; DialogResult = 'OK' }; $f.Controls.Add($ok)
        $cn = New-Object Windows.Forms.Button -Property @{ Text = 'Cancel'; Location = '442,274'; Size = '90,30'; DialogResult = 'Cancel' }; $f.Controls.Add($cn)
        if ($f.ShowDialog($R.Dlg) -eq 'OK' -and $lv.SelectedItems.Count) {
            try { $e = Restore-UserScriptVersion $R.Cur.Id ([int]$lv.SelectedItems[0].Tag.Version); & $script:RsLoad; $R.Status.Text = "Version $($lv.SelectedItems[0].Tag.Version) is back (saved as version $($e.Version))." } catch { $R.Status.Text = $_.Exception.Message }
        }
        $f.Dispose()
    })
    $R.Export.Add_Click({
        $R = $script:RsDlg
        $d = New-Object Windows.Forms.SaveFileDialog -Property @{ Filter = 'Script pack (*.json)|*.json'; FileName = "run-scripts-$(Get-Date -Format 'yyyyMMdd').json" }
        if ($d.ShowDialog() -ne 'OK') { return }
        $ids = @($R.Lv.Items | ForEach-Object { $_.Tag.Id })
        $n = Export-ScriptLibrary $d.FileName $ids
        $R.Status.Text = "$n script(s) exported (the ones listed now) to $($d.FileName)."
    })
    $R.Import.Add_Click({
        $R = $script:RsDlg
        $d = New-Object Windows.Forms.OpenFileDialog -Property @{ Filter = 'Script pack or PowerShell script (*.json;*.ps1)|*.json;*.ps1' }
        if ($d.ShowDialog() -ne 'OK') { return }
        try { $m = @(Import-ScriptLibrary $d.FileName); & $script:RsLoad; $R.Status.Text = "$(@($m | Where-Object { $_ -like 'Imported*' }).Count) imported$(if (@($m | Where-Object { $_ -like 'Skipped*' })) { "; $(@($m | Where-Object { $_ -like 'Skipped*' }) -join '; ')" })." }
        catch { $R.Status.Text = "Import failed: $($_.Exception.Message)" }
    })
    $R.Sign.Add_CheckedChanged({
        $R = $script:RsDlg
        $R.Cert.Enabled = $R.Sign.Checked
        if ($R.Sign.Checked -and -not $R.Cert.Items.Count) {
            $R.Certs = @(Get-CodeSigningCerts)
            foreach ($c in $R.Certs) { [void]$R.Cert.Items.Add("$($c.Subject -replace '^CN=([^,]+).*', '$1')  (until $($c.NotAfter.ToString('yyyy-MM-dd')))") }
            if ($R.Cert.Items.Count) { $R.Cert.SelectedIndex = 0 } else { $R.Status.Text = 'No code-signing certificate for this user (Sign-Tool can make one).'; $R.Sign.Checked = $false }
        }
    })
    # Publish (and run): the text for the chosen part, signed if asked, then the SCCM job.
    $script:RsPublish = {
        param([bool]$Run)
        $R = $script:RsDlg
        $s = & $script:RsCurrent
        if (-not $s.Name) { $R.Status.Text = 'Give the script a name first.'; return }
        $m = & $script:RsCheck; if ($m -match ': Error:') { $R.Status.Text = "Fix these first: $($m -join '  ')"; $R.Status.ForeColor = $script:VulnColors.Red; return }
        $part = @('Fix', 'Detect', 'Rollback')[$R.Part.SelectedIndex]
        try { $text = New-RunScriptText $s $part } catch { $R.Status.Text = $_.Exception.Message; return }
        if ($R.Sign.Checked -and $R.Cert.SelectedIndex -ge 0) { try { $text = Set-ScriptTextSignature $text $R.Certs[$R.Cert.SelectedIndex] } catch { $R.Status.Text = $_.Exception.Message; return } }
        $pv = @{}; foreach ($row in $R.Params.Rows) { $v = [string]$row.Cells['Value'].Value; if ($v -ne '') { $pv[[string]$row.Cells['Name'].Value] = $v } }
        $devs = @($R.Devices.Text -split '[,;\s]+' | Where-Object { $_ })
        $col = $R.Col.Text.Trim()
        if ($Run) {
            if ($R.ToDevices.Checked -and -not $devs) { $R.Status.Text = 'Type the device name(s) first (start with one).'; return }
            if ($R.ToCol.Checked -and -not $col) { $R.Status.Text = 'Pick the collection first.'; return }
        }
        $name = "CPT - $($s.Name)$(if ($part -ne 'Fix') { " - $part" })"
        if ($name.Length -gt 250) { $name = $name.Substring(0, 250) }
        $target = if ($R.ToCol.Checked) { "collection '$col'" } else { "$($devs.Count) device(s): $($devs -join ', ')" }
        if ($Run -and -not $script:VulnNoConfirm -and [Windows.Forms.MessageBox]::Show("Publish '$name' to SCCM and run it now on $target?$(if ($pv.Count) { "`n`nParameters: $(@($pv.Keys | ForEach-Object { "$_ = $($pv[$_])" }) -join ', ')" })$(if ($part -eq 'Fix' -and -not $s.ReadOnly) { "`n`nIt changes the servers (only where the detection says it is needed)." })", 'Run Scripts', 'YesNo', 'Question') -ne 'Yes') { return }
        $spec = [pscustomobject]@{ Name = $name; Text = $text; Approve = $R.Approve.Checked; Comment = "$($s.Id) v$($s.Version)"; Run = $Run; Collection = $(if ($R.ToCol.Checked) { $col } else { '' }); Devices = $(if ($R.ToCol.Checked) { @() } else { $devs }); Params = $pv }
        $R.Publish.Enabled = $false; $R.Run.Enabled = $false
        $R.Pending = [pscustomobject]@{ Started = (Get-Date).ToString('yyyy-MM-dd HH:mm'); Script = $name; Part = $part; Target = $target; Devices = @($spec.Devices); LibId = $s.Id }
        $ok = Start-SccmJob 'RunScript' $spec {
            param($st)
            $R = $script:RsDlg
            try { if ($R.Lv.IsDisposed) { return } } catch { return }
            $R.Publish.Enabled = $true; $R.Run.Enabled = $true
            if ($st.Failure -or -not $st.Result) { $R.Status.Text = "Failed: $($st.Status)"; $R.Status.ForeColor = $script:VulnColors.Red; return }
            $res = $st.Result
            $R.Status.Text = "$($res.Publish.Name): $(@($res.Publish.Messages) -join '; ')$(if ($res.Run) { " | started on $($res.Run.Targets) device(s)" })"
            $R.Status.ForeColor = if ($res.Publish.Approved) { $script:VulnColors.Green } else { $script:VulnColors.Orange }
            if ($res.Run) {
                $p = $R.Pending; $p | Add-Member -NotePropertyName OperationId -NotePropertyValue $res.Run.OperationId -Force; $p | Add-Member -NotePropertyName Count -NotePropertyValue $res.Run.Targets -Force
                Add-ScriptRun $p; & $script:RsFillRuns; $R.Tabs.SelectedIndex = 2
                if ($R.Runs.Items.Count) { $R.Runs.Items[0].Selected = $true }
            }
        } $R.Status
        if (-not $ok) { $R.Publish.Enabled = $true; $R.Run.Enabled = $true }
    }
    $R.Publish.Add_Click({ if (Assert-ListsLoaded 'Run Scripts') { & $script:RsPublish $false } })
    $R.Run.Add_Click({ if (Assert-ListsLoaded 'Run Scripts') { & $script:RsPublish $true } })

    # ------------------------------------------------------------ AI helpers (background, same order: free AI, then your API)
    $script:RsBackground = {
        param([scriptblock]$Work, $Sync, $Data)
        $rs = [runspacefactory]::CreateRunspace(); $rs.ApartmentState = 'STA'; $rs.Open()
        $ps = [powershell]::Create(); $ps.Runspace = $rs
        $paths = @{ ClaudeKeyPath = $script:ClaudeKeyPath; ClaudeSettingsPath = $script:ClaudeSettingsPath; AiSettingsPath = $script:AiSettingsPath; VulnLibraryPath = $script:VulnLibraryPath; ScriptLibPath = $script:ScriptLibPath }
        $fns = @{}; foreach ($n in @('ConvertTo-AppVersion', 'Compare-AppVersion')) { $c = Get-Command $n -ErrorAction SilentlyContinue; if ($c) { $fns[$n] = $c.ScriptBlock.ToString() } }
        [void]$ps.AddScript({
            param($Root, $Fns, $Paths, $WorkText, $Sync, $Data)
            try {
                . (Join-Path $Root 'TenableCore.ps1'); . (Join-Path $Root 'ScriptsCore.ps1')
                foreach ($k in $Fns.Keys) { Set-Item -Path "function:script:$k" -Value ([scriptblock]::Create($Fns[$k])) }
                foreach ($k in $Paths.Keys) { Set-Variable -Scope Script -Name $k -Value $Paths[$k] }
                & ([scriptblock]::Create($WorkText)) $Sync $Data
            } catch { $Sync.Fatal = $_.Exception.Message } finally { $Sync.Done = $true }
        }).AddArgument($PSScriptRoot).AddArgument($fns).AddArgument($paths).AddArgument($Work.ToString()).AddArgument($Sync).AddArgument($Data)
        @{ Ps = $ps; Handle = $ps.BeginInvoke() }
    }
    # Starts $Work in the background and calls $OnDone($sync) on the window thread when it ends.
    $script:RsStart = {
        param([scriptblock]$Work, $Data, [scriptblock]$OnDone, $Label)
        $R = $script:RsDlg
        $sync = [hashtable]::Synchronized(@{ Done = $false; Status = 'Starting...'; Log = (New-Object System.Collections.ArrayList); Result = $null; Fatal = ''; Stop = $false })
        $R.Job = & $script:RsBackground $Work $sync $Data
        $R.JobSync = $sync; $R.JobDone = $OnDone; $R.JobLabel = $Label
        $R.Timer = New-Object Windows.Forms.Timer -Property @{ Interval = 500 }
        $R.Timer.Add_Tick({
            $R = $script:RsDlg; $s = $R.JobSync
            try { if ($R.Lv.IsDisposed) { $this.Stop(); return } } catch { $this.Stop(); return }
            if ($R.JobLabel) { $R.JobLabel.Text = $s.Status }
            if (-not $s.Done) { return }
            $this.Stop(); $this.Dispose()
            try { $R.Job.Ps.EndInvoke($R.Job.Handle) } catch { }; try { $R.Job.Ps.Runspace.Dispose(); $R.Job.Ps.Dispose() } catch { }
            & $R.JobDone $s
        })
        $R.Timer.Start()
    }
    $R.Find.Add_Click({
        $R = $script:RsDlg
        if (-not $R.Problem.Text.Trim()) { $R.PStatus.Text = 'Describe the problem first.'; return }
        $R.Find.Enabled = $false; $R.UseIt.Enabled = $false; $R.Trail.Text = ''; $R.Hits.Items.Clear()
        $keys = @{}; foreach ($p in @($script:AiProviders.Keys)) { if ($p -ne 'Ollama') { $k = if ($p -eq 'Claude') { Get-ClaudeApiKey } else { Get-AiApiKey $p }; if ($k) { $keys[$p] = $k } } }
        & $script:RsStart {
            param($Sync, $Data)
            $log = { param($t) $Sync.Status = $t; [void]$Sync.Log.Add($t) }
            $Sync.Result = Find-ProblemScript $Data.Problem (Get-AiSettings) $Data.Keys $log
        } @{ Problem = $R.Problem.Text; Keys = $keys } {
            param($s)
            $R = $script:RsDlg
            $R.Find.Enabled = $true
            $R.Trail.Text = (@($s.Log) -join "`r`n")
            if ($s.Fatal -or -not $s.Result) { $R.PStatus.Text = "Failed: $($s.Fatal)"; $R.PStatus.ForeColor = $script:VulnColors.Red; return }
            foreach ($h in @($s.Result.Library)) { $it = New-Object Windows.Forms.ListViewItem([string]$h.Name); foreach ($x in @($h.Category, ($h.Ids -join ', '), $h.Id)) { [void]$it.SubItems.Add([string]$x) }; $it.Tag = $h; [void]$R.Hits.Items.Add($it) }
            $f = $s.Result.Fix
            foreach ($k in 'Fix', 'Detect', 'Rollback') { $R.PBox[$k].Text = ([string]$f.$k) -replace "(?<!`r)`n", "`r`n" }
            $R.Trail.Text += "`r`n" + (@($f.Sources | ForEach-Object { "$(if ($_.Ok) { '[found]' } else { '[none] ' })  $($_.Source): $($_.Detail)" }) -join "`r`n") + $(if ($f.Note) { "`r`nNote: $($f.Note)" })
            $R.ProblemFix = $f
            $R.UseIt.Enabled = [bool]($f.Fix -or $f.Detect)
            $R.PStatus.Text = if ($f.Fix -or $f.Detect) { "Scripts from $($f.Source). Review them before you run them anywhere." } elseif ($R.Hits.Items.Count) { 'No new script, but your library has matches (double-click one).' } else { [string]$f.Action }
            $R.PStatus.ForeColor = [Drawing.SystemColors]::ControlText
        } $R.PStatus
    })
    $R.Hits.Add_DoubleClick({ $R = $script:RsDlg; if ($R.Hits.SelectedItems.Count) { $R.Tabs.SelectedIndex = 0; $R.Search.Text = ''; $R.Cat.SelectedIndex = 0; & $script:RsShow $R.Hits.SelectedItems[0].Tag } })
    $R.UseIt.Add_Click({
        $R = $script:RsDlg; $f = $R.ProblemFix; if (-not $f) { return }
        $first = (($R.Problem.Text -split "`n")[0]).Trim(); if ($first.Length -gt 120) { $first = $first.Substring(0, 120) }
        $R.Lv.SelectedItems.Clear()
        & $script:RsShow (New-LibScript @{ Name = $first; Category = 'My scripts'; Source = 'Yours'; Description = "From: $($f.Source)"; Note = $f.Note; Fix = $f.Fix; Detect = $f.Detect; Rollback = $f.Rollback; Reboot = $f.Reboot })
        $R.Tabs.SelectedIndex = 0
        $R.Status.Text = 'Review the scripts, Check scripts, Test on this PC, then Save to my library and run on one device first.'
    })
    # Explain a script (tab 1) or a failure (tab 3): the AI answers in plain words and, for a failure, a corrected script.
    $script:RsAskAi = {
        param([string]$Prompt, [scriptblock]$OnText)
        $R = $script:RsDlg
        $keys = @{}; foreach ($p in @($script:AiProviders.Keys)) { if ($p -ne 'Ollama') { $k = if ($p -eq 'Claude') { Get-ClaudeApiKey } else { Get-AiApiKey $p }; if ($k) { $keys[$p] = $k } } }
        $R.AiOnText = $OnText
        & $script:RsStart {
            param($Sync, $Data)
            $Sync.Result = Invoke-AiScriptHelp $Data.Prompt (Get-AiSettings) $Data.Keys { param($t) $Sync.Status = $t }
        } @{ Prompt = $Prompt; Keys = $keys } { param($s) & $script:RsDlg.AiOnText $s } $R.Status
    }
    $R.Explain.Add_Click({
        $R = $script:RsDlg
        $code = $R.Box.Fix.Text; if (-not $code.Trim()) { return }
        $R.Explain.Enabled = $false
        & $script:RsAskAi (New-ExplainPrompt $code) {
            param($s)
            $R = $script:RsDlg; $R.Explain.Enabled = $true
            if ($s.Fatal -or -not $s.Result) { $R.Status.Text = "AI: $($s.Fatal)"; return }
            Show-RsText "What this script does ($($s.Result.Source))" $s.Result.Text
        }
    })

    # ------------------------------------------------------------ tab 3 logic
    $script:RsFillRuns = {
        $R = $script:RsDlg
        $R.Runs.BeginUpdate(); $R.Runs.Items.Clear()
        foreach ($run in @(Read-ScriptRuns | Sort-Object Started -Descending)) {
            $it = New-Object Windows.Forms.ListViewItem([string]$run.Started)
            foreach ($x in @($run.Script, $run.Part, $run.Target, $run.Count, $run.OperationId)) { [void]$it.SubItems.Add([string]$x) }
            $it.Tag = $run; [void]$R.Runs.Items.Add($it)
        }
        $R.Runs.EndUpdate()
    }
    $script:RsFillRes = {
        param($Rows)
        $R = $script:RsDlg
        $R.Res.BeginUpdate(); $R.Res.Items.Clear()
        foreach ($x in @($Rows)) {
            $it = New-Object Windows.Forms.ListViewItem([string]$x.Device)
            foreach ($y in @($x.State, $x.ExitCode, $x.Output)) { [void]$it.SubItems.Add([string]$y) }
            $it.ForeColor = if ($x.State -like 'Succeeded*') { $script:VulnColors.Green } elseif ($x.State -eq 'Running') { [Drawing.SystemColors]::GrayText } else { $script:VulnColors.Red }
            $it.Tag = $x; [void]$R.Res.Items.Add($it)
        }
        $R.Res.EndUpdate()
        $ok = @($Rows | Where-Object { $_.State -like 'Succeeded*' }).Count; $bad = @($Rows | Where-Object { $_.State -notlike 'Succeeded*' -and $_.State -ne 'Running' }).Count
        $run = $R.Runs.SelectedItems | Select-Object -First 1
        $tot = if ($run) { [int]$run.Tag.Count } else { @($Rows).Count }
        $R.RSum.Text = "$ok succeeded, $bad failed or needing the fix, $([Math]::Max(0, $tot - @($Rows).Count)) not reported yet"
        $R.ExportC.Enabled = $R.Res.Items.Count -gt 0
    }
    $R.Refresh.Add_Click({
        $R = $script:RsDlg
        $run = @($R.Runs.SelectedItems | ForEach-Object Tag)[0]
        if (-not $run) { $R.StatusC.Text = 'Select a run first.'; return }
        if (-not $run.OperationId) { $R.StatusC.Text = 'This run has no SCCM operation number: look in the console (Monitoring > Script Status).'; return }
        $R.Refresh.Enabled = $false
        $ok = Start-SccmJob 'RunScriptStatus' ([pscustomobject]@{ OperationId = $run.OperationId }) {
            param($st)
            $R = $script:RsDlg
            try { if ($R.Res.IsDisposed) { return } } catch { return }
            $R.Refresh.Enabled = $true
            if ($st.Failure -or $null -eq $st.Result) { $R.StatusC.Text = "Refresh failed: $($st.Status)"; return }
            & $script:RsFillRes @($st.Result)
            $R.StatusC.Text = "Read from SCCM at $(Get-Date -Format 'HH:mm')."
        } $R.StatusC
        if (-not $ok) { $R.Refresh.Enabled = $true }
    })
    $R.ExportC.Add_Click({ Export-ListViewCsv $script:RsDlg.Res "run-script-results-$(Get-Date -Format 'yyyyMMdd-HHmm').csv" })
    $R.Res.Add_SelectedIndexChanged({ $R = $script:RsDlg; $x = @($R.Res.SelectedItems | ForEach-Object Tag)[0]; $R.Why.Enabled = $x -and $x.State -notlike 'Succeeded*' -and $x.State -ne 'Running'; if ($x) { $R.StatusC.Text = "$($x.Device): $($x.Output)" } })
    $R.Why.Add_Click({
        $R = $script:RsDlg
        $x = @($R.Res.SelectedItems | ForEach-Object Tag)[0]; $run = @($R.Runs.SelectedItems | ForEach-Object Tag)[0]
        if (-not $x -or -not $run) { return }
        $s = @($R.Lib | Where-Object Id -eq $run.LibId)[0]
        $code = if ($s) { if ($run.Part -eq 'Rollback') { $s.Rollback } elseif ($run.Part -eq 'Detect') { $s.Detect } else { $s.Fix } } else { '' }
        if (-not $code) { $R.StatusC.Text = 'The script of this run is not in the library any more.'; return }
        $R.Why.Enabled = $false
        & $script:RsAskAi (New-ExplainPrompt $code ([string]$x.ExitCode) ([string]$x.Output)) {
            param($st)
            $R = $script:RsDlg; $R.Why.Enabled = $true
            if ($st.Fatal -or -not $st.Result) { $R.StatusC.Text = "AI: $($st.Fatal)"; return }
            Show-RsText "Why it failed ($($st.Result.Source))" $st.Result.Text
            if ($st.Result.Fix) { $R.Tabs.SelectedIndex = 0; $R.Box.Fix.Text = $st.Result.Fix -replace "(?<!`r)`n", "`r`n"; $R.Status.Text = 'The corrected script from the AI is in the editor: check it, test it, save it as a new version.' }
        }
    })

    # ------------------------------------------------------------ tab 4 logic
    $R.HChecked = New-Object System.Collections.Generic.HashSet[string]
    $script:RsFillH = {
        $R = $script:RsDlg
        $words = @($R.HSearch.Text -split '\s+' | Where-Object { $_ })
        $lvl = $R.HLevel.SelectedIndex; $sc = @('', 'MS', 'DC')[$R.HScope.SelectedIndex]
        $rows = @($R.Hard | Where-Object {
            $h = $_; $hay = "$($h.Name) $($h.Id)"
            if ($lvl -and $h.Level -ne $lvl) { return $false }
            if ($sc -and $h.Scope -and $h.Scope -ne $sc) { return $false }
            foreach ($w in $words) { if ($hay -notlike "*$w*") { return $false } }
            $true })
        $R.HFilling = $true
        $R.HLv.BeginUpdate(); $R.HLv.Items.Clear()
        foreach ($h in $rows) {
            $it = New-Object Windows.Forms.ListViewItem([string]$h.Name)
            $kind = if (@($h.Reg).Count) { 'Registry' } elseif ($h.Audit) { 'Audit policy' } else { 'Service' }
            foreach ($x in @($(if ($h.Level) { $h.Level } else { '' }), $(switch ($h.Scope) { 'MS' { 'Member servers' } 'DC' { 'Domain controllers' } default { 'All servers' } }), $kind, $(if ($h.Reboot) { 'Yes' } else { '' }), $(if ($R.HMark) { [string]$R.HMark[$h.Id] } else { '' }))) { [void]$it.SubItems.Add([string]$x) }
            $it.ToolTipText = "$($h.Description)$(if ($h.Note) { "  $($h.Note)" })"
            $it.Tag = $h; $it.Checked = $R.HChecked.Contains($h.Id)
            [void]$R.HLv.Items.Add($it)
        }
        $R.HLv.EndUpdate(); $R.HFilling = $false
        $R.HCount.Text = "$($rows.Count) shown, $($R.HChecked.Count) ticked of $(@($R.Hard).Count)"
    }
    $script:RsTicked = { $R = $script:RsDlg; @($R.Hard | Where-Object { $R.HChecked.Contains($_.Id) }) }
    $R.HLv.Add_ItemChecked({
        $R = $script:RsDlg; if ($R.HFilling) { return }
        $id = $_.Item.Tag.Id
        if ($_.Item.Checked) { [void]$R.HChecked.Add($id) } else { [void]$R.HChecked.Remove($id) }
        $R.HCount.Text = "$($R.HLv.Items.Count) shown, $($R.HChecked.Count) ticked of $(@($R.Hard).Count)"
    })
    $R.HSearch.Add_TextChanged({ & $script:RsFillH })
    $R.HLevel.Add_SelectedIndexChanged({ & $script:RsFillH })
    $R.HScope.Add_SelectedIndexChanged({ & $script:RsFillH })
    $R.HAll.Add_Click({ $R = $script:RsDlg; foreach ($it in $R.HLv.Items) { [void]$R.HChecked.Add($it.Tag.Id) }; & $script:RsFillH })
    $R.HNone.Add_Click({ $R = $script:RsDlg; $R.HChecked.Clear(); & $script:RsFillH })
    $R.HCheck.Add_Click({
        $R = $script:RsDlg
        $items = & $script:RsTicked
        if (-not $items) { $R.HStatus.Text = 'Tick the settings first.'; return }
        $R.Dlg.Cursor = 'WaitCursor'
        try { $hr = Invoke-ScriptHere (New-HardeningScript $items 'Detect') @{} 300 } finally { $R.Dlg.Cursor = 'Default' }
        $need = @{}; foreach ($l in ($hr.Out -split "`r?`n")) { if ($l -match '^NEEDED: (.+)$') { $need[$Matches[1].Trim()] = $true } }
        $R.HMark = @{}; foreach ($h in $items) { $R.HMark[$h.Id] = if ($hr.Code -notin 0, 1) { 'error' } elseif ($need[$h.Name]) { 'Not set' } else { 'OK' } }
        & $script:RsFillH
        $R.HStatus.Text = "This PC: $((($hr.Out -split "`r?`n")[0]).Trim())$(if ($hr.Err) { "  $($hr.Err)" })  (audit settings need this window to run as administrator)"
    })
    $R.HBuild.Add_Click({
        $R = $script:RsDlg
        $items = & $script:RsTicked
        if (-not $items) { $R.HStatus.Text = 'Tick the settings first.'; return }
        $levels = @($items | ForEach-Object Level | Where-Object { $_ } | Sort-Object -Unique)
        $e = New-LibScript @{ Name = "Hardening: $($items.Count) CIS setting(s) $(Get-Date -Format 'yyyy-MM-dd')"; Category = 'CIS hardening'; Source = 'Yours'
            Description = "Your pick of $($items.Count) CIS setting(s)$(if ($levels) { " (Level $($levels -join ' and '))" }): $(@($items | Select-Object -First 6 | ForEach-Object { ($_.Name -replace '^Ensure ''([^'']+)''.*$', '$1') }) -join '; ')$(if ($items.Count -gt 6) { '; ...' })"
            Detect = (New-HardeningScript $items 'Detect'); Fix = (New-HardeningScript $items 'Fix'); Rollback = (New-HardeningScript $items 'Rollback'); Reboot = [bool]@($items | Where-Object Reboot).Count }
        $R.Lv.SelectedItems.Clear()
        & $script:RsShow $e
        $R.Tabs.SelectedIndex = 0
        $R.Status.Text = 'Save it to your library, then run it on one server first (Fix), check tab 3, then on the collection.'
    })

    # ------------------------------------------------------------ start
    if ($script:Lists) { $R.Col.Items.AddRange(@($script:Lists.Collections | Where-Object { $_ })) }
    & $script:RsLoad
    $R.Hard = @(Get-HardeningItems $R.Lib); & $script:RsFillH
    & $script:RsFillRuns
    $R.Why.Enabled = $false; $R.ExportC.Enabled = $false
    if ($Prefill -is [hashtable] -and $Prefill.ContainsKey('Tab')) { $R.Tabs.SelectedIndex = [int]$Prefill.Tab }
    elseif ($Prefill) { & $script:RsShow (New-LibScript $Prefill); $R.Status.Text = 'From the Vulnerabilities window: review, choose devices or a collection, then Publish and run.' }
    elseif ($R.Lv.Items.Count) { $R.Lv.Items[0].Selected = $true }
    Set-Branding $dlg 'Run Scripts' -FooterOnly
    if ($script:DialogProbe) { & $script:DialogProbe $dlg 'runscripts'; return }
    [void]$dlg.ShowDialog($form)
    $dlg.Dispose()
}
# A read-only text window (AI explanations).
function Show-RsText([string]$Title, [string]$Text) {
    $f = New-Dialog $Title 820 560
    $tb = New-Object Windows.Forms.TextBox -Property @{ Location = '12,12'; Size = '780,450'; Multiline = $true; ReadOnly = $true; ScrollBars = 'Vertical'; Text = ($Text -replace "(?<!`r)`n", "`r`n"); BackColor = [Drawing.SystemColors]::Window }
    $f.Controls.Add($tb)
    $ok = New-Object Windows.Forms.Button -Property @{ Text = 'Close'; Location = '702,474'; Size = '90,30'; DialogResult = 'OK' }; $f.Controls.Add($ok)
    $f.AcceptButton = $ok
    if ($script:DialogProbe) { $script:RsLastText = $Text; $f.Dispose(); return }
    [void]$f.ShowDialog(); $f.Dispose()
}
