# Detection-GUI.ps1 - detection methods on the "Publish to SCCM" screen.
# Dot-sourced by SccmPublisher-GUI.ps1 at the end (same scope: it uses that screen's grid, settings and log).
#
#   Detection column   how SCCM will know each app is installed; warns about rules that are known to go wrong
#   Detection window   choose the type (MSI product code, file version, file exists, registry, Programs and
#                      Features, PowerShell script), fill it from the installer or from a device that has the app,
#                      see what SCCM gets, and test it on devices before publishing. Saved per app.
#   Detection check    the detection methods of the apps already in SCCM: problems found, test on a device,
#                      and the suggested fix applied to the ticked apps (only the detection method changes)
#   Pre-flight check   also warns about untested or risky detection methods of the ticked apps
# The engine is DetectionCore.ps1.

$script:DetectionCorePath = Join-Path $PSScriptRoot 'DetectionCore.ps1'
$script:ColWarn = [Drawing.Color]::FromArgb(154, 103, 0); $script:ColWarnBg = [Drawing.Color]::FromArgb(255, 244, 214)
$script:ColOk = [Drawing.Color]::FromArgb(15, 123, 63); $script:ColOkBg = [Drawing.Color]::FromArgb(227, 244, 234)
$script:ColBad = [Drawing.Color]::FromArgb(196, 43, 28); $script:ColBadBg = [Drawing.Color]::FromArgb(253, 231, 229)
$script:ColGrey = [Drawing.Color]::FromArgb(95, 107, 122)

# ---------------------------------------------------------------- background work (tests on devices)
# A test can take a while (remoting to several devices): it runs as a PowerShell job; one timer checks them.
$script:DetJobs = New-Object System.Collections.ArrayList
$script:DetTimer = New-Object Windows.Forms.Timer -Property @{ Interval = 400 }
$script:DetTimer.Add_Tick({
    foreach ($j in @($script:DetJobs)) {
        if ($j.Job.State -notin 'Completed', 'Failed', 'Stopped') { continue }
        $script:DetJobs.Remove($j)
        $err = $null
        $res = @(Receive-Job -Job $j.Job -ErrorAction SilentlyContinue -ErrorVariable err)
        Remove-Job -Job $j.Job -Force -ErrorAction SilentlyContinue
        try { & $j.OnDone $res $(if ($err) { [string]$err[0] } else { '' }) } catch { try { Add-LogLine ('{0:yyyy-MM-dd HH:mm:ss} [WARN] Detection: {1}' -f (Get-Date), $_.Exception.Message) } catch { } }
    }
    if (-not $script:DetJobs.Count) { $script:DetTimer.Stop() }
})
function Start-DetectionJob([scriptblock]$Work, [object[]]$ArgList, [scriptblock]$OnDone) {
    $job = Start-Job -ScriptBlock {
        param($Core, $Data, $WorkText, $A)
        if ($Data) { $env:CPT_DATA = $Data }
        . $Core
        & ([scriptblock]::Create($WorkText)) @A
    } -ArgumentList $script:DetectionCorePath, $env:CPT_DATA, $Work.ToString(), $ArgList
    [void]$script:DetJobs.Add([pscustomobject]@{ Job = $job; OnDone = $OnDone })
    $script:DetTimer.Start()
}
# The account for testing on other devices: the saved SCCM account when the profile uses one.
function Get-DetectionCredential { try { if (-not (Get-Cfg).UseCurrentAccount) { Get-SccmCredential } } catch { $null } }

# ---------------------------------------------------------------- what the Detection column shows
function Get-DetectionProductInfo([string]$Product) {
    $pkg = $null; $meta = $null
    try { $pkg = Get-LocalPackage $txtDl.Text $Product } catch { }
    if ($Product -like 'cat:*') { if ($pkg) { try { $meta = Get-CatalogSccmMeta $pkg } catch { } } }
    else { $meta = $script:SccmProducts[$Product] }
    [pscustomobject]@{ Pkg = $pkg; Meta = $meta; AppName = $(if ($meta -and $meta.AppName) { [string]$meta.AppName } else { [string]$catNames[$Product] }) }
}
function Get-DetectionCellInfo([string]$Product) {
    $info = Get-DetectionProductInfo $Product
    $rule = Get-DetectionRule $Product
    $custom = $rule -and $rule.Type -and $rule.Type -ne 'Auto'
    $tip = @(); $level = 'Info'
    if ($custom) {
        $sum = Get-DetectionSummary $rule
        $warn = @(Get-DetectionWarnings $rule $info.AppName)
        $errs = @(Get-DetectionErrors $rule)
        $text = $sum[0]
        $tip += "$($sum[0])`n$($sum[1])"
        if ($errs.Count) { $level = 'Bad'; $text = "✖ $text"; $tip += 'Not complete: ' + ($errs -join '; ') }
        elseif ($warn.Count) { $level = 'Warn'; $text = "⚠ $text"; $tip += @($warn | ForEach-Object { "⚠ $_" }) }
        else { $level = 'Ok' }
    } else {
        $auto = Get-AutoDetectionRule $Product $info.Meta $info.Pkg
        $text = "Automatic: $($auto.Note)"
        $tip += "Automatic (what the tool did before): $($auto.Note)"
        if ($auto.Like -eq 'MsiCode' -and $info.AppName -match "\b($script:SelfUpdatingApps)\b") {
            $level = 'Warn'; $text = "⚠ $text"; $tip += "⚠ $($info.AppName) updates itself: the MSI product code changes and SCCM then says `"not installed`". Click to choose File version or Programs and Features."
        }
    }
    $t = if ($rule) { $rule.LastTest } else { $null }
    if ($t -and [string]$t.Key -eq (Get-DetectionKey $rule)) {
        $tip += "Last test $($t.When): $(if ($t.Detected) { "detected on $($t.Detected)" })$(if ($t.NotDetected) { "; not detected on $($t.NotDetected)" })$(if ($t.Errors) { "; not reached: $($t.Errors)" })"
        if ($level -eq 'Ok' -and $t.Detected) { $text += '  ✓ tested' }
    } elseif ($custom) { $tip += 'Not tested yet: click, then Test now.' }
    $tip += 'Click to change, preview and test.'
    [pscustomobject]@{ Text = $text; Level = $level; Tip = ($tip -join "`n") }
}
function Set-DetectionCell($row) {
    $i = Get-DetectionCellInfo ([string]$row.Tag)
    $c = $row.Cells['Detection']
    $c.Value = $i.Text; $c.ToolTipText = $i.Tip
    $st = $c.Style
    switch ($i.Level) {
        'Ok' { $st.ForeColor = $script:ColOk; $st.BackColor = [Drawing.Color]::White }
        'Warn' { $st.ForeColor = $script:ColWarn; $st.BackColor = $script:ColWarnBg }
        'Bad' { $st.ForeColor = $script:ColBad; $st.BackColor = $script:ColBadBg }
        default { $st.ForeColor = $script:ColGrey; $st.BackColor = [Drawing.Color]::White }
    }
    $st.SelectionForeColor = $st.ForeColor; $st.SelectionBackColor = $(if ($i.Level -in 'Warn', 'Bad') { $st.BackColor } else { [Drawing.Color]::FromArgb(230, 238, 247) })
}
function Update-DetectionCells { foreach ($r in $grid.Rows) { try { Set-DetectionCell $r } catch { } } }

$colDetect = New-Object Windows.Forms.DataGridViewTextBoxColumn -Property @{ Name = 'Detection'; HeaderText = 'Detection (click)'; FillWeight = 140; ReadOnly = $true }
$colDetect.ToolTipText = 'How SCCM will know the app is installed after the install. Click a cell to change it, see what SCCM gets, and test it on devices.'
$grid.Columns.Insert($grid.Columns['Status'].Index + 1, $colDetect)
$colDetect.DefaultCellStyle.Font = $form.Font
$itDet = New-Object Windows.Forms.ToolStripMenuItem($colDetect.HeaderText); $itDet.Tag = 'Detection'; $itDet.CheckOnClick = $true; $itDet.Checked = $true
$itDet.Add_CheckedChanged({ $grid.Columns[$this.Tag].Visible = $this.Checked })
$mnuCols.Items.Insert(3, $itDet)
$grid.Add_CellClick({
    param($s, $e)
    if ($e.RowIndex -lt 0 -or $e.ColumnIndex -lt 0) { return }
    if ($grid.Columns[$e.ColumnIndex].Name -ne 'Detection') { return }
    Show-DetectionDialog $grid.Rows[$e.RowIndex]
})
$grid.Add_RowsAdded({ param($s, $e) for ($i = $e.RowIndex; $i -lt $e.RowIndex + $e.RowCount; $i++) { try { if ($grid.Rows[$i].Tag) { Set-DetectionCell $grid.Rows[$i] } } catch { } } })
$grid.Add_CellValueChanged({ param($s, $e) if ($e.RowIndex -ge 0 -and $grid.Columns[$e.ColumnIndex].Name -eq 'Downloaded') { try { Set-DetectionCell $grid.Rows[$e.RowIndex] } catch { } } })

# ---------------------------------------------------------------- the Detection window
function Show-DetectionDialog($Row) {
    $grid.EndEdit() | Out-Null
    $p = [string]$Row.Tag
    $info = Get-DetectionProductInfo $p
    $name = [string]$Row.Cells['Product'].Value
    $saved = Get-DetectionRule $p
    $r = Show-DetectionEditor -Title "Detection method · $name $(if ($info.Pkg) { $info.Pkg.Version })" -Rule $saved -AppName $(if ($info.AppName) { $info.AppName } else { $name }) -Version $(if ($info.Pkg) { [string]$info.Pkg.Version } else { '' }) -Product $p -Info $info -SaveText "Save for $name"
    if ($null -ne $r) {
        Save-DetectionRule $p $(if ($r.Type -eq 'Auto') { $null } else { $r })
        Set-DetectionCell $Row
        $lblCurrent.Text = "$name detection: $((Get-DetectionSummary $r)[0]) (used for every new version, also by option 3 and the scheduled run)"
    }
}

# The editor. Returns the rule (Type Auto = automatic) or $null when cancelled.
# $Product + $Info: an app of the Publish list (automatic rule, installer, last test). Without them: a rule of an app in SCCM.
function Show-DetectionEditor([string]$Title, $Rule, [string]$AppName, [string]$Version, [string]$Product = '', $Info = $null, [string]$SaveText = 'Save') {
    $dlg = New-Object Windows.Forms.Form -Property @{ Text = $Title; ClientSize = New-Object Drawing.Size(1000, 668); StartPosition = 'CenterParent'; Font = $form.Font
        FormBorderStyle = 'FixedDialog'; MaximizeBox = $false; MinimizeBox = $false; ShowInTaskbar = $false; BackColor = [Drawing.Color]::White }
    if (Get-Command Register-UiScale -ErrorAction SilentlyContinue) { [void](Register-UiScale $dlg) }
    $D = @{ Product = $Product; Info = $Info; AppName = $AppName; Version = $Version; Types = [ordered]@{}; F = @{}; Busy = $false }
    $script:DetD = $D
    $add = { param($parent, $t, $props) $c = New-Object "Windows.Forms.$t" -Property $props; $parent.Controls.Add($c); $c }
    $bold = New-Object Drawing.Font($form.Font, [Drawing.FontStyle]::Bold)
    $head = { param($parent, $text, $y, $x = 0) $l = & $add $parent Label @{ Text = $text.ToUpper(); Location = "$x,$y"; AutoSize = $true; ForeColor = $script:ColGrey }; $l.Font = New-Object Drawing.Font($form.Font.FontFamily, 8.25); $l }

    # ---- 1 · Type (left)
    $left = & $add $dlg Panel @{ Location = '12,12'; Size = '290,600' }
    & $head $left '1 · Type' 0 | Out-Null
    $desc = [ordered]@{
        Auto = 'What the tool did before: MSI product code for MSI files, the built-in rule for the others.'
        MsiCode = 'The MSI product code, optionally with version ≥. Bad for apps that update themselves.'
        File = 'A file''s version is this or newer. Survives self-updates. Best for most apps.'
        FileExists = 'A file or folder is there. For apps whose folder has the version in its name.'
        Registry = 'Any registry key or value, compared as version, number or text.'
        Arp = 'The Programs and Features entry: display name and version ≥. Checks 64 and 32 bit.'
        Script = 'Your own PowerShell: it prints something and exits 0 = installed.'
    }
    $y = 22
    foreach ($k in $desc.Keys) {
        $rb = & $add $left RadioButton @{ Text = $script:DetectionTypes[$k]; Tag = $k; Location = "4,$y"; AutoSize = $true; Font = $bold }
        & $add $left Label @{ Text = $desc[$k]; Location = "22,$($y + 21)"; Size = '262,32'; ForeColor = $script:ColGrey } | Out-Null
        $D.Types[$k] = $rb
        $rb.Add_CheckedChanged({ if ($this.Checked) { Set-DetFieldLayout ([string]$this.Tag); Update-DetPreview } })
        $y += 60
    }
    $D.TypeNote = & $add $left Label @{ Text = ''; Location = "4,$($y + 4)"; Size = '280,60'; ForeColor = $script:ColGrey }

    # ---- right side
    $right = & $add $dlg Panel @{ Location = '314,12'; Size = '674,600' }
    $D.Right = $right
    & $head $right '2 · Settings' 0 | Out-Null
    $D.FromInstaller = & $add $right Button @{ Text = 'Read from the installer file'; Location = '0,20'; Size = "$((Get-TextWidth 'Read from the installer file' $form.Font) + 24),28" }
    $D.FromDevice = & $add $right Button @{ Text = 'Pick from an installed device...'; Location = "$($D.FromInstaller.Right + 6),20"; Size = "$((Get-TextWidth 'Pick from an installed device...' $form.Font) + 24),28" }
    $D.FromNote = & $add $right Label @{ Text = 'Fills the fields from the real MSI / EXE, or from a PC that already has the app.'; Location = "$($D.FromDevice.Right + 8),20"; Size = "$(674 - $D.FromDevice.Right - 8),30"; ForeColor = $script:ColGrey }
    $D.FromInstaller.Enabled = [bool]($Info -and $Info.Pkg -and (Test-Path -LiteralPath $Info.Pkg.Path -PathType Leaf -ErrorAction SilentlyContinue))
    $fields = & $add $right Panel @{ Location = '0,56'; Size = '674,160' }
    $D.Fields = $fields
    $F = $D.F
    $lbl = { param($key, $text) $F["L_$key"] = & $add $fields Label @{ Text = $text; AutoSize = $true; Visible = $false } }
    $txt = { param($key, $text, $w) & $lbl $key $text; $F[$key] = & $add $fields TextBox @{ Width = $w; Visible = $false } ; $F[$key].Add_TextChanged({ Update-DetPreview }) }
    $cmb = { param($key, $items, $w) $F[$key] = & $add $fields ComboBox @{ Width = $w; DropDownStyle = 'DropDownList'; Visible = $false }; foreach ($i in $items) { [void]$F[$key].Items.Add($i) }; $F[$key].Add_SelectedIndexChanged({ Update-DetPreview }) }
    $hint = { param($key, $text) $F["H_$key"] = & $add $fields Label @{ Text = $text; AutoSize = $true; ForeColor = $script:ColGrey; Visible = $false } }
    & $txt 'Path' 'Folder' 420; & $txt 'File' 'File' 220; & $hint 'File' '(empty = the folder exists)'
    & $txt 'ProductCode' 'Product code' 300
    & $lbl 'Version' 'Version'; $F.CheckVersion = & $add $fields CheckBox @{ Text = 'and version'; AutoSize = $true; Visible = $false }; $F.CheckVersion.Add_CheckedChanged({ Update-DetPreview })
    & $cmb 'Operator' @($script:DetectionOperatorNames.Values) 160
    $F.Version = & $add $fields TextBox @{ Width = 150; Visible = $false }; $F.Version.Add_TextChanged({ Update-DetPreview })
    & $hint 'Version' '{version} = the downloaded version'
    & $cmb 'Hive' @('LocalMachine', 'CurrentUser', 'ClassesRoot', 'Users', 'CurrentConfig') 160
    & $lbl 'Hive' 'Hive'
    & $txt 'Key' 'Key' 520; & $txt 'ValueName' 'Value name' 220; & $hint 'ValueName' '(empty = the key exists)'
    & $lbl 'Compare' 'Compare'; & $cmb 'DataType' @('Version', 'String', 'Integer') 90
    $F.Value = & $add $fields TextBox @{ Width = 150; Visible = $false }; $F.Value.Add_TextChanged({ Update-DetPreview })
    & $txt 'Name' 'Display name' 320; & $lbl 'Match' 'Name match'; & $cmb 'Match' @('Starts with', 'Exact', 'Contains') 160
    & $txt 'Publisher' 'Publisher' 220; & $hint 'Publisher' '(optional)'
    $F.Is64 = & $add $fields CheckBox @{ Text = '64-bit (on: SCCM looks in C:\Program Files and the 64-bit registry, not the 32-bit redirect)'; AutoSize = $true; Visible = $false; Checked = $true }
    $F.Is64.Add_CheckedChanged({ Update-DetPreview })
    $F.Script = & $add $fields TextBox @{ Multiline = $true; ScrollBars = 'Both'; WordWrap = $false; Size = '674,156'; Font = New-Object Drawing.Font('Consolas', 9); Visible = $false; AcceptsTab = $true }
    $F.Script.Add_TextChanged({ Update-DetPreview })
    $F.AutoNote = & $add $fields Label @{ Size = '674,60'; Visible = $false }
    $F.MakeOwn = & $add $fields Button @{ Text = 'Edit it as my own rule'; Size = "$((Get-TextWidth 'Edit it as my own rule' $form.Font) + 24),28"; Visible = $false }
    $F.MakeOwn.Add_Click({
        $D = $script:DetD
        $x = if ($D.Info) { ConvertTo-ExplicitDetectionRule $D.Product $D.Info.Meta $D.Info.Pkg } else { $null }
        if (-not $x) { $x = [ordered]@{ Type = 'Arp'; Name = (($D.AppName -replace '\s+v?\d+(\.\d+)+\S*$', '').Trim()); Match = 'StartsWith'; Operator = 'GreaterEquals'; Version = '{version}' } }
        Set-DetDialogRule $x
    })

    $D.Warn = & $add $right Label @{ Location = '0,222'; Size = '674,46'; BackColor = $script:ColWarnBg; ForeColor = [Drawing.Color]::FromArgb(92, 64, 0); Padding = New-Object Windows.Forms.Padding(8, 5, 6, 4); Visible = $false }
    & $head $right '3 · What SCCM will get' 276 | Out-Null
    $D.Preview = & $add $right TextBox @{ Location = '0,294'; Size = '300,122'; Multiline = $true; ReadOnly = $true; ScrollBars = 'Vertical'; Font = New-Object Drawing.Font('Consolas', 8.25); BackColor = [Drawing.Color]::FromArgb(250, 251, 252) }
    $D.ScriptView = & $add $right TextBox @{ Location = '308,294'; Size = '366,122'; Multiline = $true; ReadOnly = $true; ScrollBars = 'Both'; WordWrap = $false; Font = New-Object Drawing.Font('Consolas', 8.25); BackColor = [Drawing.Color]::FromArgb(250, 251, 252) }
    & $head $right '4 · Test before publishing' 426 | Out-Null
    $D.Devices = & $add $right TextBox @{ Location = '0,446'; Width = 470; Text = 'this PC' }
    $tipDl.SetToolTip($D.Devices, 'Device names separated by commas. "this PC" = this computer. Other devices are tested with PowerShell remoting (WinRM) and need admin rights there; the saved SCCM account is used when the profile has one.')
    $D.TestBtn = & $add $right Button @{ Text = 'Test now'; Location = '478,444'; Size = '100,28'; Font = $bold }
    $D.TestNote = & $add $right Label @{ Text = ''; Location = '584,450'; Size = '90,18'; ForeColor = $script:ColGrey; AutoEllipsis = $true }
    $D.Lv = & $add $right ListView @{ Location = '0,478'; Size = '674,122'; View = 'Details'; FullRowSelect = $true; GridLines = $true; HeaderStyle = 'Nonclickable' }
    foreach ($c in @(@('Device', 120), @('Found', 220), @('Result', 96), @('Why', 230))) { [void]$D.Lv.Columns.Add($c[0], $c[1]) }

    # ---- footer
    $foot = & $add $dlg Panel @{ Location = '0,620'; Size = '1000,48'; BackColor = [Drawing.Color]::FromArgb(250, 251, 252) }
    $D.Reset = & $add $foot LinkLabel @{ Text = 'Reset to automatic'; Location = '14,16'; AutoSize = $true; LinkColor = $script:Accent }
    & $add $foot Label @{ Text = 'Saved per app: {version} becomes each new version. Also used by the scheduled run.'; Location = '150,16'; AutoSize = $true; ForeColor = $script:ColGrey } | Out-Null
    $D.Save = & $add $foot Button @{ Text = $SaveText; Size = "$([Math]::Max(110, (Get-TextWidth $SaveText $bold) + 30)),32"; Font = $bold; DialogResult = 'OK' }
    $D.Save.Location = New-Object Drawing.Point((986 - $D.Save.Width), 8)
    $cancel = & $add $foot Button @{ Text = 'Cancel'; Size = '90,32'; DialogResult = 'Cancel' }
    $cancel.Location = New-Object Drawing.Point(($D.Save.Left - 98), 8)
    $dlg.CancelButton = $cancel
    $D.Reset.Add_LinkClicked({ $script:DetD.Types['Auto'].Checked = $true })

    $D.FromInstaller.Add_Click({
        $D = $script:DetD
        try {
            $i = Read-InstallerDetection $D.Info.Pkg.Path
            Set-DetDialogRule (New-DetectionRuleFromInstaller $i $D.AppName)
            $D.FromNote.Text = "Read $($i.Kind): $($i.Name) $($i.Version)$(if ($i.ProductCode) { ", $($i.ProductCode)" })"
        } catch { $D.FromNote.Text = "Could not read the installer: $($_.Exception.Message)" }
    })
    $D.FromDevice.Add_Click({ $x = Show-InstalledAppPicker $script:DetD.AppName; if ($x) { Set-DetDialogRule $x } })
    $D.TestBtn.Add_Click({
        $D = $script:DetD
        $rule = Get-DetTestRule
        if (-not $rule) { return }
        $devs = @(ConvertTo-DetectionDeviceList $D.Devices.Text)
        if (-not $devs.Count) { $devs = @('.') }
        $D.Lv.Items.Clear(); $D.TestBtn.Enabled = $false; $D.TestNote.Text = 'testing...'
        $D.Tested = Get-DetDialogRule
        Start-DetectionJob { param($R, $Devs, $Cred) Test-DetectionRule $R $Devs $Cred } @($rule, $devs, (Get-DetectionCredential)) {
            param($res, $err)
            $D = $script:DetD
            try { if ($D.Lv.IsDisposed) { return } } catch { return }
            $D.TestBtn.Enabled = $true
            $D.TestNote.Text = if ($err) { 'failed' } else { "$(@($res | Where-Object Detected).Count) of $(@($res).Count)" }
            foreach ($x in $res) {
                $it = New-Object Windows.Forms.ListViewItem([string]$x.Device); $it.UseItemStyleForSubItems = $false
                [void]$it.SubItems.Add([string]$x.Found)
                $s = $it.SubItems.Add($(if ($x.Error) { 'Not reached' } elseif ($x.Detected) { 'Detected' } else { 'Not detected' }))
                $s.ForeColor = if ($x.Error) { $script:ColBad } elseif ($x.Detected) { $script:ColOk } else { $script:ColWarn }
                [void]$it.SubItems.Add([string]$x.Why)
                [void]$D.Lv.Items.Add($it)
            }
            if ($err) { $it = New-Object Windows.Forms.ListViewItem('-'); [void]$it.SubItems.Add($err); [void]$D.Lv.Items.Add($it) }
            if ($D.Product -and $res) { try { Save-DetectionTest $D.Product $D.Tested $res } catch { } }
        }
    })

    # ---- start
    $start = if ($Rule -and $Rule.Type -and $Rule.Type -ne 'Unknown') { ConvertTo-DetectionRule $Rule } else { [ordered]@{ Type = 'Auto' } }
    if (-not $Product -and $start.Type -eq 'Auto') { $D.Types['Auto'].Enabled = $false }
    if (-not $Product) { $D.Reset.Visible = $false }
    Set-DetDialogRule $start
    if ($Rule -and $Rule.LastTest -and [string]$Rule.LastTest.Key -eq (Get-DetectionKey $Rule)) { $D.TestNote.Text = "last: $($Rule.LastTest.When)" }
    Set-Branding $dlg 'Detection method' -FooterOnly
    if ($script:DetectionDialogProbe) { $res = & $script:DetectionDialogProbe $dlg $D } else { $res = $dlg.ShowDialog((Get-OwnerForm)) }
    $out = if ([string]$res -eq 'OK' -or $dlg.DialogResult -eq 'OK') { Get-DetDialogRule } else { $null }
    $dlg.Dispose()
    $out
}
# Each row: the label, then the controls on that line.
$script:DetLayout = @{
    Auto = @(, @('', 'AutoNote'))
    MsiCode = @(@('ProductCode', 'ProductCode'), @('Version', 'CheckVersion', 'Operator', 'Version', 'H_Version'))
    File = @(@('Path', 'Path'), @('File', 'File'), @('Version', 'Operator', 'Version', 'H_Version'), @('', 'Is64'))
    FileExists = @(@('Path', 'Path'), @('File', 'File', 'H_File'), @('', 'Is64'))
    Registry = @(@('Hive', 'Hive'), @('Key', 'Key'), @('ValueName', 'ValueName', 'H_ValueName'), @('Compare', 'DataType', 'Operator', 'Value'), @('', 'Is64'))
    Arp = @(@('Name', 'Name'), @('Match', 'Match'), @('Version', 'Operator', 'Version', 'H_Version'), @('Publisher', 'Publisher', 'H_Publisher'))
    Script = @(, @('', 'Script'))
}
function Set-DetFieldLayout([string]$Type) {
    $D = $script:DetD; $F = $D.F
    foreach ($c in @($D.Fields.Controls)) { $c.Visible = $false }
    $y = 0
    foreach ($row in $script:DetLayout[$Type]) {
        $lk = $row[0]
        if ($lk -and $F["L_$lk"]) { $l = $F["L_$lk"]; $l.Location = New-Object Drawing.Point(0, ($y + 4)); $l.Visible = $true }
        $x = 110
        foreach ($k in @($row | Select-Object -Skip 1)) {
            $c = $F[$k]; if (-not $c) { continue }
            if ($k -in 'Script', 'AutoNote') { $c.Location = New-Object Drawing.Point(0, 0); $c.Visible = $true; continue }
            $small = $c -is [Windows.Forms.Label] -or $c -is [Windows.Forms.CheckBox]
            $c.Location = New-Object Drawing.Point($x, $(if ($small) { $y + 4 } else { $y }))
            $c.Visible = $true
            $x += $(if ($small) { (Get-TextWidth $c.Text $c.Font) + 24 } else { $c.Width + 8 })
        }
        $y += 32
    }
    if ($Type -eq 'Auto') { $F.MakeOwn.Location = New-Object Drawing.Point(0, 66); $F.MakeOwn.Visible = [bool]$D.Product }
    # Registry can also check that a value exists.
    $want = @($script:DetectionOperatorNames.Values) + $(if ($Type -eq 'Registry') { @('Exists') } else { @() })
    if ($F.Operator.Items.Count -ne $want.Count) { $sel = $F.Operator.SelectedItem; $F.Operator.Items.Clear(); foreach ($i in $want) { [void]$F.Operator.Items.Add($i) }; if ($sel -and $F.Operator.Items.Contains($sel)) { $F.Operator.SelectedItem = $sel } else { $F.Operator.SelectedIndex = 0 } }
    if ($F.Operator.SelectedIndex -lt 0) { $F.Operator.SelectedIndex = 0 }
}
function Get-DetOperatorKey([string]$Text) { if ($Text -eq 'Exists') { return 'Exists' }; foreach ($k in $script:DetectionOperatorNames.Keys) { if ($script:DetectionOperatorNames[$k] -eq $Text) { return $k } }; 'GreaterEquals' }
function Get-DetDialogRule {
    $D = $script:DetD; $F = $D.F
    $type = @($D.Types.Keys | Where-Object { $D.Types[$_].Checked })[0]
    $op = Get-DetOperatorKey ([string]$F.Operator.SelectedItem)
    switch ($type) {
        'MsiCode' { [ordered]@{ Type = 'MsiCode'; ProductCode = $F.ProductCode.Text.Trim(); CheckVersion = $F.CheckVersion.Checked; Operator = $op; Version = $F.Version.Text.Trim() } }
        'File' { [ordered]@{ Type = 'File'; Path = $F.Path.Text.Trim().TrimEnd('\'); File = $F.File.Text.Trim(); Operator = $op; Version = $F.Version.Text.Trim(); Is64 = $F.Is64.Checked } }
        'FileExists' { [ordered]@{ Type = 'FileExists'; Path = $F.Path.Text.Trim().TrimEnd('\'); File = $F.File.Text.Trim(); Is64 = $F.Is64.Checked } }
        'Registry' { [ordered]@{ Type = 'Registry'; Hive = [string]$F.Hive.SelectedItem; Key = $F.Key.Text.Trim().Trim('\'); ValueName = $F.ValueName.Text.Trim(); DataType = [string]$F.DataType.SelectedItem; Operator = $op; Value = $F.Value.Text.Trim(); Is64 = $F.Is64.Checked } }
        'Arp' { [ordered]@{ Type = 'Arp'; Name = $F.Name.Text.Trim(); Match = @{ 'Starts with' = 'StartsWith'; 'Exact' = 'Exact'; 'Contains' = 'Contains' }[[string]$F.Match.SelectedItem]; Operator = $op; Version = $F.Version.Text.Trim(); Publisher = $F.Publisher.Text.Trim() } }
        'Script' { [ordered]@{ Type = 'Script'; Language = 'PowerShell'; Text = $F.Script.Text } }
        default { [ordered]@{ Type = 'Auto' } }
    }
}
function Set-DetDialogRule($Rule) {
    $D = $script:DetD; $F = $D.F
    $r = ConvertTo-DetectionRule $Rule
    $D.Loading = $true
    try {
        $t = [string]$r.Type
        if ($t -eq 'Multi') {
            # Several rules: edited as one PowerShell script (same result on the device).
            $D.TypeNote.Text = "This app had $(@($r.Rules).Count) rules ($($r.Connector)): shown as one PowerShell script that checks the same."
            $r = [ordered]@{ Type = 'Script'; Language = 'PowerShell'; Text = (Get-DetectionScriptText $r) }; $t = 'Script'
        } else { $D.TypeNote.Text = '' }
        if (-not $D.Types.Contains($t)) { $t = 'Auto' }
        $F.Path.Text = [string]$r.Path; $F.File.Text = [string]$r.File; $F.ProductCode.Text = [string]$r.ProductCode
        $F.CheckVersion.Checked = $(if ($t -eq 'MsiCode') { [bool]$r.CheckVersion } else { $true })
        $F.Version.Text = [string]$r.Version; $F.Key.Text = [string]$r.Key; $F.ValueName.Text = [string]$r.ValueName; $F.Value.Text = [string]$r.Value
        $F.Name.Text = [string]$r.Name; $F.Publisher.Text = [string]$r.Publisher
        $F.Is64.Checked = $r.Is64 -ne $false
        $F.Hive.SelectedItem = $(if ($r.Hive) { [string]$r.Hive } else { 'LocalMachine' })
        $F.DataType.SelectedItem = $(if ($r.DataType) { [string]$r.DataType } else { 'Version' })
        $F.Match.SelectedItem = $(switch ([string]$r.Match) { 'Exact' { 'Exact' } 'Contains' { 'Contains' } default { 'Starts with' } })
        if ($t -eq 'Script') { $F.Script.Text = [string]$r.Text }
        if ($D.Types[$t].Checked) { Set-DetFieldLayout $t } else { $D.Types[$t].Checked = $true }
        $op = if ($r.Operator -eq 'Exists') { 'Exists' } elseif ($r.Operator -and $script:DetectionOperatorNames.Contains([string]$r.Operator)) { $script:DetectionOperatorNames[[string]$r.Operator] } else { $script:DetectionOperatorNames['GreaterEquals'] }
        if ($F.Operator.Items.Contains($op)) { $F.Operator.SelectedItem = $op }
    } finally { $D.Loading = $false }
    Update-DetPreview
}
# The rule to test: {version} = the downloaded version; Automatic = what it means for this app.
function Get-DetTestRule {
    $D = $script:DetD
    $r = Get-DetDialogRule
    if ($r.Type -eq 'Auto') {
        $r = if ($D.Info) { ConvertTo-ExplicitDetectionRule $D.Product $D.Info.Meta $D.Info.Pkg } else { $null }
        if (-not $r) { $D.TestNote.Text = 'nothing to test'; return $null }
    }
    $err = @(Get-DetectionErrors $r)
    if ($err.Count) { [Windows.Forms.MessageBox]::Show("The rule is not complete:`n$($err -join "`n")", 'Detection method', 'OK', 'Warning') | Out-Null; return $null }
    try { Resolve-DetectionRule $r $(if ($D.Version) { $D.Version } else { '' }) }
    catch { [Windows.Forms.MessageBox]::Show("$($_.Exception.Message). Download the app first, or type the version instead of {version}.", 'Detection method', 'OK', 'Warning') | Out-Null; $null }
}
function Update-DetPreview {
    $D = $script:DetD
    if (-not $D -or $D.Loading) { return }
    $r = Get-DetDialogRule
    $warn = @(); $errs = @()
    if ($r.Type -eq 'Auto') {
        $auto = if ($D.Info) { Get-AutoDetectionRule $D.Product $D.Info.Meta $D.Info.Pkg } else { [ordered]@{ Note = '' } }
        $D.F.AutoNote.Text = "Automatic: $($auto.Note).`nThis is what the tool did before. To see it, change it or test it as a real rule, click the button below (or pick a type on the left)."
        $D.Preview.Text = "Automatic`r`n$($auto.Note)"
        $D.ScriptView.Text = ''
        if ($auto.Like -eq 'MsiCode' -and $D.AppName -match "\b($script:SelfUpdatingApps)\b") { $warn += "$($D.AppName) updates itself: the MSI product code changes, then SCCM says `"not installed`" and installs it again. Choose File version or Programs and Features with ≥." }
    } else {
        $errs = @(Get-DetectionErrors $r)
        $warn = @(Get-DetectionWarnings $r $D.AppName)
        if ($errs.Count) { $D.Preview.Text = "Not complete:`r`n- $($errs -join "`r`n- ")"; $D.ScriptView.Text = '' }
        else {
            $show = try { Resolve-DetectionRule $r $(if ($D.Version) { $D.Version } else { '1.0' }) } catch { $r }
            $D.Preview.Text = "# SCCM detection$(if ($D.Version) { " for $($D.Version)" } else { ' ({version} shown as 1.0)' })`r`n$(Get-DetectionClausePreview $show)"
            $D.ScriptView.Text = "# Same check in PowerShell (used by Test$(if (Test-DetectionNeedsScript $r) { ' and sent to SCCM' }))`r`n$(Get-DetectionScriptText $show)"
        }
    }
    $D.Warn.Text = if ($warn.Count) { '⚠ ' + ($warn -join "`n⚠ ") } else { '' }
    $D.Warn.Visible = [bool]$warn.Count
    $D.Save.Enabled = -not $errs.Count
}

# Picks an app installed on a device (this PC or another one) and turns it into a rule.
function Show-InstalledAppPicker([string]$AppName) {
    $dlg = New-Dialog 'Pick from an installed device' 860 520
    $P = @{}; $script:DetPick = $P
    $add = { param($t, $p) $c = New-Object "Windows.Forms.$t" -Property $p; $dlg.Controls.Add($c); $c }
    & $add Label @{ Text = 'Device:'; Location = '12,16'; AutoSize = $true } | Out-Null
    $P.Device = & $add TextBox @{ Location = '70,12'; Width = 170; Text = 'this PC' }
    & $add Label @{ Text = 'Name contains:'; Location = '256,16'; AutoSize = $true } | Out-Null
    $P.Filter = & $add TextBox @{ Location = '356,12'; Width = 200; Text = (($AppName -replace '\s+v?\d+(\.\d+)+\S*$', '' -split '\s+') | Select-Object -First 1) }
    $P.Load = & $add Button @{ Text = 'Load'; Location = '566,10'; Size = '80,27' }
    $P.Lv = & $add ListView @{ Location = '12,46'; Size = '820,330'; View = 'Details'; FullRowSelect = $true; GridLines = $true; MultiSelect = $false }
    foreach ($c in @(@('Programs and Features name', 250), @('Version', 100), @('Bits', 44), @('Program file', 300), @('File version', 110))) { [void]$P.Lv.Columns.Add($c[0], $c[1]) }
    $P.Note = & $add Label @{ Text = 'Click Load. Other devices are read with PowerShell remoting (WinRM).'; Location = '12,382'; Size = '820,36'; ForeColor = $script:ColGrey }
    $P.UseFile = & $add Button @{ Text = 'Use the program file version'; Location = '12,424'; Size = '210,30'; Enabled = $false }
    $P.UseArp = & $add Button @{ Text = 'Use the Programs and Features entry'; Location = '228,424'; Size = '240,30'; Enabled = $false }
    $P.UseMsi = & $add Button @{ Text = 'Use the MSI product code'; Location = '474,424'; Size = '180,30'; Enabled = $false }
    $close = & $add Button @{ Text = 'Cancel'; Location = '742,424'; Size = '90,30'; DialogResult = 'Cancel' }
    $dlg.CancelButton = $close
    $P.Result = $null
    $P.Lv.Add_SelectedIndexChanged({
        $P = $script:DetPick; $a = if ($P.Lv.SelectedItems.Count) { $P.Lv.SelectedItems[0].Tag }
        $P.UseFile.Enabled = [bool]($a -and $a.Exe -and $a.ExeVersion); $P.UseArp.Enabled = [bool]$a; $P.UseMsi.Enabled = [bool]($a -and $a.Msi)
    })
    $pick = { param($how) $P = $script:DetPick; $a = $P.Lv.SelectedItems[0].Tag; $P.Result = New-DetectionRuleFromInstalled $a $how; $P.Dlg.DialogResult = 'OK'; $P.Dlg.Close() }
    $P.Dlg = $dlg; $P.Pick = $pick
    $P.UseFile.Add_Click({ & $script:DetPick.Pick 'File' }); $P.UseArp.Add_Click({ & $script:DetPick.Pick 'Arp' }); $P.UseMsi.Add_Click({ & $script:DetPick.Pick 'MsiCode' })
    $P.Load.Add_Click({
        $P = $script:DetPick
        $dev = @(ConvertTo-DetectionDeviceList $P.Device.Text); if (-not $dev.Count) { $dev = @('.') }
        $P.Load.Enabled = $false; $P.Note.Text = "Reading Programs and Features on $($dev[0])..."
        Start-DetectionJob { param($Dev, $Filter, $Cred) Get-InstalledAppsOnDevice $Dev $Filter $Cred } @($dev[0], $P.Filter.Text.Trim(), (Get-DetectionCredential)) {
            param($res, $err)
            $P = $script:DetPick
            try { if ($P.Lv.IsDisposed) { return } } catch { return }
            $P.Load.Enabled = $true
            $P.Lv.BeginUpdate(); $P.Lv.Items.Clear()
            foreach ($a in @($res | Sort-Object Name)) {
                $it = New-Object Windows.Forms.ListViewItem([string]$a.Name); $it.Tag = $a
                foreach ($v in @($a.Version, $(if ($a.Is64) { '64' } else { '32' }), $a.Exe, $a.ExeVersion)) { [void]$it.SubItems.Add([string]$v) }
                [void]$P.Lv.Items.Add($it)
            }
            $P.Lv.EndUpdate()
            $P.Note.Text = if ($err) { "Could not read: $err" } else { "$(@($res).Count) app(s). Best: the program file version (survives self-updates). The version becomes {version} (each new download)." }
        }
    })
    if ($script:PickerProbe) { & $script:PickerProbe $dlg $P } else { [void]$dlg.ShowDialog((Get-OwnerForm)) }
    $dlg.Dispose()
    $P.Result
}

# ---------------------------------------------------------------- Pre-flight: detection of the ticked apps
$script:OrigGetPreFlight = ${function:Get-PreFlight}
function Get-PreFlight {
    $res = @(& $script:OrigGetPreFlight)
    if ((Get-Option) -eq 3) { return $res }
    $more = foreach ($row in @($grid.Rows | Where-Object { $_.Cells['Publish'].Value -eq $true })) {
        $p = [string]$row.Tag; $name = "$($row.Cells['Product'].Value) detection"
        $rule = Get-DetectionRule $p
        $info = Get-DetectionProductInfo $p
        if (-not $rule -or $rule.Type -eq 'Auto') {
            $c = Get-DetectionCellInfo $p
            [pscustomobject]@{ Level = $(if ($c.Level -eq 'Warn') { 'Warn' } else { 'Ok' }); Check = $name; Detail = $(if ($c.Level -eq 'Warn') { "$($c.Text.TrimStart('⚠ ')): the app updates itself, choose another rule in the Detection column" } else { $c.Text }) }
            continue
        }
        $errs = @(Get-DetectionErrors $rule)
        $warn = @(Get-DetectionWarnings $rule $info.AppName)
        if (-not $errs.Count -and $info.Pkg) { try { [void](Resolve-DetectionRule $rule $info.Pkg.Version) } catch { $errs += $_.Exception.Message } }
        $t = $rule.LastTest
        $tested = $t -and [string]$t.Key -eq (Get-DetectionKey $rule)
        $sum = (Get-DetectionSummary $rule)[0]
        if ($errs.Count) { [pscustomobject]@{ Level = 'Bad'; Check = $name; Detail = "$sum - not complete: $($errs -join '; ')" } }
        elseif ($warn.Count) { [pscustomobject]@{ Level = 'Warn'; Check = $name; Detail = "$sum - $($warn[0])" } }
        elseif (-not $tested) { [pscustomobject]@{ Level = 'Warn'; Check = $name; Detail = "$sum - never tested: Detection column > Test now on a device that has the app" } }
        elseif (-not $t.Detected) { [pscustomobject]@{ Level = 'Warn'; Check = $name; Detail = "$sum - the last test found it on no device$(if ($t.Errors) { " (not reached: $($t.Errors))" })" } }
        else { [pscustomobject]@{ Level = 'Ok'; Check = $name; Detail = "$sum - tested $($t.When), detected on $($t.Detected)" } }
    }
    @($res) + @($more)
}

# ---------------------------------------------------------------- Detection check (apps already in SCCM)
function Show-DetectionCheckDialog {
    $dlg = New-Dialog 'Detection check: apps in SCCM' 1120 720
    $D = @{}; $script:DetCheck = $D
    $add = { param($t, $p) $c = New-Object "Windows.Forms.$t" -Property $p; $dlg.Controls.Add($c); $c }
    & $add Label @{ Text = 'Reads the detection method of the applications in SCCM, finds the usual mistakes, tests them on a device that has the apps, and fixes the ticked ones (only the detection method changes; content and deployments stay).'; Location = '12,10'; Size = '1080,34'; ForeColor = $script:ColGrey } | Out-Null
    & $add Label @{ Text = 'Applications:'; Location = '12,54'; AutoSize = $true } | Out-Null
    $D.Name = & $add TextBox @{ Location = '100,50'; Width = 180; Text = $(if ($script:LastDetName) { $script:LastDetName } else { '*' }) }
    $tipDl.SetToolTip($D.Name, 'Name filter: * = all, "Google*" = the Google apps.')
    & $add Label @{ Text = 'Console folder:'; Location = '292,54'; AutoSize = $true } | Out-Null
    $D.Folder = & $add ComboBox @{ Location = '392,50'; Width = 190; Text = [string]$script:LastDetFolder }
    foreach ($i in @($cmbFolder.Items)) { [void]$D.Folder.Items.Add($i) }
    $tipDl.SetToolTip($D.Folder, 'Optional: only the applications in this console folder (and its subfolders). Empty = all folders.')
    $D.Newest = & $add CheckBox @{ Text = 'Newest version of each app only'; Location = '594,52'; AutoSize = $true; Checked = $true }
    & $add Label @{ Text = 'Test device:'; Location = '12,88'; AutoSize = $true } | Out-Null
    $D.Device = & $add TextBox @{ Location = '100,84'; Width = 180; Text = [string]$script:LastDetDevice }
    $tipDl.SetToolTip($D.Device, 'Optional: a device that has the apps installed (this PC or another name). Each rule is tested there: an app that is installed but "Not detected" has a wrong rule.')
    $D.Read = & $add Button @{ Text = 'Read from SCCM'; Location = '292,82'; Size = '130,28'; Font = $fontB }
    $D.TestAgain = & $add Button @{ Text = 'Test on device'; Location = '428,82'; Size = '120,28'; Enabled = $false }
    & $add Label @{ Text = 'Show:'; Location = '594,88'; AutoSize = $true } | Out-Null
    $D.Show = & $add ComboBox @{ Location = '640,84'; Width = 200; DropDownStyle = 'DropDownList' }
    $D.Show.Items.AddRange(@('All', 'Problems', 'Not detected on the device', 'OK')); $D.Show.SelectedIndex = 0
    $D.Lv = & $add ListView @{ Location = '12,118'; Size = '1080,448'; View = 'Details'; FullRowSelect = $true; GridLines = $true; CheckBoxes = $true; MultiSelect = $false }
    foreach ($c in @(@('Application in SCCM', 220), @('Detection now', 220), @('Problem found', 270), @('On the device', 120), @('Suggested fix', 240))) { [void]$D.Lv.Columns.Add($c[0], $c[1]) }
    $D.Status = & $add Label @{ Text = 'Click Read from SCCM (connect on the Publish to SCCM page first).'; Location = '12,572'; Size = '1080,36'; ForeColor = $script:ColGrey }
    $D.Export = & $add Button @{ Text = 'Export CSV...'; Location = '12,616'; Size = '110,30'; Enabled = $false }
    $D.Open = & $add Button @{ Text = 'Change the selected...'; Location = '128,616'; Size = '160,30'; Enabled = $false }
    $tipDl.SetToolTip($D.Open, 'Open the selected app''s detection in the editor: choose your own rule, preview and test it. It is then ticked to be applied.')
    $D.Apply = & $add Button @{ Text = 'Apply the fix to 0 app(s)'; Location = '780,616'; Size = '210,30'; Enabled = $false; Font = $fontB }
    $close = & $add Button @{ Text = 'Close'; Location = '996,616'; Size = '96,30'; DialogResult = 'Cancel' }
    $dlg.CancelButton = $close
    $script:DetectRows = @()

    $script:DetectCheckShow = {
        $D = $script:DetCheck
        $mode = $D.Show.SelectedIndex
        $D.Lv.BeginUpdate(); $D.Lv.Items.Clear()
        foreach ($r in @($script:DetectRows)) {
            $nd = $r.Test -and -not $r.Test.Detected -and -not $r.Test.Error -and -not $r.Test.Skipped
            if ($mode -eq 1 -and $r.Level -ne 'Warn' -and -not $nd) { continue }
            if ($mode -eq 2 -and -not $nd) { continue }
            if ($mode -eq 3 -and ($r.Level -ne 'Ok' -or $nd)) { continue }
            $it = New-Object Windows.Forms.ListViewItem("$($r.App)$(if ($r.DT -and $r.DT -notlike "$($r.App)*") { " ($($r.DT))" })"); $it.Tag = $r; $it.UseItemStyleForSubItems = $false
            [void]$it.SubItems.Add("$($r.Now)$(if ($r.NowDetail) { " - $($r.NowDetail)" })")
            $pr = $it.SubItems.Add($(if ($r.Level -eq 'Fixed') { "Fixed: $($r.Problem)" } elseif ($r.Problem) { $r.Problem } else { 'OK' }))
            $pr.ForeColor = switch ($r.Level) { 'Warn' { $script:ColBad } 'Ok' { $script:ColOk } 'Fixed' { $script:ColOk } default { $script:ColGrey } }
            $tx = if (-not $r.Test) { '' } elseif ($r.Test.Error) { 'Not reached' } elseif ($r.Test.Skipped) { 'Not tested' } elseif ($r.Test.Detected) { 'Detected' } else { 'Not detected' }
            $ts = $it.SubItems.Add($tx); $ts.ForeColor = if ($tx -eq 'Detected') { $script:ColOk } elseif ($tx -eq 'Not detected') { $script:ColWarn } else { $script:ColGrey }
            [void]$it.SubItems.Add([string]$r.FixText)
            $it.ToolTipText = (@($r.Problems) + @($(if ($r.Test) { "Test: $($r.Test.Found)" })) -join "`n")
            $it.Checked = [bool]($r.Fix -and $r.Level -ne 'Fixed' -and ($r.Picked -ne $false))
            [void]$D.Lv.Items.Add($it)
        }
        $D.Lv.EndUpdate()
        $all = @($script:DetectRows)
        $D.Status.Text = if ($all.Count) { "$($all.Count) deployment type(s): $(@($all | Where-Object Level -eq 'Warn').Count) with a problem, $(@($all | Where-Object { $_.Test -and -not $_.Test.Detected -and -not $_.Test.Error -and -not $_.Test.Skipped }).Count) not detected on the device, $(@($all | Where-Object Level -eq 'Ok').Count) OK. Tick the fixes to apply; hover a row for details." } else { $D.Status.Text }
        $D.Export.Enabled = $all.Count -gt 0; $D.Open.Enabled = $all.Count -gt 0; $D.TestAgain.Enabled = $all.Count -gt 0
        & $script:DetectCheckCount
    }
    $script:DetectCheckCount = {
        $D = $script:DetCheck
        $n = @($D.Lv.Items | Where-Object { $_.Checked -and $_.Tag.Fix }).Count
        $D.Apply.Text = "Apply the fix to $n app(s)"; $D.Apply.Enabled = $n -gt 0
    }
    $D.Lv.Add_ItemChecked({ param($s, $e) if ($e.Item.Tag) { $e.Item.Tag | Add-Member -NotePropertyName Picked -NotePropertyValue $e.Item.Checked -Force }; & $script:DetectCheckCount })
    $D.Show.Add_SelectedIndexChanged({ & $script:DetectCheckShow })
    $script:DetectCheckTest = {
        $D = $script:DetCheck
        $dev = $D.Device.Text.Trim()
        if (-not $dev -or -not @($script:DetectRows).Count) { return }
        $script:LastDetDevice = $dev
        $D.Lv.Columns[3].Text = "On $dev"
        $D.TestAgain.Enabled = $false; $D.Status.Text = "Testing $(@($script:DetectRows).Count) detection method(s) on $dev..."
        $rules = @($script:DetectRows | ForEach-Object { $_.Rule })
        Start-DetectionJob { param($Rules, $Dev, $Cred) Test-DetectionRules $Rules $Dev $Cred } @($rules, ((ConvertTo-DetectionDeviceList $dev) | Select-Object -First 1), (Get-DetectionCredential)) {
            param($res, $err)
            $D = $script:DetCheck
            try { if ($D.Lv.IsDisposed) { return } } catch { return }
            $D.TestAgain.Enabled = $true
            $rows = @($script:DetectRows)
            for ($i = 0; $i -lt $rows.Count -and $i -lt @($res).Count; $i++) { $rows[$i].Test = $res[$i] }
            & $script:DetectCheckShow
            if ($err) { $D.Status.Text = "Test failed: $err" }
        }
    }
    $D.TestAgain.Add_Click({ & $script:DetectCheckTest })
    $D.Read.Add_Click({
        $D = $script:DetCheck
        $script:LastDetName = $D.Name.Text.Trim(); $script:LastDetFolder = $D.Folder.Text.Trim()
        $D.Read.Enabled = $false
        $ok = Start-SccmJob 'DetectRead' ([pscustomobject]@{ Name = $(if ($D.Name.Text.Trim()) { $D.Name.Text.Trim() } else { '*' }); Folder = $D.Folder.Text.Trim(); NewestOnly = $D.Newest.Checked; Max = 400 }) {
            param($s)
            $D = $script:DetCheck
            try { if ($D.Lv.IsDisposed) { return } } catch { return }
            $D.Read.Enabled = $true
            $script:DetectRows = @($s.Result)
            & $script:DetectCheckShow
            if ($D.Device.Text.Trim()) { & $script:DetectCheckTest }
        } $D.Status
        if (-not $ok) { $D.Read.Enabled = $true }
    })
    $D.Export.Add_Click({ Export-ListViewCsv $script:DetCheck.Lv ("detection-check-$(Get-Date -Format 'yyyyMMdd-HHmm').csv") })
    $D.Open.Add_Click({
        $D = $script:DetCheck
        $it = if ($D.Lv.SelectedItems.Count) { $D.Lv.SelectedItems[0] } elseif ($D.Lv.FocusedItem) { $D.Lv.FocusedItem }
        if (-not $it) { [Windows.Forms.MessageBox]::Show('Select an application in the list first.', 'Detection check') | Out-Null; return }
        $r = $it.Tag
        if ($r.Technology -notin 'MSI', 'Script') { [Windows.Forms.MessageBox]::Show("$($r.App) is a $($r.Technology) deployment type: change its detection in the SCCM console.", 'Detection check') | Out-Null; return }
        $start = if ($r.Fix) { $r.Fix } elseif ($r.Rule.Type -ne 'Unknown') { $r.Rule } else { $null }
        $new = Show-DetectionEditor -Title "Detection method · $($r.App) (in SCCM)" -Rule $start -AppName $r.App -Version $r.AppVersion -SaveText 'Use this rule'
        if ($new -and $new.Type -ne 'Auto') {
            $r.Fix = Resolve-DetectionRule $new $r.AppVersion
            $r.FixText = "$((Get-DetectionSummary $r.Fix) -join ' - ') (yours)"
            $r | Add-Member -NotePropertyName Picked -NotePropertyValue $true -Force
            & $script:DetectCheckShow
        }
    })
    $D.Apply.Add_Click({
        $D = $script:DetCheck
        $pick = @($D.Lv.Items | Where-Object { $_.Checked -and $_.Tag.Fix } | ForEach-Object { $_.Tag })
        if (-not $pick.Count) { return }
        $list = ($pick | Select-Object -First 12 | ForEach-Object { "• $($_.App): $($_.Now) -> $((Get-DetectionSummary $_.Fix)[0])" }) -join "`n"
        $q = [Windows.Forms.MessageBox]::Show("Change the detection method of $($pick.Count) application(s) in SCCM?`n`n$list$(if ($pick.Count -gt 12) { "`n..." })`n`nOnly the detection method changes (a new revision of each app); content and deployments stay. The old rules are saved next to the log.", 'Detection check', 'YesNo', 'Question')
        if ($q -ne 'Yes') { return }
        $items = @($pick | ForEach-Object { [pscustomobject]@{ App = $_.App; DT = $_.DT; Technology = $_.Technology; Rule = $_.Fix; Old = $_.Rule } })
        $D.Apply.Enabled = $false
        $ok = Start-SccmJob 'DetectFix' ([pscustomobject]@{ Items = $items }) {
            param($s)
            $D = $script:DetCheck
            try { if ($D.Lv.IsDisposed) { return } } catch { return }
            $done = 0
            foreach ($x in @($s.Result)) {
                $row = @($script:DetectRows | Where-Object { $_.App -eq $x.Product -and $_.DT -eq $x.Version })[0]
                if ($row -and $x.Result -eq 'Changed') {
                    $done++
                    $row.Rule = $row.Fix; $row.Now = (Get-DetectionSummary $row.Fix)[0]; $row.NowDetail = (Get-DetectionSummary $row.Fix)[1]
                    $row.Level = 'Fixed'; $row.Fix = $null; $row.FixText = ''; $row.Test = $null
                } elseif ($row) { $row.Problem = "$($x.Result): $($x.Note)"; $row.Problems = @($row.Problem) }
            }
            & $script:DetectCheckShow
            $D.Status.Text = "$done of $(@($s.Result).Count) changed in SCCM. $(if ($done -lt @($s.Result).Count) { 'See the rows and the log for the others. ' })Test again on the device to confirm$(if ($s.ReportPath) { "; report: $($s.ReportPath)" })."
        } $D.Status
        if (-not $ok) { & $script:DetectCheckCount }
    })
    Set-Branding $dlg 'Detection check' -FooterOnly
    if ($script:DetectCheckProbe) { & $script:DetectCheckProbe $dlg $D; return }
    [void]$dlg.ShowDialog((Get-OwnerForm))
}

# Tools menu: Detection check, after Version scan.
$itDetCheck = New-Object Windows.Forms.ToolStripMenuItem('Detection check of apps in SCCM...'); $itDetCheck.Tag = $btnVerScan
$itDetCheck.ToolTipText = 'Read the detection method of the applications already in SCCM, find the usual mistakes, test them on a device and fix them.'
$itDetCheck.Add_Click({ Show-DetectionCheckDialog })
$ix = 0; for ($i = 0; $i -lt $mnuTools.Items.Count; $i++) { if ($mnuTools.Items[$i].Tag -eq $btnVerScan) { $ix = $i + 1 } }
$mnuTools.Items.Insert($ix, $itDetCheck); $script:ToolItems += $itDetCheck

Update-DetectionCells
