# Detection-GUI.ps1 - detection methods on the "Publish to SCCM" screen.
# Dot-sourced by SccmPublisher-GUI.ps1 at the end (same scope: it uses that screen's grid, settings and log).
# The windows are WPF (Detection-Editor.xaml, Detection-Check.xaml, Detection-Picker.xaml, look in Detection-Styles.xaml).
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
    $c.Tag = $i.Level
    $st = $c.Style
    $st.ForeColor = switch ($i.Level) { 'Ok' { $script:ColOk } 'Warn' { $script:ColWarn } 'Bad' { $script:ColBad } default { $script:ColGrey } }
    $st.BackColor = [Drawing.Color]::White
    $st.SelectionForeColor = $st.ForeColor; $st.SelectionBackColor = [Drawing.Color]::FromArgb(230, 238, 247)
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

# The Detection cells are drawn as colored pills (hand cursor); a saved change flashes softly.
$script:DetFlash = @{}
$script:DetFlashTimer = New-Object Windows.Forms.Timer -Property @{ Interval = 30 }
$script:DetFlashTimer.Add_Tick({
    foreach ($k in @($script:DetFlash.Keys)) { $script:DetFlash[$k] = $script:DetFlash[$k] - 0.05; if ($script:DetFlash[$k] -le 0) { $script:DetFlash.Remove($k) } }
    try { $grid.InvalidateColumn($grid.Columns['Detection'].Index) } catch { }
    if (-not $script:DetFlash.Count) { $script:DetFlashTimer.Stop() }
})
function Start-DetCellFlash($Row) { $script:DetFlash[[string]$Row.Tag] = 1.0; $script:DetFlashTimer.Start() }
function New-DetRoundPath([Drawing.Rectangle]$R, [int]$Radius) {
    $p = New-Object Drawing.Drawing2D.GraphicsPath; $d = [Math]::Max(2, [Math]::Min($Radius * 2, $R.Height))
    $p.AddArc($R.X, $R.Y, $d, $d, 180, 90); $p.AddArc($R.Right - $d, $R.Y, $d, $d, 270, 90)
    $p.AddArc($R.Right - $d, $R.Bottom - $d, $d, $d, 0, 90); $p.AddArc($R.X, $R.Bottom - $d, $d, $d, 90, 90); $p.CloseFigure(); $p
}
$script:DetPillBg = @{ Ok = $script:ColOkBg; Warn = $script:ColWarnBg; Bad = $script:ColBadBg; Info = [Drawing.Color]::FromArgb(238, 240, 243) }
$grid.Add_CellPainting({
    param($s, $e)
    if ($e.RowIndex -lt 0 -or $e.ColumnIndex -lt 0 -or $grid.Columns[$e.ColumnIndex].Name -ne 'Detection') { return }
    $e.PaintBackground($e.CellBounds, $true)
    $text = [string]$e.FormattedValue
    if ($text) {
        $row = $grid.Rows[$e.RowIndex]
        $lv = [string]$row.Cells['Detection'].Tag; if (-not $script:DetPillBg.Contains($lv)) { $lv = 'Info' }
        $g = $e.Graphics; $g.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $font = $e.CellStyle.Font
        $sz = [Windows.Forms.TextRenderer]::MeasureText($text, $font)
        $b = $e.CellBounds
        $h = [Math]::Min($b.Height - 6, $sz.Height + 6)
        $r = New-Object Drawing.Rectangle(($b.X + 5), ($b.Y + [int](($b.Height - $h) / 2)), [Math]::Min($b.Width - 10, $sz.Width + 18), $h)
        $path = New-DetRoundPath $r ([int]($h / 2))
        $br = New-Object Drawing.SolidBrush($script:DetPillBg[$lv]); $g.FillPath($br, $path); $br.Dispose()
        $f = $script:DetFlash[[string]$row.Tag]
        if ($f) {
            $br = New-Object Drawing.SolidBrush([Drawing.Color]::FromArgb([int](110 * $f), $script:Accent)); $g.FillPath($br, $path); $br.Dispose()
            $pen = New-Object Drawing.Pen([Drawing.Color]::FromArgb([int](255 * $f), $script:Accent), 1.5); $g.DrawPath($pen, $path); $pen.Dispose()
        }
        $path.Dispose()
        $tr = New-Object Drawing.Rectangle(($r.X + 9), $r.Y, ($r.Width - 14), $r.Height)
        [Windows.Forms.TextRenderer]::DrawText($g, $text, $font, $tr, $e.CellStyle.ForeColor, [Windows.Forms.TextFormatFlags]'VerticalCenter, Left, EndEllipsis, SingleLine, NoPrefix')
    }
    $e.Handled = $true
})
$grid.Add_CellMouseEnter({ param($s, $e) if ($e.RowIndex -ge 0 -and $e.ColumnIndex -ge 0 -and $grid.Columns[$e.ColumnIndex].Name -eq 'Detection') { $grid.Cursor = [Windows.Forms.Cursors]::Hand } })
$grid.Add_CellMouseLeave({ param($s, $e) $grid.Cursor = [Windows.Forms.Cursors]::Default })

# ---------------------------------------------------------------- modern windows (WPF): look and motion
# The Detection method, Detection check and Pick-from-device windows are WPF windows (Detection-*.xaml) with the
# look of the modern main window: gradient header, cards, pills, and motion (cards slide in, busy shine, counters
# count up, the header badge pulses). Motion follows the Windows "show animations" setting.
# WPF is loaded on first use only: loading it changes how Windows scales the classic WinForms windows.
$script:DetStylesText = $null
function New-DetWindow([string]$File) {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase -ErrorAction SilentlyContinue
    if (-not $script:DetStylesText) {
        $s = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Detection-Styles.xaml'))
        $script:DetStylesText = [regex]::Match($s, '(?s)<ResourceDictionary[^>]*>(.*)</ResourceDictionary>').Groups[1].Value
    }
    $x = [IO.File]::ReadAllText((Join-Path $PSScriptRoot $File)).Replace('<!--DETECTION-STYLES-->', $script:DetStylesText)
    $w = [Windows.Markup.XamlReader]::Parse($x)
    $el = @{ Window = $w }
    foreach ($m in [regex]::Matches($x, 'x:Name="(\w+)"')) { $n = $m.Groups[1].Value; if (-not $el.Contains($n)) { $o = $w.FindName($n); if ($o) { $el[$n] = $o } } }
    # The SCCM screen's window (or the modern main window) is the owner: centred on it, no own taskbar button.
    try { $o = Get-OwnerForm; if ($o -and $o.Handle -ne [IntPtr]::Zero) { (New-Object Windows.Interop.WindowInteropHelper $w).Owner = $o.Handle } else { $w.WindowStartupLocation = 'CenterScreen' } } catch { $w.WindowStartupLocation = 'CenterScreen' }
    $el
}
# Motion is off in tests, when the Motion switch of the modern window's Settings is off, or when Windows animations are off.
function Test-DetMotion {
    if ($script:DetNoMotion -or $env:SPT_TEST) { return $false }
    if ($null -eq $script:DetMotionPref) {
        $script:DetMotionPref = $true
        try { $f = Join-Path (Get-CptDataFolder) 'modern-ui.json'; if (Test-Path -LiteralPath $f) { $j = Get-Content -LiteralPath $f -Raw | ConvertFrom-Json; if ($j.PSObject.Properties['Motion'] -and $j.Motion -eq $false) { $script:DetMotionPref = $false } } } catch { }
    }
    $script:DetMotionPref -and [Windows.SystemParameters]::ClientAreaAnimation
}
function Start-DetAnim($Target, $Property, $From, [double]$To, [int]$Ms, [int]$Delay = 0, [switch]$Forever, [switch]$Reverse, [switch]$Linear) {
    $a = New-Object Windows.Media.Animation.DoubleAnimation
    if ($null -ne $From) { $a.From = [double]$From }
    $a.To = $To; $a.Duration = New-Object Windows.Duration ([TimeSpan]::FromMilliseconds($Ms))
    if ($Delay) { $a.BeginTime = [TimeSpan]::FromMilliseconds($Delay) }
    if (-not $Linear) { $e = New-Object Windows.Media.Animation.CubicEase; $e.EasingMode = 'EaseOut'; $a.EasingFunction = $e }
    if ($Forever) { $a.RepeatBehavior = [Windows.Media.Animation.RepeatBehavior]::Forever }
    if ($Reverse) { $a.AutoReverse = $true }
    $Target.BeginAnimation($Property, $a)
}
# Fades an element in while it slides up a little.
function Show-DetEnter($El, [int]$Delay = 0, [double]$Dy = 14) {
    if (-not $El) { return }
    if (-not (Test-DetMotion)) { $El.Opacity = 1; return }
    $t = New-Object Windows.Media.TranslateTransform(0, $Dy); $El.RenderTransform = $t
    $El.Opacity = 0
    Start-DetAnim $El ([Windows.UIElement]::OpacityProperty) 0 1 360 $Delay
    Start-DetAnim $t ([Windows.Media.TranslateTransform]::YProperty) $Dy 0 440 $Delay
}
# Header: the icon swings in, the soft circles float, the badge's ring pulses.
function Start-DetHeader($E) {
    if (-not (Test-DetMotion)) { return }
    if ($E.HIcon) {
        $a = New-Object Windows.Media.Animation.DoubleAnimation(-30, 0, (New-Object Windows.Duration ([TimeSpan]::FromMilliseconds(900))))
        $ee = New-Object Windows.Media.Animation.ElasticEase; $ee.Oscillations = 2; $ee.Springiness = 5; $a.EasingFunction = $ee
        $E.HIcon.RenderTransform.BeginAnimation([Windows.Media.RotateTransform]::AngleProperty, $a)
    }
    $ms = 4200
    foreach ($b in @($E.Blob1, $E.Blob2)) {
        if (-not $b) { continue }
        $t = New-Object Windows.Media.TranslateTransform; $b.RenderTransform = $t
        Start-DetAnim $t ([Windows.Media.TranslateTransform]::YProperty) 0 16 $ms -Forever -Reverse
        Start-DetAnim $t ([Windows.Media.TranslateTransform]::XProperty) 0 -10 ($ms + 1300) -Forever -Reverse
        $ms += 1700
    }
    if ($E.HRing) {
        Start-DetAnim $E.HRing.RenderTransform ([Windows.Media.ScaleTransform]::ScaleXProperty) 1 2.3 1500 -Forever
        Start-DetAnim $E.HRing.RenderTransform ([Windows.Media.ScaleTransform]::ScaleYProperty) 1 2.3 1500 -Forever
        Start-DetAnim $E.HRing ([Windows.UIElement]::OpacityProperty) 0.6 0 1500 -Forever
    }
}
# The thin bar under a busy area: a shine runs across it; the button's icon turns.
function Set-DetBusy($E, [bool]$On, $Glyph = $null) {
    $bar = $E.BusyBar; $sh = $E.BusyShine
    if ($On) {
        $bar.Visibility = 'Visible'
        if (Test-DetMotion) {
            Start-DetAnim $sh.RenderTransform ([Windows.Media.TranslateTransform]::XProperty) (-$sh.Width) ([Math]::Max(400, $bar.ActualWidth)) 1300 -Forever -Linear
            if ($Glyph) { Start-DetAnim $Glyph.RenderTransform ([Windows.Media.RotateTransform]::AngleProperty) 0 360 1100 -Forever -Linear }
        }
    } else {
        $bar.Visibility = 'Hidden'
        $sh.RenderTransform.BeginAnimation([Windows.Media.TranslateTransform]::XProperty, $null)
        if ($Glyph) { $Glyph.RenderTransform.BeginAnimation([Windows.Media.RotateTransform]::AngleProperty, $null) }
    }
}
# A number that counts up to its new value (and its tile pops).
function Set-DetCount($Tb, [int]$N, $Tile = $null) {
    $from = 0; [void][int]::TryParse([string]$Tb.Text, [ref]$from)
    if (-not (Test-DetMotion) -or $from -eq $N) { $Tb.Text = "$N"; return }
    $t = New-Object Windows.Threading.DispatcherTimer; $t.Interval = [TimeSpan]::FromMilliseconds(28)
    $t.Tag = @{ Tb = $Tb; From = $from; To = $N; I = 0 }
    $t.Add_Tick({ param($s) $st = $s.Tag; $st.I++; $p = [Math]::Min(1, $st.I / 20); $e = 1 - [Math]::Pow(1 - $p, 3); $st.Tb.Text = [string][int][Math]::Round($st.From + ($st.To - $st.From) * $e); if ($p -ge 1) { $s.Stop() } })
    $t.Start()
    if ($Tile) {
        $sc = New-Object Windows.Media.ScaleTransform(1, 1); $Tile.RenderTransformOrigin = New-Object Windows.Point(0.5, 0.5); $Tile.RenderTransform = $sc
        Start-DetAnim $sc ([Windows.Media.ScaleTransform]::ScaleXProperty) 1.1 1 520
        Start-DetAnim $sc ([Windows.Media.ScaleTransform]::ScaleYProperty) 1.1 1 520
    }
}
function ConvertTo-DetBrush([string]$Hex) { $b = New-Object Windows.Media.SolidColorBrush ([Windows.Media.ColorConverter]::ConvertFromString($Hex)); $b.Freeze(); $b }
$script:DetPill = @{ ok = @('#E6F4EA', '#1E7B34'); warn = @('#FFF4E0', '#9A5B00'); bad = @('#FDE7E9', '#B3261E'); info = @('#E4ECF4', '#1F4E79'); none = @('#EEF0F3', '#5F6670') }
$script:DetDot = @{ ok = '#9BE3AE'; warn = '#FFD27A'; bad = '#FFB4A9'; info = '#FFFFFF' }
function Show-DetMessage($Owner, [string]$Text, [string]$Title, [string]$Buttons = 'OK', [string]$Icon = 'Information') {
    if ($Owner -and $Owner.IsVisible) { [string][Windows.MessageBox]::Show($Owner, $Text, $Title, $Buttons, $Icon) } else { [string][Windows.MessageBox]::Show($Text, $Title, $Buttons, $Icon) }
}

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
        Start-DetCellFlash $Row
        $lblCurrent.Text = "$name detection: $((Get-DetectionSummary $r)[0]) (used for every new version, also by option 3 and the scheduled run)"
    }
}

# The editor. Returns the rule (Type Auto = automatic) or $null when cancelled.
# $Product + $Info: an app of the Publish list (automatic rule, installer, last test). Without them: a rule of an app in SCCM.
function Show-DetectionEditor([string]$Title, $Rule, [string]$AppName, [string]$Version, [string]$Product = '', $Info = $null, [string]$SaveText = 'Save') {
    $E = New-DetWindow 'Detection-Editor.xaml'
    $w = $E.Window
    # Loading until Set-DetDialogRule: no preview while the fields are still being made.
    $D = @{ Product = $Product; Info = $Info; AppName = $AppName; Version = $Version; Types = [ordered]@{}; F = @{}; E = $E; W = $w; Result = $null; Loading = $true; Tested = $null; LastTest = $null }
    $script:DetD = $D
    foreach ($k in 'Preview', 'ScriptView', 'Devices', 'TestBtn', 'TestNote', 'FromInstaller', 'FromDevice', 'FromNote', 'TypeNote', 'Fields', 'Save', 'Reset', 'WarnText') { $D[$k] = $E[$k] }
    $D.Warn = $E.WarnBox; $D.Lv = $E.Results
    $w.Title = $Title
    $E.HTitle.Text = $(if ($AppName) { $AppName } else { 'Detection method' })
    $E.HSub.Text = "$(if ($Version) { "Version $Version  ·  " })How SCCM will know the app is installed after the install"
    $E.Save.Content = $SaveText
    $sub = $w.FindResource('SubText')

    # ---- 1 · Type: one card per type
    $desc = [ordered]@{
        Auto = 'What the tool did before: MSI product code for MSI files, the built-in rule for the others.'
        MsiCode = 'The MSI product code, optionally with version ≥. Bad for apps that update themselves.'
        File = 'A file''s version is this or newer. Survives self-updates. Best for most apps.'
        FileExists = 'A file or folder is there. For apps whose folder has the version in its name.'
        Registry = 'Any registry key or value, compared as version, number or text.'
        Arp = 'The Programs and Features entry: display name and version ≥. Checks 64 and 32 bit.'
        Script = 'Your own PowerShell: it prints something and exits 0 = installed.'
    }
    $glyph = @{ Auto = 0xE945; MsiCode = 0xE7B8; File = 0xE8A5; FileExists = 0xE8B7; Registry = 0xE943; Arp = 0xE71D; Script = 0xE756 }
    $i = 0
    foreach ($k in $desc.Keys) {
        $rb = New-Object Windows.Controls.RadioButton
        $rb.Style = $w.FindResource('TypeCard'); $rb.Tag = [string][char]$glyph[$k]; $rb.Uid = $k
        $sp = New-Object Windows.Controls.StackPanel
        $t1 = New-Object Windows.Controls.TextBlock; $t1.Text = $script:DetectionTypes[$k]; $t1.FontWeight = 'SemiBold'
        $t2 = New-Object Windows.Controls.TextBlock; $t2.Text = $desc[$k]; $t2.TextWrapping = 'Wrap'; $t2.FontSize = 11.5; $t2.Foreground = $sub; $t2.Margin = New-Object Windows.Thickness(0, 2, 0, 0)
        [void]$sp.Children.Add($t1); [void]$sp.Children.Add($t2); $rb.Content = $sp
        $rb.Add_Checked({ if (-not $script:DetD.Loading) { Set-DetFieldLayout ([string]$this.Uid); Update-DetPreview } })
        [void]$E.TypeList.Children.Add($rb); $D.Types[$k] = $rb
        Show-DetEnter $rb (90 + 45 * $i) 10; $i++
    }

    # ---- 2 · Settings: the fields (placed by Set-DetFieldLayout)
    $F = $D.F
    $th = { param($l, $t, $r, $b) New-Object Windows.Thickness($l, $t, $r, $b) }
    $lbl = { param($key, $text) $l = New-Object Windows.Controls.TextBlock; $l.Text = $text; $l.VerticalAlignment = 'Center'; $F["L_$key"] = $l }
    $hint = { param($key, $text) $l = New-Object Windows.Controls.TextBlock; $l.Text = $text; $l.VerticalAlignment = 'Center'; $l.Foreground = $sub; $F["H_$key"] = $l }
    $txt = { param($key, $w2) $t = New-Object Windows.Controls.TextBox; $t.Width = $w2; $t.Add_TextChanged({ Update-DetPreview }); $F[$key] = $t }
    $cmb = { param($key, $items, $w2) $c = New-Object Windows.Controls.ComboBox; $c.Width = $w2; foreach ($x in $items) { [void]$c.Items.Add($x) }; $c.Add_SelectionChanged({ Update-DetPreview }); $F[$key] = $c }
    $chk = { param($key, $text) $c = New-Object Windows.Controls.CheckBox; $c.Content = $text; $c.Add_Checked({ Update-DetPreview }); $c.Add_Unchecked({ Update-DetPreview }); $F[$key] = $c }
    & $lbl 'Path' 'Folder'; & $txt 'Path' 460
    & $lbl 'File' 'File'; & $txt 'File' 240; & $hint 'File' '(empty = the folder exists)'
    & $lbl 'ProductCode' 'Product code'; & $txt 'ProductCode' 330
    & $lbl 'Version' 'Version'; & $chk 'CheckVersion' 'and version'
    & $cmb 'Operator' @($script:DetectionOperatorNames.Values) 170
    & $txt 'Version' 160; & $hint 'Version' '{version} = the downloaded version'
    & $lbl 'Hive' 'Hive'; & $cmb 'Hive' @('LocalMachine', 'CurrentUser', 'ClassesRoot', 'Users', 'CurrentConfig') 170
    & $lbl 'Key' 'Key'; & $txt 'Key' 560
    & $lbl 'ValueName' 'Value name'; & $txt 'ValueName' 240; & $hint 'ValueName' '(empty = the key exists)'
    & $lbl 'Compare' 'Compare'; & $cmb 'DataType' @('Version', 'String', 'Integer') 110; & $txt 'Value' 160
    & $lbl 'Name' 'Display name'; & $txt 'Name' 340
    & $lbl 'Match' 'Name match'; & $cmb 'Match' @('Starts with', 'Exact', 'Contains') 170
    & $lbl 'Publisher' 'Publisher'; & $txt 'Publisher' 240; & $hint 'Publisher' '(optional)'
    & $chk 'Is64' '64-bit (SCCM looks in C:\Program Files and the 64-bit registry, not the 32-bit redirect)'
    $F.Is64.IsChecked = $true
    $s = New-Object Windows.Controls.TextBox
    $s.AcceptsReturn = $true; $s.AcceptsTab = $true; $s.TextWrapping = 'NoWrap'; $s.Height = 190; $s.FontFamily = 'Consolas'; $s.FontSize = 12
    $s.HorizontalScrollBarVisibility = 'Auto'; $s.VerticalScrollBarVisibility = 'Auto'; $s.VerticalContentAlignment = 'Top'
    $s.Add_TextChanged({ Update-DetPreview }); $F.Script = $s
    $n = New-Object Windows.Controls.TextBlock; $n.TextWrapping = 'Wrap'; $n.Foreground = $sub; $F.AutoNote = $n
    $b = New-Object Windows.Controls.Button; $b.Content = 'Edit it as my own rule'; $b.HorizontalAlignment = 'Left'; $b.Margin = & $th 0 10 0 0; $F.MakeOwn = $b
    $F.MakeOwn.Add_Click({
        $D = $script:DetD
        $x = if ($D.Info) { ConvertTo-ExplicitDetectionRule $D.Product $D.Info.Meta $D.Info.Pkg } else { $null }
        if (-not $x) { $x = [ordered]@{ Type = 'Arp'; Name = (($D.AppName -replace '\s+v?\d+(\.\d+)+\S*$', '').Trim()); Match = 'StartsWith'; Operator = 'GreaterEquals'; Version = '{version}' } }
        Set-DetDialogRule $x
    })
    $E.FromInstaller.IsEnabled = [bool]($Info -and $Info.Pkg -and (Test-Path -LiteralPath $Info.Pkg.Path -PathType Leaf -ErrorAction SilentlyContinue))

    # ---- buttons
    $E.Reset.Visibility = $(if ($Product) { 'Visible' } else { 'Collapsed' })
    $E.Reset.Add_Click({ $script:DetD.Types['Auto'].IsChecked = $true })
    $E.Cancel.Add_Click({ try { $script:DetD.W.Close() } catch { } })
    $E.Save.Add_Click({ $script:DetD.Result = 'OK'; try { $script:DetD.W.Close() } catch { } })
    $E.FromInstaller.Add_Click({
        $D = $script:DetD
        try {
            $i = Read-InstallerDetection $D.Info.Pkg.Path
            Set-DetDialogRule (New-DetectionRuleFromInstaller $i $D.AppName)
            $D.FromNote.Text = "Read $($i.Kind): $($i.Name) $($i.Version)$(if ($i.ProductCode) { ", $($i.ProductCode)" })"
        } catch { $D.FromNote.Text = "Could not read the installer: $($_.Exception.Message)" }
    })
    $E.FromDevice.Add_Click({ $x = Show-InstalledAppPicker $script:DetD.AppName; if ($x) { Set-DetDialogRule $x } })
    $E.TestBtn.Add_Click({
        $D = $script:DetD
        $rule = Get-DetTestRule
        if (-not $rule) { return }
        $devs = @(ConvertTo-DetectionDeviceList $D.Devices.Text)
        if (-not $devs.Count) { $devs = @('.') }
        $D.Lv.Children.Clear(); $D.TestBtn.IsEnabled = $false; $D.TestNote.Text = "testing $($devs.Count) device(s)..."
        Set-DetBusy $D.E $true $D.E.TestGlyph
        $D.Tested = Get-DetDialogRule
        Start-DetectionJob { param($R, $Devs, $Cred) Test-DetectionRule $R $Devs $Cred } @($rule, $devs, (Get-DetectionCredential)) {
            param($res, $err)
            $D = $script:DetD
            if (-not $D -or -not $D.W) { return }
            Set-DetBusy $D.E $false $D.E.TestGlyph
            $D.TestBtn.IsEnabled = $true
            $ok = @($res | Where-Object Detected).Count
            $D.TestNote.Text = if ($err) { 'failed' } else { "$ok of $(@($res).Count) detected" }
            $i = 0
            foreach ($x in $res) { Add-DetResultRow $D $x $i; $i++ }
            if ($err) { Add-DetResultRow $D ([pscustomobject]@{ Device = '-'; Error = $err; Why = $err }) $i }
            $D.LastTest = [pscustomobject]@{ Ok = $ok; All = @($res).Count; Err = [bool]$err; Key = (Get-DetectionKey $D.Tested) }
            if ($D.Product -and $res) { try { Save-DetectionTest $D.Product $D.Tested $res } catch { } }
            Update-DetPreview
        }
    })

    # ---- start
    $start = if ($Rule -and $Rule.Type -and $Rule.Type -ne 'Unknown') { ConvertTo-DetectionRule $Rule } else { [ordered]@{ Type = 'Auto' } }
    if (-not $Product -and $start.Type -eq 'Auto') { $D.Types['Auto'].IsEnabled = $false }
    if ($Rule -and $Rule.LastTest -and [string]$Rule.LastTest.Key -eq (Get-DetectionKey $Rule)) {
        $lt = $Rule.LastTest
        $D.TestNote.Text = "last test: $($lt.When)"
        $D.LastTest = [pscustomobject]@{ Ok = @([string]$lt.Detected -split ',\s*' | Where-Object { $_ }).Count; All = @(@([string]$lt.Detected, [string]$lt.NotDetected, [string]$lt.Errors) -join ',' -split ',\s*' | Where-Object { $_ }).Count; Err = $false; Key = [string]$lt.Key }
    }
    Set-DetDialogRule $start
    Start-DetHeader $E
    $delay = 60; foreach ($c in @($E.CardSettings, $E.CardPreview, $E.CardTest)) { Show-DetEnter $c $delay 18; $delay += 90 }
    if ($script:DetectionDialogProbe) { $res = & $script:DetectionDialogProbe $w $D } else { [void]$w.ShowDialog(); $res = $D.Result }
    $out = if ([string]$res -eq 'OK' -or $D.Result -eq 'OK') { Get-DetDialogRule } else { $null }
    try { $w.Close() } catch { }
    $D.W = $null
    $out
}
# One test result: an icon, the device, a colored pill and what was found.
function Add-DetResultRow($D, $x, [int]$Index) {
    $kind = if ($x.Error) { 'bad' } elseif ($x.Detected) { 'ok' } else { 'warn' }
    $txt = if ($x.Error) { 'Not reached' } elseif ($x.Detected) { 'Detected' } else { 'Not detected' }
    $c = $script:DetPill[$kind]
    $row = New-Object Windows.Controls.Border
    $row.CornerRadius = New-Object Windows.CornerRadius(8); $row.Padding = New-Object Windows.Thickness(10, 6, 10, 6); $row.Margin = New-Object Windows.Thickness(0, 6, 0, 0)
    $row.Background = $D.W.FindResource('Bg')
    $g = New-Object Windows.Controls.Grid
    foreach ($wd in @(34, 150, 120, -1)) { $cd = New-Object Windows.Controls.ColumnDefinition; if ($wd -gt 0) { $cd.Width = New-Object Windows.GridLength($wd) }; $g.ColumnDefinitions.Add($cd) }
    $ic = New-Object Windows.Controls.Border; $ic.Width = 24; $ic.Height = 24; $ic.CornerRadius = New-Object Windows.CornerRadius(12); $ic.Background = ConvertTo-DetBrush $c[0]; $ic.HorizontalAlignment = 'Left'
    $gl = New-Object Windows.Controls.TextBlock; $gl.FontFamily = 'Segoe MDL2 Assets'; $gl.FontSize = 11; $gl.Foreground = ConvertTo-DetBrush $c[1]; $gl.HorizontalAlignment = 'Center'; $gl.VerticalAlignment = 'Center'
    $gl.Text = [string][char]$(switch ($kind) { 'ok' { 0xE73E } 'warn' { 0xE7BA } default { 0xE711 } }); $ic.Child = $gl
    $dv = New-Object Windows.Controls.TextBlock; $dv.Text = [string]$x.Device; $dv.FontWeight = 'SemiBold'; $dv.VerticalAlignment = 'Center'; $dv.TextTrimming = 'CharacterEllipsis'; [Windows.Controls.Grid]::SetColumn($dv, 1)
    $pill = New-Object Windows.Controls.Border; $pill.Style = $D.W.FindResource('Pill'); $pill.Background = ConvertTo-DetBrush $c[0]; [Windows.Controls.Grid]::SetColumn($pill, 2)
    $pt = New-Object Windows.Controls.TextBlock; $pt.Text = $txt; $pt.FontSize = 12; $pt.FontWeight = 'SemiBold'; $pt.Foreground = ConvertTo-DetBrush $c[1]; $pill.Child = $pt
    $why = New-Object Windows.Controls.TextBlock; $why.Text = (@($x.Found, $x.Why) | Where-Object { $_ } | Select-Object -Unique) -join '  ·  '; $why.TextWrapping = 'Wrap'; $why.Foreground = $D.W.FindResource('SubText'); $why.VerticalAlignment = 'Center'; [Windows.Controls.Grid]::SetColumn($why, 3)
    foreach ($e in @($ic, $dv, $pill, $why)) { [void]$g.Children.Add($e) }
    $row.Child = $g; $row.Tag = $kind
    [void]$D.Lv.Children.Add($row)
    Show-DetEnter $row (70 * $Index) 10
}
# The header badge: the state of the rule, with a pulsing dot.
function Set-DetBadge($D, [string]$Kind, [string]$Text) {
    $E = $D.E
    if ($E.HBadgeText.Text -eq $Text) { return }
    $E.HBadgeText.Text = $Text
    $br = ConvertTo-DetBrush $script:DetDot[$Kind]
    $E.HDot.Fill = $br; $E.HRing.Fill = $br
    if (Test-DetMotion) { Start-DetAnim $E.HBadge ([Windows.UIElement]::OpacityProperty) 0.3 1 400 }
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
    $was = $D.Loading; $D.Loading = $true
    try {
        # A WPF control has one parent: take every field off its old row first.
        foreach ($c in @($F.Values)) { $p = $c.Parent; if ($p -is [Windows.Controls.Panel]) { $p.Children.Remove($c) } }
        $D.Fields.Children.Clear()
        foreach ($row in $script:DetLayout[$Type]) {
            $g = New-Object Windows.Controls.Grid; $g.Margin = New-Object Windows.Thickness(0, 0, 0, 8)
            $c0 = New-Object Windows.Controls.ColumnDefinition; $c0.Width = New-Object Windows.GridLength(110); $g.ColumnDefinitions.Add($c0)
            $g.ColumnDefinitions.Add((New-Object Windows.Controls.ColumnDefinition))
            $lk = $row[0]
            if ($lk -and $F["L_$lk"]) { [void]$g.Children.Add($F["L_$lk"]) }
            $sp = New-Object Windows.Controls.StackPanel; $sp.Orientation = 'Horizontal'; [Windows.Controls.Grid]::SetColumn($sp, 1)
            $full = $false
            foreach ($k in @($row | Select-Object -Skip 1)) {
                $c = $F[$k]; if (-not $c) { continue }
                if ($k -in 'Script', 'AutoNote') { [Windows.Controls.Grid]::SetColumnSpan($c, 2); [void]$g.Children.Add($c); $full = $true; continue }
                $c.Margin = New-Object Windows.Thickness(0, 0, 8, 0); $c.VerticalAlignment = 'Center'
                [void]$sp.Children.Add($c)
            }
            if (-not $full) { [void]$g.Children.Add($sp) }
            [void]$D.Fields.Children.Add($g)
        }
        if ($Type -eq 'Auto' -and $D.Product) { [void]$D.Fields.Children.Add($F.MakeOwn) }
        # Registry can also check that a value exists.
        $want = @($script:DetectionOperatorNames.Values) + $(if ($Type -eq 'Registry') { @('Exists') } else { @() })
        if ($F.Operator.Items.Count -ne $want.Count) { $sel = $F.Operator.SelectedItem; $F.Operator.Items.Clear(); foreach ($i in $want) { [void]$F.Operator.Items.Add($i) }; if ($sel -and $F.Operator.Items.Contains($sel)) { $F.Operator.SelectedItem = $sel } else { $F.Operator.SelectedIndex = 0 } }
        if ($F.Operator.SelectedIndex -lt 0) { $F.Operator.SelectedIndex = 0 }
    } finally { $D.Loading = $was }
    Show-DetEnter $D.Fields 0 8
}
function Get-DetOperatorKey([string]$Text) { if ($Text -eq 'Exists') { return 'Exists' }; foreach ($k in $script:DetectionOperatorNames.Keys) { if ($script:DetectionOperatorNames[$k] -eq $Text) { return $k } }; 'GreaterEquals' }
function Get-DetDialogRule {
    $D = $script:DetD; $F = $D.F
    $type = @($D.Types.Keys | Where-Object { $D.Types[$_].IsChecked })[0]
    $op = Get-DetOperatorKey ([string]$F.Operator.SelectedItem)
    $is64 = [bool]$F.Is64.IsChecked
    switch ($type) {
        'MsiCode' { [ordered]@{ Type = 'MsiCode'; ProductCode = $F.ProductCode.Text.Trim(); CheckVersion = [bool]$F.CheckVersion.IsChecked; Operator = $op; Version = $F.Version.Text.Trim() } }
        'File' { [ordered]@{ Type = 'File'; Path = $F.Path.Text.Trim().TrimEnd('\'); File = $F.File.Text.Trim(); Operator = $op; Version = $F.Version.Text.Trim(); Is64 = $is64 } }
        'FileExists' { [ordered]@{ Type = 'FileExists'; Path = $F.Path.Text.Trim().TrimEnd('\'); File = $F.File.Text.Trim(); Is64 = $is64 } }
        'Registry' { [ordered]@{ Type = 'Registry'; Hive = [string]$F.Hive.SelectedItem; Key = $F.Key.Text.Trim().Trim('\'); ValueName = $F.ValueName.Text.Trim(); DataType = [string]$F.DataType.SelectedItem; Operator = $op; Value = $F.Value.Text.Trim(); Is64 = $is64 } }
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
        $F.CheckVersion.IsChecked = $(if ($t -eq 'MsiCode') { [bool]$r.CheckVersion } else { $true })
        $F.Version.Text = [string]$r.Version; $F.Key.Text = [string]$r.Key; $F.ValueName.Text = [string]$r.ValueName; $F.Value.Text = [string]$r.Value
        $F.Name.Text = [string]$r.Name; $F.Publisher.Text = [string]$r.Publisher
        $F.Is64.IsChecked = $r.Is64 -ne $false
        $F.Hive.SelectedItem = $(if ($r.Hive) { [string]$r.Hive } else { 'LocalMachine' })
        $F.DataType.SelectedItem = $(if ($r.DataType) { [string]$r.DataType } else { 'Version' })
        $F.Match.SelectedItem = $(switch ([string]$r.Match) { 'Exact' { 'Exact' } 'Contains' { 'Contains' } default { 'Starts with' } })
        if ($t -eq 'Script') { $F.Script.Text = [string]$r.Text }
        $D.Types[$t].IsChecked = $true
        Set-DetFieldLayout $t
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
    if ($err.Count) { [void](Show-DetMessage $D.W "The rule is not complete:`n$($err -join "`n")" 'Detection method' 'OK' 'Warning'); return $null }
    try { Resolve-DetectionRule $r $(if ($D.Version) { $D.Version } else { '' }) }
    catch { [void](Show-DetMessage $D.W "$($_.Exception.Message). Download the app first, or type the version instead of {version}." 'Detection method' 'OK' 'Warning'); $null }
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
    $D.WarnText.Text = if ($warn.Count) { ($warn -join "`n") } else { '' }
    $show = [bool]$warn.Count
    if ($show -and $D.Warn.Visibility -ne 'Visible') { $D.Warn.Visibility = 'Visible'; Show-DetEnter $D.Warn 0 -10 }
    elseif (-not $show) { $D.Warn.Visibility = 'Collapsed' }
    $D.Save.IsEnabled = -not $errs.Count
    $t = $D.LastTest
    if ($errs.Count) { Set-DetBadge $D 'bad' 'Not complete' }
    elseif ($warn.Count) { Set-DetBadge $D 'warn' 'Needs attention' }
    elseif ($t -and $t.Key -eq (Get-DetectionKey $r) -and $t.All) { if ($t.Ok) { Set-DetBadge $D 'ok' "Detected on $($t.Ok) of $($t.All)" } else { Set-DetBadge $D 'warn' "Not detected ($($t.All) tested)" } }
    elseif ($r.Type -eq 'Auto') { Set-DetBadge $D 'info' 'Automatic' }
    else { Set-DetBadge $D 'info' 'Not tested yet' }
}

# Picks an app installed on a device (this PC or another one) and turns it into a rule.
function Show-InstalledAppPicker([string]$AppName) {
    $E = New-DetWindow 'Detection-Picker.xaml'
    $P = @{ E = $E; W = $E.Window; Result = $null }; $script:DetPick = $P
    $E.FilterBox.Text = (($AppName -replace '\s+v?\d+(\.\d+)+\S*$', '' -split '\s+') | Select-Object -First 1)
    $E.List.Add_SelectionChanged({
        $P = $script:DetPick; $a = if ($P.E.List.SelectedItem) { $P.E.List.SelectedItem.App }
        $P.E.UseFile.IsEnabled = [bool]($a -and $a.Exe -and $a.ExeVersion); $P.E.UseArp.IsEnabled = [bool]$a; $P.E.UseMsi.IsEnabled = [bool]($a -and $a.Msi)
    })
    $P.Pick = { param($how) $P = $script:DetPick; $a = $P.E.List.SelectedItem.App; $P.Result = New-DetectionRuleFromInstalled $a $how; try { $P.W.Close() } catch { } }
    $E.UseFile.Add_Click({ & $script:DetPick.Pick 'File' }); $E.UseArp.Add_Click({ & $script:DetPick.Pick 'Arp' }); $E.UseMsi.Add_Click({ & $script:DetPick.Pick 'MsiCode' })
    $E.Cancel.Add_Click({ try { $script:DetPick.W.Close() } catch { } })
    $E.Load.Add_Click({
        $P = $script:DetPick
        $dev = @(ConvertTo-DetectionDeviceList $P.E.DeviceBox.Text); if (-not $dev.Count) { $dev = @('.') }
        $P.E.Load.IsEnabled = $false; $P.E.Note.Text = "Reading Programs and Features on $($dev[0])..."
        Set-DetBusy $P.E $true $P.E.LoadGlyph
        Start-DetectionJob { param($Dev, $Filter, $Cred) Get-InstalledAppsOnDevice $Dev $Filter $Cred } @($dev[0], $P.E.FilterBox.Text.Trim(), (Get-DetectionCredential)) {
            param($res, $err)
            $P = $script:DetPick
            if (-not $P -or -not $P.W) { return }
            Set-DetBusy $P.E $false $P.E.LoadGlyph
            $P.E.Load.IsEnabled = $true
            $P.E.List.ItemsSource = @(foreach ($a in @($res | Sort-Object Name)) { [pscustomobject]@{ Name = [string]$a.Name; Version = [string]$a.Version; Bits = $(if ($a.Is64) { '64' } else { '32' }); Exe = [string]$a.Exe; ExeVersion = [string]$a.ExeVersion; App = $a } })
            Show-DetEnter $P.E.List 0 10
            $P.E.Note.Text = if ($err) { "Could not read: $err" } else { "$(@($res).Count) app(s). Best: the program file version (survives self-updates). The version becomes {version} (each new download)." }
        }
    })
    Start-DetHeader $E
    Show-DetEnter $E.CardFilter 60 14; Show-DetEnter $E.CardList 150 18
    if ($script:PickerProbe) { & $script:PickerProbe $E.Window $P } else { [void]$E.Window.ShowDialog() }
    try { $E.Window.Close() } catch { }
    $P.W = $null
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
$script:DetIconColors = @('#1F4E79', '#2E7D32', '#6A1B9A', '#C62828', '#00838F', '#EF6C00', '#4527A0', '#AD1457', '#37474F')
# One row of the list as the window shows it (the SCCM row stays in .Row).
function ConvertTo-DetCheckView($r) {
    $nd = $r.Test -and -not $r.Test.Detected -and -not $r.Test.Error -and -not $r.Test.Skipped
    $pk = switch ($r.Level) { 'Warn' { 'bad' } 'Ok' { 'ok' } 'Fixed' { 'ok' } default { 'none' } }
    $ptext = if ($r.Level -eq 'Fixed') { "✓ Fixed: $($r.Problem)" } elseif ($r.Problem) { $r.Problem } else { 'OK' }
    $tx = if (-not $r.Test) { '' } elseif ($r.Test.Error) { 'Not reached' } elseif ($r.Test.Skipped) { 'Not tested' } elseif ($r.Test.Detected) { 'Detected' } else { 'Not detected' }
    $dk = switch ($tx) { 'Detected' { 'ok' } 'Not detected' { 'warn' } 'Not reached' { 'bad' } default { 'none' } }
    $name = [string]$r.App
    $h = 0; foreach ($ch in $name.ToCharArray()) { $h = ($h * 31 + [int]$ch) % 9973 }
    $ini = (@(($name -replace '[^\p{L}\p{N} ]', ' ') -split '\s+' | Where-Object { $_ } | Select-Object -First 2 | ForEach-Object { $_.Substring(0, 1).ToUpper() }) -join '')
    $pc = $script:DetPill[$pk]; $dc = $script:DetPill[$dk]
    [pscustomobject]@{
        Row = $r; Pick = [bool]($r.Fix -and $r.Level -ne 'Fixed' -and ($r.Picked -ne $false)); CanPick = [bool]($r.Fix -and $r.Level -ne 'Fixed')
        App = $name; DtText = $(if ($r.DT -and $r.DT -notlike "$($r.App)*") { [string]$r.DT } else { "$($r.Technology) deployment type" })
        Initials = $(if ($ini) { $ini } else { '?' }); IconBg = $script:DetIconColors[$h % $script:DetIconColors.Count]
        Now = [string]$r.Now; NowDetail = [string]$r.NowDetail
        ProblemText = $ptext; PBg = $pc[0]; PFg = $pc[1]; Tip = ((@($r.Problems) + @($(if ($r.Test) { "Test: $($r.Test.Found)" })) | Where-Object { $_ }) -join "`n")
        DeviceText = $(if ($tx) { $tx } else { '-' }); DBg = $(if ($tx) { $dc[0] } else { 'Transparent' }); DFg = $dc[1]
        FixText = [string]$r.FixText; NotDetected = [bool]$nd; Level = [string]$r.Level
    }
}
function Show-DetectionCheckDialog {
    $E = New-DetWindow 'Detection-Check.xaml'
    $w = $E.Window
    $D = @{ E = $E; W = $w; List = $E.List; Status = $E.Status; Apply = $E.Apply; ApplyText = $E.ApplyText; Views = @() }
    $script:DetCheck = $D
    $E.NameBox.Text = $(if ($script:LastDetName) { $script:LastDetName } else { '*' })
    foreach ($i in @($cmbFolder.Items)) { [void]$E.Folder.Items.Add([string]$i) }
    $E.Folder.Text = [string]$script:LastDetFolder
    $E.Device.Text = [string]$script:LastDetDevice
    $script:DetectRows = @()

    $script:DetectCheckShow = {
        $D = $script:DetCheck; $E = $D.E
        $views = @(foreach ($r in @($script:DetectRows)) { ConvertTo-DetCheckView $r })
        $D.Views = $views
        $show = @(if ($E.ShowBad.IsChecked) { $views | Where-Object { $_.Level -eq 'Warn' -or $_.NotDetected } }
            elseif ($E.ShowNd.IsChecked) { $views | Where-Object NotDetected }
            elseif ($E.ShowOk.IsChecked) { $views | Where-Object { $_.Level -in 'Ok', 'Fixed' -and -not $_.NotDetected } }
            else { $views })
        $script:DetCheckFreshAt = Get-Date
        $D.List.ItemsSource = $show
        $all = @($views)
        $E.Empty.Visibility = $(if ($all.Count) { 'Collapsed' } else { 'Visible' })
        Set-DetCount $E.StatAll $all.Count $E.TileAll
        Set-DetCount $E.StatBad @($all | Where-Object Level -eq 'Warn').Count $E.TileBad
        Set-DetCount $E.StatNd @($all | Where-Object NotDetected).Count $E.TileNd
        Set-DetCount $E.StatOk @($all | Where-Object { $_.Level -in 'Ok', 'Fixed' -and -not $_.NotDetected }).Count $E.TileOk
        if ($all.Count) { $D.Status.Text = "$($all.Count) deployment type(s): $(@($all | Where-Object Level -eq 'Warn').Count) with a problem, $(@($all | Where-Object NotDetected).Count) not detected on the device, $(@($all | Where-Object { $_.Level -eq 'Ok' }).Count) OK. Tick the fixes to apply; hover a problem for details." }
        $E.Export.IsEnabled = $all.Count -gt 0; $E.Open.IsEnabled = $all.Count -gt 0; $E.TestAgain.IsEnabled = $all.Count -gt 0
        & $script:DetectCheckCount
    }
    $script:DetectCheckCount = {
        $D = $script:DetCheck
        $n = @($D.Views | Where-Object { $_.Pick -and $_.Row.Fix }).Count
        $D.ApplyText.Text = "Apply the fix to $n app(s)"; $D.Apply.IsEnabled = $n -gt 0
    }
    # Tick boxes: the row remembers the choice (also after a filter change).
    $E.List.AddHandler([Windows.Controls.Primitives.ButtonBase]::ClickEvent, [Windows.RoutedEventHandler]{
        param($s, $e)
        $cb = $e.OriginalSource
        if ($cb -isnot [Windows.Controls.CheckBox] -or $cb.Tag -ne 'pick' -or -not $cb.DataContext) { return }
        $v = $cb.DataContext; $v.Pick = [bool]$cb.IsChecked
        $v.Row | Add-Member -NotePropertyName Picked -NotePropertyValue $v.Pick -Force
        & $script:DetectCheckCount
    })
    # Rows slide in one after the other after each refresh.
    $E.List.Add_LoadingRow({
        param($s, $e)
        if (-not (Test-DetMotion)) { return }
        $i = $e.Row.GetIndex()
        $fresh = $script:DetCheckFreshAt -and ((Get-Date) - $script:DetCheckFreshAt).TotalMilliseconds -lt 700
        Show-DetEnter $e.Row $(if ($fresh -and $i -lt 16) { 40 * $i } else { 0 }) 10
    })
    foreach ($c in 'ShowAll', 'ShowBad', 'ShowNd', 'ShowOk') { $E[$c].Add_Checked({ if ($script:DetCheck.W) { & $script:DetectCheckShow } }) }
    $script:DetectCheckTest = {
        $D = $script:DetCheck; $E = $D.E
        $dev = $E.Device.Text.Trim()
        if (-not $dev -or -not @($script:DetectRows).Count) { return }
        $script:LastDetDevice = $dev
        $D.List.Columns[4].Header = "On $dev"
        $E.TestAgain.IsEnabled = $false; $D.Status.Text = "Testing $(@($script:DetectRows).Count) detection method(s) on $dev..."
        Set-DetBusy $E $true
        $rules = @($script:DetectRows | ForEach-Object { $_.Rule })
        Start-DetectionJob { param($Rules, $Dev, $Cred) Test-DetectionRules $Rules $Dev $Cred } @($rules, ((ConvertTo-DetectionDeviceList $dev) | Select-Object -First 1), (Get-DetectionCredential)) {
            param($res, $err)
            $D = $script:DetCheck
            if (-not $D -or -not $D.W) { return }
            Set-DetBusy $D.E $false
            $D.E.TestAgain.IsEnabled = $true
            $rows = @($script:DetectRows)
            for ($i = 0; $i -lt $rows.Count -and $i -lt @($res).Count; $i++) { $rows[$i].Test = $res[$i] }
            & $script:DetectCheckShow
            if ($err) { $D.Status.Text = "Test failed: $err" }
        }
    }
    $E.TestAgain.Add_Click({ & $script:DetectCheckTest })
    $E.Read.Add_Click({
        $D = $script:DetCheck; $E = $D.E
        $script:LastDetName = $E.NameBox.Text.Trim(); $script:LastDetFolder = $E.Folder.Text.Trim()
        $E.Read.IsEnabled = $false
        Set-DetBusy $E $true $E.ReadGlyph
        $ok = Start-SccmJob 'DetectRead' ([pscustomobject]@{ Name = $(if ($E.NameBox.Text.Trim()) { $E.NameBox.Text.Trim() } else { '*' }); Folder = $E.Folder.Text.Trim(); NewestOnly = [bool]$E.Newest.IsChecked; Max = 400 }) {
            param($s)
            $D = $script:DetCheck
            if (-not $D -or -not $D.W) { return }
            Set-DetBusy $D.E $false $D.E.ReadGlyph
            $D.E.Read.IsEnabled = $true
            $script:DetectRows = @($s.Result)
            & $script:DetectCheckShow
            if ($D.E.Device.Text.Trim()) { & $script:DetectCheckTest }
        } $D.Status
        if (-not $ok) { $E.Read.IsEnabled = $true; Set-DetBusy $E $false $E.ReadGlyph }
    })
    $E.Export.Add_Click({
        $D = $script:DetCheck
        $f = New-Object Windows.Forms.SaveFileDialog -Property @{ Filter = 'CSV file (*.csv)|*.csv'; FileName = "detection-check-$(Get-Date -Format 'yyyyMMdd-HHmm').csv" }
        if ($f.ShowDialog() -ne 'OK') { return }
        @($D.Views | ForEach-Object { [pscustomobject][ordered]@{ 'Application in SCCM' = $_.App; 'Deployment type' = $_.Row.DT; 'Detection now' = "$($_.Now) $($_.NowDetail)".Trim(); 'Problem found' = $_.ProblemText; 'On the device' = $_.DeviceText; 'Suggested fix' = $_.FixText } }) |
            Export-Csv -LiteralPath $f.FileName -NoTypeInformation -Encoding UTF8
        $D.Status.Text = "Saved $($f.FileName)"
    })
    $E.Open.Add_Click({
        $D = $script:DetCheck
        $v = $D.List.SelectedItem
        if (-not $v) { [void](Show-DetMessage $D.W 'Select an application in the list first.' 'Detection check'); return }
        $r = $v.Row
        if ($r.Technology -notin 'MSI', 'Script') { [void](Show-DetMessage $D.W "$($r.App) is a $($r.Technology) deployment type: change its detection in the SCCM console." 'Detection check'); return }
        $start = if ($r.Fix) { $r.Fix } elseif ($r.Rule.Type -ne 'Unknown') { $r.Rule } else { $null }
        $keep = $script:DetD
        $new = Show-DetectionEditor -Title "Detection method · $($r.App) (in SCCM)" -Rule $start -AppName $r.App -Version $r.AppVersion -SaveText 'Use this rule'
        $script:DetD = $keep
        if ($new -and $new.Type -ne 'Auto') {
            $r.Fix = Resolve-DetectionRule $new $r.AppVersion
            $r.FixText = "$((Get-DetectionSummary $r.Fix) -join ' - ') (yours)"
            $r | Add-Member -NotePropertyName Picked -NotePropertyValue $true -Force
            & $script:DetectCheckShow
        }
    })
    $E.Close.Add_Click({ try { $script:DetCheck.W.Close() } catch { } })
    $E.Apply.Add_Click({
        $D = $script:DetCheck
        $pick = @($D.Views | Where-Object { $_.Pick -and $_.Row.Fix } | ForEach-Object { $_.Row })
        if (-not $pick.Count) { return }
        $list = ($pick | Select-Object -First 12 | ForEach-Object { "• $($_.App): $($_.Now) -> $((Get-DetectionSummary $_.Fix)[0])" }) -join "`n"
        $q = Show-DetMessage $D.W "Change the detection method of $($pick.Count) application(s) in SCCM?`n`n$list$(if ($pick.Count -gt 12) { "`n..." })`n`nOnly the detection method changes (a new revision of each app); content and deployments stay. The old rules are saved next to the log." 'Detection check' 'YesNo' 'Question'
        if ($q -ne 'Yes') { return }
        $items = @($pick | ForEach-Object { [pscustomobject]@{ App = $_.App; DT = $_.DT; Technology = $_.Technology; Rule = $_.Fix; Old = $_.Rule } })
        $D.Apply.IsEnabled = $false
        Set-DetBusy $D.E $true
        $ok = Start-SccmJob 'DetectFix' ([pscustomobject]@{ Items = $items }) {
            param($s)
            $D = $script:DetCheck
            if (-not $D -or -not $D.W) { return }
            Set-DetBusy $D.E $false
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
        if (-not $ok) { Set-DetBusy $D.E $false; & $script:DetectCheckCount }
    })
    Start-DetHeader $E
    Show-DetEnter $E.CardFilter 60 16; Show-DetEnter $E.CardList 160 20
    if (Test-DetMotion) {
        Start-DetAnim $E.EmptyRing.RenderTransform ([Windows.Media.ScaleTransform]::ScaleXProperty) 0.92 1.06 1400 -Forever -Reverse
        Start-DetAnim $E.EmptyRing.RenderTransform ([Windows.Media.ScaleTransform]::ScaleYProperty) 0.92 1.06 1400 -Forever -Reverse
    }
    if ($script:DetectCheckProbe) { & $script:DetectCheckProbe $w $D } else { [void]$w.ShowDialog() }
    try { $w.Close() } catch { }
    $D.W = $null
}

# Tools menu: Detection check, after Version scan.
$itDetCheck = New-Object Windows.Forms.ToolStripMenuItem('Detection check of apps in SCCM...'); $itDetCheck.Tag = $btnVerScan
$itDetCheck.ToolTipText = 'Read the detection method of the applications already in SCCM, find the usual mistakes, test them on a device and fix them.'
$itDetCheck.Add_Click({ Show-DetectionCheckDialog })
$ix = 0; for ($i = 0; $i -lt $mnuTools.Items.Count; $i++) { if ($mnuTools.Items[$i].Tag -eq $btnVerScan) { $ix = $i + 1 } }
$mnuTools.Items.Insert($ix, $itDetCheck); $script:ToolItems += $itDetCheck

Update-DetectionCells
