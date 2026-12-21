# ModernMotion.ps1 - motion and graphics shared by every page of the modern window (WPF).
# Dot-sourced by ModernUI.ps1 after the window is loaded.
#   Test-Motion            motion is on (Settings > Appearance > Motion and Windows "Show animations")
#   Start-PageEntrance $page  the page slides in, then its cards rise one after the other
#   Set-CountUp $tb $value    a number counts up to its value
#   Set-ProgressValue $pb $v  a progress bar glides to its value
#   New-DonutChart / Update-DonutChart   a ring with the share in the middle
#   Update-BarChart $panel $values $labels   a small column chart that grows from the bottom
#   Update-StackBar $panel $segments         a bar split by kind (severity, status) with its legend
# Every animation ends at the final value, so with motion off the page simply shows the end state.

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

function Test-Motion {
    if ($env:SPT_TEST) { return $false }   # tests and screenshots: final state at once
    if ($script:Pref -and $script:Pref.PSObject.Properties['Motion'] -and $script:Pref.Motion -eq $false) { return $false }
    try { return [Windows.SystemParameters]::ClientAreaAnimation } catch { return $true }
}

function New-CptEase { $e = New-Object Windows.Media.Animation.CubicEase; $e.EasingMode = 'EaseOut'; $e }

function Start-CptAnimation($Target, $Property, [double]$From, [double]$To, [int]$Ms = 300, [int]$DelayMs = 0) {
    $a = New-Object Windows.Media.Animation.DoubleAnimation($From, $To, (New-Object Windows.Duration([TimeSpan]::FromMilliseconds($Ms))))
    $a.EasingFunction = New-CptEase
    if ($DelayMs) { $a.BeginTime = [TimeSpan]::FromMilliseconds($DelayMs) }
    $Target.BeginAnimation($Property, $a)
}

# Cards (Border with the Card style, or Tag 'Rise') of a page, in reading order.
function Get-CptCards($Root) {
    $out = New-Object System.Collections.ArrayList
    $walk = $null
    $walk = { param($e)
        if ($e -is [Windows.Controls.Border] -and (($e.Style -and $script:CardStyle -and [object]::ReferenceEquals($e.Style, $script:CardStyle)) -or $e.Tag -eq 'Rise')) { [void]$out.Add($e); return }
        $n = 0; try { $n = [Windows.Media.VisualTreeHelper]::GetChildrenCount($e) } catch { }
        for ($i = 0; $i -lt $n; $i++) { & $walk ([Windows.Media.VisualTreeHelper]::GetChild($e, $i)) }
    }
    & $walk $Root
    , @($out | Select-Object -First 24)
}

function Start-PageEntrance($Page) {
    if (-not $Page -or -not (Test-Motion)) { return }
    if (-not $script:CardStyle) { $script:CardStyle = $win.Resources['Card'] }
    $tt = New-Object Windows.Media.TranslateTransform
    $Page.RenderTransform = $tt
    Start-CptAnimation $Page ([Windows.UIElement]::OpacityProperty) 0 1 260
    Start-CptAnimation $tt ([Windows.Media.TranslateTransform]::YProperty) 14 0 320
    # The cards rise one after the other once the page has its layout.
    [void]$Page.Dispatcher.BeginInvoke([Action]{
        $i = 0
        foreach ($c in (Get-CptCards $Page)) {
            $ct = New-Object Windows.Media.TranslateTransform; $c.RenderTransform = $ct
            Start-CptAnimation $c ([Windows.UIElement]::OpacityProperty) 0 1 360 (40 * $i)
            Start-CptAnimation $ct ([Windows.Media.TranslateTransform]::YProperty) 16 0 420 (40 * $i)
            $i++
        }
    }, [Windows.Threading.DispatcherPriority]::Loaded)
}

# Numbers count up (only plain numbers; text such as "-" or "Not connected" is set as it is).
function Set-CountUp($TextBlock, $Value) {
    $s = [string]$Value
    $n = 0
    if (-not ($s -match '^\d{1,7}$') -or -not (Test-Motion)) { $TextBlock.Text = $s; return }
    $n = [int]$s
    if ($n -le 1) { $TextBlock.Text = $s; return }
    $TextBlock.Text = '0'
    $state = @{ Tb = $TextBlock; To = $n; Start = [DateTime]::Now; Ms = 700 }
    $t = New-Object Windows.Threading.DispatcherTimer
    $t.Interval = [TimeSpan]::FromMilliseconds(30)
    $t.Tag = $state
    $t.Add_Tick({ param($sender)
        $st = $sender.Tag
        $p = [Math]::Min(1.0, ([DateTime]::Now - $st.Start).TotalMilliseconds / $st.Ms)
        $p = 1 - [Math]::Pow(1 - $p, 3)
        $st.Tb.Text = [string][int][Math]::Round($st.To * $p)
        if ($p -ge 1) { $st.Tb.Text = [string]$st.To; $sender.Stop() }
    })
    $t.Start()
}

function Set-ProgressValue($Bar, [double]$Value) {
    if (-not (Test-Motion)) { $Bar.BeginAnimation([Windows.Controls.Primitives.RangeBase]::ValueProperty, $null); $Bar.Value = $Value; return }
    Start-CptAnimation $Bar ([Windows.Controls.Primitives.RangeBase]::ValueProperty) $Bar.Value $Value 500
}

# ---------------------------------------------------------------- graphics
# A ring: background circle plus an arc for $Share (0..1). Size in px, thickness of the ring.
function Get-CptArcGeometry([double]$Size, [double]$Thick, [double]$Share) {
    $r = ($Size - $Thick) / 2; $c = $Size / 2
    $Share = [Math]::Max(0.0, [Math]::Min(0.9999, $Share))
    $ang = 2 * [Math]::PI * $Share
    $start = New-Object Windows.Point($c, ($c - $r))
    $end = New-Object Windows.Point(($c + $r * [Math]::Sin($ang)), ($c - $r * [Math]::Cos($ang)))
    $fig = New-Object Windows.Media.PathFigure; $fig.StartPoint = $start; $fig.IsClosed = $false
    $seg = New-Object Windows.Media.ArcSegment($end, (New-Object Windows.Size($r, $r)), 0, ($Share -gt 0.5), [Windows.Media.SweepDirection]::Clockwise, $true)
    $fig.Segments.Add($seg)
    $g = New-Object Windows.Media.PathGeometry; $g.Figures.Add($fig)
    $g
}

# Fills a Grid (the panel) with a ring chart; returns nothing. Brush: the arc's color.
function Update-DonutChart($Panel, [double]$Share, [string]$Center, [string]$Caption, $Brush, [double]$Size = 132, [double]$Thick = 14) {
    $Panel.Children.Clear()
    $Panel.Width = $Size; $Panel.Height = $Size
    $bg = New-Object Windows.Shapes.Ellipse -Property @{ Width = $Size - $Thick; Height = $Size - $Thick; StrokeThickness = $Thick }
    $bg.SetResourceReference([Windows.Shapes.Shape]::StrokeProperty, 'Hover')   # follows the light/dark look
    $Panel.Children.Add($bg) | Out-Null
    $arc = New-Object Windows.Shapes.Path -Property @{ StrokeThickness = $Thick; Stroke = $Brush; StrokeStartLineCap = 'Round'; StrokeEndLineCap = 'Round' }
    $Panel.Children.Add($arc) | Out-Null
    $sp = New-Object Windows.Controls.StackPanel -Property @{ VerticalAlignment = 'Center'; HorizontalAlignment = 'Center' }
    $sp.Children.Add((New-Object Windows.Controls.TextBlock -Property @{ Text = $Center; FontSize = 24; FontWeight = 'SemiBold'; HorizontalAlignment = 'Center' })) | Out-Null
    if ($Caption) { $cap = New-Object Windows.Controls.TextBlock -Property @{ Text = $Caption; FontSize = 11; HorizontalAlignment = 'Center' }; $cap.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty, 'SubText'); $sp.Children.Add($cap) | Out-Null }
    $Panel.Children.Add($sp) | Out-Null
    if ($Share -le 0) { return }
    if (-not (Test-Motion)) { $arc.Data = Get-CptArcGeometry $Size $Thick $Share; return }
    # The arc draws itself: a short timer grows the share.
    $st = @{ Arc = $arc; Size = $Size; Thick = $Thick; To = $Share; Start = [DateTime]::Now; Ms = 900 }
    $t = New-Object Windows.Threading.DispatcherTimer; $t.Interval = [TimeSpan]::FromMilliseconds(16); $t.Tag = $st
    $t.Add_Tick({ param($sender)
        $s = $sender.Tag
        $p = [Math]::Min(1.0, ([DateTime]::Now - $s.Start).TotalMilliseconds / $s.Ms); $p = 1 - [Math]::Pow(1 - $p, 3)
        $s.Arc.Data = Get-CptArcGeometry $s.Size $s.Thick ($s.To * $p)
        if ($p -ge 1) { $sender.Stop() }
    })
    $t.Start()
}

# Column chart in a Grid panel: one column per value, label under it, value on hover.
# Brush and StrongBrush may be resource names (such as 'Accent') so the columns follow the theme.
function Update-BarChart($Panel, [double[]]$Values, [string[]]$Labels, $Brush, $StrongBrush = $null, [double]$Height = 110) {
    $Panel.Children.Clear(); $Panel.ColumnDefinitions.Clear(); $Panel.RowDefinitions.Clear()
    $Panel.RowDefinitions.Add((New-Object Windows.Controls.RowDefinition -Property @{ Height = New-Object Windows.GridLength($Height) }))
    $Panel.RowDefinitions.Add((New-Object Windows.Controls.RowDefinition -Property @{ Height = [Windows.GridLength]::Auto }))
    $max = [Math]::Max(1.0, ($Values | Measure-Object -Maximum).Maximum)
    $motion = Test-Motion
    for ($i = 0; $i -lt $Values.Count; $i++) {
        $Panel.ColumnDefinitions.Add((New-Object Windows.Controls.ColumnDefinition))
        $h = [Math]::Max(3.0, ($Height - 4) * $Values[$i] / $max)
        $b = New-Object Windows.Controls.Border -Property @{ Height = $h; VerticalAlignment = 'Bottom'; Margin = '3,0,3,0'; CornerRadius = '4,4,0,0'; ToolTip = "$($Labels[$i]): $($Values[$i])" }
        $fill = if ($StrongBrush -and $Values[$i] -eq $max -and $Values[$i] -gt 0) { $StrongBrush } else { $Brush }
        if ($fill -is [string]) { $b.SetResourceReference([Windows.Controls.Border]::BackgroundProperty, $fill) } else { $b.Background = $fill }
        if ($Values[$i] -eq 0) { $b.Opacity = 0.35 }
        [Windows.Controls.Grid]::SetColumn($b, $i); $Panel.Children.Add($b) | Out-Null
        $l = New-Object Windows.Controls.TextBlock -Property @{ Text = $Labels[$i]; FontSize = 10; HorizontalAlignment = 'Center'; Margin = '0,4,0,0' }
        $l.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty, 'SubText')
        [Windows.Controls.Grid]::SetColumn($l, $i); [Windows.Controls.Grid]::SetRow($l, 1); $Panel.Children.Add($l) | Out-Null
        if ($motion) {
            $sc = New-Object Windows.Media.ScaleTransform(1, 0); $b.RenderTransformOrigin = '0.5,1'; $b.RenderTransform = $sc
            Start-CptAnimation $sc ([Windows.Media.ScaleTransform]::ScaleYProperty) 0 1 520 (35 * $i)
        }
    }
}

# A bar split by kind (good/warn/bad/info/none) with a legend under it, e.g. updates by severity.
# Segments: @(@('bad', 'Critical or exploited', 3), @('warn', 'Important', 5), ...). The bar grows from the left.
# Drawn again only when the numbers change, so typing in a search box does not replay it.
function Update-StackBar($Panel, $Segments, [string]$Caption = '') {
    $sig = (@($Segments | ForEach-Object { "$($_[0]):$($_[2])" }) -join ',') + "|$Caption|$script:IsDark"
    if ($Panel.Tag -eq $sig) { return }
    $Panel.Tag = $sig
    $Panel.Children.Clear()
    $total = (@($Segments | ForEach-Object { [double]$_[2] }) | Measure-Object -Sum).Sum
    if ($Caption) {
        $c = New-Object Windows.Controls.TextBlock -Property @{ Text = $Caption; FontSize = 12; Margin = '0,0,0,6'; TextWrapping = 'Wrap' }
        $c.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty, 'SubText'); [void]$Panel.Children.Add($c)
    }
    $track = New-Object Windows.Controls.Border -Property @{ Height = 10; CornerRadius = 5 }
    $track.SetResourceReference([Windows.Controls.Border]::BackgroundProperty, 'Hover')
    $bar = New-Object Windows.Controls.Grid
    $shown = @($Segments | Where-Object { [double]$_[2] -gt 0 })
    for ($i = 0; $i -lt $shown.Count; $i++) {
        $s = $shown[$i]
        $bar.ColumnDefinitions.Add((New-Object Windows.Controls.ColumnDefinition -Property @{ Width = New-Object Windows.GridLength([double]$s[2], 'Star') }))
        $left = if ($i -eq 0) { 5 } else { 0 }; $right = if ($i -eq $shown.Count - 1) { 5 } else { 0 }
        $seg = New-Object Windows.Controls.Border -Property @{ CornerRadius = (New-Object Windows.CornerRadius($left, $right, $right, $left)); Margin = $(if ($i -lt $shown.Count - 1) { '0,0,2,0' } else { '0' }); ToolTip = "$($s[1]): $($s[2])" }
        $seg.Background = ConvertTo-Brush (Get-PillColor $s[0])[1]
        [Windows.Controls.Grid]::SetColumn($seg, $i); [void]$bar.Children.Add($seg)
    }
    $track.Child = $bar
    [void]$Panel.Children.Add($track)
    if ($total -gt 0 -and (Test-Motion)) {
        $sc = New-Object Windows.Media.ScaleTransform(0, 1); $bar.RenderTransformOrigin = '0,0.5'; $bar.RenderTransform = $sc
        Start-CptAnimation $sc ([Windows.Media.ScaleTransform]::ScaleXProperty) 0 1 650 120
    }
    $legend = New-Object Windows.Controls.WrapPanel -Property @{ Margin = '0,8,0,0' }
    foreach ($s in $Segments) {
        $row = New-Object Windows.Controls.StackPanel -Property @{ Orientation = 'Horizontal'; Margin = '0,0,16,2' }
        [void]$row.Children.Add((New-Object Windows.Shapes.Ellipse -Property @{ Width = 9; Height = 9; Margin = '0,0,6,0'; Fill = (ConvertTo-Brush (Get-PillColor $s[0])[1]) }))
        $l = New-Object Windows.Controls.TextBlock -Property @{ Text = "$($s[1]) "; FontSize = 12 }; $l.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty, 'SubText'); [void]$row.Children.Add($l)
        $n = New-Object Windows.Controls.TextBlock -Property @{ FontSize = 12; FontWeight = 'SemiBold' }; Set-CountUp $n $s[2]; [void]$row.Children.Add($n)
        [void]$legend.Children.Add($row)
    }
    [void]$Panel.Children.Add($legend)
}

# Horizontal bars, one row per item (label, bar, number): fits a narrow card better than columns.
# Items: @(@('No agent', 3, 'bad'), ...). Bars grow from the left, one after the other.
function Update-RowBars($Panel, $Items) {
    $Panel.Children.Clear()
    $max = [Math]::Max(1.0, (@($Items | ForEach-Object { [double]$_[1] }) | Measure-Object -Maximum).Maximum)
    $motion = Test-Motion; $i = 0
    foreach ($it in $Items) {
        $row = New-Object Windows.Controls.Grid -Property @{ Margin = '0,3,0,3' }
        foreach ($w in @((New-Object Windows.GridLength(92)), (New-Object Windows.GridLength(1, 'Star')), (New-Object Windows.GridLength(36)))) { $row.ColumnDefinitions.Add((New-Object Windows.Controls.ColumnDefinition -Property @{ Width = $w })) }
        $l = New-Object Windows.Controls.TextBlock -Property @{ Text = $it[0]; FontSize = 12; VerticalAlignment = 'Center' }; $l.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty, 'SubText'); [void]$row.Children.Add($l)
        $track = New-Object Windows.Controls.Border -Property @{ Height = 8; CornerRadius = 4; VerticalAlignment = 'Center' }; $track.SetResourceReference([Windows.Controls.Border]::BackgroundProperty, 'Hover')
        $bar = New-Object Windows.Controls.Border -Property @{ Height = 8; CornerRadius = 4; HorizontalAlignment = 'Left'; Background = (ConvertTo-Brush (Get-PillColor $it[2])[1]) }
        $g = New-Object Windows.Controls.Grid; [void]$g.Children.Add($track); [void]$g.Children.Add($bar)
        [Windows.Controls.Grid]::SetColumn($g, 1); [void]$row.Children.Add($g)
        $share = [double]$it[1] / $max
        $bar.Tag = $share
        $g.Add_SizeChanged({ param($s, $e) $b = $s.Children[1]; $b.Width = [Math]::Max(0, $e.NewSize.Width * [double]$b.Tag) })
        if ($motion -and $share -gt 0) { $sc = New-Object Windows.Media.ScaleTransform(0, 1); $bar.RenderTransform = $sc; Start-CptAnimation $sc ([Windows.Media.ScaleTransform]::ScaleXProperty) 0 1 600 (60 * $i) }
        $n = New-Object Windows.Controls.TextBlock -Property @{ FontSize = 12; FontWeight = 'SemiBold'; HorizontalAlignment = 'Right'; VerticalAlignment = 'Center' }; Set-CountUp $n ([string][int]$it[1])
        [Windows.Controls.Grid]::SetColumn($n, 2); [void]$row.Children.Add($n)
        [void]$Panel.Children.Add($row); $i++
    }
}
