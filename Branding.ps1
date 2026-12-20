# Branding.ps1 - "Customized Patching Tool" look: company name, logo and color in a header bar,
# and a fixed footer "Developed by Mostafa Adel Amin" on every window.
# Branding is saved in branding.json in the tool folder, so it travels with the tool to every machine.

$script:ToolName = 'Customized Patching Tool'
$script:DeveloperCredit = 'Developed by Mostafa Adel Amin'     # fixed, not configurable
# Saved files (settings, sign-ins, branding, libraries) live in %ProgramData%\CustomizedPatchingTool (ToolHost.ps1),
# so the tool's own folder can be Program Files. A copy without ToolHost.ps1 keeps them next to its scripts.
if (-not (Get-Command Get-CptDataFolder -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'ToolHost.ps1'))) { . (Join-Path $PSScriptRoot 'ToolHost.ps1') }
$script:CptData = if (Get-Command Get-CptDataFolder -ErrorAction SilentlyContinue) { Get-CptDataFolder } else { $PSScriptRoot }
$script:BrandFile = Join-Path $script:CptData 'branding.json'
$script:BrandHeaderHeight = 64
$script:BrandFooterHeight = 24
$script:BrandForms = New-Object System.Collections.ArrayList
$script:BrandButtons = New-Object System.Collections.ArrayList

function Get-Branding {
    $b = [pscustomobject]@{ Company = ''; Logo = ''; Color = '#1F4E79' }
    if (Test-Path -LiteralPath $script:BrandFile) {
        try { $s = Get-Content -LiteralPath $script:BrandFile -Raw | ConvertFrom-Json; foreach ($p in 'Company', 'Logo', 'Color') { if ($s.$p) { $b.$p = $s.$p } } } catch { }
    }
    $b
}
function Save-Branding($b) { $b | ConvertTo-Json | Set-Content -LiteralPath $script:BrandFile -Encoding UTF8 }

function Get-BrandColor($b) { try { [Drawing.ColorTranslator]::FromHtml($b.Color) } catch { [Drawing.ColorTranslator]::FromHtml('#1F4E79') } }
function Get-TextColorFor([Drawing.Color]$bg) {
    if ((0.299 * $bg.R + 0.587 * $bg.G + 0.114 * $bg.B) / 255 -gt 0.6) { [Drawing.Color]::Black } else { [Drawing.Color]::White }
}
function Get-LogoPath($b) {
    if (-not $b.Logo) { return $null }
    $p = if ([IO.Path]::IsPathRooted($b.Logo)) { $b.Logo } else { Join-Path $script:CptData $b.Logo }
    if (Test-Path -LiteralPath $p) { $p }
}

# The space the controls need: the furthest right and bottom edge of the controls that are not docked, plus a margin.
function Get-ContentExtent($Controls) {
    $w = 0; $h = 0
    foreach ($c in @($Controls)) {
        if ($c.Dock -ne 'None') { continue }
        if ($c.Right -gt $w) { $w = $c.Right }; if ($c.Bottom -gt $h) { $h = $c.Bottom }
    }
    New-Object Drawing.Size(($w + 8), ($h + 8))
}

# A window bigger than the screen (small screen, or 125% / 150% display scale) is made to fit;
# its content panel then scrolls, so nothing is cut off or hidden behind the footer.
function Set-FitToScreen([Windows.Forms.Form]$Form) {
    $wa = [Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    $w = $Form.Width; $h = $Form.Height
    if ($h -gt $wa.Height) { $h = $wa.Height; $w += [Windows.Forms.SystemInformation]::VerticalScrollBarWidth }
    if ($w -gt $wa.Width) { $w = $wa.Width; if ($h -lt $wa.Height) { $h = [Math]::Min($wa.Height, $h + [Windows.Forms.SystemInformation]::HorizontalScrollBarHeight) } }
    if ($w -ne $Form.Width -or $h -ne $Form.Height) {
        if ($Form.MinimumSize.Width -gt $w -or $Form.MinimumSize.Height -gt $h) {
            $Form.MinimumSize = New-Object Drawing.Size([Math]::Min($Form.MinimumSize.Width, $w), [Math]::Min($Form.MinimumSize.Height, $h))
        }
        $Form.Size = New-Object Drawing.Size($w, $h)
    }
}

# Adds the header (logo, company, tool name) and the fixed footer to a window and moves the
# existing controls down. $Subtitle names the window, e.g. 'Publish to SCCM'.
# $OnCustomize: optional click action for a "Branding..." button in the header (main window only).
# Display scale. The modern window (WPF) makes this process DPI aware, so at 125% or 150% Windows no
# longer enlarges the classic screens as a picture: their text is drawn bigger but the places and sizes
# of their controls stay in 100% pixels and the text runs into the next control. Set-UiScale enlarges a
# finished screen by the same factor as its text. (Not DPI aware, as the classic window is: factor 1.)
# Native helpers (DPI check, winget index reader) come precompiled in CptNative.dll (src\CptNative.cs), so
# PowerShell does not compile C# while the tool runs.
if (-not ('CptDpi.W' -as [type]) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'CptNative.dll'))) { Add-Type -Path (Join-Path $PSScriptRoot 'CptNative.dll') }
function Get-UiScale {
    try {
        if (-not [CptDpi.W]::IsProcessDPIAware()) { return 1.0 }
        $g = [Drawing.Graphics]::FromHwnd([IntPtr]::Zero); $d = $g.DpiX; $g.Dispose()
        [Math]::Round([double]$d / 96, 2)
    } catch { 1.0 }
}
# A dialog built in 100% pixels grows with its text when it opens (125% / 150% displays, DPI-aware process).
function Register-UiScale([Windows.Forms.Form]$Form) { $Form.Add_Load({ [void](Set-UiScale $this); Set-ModernTheme $this }); $Form }
# Width of a text in 100% pixels (the layout units Set-UiScale enlarges later), whatever the display scale.
function Get-TextWidth([string]$Text, [Drawing.Font]$Font) { [int][Math]::Ceiling([Windows.Forms.TextRenderer]::MeasureText($Text, $Font).Width / (Get-UiScale)) }
function Set-UiScale([Windows.Forms.Control]$Control) {
    $f = Get-UiScale
    if ($f -le 1.01 -or "$($Control.AccessibleDescription)" -eq 'ui-scaled') { return 1.0 }
    $Control.Scale((New-Object Drawing.SizeF([single]$f, [single]$f)))
    $Control.AccessibleDescription = 'ui-scaled'
    # Text does not grow exactly with the display scale: a wrapped label can need a few pixels more.
    $fit = $null
    $fit = { param($p) foreach ($c in @($p.Controls)) {
        if ($c -is [Windows.Forms.Label] -and -not $c.AutoSize -and -not $c.AutoEllipsis -and $c.Text) {
            $need = [Windows.Forms.TextRenderer]::MeasureText($c.Text, $c.Font, (New-Object Drawing.Size(($c.ClientSize.Width - $c.Padding.Horizontal), 100000)), ([Windows.Forms.TextFormatFlags]::WordBreak -bor [Windows.Forms.TextFormatFlags]::TextBoxControl)).Height
            $more = $need - $c.ClientSize.Height
            if ($more -gt 0 -and $more -le 8) { $c.Height += $more }
        }
        if ($c.Controls.Count -and -not ($c -is [Windows.Forms.DataGridView] -or $c -is [Windows.Forms.ListView])) { & $fit $c } } }
    try { & $fit $Control } catch { }
    # A fixed-size dialog: its borders do not grow like its content, so make the inside big enough for the controls.
    if ($Control -is [Windows.Forms.Form]) {
        try {
            $kids = @($Control.Controls | Where-Object { $_.Visible -and $_.Dock -eq 'None' -and -not ($_.Anchor -band [Windows.Forms.AnchorStyles]::Bottom) })
            $b = ($kids | ForEach-Object { $_.Bottom } | Measure-Object -Maximum).Maximum
            $r = ($kids | ForEach-Object { $_.Right } | Measure-Object -Maximum).Maximum
            $w = [Math]::Max($Control.ClientSize.Width, [int]$r + 8); $h = [Math]::Max($Control.ClientSize.Height, [int]$b + 8)
            if ($w -ne $Control.ClientSize.Width -or $h -ne $Control.ClientSize.Height) { $Control.ClientSize = New-Object Drawing.Size($w, $h) }
        } catch { }
    }
    $f
}

# ---------------------------------------------------------------- modern look for the classic (WinForms) screens
# Same colors as the main (WPF) window: white surfaces, flat buttons with a light border, the brand color for the
# main button of a screen (bold text) and for the selected tab, clean table headers. Sizes and places are not
# changed, so layouts stay as tested. Controls added later (lists filled at run time) get the look too.
$script:ThemeLine = [Drawing.Color]::FromArgb(208, 213, 221); $script:ThemeHover = [Drawing.Color]::FromArgb(240, 244, 248)
$script:ThemeSoft = [Drawing.Color]::FromArgb(228, 236, 244); $script:ThemeText = [Drawing.Color]::FromArgb(31, 35, 40); $script:ThemeSub = [Drawing.Color]::FromArgb(95, 102, 112)
$script:ThemeHead = [Drawing.Color]::FromArgb(245, 247, 250); $script:ThemeGrid = [Drawing.Color]::FromArgb(227, 230, 234)
function Get-ThemeAccent { try { Get-BrandColor (Get-Branding) } catch { [Drawing.Color]::FromArgb(31, 78, 121) } }
function Set-ModernTheme([Windows.Forms.Control]$Root) {
    if (-not $Root) { return }
    try { Set-ModernControl $Root } catch { }
}
function Set-ThemeButtonState([Windows.Forms.Button]$b) {
    $t = $script:ThemeButtons[$b]; if (-not $t) { return }
    $a = Get-ThemeAccent
    if (-not $b.Enabled) { $b.BackColor = [Drawing.Color]::FromArgb(243, 244, 246); $b.ForeColor = [Drawing.Color]::FromArgb(160, 166, 173); $b.FlatAppearance.BorderColor = [Drawing.Color]::FromArgb(225, 228, 232) }
    elseif ($t.Primary) { $b.BackColor = $a; $b.ForeColor = [Drawing.Color]::White; $b.FlatAppearance.BorderColor = $a }
    else { $b.BackColor = [Drawing.Color]::White; $b.ForeColor = $t.Fore; $b.FlatAppearance.BorderColor = $script:ThemeLine }
}
$script:ThemeButtons = @{}
function Set-ModernControl([Windows.Forms.Control]$c) {
    if (-not $script:ThemeDone.Add($c)) { return }
    $acc = Get-ThemeAccent
    $sysBack = [Drawing.SystemColors]::Control
    if ($c -is [Windows.Forms.Form] -or $c -is [Windows.Forms.TabPage] -or ($c -is [Windows.Forms.Panel] -and -not ($c -is [Windows.Forms.TableLayoutPanel] -and $false)) -or $c -is [Windows.Forms.GroupBox] -or $c -is [Windows.Forms.SplitContainer] -or $c -is [Windows.Forms.SplitterPanel]) {
        if ($c.BackColor.ToArgb() -eq $sysBack.ToArgb() -or $c -is [Windows.Forms.TabPage] -or $c -is [Windows.Forms.GroupBox]) { $c.BackColor = [Drawing.Color]::White }
        if ($c -is [Windows.Forms.TabPage]) { $c.UseVisualStyleBackColor = $false }
    }
    $plainBack = { param($x) $x.BackColor.ToArgb() -in @($sysBack.ToArgb(), [Drawing.Color]::White.ToArgb(), [Drawing.SystemColors]::ButtonFace.ToArgb()) }
    if ($c -is [Windows.Forms.Button] -and ($c.FlatStyle -ne 'Flat' -or ($c.Font.Bold -and (& $plainBack $c)))) {
        $primary = $c.Font.Bold -and (& $plainBack $c)
        $c.FlatStyle = 'Flat'; $c.UseVisualStyleBackColor = $false
        $fore = if ($primary) { [Drawing.Color]::White } elseif ($c.ForeColor.ToArgb() -eq [Drawing.SystemColors]::ControlText.ToArgb()) { $script:ThemeText } else { $c.ForeColor }
        $c.FlatAppearance.MouseOverBackColor = $(if ($primary) { [Drawing.ControlPaint]::Light($acc, 0.25) } else { $script:ThemeHover })
        # Remember the colors; a button that cannot be used shows grey (the default disabled look is lost when flat).
        $script:ThemeButtons[$c] = @{ Primary = $primary; Fore = $fore }
        Set-ThemeButtonState $c
        $c.Add_EnabledChanged({ param($b) try { Set-ThemeButtonState $b } catch { } })
        $c.FlatAppearance.MouseDownBackColor = $script:ThemeSoft
    } elseif ($c -is [Windows.Forms.CheckBox] -or $c -is [Windows.Forms.RadioButton]) {
        if ($c.Appearance -ne 'Button' -and $c.BackColor.ToArgb() -eq $sysBack.ToArgb()) { $c.BackColor = [Drawing.Color]::Transparent }
    } elseif ($c -is [Windows.Forms.Label] -or $c -is [Windows.Forms.LinkLabel]) {
        if ($c.BackColor.ToArgb() -eq $sysBack.ToArgb()) { $c.BackColor = [Drawing.Color]::Transparent }
        if ($c.ForeColor.ToArgb() -eq [Drawing.Color]::Gray.ToArgb() -or $c.ForeColor.ToArgb() -eq [Drawing.Color]::DimGray.ToArgb()) { $c.ForeColor = $script:ThemeSub }
    } elseif ($c -is [Windows.Forms.TextBox] -or $c -is [Windows.Forms.RichTextBox]) {
        if ($c.BorderStyle -eq 'Fixed3D') { $c.BorderStyle = 'FixedSingle' }
    } elseif ($c -is [Windows.Forms.ComboBox]) {
        if ($c.DropDownStyle -eq 'DropDownList') { $c.FlatStyle = 'Flat'; $c.BackColor = [Drawing.Color]::White }
    } elseif ($c -is [Windows.Forms.NumericUpDown] -or ($c -is [Windows.Forms.ListBox] -and -not ($c -is [Windows.Forms.CheckedListBox]))) {
        if ($c.BorderStyle -eq 'Fixed3D') { $c.BorderStyle = 'FixedSingle' }
    } elseif ($c -is [Windows.Forms.ListView]) {
        if ($c.BorderStyle -eq 'Fixed3D') { $c.BorderStyle = 'FixedSingle' }
    } elseif ($c -is [Windows.Forms.DataGridView]) {
        $c.BackgroundColor = [Drawing.Color]::White; $c.GridColor = $script:ThemeGrid
        if ($c.BorderStyle -eq 'Fixed3D') { $c.BorderStyle = 'FixedSingle' }
        $c.EnableHeadersVisualStyles = $false; $c.ColumnHeadersBorderStyle = 'Single'
        $h = $c.ColumnHeadersDefaultCellStyle
        if ($h.BackColor.ToArgb() -eq $sysBack.ToArgb() -or $h.BackColor.IsEmpty) { $h.BackColor = $script:ThemeHead }
        $h.ForeColor = $script:ThemeText; $h.SelectionBackColor = $h.BackColor
        if ($c.DefaultCellStyle.SelectionBackColor.ToArgb() -eq [Drawing.SystemColors]::Highlight.ToArgb()) { $c.DefaultCellStyle.SelectionBackColor = $script:ThemeSoft; $c.DefaultCellStyle.SelectionForeColor = $script:ThemeText }
        $c.RowHeadersDefaultCellStyle.BackColor = $script:ThemeHead
    } elseif ($c -is [Windows.Forms.TabControl] -and $c.DrawMode -eq 'Normal' -and -not ($c.Appearance -ne 'Normal')) {
        # Flat tabs: white, the selected one in the brand color with a line under it.
        $c.DrawMode = 'OwnerDrawFixed'
        $c.Add_DrawItem({ param($s, $e)
            try {
                $sel = $e.Index -eq $s.SelectedIndex; $r = $s.GetTabRect($e.Index)
                $e.Graphics.FillRectangle($(if ($sel) { [Drawing.Brushes]::White } else { New-Object Drawing.SolidBrush($script:ThemeHead) }), $r)
                $a = Get-ThemeAccent
                if ($sel) { $e.Graphics.FillRectangle((New-Object Drawing.SolidBrush($a)), $r.X, $r.Bottom - 3, $r.Width, 3) }
                [Windows.Forms.TextRenderer]::DrawText($e.Graphics, $s.TabPages[$e.Index].Text, $s.Font, $r, $(if ($sel) { $a } else { $script:ThemeSub }), ([Windows.Forms.TextFormatFlags]::HorizontalCenter -bor [Windows.Forms.TextFormatFlags]::VerticalCenter -bor [Windows.Forms.TextFormatFlags]::EndEllipsis))
            } catch { } })
        $c.Padding = New-Object Drawing.Point([Math]::Max($c.Padding.X, 10), [Math]::Max($c.Padding.Y, 4))
    }
    if (-not ($c -is [Windows.Forms.DataGridView] -or $c -is [Windows.Forms.ListView] -or $c -is [Windows.Forms.ComboBox] -or $c -is [Windows.Forms.NumericUpDown] -or $c -is [Windows.Forms.TextBoxBase])) {
        foreach ($k in @($c.Controls)) { try { Set-ModernControl $k } catch { } }
        if (-not $script:ThemeHooked.Contains($c)) { [void]$script:ThemeHooked.Add($c); $c.Add_ControlAdded({ param($s, $e) try { Set-ModernControl $e.Control } catch { } }) }
    }
}
$script:ThemeHooked = New-Object System.Collections.Generic.HashSet[object]
$script:ThemeDone = New-Object System.Collections.Generic.HashSet[object]

function Set-Branding([Windows.Forms.Form]$Form, [string]$Subtitle = '', [scriptblock]$OnCustomize = $null, [switch]$FooterOnly) {
    $h = if ($FooterOnly) { 0 } else { $script:BrandHeaderHeight }
    # The window's own controls go into a content panel that scrolls on small screens,
    # so the header and the footer always stay visible.
    $existing = @($Form.Controls)
    $Form.AutoScroll = $false
    $Form.SuspendLayout()
    # The content area is the window's client area, made bigger where a control reaches past it
    # (window borders differ between Windows versions), so no button is cut off at the bottom or right.
    $need = Get-ContentExtent $existing
    $cw = [Math]::Max($Form.ClientSize.Width, $need.Width); $ch = [Math]::Max($Form.ClientSize.Height, $need.Height)
    $content = New-Object Windows.Forms.Panel -Property @{ Location = '0,0'; Size = (New-Object Drawing.Size($cw, $ch)); AutoScroll = $true }
    foreach ($c in $existing) { $Form.Controls.Remove($c); $content.Controls.Add($c) }
    $Form.ClientSize = New-Object Drawing.Size($cw, ($ch + $h + $script:BrandFooterHeight))
    $Form.Controls.Add($content)
    $content.Dock = 'Fill'
    # Scrolling area = the full content size, so a smaller window (or screen) scrolls instead of cutting.
    $content.AutoScrollMinSize = New-Object Drawing.Size($cw, $ch)
    if ($Form.MinimumSize.Height -gt 0) { $Form.MinimumSize = New-Object Drawing.Size($Form.MinimumSize.Width, ($Form.MinimumSize.Height + $h + $script:BrandFooterHeight)) }

    # Fixed footer.
    $footer = New-Object Windows.Forms.Panel -Property @{ Dock = 'Bottom'; Height = $script:BrandFooterHeight; BackColor = [Drawing.Color]::FromArgb(45, 45, 48) }
    $credit = New-Object Windows.Forms.Label -Property @{ Text = $script:DeveloperCredit; Dock = 'Fill'; TextAlign = 'MiddleCenter'; ForeColor = [Drawing.Color]::White
        Font = New-Object Drawing.Font('Segoe UI', 8.5, [Drawing.FontStyle]::Bold) }
    $footer.Controls.Add($credit)
    $Form.Controls.Add($footer)

    $state = @{ Form = $Form; Subtitle = $Subtitle; Header = $null }
    if ($h) {
        $header = New-Object Windows.Forms.Panel -Property @{ Dock = 'Top'; Height = $h; Width = $Form.ClientSize.Width }
        $logo = New-Object Windows.Forms.PictureBox -Property @{ Location = '10,8'; Size = '48,48'; SizeMode = 'Zoom'; BackColor = [Drawing.Color]::Transparent }
        $lblCompany = New-Object Windows.Forms.Label -Property @{ Location = '66,8'; AutoSize = $true; Font = New-Object Drawing.Font('Segoe UI', 14, [Drawing.FontStyle]::Bold); BackColor = [Drawing.Color]::Transparent }
        $lblTool = New-Object Windows.Forms.Label -Property @{ Location = '68,38'; AutoSize = $true; Font = New-Object Drawing.Font('Segoe UI', 9.5); BackColor = [Drawing.Color]::Transparent }
        $header.Controls.AddRange(@($logo, $lblCompany, $lblTool))
        if ($OnCustomize) {
            $btn = New-Object Windows.Forms.Button -Property @{ Text = 'Branding...'; Size = '96,28'; Anchor = [Windows.Forms.AnchorStyles]'Top, Right'; FlatStyle = 'Flat'
                Location = (New-Object Drawing.Point(($header.Width - 108), 18)) }
            $btn.Add_Click($OnCustomize)
            $header.Controls.Add($btn); $state.Button = $btn
        }
        $Form.Controls.Add($header)
        $state.Header = $header; $state.Logo = $logo; $state.Company = $lblCompany; $state.Tool = $lblTool
    }
    $content.BringToFront()        # fill the space between header and footer
    Set-ModernTheme $content
    $Form.ResumeLayout()
    $f = Set-UiScale $Form
    if ($f -gt 1.01) { $content.AutoScrollMinSize = New-Object Drawing.Size([int]($cw * $f), [int]($ch * $f)) }
    # Fit small screens: the content panel scrolls instead of the window being cut off.
    Set-FitToScreen $Form
    # When the screen is smaller than the window's content, the content panel scrolls. Windows Forms scrolls it to
    # the control that gets the focus first, which hid the top row under the header: start at the top instead.
    $Form.Add_Shown({ param($s, $e)
        foreach ($p in @($s.Controls | Where-Object { $_ -is [Windows.Forms.Panel] -and $_.AutoScroll })) {
            if ($p.ContainsFocus) { $s.ActiveControl = $null }
            $p.AutoScrollPosition = New-Object Drawing.Point(0, 0)
        } })
    [void]$script:BrandForms.Add($state)
    Update-Branding $state
}

# Re-applies the saved branding (after the Branding window changes it).
function Update-Branding($State = $null) {
    $b = Get-Branding
    $bg = Get-BrandColor $b; $fg = Get-TextColorFor $bg
    foreach ($btn in @($script:BrandButtons)) { if (-not $btn.IsDisposed) { $btn.BackColor = $bg; $btn.ForeColor = $fg; $btn.FlatAppearance.BorderColor = $bg } }
    foreach ($s in @(if ($State) { $State } else { $script:BrandForms })) {
        if ($s.Form.IsDisposed) { continue }
        $title = $script:ToolName
        if ($b.Company) { $title = "$($b.Company) - $title" }
        if ($s.Subtitle) { $title += " - $($s.Subtitle)" }
        $s.Form.Text = $title
        if (-not $s.Header) { continue }
        $s.Header.BackColor = $bg; $s.Logo.BackColor = $bg
        $s.Company.ForeColor = $fg; $s.Tool.ForeColor = $fg
        $s.Company.Text = if ($b.Company) { $b.Company } else { $script:ToolName }
        $s.Tool.Text = if ($b.Company) { $script:ToolName + $(if ($s.Subtitle) { " - $($s.Subtitle)" }) } else { $(if ($s.Subtitle) { $s.Subtitle } else { 'Download and publish the latest installers' }) }
        # Fixed credit in the header as well (not part of the editable branding).
        $s.Tool.Text += "     |     $($script:DeveloperCredit)"
        $lp = Get-LogoPath $b
        if ($s.Logo.Image) { $s.Logo.Image.Dispose(); $s.Logo.Image = $null }
        if ($lp) {
            try { $bytes = [IO.File]::ReadAllBytes($lp); $s.Logo.Image = [Drawing.Image]::FromStream((New-Object IO.MemoryStream(, $bytes))) } catch { }
        }
        $hasLogo = [bool]$s.Logo.Image       # (Visible reads False until the window is shown)
        $s.Logo.Visible = $hasLogo
        $x = if ($hasLogo) { 66 } else { 12 }
        $s.Company.Left = $x; $s.Tool.Left = $x + 2
        if ($s.Button) { $s.Button.BackColor = [Drawing.Color]::White; $s.Button.ForeColor = $bg }
    }
}

# Colors a main action button with the brand color.
function Set-BrandButton([Windows.Forms.Button]$Button) {
    $bg = Get-BrandColor (Get-Branding)
    $Button.FlatStyle = 'Flat'; $Button.BackColor = $bg; $Button.ForeColor = Get-TextColorFor $bg
    $Button.FlatAppearance.BorderColor = $bg
    [void]$script:BrandButtons.Add($Button)
}

# The Branding window: company name, logo and color.
function Show-BrandingDialog([Windows.Forms.Form]$Owner) {
    $b = Get-Branding
    $dlg = New-Object Windows.Forms.Form -Property @{ Text = "$($script:ToolName) - Settings"; Size = New-Object Drawing.Size(560, 330); StartPosition = 'CenterParent'
        Font = $Owner.Font; FormBorderStyle = 'FixedDialog'; MaximizeBox = $false; MinimizeBox = $false }
    $add = { param($t, $p) $c = New-Object "Windows.Forms.$t" -Property $p; $dlg.Controls.Add($c); $c }
    & $add Label @{ Text = 'Company name:'; Location = '14,20'; AutoSize = $true } | Out-Null
    $txtCo = & $add TextBox @{ Location = '130,16'; Width = 400; Text = $b.Company }
    & $add Label @{ Text = 'Logo (PNG/JPG):'; Location = '14,56'; AutoSize = $true } | Out-Null
    $txtLogo = & $add TextBox @{ Location = '130,52'; Width = 300; Text = $(if (Get-LogoPath $b) { Get-LogoPath $b } else { '' }) }
    $btnLogo = & $add Button @{ Text = 'Browse...'; Location = '436,51'; Width = 94 }
    $pic = & $add PictureBox @{ Location = '130,84'; Size = '64,64'; SizeMode = 'Zoom'; BorderStyle = 'FixedSingle' }
    $btnNoLogo = & $add Button @{ Text = 'No logo'; Location = '204,84'; Width = 80 }
    & $add Label @{ Text = 'Color:'; Location = '14,166'; AutoSize = $true } | Out-Null
    $swatch = & $add Panel @{ Location = '130,160'; Size = '64,28'; BorderStyle = 'FixedSingle'; BackColor = (Get-BrandColor $b) }
    $btnColor = & $add Button @{ Text = 'Choose color...'; Location = '204,160'; Width = 120 }
    $btnReset = & $add Button @{ Text = 'Default'; Location = '330,160'; Width = 80 }
    & $add Label @{ Text = "The footer always shows: $($script:DeveloperCredit)"; Location = '14,204'; AutoSize = $true; ForeColor = 'Gray' } | Out-Null
    $btnSave = & $add Button @{ Text = 'Save'; Location = '334,244'; Size = '95,30' }
    $btnCancel = & $add Button @{ Text = 'Cancel'; Location = '435,244'; Size = '95,30'; DialogResult = 'Cancel' }
    $dlg.CancelButton = $btnCancel
    $loadPic = { if ($pic.Image) { $pic.Image.Dispose(); $pic.Image = $null }; if ($txtLogo.Text -and (Test-Path -LiteralPath $txtLogo.Text)) { try { $pic.Image = [Drawing.Image]::FromStream((New-Object IO.MemoryStream(, [IO.File]::ReadAllBytes($txtLogo.Text)))) } catch { } } }
    & $loadPic
    $btnLogo.Add_Click({ $d = New-Object Windows.Forms.OpenFileDialog -Property @{ Filter = 'Images (*.png;*.jpg;*.jpeg;*.bmp;*.gif;*.ico)|*.png;*.jpg;*.jpeg;*.bmp;*.gif;*.ico' }; if ($d.ShowDialog() -eq 'OK') { $txtLogo.Text = $d.FileName; & $loadPic } })
    $btnNoLogo.Add_Click({ $txtLogo.Text = ''; & $loadPic })
    $btnColor.Add_Click({ $cd = New-Object Windows.Forms.ColorDialog -Property @{ Color = $swatch.BackColor; FullOpen = $true }; if ($cd.ShowDialog() -eq 'OK') { $swatch.BackColor = $cd.Color } })
    $btnReset.Add_Click({ $swatch.BackColor = [Drawing.ColorTranslator]::FromHtml('#1F4E79') })
    $btnSave.Add_Click({
        $logoRel = ''
        if ($txtLogo.Text) {
            if (-not (Test-Path -LiteralPath $txtLogo.Text)) { [Windows.Forms.MessageBox]::Show('The logo file was not found.', $script:ToolName, 'OK', 'Warning') | Out-Null; return }
            # Copy the logo into the tool folder so it travels with the tool.
            $ext = [IO.Path]::GetExtension($txtLogo.Text).ToLowerInvariant()
            $logoRel = "branding-logo$ext"
            $dest = Join-Path $script:CptData $logoRel
            if ((Resolve-Path -LiteralPath $txtLogo.Text).ProviderPath -ne $dest) {
                Get-ChildItem -LiteralPath $script:CptData -Filter 'branding-logo.*' | Remove-Item -Force -ErrorAction SilentlyContinue
                Copy-Item -LiteralPath $txtLogo.Text -Destination $dest -Force
            }
        }
        $c = $swatch.BackColor
        Save-Branding ([pscustomobject]@{ Company = $txtCo.Text.Trim(); Logo = $logoRel; Color = ('#{0:X2}{1:X2}{2:X2}' -f $c.R, $c.G, $c.B) })
        $dlg.DialogResult = 'OK'; $dlg.Close()
    })
    Set-Branding $dlg 'Settings' -FooterOnly
    if ($dlg.ShowDialog($Owner) -eq 'OK') { Update-Branding; return $true }
    $false
}
