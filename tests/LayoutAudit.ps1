# LayoutAudit.ps1 - finds text that does not fit in a WinForms window: cut text, controls on top of each other,
# controls outside the window. Used by tests\Test-Layout.ps1 (dot-source it).
Add-Type -AssemblyName System.Windows.Forms, System.Drawing

function Get-LayoutIssues($Root, [string]$Where = '') {
    $issues = New-Object System.Collections.Generic.List[string]
    $walk = $null
    $walk = {
        param($parent, $path)
        $kids = @($parent.Controls | Where-Object { $_.Visible })
        foreach ($c in $kids) {
            $name = "$path/$($c.GetType().Name)[$(($c.Text -replace '\s+', ' ').Trim() | ForEach-Object { if ($_.Length -gt 40) { $_.Substring(0, 40) + '...' } else { $_ } })]"
            $txt = [string]$c.Text
            if ($txt -and ($c -is [Windows.Forms.Label] -or $c -is [Windows.Forms.ButtonBase])) {
                $flags = [Windows.Forms.TextFormatFlags]::WordBreak -bor [Windows.Forms.TextFormatFlags]::TextBoxControl
                if ($c -is [Windows.Forms.Label] -and -not $c.AutoSize -and -not $c.AutoEllipsis) {   # AutoEllipsis: one line on purpose, ends with ... and shows the rest on hover
                    $need = [Windows.Forms.TextRenderer]::MeasureText($txt, $c.Font, (New-Object Drawing.Size(($c.ClientSize.Width - $c.Padding.Horizontal), 100000)), $flags)
                    if ($need.Height -gt $c.ClientSize.Height + 2) { $issues.Add("CUT   $name needs height $($need.Height), has $($c.ClientSize.Height)") }
                } elseif ($c -is [Windows.Forms.ButtonBase] -and -not $c.AutoSize) {
                    # text plus the button's border (buttons) or the tick box (check and radio buttons)
                    $extra = if ($c -is [Windows.Forms.Button]) { 8 } else { 18 }
                    $one = [Windows.Forms.TextRenderer]::MeasureText($txt, $c.Font)
                    if ($one.Width + $extra -gt $c.Width) {
                        $wrapped = [Windows.Forms.TextRenderer]::MeasureText($txt, $c.Font, (New-Object Drawing.Size(($c.Width - $extra), 100000)), $flags)
                        if ($wrapped.Height + 4 -gt $c.Height -or $wrapped.Width + $extra -gt $c.Width + 1) { $issues.Add("CUT   $name needs width $($one.Width + $extra), has $($c.Width)") }
                    }
                }
            }
            if ($c -is [Windows.Forms.GroupBox] -and $txt) {
                $w = [Windows.Forms.TextRenderer]::MeasureText($txt, $c.Font).Width + 16
                if ($w -gt $c.Width) { $issues.Add("CUT   $name title needs width $w, has $($c.Width)") }
            }
            # outside the parent (only where the parent does not scroll)
            $scrolls = ($parent -is [Windows.Forms.ScrollableControl]) -and $parent.AutoScroll
            if (-not $scrolls -and $c.Dock -eq 'None' -and -not ($parent -is [Windows.Forms.FlowLayoutPanel] -and $parent.WrapContents)) {
                $cw = $parent.ClientSize.Width; $ch = $parent.ClientSize.Height
                if ($cw -gt 0 -and $c.Right -gt $cw + 2) { $issues.Add("OUT   $name right edge $($c.Right) > window $cw (anchor $($c.Anchor), parents $($parent.Width)/$($parent.Parent.Width)/$($parent.Parent.Parent.Width))") }
                if ($ch -gt 0 -and $c.Bottom -gt $ch + 2) { $issues.Add("OUT   $name bottom edge $($c.Bottom) > window $ch") }
            }
            if ($c.Controls.Count -and -not ($c -is [Windows.Forms.ListView] -or $c -is [Windows.Forms.DataGridView] -or $c -is [Windows.Forms.ComboBox] -or $c -is [Windows.Forms.NumericUpDown] -or $c -is [Windows.Forms.DateTimePicker])) {
                & $walk $c $name
            }
        }
        # siblings on top of each other
        $free = @($kids | Where-Object { $_.Dock -eq 'None' })
        for ($i = 0; $i -lt $free.Count; $i++) {
            for ($j = $i + 1; $j -lt $free.Count; $j++) {
                $a = $free[$i].Bounds; $b = $free[$j].Bounds
                $x = [Drawing.Rectangle]::Intersect($a, $b)
                # (a label's last 3 pixels are empty padding: a box right under a label is fine)
                $lbl = ($free[$i] -is [Windows.Forms.Label] -or $free[$j] -is [Windows.Forms.Label]) -and $x.Height -le 3
                if ($x.Width -gt 2 -and $x.Height -gt 2 -and -not $lbl) {
                    $n1 = "$($free[$i].GetType().Name)[$((([string]$free[$i].Text) -replace '\s+',' ').Trim())]"; $n2 = "$($free[$j].GetType().Name)[$((([string]$free[$j].Text) -replace '\s+',' ').Trim())]"
                    $issues.Add("OVER  $path : $n1 and $n2 overlap by $($x.Width)x$($x.Height)")
                }
            }
        }
    }
    & $walk $Root $Where
    , $issues.ToArray()
}

function Save-LayoutShot($Ctl, [string]$Path) {
    $bmp = New-Object Drawing.Bitmap([Math]::Max(1, $Ctl.Width), [Math]::Max(1, $Ctl.Height))
    $Ctl.DrawToBitmap($bmp, (New-Object Drawing.Rectangle(0, 0, $Ctl.Width, $Ctl.Height)))
    $bmp.Save($Path, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
}
