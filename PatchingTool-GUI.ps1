<#
.SYNOPSIS
    Customized Patching Tool, window version. Start it with Start-PatchingTool.cmd.
    Downloads the latest installers (Office LTSC 2024, browsers, tools; see PatchingCore.ps1)
    from official vendor sources, with progress bars and a log. The work runs in the background,
    so the window stays responsive. Settings are remembered in settings.json.
#>
# If anything stops the window from opening, say why (message box + startup-error.log) instead of closing silently.
trap {
    # After the window is open, an error must never open message box after message box: log it once and carry on.
    if ($script:WindowStarted) {
        try { Add-Content -Path (Join-Path $PSScriptRoot 'startup-error.log') -Value ("{0:yyyy-MM-dd HH:mm:ss} error while running: {1}" -f (Get-Date), $_.Exception.Message) } catch { }
        try { Add-LogLine ("{0:yyyy-MM-dd HH:mm:ss} [ERROR] {1}" -f (Get-Date), $_.Exception.Message) } catch { }
        continue
    }
    $info = "{0:yyyy-MM-dd HH:mm:ss} PatchingTool-GUI could not start: {1}`r`n  at {2}`r`n  PowerShell {3}, language mode {4}, {5}`r`n" -f (Get-Date), $_.Exception.Message,
        $_.InvocationInfo.PositionMessage, $PSVersionTable.PSVersion, $ExecutionContext.SessionState.LanguageMode, [Environment]::OSVersion.VersionString
    try { Add-Content -Path (Join-Path $PSScriptRoot 'startup-error.log') -Value $info } catch { }
    Write-Host $info -ForegroundColor Red
    try { [void][Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms'); [void][Windows.Forms.MessageBox]::Show($info, 'Customized Patching Tool could not start', 'OK', 'Error') } catch { }
    exit 1
}
. (Join-Path $PSScriptRoot 'StartupCheck.ps1')

$Root = $PSScriptRoot
$CorePath = Join-Path $Root 'PatchingCore.ps1'
. $CorePath   # for New-PatchSync
. (Join-Path $PSScriptRoot 'Branding.ps1')   # company name, logo, color, fixed footer
$Root = ConvertTo-PlainPath $Root   # \\server\share form when started from a network share
Enter-SingleInstance 'Main'
$SettingsFile = Get-SettingsFile $Root 'settings'   # settings.<COMPUTERNAME>.json, see PatchingCore.ps1

$ProductInfo = $script:ProductCatalog   # defined in PatchingCore.ps1

# ---------------------------------------------------------------- settings
# Every location defaults to the tool's own folder, so a copied tool works on any machine.
$settings = [pscustomobject]@{
    TargetFolder = Join-Path $Root 'Downloads'
    OfficeConfig = Join-Path $Root 'Configuration.xml'
    LogFolder    = ''
    Products     = @($ProductInfo.Keys)
    Catalog      = @()      # winget ids added under More applications
    WinOS        = @('Win11-24H2', 'Win11-25H2', 'Srv2022', 'Srv2019')    # Windows updates page defaults
    WinTypes     = @('LCU', 'NET', 'SSU', 'Defender')
    WinProducts  = @()
    KeepPrevious = $false   # keep the previous installer of each product (rollback)
}
if ($SettingsFile.Load) {
    try {
        $saved = Get-Content $SettingsFile.Load -Raw | ConvertFrom-Json
        foreach ($p in 'TargetFolder', 'OfficeConfig', 'LogFolder', 'Products', 'Catalog', 'WinOS', 'WinTypes', 'WinProducts', 'KeepPrevious') { if ($saved.$p) { $settings | Add-Member -NotePropertyName $p -NotePropertyValue $saved.$p -Force } }
    } catch { }
}
# Settings copied from another computer may point to a drive this machine does not have.
$script:PathNotes = @()
foreach ($p in @(@('TargetFolder', (Join-Path $Root 'Downloads')), @('OfficeConfig', (Join-Path $Root 'Configuration.xml')), @('LogFolder', ''))) {
    $r = Resolve-SavedPath $settings.($p[0]) $p[1]
    if ($r.Changed) { $script:PathNotes += "$($settings.($p[0])) does not exist on this computer, using $(if ($r.Path) { $r.Path } else { 'the default' }) instead." }
    $settings.($p[0]) = $r.Path
}
function Save-Settings {
    [pscustomobject]@{
        TargetFolder = $txtTarget.Text
        OfficeConfig = $txtConfig.Text
        LogFolder    = $txtLogDir.Text
        Products     = @(@($checks.Keys | Where-Object { $checks[$_].Checked }) + @(Get-TickedCatalog))
        Catalog      = @($script:Added | ForEach-Object { $_.WingetId })
        WinOS        = @($winOSChecks.Keys | Where-Object { $winOSChecks[$_].Checked })
        WinTypes     = @($winTypeChecks.Keys | Where-Object { $winTypeChecks[$_].Checked })
        WinProducts  = @($winProdChecks.Keys | Where-Object { $winProdChecks[$_].List.GetItemChecked($winProdChecks[$_].Index) })
        KeepPrevious = [bool]$chkKeepPrev.Checked
    } | ConvertTo-Json | Set-Content -Path $SettingsFile.Save -Encoding UTF8
}

# ---------------------------------------------------------------- layout
$font = New-Object Drawing.Font('Segoe UI', 9)
$form = New-Object Windows.Forms.Form -Property @{
    Text = 'Customized Patching Tool'; Size = New-Object Drawing.Size(820, 720); StartPosition = 'CenterScreen'; Font = $font
}

function Add-Control($type, $props) {
    $c = New-Object "Windows.Forms.$type" -Property $props
    $form.Controls.Add($c); $c
}
$anchorLR = [Windows.Forms.AnchorStyles]'Top, Left, Right'
$anchorR = [Windows.Forms.AnchorStyles]'Top, Right'

Add-Control Label @{ Text = 'Save installers to:'; Location = '12,16'; AutoSize = $true } | Out-Null
$txtTarget = Add-Control TextBox @{ Location = '150,12'; Width = 540; Text = $settings.TargetFolder; Anchor = $anchorLR }
$btnTarget = Add-Control Button @{ Text = 'Browse...'; Location = '700,11'; Width = 90; Anchor = $anchorR }

Add-Control Label @{ Text = 'Office configuration:'; Location = '12,46'; AutoSize = $true } | Out-Null
$txtConfig = Add-Control TextBox @{ Location = '150,42'; Width = 540; Text = $settings.OfficeConfig; Anchor = $anchorLR }
$btnConfig = Add-Control Button @{ Text = 'Browse...'; Location = '700,41'; Width = 90; Anchor = $anchorR }

Add-Control Label @{ Text = 'Log folder:'; Location = '12,76'; AutoSize = $true } | Out-Null
$txtLogDir = Add-Control TextBox @{ Location = '150,72'; Width = 540; Text = $settings.LogFolder; Anchor = $anchorLR }
$btnLogDir = Add-Control Button @{ Text = 'Browse...'; Location = '700,71'; Width = 90; Anchor = $anchorR }
$tip = New-Object Windows.Forms.ToolTip
$tip.SetToolTip($txtLogDir, 'Leave empty to use the Logs folder inside the installers folder.')

# Third-party applications page: the 13 standard apps, then "More applications" from your list.
$tabs = Add-Control TabControl @{ Location = '12,102'; Size = '778,200'; Anchor = $anchorLR }
# ---------------- Windows security updates page (Microsoft sources only, see WindowsUpdatesCore.ps1)
$pageWin = New-Object Windows.Forms.TabPage -Property @{ Text = '  Windows security updates  ' }
$tabs.TabPages.Add($pageWin)
$addWin = { param($t, $p, $parent = $pageWin) $c = New-Object "Windows.Forms.$t" -Property $p; $parent.Controls.Add($c); $c }
$grpOS = & $addWin GroupBox @{ Text = 'Windows versions'; Location = '6,4'; Size = '372,150' }
$winOSChecks = [ordered]@{}; $n = 0
foreach ($k in $script:WinUpdOS.Keys) {
    $x = if ($n -lt 4) { 10 } else { 210 }; $y = 22 + 30 * ($n % 4)
    $winOSChecks[$k] = & $addWin CheckBox @{ Text = $script:WinUpdOS[$k].Label; Location = "$x,$y"; AutoSize = $true; Checked = (@($settings.WinOS) -contains $k) } $grpOS; $n++
}
$grpTypes = & $addWin GroupBox @{ Text = 'Update types'; Location = '384,4'; Size = '380,150' }
$winTypeChecks = [ordered]@{}; $n = 0
foreach ($k in $script:WinUpdTypes.Keys) {
    $winTypeChecks[$k] = & $addWin CheckBox @{ Text = $script:WinUpdTypes[$k]; Location = "10,$(20 + 21 * $n)"; Size = '360,21'; Checked = (@($settings.WinTypes) -contains $k) } $grpTypes; $n++
}
$grpProd = & $addWin GroupBox @{ Text = 'Microsoft server and developer products'; Location = '6,158'; Size = '758,150' }
$winProdChecks = [ordered]@{}; $x = 8
foreach ($g in $script:WinUpdProducts.Keys) {
    & $addWin Label @{ Text = $g; Location = "$x,20"; AutoSize = $true; Font = New-Object Drawing.Font('Segoe UI', 9, [Drawing.FontStyle]::Bold) } $grpProd | Out-Null
    $cl = & $addWin CheckedListBox @{ Location = "$x,40"; Size = '144,104'; CheckOnClick = $true; BorderStyle = 'None'; BackColor = [Drawing.SystemColors]::Control; IntegralHeight = $false } $grpProd
    foreach ($k in $script:WinUpdProducts[$g].Keys) { [void]$cl.Items.Add($script:WinUpdProducts[$g][$k], (@($settings.WinProducts) -contains $k)); $winProdChecks[$k] = @{ List = $cl; Index = $cl.Items.Count - 1 } }
    $x += 150
}
& $addWin Label @{ Text = 'Month:'; Location = '8,318'; AutoSize = $true } | Out-Null
$cmbMonth = & $addWin ComboBox @{ Location = '56,314'; Width = 220; DropDownStyle = 'DropDownList' }
$latestMonth = Get-LatestPatchMonth
$script:MonthValues = @($latestMonth) + @(1..3 | ForEach-Object { $latestMonth.AddMonths(-$_) })
$cmbMonth.Items.Add("Latest (Patch Tuesday $((Get-PatchTuesday $latestMonth).ToString('yyyy-MM-dd')))") | Out-Null
foreach ($m in $script:MonthValues | Select-Object -Skip 1) { $cmbMonth.Items.Add($m.ToString('MMMM yyyy')) | Out-Null }
$cmbMonth.SelectedIndex = 0
& $addWin Label @{ Text = 'Microsoft sources only: Update Catalog, .NET release data, Microsoft download links. Files are checked by SHA512 or Microsoft signature.'; Location = '284,312'; Size = '480,30'; ForeColor = 'Gray' } | Out-Null
$lvWin = & $addWin ListView @{ Location = '6,344'; Size = '758,128'; View = 'Details'; FullRowSelect = $true; GridLines = $true; CheckBoxes = $true; Anchor = $anchorLR }
foreach ($c in @(@('KB / version', 92), @('Title', 300), @('Severity', 140), @('Product', 110), @('Size', 50), @('Status', 66))) { [void]$lvWin.Columns.Add($c[0], $c[1]) }
$lvWin.ShowItemToolTips = $true
$btnWinCheck = & $addWin Button @{ Text = 'Check for updates'; Location = '6,478'; Size = '140,30' }
$btnWinDownload = & $addWin Button @{ Text = 'Download ticked'; Location = '152,478'; Size = '130,30'; Enabled = $false }
$btnWinSccm = & $addWin Button @{ Text = 'Publish to SCCM...'; Location = '288,478'; Size = '140,30' }
$lblWinInfo = & $addWin Label @{ Text = ''; Location = '440,486'; AutoSize = $true; ForeColor = 'DarkOrange' }
$script:WinItems = @()
function Show-WinUpdItems($list) {
    $script:WinItems = @($list)
    $lvWin.BeginUpdate(); $lvWin.Items.Clear()
    foreach ($i in $script:WinItems) {
        $it = New-Object Windows.Forms.ListViewItem($(if ($i.KB) { $i.KB } else { '-' }))
        [void]$it.SubItems.Add($i.Title); [void]$it.SubItems.Add($(if ($i.SeverityText) { [string]$i.SeverityText } else { '-' })); [void]$it.SubItems.Add($i.Name)
        if ($i.Cves) { $it.ToolTipText = "$($i.SeverityText)`n$($i.Cves)" }
        [void]$it.SubItems.Add($(if ($i.Size -gt 0) { '{0:N0} MB' -f ($i.Size / 1MB) } else { '' }))
        $st = if ($i.Result) { $i.Result } elseif ($i.Downloaded) { 'Downloaded' } else { 'New' }
        [void]$it.SubItems.Add($st)
        $it.Checked = -not $i.Downloaded -and -not $i.Result
        $it.ForeColor = if ($st -like 'FAILED*') { [Drawing.Color]::Red } elseif ($i.Downloaded) { [Drawing.Color]::Teal } else { [Drawing.Color]::DarkOrange }
        if ($i.Exploited -and $st -notlike 'FAILED*') { $it.Font = New-Object Drawing.Font($lvWin.Font, [Drawing.FontStyle]::Bold); if (-not $i.Downloaded) { $it.ForeColor = [Drawing.Color]::Crimson } }
        $it.Tag = $i
        [void]$lvWin.Items.Add($it)
    }
    $lvWin.EndUpdate()
    $new = @($script:WinItems | Where-Object { -not $_.Downloaded })
    $mb = ($new | Measure-Object Size -Sum).Sum / 1MB
    $lblWinInfo.Text = if (-not $script:WinItems) { 'Nothing found - see the message and log' } elseif ($new) { "$($new.Count) not downloaded yet$(if ($mb -gt 0) { ', about {0:N1} GB' -f ($mb / 1024) })" } else { 'Everything is downloaded' }
    $btnWinDownload.Enabled = [bool]$script:WinItems
}
function Get-WinSelection {
    [pscustomobject]@{
        OS = @($winOSChecks.Keys | Where-Object { $winOSChecks[$_].Checked })
        Types = @($winTypeChecks.Keys | Where-Object { $winTypeChecks[$_].Checked })
        Products = @($winProdChecks.Keys | Where-Object { $winProdChecks[$_].List.GetItemChecked($winProdChecks[$_].Index) })
        Month = $script:MonthValues[[Math]::Max(0, $cmbMonth.SelectedIndex)]
    }
}
function Start-WinUpd([string]$Action) {
    $sel = Get-WinSelection
    $items = @()
    if ($Action -eq 'Check' -and -not ($sel.OS.Count -or $sel.Types -contains 'Defender' -or $sel.Types -contains 'MSRT' -or $sel.Products.Count)) {
        [Windows.Forms.MessageBox]::Show('Tick at least one Windows version or product.', $script:ToolName) | Out-Null; return
    }
    if ($Action -eq 'Download') {
        $items = @($lvWin.CheckedItems | ForEach-Object { $_.Tag })
        if (-not $items) { [Windows.Forms.MessageBox]::Show('Tick at least one update in the list.', $script:ToolName) | Out-Null; return }
    }
    $problems = @(Test-WritableFolder $txtTarget.Text 'Installers folder') | Where-Object { $_ }
    if ($problems) { [Windows.Forms.MessageBox]::Show(($problems -join "`n"), $script:ToolName, 'OK', 'Warning') | Out-Null; return }
    Save-Settings
    $script:runKind = 'WinUpd'
    $txtLog.Clear()
    Set-Running $true
    $barOverall.Maximum = [Math]::Max(1, $(if ($Action -eq 'Download') { $items.Count } else { 1 })); $barOverall.Value = 0
    $script:sync = New-PatchSync
    $rs = [runspacefactory]::CreateRunspace(); $rs.ApartmentState = 'STA'; $rs.Open()
    $script:ps = [powershell]::Create(); $script:ps.Runspace = $rs
    [void]$script:ps.AddScript({
        param($CorePath, $Sync, $Target, $LogFolder, $Action, $Sel, $Items, $Force)
        . $CorePath
        $script:Force = $Force
        Start-WindowsUpdateRun -Sync $Sync -TargetFolder $Target -LogFolder $LogFolder -Action $Action -OS $Sel.OS -Types $Sel.Types -Products $Sel.Products -Month $Sel.Month -Items $Items
    }).AddArgument($CorePath).AddArgument($script:sync).AddArgument($txtTarget.Text).AddArgument($txtLogDir.Text).AddArgument($Action).AddArgument($sel).AddArgument($items).AddArgument($chkForce.Checked)
    $script:handle = $script:ps.BeginInvoke()
    $script:lastBytes = 0L; $script:lastTick = [DateTime]::Now; $script:speed = 0
    $timer.Start()
}
$btnWinCheck.Add_Click({ Start-WinUpd 'Check' })
$btnWinDownload.Add_Click({ Start-WinUpd 'Download' })
# Software update group + deployment package + deployment, using the SCCM tab's server profile (SccmExtras-GUI.ps1).
$btnWinSccm.Add_Click({
    if (-not $script:SccmModule) { [Windows.Forms.MessageBox]::Show('The SCCM tab could not be loaded, so publishing is not available here. Open Start-SccmPublisher.cmd for the reason.', $script:ToolName, 'OK', 'Warning') | Out-Null; return }
    Save-Settings
    & $script:SccmModule { param($i, $m) Show-WinUpdPublishDialog $i $m } @($script:WinItems) (Get-WinSelection).Month
})

$page3rd = New-Object Windows.Forms.TabPage -Property @{ Text = '  Third-party applications  ' }
$tabs.TabPages.Add($page3rd)

# Standard products in two columns.
$rows = [Math]::Ceiling($ProductInfo.Count / 2)
$grp = New-Object Windows.Forms.GroupBox -Property @{ Text = 'Standard applications'; Location = '6,4'; Size = "752,$(30 + 24 * $rows + 30)"; Anchor = $anchorLR }
$page3rd.Controls.Add($grp)
$checks = [ordered]@{}
$i = 0
foreach ($k in $ProductInfo.Keys) {
    $x = if ($i -lt $rows) { 14 } else { 394 }
    $y = 22 + 24 * ($i % $rows)
    $x = if ($i -lt $rows) { 14 } else { 384 }
    $cb = New-Object Windows.Forms.CheckBox -Property @{ Text = $ProductInfo[$k]; Location = "$x,$y"; Size = '365,22'; Checked = ($settings.Products -contains $k) }
    $grp.Controls.Add($cb); $checks[$k] = $cb; $i++
}
$yb = 22 + 24 * $rows + 2
$btnAll = New-Object Windows.Forms.Button -Property @{ Text = 'Select all'; Location = "14,$yb"; Size = '90,24' }
$btnNone = New-Object Windows.Forms.Button -Property @{ Text = 'Select none'; Location = "110,$yb"; Size = '90,24' }
$grp.Controls.AddRange(@($btnAll, $btnNone))
$btnAll.Add_Click({ $checks.Values | ForEach-Object { $_.Checked = $true } })
$btnNone.Add_Click({ $checks.Values | ForEach-Object { $_.Checked = $false } })

# More applications: every Windows app from your list. Apps with an official download (MSI/EXE) can
# be added; the others are shown greyed with "no official download currently available".
$catalog = Get-AppCatalog
$catalogRows = @($catalog.Values | Sort-Object Name)
$noDownload = @()
$ndFile = Join-Path $Root 'WindowsAppsNoDownload.csv'
if (Test-Path -LiteralPath $ndFile) { $noDownload = @(Import-Csv -LiteralPath $ndFile -Encoding UTF8) }
$allRows = @(@($catalogRows | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Publisher = $_.Publisher; Format = $_.Format; WingetId = $_.WingetId; Aliases = $_.Aliases; Source = $_.Source; VendorSite = $_.VendorSite } }) +
             @($noDownload | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Publisher = $_.Publisher; Format = ''; WingetId = ''; Aliases = $_.MergedNames; Source = $(if ($_.Reason -eq 'Vendor page only') { 'Page' } else { '' }); VendorSite = $_.VendorSite } })) | Sort-Object Name
$grpMore = New-Object Windows.Forms.GroupBox -Property @{ Text = "Windows applications from your list ($($allRows.Count): $($catalogRows.Count) with an official download)"; Location = "6,$($grp.Bottom + 4)"; Size = '752,196'; Anchor = $anchorLR }
$page3rd.Controls.Add($grpMore)
$addMore = { param($t, $p) $c = New-Object "Windows.Forms.$t" -Property $p; $grpMore.Controls.Add($c); $c }
& $addMore Label @{ Text = 'Find:'; Location = '10,26'; AutoSize = $true } | Out-Null
$txtFind = & $addMore TextBox @{ Location = '48,22'; Width = 168 }
$cmbFmt = & $addMore ComboBox @{ Location = '222,22'; Width = 134; DropDownStyle = 'DropDownList' }
$cmbFmt.Items.AddRange(@('All Windows apps', 'Downloadable only', 'Vendor page only', 'MSI only', 'EXE only')); $cmbFmt.SelectedIndex = 0
$lbFound = & $addMore ListBox @{ Location = '10,50'; Size = '346,138'; HorizontalScrollbar = $true; DrawMode = 'OwnerDrawFixed'; ItemHeight = 16 }
$btnAddApp = & $addMore Button @{ Text = 'Add >'; Location = '362,76'; Size = '78,28' }
$btnRemoveApp = & $addMore Button @{ Text = '< Remove'; Location = '362,112'; Size = '78,28' }
& $addMore Label @{ Text = 'Added (tick = include in the run):'; Location = '446,26'; AutoSize = $true } | Out-Null
$clAdded = & $addMore CheckedListBox @{ Location = '446,50'; Size = '296,138'; CheckOnClick = $true; HorizontalScrollbar = $true }
$tip.SetToolTip($txtFind, 'Type part of an application name, then double-click it or click Add')
# Greyed text for apps without an official download.
$lbFound.Add_DrawItem({
    param($s, $e)
    if ($e.Index -lt 0) { return }
    $it = $lbFound.Items[$e.Index]
    $e.DrawBackground()
    $color = if (-not $it.WingetId -and $it.Source -eq 'Page') { [Drawing.Color]::DarkGoldenrod } elseif (-not $it.WingetId) { [Drawing.Color]::Gray } elseif (($e.State -band [Windows.Forms.DrawItemState]::Selected) -ne 0) { [Drawing.SystemColors]::HighlightText } else { [Drawing.SystemColors]::WindowText }
    [Windows.Forms.TextRenderer]::DrawText($e.Graphics, $it.ToString(), $lbFound.Font, $e.Bounds, $color, [Windows.Forms.TextFormatFlags]::Left)
    $e.DrawFocusRectangle()
})

$script:Added = New-Object System.Collections.ArrayList
function Get-TickedCatalog { @($clAdded.CheckedItems | ForEach-Object { 'cat:' + $_.WingetId }) }
function Update-Found {
    $q = $txtFind.Text.Trim(); $fmt = $cmbFmt.Text
    $have = @($script:Added | ForEach-Object { $_.WingetId })
    $hits = $allRows | Where-Object {
        ($fmt -eq 'All Windows apps' -or ($fmt -eq 'Downloadable only' -and $_.WingetId) -or ($fmt -eq 'Vendor page only' -and $_.Source -eq 'Page') -or ($fmt -eq 'MSI only' -and $_.Format -eq 'MSI') -or ($fmt -eq 'EXE only' -and $_.Format -eq 'EXE')) -and
        (-not $_.WingetId -or $have -notcontains $_.WingetId) -and (-not $q -or $_.Name -like "*$q*" -or $_.Aliases -like "*$q*" -or $_.Publisher -like "*$q*")
    } | Sort-Object @{ e = { if (-not $q) { 0 } elseif ($_.Name -like "$q*") { 0 } elseif ($_.Name -like "*$q*") { 1 } elseif ($_.Aliases -like "*$q*") { 2 } else { 3 } } }, Name | Select-Object -First 400
    $lbFound.BeginUpdate(); $lbFound.Items.Clear()
    foreach ($h in $hits) { [void]$lbFound.Items.Add((New-CatalogItem $h)) }
    $lbFound.EndUpdate()
}
function New-CatalogItem($row) {
    $o = [pscustomobject]@{ WingetId = $row.WingetId; Name = $row.Name; Format = $row.Format; Publisher = $row.Publisher; Source = $row.Source; VendorSite = $row.VendorSite }
    $o | Add-Member ScriptMethod ToString {
        if ($this.WingetId) { "$($this.Name)  ($($this.Format)$(if ($this.Source -eq 'Link') { ', vendor link' }))  - $($this.Publisher)" }
        elseif ($this.Source -eq 'Page') { "$($this.Name)  - vendor page only (download it from the vendor's site)" }
        else { "$($this.Name)  - no official download currently available" }
    } -Force
    $o
}
function Add-CatalogApp($item, [bool]$tick = $true) {
    if (-not $item) { return }
    if (-not $item.WingetId -and $item.Source -eq 'Page' -and $item.VendorSite) {
        $a = [Windows.Forms.MessageBox]::Show("$($item.Name)`n`nThe vendor offers this application on its own website, but there is no fixed download link the tool can fetch automatically.`n`nOpen the vendor's page now?`n$($item.VendorSite)", $script:ToolName, 'YesNo', 'Information')
        if ($a -eq 'Yes') { Start-Process $item.VendorSite }
        return
    }
    if (-not $item.WingetId) {
        [Windows.Forms.MessageBox]::Show("$($item.Name)`n`nThis application has no official download link available at the moment, so the tool cannot download it.", 'Customized Patching Tool', 'OK', 'Information') | Out-Null
        return
    }
    if ($script:Added | Where-Object WingetId -eq $item.WingetId) { return }
    [void]$script:Added.Add($item); [void]$clAdded.Items.Add($item, $tick)
}$btnAddApp.Add_Click({ foreach ($it in @($lbFound.SelectedItems)) { Add-CatalogApp $it }; Update-Found })
$lbFound.SelectionMode = 'MultiExtended'
$lbFound.Add_DoubleClick({ Add-CatalogApp $lbFound.SelectedItem; Update-Found })
# List of web sites the security team must allow for the added apps (plus the winget catalog index).
$btnSites = & $addMore Button @{ Text = 'Sites to allow'; Location = '362,148'; Size = '78,40' }
$tip.SetToolTip($btnSites, 'Write the list of download sites the added applications need, for your security team')
$btnSites.Add_Click({
    $hosts = @('cdn.winget.microsoft.com') + @($script:Added | ForEach-Object { $e = $catalog[$_.WingetId]; if ($e.DownloadHost) { $e.DownloadHost } }) | Sort-Object -Unique
    $lines = @('Customized Patching Tool - sites to allow for "More applications" (HTTPS, port 443)', '',
               'cdn.winget.microsoft.com   (Microsoft winget catalog: latest versions and checksums)', '') +
             @($script:Added | ForEach-Object { $e = $catalog[$_.WingetId]; '{0,-45} {1}' -f $e.Name, $e.DownloadHost })
    $file = Join-Path ([IO.Path]::GetTempPath()) 'SimplePatchingTool_SitesToAllow.txt'
    $lines | Set-Content -Path $file -Encoding UTF8
    Start-Process notepad.exe $file
})
$btnRemoveApp.Add_Click({
    $sel = @($clAdded.SelectedItems)
    foreach ($it in $sel) { $script:Added.Remove($it); $clAdded.Items.Remove($it) }
    Update-Found
})
$txtFind.Add_TextChanged({ Update-Found })
$cmbFmt.Add_SelectedIndexChanged({ Update-Found })
# Restore what was added before (ticks come from the saved product list).
foreach ($id in @($settings.Catalog)) {
    if ($catalog[$id]) { Add-CatalogApp (New-CatalogItem $catalog[$id]) ($settings.Products -contains "cat:$id") }
}
Update-Found
$btnAll.Add_Click({ for ($n = 0; $n -lt $clAdded.Items.Count; $n++) { $clAdded.SetItemChecked($n, $true) } })
$btnNone.Add_Click({ for ($n = 0; $n -lt $clAdded.Items.Count; $n++) { $clAdded.SetItemChecked($n, $false) } })

$tabs.Height = [Math]::Max($grpMore.Bottom + 34, 542)
$top = $tabs.Bottom + 6
$chkForce = Add-Control CheckBox @{ Text = 'Download again even if the latest version is already there'; Location = "12,$top"; AutoSize = $true }
$chkKeepPrev = Add-Control CheckBox @{ Text = 'Keep the previous version of each installer (quick rollback)'; Location = "410,$top"; AutoSize = $true; Checked = [bool]$settings.KeepPrevious }
$tip.SetToolTip($chkKeepPrev, 'When a new version is downloaded, the one before it stays in the product folder instead of being deleted. Office always keeps only the newest build (about 4 GB each).')
$top += 30
$btnStart = Add-Control Button @{ Text = 'Start download'; Location = "12,$top"; Size = '120,32' }
$btnCheck = Add-Control Button @{ Text = 'Check for updates'; Location = "136,$top"; Size = '128,32' }
$btnCancel = Add-Control Button @{ Text = 'Cancel'; Location = "268,$top"; Size = '64,32'; Enabled = $false }
$btnSchedule = Add-Control Button @{ Text = 'Schedule...'; Location = "336,$top"; Size = '84,32' }
$btnSettings = Add-Control Button @{ Text = 'Settings...'; Location = "424,$top"; Size = '76,32' }
$btnSccm = Add-Control Button @{ Text = 'Publish to SCCM...'; Location = "504,$top"; Size = '124,32'; Anchor = $anchorR }
$btnOpen = Add-Control Button @{ Text = 'Open folder'; Location = "632,$top"; Size = '84,32'; Anchor = $anchorR }
$btnLog = Add-Control Button @{ Text = 'Open log'; Location = "720,$top"; Size = '70,32'; Anchor = $anchorR; Enabled = $false }
# "Start download" and "Check for updates" here belong to the third-party page; the Windows page has its own.
$tabs.Add_SelectedIndexChanged({ $third = $tabs.SelectedTab -eq $page3rd; $btnStart.Visible = $third; $btnCheck.Visible = $third })
$btnStart.Visible = $false; $btnCheck.Visible = $false
$top += 44
$lblOverall = Add-Control Label @{ Text = 'Overall'; Location = "12,$top"; AutoSize = $true }
$barOverall = Add-Control ProgressBar @{ Location = "12,$($top + 20)"; Size = '778,20'; Anchor = $anchorLR }
$top += 48
$lblCurrent = Add-Control Label @{ Text = 'Ready'; Location = "12,$top"; Size = '778,18'; Anchor = $anchorLR }
$barCurrent = Add-Control ProgressBar @{ Location = "12,$($top + 20)"; Size = '778,20'; Anchor = $anchorLR }
$top += 50

# Results table: what is downloaded vs the latest version.
$lstResults = Add-Control ListView @{
    Location = "12,$top"; Size = '778,120'; View = 'Details'; FullRowSelect = $true; GridLines = $true; Anchor = $anchorLR
}
foreach ($col in @(@('Product', 110), @('Downloaded', 150), @('Latest', 150), @('Status', 345))) { [void]$lstResults.Columns.Add($col[0], $col[1]) }
$lstResults.ShowItemToolTips = $true
# Double-click a failed row to see why it failed and what to do.
$lstResults.Add_DoubleClick({
    $r = $lstResults.SelectedItems[0].Tag
    if ($r) { Show-FailureDetails $r }
})
function Show-FailureDetails($r) {
    [Windows.Forms.MessageBox]::Show("Why it failed:`n$($r.Reason)`n`nWhat to do:`n$($r.Fix)`n`nTechnical details:`n$($r.Detail)",
        "$($r.Product) failed", 'OK', 'Warning') | Out-Null
}
$top += 128

$form.ClientSize = New-Object Drawing.Size(804, ($top + 132))
$form.MinimumSize = New-Object Drawing.Size($form.Width, 500)
# (On small screens Set-Branding makes the window fit the screen and the content scroll.)
$txtLog = Add-Control RichTextBox @{
    Location = "12,$top"; Size = '778,120'; ReadOnly = $true; BackColor = 'White'
    Font = New-Object Drawing.Font('Consolas', 9); Anchor = [Windows.Forms.AnchorStyles]'Top, Bottom, Left, Right'
}

# ---------------------------------------------------------------- helpers
function Add-LogLine([string]$line) {
    $color = switch -Regex ($line) {
        '\[OK\]' { 'Green' } '\[SKIP\]' { 'Teal' } '\[WARN\]' { 'DarkOrange' } '\[ERROR\]' { 'Red' } default { 'Black' }
    }
    $txtLog.SelectionStart = $txtLog.TextLength
    $txtLog.SelectionColor = [Drawing.Color]::$color
    $txtLog.AppendText($line + [Environment]::NewLine)
    $txtLog.ScrollToCaret()
}
function Format-Size([double]$bytes) {
    if ($bytes -ge 1GB) { '{0:N2} GB' -f ($bytes / 1GB) } else { '{0:N1} MB' -f ($bytes / 1MB) }
}
function Show-Results($summary) {
    $lstResults.BeginUpdate(); $lstResults.Items.Clear()
    foreach ($r in $summary) {
        $item = New-Object Windows.Forms.ListViewItem((Get-CatalogDisplayName $r.Product))
        [void]$item.SubItems.Add([string]$r.Current)
        [void]$item.SubItems.Add([string]$r.Version)
        $status = if ($r.Result -eq 'FAILED') { "FAILED: $($r.Reason)" } else { $r.Result }
        [void]$item.SubItems.Add($status)
        if ($r.Result -eq 'FAILED') {
            $item.ToolTipText = "Why: $($r.Reason)`nWhat to do: $($r.Fix)`n(double-click for details)"
            $item.Tag = $r
        }
        $item.ForeColor = switch ($r.Result) {
            'Up to date' { [Drawing.Color]::Teal } 'Downloaded' { [Drawing.Color]::Green }
            'Update available' { [Drawing.Color]::DarkOrange } 'Not downloaded' { [Drawing.Color]::DarkOrange }
            'FAILED' { [Drawing.Color]::Red } default { [Drawing.Color]::Black }
        }
        [void]$lstResults.Items.Add($item)
    }
    $lstResults.EndUpdate()
}
function Set-Running([bool]$running) {
    $btnStart.Enabled = -not $running; $btnCheck.Enabled = -not $running; $btnCancel.Enabled = $running
    $txtTarget.Enabled = -not $running; $txtConfig.Enabled = -not $running
    $btnTarget.Enabled = -not $running; $btnConfig.Enabled = -not $running
    $txtLogDir.Enabled = -not $running; $btnLogDir.Enabled = -not $running
    $grp.Enabled = -not $running; $grpMore.Enabled = -not $running; $chkForce.Enabled = -not $running; $chkKeepPrev.Enabled = -not $running
    foreach ($c in @($grpOS, $grpTypes, $grpProd, $cmbMonth, $btnWinCheck, $btnWinSccm, $lvWin)) { $c.Enabled = -not $running }
    $btnWinDownload.Enabled = (-not $running) -and [bool]$script:WinItems
    if ($running) { $btnLog.Enabled = $true }
}

# ---------------------------------------------------------------- events
$btnTarget.Add_Click({
    $d = New-Object Windows.Forms.FolderBrowserDialog -Property @{ Description = 'Folder for the downloaded installers'; SelectedPath = $txtTarget.Text }
    if ($d.ShowDialog() -eq 'OK') { $txtTarget.Text = $d.SelectedPath }
})
$btnConfig.Add_Click({
    $d = New-Object Windows.Forms.OpenFileDialog -Property @{ Filter = 'XML files (*.xml)|*.xml'; FileName = $txtConfig.Text }
    if ($d.ShowDialog() -eq 'OK') { $txtConfig.Text = $d.FileName }
})
$btnLogDir.Add_Click({
    $d = New-Object Windows.Forms.FolderBrowserDialog -Property @{ Description = 'Folder for the log files'; SelectedPath = $txtLogDir.Text }
    if ($d.ShowDialog() -eq 'OK') { $txtLogDir.Text = $d.SelectedPath }
})
$btnOpen.Add_Click({
    if (-not (Test-Path $txtTarget.Text)) { New-Item -ItemType Directory -Force -Path $txtTarget.Text | Out-Null }
    Start-Process explorer.exe $txtTarget.Text
})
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
    $dlg = New-Object Windows.Forms.Form -Property @{ Text = 'Reports and alerts'; Size = New-Object Drawing.Size(640, 600)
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
    $lblAcct = & $add Label @{ Location = '378,166'; Size = '210,18'; ForeColor = 'Gray' } $g1
    $showAcct = { $c = Get-NotifyCredential; $lblAcct.Text = if ($c) { "$($c.UserName) (saved encrypted)" } else { 'none saved (uses this Windows account)' } }
    & $showAcct
    $btnAcct.Add_Click({ $c = $host.UI.PromptForCredential('SMTP account', 'Account for the SMTP server. Saved encrypted for you on this PC only.', '', ''); if ($c) { Save-NotifyCredential $c; & $showAcct; $chkAuth.Checked = $true } })

    $g2 = & $add GroupBox @{ Text = 'Microsoft Teams'; Location = '12,256'; Size = '600,110' }
    $chkTeams = & $add CheckBox @{ Text = 'Post to a Teams channel'; Location = '12,22'; AutoSize = $true; Checked = [bool]$n.TeamsEnabled } $g2
    & $add Label @{ Text = 'Webhook URL:'; Location = '12,54'; AutoSize = $true } $g2 | Out-Null
    $txtHook = & $add TextBox @{ Location = '110,50'; Width = 470; Text = [string]$n.TeamsWebhook } $g2
    & $add Label @{ Text = 'In Teams: channel > Workflows > "Post to a channel when a webhook request is received", then paste its URL here.'; Location = '12,78'; Size = '580,28'; ForeColor = 'Gray' } $g2 | Out-Null

    $chkOnly = & $add CheckBox @{ Text = 'Only when something was new or failed (no message for "nothing new")'; Location = '12,376'; AutoSize = $true; Checked = [bool]$n.OnlyWhenSomething }
    $chkManual = & $add CheckBox @{ Text = 'Also after runs started in this window (not only scheduled runs)'; Location = '12,400'; AutoSize = $true; Checked = [bool]$n.AfterManualRuns }
    $chkCsv = & $add CheckBox @{ Text = 'Attach the CSV report to the email'; Location = '12,424'; AutoSize = $true; Checked = [bool]$n.AttachCsv }
    $lblTest = & $add Label @{ Location = '12,456'; Size = '600,36' }
    $btnTest = & $add Button @{ Text = 'Send test'; Location = '12,500'; Size = '100,30' }
    $btnOk = & $add Button @{ Text = 'Save'; Location = '420,500'; Size = '90,30' }
    $btnX = & $add Button @{ Text = 'Close'; Location = '522,500'; Size = '90,30'; DialogResult = 'Cancel' }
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

    $chkPub = & $add CheckBox @{ Text = 'After downloading, publish the new versions to SCCM (SCCM screen''s saved settings and Publish ticks)'; Location = '12,228'; Size = '560,22' }
    & $add Label @{ Text = 'Downloads: the products ticked in the main window, saved to its installers folder. Only new versions are downloaded.'; Location = '12,252'; Size = '560,34'; ForeColor = 'Gray' } | Out-Null
    # Windows security updates too: the items ticked on the Windows page, newest Patch Tuesday month.
    foreach ($c in @($dlg.Controls)) { if ($c.Top -ge 252) { $c.Top += 26 } }
    $dlg.Height += 26
    $chkWinUpd = & $add CheckBox @{ Text = 'Also download Windows security updates (items ticked on the Windows page, newest Patch Tuesday)'; Location = '12,252'; Size = '570,22' }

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
$btnSchedule.Add_Click({ Show-ScheduleDialog })

$btnSccm.Add_Click({
    Save-Settings   # the SCCM window uses the same installers folder (shared setting)
    if ($script:SccmModule) { $mainTabs.SelectedTab = $pageSccm; return }   # one console: just open tab 2
    Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$(Join-Path $Root 'SccmPublisher-GUI.ps1')`""
})
$btnLog.Add_Click({ if ($script:sync.LogFile -and (Test-Path $script:sync.LogFile)) { Start-Process notepad.exe $script:sync.LogFile } })
$btnCancel.Add_Click({
    $script:sync.Cancel = $true
    $btnCancel.Enabled = $false
    $lblCurrent.Text = 'Cancelling...'
})

$script:sync = $null; $script:ps = $null; $script:handle = $null
$script:lastBytes = 0L; $script:lastTick = [DateTime]::Now; $script:speed = 0

function Start-Run([bool]$CheckOnly) {
    $products = @(@($checks.Keys | Where-Object { $checks[$_].Checked }) + @(Get-TickedCatalog))
    if (-not $products) { [Windows.Forms.MessageBox]::Show('Select at least one product.', 'Customized Patching Tool') | Out-Null; return }
    if ($products -contains 'Office' -and -not (Test-Path $txtConfig.Text)) {
        [Windows.Forms.MessageBox]::Show("Office configuration file not found:`n$($txtConfig.Text)`n`nClick Browse next to 'Office configuration' and pick your Configuration.xml.", 'Customized Patching Tool') | Out-Null; return
    }
    # Check the folders before starting, so a wrong path is explained up front.
    $problems = @(Test-WritableFolder $txtTarget.Text 'Installers folder')
    if ($txtLogDir.Text) { $problems += Test-WritableFolder $txtLogDir.Text 'Log folder' }
    $problems = @($problems | Where-Object { $_ })
    if ($problems) {
        [Windows.Forms.MessageBox]::Show("Please fix this first:`n`n$($problems -join "`n`n")`n`nUse the Browse buttons to pick a folder on this computer.", 'Customized Patching Tool', 'OK', 'Warning') | Out-Null; return
    }
    # Installers downloaded earlier into another folder (for example before the folder was changed):
    # offer to move them here, so nothing is downloaded twice.
    $target = (ConvertTo-PlainPath $txtTarget.Text).TrimEnd('\')
    $found = Find-ExistingDownloads $target @($Root, (Join-Path $Root 'Downloads'), (Split-Path $target -Parent), (Join-Path $target 'Downloads'))
    if ($found) {
        $list = ($found.Products | ForEach-Object { "  $_" }) -join "`n"
        $a = [Windows.Forms.MessageBox]::Show("Installers downloaded earlier were found in another folder:`n$($found.Folder)`n`n$list`n`nMove them to the installers folder`n$target`nso they are not downloaded again?",
            'Customized Patching Tool', 'YesNoCancel', 'Question')
        if ($a -eq 'Cancel') { return }
        if ($a -eq 'Yes') {
            try { Move-ExistingDownloads $found $target; Add-LogLine ('{0:yyyy-MM-dd HH:mm:ss} [OK] Moved {1} from {2} to {3}' -f (Get-Date), ($found.Products -join ', '), $found.Folder, $target) }
            catch { [Windows.Forms.MessageBox]::Show("Could not move them: $($_.Exception.Message)", 'Customized Patching Tool', 'OK', 'Warning') | Out-Null; return }
        }
    }
    Save-Settings
    $script:checkOnlyRun = $CheckOnly
    $script:runKind = 'Products'
    $txtLog.Clear(); $lstResults.Items.Clear()
    Set-Running $true
    $btnLog.Enabled = $true
    $barOverall.Maximum = $products.Count; $barOverall.Value = 0
    $script:sync = New-PatchSync

    # Run the download engine in a background runspace so the window keeps responding.
    $rs = [runspacefactory]::CreateRunspace()
    $rs.ApartmentState = 'STA'; $rs.Open()
    $script:ps = [powershell]::Create()
    $script:ps.Runspace = $rs
    [void]$script:ps.AddScript({
        param($CorePath, $Sync, $Target, $Products, $Config, $Force, $CheckOnly, $LogFolder, $KeepPrevious)
        . $CorePath
        try {
            Start-PatchRun -Sync $Sync -TargetFolder $Target -Products $Products -OfficeConfig $Config -Force:$Force -CheckOnly:$CheckOnly -LogFolder $LogFolder -KeepPrevious:$KeepPrevious | Out-Null
        } catch {
            $Sync.LogQueue.Enqueue("{0:yyyy-MM-dd HH:mm:ss} [ERROR] {1}" -f (Get-Date), $_.Exception.Message)
            $Sync.Status = 'Finished with errors'; $Sync.Done = $true
        }
    }).AddArgument($CorePath).AddArgument($script:sync).AddArgument($txtTarget.Text).AddArgument($products).AddArgument($txtConfig.Text).AddArgument($chkForce.Checked).AddArgument($CheckOnly).AddArgument($txtLogDir.Text).AddArgument($chkKeepPrev.Checked)
    $script:handle = $script:ps.BeginInvoke()
    $script:lastBytes = 0L; $script:lastTick = [DateTime]::Now; $script:speed = 0
    $timer.Start()
}
$btnStart.Add_Click({ Start-Run $false })
$btnCheck.Add_Click({ Start-Run $true })

# Every 300 ms: show new log lines and refresh the progress bars.
$timer = New-Object Windows.Forms.Timer -Property @{ Interval = 300 }
$script:TickBody = {
    $s = $script:sync
    if (-not $s) { return }
    $line = $null
    while ($s.LogQueue.TryDequeue([ref]$line)) { Add-LogLine $line }

    $barOverall.Value = [Math]::Min($s.Step, $barOverall.Maximum)
    $lblOverall.Text = if ($script:runKind -eq 'WinUpd') { "Overall: $($s.Step) of $($s.Steps) $(if ($s.Steps -eq 1 -and $barOverall.Maximum -eq 1) { 'lookups' } else { 'updates' }) done" } else { "Overall: $($s.Step) of $($s.Steps) products done" }

    $now = [DateTime]::Now
    $elapsed = ($now - $script:lastTick).TotalSeconds
    if ($elapsed -ge 1) {
        $delta = $s.Bytes - $script:lastBytes
        $script:speed = if ($delta -gt 0) { $delta / $elapsed } else { 0 }
        $script:lastBytes = $s.Bytes; $script:lastTick = $now
    }
    $speedText = if ($script:speed -gt 0) { " at $(Format-Size $script:speed)/s" } else { '' }

    if ($s.Done) {
        $timer.Stop()
        $barCurrent.Style = 'Blocks'; $barCurrent.Value = 0
        $barOverall.Value = $barOverall.Maximum
        $lblCurrent.Text = $s.Status
        Set-Running $false
        try { $script:ps.EndInvoke($script:handle) | Out-Null } catch { }
        $script:ps.Runspace.Close(); $script:ps.Dispose()
        if ($script:runKind -eq 'WinUpd') {
            Show-WinUpdItems $s.WinUpdResult
            $failed = @($s.WinUpdResult | Where-Object { $_.Result -like 'FAILED*' })
            $icon = if ($s.Status -eq 'Finished') { 'Information' } else { 'Warning' }
            $errs = @($s.WinUpdErrors)
            $msg = if ($errs) {
                $head = if (-not $s.WinUpdResult) { 'No updates could be listed. These lookups failed:' } else { "$(@($s.WinUpdResult).Count) update(s) listed, but these lookups failed:" }
                "$head`n`n" + (($errs | Select-Object -First 12) -join "`n") + "`n`nIf this machine reaches the internet through a proxy or firewall, ask for the Microsoft sites in the allowlist (Windows security updates section) to be opened. Then click 'Check for updates' again."
            } elseif (-not $s.WinUpdResult -and $s.Status -like 'Failed*') { $s.Status }
            elseif (-not $s.WinUpdResult) { 'Microsoft has no update for the ticked items in that month. Pick another month or tick other items.' }
            elseif ($failed) { "$($failed.Count) update(s) failed:`n`n" + (($failed | ForEach-Object { "$($_.Name) $($_.KB): $($_.Result -replace '^FAILED: ', '')" }) -join "`n") } else { "$($s.Status). $($lblWinInfo.Text)." }
            [Windows.Forms.MessageBox]::Show("$msg`n`nLog: $($s.LogFile)$(if ($s.ReportPath) { "`nReport: $($s.ReportPath)" })", 'Windows security updates', 'OK', $icon) | Out-Null
            if ($s.ReportPath) { Send-ManualRunAlert 'Windows security update downloads' @($s.WinUpdResult | ForEach-Object { New-ReportRow 'Windows updates' "$($_.Name) $($_.KB)" '' ([string]$_.Version) $(if ($_.Result -like 'FAILED*') { 'FAILED' } else { [string]$_.Result }) ([string]$_.SeverityText) }) $s.ReportPath }
            return
        }
        Show-Results $s.Summary
        $icon = if ($s.Status -eq 'Finished') { 'Information' } else { 'Warning' }
        $failed = @($s.Summary | Where-Object Result -eq 'FAILED')
        if ($failed) {
            $text = ($failed | ForEach-Object { "$($_.Product): $($_.Reason)`n   What to do: $($_.Fix)" }) -join "`n`n"
            [Windows.Forms.MessageBox]::Show("$($failed.Count) product(s) failed:`n`n$text`n`nDouble-click a red row in the table for the technical details.",
                'Some products failed', 'OK', 'Warning') | Out-Null
        }
        if ($script:checkOnlyRun) {
            # Tick only the products that have something new, ready for "Start download".
            $new = @($s.Summary | Where-Object { $_.Result -in 'Update available', 'Not downloaded' } | ForEach-Object Product)
            $checks.Keys | ForEach-Object { $checks[$_].Checked = $new -contains $_ }
            for ($n = 0; $n -lt $clAdded.Items.Count; $n++) { $clAdded.SetItemChecked($n, ($new -contains ('cat:' + $clAdded.Items[$n].WingetId))) }
            $msg = if ($new) { "$($new.Count) product(s) have a newer version:`n$((@($new | ForEach-Object { Get-CatalogDisplayName $_ })) -join ', ')`n`nThey are now ticked. Click 'Start download' to get them." }
                   else { 'Everything is up to date.' }
            [Windows.Forms.MessageBox]::Show($msg, 'Check for updates', 'OK', $icon) | Out-Null
        } else {
            [Windows.Forms.MessageBox]::Show("$($s.Status). See the table and log for details.`n`nLog: $($s.LogFile)$(if ($s.ReportPath) { "`nReport: $($s.ReportPath)" })", 'Customized Patching Tool', 'OK', $icon) | Out-Null
            if ($s.ReportPath) { Send-ManualRunAlert 'Third-party application downloads' (ConvertTo-ReportRows 'Download' $s.Summary) $s.ReportPath }
        }
        return
    }

    if ($s.Total -gt 0) {
        $barCurrent.Style = 'Blocks'
        $barCurrent.Value = [int][Math]::Min(1000, 1000 * $s.Bytes / $s.Total)
        $lblCurrent.Text = '{0}  ({1} of {2}{3})' -f $s.Status, (Format-Size $s.Bytes), (Format-Size $s.Total), $speedText
    } else {
        $barCurrent.Style = 'Marquee'
        $lblCurrent.Text = if ($s.Bytes -gt 0) { '{0}  ({1} so far{2})' -f $s.Status, (Format-Size $s.Bytes), $speedText } else { $s.Status }
    }
}
# Any error while refreshing the window stops the timer once (no repeated pop-ups) and is shown in the log.
$timer.Add_Tick({
    try { & $script:TickBody }
    catch {
        $timer.Stop()
        try { Add-LogLine ('{0:yyyy-MM-dd HH:mm:ss} [ERROR] Window update failed: {1}' -f (Get-Date), $_.Exception.Message); Set-Running $false } catch { }
    }
})
$barCurrent.Maximum = 1000
$barCurrent.MarqueeAnimationSpeed = 30

$form.Add_FormClosing({
    param($sender, $e)
    if ($script:sync -and -not $script:sync.Done) {
        $answer = [Windows.Forms.MessageBox]::Show('A download is still running. Stop it and close?', 'Customized Patching Tool', 'YesNo', 'Question')
        if ($answer -ne 'Yes') { $e.Cancel = $true; return }
        $script:sync.Cancel = $true
        Start-Sleep -Milliseconds 500
    }
    try { Save-Settings } catch { }
})

foreach ($n in $script:PathNotes) { Add-LogLine ('{0:yyyy-MM-dd HH:mm:ss} [WARN] {1}' -f (Get-Date), $n) }

# ---------------------------------------------------------------- one console, two main tabs
# Tab 1 = everything above (downloads), tab 2 = the SCCM screen (SccmPublisher-GUI.ps1 built inside the tab).
# The SCCM screen runs in its own module so its names never mix with this window's.
$mainTabs = New-Object Windows.Forms.TabControl -Property @{ Location = '0,0'; Padding = New-Object Drawing.Point(22, 6) }
$pageDl = New-Object Windows.Forms.TabPage -Property @{ Text = '1. Download (patching tool)'; UseVisualStyleBackColor = $true }
$pageSccm = New-Object Windows.Forms.TabPage -Property @{ Text = '2. Publish to SCCM'; UseVisualStyleBackColor = $true }
$mainTabs.TabPages.AddRange(@($pageDl, $pageSccm))
$dlSize = $form.ClientSize
$existing = @($form.Controls)
$form.SuspendLayout()
$form.Controls.Add($mainTabs)
$mainTabs.ClientSize = New-Object Drawing.Size(($dlSize.Width + 8), ($dlSize.Height + 34))   # page = old window size, so anchors keep their layout
# A panel of the old window size holds the controls, so their anchors are measured against the right size.
$dlPanel = New-Object Windows.Forms.Panel -Property @{ Location = '0,0'; Size = $dlSize }
$dlPanel.SuspendLayout()
foreach ($c in $existing) { $form.Controls.Remove($c); $dlPanel.Controls.Add($c) }
$dlPanel.ResumeLayout()
$pageDl.Controls.Add($dlPanel); $dlPanel.Dock = 'Fill'
$dlPanel.AutoScroll = $true; $dlPanel.AutoScrollMinSize = New-Object Drawing.Size(0, $dlSize.Height)   # scrolls instead of squeezing
$consoleSize = New-Object Drawing.Size(1110, ([Math]::Max($dlSize.Height, 856) + 34))
$form.MinimumSize = New-Object Drawing.Size(0, 0)
$form.ClientSize = $consoleSize
$mainTabs.Size = $consoleSize
$mainTabs.Anchor = [Windows.Forms.AnchorStyles]'Top, Bottom, Left, Right'
$form.MinimumSize = New-Object Drawing.Size(900, 500)
$form.ResumeLayout()
$script:SccmModule = $null
try {
    $script:SccmModule = New-Module -Name CptSccmTab -Function 'Get-OwnerForm' -ArgumentList (Join-Path $Root 'SccmPublisher-GUI.ps1'), $pageSccm -ScriptBlock { param($Path, $Page) . $Path -HostPage $Page }
} catch {
    $pageSccm.Controls.Add((New-Object Windows.Forms.Label -Property @{ Location = '20,20'; Size = '1000,200'; ForeColor = 'Red'
        Text = "The SCCM screen could not be loaded here:`n$($_.Exception.Message)`n`nYou can still open it on its own with Start-SccmPublisher.cmd." }))
}
# The Sync button on tab 2 first saves this tab's current choices, so it reads the newest ones.
if ($script:SccmModule) { & $script:SccmModule { param($h) $script:SyncHook = $h } { Save-Settings } }
# The SCCM tab's "Windows updates to SCCM..." button reads the list from the Windows page here.
if ($script:SccmModule) { & $script:SccmModule { param($h) $script:GetWinItemsHook = $h } { , @(@($script:WinItems), (Get-WinSelection).Month) } }
# Keep the two tabs in step: same installers folder, and apps added on tab 1 show up on tab 2.
$mainTabs.Add_SelectedIndexChanged({
    if (-not $script:SccmModule) { return }
    if ($mainTabs.SelectedTab -eq $pageSccm) {
        Save-Settings
        & $script:SccmModule { Sync-FromDownloads }   # same as the tab's "Sync with download tab" button
    } else {
        $p = @(& $script:SccmModule { try { Save-Cfg } catch { }; $txtDl.Text; $txtLogDir.Text })
        if ($p[0] -and $p[0] -ne $txtTarget.Text) { $txtTarget.Text = $p[0] }
        if ($p.Count -gt 1 -and $p[1] -ne $txtLogDir.Text) { $txtLogDir.Text = $p[1] }
    }
})
$form.Add_FormClosing({
    param($sender, $e)
    if ($e.Cancel -or -not $script:SccmModule) { return }
    $busy = & $script:SccmModule { [bool]($script:sync -and -not $script:sync.Done) }
    if ($busy) {
        if ([Windows.Forms.MessageBox]::Show('SCCM work is still running. Stop it and close?', 'Customized Patching Tool', 'YesNo', 'Question') -ne 'Yes') { $e.Cancel = $true; return }
        & $script:SccmModule { $script:sync.Cancel = $true }
    }
    # Both tabs share the installers and log folders: the tab shown last has the newest values.
    if ($mainTabs.SelectedTab -eq $pageSccm) {
        $p = @(& $script:SccmModule { try { Save-Cfg } catch { }; $txtDl.Text; $txtLogDir.Text })
        if ($p[0]) { $txtTarget.Text = $p[0] }; if ($p.Count -gt 1) { $txtLogDir.Text = $p[1] }
        try { Save-Settings } catch { }
    } else {
        & $script:SccmModule { param($d, $l) $txtDl.Text = $d; $txtLogDir.Text = $l; try { Save-Cfg } catch { } } $txtTarget.Text $txtLogDir.Text
    }
})

Set-Branding $form ''
# Settings button next to Schedule: branding (company name, logo, color), reports and alerts.
$menuSettings = New-Object Windows.Forms.ContextMenuStrip
[void]$menuSettings.Items.Add('Branding (company name, logo, color)...', $null, { [void](Show-BrandingDialog $form) })
[void]$menuSettings.Items.Add('Reports and alerts (email, Teams)...', $null, { Show-NotifyDialog })
[void]$menuSettings.Items.Add('Open the reports folder', $null, {
    $d = Join-Path $(if ($txtLogDir.Text) { $txtLogDir.Text } else { Join-Path $txtTarget.Text 'Logs' }) 'Reports'
    New-Item -ItemType Directory -Force -Path $d | Out-Null; Start-Process explorer.exe $d })
$btnSettings.Add_Click({ $menuSettings.Show($btnSettings, (New-Object Drawing.Point(0, $btnSettings.Height))) })
$tip.SetToolTip($btnSettings, 'Branding, reports and alerts')
Set-BrandButton $btnStart; Set-BrandButton $btnCheck
Hide-ConsoleWindow
$script:WindowStarted = $true
[void]$form.ShowDialog()
