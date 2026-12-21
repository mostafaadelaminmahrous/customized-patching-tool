<#
.SYNOPSIS
    Customized Patching Tool, modern window (WPF). Start it with CustomizedPatchingTool-Modern.cmd.
    Same engine, settings and files as the classic window (PatchingTool-GUI.ps1):
      - Dashboard, Windows updates, Third-party apps and Settings are drawn here (ModernUI.xaml).
      - Publish to SCCM is the proven SCCM screen (SccmPublisher-GUI.ps1), hosted inside this window.
      - Version scan, deployment status, pilot rollouts, collection members, Tenable remediation and
        schedule pages open the same windows as the classic tool.
    The look (light, dark or same as Windows) is saved in modern-ui.json in the tool folder.
.PARAMETER Probe
    Tests only: a folder. The window opens off screen, saves a PNG of every page there and closes.
.PARAMETER Page
    Open on this page: Dashboard, WinUpd, Apps, Publish, Scan, Status, Pilot, Members, Vuln, Schedule, Settings, Health or Cve.
    Scan, Status and Members also open their window (the SCCM console's right-click menu uses this,
    see Install-ConsoleExtension.ps1). If the tool is already open, that window is used.
.PARAMETER App
    With -Page Scan or Status: the application name, as in SCCM.
.PARAMETER Collection
    With -Page Members or Status: the device collection name.
.PARAMETER SiteServer
    The SCCM console's site server: filled in on the SCCM screen when no server is set yet.
.PARAMETER SiteNamespace
    The SCCM console's namespace (root\sms\site_XXX): gives the site code when none is set yet.
#>
param([string]$Probe = '', [string]$Page = '', [string]$App = '', [string]$Collection = '', [string]$SiteServer = '', [string]$SiteNamespace = '')
trap {
    if ($script:WindowStarted) {
        try { Add-Content -Path (& { $d = if ($env:CPT_DATA) { $env:CPT_DATA } elseif ($env:ProgramData) { Join-Path $env:ProgramData 'CustomizedPatchingTool' } else { $PSScriptRoot }; [void](New-Item -ItemType Directory -Force -Path $d -ErrorAction SilentlyContinue); Join-Path $d 'startup-error.log' }) -Value ("{0:yyyy-MM-dd HH:mm:ss} error while running (modern window): {1}" -f (Get-Date), $_.Exception.Message) } catch { }
        try { Add-LogLine ("{0:yyyy-MM-dd HH:mm:ss} [ERROR] {1}" -f (Get-Date), $_.Exception.Message) } catch { }
        continue
    }
    if ($Probe) { break }
    $info = "{0:yyyy-MM-dd HH:mm:ss} ModernUI could not start: {1}`r`n  at {2}`r`n  PowerShell {3}, language mode {4}, {5}`r`n" -f (Get-Date), $_.Exception.Message,
        $_.InvocationInfo.PositionMessage, $PSVersionTable.PSVersion, $ExecutionContext.SessionState.LanguageMode, [Environment]::OSVersion.VersionString
    try { Add-Content -Path (& { $d = if ($env:CPT_DATA) { $env:CPT_DATA } elseif ($env:ProgramData) { Join-Path $env:ProgramData 'CustomizedPatchingTool' } else { $PSScriptRoot }; [void](New-Item -ItemType Directory -Force -Path $d -ErrorAction SilentlyContinue); Join-Path $d 'startup-error.log' }) -Value $info } catch { }
    Write-Host $info -ForegroundColor Red
    try { [void][Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms'); [void][Windows.Forms.MessageBox]::Show("$info`r`nYou can still use the classic window: CustomizedPatchingTool.cmd", 'Customized Patching Tool could not start', 'OK', 'Error') } catch { }
    exit 1
}
. (Join-Path $PSScriptRoot 'StartupCheck.ps1')
try { Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, WindowsFormsIntegration -ErrorAction Stop }
catch { throw "WPF (.NET Framework 4.5 or later) is not available on this machine. Use the classic window (CustomizedPatchingTool.cmd). ($($_.Exception.Message))" }

$Root = $PSScriptRoot
$CorePath = Join-Path $Root 'PatchingCore.ps1'
. $CorePath
. (Join-Path $PSScriptRoot 'Branding.ps1')
$Root = ConvertTo-PlainPath $Root
# ---------------------------------------------------------------- started from the SCCM console
# Values the console could not fill in stay as ##SUB:...##: ignore them.
function Get-ConsoleValue([string]$v) { if ($v -match '##SUB:') { '' } else { $v.Trim() } }
function Get-ConsoleRequestFile { Join-Path $env:LOCALAPPDATA 'CustomizedPatchingTool\console-request.json' }
function Write-ConsoleRequest($Req) {
    $f = Get-ConsoleRequestFile
    New-Item -ItemType Directory -Force -Path (Split-Path $f) | Out-Null
    [IO.File]::WriteAllText($f, ($Req | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false)))
    $f
}
function Read-ConsoleRequest {
    $f = Get-ConsoleRequestFile
    if (-not (Test-Path -LiteralPath $f)) { return $null }
    try { $r = Get-Content -LiteralPath $f -Raw | ConvertFrom-Json; Remove-Item -LiteralPath $f -Force; $r } catch { $null }
}
$script:ConsoleReq = $null
if ($Page) {
    $script:ConsoleReq = [pscustomobject]@{ Page = (Get-ConsoleValue $Page); App = (Get-ConsoleValue $App); Collection = (Get-ConsoleValue $Collection)
        SiteServer = (Get-ConsoleValue $SiteServer); SiteNamespace = (Get-ConsoleValue $SiteNamespace) }
    # Already open? Hand the request to that window and stop here.
    $open = $null
    if (-not $Probe -and $env:SPT_TEST -ne 'nomutex' -and [Threading.Mutex]::TryOpenExisting('Local\SimplePatchingTool_Main', [ref]$open)) {
        $open.Dispose()
        $f = Write-ConsoleRequest $script:ConsoleReq
        for ($i = 0; $i -lt 20 -and (Test-Path -LiteralPath $f); $i++) { Start-Sleep -Milliseconds 250 }
        if (Test-Path -LiteralPath $f) {
            Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
            [void][Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms')
            [void][Windows.Forms.MessageBox]::Show('The classic Customized Patching Tool window is open. Close it, then try again from the SCCM console (the menu opens the modern window).', 'Customized Patching Tool', 'OK', 'Information')
        }
        exit 0
    }
}
if (-not $Probe) { Enter-SingleInstance 'Main' }   # the classic and the modern window share settings: one at a time
$SettingsFile = Get-SettingsFile $script:CptData 'settings'
$PrefFile = Join-Path $script:CptData 'modern-ui.json'
if ($Probe) {   # tests never change the tool's own settings
    New-Item -ItemType Directory -Force -Path $Probe | Out-Null
    $SettingsFile = [pscustomobject]@{ Load = $null; Save = (Join-Path $Probe 'settings.probe.json') }
    $PrefFile = Join-Path $Probe 'modern-ui.probe.json'
}
$ProductInfo = $script:ProductCatalog

# ---------------------------------------------------------------- settings (same file and fields as the classic window)
$settings = [pscustomobject]@{
    TargetFolder = Join-Path $script:CptData 'Downloads'; OfficeConfig = Join-Path $script:CptData 'Configuration.xml'; LogFolder = ''
    Products = @($ProductInfo.Keys); Catalog = @()
    WinOS = @('Win11-24H2', 'Win11-25H2', 'Srv2022', 'Srv2019'); WinTypes = @('LCU', 'NET', 'SSU', 'Defender'); WinProducts = @()
    KeepPrevious = $false
}
if ($SettingsFile.Load) {
    try {
        $saved = Get-Content $SettingsFile.Load -Raw | ConvertFrom-Json
        foreach ($p in 'TargetFolder', 'OfficeConfig', 'LogFolder', 'Products', 'Catalog', 'WinOS', 'WinTypes', 'WinProducts', 'KeepPrevious') { if ($saved.$p) { $settings | Add-Member -NotePropertyName $p -NotePropertyValue $saved.$p -Force } }
    } catch { }
}
$script:PathNotes = @()
foreach ($p in @(@('TargetFolder', (Join-Path $script:CptData 'Downloads')), @('OfficeConfig', (Join-Path $script:CptData 'Configuration.xml')), @('LogFolder', ''))) {
    $r = Resolve-SavedPath $settings.($p[0]) $p[1]
    if ($r.Changed) { $script:PathNotes += "$($settings.($p[0])) does not exist on this computer, using $(if ($r.Path) { $r.Path } else { 'the default' }) instead." }
    $settings.($p[0]) = $r.Path
}
$Pref = [pscustomobject]@{ Theme = 'Light' }
# Also keeps this window's own choices (months, columns, filters, open tabs) for the next start.
if (Test-Path -LiteralPath $PrefFile) { try { $s = Get-Content -LiteralPath $PrefFile -Raw | ConvertFrom-Json; foreach ($p in $s.PSObject.Properties) { $Pref | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value -Force } } catch { } }
function Get-PrefValue([string]$Name, $Default) { if ($Pref.PSObject.Properties[$Name] -and $null -ne $Pref.$Name) { $Pref.$Name } else { $Default } }
function Set-PrefValue([string]$Name, $Value) { $Pref | Add-Member -NotePropertyName $Name -NotePropertyValue $Value -Force }

# ---------------------------------------------------------------- window
$xamlText = [IO.File]::ReadAllText((Join-Path $Root 'ModernUI.xaml'))
$win = [Windows.Markup.XamlReader]::Parse($xamlText)
$El = @{}
foreach ($m in [regex]::Matches($xamlText, 'x:Name="(\w+)"')) { $n = $m.Groups[1].Value; if ($n -notin 'b', 'bar', 'Shine', 'PART_Track', 'PART_Indicator') { $El[$n] = $win.FindName($n) } }   # names inside templates are not window elements
. (Join-Path $Root 'ModernMotion.ps1')   # Test-Motion, Start-PageEntrance, Set-CountUp, Update-DonutChart, Update-BarChart
$script:CardStyle = $win.Resources['Card']
# WinForms windows opened from here (schedule, SCCM tools, Tenable) use this window as their owner.
$script:Owner = New-Object Windows.Forms.NativeWindow
$form = $script:Owner | Add-Member -NotePropertyName Font -NotePropertyValue (New-Object Drawing.Font('Segoe UI', 9)) -PassThru
$script:OwnerReady = $false
function Get-OwnerForm { if ($script:OwnerReady) { $script:Owner } else { $null } }

# ---------------------------------------------------------------- colors
$script:Palettes = @{
    Light = @{ Bg = '#F5F6F8'; Surface = '#FFFFFF'; Sidebar = '#FBFBFC'; Line = '#E3E6EA'; Text = '#1B1F24'; SubText = '#5F6670'; Hover = '#EEF1F5'; FooterBg = '#EDEFF2' }
    Dark  = @{ Bg = '#1E1F22'; Surface = '#2B2D31'; Sidebar = '#232428'; Line = '#3A3C42'; Text = '#E8EAED'; SubText = '#A0A4AB'; Hover = '#34363C'; FooterBg = '#232428' }
}
$script:PillColors = @{
    Light = @{ good = @('#E6F4EA', '#1E7B34'); warn = @('#FFF4E0', '#9A5B00'); bad = @('#FDE7E9', '#B3261E'); info = @('#E4ECF4', '#1F4E79'); none = @('#EEF0F3', '#5F6670') }
    Dark  = @{ good = @('#1F3A28', '#7BD88F'); warn = @('#3D3020', '#F2B866'); bad = @('#42242A', '#F28B82'); info = @('#22303D', '#8AB4F8'); none = @('#34363C', '#BDC1C6') }
}
$script:IconColors = @('#1F4E79', '#2E7D32', '#6A1B9A', '#C62828', '#00838F', '#EF6C00', '#4527A0', '#AD1457', '#558B2F', '#37474F')
# (Resources take any object: pass the brush itself, not the PowerShell wrapper around it.)
function Set-BrushResource([string]$Key, [string]$Hex) { $b = ConvertTo-Brush $Hex; $win.Resources[$Key] = $b.PSObject.BaseObject }
function ConvertTo-Brush([string]$Hex) { $b = New-Object Windows.Media.SolidColorBrush ([Windows.Media.ColorConverter]::ConvertFromString($Hex)); $b.Freeze(); $b }
function Test-DarkTheme {
    switch ($Pref.Theme) {
        'Dark' { return $true } 'Light' { return $false }
        default { try { return ((Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' -Name AppsUseLightTheme -ErrorAction Stop).AppsUseLightTheme -eq 0) } catch { return $false } }
    }
}
function Get-PillColor([string]$Kind) { $t = if ($script:IsDark) { 'Dark' } else { 'Light' }; $c = $script:PillColors[$t][$Kind]; if (-not $c) { $c = $script:PillColors[$t].none }; $c }
# Adds Pill, PillBg, PillFg (or Sev, SevBg, SevFg with -Sev) to a row.
function Set-Pill($Row, [string]$Text, [string]$Kind, [switch]$Sev) {
    $c = Get-PillColor $Kind; $p = if ($Sev) { 'Sev' } else { 'Pill' }
    $Row | Add-Member -NotePropertyName $p -NotePropertyValue $Text -Force
    $Row | Add-Member -NotePropertyName "$($p)Kind" -NotePropertyValue $Kind -Force
    $Row | Add-Member -NotePropertyName "$($p)Bg" -NotePropertyValue $c[0] -Force
    $Row | Add-Member -NotePropertyName "$($p)Fg" -NotePropertyValue $c[1] -Force
}
function Update-PillColors($Rows) { foreach ($r in @($Rows)) { if ($r.PillKind) { Set-Pill $r $r.Pill $r.PillKind }; if ($r.SevKind) { Set-Pill $r $r.Sev $r.SevKind -Sev } } }
function Set-Theme {
    $script:IsDark = Test-DarkTheme
    $pal = $script:Palettes[$(if ($script:IsDark) { 'Dark' } else { 'Light' })]
    foreach ($k in $pal.Keys) { Set-BrushResource $k $pal[$k] }
    $b = Get-Branding
    $acc = try { [Windows.Media.ColorConverter]::ConvertFromString($b.Color) } catch { [Windows.Media.ColorConverter]::ConvertFromString('#1F4E79') }
    Set-BrushResource 'Accent' $acc.ToString()
    $lum = (0.299 * $acc.R + 0.587 * $acc.G + 0.114 * $acc.B) / 255
    Set-BrushResource 'AccentText' $(if ($lum -gt 0.6) { '#000000' } else { '#FFFFFF' })
    $sf = [Windows.Media.ColorConverter]::ConvertFromString($pal.Surface); $a = if ($script:IsDark) { 0.28 } else { 0.13 }
    $soft = [Windows.Media.Color]::FromRgb([byte]($sf.R + ($acc.R - $sf.R) * $a), [byte]($sf.G + ($acc.G - $sf.G) * $a), [byte]($sf.B + ($acc.B - $sf.B) * $a))
    Set-BrushResource 'AccentSoft' $soft.ToString()
    # Links: the brand color, lighter on the dark look so they stay readable.
    $lk = if ($script:IsDark) { [Windows.Media.Color]::FromRgb([byte]($acc.R + (255 - $acc.R) * 0.55), [byte]($acc.G + (255 - $acc.G) * 0.55), [byte]($acc.B + (255 - $acc.B) * 0.55)) } else { $acc }
    Set-BrushResource 'LinkText' $lk.ToString()
    # Sidebar header: company name and logo (else the initials of the tool).
    $El.CompanyText.Text = if ($b.Company) { $b.Company } else { $script:ToolName }
    $El.WorkspaceText.Text = if ($b.Company) { $script:ToolName } else { 'Patching workspace' }
    $win.Title = if ($b.Company) { "$($b.Company) - $($script:ToolName)" } else { $script:ToolName }
    $lp = Get-LogoPath $b
    $El.LogoImage.Visibility = 'Collapsed'; $El.LogoText.Visibility = 'Visible'
    if ($lp) {
        try {
            $bi = New-Object Windows.Media.Imaging.BitmapImage; $bi.BeginInit(); $bi.CacheOption = 'OnLoad'; $bi.UriSource = New-Object Uri($lp); $bi.EndInit(); $bi.Freeze()
            $El.LogoImage.Source = $bi; $El.LogoImage.Visibility = 'Visible'; $El.LogoText.Visibility = 'Collapsed'; $El.LogoBox.Background = ConvertTo-Brush '#FFFFFF'
        } catch { }
    } else { $El.LogoBox.ClearValue([Windows.Controls.Border]::BackgroundProperty); $El.LogoBox.SetResourceReference([Windows.Controls.Border]::BackgroundProperty, 'Accent') }
    $El.FooterLeft.Text = "$(if ($b.Company) { "$($b.Company)  |  " })Tool folder: $Root"
    foreach ($rows in @($script:WinRows, $script:StdRows, $script:Added, $script:AttnRows, $script:ListRows, $script:ToolRows, $script:SwWinRows, $script:SwAppRows, $El.SwResult.ItemsSource)) { Update-PillColors $rows }
    foreach ($g in 'WinGrid', 'AppsGrid', 'AttnGrid', 'ListGrid', 'ToolGrid', 'SwGrid', 'SwResult') { try { $El[$g].Items.Refresh() } catch { } }
}

# ---------------------------------------------------------------- small helpers
function Format-Size([double]$bytes) { if ($bytes -ge 1GB) { '{0:N2} GB' -f ($bytes / 1GB) } else { '{0:N1} MB' -f ($bytes / 1MB) } }
function Get-Initials([string]$Name) {
    $w = @(($Name -replace '[^\w ]', ' ') -split ' ' | Where-Object { $_ -and $_ -notmatch '^(Microsoft|Mozilla|Google|The)$' })
    if (-not $w) { return '?' }
    if ($w.Count -eq 1) { return $w[0].Substring(0, [Math]::Min(2, $w[0].Length)).ToUpper() }
    ($w[0].Substring(0, 1) + $w[1].Substring(0, 1)).ToUpper()
}
function Get-IconColor([string]$Name) { $h = 0; foreach ($ch in $Name.ToCharArray()) { $h = ($h * 31 + [int]$ch) % 9973 }; $script:IconColors[$h % $script:IconColors.Count] }
function Ask([string]$Text, [string]$Title = $script:ToolName) { [Windows.MessageBox]::Show($win, $Text, $Title, 'YesNo', 'Question') -eq 'Yes' }
function Show-Message([string]$Text, [string]$Title = $script:ToolName, [string]$Icon = 'Information') { [void][Windows.MessageBox]::Show($win, $Text, $Title, 'OK', $Icon) }
$script:ToastTimer = New-Object Windows.Threading.DispatcherTimer -Property @{ Interval = [TimeSpan]::FromSeconds(9) }
$script:ToastTimer.Add_Tick({ $script:ToastTimer.Stop(); $El.Toast.Visibility = 'Collapsed' })
# Short notice in the top right corner instead of a message box.
function Show-Toast([string]$Title, [string]$Text = '', [string]$Kind = 'info') {
    $El.ToastTitle.Text = $Title; $El.ToastText.Text = $Text
    $El.ToastText.Visibility = if ($Text) { 'Visible' } else { 'Collapsed' }
    $El.ToastBar.Background = ConvertTo-Brush (Get-PillColor $Kind)[1]
    $El.Toast.Visibility = 'Visible'
    $script:ToastTimer.Stop(); $script:ToastTimer.Interval = [TimeSpan]::FromSeconds($(if ($Kind -eq 'bad') { 20 } else { 9 })); $script:ToastTimer.Start()
}
$El.ToastClose.Add_Click({ $El.Toast.Visibility = 'Collapsed' })
$script:Activity = New-Object System.Collections.ArrayList
function Add-LogLine([string]$line) {
    $El.RunLog.AppendText($line + [Environment]::NewLine); $El.RunLog.ScrollToEnd()
}
function Add-Activity([string]$Text, [string]$Kind = 'info') {
    [void]$script:Activity.Insert(0, [pscustomobject]@{ Time = Get-Date; Text = $Text; Kind = $Kind })
    if ($El.PageDashboard.Visibility -eq 'Visible') { Update-Dashboard }
}
function Get-LogRoot { if ($El.SetLog.Text.Trim()) { $El.SetLog.Text.Trim() } else { Join-Path $El.SetTarget.Text.Trim() 'Logs' } }
function Get-ReportsFolder { Join-Path (Get-LogRoot) 'Reports' }
function Open-Folder([string]$Path) { try { New-Item -ItemType Directory -Force -Path $Path | Out-Null; Start-Process explorer.exe $Path } catch { Show-Toast 'Could not open the folder' $_.Exception.Message 'bad' } }
function New-TextBlock([string]$Text, [string]$Style = '', [double]$Size = 0) {
    $t = New-Object Windows.Controls.TextBlock -Property @{ Text = $Text; TextWrapping = 'Wrap' }
    if ($Style) { $t.Style = $win.FindResource($Style) }
    if ($Size) { $t.FontSize = $Size }
    $t
}
function New-Button([string]$Text, [scriptblock]$OnClick, [switch]$Primary) {
    $b = New-Object Windows.Controls.Button -Property @{ Content = $Text }
    if ($Primary) { $b.Style = $win.FindResource('Primary') }
    $b.Add_Click($OnClick); $b
}

# ---------------------------------------------------------------- settings page and saving
$El.SetTarget.Text = $settings.TargetFolder; $El.SetOffice.Text = $settings.OfficeConfig; $El.SetLog.Text = $settings.LogFolder
function Save-Settings {
    [pscustomobject]@{
        TargetFolder = $El.SetTarget.Text.Trim(); OfficeConfig = $El.SetOffice.Text.Trim(); LogFolder = $El.SetLog.Text.Trim()
        Products     = @(@($script:StdRows | Where-Object Pick | ForEach-Object Id) + @($script:Added | Where-Object Pick | ForEach-Object Id))
        Catalog      = @($script:Added | ForEach-Object WingetId)
        WinOS        = @($script:WinOsChecks.Keys | Where-Object { $script:WinOsChecks[$_].IsChecked })
        WinTypes     = @($script:WinTypeChecks.Keys | Where-Object { $script:WinTypeChecks[$_].IsChecked })
        WinProducts  = @($script:WinProdChecks.Keys | Where-Object { $script:WinProdChecks[$_].IsChecked })
        KeepPrevious = [bool]$El.AppsKeepPrev.IsChecked
    } | ConvertTo-Json | Set-Content -Path $SettingsFile.Save -Encoding UTF8
}
function Save-Pref { try { $Pref | ConvertTo-Json | Set-Content -LiteralPath $PrefFile -Encoding UTF8 } catch { } }
$El.SetTargetBrowse.Add_Click({ $d = New-Object Windows.Forms.FolderBrowserDialog -Property @{ Description = 'Folder for the downloaded installers'; SelectedPath = $El.SetTarget.Text }; if ($d.ShowDialog((Get-OwnerForm)) -eq 'OK') { $El.SetTarget.Text = $d.SelectedPath } })
$El.SetLogBrowse.Add_Click({ $d = New-Object Windows.Forms.FolderBrowserDialog -Property @{ Description = 'Folder for the log files'; SelectedPath = $El.SetLog.Text }; if ($d.ShowDialog((Get-OwnerForm)) -eq 'OK') { $El.SetLog.Text = $d.SelectedPath } })
$El.SetOfficeBrowse.Add_Click({ $d = New-Object Windows.Forms.OpenFileDialog -Property @{ Filter = 'XML files (*.xml)|*.xml'; FileName = $El.SetOffice.Text }; if ($d.ShowDialog((Get-OwnerForm)) -eq 'OK') { $El.SetOffice.Text = $d.FileName } })
$El.SetLogoBrowse.Add_Click({ $d = New-Object Windows.Forms.OpenFileDialog -Property @{ Filter = 'Images (*.png;*.jpg;*.jpeg)|*.png;*.jpg;*.jpeg' }; if ($d.ShowDialog((Get-OwnerForm)) -eq 'OK') { $El.SetLogo.Text = $d.FileName } })
$brand0 = Get-Branding
$El.SetCompany.Text = $brand0.Company; $El.SetColor.Text = $brand0.Color; $El.SetLogo.Text = $brand0.Logo
switch ($Pref.Theme) { 'Dark' { $El.ThemeDark.IsChecked = $true } 'System' { $El.ThemeSystem.IsChecked = $true } default { $El.ThemeLight.IsChecked = $true } }
$script:PreviewColor = { try { $El.SetColorPreview.Background = ConvertTo-Brush $El.SetColor.Text.Trim() } catch { $El.SetColorPreview.Background = $null } }
$El.SetColor.Add_TextChanged({ & $script:PreviewColor })
foreach ($c in '#1F4E79', '#0F6CBD', '#2E7D32', '#00838F', '#6A1B9A', '#C62828', '#EF6C00', '#37474F') {
    $sw = New-Object Windows.Controls.Button -Property @{ Width = 22; Height = 22; Margin = '0,0,6,0'; Background = (ConvertTo-Brush $c); Tag = $c; ToolTip = $c; BorderThickness = 0; Padding = 0 }
    $sw.Add_Click({ param($s) $El.SetColor.Text = $s.Tag })
    [void]$El.SetColorSwatches.Children.Add($sw)
}
& $script:PreviewColor
foreach ($rb in 'ThemeLight', 'ThemeDark', 'ThemeSystem') {
    $El[$rb].Add_Checked({ param($s) $Pref.Theme = switch ($s.Name) { 'ThemeDark' { 'Dark' } 'ThemeSystem' { 'System' } default { 'Light' } }; Save-Pref; if ($script:UiReady) { Set-Theme } })
}
$El.SetSave.Add_Click({
    $problems = @(Test-WritableFolder $El.SetTarget.Text 'Installers folder')
    if ($El.SetLog.Text.Trim()) { $problems += Test-WritableFolder $El.SetLog.Text 'Log folder' }
    $problems = @($problems | Where-Object { $_ })
    if ($problems) { $El.SetMsg.Text = "Not saved: $($problems -join ' ')"; return }
    $color = $El.SetColor.Text.Trim()
    if ($color -notmatch '^#[0-9A-Fa-f]{6}$') { $El.SetMsg.Text = 'Not saved: the brand color must look like #1F4E79.'; return }
    if ($El.SetLogo.Text.Trim() -and -not (Test-Path -LiteralPath $El.SetLogo.Text.Trim())) { $El.SetMsg.Text = 'Not saved: the logo file does not exist.'; return }
    try {
        Save-Settings
        Save-Branding ([pscustomobject]@{ Company = $El.SetCompany.Text.Trim(); Logo = $El.SetLogo.Text.Trim(); Color = $color.ToUpper() })
        Save-Pref; Set-Theme
        if ($script:SccmModule) { & $script:SccmModule { param($d, $l) $txtDl.Text = $d; $txtLogDir.Text = $l; try { Save-Cfg } catch { } } $El.SetTarget.Text.Trim() $El.SetLog.Text.Trim() }
        $El.SetMsg.Text = "Saved at $(Get-Date -Format 'HH:mm'). The classic window uses the same settings."
        Show-Toast 'Settings saved' '' 'good'
    } catch { $El.SetMsg.Text = "Not saved: $($_.Exception.Message)" }
})
# Motion: pages slide in, numbers count up, charts grow, progress bars shine. Off here or when Windows animations are off.
$El.SetMotion.IsChecked = (Get-PrefValue 'Motion' $true) -ne $false
function Set-MotionLook { $win.Resources['ShineOpacity'] = [double]$(if (Test-Motion) { 1 } else { 0 }) }
$El.SetMotion.Add_Click({ Set-PrefValue 'Motion' ([bool]$El.SetMotion.IsChecked); Save-Pref; Set-MotionLook; if ($El.SetMotion.IsChecked) { Start-PageEntrance $El.PageSettings } })
Set-MotionLook
$El.SetReports.Add_Click({ Show-NotifyDialog })
$El.SetClassic.Add_Click({
    if ($script:sync -and -not $script:sync.Done) { Show-Toast 'A run is still going' 'Wait until it finishes, then open the classic window.' 'warn'; return }
    $script:OpenClassic = $true; $win.Close()
})
. (Join-Path $Root 'MainDialogs-GUI.ps1')   # Show-ScheduleDialog, Show-NotifyDialog, Send-ManualRunAlert

# ---------------------------------------------------------------- navigation
$script:Pages = [ordered]@{
    NavDashboard = 'PageDashboard'; NavWinUpd = 'PageWinUpd'; NavApps = 'PageApps'; NavPublish = 'PagePublish'; NavCve = 'PageCve'
    NavScan = 'PageTool'; NavDetect = 'PageTool'; NavStatus = 'PageTool'; NavPilot = 'PageTool'; NavMembers = 'PageTool'; NavWinToSccm = 'PageSwUpd'; NavSccmLog = 'PageTool'; NavVuln = 'PageTool'; NavHealth = 'PageHealth'; NavHealthPorts = 'PageHealth'; NavScripts = 'PageTool'; NavSchedule = 'PageTool'; NavSettings = 'PageSettings'
}
$script:CurrentNav = 'NavDashboard'
function Show-Page([string]$Nav) {
    $prev = $script:CurrentNav; $script:CurrentNav = $Nav
    if ($prev -eq 'NavPublish' -and $Nav -ne 'NavPublish') { Read-FromSccm }
    foreach ($p in @($script:Pages.Values | Select-Object -Unique)) { $El[$p].Visibility = 'Collapsed' }
    $El[$script:Pages[$Nav]].Visibility = 'Visible'
    Start-PageEntrance $El[$script:Pages[$Nav]]
    if (-not $El[$Nav].IsChecked) { $El[$Nav].IsChecked = $true }
    switch ($Nav) {
        'NavDashboard' { Update-Dashboard }
        'NavPublish' { if (Initialize-Sccm) { Save-Settings; try { & $script:SccmModule { Sync-FromDownloads } } catch { }; Update-PubPage -Force } }
        'NavSettings' { $El.SetMsg.Text = '' }
        'NavWinToSccm' { Show-SwUpdPage }
        'NavWinUpd' { Update-WinStrip }
        'NavApps' { Update-AppsStrip }
        'NavHealth' { Initialize-Health; Select-HealthTab 'Agents'; Update-HealthStrip; Update-HealthAgents }
        'NavHealthPorts' { Initialize-Health; Select-HealthTab 'Ports' }
        default { if ($script:Pages[$Nav] -eq 'PageTool') { Show-ToolPage $Nav } }
    }
    Update-SccmBadge
}
foreach ($n in @($script:Pages.Keys)) { $El[$n].Add_Checked({ param($s) if ($script:CurrentNav -ne $s.Name) { Show-Page $s.Name } }) }

# ---------------------------------------------------------------- the SCCM screen (hosted) and its tools
$script:SccmModule = $null; $script:SccmError = ''
function Initialize-Sccm {
    if ($script:SccmModule) { return $true }
    if ($script:SccmError) { return $false }
    try {
        $panel = New-Object Windows.Forms.Panel -Property @{ Dock = 'Fill'; BackColor = [Drawing.Color]::White }
        $El.SccmHost.Child = $panel
        $script:SccmPanel = $panel
        $script:SccmModule = New-Module -Name CptSccmModern -Function 'Get-ProfileLabel' -ArgumentList (Join-Path $Root 'SccmPublisher-GUI.ps1'), $panel -ScriptBlock { param($Path, $Page) . $Path -HostPage $Page }
        # Dialogs from the SCCM screen open over this window.
        & $script:SccmModule { param($o) $script:ModernOwner = $o; Set-Item function:script:Get-OwnerForm { $script:ModernOwner } } (Get-OwnerForm)
        & $script:SccmModule { param($h) $script:SyncHook = $h } { Save-Settings }
        # Its tools are in the menu on the left here (SCCM TOOLS), so the screen's own Tools button is hidden.
        & $script:SccmModule { if ($btnTools) { $btnTools.Visible = $false } }
        & $script:SccmModule { param($h) $script:GetWinItemsHook = $h } { , @(@($script:WinItems), (Get-WinSelection).Month) }
        if ($script:PubTimer) { $script:PubTimer.Start() }
        return $true
    } catch {
        $script:SccmError = $_.Exception.Message
        $El.SccmHost.Child = New-Object Windows.Forms.Label -Property @{ Dock = 'Fill'; ForeColor = 'Red'; Padding = '20,20,20,20'
            Text = "The SCCM screen could not be loaded here:`n$($script:SccmError)`n`nYou can still open it on its own with Start-SccmPublisher.cmd." }
        $El.SccmHostBox.Height = 140; $El.SccmHostBox.BorderThickness = '1'
        return $false
    }
}
# SCCM agent health (all agents from SCCM, live check, port check): built the first time its page is opened.
# "Agent health" and its sub-item "Port check" in the menu open the same page on another tab.
$script:HealthModule = $null
function Select-HealthTab([string]$Name) {
    if (-not $script:HealthModule) { Show-HealthView; return }
    try { & $script:HealthModule { param($n) Select-ChTab $n } $Name } catch { }
    Show-HealthView
}
# All agents is drawn here (WPF); the live check and the port check are their screens, hosted.
function Show-HealthView {
    $i = if ($script:HealthModule) { try { & $script:HealthModule { $chTabs.SelectedIndex } } catch { 0 } } else { -1 }
    $El.HealthAgents.Visibility = if ($i -eq 0) { 'Visible' } else { 'Collapsed' }
    $El.HealthLive.Visibility = if ($i -eq 1) { 'Visible' } else { 'Collapsed' }
    $El.HealthPorts.Visibility = if ($i -eq 2) { 'Visible' } else { 'Collapsed' }
    $El.HealthHostBox.Visibility = if ($i -lt 0) { 'Visible' } else { 'Collapsed' }
    if ($i -eq 1) { Sync-LiveForm; Update-HealthLive }
    if ($i -eq 2) { Sync-PortForm; Update-HealthPorts }
    $chip = switch ($i) { 1 { 'HTabLive' } 2 { 'HTabPorts' } default { 'HTabAgents' } }
    if (-not $El[$chip].IsChecked) { $script:HealthChipSync = $true; $El[$chip].IsChecked = $true; $script:HealthChipSync = $false }
    $El.HTabAgents.Parent.Visibility = if ($script:HealthModule) { 'Visible' } else { 'Collapsed' }
}
foreach ($c in @(@('HTabAgents', 'Agents'), @('HTabLive', 'Live'), @('HTabPorts', 'Ports'))) {
    $El[$c[0]].Tag = $c[1]
    $El[$c[0]].Add_Checked({ param($s) if (-not $script:HealthChipSync) { Sync-LiveForm -ToModule; Sync-PortForm -ToModule; Select-HealthTab $s.Tag; foreach ($v in 'HealthAgents', 'HealthLive', 'HealthPorts') { if ($El[$v].Visibility -eq 'Visible') { Start-PageEntrance $El[$v] } } } })
}
function ConvertTo-AgDate($d) { if ($d) { try { $x = [datetime]$d; if ($x.Date -eq (Get-Date).Date) { 'Today ' + $x.ToString('HH:mm') } else { $x.ToString('d MMM yyyy') } } catch { '-' } } else { '-' } }
# The All agents view: ring, problems by kind, the list.
function Update-HealthAgents {
    if (-not $script:HealthModule) { return }
    $all = @(& $script:HealthModule { @($script:AgRows) })
    $src = & $script:HealthModule { $script:AgSource }
    $c = if ($all.Count) { & $script:HealthModule { Get-SccmAgentCounts $script:AgRows } } else { $null }
    $good = ConvertTo-Brush (Get-PillColor 'good')[1]
    if ($c -and $c.Total) {
        Update-DonutChart $El.AgDonut ($c.Healthy / $c.Total) "$([int][Math]::Round(100 * $c.Healthy / $c.Total))%" 'healthy' $good 112 12
        Set-CountUp $El.AgTotal $c.Total; $El.AgSource.Text = $src
        Update-RowBars $El.AgChart @(@('No agent', $c.NoAgent, 'bad'), @('Inactive', $c.Inactive, 'bad'), @('Check failed', $c.CheckFailed, 'bad'), @('Stale', $c.Stale, 'warn'), @('Old version', $c.OldVersion, 'warn'))
    } else {
        Update-DonutChart $El.AgDonut 0 '-' 'not read yet' $good 112 12
        $El.AgTotal.Text = '-'; $El.AgSource.Text = 'Read from SCCM to see them'
        Update-RowBars $El.AgChart @(@('No agent', 0, 'bad'), @('Inactive', 0, 'bad'), @('Check failed', 0, 'bad'), @('Stale', 0, 'warn'), @('Old version', 0, 'warn'))
    }
    $find = $El.AgFind.Text.Trim(); $order = @{ Bad = 0; Warn = 1; Ok = 2 }
    $rows = @($(foreach ($r in @($all | Sort-Object { $order[[string]$_.Level] }, Name)) {
        if ($El.AgProblemsOnly.IsChecked -and $r.Level -eq 'Ok') { continue }
        if ($find -and $r.Name -notlike "*$find*" -and $r.Status -notlike "*$find*" -and $r.OS -notlike "*$find*") { continue }
        $st = [string]$r.Status; if (@($r.Issues).Count -gt 1) { $st += " (+$(@($r.Issues).Count - 1))" }
        $o = [pscustomobject]@{ Name = $r.Name; Fix = $r.Fix; Version = $(if ($r.ClientVersion) { $r.ClientVersion } else { '-' }); Contact = (ConvertTo-AgDate $r.LastActive); Online = $r.Online; OS = $r.OS; Row = $r }
        Set-Pill $o $st $(switch ([string]$r.Level) { 'Bad' { 'bad' } 'Warn' { 'warn' } default { 'good' } }); $o
    }) | Select-Object -First 5000)
    $script:AgViewRows = $rows
    $El.AgGrid.ItemsSource = @($rows)
    $El.AgShown.Text = if ($all.Count) { "Agents ($($rows.Count) of $($all.Count) shown)" } else { 'Agents' }
    $El.AgEmpty.Visibility = if ($rows) { 'Collapsed' } else { 'Visible' }
    if ($all.Count -and -not $rows) { $El.AgEmpty.Text = 'No agent matches. Untick Problems only or clear the search.' }
    foreach ($b in 'AgLive', 'AgPorts', 'AgCopy', 'AgExport') { $El[$b].IsEnabled = [bool]$all.Count }
}
# The live check view: summary bar and the machines checked so far.
function Update-HealthLive {
    if (-not $script:HealthModule) { return }
    $st = & $script:HealthModule { @(@($script:ChItems.ToArray()), [bool]$script:ChJob, $(if ($script:ChJob) { @($script:ChJob.Jobs).Count } else { 0 }), $(if ($script:ChJob) { @($script:ChJob.Jobs | Where-Object Done).Count } else { 0 })) }
    $items = @($st[0]); $busy = $st[1]
    $n = @{ Ok = 0; Bad = 0; Warn = 0; Offline = 0 }; foreach ($it in $items) { $n[[string]$it.Verdict.Level]++ }
    Update-StackBar $El.LiveStrip @(@('good', 'Healthy', $n.Ok), @('warn', 'Warning', $n.Warn), @('bad', 'Broken', $n.Bad), @('none', 'Offline', $n.Offline)) $(if ($items) { "$($items.Count) machine(s) checked" } else { 'Nothing checked yet' })
    $order = @{ Bad = 0; Offline = 1; Warn = 2; Ok = 3 }
    $rows = @(foreach ($it in @($items | Sort-Object { $order[[string]$_.Verdict.Level] }, { $_.Raw.Name })) {
        $r = $it.Raw; $v = $it.Verdict
        if ($El.LiveProblemsOnly.IsChecked -and $v.Level -eq 'Ok') { continue }
        $stt = [string]$v.Status; if (@($v.Issues).Count -gt 1) { $stt += " (+$(@($v.Issues).Count - 1))" }
        $o = [pscustomobject]@{ Name = $r.Name; IP = $r.IP; Fix = (@($v.Issues | ForEach-Object Fix) -join '  |  '); Version = $(if ($r.ClientVersion) { $r.ClientVersion } else { '-' }); Site = $(if ($r.SiteCode) { $r.SiteCode } else { '-' })
            Policy = (ConvertTo-AgDate $r.LastPolicy); Wmi = $(if ($null -eq $r.CcmWmiOk) { '-' } elseif ($r.CcmWmiOk) { 'OK' } else { 'Broken' }); Mp = $(if ($null -eq $r.MpPing) { '-' } elseif ($r.MpPing) { 'OK' } else { 'Fail' })
            Disk = $(if ($null -ne $r.DiskFreePercent) { "$($r.DiskFreeGB) GB ($($r.DiskFreePercent)%)" } else { '-' }); Reboot = $(if ($null -eq $r.RebootPending) { '-' } elseif ($r.RebootPending) { 'Yes' } else { 'No' }); Item = $it }
        Set-Pill $o $stt $(switch ([string]$v.Level) { 'Bad' { 'bad' } 'Warn' { 'warn' } 'Offline' { 'none' } default { 'good' } }); $o })
    $El.LiveGrid.ItemsSource = @($rows)
    $El.LiveEmpty.Visibility = if ($rows) { 'Collapsed' } else { 'Visible' }
    if ($items -and -not $rows) { $El.LiveEmpty.Text = 'Every machine is healthy. Untick Problems only to see them.' }
    foreach ($b in 'LiveStart', 'LiveRepair', 'LivePolicy', 'LiveCopy', 'LivePorts', 'LiveExport') { $El[$b].IsEnabled = [bool]$items -and -not $busy }
    $El.LiveRun.IsEnabled = -not $busy; $El.LiveStop.IsEnabled = $busy
    $El.LiveBusy.Visibility = if ($busy) { 'Visible' } else { 'Collapsed' }
    if ($busy -and $st[2]) { Set-ProgressValue $El.LiveBusy (100.0 * $st[3] / $st[2]) }
    $El.LiveStatus.Text = & $script:HealthModule { $chStatus.Text }
}
function Update-LiveCount { $c = @(($El.LiveHosts.Text -split '[\r\n,;]+') | Where-Object { $_.Trim() }).Count; $El.LiveCount.Text = "$c machine(s)" }
# Copies the live check settings between this view and that screen (which keeps and saves them).
function Sync-LiveForm([switch]$ToModule) {
    if (-not $script:HealthModule) { return }
    if ($ToModule) {
        if (-not $script:LiveLoaded) { return }   # never overwrite the saved list with an empty box
        & $script:HealthModule { param($h, $s, $d) $chTxtHosts.Text = $h; $chTxtSite.Text = $s; if ($chNumDays.Value -ne $d) { $chNumDays.Value = $d } } ($El.LiveHosts.Text -replace '\r?\n', "`r`n") $El.LiveSite.Text.Trim() (Get-AgDays $El.LiveDays.Text 90 7)
    } else {
        $v = & $script:HealthModule { @($chTxtHosts.Text, $chTxtSite.Text, [int]$chNumDays.Value, $chLblRunAs.Text) }
        $El.LiveHosts.Text = $v[0]; $El.LiveSite.Text = $v[1]; $El.LiveDays.Text = [string]$v[2]; $El.LiveAccount.Text = $v[3]; Update-LiveCount
        $script:LiveLoaded = $true
    }
}
$El.LiveHosts.Add_TextChanged({ Update-LiveCount })
foreach ($t in 'LiveHosts', 'LiveSite', 'LiveDays') { $El[$t].Add_LostFocus({ Sync-LiveForm -ToModule }) }
$El.LiveRun.Add_Click({ Sync-LiveForm -ToModule; & $script:HealthModule { Start-ChCheck }; Update-HealthLive })
$El.LiveStop.Add_Click({ & $script:HealthModule { Stop-ChPool; Set-ChStatus 'Stopped.' }; Update-HealthLive })
$El.LiveRunAs.Add_Click({ & $script:HealthModule { & $script:ChRunAs }; Sync-LiveForm; Sync-AgForm })
$El.LiveImport.Add_Click({ Sync-LiveForm -ToModule; & $script:HealthModule { Import-HostsInto $chTxtHosts }; Sync-LiveForm; $El.LiveStatus.Text = & $script:HealthModule { $chStatus.Text } })
$El.LiveClear.Add_Click({ $El.LiveHosts.Clear(); [void]$El.LiveHosts.Focus() })
$El.LiveProblemsOnly.Add_Click({ Update-HealthLive })
foreach ($a in @(@('LiveStart', 'StartService', 'Start the SCCM agent service (CcmExec) on these machines?'), @('LiveRepair', 'Repair', 'Repair the SCCM client on these machines? It takes 10-20 minutes; check again afterwards.'), @('LivePolicy', 'Policy', 'Trigger machine policy, policy evaluation and hardware inventory on these machines?'))) {
    $El[$a[0]].Tag = $a
    $El[$a[0]].Add_Click({ param($s)
        $sel = @($El.LiveGrid.SelectedItems | ForEach-Object { $_.Item })
        & $script:HealthModule { param($act, $q, $items) Invoke-ChAction $act $q $items } $s.Tag[1] $s.Tag[2] $sel
        Update-HealthLive
    })
}
$El.LiveCopy.Add_Click({ & $script:HealthModule { Copy-ChProblems }; $El.LiveStatus.Text = & $script:HealthModule { $chStatus.Text } })
$El.LivePorts.Add_Click({ & $script:HealthModule { Send-ChToPorts }; Show-HealthView })
$El.LiveExport.Add_Click({ & $script:HealthModule { Export-ChReport }; $El.LiveStatus.Text = & $script:HealthModule { $chStatus.Text } })
# The port check view: summary bar, a heat grid (one colored cell per port) and the ticket text.
function Update-HealthPorts {
    if (-not $script:HealthModule) { return }
    $st = & $script:HealthModule { @(@($script:PtRows), @($script:PtPorts), [bool]($script:PtSync -and -not $script:PtSync.Done), $(if ($script:PtSync) { $script:PtSync.Count } else { 0 }), $(if ($script:PtSync) { $script:PtSync.Total } else { 0 }), $ptTxtTicket.Text, $chStatus.Text) }
    $rows = @($st[0]); $ports = @($st[1]); $busy = $st[2]
    $vs = @(& $script:HealthModule { foreach ($r in @($script:PtRows)) { Get-PortScanVerdict $r $script:PtPorts } })
    $pairs = @(for ($i = 0; $i -lt $rows.Count; $i++) { [pscustomobject]@{ R = $rows[$i]; V = $vs[$i] } })
    $bad = @($pairs | Where-Object { $_.V.Level -eq 'Bad' }).Count
    $off = @($pairs | Where-Object { $_.V.Level -in 'Offline', 'Unknown' }).Count
    Update-StackBar $El.PortStrip @(@('good', 'All open', ($rows.Count - $bad - $off)), @('bad', 'Closed ports', $bad), @('none', 'Offline or not found', $off)) $(if ($rows) { "$($rows.Count) check(s)$(if (@($rows | ForEach-Object From | Select-Object -Unique).Count) { ' from ' + (@($rows | ForEach-Object From | Select-Object -Unique) -join ', ') })" } else { 'Nothing checked yet' })
    # Columns: machine, IP (and the server when several), one per port, the result.
    $g = $El.PortGrid; $g.Columns.Clear()
    $multi = @($rows | ForEach-Object From | Select-Object -Unique).Count -gt 1
    $text = { param($h, $b, $w) $c = New-Object Windows.Controls.DataGridTextColumn -Property @{ Header = $h; Binding = (New-Object Windows.Data.Binding($b)); Width = $w }; $g.Columns.Add($c) }
    if ($multi) { & $text 'From' 'From' 110 }
    & $text 'Machine' 'Name' 130; & $text 'IP' 'IP' 100
    $cell = { param($h, $k, $w, $tip)
        $x = "<DataTemplate xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'><Border Background='{Binding ${k}Bg}' CornerRadius='9' Padding='8,1' HorizontalAlignment='Center' ToolTip='{Binding ${k}Tip}'><TextBlock Text='{Binding $k}' Foreground='{Binding ${k}Fg}' FontSize='11' FontWeight='SemiBold'/></Border></DataTemplate>"
        $c = New-Object Windows.Controls.DataGridTemplateColumn -Property @{ Header = $h; Width = $w; CellTemplate = [Windows.Markup.XamlReader]::Parse($x) }
        if ($tip) { $hs = New-Object Windows.Controls.TextBlock -Property @{ Text = $h; ToolTip = $tip }; $c.Header = $hs }
        $g.Columns.Add($c) }
    $keys = @{}; $i = 0
    foreach ($p in $ports) { $k = "P$i"; $keys[$p.Key] = $k; $i++; & $cell $(if ($p.Kind -eq 'Wmi') { 'RPC dyn.' } elseif ($p.Kind -eq 'Icmp') { 'Ping' } else { [string]$p.Port }) $k 74 "$($p.Label): $($p.Purpose)" }
    & $cell 'Result' 'Res' 170 ''
    $out = @(foreach ($pr in @($pairs | Sort-Object { $_.R.Name }, { $_.R.From })) {
        $r = $pr.R; $v = $pr.V
        if ($El.PortClosedOnly.IsChecked -and $v.Level -eq 'Ok') { continue }
        $h = [ordered]@{ From = $r.From; Name = $r.Name; IP = $(if ($r.IP) { $r.IP } else { '-' }) }
        foreach ($p in $ports) {
            $k = $keys[$p.Key]; $s = $r.Ports[$p.Key]
            $t = if (-not $s) { '-' } elseif ($s.Status -eq 'Open') { 'Open' } elseif ($s.Status -eq 'Closed') { 'Closed' } else { '?' }
            $kind = if ($t -eq 'Open') { 'good' } elseif ($t -eq 'Closed' -and $v.Level -ne 'Offline') { 'bad' } else { 'none' }
            $c = Get-PillColor $kind; $h[$k] = $t; $h["${k}Bg"] = $c[0]; $h["${k}Fg"] = $c[1]; $h["${k}Tip"] = $(if ($s) { "$($p.Label) $($p.Name): $($s.Detail)" } else { '' })
        }
        $c = Get-PillColor $(switch ($v.Level) { 'Ok' { 'good' } 'Bad' { 'bad' } default { 'none' } })
        $h.Res = $v.Text; $h.ResBg = $c[0]; $h.ResFg = $c[1]; $h.ResTip = ''
        [pscustomobject]$h })
    $g.ItemsSource = @($out)
    $El.PortEmpty.Visibility = if ($out) { 'Collapsed' } else { 'Visible' }
    if ($rows -and -not $out) { $El.PortEmpty.Text = 'Every port is open. Untick Closed only to see them.' }
    $El.PortTicket.Text = $st[5]
    $El.PortCopy.IsEnabled = $El.PortExport.IsEnabled = [bool]$rows
    $El.PortRun.IsEnabled = -not $busy
    $El.PortBusy.Visibility = if ($busy) { 'Visible' } else { 'Collapsed' }
    if ($busy -and $st[4]) { Set-ProgressValue $El.PortBusy (100.0 * $st[3] / $st[4]) }
    $El.PortStatus.Text = $st[6]
}
function Update-PortCount { $c = @(($El.PortHosts.Text -split '[\r\n,;]+') | Where-Object { $_.Trim() }).Count; $El.PortCount.Text = "$c client(s)" }
# Copies the port check settings between this view and that screen (which keeps and saves them).
function Sync-PortForm([switch]$ToModule) {
    if (-not $script:HealthModule) { return }
    if ($ToModule) {
        if (-not $script:PortLoaded) { return }
        $on = @($El.PortList.Children | Where-Object IsChecked | ForEach-Object Tag)
        & $script:HealthModule { param($h, $srv, $fromSrv, $t, $on)
            $ptTxtHosts.Text = $h; $ptTxtServer.Text = $srv; $ptRadServer.Checked = $fromSrv; $ptRadLocal.Checked = -not $fromSrv
            if ($ptNumTimeout.Value -ne $t) { $ptNumTimeout.Value = $t }
            for ($i = 0; $i -lt $ptPorts.Items.Count; $i++) { $ptPorts.SetItemChecked($i, ($on -contains $script:ServerToClientPorts[$i].Key)) }
        } ($El.PortHosts.Text -replace '\r?\n', "`r`n") ($El.PortServers.Text -replace '\r?\n', "`r`n") ([bool]$El.PortFromServer.IsChecked) (Get-AgDays $El.PortTimeout.Text 10000 2000) $on
    } else {
        $v = & $script:HealthModule { @($ptTxtHosts.Text, $ptTxtServer.Text, $ptRadServer.Checked, [int]$ptNumTimeout.Value, @($script:ServerToClientPorts), @(for ($i = 0; $i -lt $ptPorts.Items.Count; $i++) { $ptPorts.GetItemChecked($i) })) }
        $El.PortHosts.Text = $v[0]; $El.PortServers.Text = $v[1]; $El.PortFromServer.IsChecked = $v[2]; $El.PortFromLocal.IsChecked = -not $v[2]; $El.PortTimeout.Text = [string]$v[3]
        $El.PortFromLocal.Content = "This computer ($env:COMPUTERNAME)"
        $El.PortList.Children.Clear(); $i = 0
        foreach ($p in @($v[4])) {
            $cb = New-Object Windows.Controls.CheckBox -Property @{ Content = $(if ($p.Kind -eq 'Wmi') { 'RPC dyn.' } elseif ($p.Kind -eq 'Icmp') { 'Ping' } else { "$($p.Port)" }); Tag = $p.Key; IsChecked = [bool]@($v[5])[$i]; Margin = '0,0,12,6'; ToolTip = "$($p.Label) $($p.Name): $($p.Purpose)" }
            [void]$El.PortList.Children.Add($cb); $i++
        }
        Update-PortCount
        $script:PortLoaded = $true
    }
}
$El.PortHosts.Add_TextChanged({ Update-PortCount })
foreach ($t in 'PortHosts', 'PortServers', 'PortTimeout') { $El[$t].Add_LostFocus({ Sync-PortForm -ToModule }) }
$El.PortRun.Add_Click({ Sync-PortForm -ToModule; & $script:HealthModule { Start-PtCheck }; Update-HealthPorts })
$El.PortImport.Add_Click({ Sync-PortForm -ToModule; & $script:HealthModule { Import-HostsInto $ptTxtHosts }; Sync-PortForm; $El.PortStatus.Text = & $script:HealthModule { $chStatus.Text } })
$El.PortClear.Add_Click({ $El.PortHosts.Clear(); [void]$El.PortHosts.Focus() })
$El.PortClosedOnly.Add_Click({ Update-HealthPorts })
$El.PortCopy.Add_Click({ try { [Windows.Clipboard]::SetText($El.PortTicket.Text); Show-Toast 'Ticket text copied' 'Paste it into the ticket for the security team.' 'good' } catch { $El.PortTicket.SelectAll(); [void]$El.PortTicket.Focus(); Show-Toast 'Another program holds the clipboard' 'The text is selected: press Ctrl+C.' 'warn' } })
$El.PortExport.Add_Click({ & $script:HealthModule { Export-PtReport }; $El.PortStatus.Text = & $script:HealthModule { $chStatus.Text } })
$El.PortClient.Add_Click({ & $script:HealthModule { Copy-PtClientTool }; $El.PortStatus.Text = & $script:HealthModule { $chStatus.Text } })
# Selected rows, else every row with a problem.
function Get-AgViewTargets {
    $sel = @($El.AgGrid.SelectedItems | ForEach-Object { $_.Row })
    if ($sel.Count -gt 1) { return $sel }
    @(& $script:HealthModule { @($script:AgRows) } | Where-Object Level -ne 'Ok')
}
function Get-AgDays([string]$Text, [int]$Max, [int]$Default) { $n = 0; if ([int]::TryParse($Text.Trim(), [ref]$n)) { [Math]::Max(1, [Math]::Min($Max, $n)) } else { $Default } }
# Copies the site settings between this view and the agent health screen (which keeps and saves them).
function Sync-AgForm([switch]$ToModule) {
    if (-not $script:HealthModule) { return }
    if ($ToModule) {
        & $script:HealthModule { param($s, $c, $co, $p, $i) $agTxtServer.Text = $s; $agTxtSite.Text = $c; $agTxtColl.Text = $co; if ($agNumPolicy.Value -ne $p) { $agNumPolicy.Value = $p }; if ($agNumInv.Value -ne $i) { $agNumInv.Value = $i } } `
            $El.AgServer.Text.Trim() $El.AgSite.Text.Trim() $El.AgColl.Text.Trim() (Get-AgDays $El.AgPolicy.Text 90 7) (Get-AgDays $El.AgInv.Text 180 14)
    } else {
        $v = & $script:HealthModule { @($agTxtServer.Text, $agTxtSite.Text, $agTxtColl.Text, [int]$agNumPolicy.Value, [int]$agNumInv.Value, $agLblRunAs.Text) }
        $El.AgServer.Text = $v[0]; $El.AgSite.Text = $v[1]; $El.AgColl.Text = $v[2]; $El.AgPolicy.Text = [string]$v[3]; $El.AgInv.Text = [string]$v[4]; $El.AgAccount.Text = $v[5]
    }
}
$script:AgPoll = New-Object Windows.Threading.DispatcherTimer -Property @{ Interval = [TimeSpan]::FromMilliseconds(300) }
$script:AgPoll.Add_Tick({
    $st = & $script:HealthModule { @(($script:AgSync -and -not $script:AgSync.Done), $chStatus.Text) }
    $El.AgStatus.Text = $st[1]
    if (-not $st[0]) { $script:AgPoll.Stop(); $El.AgBusy.Visibility = 'Collapsed'; $El.AgRead.IsEnabled = $true }
})
$El.AgRead.Add_Click({
    Sync-AgForm -ToModule
    & $script:HealthModule { Start-AgRead }
    $El.AgStatus.Text = & $script:HealthModule { $chStatus.Text }
    if (& $script:HealthModule { $script:AgSync -and -not $script:AgSync.Done }) { $El.AgBusy.Visibility = 'Visible'; $El.AgRead.IsEnabled = $false; $script:AgPoll.Start() }
})
$El.AgRunAs.Add_Click({ & $script:HealthModule { & $script:ChRunAs }; Sync-AgForm })
foreach ($t in 'AgPolicy', 'AgInv') { $El[$t].Add_LostFocus({ Sync-AgForm -ToModule }) }
$El.AgFind.Add_TextChanged({ Update-HealthAgents })
$El.AgProblemsOnly.Add_Click({ Update-HealthAgents })
$El.AgLive.Add_Click({ & $script:HealthModule { param($n) Send-AgToLive $n } @(Get-AgViewTargets | Where-Object IsClient | ForEach-Object Name); Show-HealthView })
$El.AgPorts.Add_Click({ & $script:HealthModule { param($n) Send-AgToPorts $n } @(Get-AgViewTargets | ForEach-Object Name); Show-HealthView })
$El.AgCopy.Add_Click({
    $n = @(Get-AgViewTargets | ForEach-Object Name)
    if (-not $n.Count) { Show-Toast 'No machines with problems' '' 'good'; return }
    try { [Windows.Clipboard]::SetText($n -join "`r`n"); Show-Toast "$($n.Count) name(s) copied" '' 'good' } catch { Show-Toast 'Another program holds the clipboard' 'Try again.' 'warn' }
})
$El.AgExport.Add_Click({ & $script:HealthModule { Export-AgReport }; $El.AgStatus.Text = & $script:HealthModule { $chStatus.Text } })
function Initialize-Health {
    if ($null -ne $script:HealthModule) { return }
    try {
        $panel = New-Object Windows.Forms.Panel -Property @{ Dock = 'Fill'; BackColor = [Drawing.Color]::White }
        $El.HealthHost.Child = $panel
        $script:HealthModule = New-Module -Name CptHealthModern -ArgumentList (Join-Path $Root 'ClientHealth-GUI.ps1'), $panel -ScriptBlock { param($Path, $Page) . $Path -HostPage $Page }
        [void](Set-UiScale $panel); Set-ModernTheme $panel
        # The tab headers of that screen are the chips above it here.
        & $script:HealthModule { $chTabs.Appearance = 'FlatButtons'; $chTabs.SizeMode = 'Fixed'; $chTabs.ItemSize = New-Object Drawing.Size(0, 1) }
        Sync-AgForm
        # Opening the Port check tab by hand lights up its menu item (and back).
        & $script:HealthModule { param($h) $chTabs.Add_SelectedIndexChanged($h) } {
            $n = if ((& $script:HealthModule { $chTabs.SelectedIndex }) -eq 2) { 'NavHealthPorts' } else { 'NavHealth' }
            if ($script:CurrentNav -in 'NavHealth', 'NavHealthPorts' -and $script:CurrentNav -ne $n) { $script:CurrentNav = $n; $El[$n].IsChecked = $true }
            Show-HealthView
        }
        & $script:HealthModule { param($h) $script:AgHook = $h } { Update-HealthStrip; Update-HealthAgents }
        & $script:HealthModule { param($h) $script:ChHook = $h } { if ($El.HealthLive.Visibility -eq 'Visible') { Update-HealthLive } }
        & $script:HealthModule { param($h) $script:PtHook = $h } { if ($El.HealthPorts.Visibility -eq 'Visible') { Update-HealthPorts } }
        # Progress of a running port check (its own timer only writes the status line).
        $script:PortPoll = New-Object Windows.Threading.DispatcherTimer -Property @{ Interval = [TimeSpan]::FromMilliseconds(400) }
        $script:PortPoll.Add_Tick({ if ($El.HealthPorts.Visibility -eq 'Visible' -and (& $script:HealthModule { [bool]($script:PtSync -and -not $script:PtSync.Done) })) { Update-HealthPorts } elseif ($El.HealthLive.Visibility -eq 'Visible') { $El.LiveStatus.Text = & $script:HealthModule { $chStatus.Text } } })
        $script:PortPoll.Start()
        Update-HealthAgents
    } catch {
        $script:HealthModule = $false
        $El.HealthHost.Child = New-Object Windows.Forms.Label -Property @{ Dock = 'Fill'; ForeColor = 'Red'; Padding = '20,20,20,20'
            Text = "The SCCM client health section could not be loaded here:`n$($_.Exception.Message)`n`nYou can still open it on its own with CustomizedPatchingTool-ClientHealth.cmd." }
    }
}
# Graphic in the header: the agents read from SCCM, healthy or not.
function Update-HealthStrip {
    $c = $null
    if ($script:HealthModule) { try { $c = & $script:HealthModule { if (@($script:AgRows).Count) { Get-SccmAgentCounts $script:AgRows | Add-Member -NotePropertyName Warn -NotePropertyValue @($script:AgRows | Where-Object Level -eq 'Warn').Count -PassThru } } } catch { } }
    $El.HealthStrip.Visibility = if ($c -and $c.Total) { 'Visible' } else { 'Collapsed' }
    if (-not ($c -and $c.Total)) { return }
    $parts = @(@(@('no agent', $c.NoAgent), @('inactive', $c.Inactive), @('check failed', $c.CheckFailed), @('stale', $c.Stale), @('old version', $c.OldVersion)) | Where-Object { $_[1] } | ForEach-Object { "$($_[1]) $($_[0])" })
    Update-StackBar $El.HealthStrip @(@('good', 'Healthy', $c.Healthy), @('warn', 'Warning', $c.Warn), @('bad', 'Needs a fix', ($c.Problems - $c.Warn))) "$($c.Total) device(s)$(if ($parts) { ': ' + ($parts -join ', ') })"
}
function Invoke-Sccm([scriptblock]$Block, [object[]]$ArgList = @()) {
    if (-not (Initialize-Sccm)) { Show-Toast 'The SCCM screen is not available' $script:SccmError 'bad'; return }
    try { & $script:SccmModule $Block @ArgList } catch { Show-Toast 'That did not work' $_.Exception.Message 'bad' }
    Update-SccmBadge
}
# Folders changed on the SCCM screen come back to the settings here.
function Read-FromSccm {
    if (-not $script:SccmModule) { return }
    try {
        $p = @(& $script:SccmModule { try { Save-Cfg } catch { }; $txtDl.Text; $txtLogDir.Text })
        if ($p[0] -and $p[0] -ne $El.SetTarget.Text) { $El.SetTarget.Text = $p[0] }
        if ($p.Count -gt 1 -and $p[1] -ne $El.SetLog.Text) { $El.SetLog.Text = $p[1] }
    } catch { }
}
function Update-SccmBadge {
    $st = $null
    if ($script:SccmModule) { try { $st = & $script:SccmModule { [pscustomobject]@{ Server = [string]$cfg.Server; Site = [string]$cfg.SiteCode; Loaded = [bool]$script:Lists } } } catch { } }
    if ($st -and $st.Loaded) { $El.SccmDot.Fill = ConvertTo-Brush '#2E7D32'; $El.SccmText.Text = "SCCM: $($st.Server) ($($st.Site))" }
    elseif ($st -and $st.Server) { $El.SccmDot.Fill = ConvertTo-Brush '#EF6C00'; $El.SccmText.Text = "SCCM: $($st.Server), lists not loaded" }
    else { $El.SccmDot.Fill = ConvertTo-Brush '#9AA0A6'; $El.SccmText.Text = 'SCCM: not connected' }
    $El.SccmText.ToolTip = 'Connect and load the lists on the Publish to SCCM page.'
}

# ---------------------------------------------------------------- Publish to SCCM: the modern page
# The SCCM screen (SccmPublisher-GUI.ps1) still does the work: its rows, settings and buttons live in the hidden
# host below the page. This page shows them (read every 600 ms while it is open) and writes every change back.
$script:PubSig = ''; $script:PubAll = @(); $script:PubSync = $false; $script:PubState = $null
function Get-PubState {
    & $script:SccmModule {
        $hasDet = $grid.Columns.Contains('Detection')
        $rows = foreach ($r in $grid.Rows) {
            $d = if ($hasDet) { $r.Cells['Detection'] } else { $null }; $res = $r.Cells['Result']; $f = $res.Tag
            [pscustomobject]@{ Key = [string]$r.Tag; Publish = ($r.Cells['Publish'].Value -eq $true); Product = [string]$r.Cells['Product'].Value
                Downloaded = [string]$r.Cells['Downloaded'].Value; InSccm = [string]$r.Cells['InSccm'].Value; Status = [string]$r.Cells['Status'].Value
                Detection = $(if ($d) { [string]$d.Value } else { '' }); DetTip = $(if ($d) { [string]$d.ToolTipText } else { '' }); DetLevel = $(if ($d) { [string]$d.Tag } else { '' })
                AppName = [string]$r.Cells['AppName'].Value; Mode = [string]$r.Cells['Mode'].Value; SourceApp = [string]$r.Cells['SourceApp'].Value
                Supersede = ($r.Cells['Supersede'].Value -eq $true); Collection = [string]$r.Cells['Collection'].Value; Purpose = [string]$r.Cells['Purpose'].Value
                Folder = [string]$r.Cells['Folder'].Value; Result = [string]$res.Value; ResTip = [string]$res.ToolTipText
                Failed = [bool]$f; Reason = $(if ($f) { [string]$f.Reason } else { '' }); Fix = $(if ($f) { [string]$f.Fix } else { '' }); Detail = $(if ($f) { [string]$f.Detail } else { '' }) }
        }
        $fc = $lblChip.ForeColor.ToArgb()
        $chip = if ($fc -eq [Drawing.Color]::FromArgb(15, 123, 63).ToArgb()) { 'good' } elseif ($fc -eq [Drawing.Color]::FromArgb(196, 43, 28).ToArgb()) { 'bad' } elseif ($fc -eq [Drawing.Color]::FromArgb(154, 103, 0).ToArgb()) { 'warn' } else { 'none' }
        [pscustomobject]@{
            Rows = @($rows); Chip = [string]$lblChip.Text; ChipKind = $chip
            Profiles = @($cmbProfileTop.Items | ForEach-Object { [string]$_ }); ProfileIndex = $cmbProfileTop.SelectedIndex
            Plan = [string]$lblPlan.Text; RunText = [string]$btnRun.Text; Option = (Get-Option); CanRun = $btnRun.Enabled; CanCancel = $btnCancel.Enabled
            Overall = [string]$lblOverall.Text; OverallValue = $barOverall.Value; OverallMax = $barOverall.Maximum
            Current = [string]$lblCurrent.Text; CurrentValue = $barCurrent.Value; CurrentBusy = ($barCurrent.Style -eq 'Marquee')
            Avail = ($dtAvail.Date.Value.Date + $dtAvail.Time.Value.TimeOfDay); AvailAsap = $dtAvail.Asap.Checked
            Dead = ($dtDeadline.Date.Value.Date + $dtDeadline.Time.Value.TimeOfDay); DeadAsap = $dtDeadline.Asap.Checked; When = [bool]$dtAvail.On
            Notify = @($cmbNotify.Items | ForEach-Object { [string]$_ }); NotifyIndex = $cmbNotify.SelectedIndex
            Folders = @($cmbFolder.Items | ForEach-Object { [string]$_ }); Folder = [string]$cmbFolder.Text
            NoReboot = $chkNoReboot.Checked; Extra = [string]$lblExtra2.Text
        }
    }
}
function Get-PubStatusKind([string]$Status) { switch ($Status) { 'Up to date' { 'good' } 'Update available' { 'warn' } 'New in SCCM' { 'info' } 'Downloaded' { 'info' } default { 'none' } } }
# Writes one setting of some rows back to the SCCM screen (its CellValueChanged keeps the plan and status right).
function Set-PubCells([string[]]$Keys, [string]$Name, $Value) {
    if (-not $script:SccmModule) { return }
    & $script:SccmModule { param($k, $n, $v) $grid.EndEdit() | Out-Null; foreach ($r in $grid.Rows) { if ($k -contains [string]$r.Tag) { $r.Cells[$n].Value = $v } } } $Keys $Name $Value
}
# The rows shown: the filter chips and the search box.
function Update-PubGrid {
    $f = @('PubFAll', 'PubFUpd', 'PubFNotDl', 'PubFTicked' | Where-Object { $El[$_].IsChecked } | ForEach-Object { $El[$_].Tag })[0]
    $q = $El.PubFind.Text.Trim()
    $rows = @($(foreach ($r in $script:PubAll) {
        $ok = switch ($f) { 'Update' { $r.Status -in 'Update available', 'New in SCCM' } 'NotDl' { $r.Status -eq 'Not downloaded' } 'Ticked' { $r.Publish } default { $true } }
        if ($ok -and $q) { $ok = $r.Product -like "*$q*" -or $r.AppName -like "*$q*" -or $r.Collection -like "*$q*" }
        if (-not $ok) { continue }
        $o = $r.PSObject.Copy()
        Set-Pill $o $(if ($r.Status) { $r.Status } else { '-' }) (Get-PubStatusKind $r.Status)
        $dk = switch ($r.DetLevel) { 'Ok' { 'good' } 'Warn' { 'warn' } 'Bad' { 'bad' } default { 'info' } }
        $dc = Get-PillColor $dk
        $o | Add-Member -NotePropertyName DetBg -NotePropertyValue $dc[0] -Force; $o | Add-Member -NotePropertyName DetFg -NotePropertyValue $dc[1] -Force
        $rk = if ($r.Failed -or $r.Result -like 'FAILED*') { 'bad' } elseif ($r.Result -eq 'Published') { 'good' } elseif ($r.Result) { 'info' } else { '' }
        $rc = if ($rk) { Get-PillColor $rk } else { @('Transparent', 'Transparent') }
        $o | Add-Member -NotePropertyName ResBg -NotePropertyValue $rc[0] -Force; $o | Add-Member -NotePropertyName ResFg -NotePropertyValue $rc[1] -Force
        $o | Add-Member -NotePropertyName SupersedeText -NotePropertyValue $(if ($r.Supersede) { 'Yes' } else { 'No' }) -Force
        if (-not $o.DetTip) { $o.DetTip = $null }; if (-not $o.ResTip) { $o.ResTip = $null }
        $o
    }))
    $script:PubShown = $rows
    $El.PubGrid.ItemsSource = $rows
    $script:PubSync = $true
    $El.PubPickAll.IsChecked = [bool]$rows -and -not @($rows | Where-Object { -not $_.Publish })
    $script:PubSync = $false
}
function Set-PubCombo($Box, [string[]]$Items) {
    $have = @($Box.Items | ForEach-Object { [string]$_ })
    if (($have -join "`n") -ne ($Items -join "`n")) { $Box.Items.Clear(); foreach ($i in $Items) { [void]$Box.Items.Add($i) } }
}
function Set-PubWhen($Date, $Time, $Asap, [datetime]$Value, [bool]$IsAsap, [bool]$On) {
    if (-not $Date.IsKeyboardFocusWithin -and $Date.SelectedDate -ne $Value.Date) { $Date.SelectedDate = $Value.Date }
    if (-not $Time.IsKeyboardFocusWithin) { $t = $Value.ToString('HH:mm'); if ($Time.Text -ne $t) { $Time.Text = $t } }
    if ($Asap.IsChecked -ne $IsAsap) { $Asap.IsChecked = $IsAsap }
    $Asap.IsEnabled = $On; $Date.IsEnabled = $On -and -not $IsAsap; $Time.IsEnabled = $Date.IsEnabled
}
# Reads the SCCM screen and shows it here. Only what changed is redrawn.
function Update-PubPage([switch]$Force) {
    if (-not $script:SccmModule) { return }
    try { $s = Get-PubState } catch { return }
    $script:PubState = $s
    $script:PubSync = $true
    try {
        $sig = (@($s.Rows | ForEach-Object { "$($_.Key)|$($_.Publish)|$($_.Downloaded)|$($_.InSccm)|$($_.Status)|$($_.Detection)|$($_.DetLevel)|$($_.AppName)|$($_.Mode)|$($_.SourceApp)|$($_.Supersede)|$($_.Collection)|$($_.Purpose)|$($_.Folder)|$($_.Result)|$($_.Failed)" }) -join "`n") + "|$script:IsDark"
        if ($Force -or $sig -ne $script:PubSig) { $script:PubSig = $sig; $script:PubAll = @($s.Rows); $script:PubSync = $false; Update-PubGrid; $script:PubSync = $true }
        $n = @{ good = 0; warn = 0; info = 0; none = 0 }; foreach ($r in $s.Rows) { $n[(Get-PubStatusKind $r.Status)]++ }
        $t = @($s.Rows | Where-Object Publish).Count
        Update-StackBar $El.PubStrip @(@('good', 'Up to date', $n.good), @('warn', 'Update available', $n.warn), @('info', 'Ready to create', $n.info), @('none', 'Not downloaded', $n.none)) "$(@($s.Rows).Count) apps, $t ticked"
        $c = Get-PillColor $s.ChipKind
        $El.PubChip.Background = ConvertTo-Brush $c[0]; $El.PubChipText.Foreground = ConvertTo-Brush $c[1]; $El.PubChipDot.Fill = ConvertTo-Brush $c[1]
        $El.PubChipText.Text = $s.Chip; $El.PubChip.ToolTip = $s.Chip
        Set-PubCombo $El.PubProfile $s.Profiles
        if ($El.PubProfile.SelectedIndex -ne $s.ProfileIndex) { $El.PubProfile.SelectedIndex = $s.ProfileIndex }
        $El.PubPlan.Text = $s.Plan; $El.PubRun.Content = $s.RunText
        $El.PubRun.IsEnabled = $s.CanRun; $El.PubPre.IsEnabled = $s.CanRun; $El.PubCancel.IsEnabled = $s.CanCancel
        $o = $El["PubOpt$($s.Option)"]; if ($o -and -not $o.IsChecked) { $o.IsChecked = $true }
        $El.PubOverallText.Text = if ($s.Overall) { $s.Overall } else { 'Overall' }
        $El.PubOverall.Maximum = [Math]::Max(1, $s.OverallMax); Set-ProgressValue $El.PubOverall $s.OverallValue
        $El.PubCurrentText.Text = if ($s.Current) { $s.Current } else { 'Ready' }; $El.PubCurrentText.ToolTip = $El.PubCurrentText.Text
        $El.PubCurrent.IsIndeterminate = $s.CurrentBusy; if (-not $s.CurrentBusy) { Set-ProgressValue $El.PubCurrent $s.CurrentValue }
        Set-PubWhen $El.PubAvailDate $El.PubAvailTime $El.PubAvailAsap $s.Avail $s.AvailAsap $s.When
        Set-PubWhen $El.PubDeadDate $El.PubDeadTime $El.PubDeadAsap $s.Dead $s.DeadAsap $s.When
        Set-PubCombo $El.PubNotify $s.Notify
        if ($El.PubNotify.SelectedIndex -ne $s.NotifyIndex) { $El.PubNotify.SelectedIndex = $s.NotifyIndex }
        if (-not $El.PubFolder.IsKeyboardFocusWithin -and -not $El.PubFolder.IsDropDownOpen) { Set-PubCombo $El.PubFolder $s.Folders; if ($El.PubFolder.Text -ne $s.Folder) { $El.PubFolder.Text = $s.Folder } }
        if ($El.PubNoReboot.IsChecked -ne $s.NoReboot) { $El.PubNoReboot.IsChecked = $s.NoReboot }
        $El.PubExtra.Text = $s.Extra; $El.PubExtra.Visibility = if ($s.Extra) { 'Visible' } else { 'Collapsed' }
    } finally { $script:PubSync = $false }
}
$script:PubTimer = New-Object Windows.Threading.DispatcherTimer -Property @{ Interval = [TimeSpan]::FromMilliseconds(600) }
$script:PubTimer.Add_Tick({ if ($El.PagePublish.Visibility -eq 'Visible' -and $script:SccmModule -and $win.WindowState -ne 'Minimized') { Update-PubPage } })
$El.PubFind.Add_TextChanged({ Update-PubGrid })
foreach ($c in 'PubFAll', 'PubFUpd', 'PubFNotDl', 'PubFTicked') { $El[$c].Add_Checked({ if (-not $script:PubSync) { Update-PubGrid } }) }
# Tick boxes: one row, or every row shown (the header box).
$El.PubGrid.AddHandler([Windows.Controls.Primitives.ButtonBase]::ClickEvent, [Windows.RoutedEventHandler]{
    param($s, $e)
    $cb = $e.OriginalSource
    if ($cb -isnot [Windows.Controls.CheckBox]) { return }
    if ($cb.Tag -eq 'pubpick' -and $cb.DataContext) { Set-PubCells @($cb.DataContext.Key) 'Publish' ([bool]$cb.IsChecked) }
    elseif ($cb.Tag -eq 'puball') { Set-PubCells @($script:PubShown | ForEach-Object Key) 'Publish' ([bool]$cb.IsChecked) }
    else { return }
    Update-PubPage
})
function Find-PubParent($From, [scriptblock]$Test) {
    $d = $From
    while ($d) {
        if (& $Test $d) { return $d }
        $d = if ($d -is [Windows.Media.Visual] -or $d -is [Windows.Media.Media3D.Visual3D]) { [Windows.Media.VisualTreeHelper]::GetParent($d) } else { [Windows.LogicalTreeHelper]::GetParent($d) }
    }
    $null
}
# One click on a Detection cell: its own window (how SCCM finds the app, preview, test on devices).
function Show-PubDetection([string]$Key) {
    Invoke-Sccm { param($k) $r = @($grid.Rows | Where-Object { [string]$_.Tag -eq $k })[0]; if ($r) { Show-DetectionDialog $r } } @($Key)
    Update-PubPage
}
$El.PubGrid.AddHandler([Windows.UIElement]::MouseLeftButtonUpEvent, [Windows.Input.MouseButtonEventHandler]{
    param($s, $e)
    $b = Find-PubParent $e.OriginalSource { param($x) $x -is [Windows.FrameworkElement] -and $x.Tag -eq 'pubdet' }
    if ($b -and $b.DataContext) { $script:PubDetKey = $b.DataContext.Key; $e.Handled = $true; [void]$win.Dispatcher.BeginInvoke([Action]{ Show-PubDetection $script:PubDetKey }) }
}, $true)
# Double-click: why a row failed, or its package settings.
$El.PubGrid.Add_MouseDoubleClick({
    param($s, $e)
    $cell = Find-PubParent $e.OriginalSource { param($x) $x -is [Windows.Controls.DataGridCell] }
    if (-not $cell -or -not $cell.DataContext -or -not $cell.DataContext.PSObject.Properties['Key']) { return }
    $row = $cell.DataContext; $h = [string]$cell.Column.Header
    if ($cell.Column.DisplayIndex -eq 0 -or $h -like 'Detection*') { return }
    if ($h -eq 'Result' -and $row.Failed) { Show-Message "Why it failed:`n$($row.Reason)`n`nWhat to do:`n$($row.Fix)`n`nTechnical details:`n$($row.Detail)" "$($row.Product) failed" 'Warning'; return }
    Show-PubRowEditor $row
})
# A small modern window over this one, with the theme of the main window.
function New-PubWindow([string]$Title, [string]$Glyph, [string]$Heading, [string]$Sub, [double]$Width = 560) {
    $w = New-Object Windows.Window -Property @{ Title = $Title; Width = $Width; SizeToContent = 'Height'; WindowStartupLocation = 'CenterOwner'; ResizeMode = 'NoResize'; ShowInTaskbar = $false; FontFamily = 'Segoe UI'; FontSize = 13 }
    try { $w.Resources = $win.Resources } catch { $w.Resources.MergedDictionaries.Add($win.Resources) }
    try { $w.Owner = $win } catch { }
    $w.SetResourceReference([Windows.Controls.Control]::BackgroundProperty, 'Bg'); $w.SetResourceReference([Windows.Controls.Control]::ForegroundProperty, 'Text')
    $root = New-Object Windows.Controls.DockPanel -Property @{ LastChildFill = $true }
    $root.SetResourceReference([Windows.Controls.Panel]::BackgroundProperty, 'Bg')
    $pad = New-Object Windows.Controls.DockPanel -Property @{ Margin = '20,18,20,18'; LastChildFill = $true }; [void]$root.Children.Add($pad)
    $hd = New-Object Windows.Controls.StackPanel -Property @{ Orientation = 'Horizontal'; Margin = '0,0,0,14' }
    [Windows.Controls.DockPanel]::SetDock($hd, 'Top')
    $ic = New-Object Windows.Controls.Border -Property @{ Width = 36; Height = 36; CornerRadius = 10; Margin = '0,0,12,0'; VerticalAlignment = 'Top' }
    $ic.SetResourceReference([Windows.Controls.Border]::BackgroundProperty, 'AccentSoft')
    $gt = New-Object Windows.Controls.TextBlock -Property @{ Text = $Glyph; FontFamily = 'Segoe MDL2 Assets'; FontSize = 16; HorizontalAlignment = 'Center'; VerticalAlignment = 'Center' }
    $gt.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty, 'Accent'); $ic.Child = $gt
    $tx = New-Object Windows.Controls.StackPanel
    $h1 = New-Object Windows.Controls.TextBlock -Property @{ Text = $Heading; FontSize = 18; FontWeight = 'SemiBold'; TextWrapping = 'Wrap' }
    [void]$tx.Children.Add($h1)
    if ($Sub) { $sb = New-Object Windows.Controls.TextBlock -Property @{ Text = $Sub; FontSize = 12; TextWrapping = 'Wrap'; Margin = '0,2,0,0'; MaxWidth = ($Width - 110) }; $sb.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty, 'SubText'); [void]$tx.Children.Add($sb) }
    [void]$hd.Children.Add($ic); [void]$hd.Children.Add($tx); [void]$pad.Children.Add($hd)
    $btns = New-Object Windows.Controls.StackPanel -Property @{ Orientation = 'Horizontal'; HorizontalAlignment = 'Right'; Margin = '0,14,0,0' }
    [Windows.Controls.DockPanel]::SetDock($btns, 'Bottom'); [void]$pad.Children.Add($btns)
    $card = New-Object Windows.Controls.Border; $card.Style = $win.FindResource('Card')
    [void]$pad.Children.Add($card)
    $w.Content = $root
    $w.Add_Loaded({ param($s) Start-PageEntrance $s.Content })
    [pscustomobject]@{ W = $w; Card = $card; Buttons = $btns; Head = $h1 }
}
function Add-PubButton($P, [string]$Text, [switch]$Primary, [switch]$Cancel) {
    $b = New-Object Windows.Controls.Button -Property @{ Content = $Text; MinWidth = 96; Margin = '8,0,0,0' }
    if ($Primary) { $b.Style = $win.FindResource('Primary'); $b.IsDefault = $true }
    if ($Cancel) { $b.IsCancel = $true }
    [void]$P.Buttons.Children.Add($b); $b
}
# Double-click a row: its package settings (app name, how to create, existing app, supersede, collection, purpose, folder).
function Show-PubRowEditor($Row) {
    $lists = & $script:SccmModule { @{ Mode = @($colMode.Items | ForEach-Object { [string]$_ }); SourceApp = @($colSrc.Items | ForEach-Object { [string]$_ }); Collection = @($colCol.Items | ForEach-Object { [string]$_ }); Purpose = @($colPur.Items | ForEach-Object { [string]$_ }) } }
    $p = New-PubWindow "$($Row.Product): package settings" ([string][char]0xE90F) "$($Row.Product)" "Package settings in SCCM for this app. Used by options 1 and 2 and kept with the settings."
    $g = New-Object Windows.Controls.Grid
    [void]$g.ColumnDefinitions.Add((New-Object Windows.Controls.ColumnDefinition -Property @{ Width = '200' })); [void]$g.ColumnDefinitions.Add((New-Object Windows.Controls.ColumnDefinition))
    $boxes = [ordered]@{}; $i = 0
    foreach ($f in @(@('AppName', 'App name in SCCM (version is added)', 'Text'), @('Mode', 'How to create', 'List'), @('SourceApp', 'Existing app (copy from / supersede)', 'Combo'), @('Supersede', 'Supersede the existing app', 'Check'), @('Collection', 'Target collection (option 2)', 'Combo'), @('Purpose', 'Purpose', 'List'), @('Folder', 'Console folder (empty = default)', 'Text'))) {
        [void]$g.RowDefinitions.Add((New-Object Windows.Controls.RowDefinition -Property @{ Height = 'Auto' }))
        $l = New-Object Windows.Controls.TextBlock -Property @{ Text = $f[1]; VerticalAlignment = 'Center'; Margin = '0,0,12,10'; TextWrapping = 'Wrap'; FontSize = 12 }
        $l.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty, 'SubText')
        $v = $Row.($f[0])
        $b = switch ($f[2]) {
            'Text' { New-Object Windows.Controls.TextBox -Property @{ Text = [string]$v } }
            'Check' { New-Object Windows.Controls.CheckBox -Property @{ IsChecked = [bool]$v; VerticalAlignment = 'Center' } }
            default {
                $cb = New-Object Windows.Controls.ComboBox -Property @{ IsEditable = ($f[2] -eq 'Combo'); MaxDropDownHeight = 360 }
                foreach ($it in @($lists[$f[0]])) { if ($it -ne $null) { [void]$cb.Items.Add($it) } }
                if ($f[2] -eq 'List') { $cb.SelectedItem = [string]$v } else { $cb.Text = [string]$v }
                $cb
            }
        }
        $b.Margin = '0,0,0,10'
        [Windows.Controls.Grid]::SetRow($l, $i); [Windows.Controls.Grid]::SetRow($b, $i); [Windows.Controls.Grid]::SetColumn($b, 1)
        [void]$g.Children.Add($l); [void]$g.Children.Add($b); $boxes[$f[0]] = $b; $i++
    }
    $p.Card.Child = $g
    [void](Add-PubButton $p 'Cancel' -Cancel)
    $ok = Add-PubButton $p 'Save' -Primary
    $ok.Add_Click({ param($s) [Windows.Window]::GetWindow($s).DialogResult = $true })
    $r = if ($script:PubEditorProbe) { & $script:PubEditorProbe $p.W $boxes } else { $p.W.ShowDialog() }
    if ($r -eq $true) {
        $vals = @{}; foreach ($k in $boxes.Keys) { $b = $boxes[$k]; $vals[$k] = if ($b -is [Windows.Controls.CheckBox]) { [bool]$b.IsChecked } else { [string]$b.Text } }
        & $script:SccmModule { param($k, $vals)
            $grid.EndEdit() | Out-Null
            $row = @($grid.Rows | Where-Object { [string]$_.Tag -eq $k })[0]; if (-not $row) { return }
            foreach ($n in $vals.Keys) {
                $nv = $vals[$n]; $col = $grid.Columns[$n]
                if ($col -is [Windows.Forms.DataGridViewComboBoxColumn] -and $nv -and $col.Items -notcontains $nv) { [void]$col.Items.Add($nv) }
                $row.Cells[$n].Value = $nv
            }
        } $Row.Key $vals
        Update-PubPage -Force
    }
    $p.W.Close()
}
# Pre-flight: the same checks as the SCCM screen, shown here (nothing changes in SCCM).
function Show-PubPreFlight {
    if (-not (Initialize-Sccm)) { return }
    $res = @(& $script:SccmModule { $r = @(Get-PreFlight); $bad = @($r | Where-Object Level -eq 'Bad').Count; $warn = @($r | Where-Object Level -eq 'Warn').Count
        $script:PreFlightNote = "Pre-flight $(Get-Date -Format 'HH:mm'): $(@($r).Count - $bad - $warn) OK, $warn warning(s), $bad problem(s)."; Update-Plan; $r })
    $bad = @($res | Where-Object Level -eq 'Bad').Count; $warn = @($res | Where-Object Level -eq 'Warn').Count; $okN = $res.Count - $bad - $warn
    $p = New-PubWindow 'Pre-flight check' ([string][char]0xE9D5) $(if ($bad) { "$bad problem(s) to fix before you run" } elseif ($warn) { "Ready, with $warn warning(s)" } else { 'All checks passed: ready to run' }) 'Connection, account, source share, DP group, every ticked installer downloaded and signed, collections and deadline. Nothing was changed in SCCM.' 820
    $sp = New-Object Windows.Controls.StackPanel
    $strip = New-Object Windows.Controls.StackPanel -Property @{ Margin = '0,0,0,12' }; [void]$sp.Children.Add($strip)
    $dg = New-Object Windows.Controls.DataGrid -Property @{ MaxHeight = 380; IsReadOnly = $true; HeadersVisibility = 'Column'; AutoGenerateColumns = $false }
    $c1 = New-Object Windows.Controls.DataGridTemplateColumn -Property @{ Header = 'Result'; Width = 110; CellTemplate = $win.FindResource('StatusPill') }
    $c2 = New-Object Windows.Controls.DataGridTextColumn -Property @{ Header = 'Check'; Width = 200; Binding = (New-Object Windows.Data.Binding 'Check') }
    $c3 = New-Object Windows.Controls.DataGridTextColumn -Property @{ Header = 'Detail'; Width = (New-Object Windows.Controls.DataGridLength(1, 'Star')); Binding = (New-Object Windows.Data.Binding 'Detail') }
    foreach ($c in $c1, $c2, $c3) { $dg.Columns.Add($c) }
    $order = @{ Bad = 0; Warn = 1; Ok = 2 }
    $dg.ItemsSource = @(foreach ($r in @($res | Sort-Object { $order[[string]$_.Level] })) { $o = [pscustomobject]@{ Check = $r.Check; Detail = $r.Detail }; Set-Pill $o $(switch ($r.Level) { 'Bad' { 'Problem' } 'Warn' { 'Warning' } default { 'OK' } }) $(switch ($r.Level) { 'Bad' { 'bad' } 'Warn' { 'warn' } default { 'good' } }); $o })
    [void]$sp.Children.Add($dg); $p.Card.Child = $sp
    Update-StackBar $strip @(@('good', 'OK', $okN), @('warn', 'Warning', $warn), @('bad', 'Problem', $bad)) "$($res.Count) check(s)"
    if ($bad) { $p.Head.Foreground = ConvertTo-Brush (Get-PillColor 'bad')[1] } elseif ($warn) { $p.Head.Foreground = ConvertTo-Brush (Get-PillColor 'warn')[1] } else { $p.Head.Foreground = ConvertTo-Brush (Get-PillColor 'good')[1] }
    $cl = Add-PubButton $p 'Close' -Primary -Cancel; $cl.Add_Click({ param($s) [Windows.Window]::GetWindow($s).Close() })
    $script:PubPreRows = $res
    if ($script:PubEditorProbe) { [void](& $script:PubEditorProbe $p.W $null) } else { [void]$p.W.ShowDialog() }
    $p.W.Close()
    Update-PubPage
}
# Settings on the right: written back to the SCCM screen as they change.
function Read-PubTime($Date, $Time, [datetime]$Old) {
    $d = if ($Date.SelectedDate) { ([datetime]$Date.SelectedDate).Date } else { $Old.Date }
    $t = $Old.TimeOfDay; try { $t = ([datetime]::ParseExact($Time.Text.Trim(), 'H:mm', [Globalization.CultureInfo]::InvariantCulture)).TimeOfDay } catch { }
    $d + $t
}
function Write-PubSchedule {
    if ($script:PubSync -or -not $script:SccmModule -or -not $script:PubState) { return }
    $a = Read-PubTime $El.PubAvailDate $El.PubAvailTime $script:PubState.Avail; $d = Read-PubTime $El.PubDeadDate $El.PubDeadTime $script:PubState.Dead
    & $script:SccmModule { param($a, $aa, $d, $da) $dtAvail.Value = $a; $dtAvail.Asap.Checked = $aa; $dtDeadline.Value = $d; $dtDeadline.Asap.Checked = $da } $a ([bool]$El.PubAvailAsap.IsChecked) $d ([bool]$El.PubDeadAsap.IsChecked)
    Update-PubPage
}
foreach ($c in 'PubAvailDate', 'PubDeadDate') { $El[$c].Add_SelectedDateChanged({ Write-PubSchedule }) }
foreach ($c in 'PubAvailTime', 'PubDeadTime') { $El[$c].Add_LostFocus({ Write-PubSchedule }) }
foreach ($c in 'PubAvailAsap', 'PubDeadAsap') { $El[$c].Add_Click({ Write-PubSchedule }) }
foreach ($c in 'PubD1', 'PubD3', 'PubD7') {
    $El[$c].Add_Click({ param($s) if ($script:SccmModule) { & $script:SccmModule { param($n) $dtDeadline.Asap.Checked = $false; $dtDeadline.Value = $dtAvail.Value.AddDays($n) } ([int]$s.Tag); Update-PubPage } })
}
$El.PubNotify.Add_SelectionChanged({ if (-not $script:PubSync -and $script:SccmModule -and $El.PubNotify.SelectedIndex -ge 0) { & $script:SccmModule { param($i) $cmbNotify.SelectedIndex = $i } $El.PubNotify.SelectedIndex; Update-PubPage } })
function Write-PubFolder { if (-not $script:PubSync -and $script:SccmModule) { & $script:SccmModule { param($t) if ($cmbFolder.Text -ne $t) { $cmbFolder.Text = $t } } ([string]$El.PubFolder.Text) } }
$El.PubFolder.Add_LostFocus({ Write-PubFolder })
$El.PubFolder.Add_DropDownClosed({ Write-PubFolder })
$El.PubNoReboot.Add_Click({ if ($script:SccmModule) { & $script:SccmModule { param($v) $chkNoReboot.Checked = $v } ([bool]$El.PubNoReboot.IsChecked); Update-PubPage } })
$El.PubPilot.Add_Click({ Invoke-Sccm { Invoke-ButtonClick $btnRollouts } })
foreach ($c in 'PubOpt1', 'PubOpt2', 'PubOpt3') {
    $El[$c].Add_Checked({ param($s) if (-not $script:PubSync -and $script:SccmModule) { & $script:SccmModule { param($i) $script:OptButtons[$i - 1].Checked = $true } ([int]$s.Tag); Update-PubPage } })
}
$El.PubProfile.Add_SelectionChanged({ if (-not $script:PubSync -and $script:SccmModule -and $El.PubProfile.SelectedIndex -ge 0) { & $script:SccmModule { param($i) if ($cmbProfileTop.SelectedIndex -ne $i) { $cmbProfileTop.SelectedIndex = $i } } $El.PubProfile.SelectedIndex; Update-PubPage -Force } })
$El.PubConn.Add_Click({ Invoke-Sccm { Show-ConnectionDialog }; Update-PubPage -Force })
$El.PubSync.Add_Click({ Invoke-Sccm { Invoke-ButtonClick $btnSync; Update-AllStatus }; Update-PubPage -Force; Show-Toast 'Synced with the downloads' 'The downloaded versions were read again.' 'good' })
$El.PubRun.Add_Click({ Write-PubFolder; Invoke-Sccm { Invoke-ButtonClick $btnRun }; Update-PubPage -Force })
$El.PubPre.Add_Click({ Write-PubFolder; Show-PubPreFlight })
$El.PubCancel.Add_Click({ Invoke-Sccm { Invoke-ButtonClick $btnCancel }; Update-PubPage })
$El.PubSave.Add_Click({ Write-PubFolder; Invoke-Sccm { Invoke-ButtonClick $btnSave }; Show-Toast 'Settings saved' 'Publish to SCCM settings are saved.' 'good' })
# Columns: show the rarely used ones (app name, existing app, supersede, console folder).
$script:PubColMenu = New-Object Windows.Controls.ContextMenu
foreach ($col in @($El.PubGrid.Columns | Select-Object -Skip 1)) {
    $h = [string]$col.Header; if ($h -eq 'Product') { continue }
    $mi = New-Object Windows.Controls.MenuItem -Property @{ Header = $h; IsCheckable = $true; IsChecked = ($col.Visibility -eq 'Visible'); Tag = $col }
    $mi.Add_Click({ param($s) $s.Tag.Visibility = if ($s.IsChecked) { 'Visible' } else { 'Collapsed' } })
    [void]$script:PubColMenu.Items.Add($mi)
}
$El.PubCols.Add_Click({ $script:PubColMenu.PlacementTarget = $El.PubCols; $script:PubColMenu.Placement = 'Bottom'; $script:PubColMenu.IsOpen = $true })

# Pages that open the tool's windows: title, text, buttons, cards, an optional table and the steps.
function New-Card([string]$Label, [string]$Value, [string]$Sub) {
    $b = New-Object Windows.Controls.Border -Property @{ Margin = '0,0,12,12' }; $b.Style = $win.FindResource('Card')
    $sp = New-Object Windows.Controls.StackPanel
    [void]$sp.Children.Add((New-TextBlock $Label 'Sub'))
    $v = New-TextBlock '' '' 26; $v.FontWeight = 'SemiBold'; $v.Margin = '0,6,0,2'; [void]$sp.Children.Add($v); Set-CountUp $v $Value
    $bar = New-Object Windows.Controls.Border -Property @{ Width = 28; Height = 3; CornerRadius = 2; HorizontalAlignment = 'Left'; Margin = '0,0,0,8' }
    $bar.SetResourceReference([Windows.Controls.Border]::BackgroundProperty, 'Accent'); $sp.Children.Insert(0, $bar)
    if ($Sub) { [void]$sp.Children.Add((New-TextBlock $Sub 'Sub' 12)) }
    $b.Child = $sp; $b
}
function Set-ToolTable([string]$Title, $Columns, $Rows) {
    $g = $El.ToolGrid; $g.Columns.Clear()
    foreach ($c in $Columns) {
        if ($c[1] -eq 'pill') { $col = New-Object Windows.Controls.DataGridTemplateColumn -Property @{ Header = $c[0]; CellTemplate = $win.FindResource('StatusPill') } }
        elseif ($c[1] -eq 'sev') { $col = New-Object Windows.Controls.DataGridTemplateColumn -Property @{ Header = $c[0]; CellTemplate = $win.FindResource('SevPill') } }
        else { $col = New-Object Windows.Controls.DataGridTextColumn -Property @{ Header = $c[0]; Binding = (New-Object Windows.Data.Binding($c[1])) } }
        $col.Width = if ($c[2] -eq '*') { New-Object Windows.Controls.DataGridLength(1, 'Star') } else { New-Object Windows.Controls.DataGridLength([double]$c[2]) }
        $col.MinWidth = if ($c[2] -eq '*') { 150 } else { [double]$c[2] }   # a narrow window scrolls the table instead of squeezing the text
        $g.Columns.Add($col)
    }
    $script:ToolRows = @($Rows)
    $g.ItemsSource = @($script:ToolRows)
    $El.ToolTableTitle.Text = $Title
    $El.ToolTableCard.Visibility = if ($script:ToolRows) { 'Visible' } else { 'Collapsed' }
}
function Read-JsonFile([string]$Path) { if (Test-Path -LiteralPath $Path) { try { Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json } catch { $null } } }
$script:ToolPages = [ordered]@{
    NavScan = @{ Title = 'Version scan'; Sub = 'Find the devices in SCCM that still run an older version of an application you downloaded, then make a collection of them (fixed list or automatic) and deploy the new version to it.'
        Buttons = @(, @('Open Version scan...', { Invoke-Sccm { Show-VersionScanDialog } }, $true))
        Steps = @('Connect and load the lists on the Publish to SCCM page (once per session).', 'Open Version scan and pick an application: the tool reads the SCCM hardware inventory and shows each device with its installed version.', 'Red rows run an older version than the one downloaded. Leave servers out if you want.', 'Create a collection: a fixed list of these devices, or an automatic one (installed version lower than the latest).', 'Optionally create and deploy the package to that collection in the same step.') }
    NavDetect = @{ Title = 'Detection check'; Sub = 'How SCCM knows an application is installed. Most wrong installs and endless reinstalls come from a wrong detection method: find them, test them on a device and fix them.'
        Buttons = @(@('Open Detection check...', { Invoke-Sccm { Show-DetectionCheckDialog } }, $true), @('Choose detection per app (Publish to SCCM)', { Show-Page 'NavPublish' }, $false))
        Steps = @('Connect and load the lists on the Publish to SCCM page (once per session).', 'New packages: on Publish to SCCM, click the Detection cell of an app to choose the rule (MSI product code, file version, file exists, registry, Programs and Features or a script), fill it from the installer or from a device, and Test now on a device that has the app and one that does not.', 'Apps already in SCCM: open Detection check, read the apps (all or one console folder), and give a test device that has them.', 'Rows in red have a known problem (product code on a self-updating app, exact version, no version check, 32-bit path...). Not detected on the device = the rule is wrong for that app.', 'Tick the suggested fixes (or Change the selected... for your own rule) and Apply: only the detection method changes; the old rules are saved next to the log.') }
    NavStatus = @{ Title = 'Deployment status'; Sub = 'How each deployment is doing: installed, in progress, failed, with the failed devices and their error.'
        Buttons = @(, @('Open deployment status...', { Invoke-Sccm { Show-DeploymentStatusDialog } }, $true))
        Steps = @('Connect and load the lists on the Publish to SCCM page.', 'Open Deployment status and pick an application or a collection.', 'Failed devices are listed with the error message, ready to export to CSV.') }
    NavPilot = @{ Title = 'Pilot rollouts'; Sub = 'New versions go to a pilot collection first. After the waiting days, if the pilot is healthy, the tool promotes them to the target collections. Old versions can be retired.'
        Buttons = @(, @('Open pilot rollouts...', { Invoke-Sccm { Show-RolloutsDialog; Update-ExtraLabel } }, $true))
        Steps = @('Set the pilot collection, waiting days and allowed failure percentage in the SCCM screen''s settings.', 'Publish with option 2: each deployment goes to the pilot first and is added to this list.', 'Each scheduled run (or Check now) promotes healthy pilots and holds the others, with a report.') }
    NavMembers = @{ Title = 'Collection members'; Sub = 'Paste a list of server or PC names to add them to a collection, or remove them. Names that SCCM does not know are listed.'
        Buttons = @(, @('Open collection members...', { Invoke-Sccm { Show-CollectionMembersDialog } }, $true))
        Steps = @('Connect and load the lists on the Publish to SCCM page.', 'Pick the collection, paste the names (one per line, or from a text file).', 'Click Add or Remove. The result shows each name: added, already a member, or not found in SCCM.') }
    NavSccmLog = @{ Title = 'Sync and SCCM log'; Sub = 'Bring the downloaded versions into the Publish to SCCM list, and read the log of the SCCM work.'
        Buttons = @(@('Open log', { Invoke-Sccm { Invoke-ButtonClick $btnLog } }, $false), @('Sync with the download tab', { Invoke-Sccm { Invoke-ButtonClick $btnSync }; Show-Toast 'Synced' 'The Publish to SCCM list now shows what is in the downloads folder.' 'good' }, $true))
        Steps = @('Sync with the download tab: the Publish to SCCM list is filled from the downloads folder (done automatically each time you open Publish to SCCM).', 'Open log: the log file of the last SCCM run (connection, packages, deployments).') }
    NavVuln = @{ Title = 'Tenable remediation'; Sub = 'Import a Tenable report, review a fix for each vulnerability (built-in templates, your fix library, Microsoft lookup, an AI chat or AI with an API key), approve it, then remediate through SCCM with a pilot first. Host names and IP addresses never leave this PC.'
        Buttons = @(@('AI settings...', { Invoke-Sccm { Show-AiSettingsDialog }; Show-ToolPage 'NavVuln' }, $false), @('Open Tenable remediation...', { Invoke-Sccm { Show-VulnerabilitiesDialog }; Show-ToolPage 'NavVuln' }, $true))
        Steps = @('Tab 1: import the Tenable CSV. Only the vulnerability texts are used; the IP addresses stay on this PC.', 'For each vulnerability, read the detection and fix scripts, test the detection on this PC, then Approve fix (or Reject).', 'No fix yet? Find fix looks in free sources first (Microsoft, NVD, CISA, Tenable, web search), then free AI, then your AI API. Exploited vulnerabilities (CISA KEV) are listed first.', 'Tab 2: import the Excel list of affected servers, make a collection per vulnerability and run the fix on a pilot first, then on all.', 'Before and after: the detection runs again and shows what is fixed.') }
    NavScripts = @{ Title = 'SCCM Run Scripts'; Sub = 'A library of scripts (vulnerability fixes named like Tenable, CIS hardening settings, diagnostics and maintenance) plus your own. Each has detection, fix and rollback. Check and test it here, then publish it to SCCM Run Scripts and run it on one device first, then a collection.'
        Buttons = @(@('Describe a problem...', { Invoke-Sccm { Show-RunScriptsDialog @{ Tab = 1 } }; Show-ToolPage 'NavScripts' }, $false), @('Hardening pick-list...', { Invoke-Sccm { Show-RunScriptsDialog @{ Tab = 3 } }; Show-ToolPage 'NavScripts' }, $false), @('Open SCCM Run Scripts...', { Invoke-Sccm { Show-RunScriptsDialog }; Show-ToolPage 'NavScripts' }, $true))
        FlowTitle = 'From a script to SCCM, step by step'; FlowSub = 'Click Open SCCM Run Scripts (top right), then follow these steps in that window. Nothing runs on a server before step 4.'
        Flow = @(@('Pick a script', 'Tab 1 Library and run: find it by name, CVE or Tenable ID. Or tab 2: describe the problem. Or tab 4: tick CIS settings.'),
                 @('Check and test', 'Click Check scripts, then Test on this PC. Only the detection runs here; the fix never runs on your PC.'),
                 @('Create it in SCCM', 'Click Publish only: the script is created in SCCM (Software Library > Scripts). Tick Approve it to approve it too; if your SCCM does not let the author approve, another admin approves it there.'),
                 @('Run on one device', 'Run: Fix (only where needed), Devices: one test server name, then Publish and run.'),
                 @('Check the result', 'Tab 3 Results: Refresh from SCCM shows the exit code and output of each device (0 = done, 3010 = needs a restart).'),
                 @('Run on the collection', 'Pick the Collection, click Publish and run. Something wrong? Run: Rollback puts the old values back.'))
        Steps = @('Find a script in the library, or add your own (My scripts). Every script has detection, fix and rollback.', 'Check scripts and Test on this PC. The tool warns about risky commands and missing parts.', 'Publish to SCCM (create and approve), run on one device first, then on a collection.', 'Results: exit code and output per device, export to CSV, and AI explains a failure and suggests a corrected script.', 'Describe a problem: the library is searched first, then free sources, free AI and your AI API build the scripts.', 'Hardening pick-list: tick only the CIS settings you want; they become one script with detection, fix and rollback.') }
    NavSchedule = @{ Title = 'Schedule and alerts'; Sub = 'Run the tool unattended (daily, weekly or once): download what is new, optionally publish it to SCCM, write a report and send it by email or Teams.'
        Buttons = @(@('Open reports folder', { Open-Folder (Get-ReportsFolder) }, $false), @('Reports and alerts...', { Show-NotifyDialog; Show-ToolPage 'NavSchedule' }, $false), @('Change schedule...', { Show-ScheduleDialog; Show-ToolPage 'NavSchedule' }, $true))
        Steps = @('The schedule downloads the products ticked on the Third-party apps page (and the Windows updates if you tick that).', 'With "publish to SCCM", new versions are published with the SCCM screen''s saved settings.', 'Every run writes a report (HTML and CSV) to the Reports folder and sends the alerts set up in Reports and alerts.') }
}
function Show-ToolPage([string]$Nav) {
    $d = $script:ToolPages[$Nav]
    $El.ToolTitle.Text = $d.Title; $El.ToolSub.Text = $d.Sub
    $El.ToolButtons.Children.Clear()
    foreach ($b in $d.Buttons) { [void]$El.ToolButtons.Children.Add((New-Button $b[0] $b[1] -Primary:([bool]$b[2]))) }
    $El.ToolSteps.Children.Clear(); $i = 1
    foreach ($s in $d.Steps) { $t = New-TextBlock "$i.  $s" 'Sub'; $t.Margin = '0,3,0,3'; [void]$El.ToolSteps.Children.Add($t); $i++ }
    # A flow of numbered steps (cards with arrows), for pages where the order matters.
    $El.ToolFlow.Children.Clear()
    $El.ToolFlowCard.Visibility = if ($d.Flow) { 'Visible' } else { 'Collapsed' }
    if ($d.Flow) {
        $El.ToolFlowTitle.Text = $d.FlowTitle; $El.ToolFlowSub.Text = $d.FlowSub; $n = 0
        foreach ($f in $d.Flow) {
            $n++
            if ($n -gt 1) { $a = New-TextBlock ([string][char]0xE72A) ''; $a.FontFamily = 'Segoe MDL2 Assets'; $a.FontSize = 14; $a.VerticalAlignment = 'Center'; $a.Margin = '4,0,4,10'; $a.Foreground = $win.FindResource('SubText'); [void]$El.ToolFlow.Children.Add($a) }
            $box = New-Object Windows.Controls.Border -Property @{ Width = 190; MinHeight = 150; CornerRadius = 8; BorderThickness = 1; Padding = '12,10,12,10'; Margin = '0,0,0,10'; Tag = 'Rise' }
            $box.BorderBrush = $win.FindResource('Line'); $box.Background = $win.FindResource('AccentSoft')
            $sp = New-Object Windows.Controls.StackPanel
            $head = New-Object Windows.Controls.StackPanel -Property @{ Orientation = 'Horizontal' }
            $dot = New-Object Windows.Controls.Border -Property @{ Width = 24; Height = 24; CornerRadius = 12 }; $dot.Background = $win.FindResource('Accent')
            $num = New-TextBlock "$n" ''; $num.Foreground = 'White'; $num.FontWeight = 'Bold'; $num.HorizontalAlignment = 'Center'; $num.VerticalAlignment = 'Center'; $dot.Child = $num
            $tt = New-TextBlock $f[0] 'H2' 14; $tt.Margin = '8,0,0,0'; $tt.VerticalAlignment = 'Center'; $tt.Width = 130
            [void]$head.Children.Add($dot); [void]$head.Children.Add($tt); [void]$sp.Children.Add($head)
            $tx = New-TextBlock $f[1] 'Sub' 12; $tx.Margin = '0,8,0,0'; [void]$sp.Children.Add($tx)
            $box.Child = $sp; [void]$El.ToolFlow.Children.Add($box)
        }
    }
    $El.ToolCards.Children.Clear()
    $cards = @(); $table = $null
    switch ($Nav) {
        'NavPilot' {
            $ro = @((Read-JsonFile (Join-Path $script:CptData 'rollouts.json')).Rollouts | Where-Object { $_.App })
            $cards = @(@('Waiting', @($ro | Where-Object Status -eq 'Waiting').Count, 'in the pilot now'), @('Held', @($ro | Where-Object Status -eq 'Held').Count, 'need a look'), @('Promoted', @($ro | Where-Object Status -eq 'Promoted').Count, 'went to all targets'))
            $rows = foreach ($r in $ro) { $o = [pscustomobject]@{ App = $r.App; Pilot = $r.Pilot; Target = $r.Target; Note = $r.Note }; Set-Pill $o $r.Status $(switch ($r.Status) { 'Promoted' { 'good' } 'Held' { 'bad' } 'Waiting' { 'warn' } default { 'none' } }); $o }
            $table = @('Rollouts', @(@('Application', 'App', 220), @('Pilot', 'Pilot', 170), @('Target', 'Target', 170), @('Status', 'pill', 110), @('Note', 'Note', '*')), @($rows))
        }
        'NavVuln' {
            $st = Read-JsonFile (Join-Path $script:CptData 'vulnerabilities.json')
            $vs = @(if ($st) { $st.PSObject.Properties | ForEach-Object { $_.Value } })
            $lib = @(Get-ChildItem -LiteralPath (Join-Path $script:CptData 'fix-library') -Filter *.json -ErrorAction SilentlyContinue).Count
            $ai = Read-JsonFile (Join-Path $env:APPDATA 'CustomizedPatchingTool\ai-settings.json')
            $prov = if ($ai.Provider) { switch ($ai.Provider) { 'OpenAI' { 'ChatGPT' } 'Ollama' { 'Local AI (Ollama)' } default { $ai.Provider } } } else { 'Not set (optional)' }
            $cards = @(@('Approved fixes', @($vs | Where-Object Status -eq 'Approved').Count, "$(@($vs | Where-Object Status -eq 'Rejected').Count) rejected"), @('Your fix library', $lib, 'fixes reused automatically'), @('AI', $prov, 'Copy prompt works without any key'))
            $rows = foreach ($v in $vs) { $o = [pscustomobject]@{ Id = $v.PluginId; Name = $v.Name; By = "$($v.ApprovedBy) $($v.Approved)".Trim() }
                Set-Pill $o $v.Severity $(switch -Regex ($v.Severity) { 'Critical|High' { 'bad' } 'Medium' { 'warn' } default { 'none' } }) -Sev
                Set-Pill $o $v.Status $(if ($v.Status -eq 'Approved') { 'good' } elseif ($v.Status -eq 'Rejected') { 'none' } else { 'warn' }); $o }
            $table = @('Reviewed vulnerabilities', @(@('Plugin', 'Id', 80), @('Vulnerability', 'Name', '*'), @('Severity', 'sev', 110), @('Status', 'pill', 110), @('By', 'By', 230)), @($rows))
        }
        'NavDetect' {
            $dr = Read-JsonFile (Join-Path $script:CptData 'detection-rules.json')
            $all = @(if ($dr) { $dr.PSObject.Properties | ForEach-Object { [pscustomobject]@{ App = $_.Name; Rule = $_.Value } } })
            $own = @($all | Where-Object { $_.Rule.Type -and $_.Rule.Type -ne 'Auto' })
            $sc = $null; if ($script:SccmModule) { try { $sc = & $script:SccmModule { [pscustomobject]@{ Server = [string]$cfg.Server; Loaded = [bool]$script:Lists } } } catch { } }
            $cards = @(@('Apps with your own rule', $own.Count, 'chosen in the Detection column'), @('Tested on a device', @($all | Where-Object { $_.Rule.LastTest }).Count, 'with Test now'),
                       @('SCCM', $(if ($sc.Loaded) { 'Connected' } elseif ($sc.Server) { 'Not loaded' } else { 'Not connected' }), $(if ($sc.Server) { $sc.Server } else { 'Connect on the Publish to SCCM page' })))
        }
        'NavScripts' {
            $user = @(Get-ChildItem -LiteralPath (Join-Path $script:CptData 'script-library') -Filter *.json -ErrorAction SilentlyContinue).Count
            $all = '-'; if ($script:SccmModule) { try { $all = & $script:SccmModule { @(Get-ScriptLibrary).Count } } catch { } }
            $runs = @(try { (Get-Content -LiteralPath (Join-Path $script:CptData 'script-runs.json') -Raw -ErrorAction Stop | ConvertFrom-Json) } catch { })
            $cards = @(@('Scripts in the library', $all, 'built-in and yours'), @('Your scripts', $user, 'saved with versions'), @('Runs in SCCM', $runs.Count, 'see Results'))
        }
        'NavSchedule' {
            $sch = $null; try { $sch = Get-ToolSchedule $Root } catch { }
            $n = $null; try { $n = Get-NotifySettings } catch { }
            $when = if (-not $sch) { 'None' } else { switch ($sch.Kind) { 'Once' { 'Once' } 'Daily' { "Daily $($sch.At.ToString('HH:mm'))" } default { "Weekly $($sch.At.ToString('HH:mm'))" } } }
            $alerts = @(if ($n.EmailEnabled) { 'Email' }; if ($n.TeamsEnabled) { 'Teams' })
            $cards = @(@('Schedule', $when, $(if ($sch) { "$(if ($sch.Next) { "next $($sch.Next.ToString('yyyy-MM-dd HH:mm')), " })$($sch.LastResult)" } else { 'Not scheduled on this PC' })),
                       @('Alerts', $(if ($alerts) { $alerts -join ' + ' } else { 'Off' }), $(if ($n.OnlyWhenSomething) { 'only when something is new or failed' } else { 'after every scheduled run' })),
                       @('Publish to SCCM', $(if ($sch -and $sch.Publish) { 'Yes' } else { 'No' }), $(if ($sch -and $sch.WindowsUpdates) { 'with Windows updates' } else { 'third-party apps' })))
        }
        default {
            $dl = @(Get-ChildItem -LiteralPath $El.SetTarget.Text -Directory -ErrorAction SilentlyContinue | Where-Object Name -notin 'Logs', 'WindowsUpdates').Count
            $sc = $null; if ($script:SccmModule) { try { $sc = & $script:SccmModule { [pscustomobject]@{ Server = [string]$cfg.Server; Loaded = [bool]$script:Lists; Cols = @($script:Lists.Collections).Count } } } catch { } }
            $cards = @(@('SCCM', $(if ($sc.Loaded) { 'Connected' } elseif ($sc.Server) { 'Not loaded' } else { 'Not connected' }), $(if ($sc.Server) { $sc.Server } else { 'Connect on the Publish to SCCM page' })),
                       @('Collections', $(if ($sc.Loaded) { $sc.Cols } else { '-' }), 'loaded from SCCM'), @('Downloaded products', $dl, 'in the installers folder'))
        }
    }
    foreach ($c in $cards) { [void]$El.ToolCards.Children.Add((New-Card $c[0] ([string]$c[1]) $c[2])) }
    if ($table) { Set-ToolTable $table[0] $table[1] $table[2] } else { Set-ToolTable '' @() @() }
}

# ---------------------------------------------------------------- Windows updates page
$latestMonth = Get-LatestPatchMonth
$script:MonthValues = @($latestMonth) + @(1..5 | ForEach-Object { $latestMonth.AddMonths(-$_) })
# Patch Tuesday: one or more months (0 = the latest), kept as "months back" so "latest" stays the latest.
$script:WinMonthChecks = @()
$savedMonths = @(Get-PrefValue 'WinMonths' @(0) | ForEach-Object { [int]$_ })
for ($i = 0; $i -lt $script:MonthValues.Count; $i++) {
    $m = $script:MonthValues[$i]
    $txt = if ($i -eq 0) { "Latest: $($m.ToString('MMMM yyyy')) (Patch Tuesday $((Get-PatchTuesday $m).ToString('yyyy-MM-dd')))" } else { "$($m.ToString('MMMM yyyy')) (Patch Tuesday $((Get-PatchTuesday $m).ToString('yyyy-MM-dd')))" }
    $cb = New-Object Windows.Controls.CheckBox -Property @{ Content = $txt; Margin = '0,3'; IsChecked = ($savedMonths -contains $i); Tag = $i }
    [void]$El.WinMonthList.Children.Add($cb); $script:WinMonthChecks += $cb
}
if (-not @($script:WinMonthChecks | Where-Object IsChecked).Count) { $script:WinMonthChecks[0].IsChecked = $true }
$script:WinOsChecks = [ordered]@{}; $script:WinTypeChecks = [ordered]@{}; $script:WinProdChecks = [ordered]@{}
foreach ($k in $script:WinUpdOS.Keys) { $cb = New-Object Windows.Controls.CheckBox -Property @{ Content = $script:WinUpdOS[$k].Label; Margin = '0,3'; IsChecked = (@($settings.WinOS) -contains $k) }; [void]$El.WinOsList.Children.Add($cb); $script:WinOsChecks[$k] = $cb }
foreach ($k in $script:WinUpdTypes.Keys) { $cb = New-Object Windows.Controls.CheckBox -Property @{ Content = $script:WinUpdTypes[$k]; Margin = '0,3'; IsChecked = (@($settings.WinTypes) -contains $k) }; [void]$El.WinTypesList.Children.Add($cb); $script:WinTypeChecks[$k] = $cb }
foreach ($g in $script:WinUpdProducts.Keys) {
    $sp = New-Object Windows.Controls.StackPanel -Property @{ Width = 170; Margin = '0,0,10,6' }
    $h = New-TextBlock $g; $h.FontWeight = 'SemiBold'; $h.Margin = '0,0,0,4'; [void]$sp.Children.Add($h)
    foreach ($k in $script:WinUpdProducts[$g].Keys) { $cb = New-Object Windows.Controls.CheckBox -Property @{ Content = $script:WinUpdProducts[$g][$k]; Margin = '0,2'; IsChecked = (@($settings.WinProducts) -contains $k) }; [void]$sp.Children.Add($cb); $script:WinProdChecks[$k] = $cb }
    [void]$El.WinProdList.Children.Add($sp)
}
# Every product of the SCCM software update point (read when the Publish to SCCM screen connects,
# kept in sccm-products.json): a ticked one is looked up by name in the Microsoft Update Catalog.
$script:WinCatChecks = [ordered]@{}
$script:WinCatSaved = @(Get-PrefValue 'WinCatalog' @())
function Show-WinCatalog {
    $El.WinCatList.Children.Clear(); $script:WinCatChecks = [ordered]@{}
    $f = Join-Path $script:CptData 'sccm-products.json'; $all = @()
    if (Test-Path -LiteralPath $f) { try { $all = @(Get-Content -LiteralPath $f -Raw | ConvertFrom-Json) } catch { } }
    $q = $El.WinProdFind.Text.Trim()
    $shown = @($all | Where-Object { $_.Name -and ((-not $El.WinCatSyncedOnly.IsChecked) -or $_.Subscribed -or $script:WinCatSaved -contains $_.Name) -and (-not $q -or $_.Name -like "*$q*") })
    foreach ($p in $shown | Select-Object -First 400) {
        $cb = New-Object Windows.Controls.CheckBox -Property @{ Content = $p.Name; Width = 235; Margin = '0,2,0,2'; IsChecked = ($script:WinCatSaved -contains $p.Name); ToolTip = $p.Name }
        $cb.Add_Click({ param($s) $n = [string]$s.Content; if ($s.IsChecked) { $script:WinCatSaved = @($script:WinCatSaved + $n | Select-Object -Unique) } else { $script:WinCatSaved = @($script:WinCatSaved | Where-Object { $_ -ne $n }) }; Update-FilterButtons })
        [void]$El.WinCatList.Children.Add($cb); $script:WinCatChecks[$p.Name] = $cb
    }
    $El.WinCatInfo.Text = if (-not $all.Count) { 'Not loaded yet: connect on the Publish to SCCM page (or click Load from SCCM).' }
        else { "$($all.Count) products in SCCM, $(@($all | Where-Object Subscribed).Count) synchronized$(if ($q) { ", $($shown.Count) match '$q'" })$(if ($shown.Count -gt 400) { ' (first 400 shown, type to narrow)' })" }
}
# Search: built-in products and SCCM products whose name contains the text.
function Update-ProductFind {
    $q = $El.WinProdFind.Text.Trim()
    foreach ($sp in $El.WinProdList.Children) {
        $any = $false
        foreach ($c in @($sp.Children | Select-Object -Skip 1)) { $hit = (-not $q) -or ([string]$c.Content -like "*$q*") -or ([string]$sp.Children[0].Text -like "*$q*"); $c.Visibility = if ($hit) { 'Visible' } else { 'Collapsed' }; if ($hit) { $any = $true } }
        $sp.Visibility = if ($any) { 'Visible' } else { 'Collapsed' }
    }
    Show-WinCatalog
}
$El.WinProdFind.Add_TextChanged({ Update-ProductFind })
$El.WinCatSyncedOnly.Add_Click({ Show-WinCatalog })
$El.WinProdLoad.Add_Click({
    $El.WinProdPop.IsOpen = $false
    Show-Toast 'Loading from SCCM' 'Connecting on the Publish to SCCM page; the products list is read with the collections. Open Products again when it is connected.' 'info'
    Show-Page 'NavPublish'
    Invoke-Sccm { if (Test-Inputs $false) { Start-Background 'Test' @() } }
})
Show-WinCatalog
function Update-FilterButtons {
    $mc = @($script:WinMonthChecks | Where-Object IsChecked)
    $El.WinMonthBtn.Content = if ($mc.Count -eq 1 -and $mc[0].Tag -eq 0) { "Patch Tuesday: latest ($((Get-PatchTuesday $script:MonthValues[0]).ToString('yyyy-MM-dd')))" } elseif ($mc.Count -eq 1) { "Patch Tuesday: $($script:MonthValues[$mc[0].Tag].ToString('MMMM yyyy'))" } else { "Patch Tuesday ($($mc.Count) months)" }
    $El.WinOsBtn.Content = "Windows versions ($(@($script:WinOsChecks.Values | Where-Object IsChecked).Count))"
    $El.WinTypesBtn.Content = "Update types ($(@($script:WinTypeChecks.Values | Where-Object IsChecked).Count))"
    $El.WinProdBtn.Content = "Products ($(@($script:WinProdChecks.Values | Where-Object IsChecked).Count + @($script:WinCatSaved).Count))"
}
foreach ($pair in @(@('WinMonthBtn', 'WinMonthPop'), @('WinOsBtn', 'WinOsPop'), @('WinTypesBtn', 'WinTypesPop'), @('WinProdBtn', 'WinProdPop'), @('WinColsBtn', 'WinColsPop'))) {
    $btn = $El[$pair[0]]; $pop = $El[$pair[1]]; $btn.Tag = $pop; $pop.Tag = $btn
    $btn.Add_Click({ param($s) $s.Tag.IsOpen = [bool]$s.IsChecked })
    $pop.Add_Closed({ param($s) $s.Tag.IsChecked = $false; Update-FilterButtons })
}
Update-FilterButtons
$script:WinItems = @(); $script:WinRows = @()
function Get-WinSelection {
    $months = @($script:WinMonthChecks | Where-Object IsChecked | ForEach-Object { $script:MonthValues[[int]$_.Tag] })
    if (-not $months) { $months = @($script:MonthValues[0]) }
    [pscustomobject]@{
        OS = @($script:WinOsChecks.Keys | Where-Object { $script:WinOsChecks[$_].IsChecked })
        Types = @($script:WinTypeChecks.Keys | Where-Object { $script:WinTypeChecks[$_].IsChecked })
        Products = @(@($script:WinProdChecks.Keys | Where-Object { $script:WinProdChecks[$_].IsChecked }) + @($script:WinCatSaved | ForEach-Object { "SCCM:$_" }))
        Month = $months[0]; Months = $months
    }
}
# Columns: show / hide (Columns button) and widths (drag the edge); kept by Save settings.
$script:WinColChecks = @()
for ($i = 1; $i -lt $El.WinGrid.Columns.Count; $i++) {
    $col = $El.WinGrid.Columns[$i]
    $cb = New-Object Windows.Controls.CheckBox -Property @{ Content = [string]$col.Header; Margin = '0,3'; IsChecked = ($col.Visibility -eq 'Visible'); Tag = $col }
    $cb.Add_Click({ param($s) $s.Tag.Visibility = if ($s.IsChecked) { 'Visible' } else { 'Collapsed' } })
    [void]$El.WinColsList.Children.Add($cb); $script:WinColChecks += $cb
}
foreach ($c in @(Get-PrefValue 'WinColumns' @())) {
    $col = @($El.WinGrid.Columns | Where-Object { [string]$_.Header -eq [string]$c.Header })[0]
    if (-not $col) { continue }
    $col.Visibility = if ($c.Visible) { 'Visible' } else { 'Collapsed' }
    if ($c.Width -gt 0 -and [string]$c.Header -ne 'Title') { $col.Width = New-Object Windows.Controls.DataGridLength([double]$c.Width) }
    foreach ($cb in $script:WinColChecks) { if ($cb.Tag -eq $col) { $cb.IsChecked = [bool]$c.Visible } }
}
switch ([string](Get-PrefValue 'WinSeverity' 'SevAll')) { { $_ -in 'SevCritical', 'SevImportant', 'SevOther', 'SevExploited' } { $El[$_].IsChecked = $true } }
function Save-WinPrefs {
    Set-PrefValue 'WinMonths' @($script:WinMonthChecks | Where-Object IsChecked | ForEach-Object { [int]$_.Tag })
    Set-PrefValue 'WinCatalog' @($script:WinCatSaved)
    Set-PrefValue 'WinSeverity' (@('SevAll', 'SevCritical', 'SevImportant', 'SevOther', 'SevExploited') | Where-Object { $El[$_].IsChecked } | Select-Object -First 1)
    Set-PrefValue 'WinColumns' @(for ($i = 1; $i -lt $El.WinGrid.Columns.Count; $i++) { $col = $El.WinGrid.Columns[$i]; [pscustomobject]@{ Header = [string]$col.Header; Visible = ($col.Visibility -eq 'Visible'); Width = [int]$col.ActualWidth } })
    Save-Pref
}
$El.WinSave.Add_Click({ Save-Settings; Save-WinPrefs; Show-Toast 'Settings saved' 'The months, Windows versions, update types, products, columns and filter open like this next time.' 'good' })
function ConvertTo-WinRow($i) {
    $st = if ($i.Result) { [string]$i.Result } elseif ($i.Downloaded) { 'Downloaded' } else { 'New' }
    $cv = @(([string]$i.Cves) -split ',\s*' | Where-Object { $_ })
    $o = [pscustomobject]@{ Pick = (-not $i.Downloaded -and -not $i.Result); Key = $(if ($i.KB) { $i.KB } else { '-' }); Title = $i.Title; Product = $i.Name; MonthText = $(if ($i.Month) { ([datetime]$i.Month).ToString('yyyy-MM') } else { '' })
        Cves = $(if ($cv.Count -gt 1) { "$($cv[0]) +$($cv.Count - 1)" } elseif ($cv) { $cv[0] } else { '' }); SizeText = $(if ($i.Size -gt 0) { '{0:N0} MB' -f ($i.Size / 1MB) } else { '' })
        Severity = [string]$i.Severity; Exploited = [bool]$i.Exploited; Item = $i }
    $sev = if ($i.Exploited) { 'Exploited' } elseif ($i.Severity) { [string]$i.Severity } elseif ($i.SeverityText -and $i.SeverityText -ne '-') { ([string]$i.SeverityText -replace '\s*\(.*$', '') } else { '-' }
    Set-Pill $o $sev $(if ($i.Exploited -or $sev -eq 'Critical') { 'bad' } elseif ($sev -eq 'Important') { 'warn' } elseif ($sev -eq '-') { 'none' } else { 'info' }) -Sev
    Set-Pill $o $(if ($st -like 'FAILED*') { 'Failed' } else { $st }) $(if ($st -like 'FAILED*') { 'bad' } elseif ($st -eq 'New') { 'warn' } else { 'good' })
    $o
}
function Show-WinUpdItems($List) {
    $script:WinItems = @($List)
    $script:WinRows = @(foreach ($i in $script:WinItems) { ConvertTo-WinRow $i })
    Update-WinGrid
    Update-WinStrip
}
# Graphic over the list: the updates found, by severity, and how many are downloaded.
function Update-WinStrip {
    $r = @($script:WinRows)
    $El.WinStrip.Visibility = if ($r) { 'Visible' } else { 'Collapsed' }
    if (-not $r) { return }
    $done = @($r | Where-Object { $_.Item.Downloaded }).Count
    Update-StackBar $El.WinStrip @(@('bad', 'Critical or exploited', @($r | Where-Object SevKind -eq 'bad').Count), @('warn', 'Important', @($r | Where-Object SevKind -eq 'warn').Count), @('info', 'Other', @($r | Where-Object { $_.SevKind -notin 'bad', 'warn' }).Count)) "$($r.Count) update(s) found, $done downloaded"
}
function Update-WinGrid {
    $q = $El.WinFind.Text.Trim()
    $rows = @($script:WinRows | Where-Object {
        ($El.SevAll.IsChecked -or ($El.SevCritical.IsChecked -and $_.Severity -eq 'Critical') -or ($El.SevImportant.IsChecked -and $_.Severity -eq 'Important') -or
         ($El.SevOther.IsChecked -and $_.Severity -notin 'Critical', 'Important') -or ($El.SevExploited.IsChecked -and $_.Exploited)) -and
        (-not $q -or $_.Key -like "*$q*" -or $_.Title -like "*$q*" -or $_.Product -like "*$q*" -or $_.Item.Cves -like "*$q*") })
    $El.WinGrid.ItemsSource = @($rows)
    $El.WinEmpty.Visibility = if ($rows) { 'Collapsed' } else { 'Visible' }
    if ($script:WinRows -and -not $rows) { $El.WinEmpty.Text = 'No update matches the filter.' }
    elseif (-not $script:WinRows -and $script:WinChecked) { $El.WinEmpty.Text = 'Microsoft has no update for the ticked items in that month. Pick another month or other items.' }
    Update-WinSelection
}
function Update-WinSelection {
    $sel = @($script:WinRows | Where-Object Pick)
    $mb = ($sel | ForEach-Object { $_.Item.Size } | Measure-Object -Sum).Sum / 1MB
    $El.WinSelText.Text = "$($sel.Count) selected"
    $new = @($script:WinRows | Where-Object { -not $_.Item.Downloaded })
    $El.WinInfo.Text = if (-not $script:WinRows) { '' } elseif ($new) { "$($new.Count) not downloaded yet$(if ($mb -gt 0) { ', selected about {0:N1} GB' -f ($mb / 1024) })" } else { 'Everything is downloaded' }
    $El.WinDownload.IsEnabled = [bool]$sel -and -not ($script:sync -and -not $script:sync.Done)
}
$El.WinFind.Add_TextChanged({ Update-WinGrid })
foreach ($c in 'SevAll', 'SevCritical', 'SevImportant', 'SevOther', 'SevExploited') { $El[$c].Add_Checked({ Update-WinGrid }) }
# Tick boxes in a table: one row (Tag pick) or every row shown (Tag all, in the header).
function Register-PickColumn($Grid, [scriptblock]$OnChange) {
    $Grid.Tag = $OnChange
    $Grid.AddHandler([Windows.Controls.Primitives.ButtonBase]::ClickEvent, [Windows.RoutedEventHandler]{
        param($s, $e)
        $cb = $e.OriginalSource
        if ($cb -isnot [Windows.Controls.CheckBox]) { return }
        if ($cb.Tag -eq 'pick' -and $cb.DataContext) { $cb.DataContext.Pick = [bool]$cb.IsChecked }
        elseif ($cb.Tag -eq 'all') { foreach ($r in @($s.ItemsSource)) { $r.Pick = [bool]$cb.IsChecked }; $s.Items.Refresh() }
        else { return }
        & $s.Tag
    })
}
Register-PickColumn $El.WinGrid { Update-WinSelection }
$El.WinCheck.Add_Click({ Start-WinUpd 'Check' })
$El.WinDownload.Add_Click({ Start-WinUpd 'Download' })
$El.WinOpenFolder.Add_Click({ Open-Folder (Join-Path $El.SetTarget.Text 'WindowsUpdates') })
# Software update group + deployment package + deployment, with the SCCM screen's server profile.
$El.WinSccm.Add_Click({ $El.SwTabWin.IsChecked = $true; Show-Page 'NavWinToSccm' })
function Start-WinUpd([string]$Action) {
    $sel = Get-WinSelection; $items = @()
    if ($Action -eq 'Check' -and -not ($sel.OS.Count -or $sel.Types -contains 'Defender' -or $sel.Types -contains 'MSRT' -or $sel.Products.Count)) { Show-Toast 'Nothing to check' 'Tick at least one Windows version or server product.' 'warn'; return }
    if ($Action -eq 'Download') { $items = @($script:WinRows | Where-Object Pick | ForEach-Object Item); if (-not $items) { Show-Toast 'Nothing selected' 'Tick at least one update in the list.' 'warn'; return } }
    $problems = @(Test-WritableFolder $El.SetTarget.Text 'Installers folder') | Where-Object { $_ }
    if ($problems) { Show-Message ($problems -join "`n") $script:ToolName 'Warning'; return }
    Save-Settings
    $script:WinChecked = $true
    Start-Engine 'WinUpd' $(if ($Action -eq 'Download') { "Downloading $($items.Count) Windows update(s)" } else { 'Checking Windows updates' }) $(if ($Action -eq 'Download') { $items.Count } else { 1 }) {
        param($CorePath, $Sync, $Target, $LogFolder, $Action, $Sel, $Items, $Force)
        . $CorePath
        $script:Force = $Force
        Start-WindowsUpdateRun -Sync $Sync -TargetFolder $Target -LogFolder $LogFolder -Action $Action -OS $Sel.OS -Types $Sel.Types -Products $Sel.Products -Month $Sel.Month -Months $Sel.Months -Items $Items
    } @($CorePath, $null, $El.SetTarget.Text, $El.SetLog.Text, $Action, $sel, $items, [bool]$El.WinForce.IsChecked)
}

# ---------------------------------------------------------------- third-party applications page
$catalog = Get-AppCatalog
$catalogRows = @($catalog.Values | Sort-Object Name)
$noDownload = @(); $ndFile = Join-Path $Root 'WindowsAppsNoDownload.csv'
if (Test-Path -LiteralPath $ndFile) { $noDownload = @(Import-Csv -LiteralPath $ndFile -Encoding UTF8) }
$allRows = @(@($catalogRows | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Publisher = $_.Publisher; Format = $_.Format; WingetId = $_.WingetId; Aliases = $_.Aliases; Source = $_.Source; VendorSite = $_.VendorSite } }) +
             @($noDownload | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Publisher = $_.Publisher; Format = ''; WingetId = ''; Aliases = $_.MergedNames; Source = $(if ($_.Reason -eq 'Vendor page only') { 'Page' } else { '' }); VendorSite = $_.VendorSite } })) | Sort-Object Name
function New-AppRow([string]$Id, [string]$Title, [string]$Format, [bool]$Pick) {
    $o = [pscustomobject]@{ Id = $Id; Pick = $Pick; Title = $Title; Initials = (Get-Initials $Title); IconBg = (Get-IconColor $Title); Format = $Format; Current = ''; Latest = ''; Result = $null }
    Set-Pill $o 'Not checked yet' 'none'; $o
}
$script:StdRows = @(foreach ($k in $ProductInfo.Keys) { New-AppRow $k $ProductInfo[$k] 'Official vendor site' ($settings.Products -contains $k) })
$script:Added = New-Object System.Collections.ArrayList
function Add-CatalogApp($Item, [bool]$Tick = $true) {
    if (-not $Item) { return }
    if (-not $Item.WingetId -and $Item.Source -eq 'Page' -and $Item.VendorSite) {
        if (Ask "$($Item.Name)`n`nThe vendor offers this application on its own website, but there is no fixed download link the tool can fetch automatically.`n`nOpen the vendor's page now?`n$($Item.VendorSite)") { Start-Process $Item.VendorSite }
        return
    }
    if (-not $Item.WingetId) { Show-Toast "$($Item.Name) cannot be added" 'It has no official download link at the moment.' 'warn'; return }
    if ($script:Added | Where-Object WingetId -eq $Item.WingetId) { return }
    $r = New-AppRow "cat:$($Item.WingetId)" $Item.Name "$($Item.Format)$(if ($Item.Publisher) { ' - ' + $Item.Publisher })" $Tick
    $r | Add-Member -NotePropertyName WingetId -NotePropertyValue $Item.WingetId
    [void]$script:Added.Add($r)
}
foreach ($id in @($settings.Catalog)) { if ($catalog[$id]) { Add-CatalogApp $catalog[$id] ($settings.Products -contains "cat:$id") } }
[void]$El.ListFormat.Items.Add('All Windows apps'); foreach ($f in 'Downloadable only', 'Vendor page only', 'MSI only', 'EXE only') { [void]$El.ListFormat.Items.Add($f) }; $El.ListFormat.SelectedIndex = 0
function Update-ListGrid {
    $q = $El.ListFind.Text.Trim(); $fmt = [string]$El.ListFormat.SelectedItem
    $have = @($script:Added | ForEach-Object WingetId)
    $hits = @($allRows | Where-Object {
        ($fmt -eq 'All Windows apps' -or ($fmt -eq 'Downloadable only' -and $_.WingetId) -or ($fmt -eq 'Vendor page only' -and $_.Source -eq 'Page') -or ($fmt -eq 'MSI only' -and $_.Format -eq 'MSI') -or ($fmt -eq 'EXE only' -and $_.Format -eq 'EXE')) -and
        (-not $_.WingetId -or $have -notcontains $_.WingetId) -and (-not $q -or $_.Name -like "*$q*" -or $_.Aliases -like "*$q*" -or $_.Publisher -like "*$q*")
    } | Sort-Object @{ e = { if (-not $q) { 0 } elseif ($_.Name -like "$q*") { 0 } elseif ($_.Name -like "*$q*") { 1 } elseif ($_.Aliases -like "*$q*") { 2 } else { 3 } } }, Name | Select-Object -First 400)
    $script:ListRows = @(foreach ($h in $hits) {
        $o = [pscustomobject]@{ Name = $h.Name; Publisher = $h.Publisher; Format = $h.Format; Item = $h }
        if ($h.WingetId) { Set-Pill $o "Official download$(if ($h.Source -eq 'Link') { ' (vendor link)' })" 'good' } elseif ($h.Source -eq 'Page') { Set-Pill $o 'Vendor page only' 'warn' } else { Set-Pill $o 'No official download now' 'none' }
        $o })
    $El.ListGrid.ItemsSource = @($script:ListRows)
    $El.ListInfo.Text = "$($allRows.Count) Windows applications in your list, $($catalogRows.Count) with an official download. Showing $($script:ListRows.Count). Double-click or select several and click Add selected."
}
$El.ListFind.Add_TextChanged({ Update-ListGrid }); $El.ListFormat.Add_SelectionChanged({ Update-ListGrid })
$El.ListAdd.Add_Click({
    $sel = @($El.ListGrid.SelectedItems | ForEach-Object Item); if (-not $sel) { Show-Toast 'Select applications first' 'Click a row (Ctrl or Shift for several), then Add selected.' 'warn'; return }
    $before = $script:Added.Count; foreach ($i in $sel) { Add-CatalogApp $i }
    $n = $script:Added.Count - $before
    if ($n) { Show-Toast "$n application(s) added" 'They are on the Added by you tab, ticked for the next download.' 'good' }
    Update-ListGrid; Update-AppsTabs
})
$El.ListGrid.Add_MouseDoubleClick({ $i = $El.ListGrid.SelectedItem; if ($i) { $before = $script:Added.Count; Add-CatalogApp $i.Item; if ($script:Added.Count -gt $before) { Show-Toast "$($i.Name) added" '' 'good' }; Update-ListGrid } })
# Graphic under the title: the applications by their last check.
function Update-AppsStrip {
    $all = @(@($script:StdRows) + @($script:Added))
    $checked = @($all | Where-Object Result)
    $El.AppsStrip.Visibility = if ($checked) { 'Visible' } else { 'Collapsed' }
    if (-not $checked) { return }
    $new = @($checked | Where-Object { $_.Result.Result -in 'Update available', 'Not downloaded' }).Count
    $bad = @($checked | Where-Object { $_.Result.Result -like 'FAILED*' }).Count
    Update-StackBar $El.AppsStrip @(@('good', 'Up to date', ($checked.Count - $new - $bad)), @('warn', 'New version', $new), @('bad', 'Failed', $bad), @('none', 'Not checked', ($all.Count - $checked.Count))) "Last check: $($checked.Count) of $($all.Count) application(s)"
}
function Update-AppsTabs {
    $list = [bool]$El.TabList.IsChecked; $added = [bool]$El.TabAdded.IsChecked
    $El.ListPanel.Visibility = if ($list) { 'Visible' } else { 'Collapsed' }
    $El.AppsGrid.Visibility = if ($list) { 'Collapsed' } else { 'Visible' }
    $El.AppsRemove.Visibility = if ($added) { 'Visible' } else { 'Collapsed' }
    if ($list) { $El.AddedEmpty.Visibility = 'Collapsed'; if (-not $script:ListRows) { Update-ListGrid } }
    else {
        $rows = if ($added) { @($script:Added) } else { @($script:StdRows) }
        $El.AppsGrid.ItemsSource = @($rows)
        $El.AddedEmpty.Visibility = if ($added -and -not $rows) { 'Visible' } else { 'Collapsed' }
    }
    $El.TabAdded.Content = "Added by you ($($script:Added.Count))"
    Update-AppsSelection
    Update-AppsStrip
}
function Update-AppsSelection {
    $n = @(@($script:StdRows) + @($script:Added) | Where-Object Pick).Count
    $El.AppsSelText.Text = "$n selected"
    $busy = $script:sync -and -not $script:sync.Done
    $El.AppsDownload.IsEnabled = $n -gt 0 -and -not $busy; $El.AppsCheck.IsEnabled = $n -gt 0 -and -not $busy
}
foreach ($t in 'TabStd', 'TabList', 'TabAdded') { $El[$t].Add_Checked({ Update-AppsTabs }) }
# "Add application": the Windows app list tab, ready to search.
foreach ($b in 'AppsAddNew', 'AddedAddBtn') { $El[$b].Add_Click({ $El.TabList.IsChecked = $true; [void]$El.ListFind.Focus() }) }
$El.AppsSave.Add_Click({
    Save-Settings
    Set-PrefValue 'AppsTab' (@('TabStd', 'TabList', 'TabAdded') | Where-Object { $El[$_].IsChecked } | Select-Object -First 1); Save-Pref
    Show-Toast 'Settings saved' 'The ticked applications, your added applications and the options open like this next time.' 'good'
})
switch ([string](Get-PrefValue 'AppsTab' 'TabStd')) { { $_ -in 'TabList', 'TabAdded' } { $El[$_].IsChecked = $true } }
Register-PickColumn $El.AppsGrid { Update-AppsSelection }
$El.AppsKeepPrev.IsChecked = [bool]$settings.KeepPrevious
$El.AppsKeepPrev.ToolTip = 'When a new version is downloaded, the one before it stays in the product folder. Office always keeps only the newest build.'
$El.AppsRemove.Add_Click({
    $sel = @($El.AppsGrid.SelectedItems); if (-not $sel) { Show-Toast 'Select the applications to remove first' '' 'warn'; return }
    foreach ($r in $sel) { $script:Added.Remove($r) }
    $script:ListRows = $null; Update-AppsTabs
})
$El.AppsGrid.Add_MouseDoubleClick({ $r = $El.AppsGrid.SelectedItem; if ($r -and $r.Result -and $r.Result.Result -eq 'FAILED') { Show-Message "Why it failed:`n$($r.Result.Reason)`n`nWhat to do:`n$($r.Result.Fix)`n`nTechnical details:`n$($r.Result.Detail)" "$($r.Title) failed" 'Warning' } })
$El.AppsSites.Add_Click({
    $lines = @('Customized Patching Tool - sites to allow for the added applications (HTTPS, port 443)', '', 'cdn.winget.microsoft.com   (Microsoft winget catalog: latest versions and checksums)', '') +
             @($script:Added | ForEach-Object { $e = $catalog[$_.WingetId]; '{0,-45} {1}' -f $e.Name, $e.DownloadHost })
    $file = Join-Path (Get-CptDataFolder 'work') 'SimplePatchingTool_SitesToAllow.txt'
    $lines | Set-Content -Path $file -Encoding UTF8; Start-Process notepad.exe $file
})
$El.AppsSchedule.Add_Click({ Show-ScheduleDialog })
$El.AppsSccm.Add_Click({ Save-Settings; Show-Page 'NavPublish' })
$El.AppsCheck.Add_Click({ Start-Run $true })
$El.AppsDownload.Add_Click({ Start-Run $false })
function Start-Run([bool]$CheckOnly) {
    $products = @(@($script:StdRows) + @($script:Added) | Where-Object Pick | ForEach-Object Id)
    if (-not $products) { Show-Toast 'Nothing selected' 'Tick at least one application.' 'warn'; return }
    if ($products -contains 'Office' -and -not (Test-Path $El.SetOffice.Text)) { Show-Message "Office configuration file not found:`n$($El.SetOffice.Text)`n`nPick your Configuration.xml on the Settings page." $script:ToolName 'Warning'; return }
    $problems = @(Test-WritableFolder $El.SetTarget.Text 'Installers folder')
    if ($El.SetLog.Text.Trim()) { $problems += Test-WritableFolder $El.SetLog.Text 'Log folder' }
    $problems = @($problems | Where-Object { $_ })
    if ($problems) { Show-Message "Please fix this first on the Settings page:`n`n$($problems -join "`n`n")" $script:ToolName 'Warning'; return }
    $target = (ConvertTo-PlainPath $El.SetTarget.Text).TrimEnd('\')
    $found = Find-ExistingDownloads $target @($Root, (Join-Path $script:CptData 'Downloads'), (Split-Path $target -Parent), (Join-Path $target 'Downloads'))
    if ($found) {
        $list = ($found.Products | ForEach-Object { "  $_" }) -join "`n"
        $a = [Windows.MessageBox]::Show($win, "Installers downloaded earlier were found in another folder:`n$($found.Folder)`n`n$list`n`nMove them to the installers folder`n$target`nso they are not downloaded again?", $script:ToolName, 'YesNoCancel', 'Question')
        if ($a -eq 'Cancel') { return }
        if ($a -eq 'Yes') { try { Move-ExistingDownloads $found $target } catch { Show-Message "Could not move them: $($_.Exception.Message)" $script:ToolName 'Warning'; return } }
    }
    Save-Settings
    $script:CheckOnlyRun = $CheckOnly
    Start-Engine 'Products' $(if ($CheckOnly) { "Checking $($products.Count) application(s)" } else { "Downloading $($products.Count) application(s)" }) $products.Count {
        param($CorePath, $Sync, $Target, $Products, $Config, $Force, $CheckOnly, $LogFolder, $KeepPrevious)
        . $CorePath
        try { Start-PatchRun -Sync $Sync -TargetFolder $Target -Products $Products -OfficeConfig $Config -Force:$Force -CheckOnly:$CheckOnly -LogFolder $LogFolder -KeepPrevious:$KeepPrevious | Out-Null }
        catch { $Sync.LogQueue.Enqueue("{0:yyyy-MM-dd HH:mm:ss} [ERROR] {1}" -f (Get-Date), $_.Exception.Message); $Sync.Status = 'Finished with errors'; $Sync.Done = $true }
    } @($CorePath, $null, $El.SetTarget.Text, $products, $El.SetOffice.Text, [bool]$El.AppsForce.IsChecked, $CheckOnly, $El.SetLog.Text, [bool]$El.AppsKeepPrev.IsChecked)
}
function Show-AppResults($Summary) {
    $all = @(@($script:StdRows) + @($script:Added))
    foreach ($s in @($Summary)) {
        $r = @($all | Where-Object Id -eq $s.Product)[0]; if (-not $r) { continue }
        $r.Current = [string]$s.Current; $r.Latest = [string]$s.Version; $r.Result = $s
        $kind = switch ($s.Result) { 'Up to date' { 'good' } 'Downloaded' { 'good' } 'Update available' { 'warn' } 'Not downloaded' { 'warn' } 'FAILED' { 'bad' } default { 'info' } }
        Set-Pill $r $(if ($s.Result -eq 'FAILED') { 'Failed (double-click)' } else { [string]$s.Result }) $kind
    }
    $El.AppsGrid.Items.Refresh()
}

# ---------------------------------------------------------------- CVE lookup page
# Microsoft CVEs: the KBs and their Update Catalog downloads (shown on the Windows updates page, where Download and
# Send to SCCM work as usual). Other vendors: the first fixed version; the application is added to Third-party apps
# when this tool can download it.
$script:CveRows = @(); $script:CveItems = @()
function Get-CveNumbers([string]$Text) { @([regex]::Matches([string]$Text, '(?i)CVE-\d{4}-\d{4,7}') | ForEach-Object { $_.Value.ToUpper() } | Select-Object -Unique) }
$script:CveRankUi = @{ Critical = 4; High = 3; Important = 3; Medium = 2; Moderate = 2; Low = 1 }
function Find-CveApp($Info) {
    if ($Info.AppStd -and $ProductInfo.Contains([string]$Info.AppStd)) { return [pscustomobject]@{ Std = [string]$Info.AppStd; Item = $null; Name = $ProductInfo[[string]$Info.AppStd] } }
    $p = (" $($Info.Product) $($Info.FixedProduct) ").ToLower() -replace '_', ' '; $v = ([string]$Info.Vendor).ToLower()
    $std = if ($p -match 'chrome') { 'Chrome' } elseif ($p -match 'firefox') { 'Firefox' } elseif ($p -match '\bedge\b') { 'Edge' } elseif ($p -match '7-?zip') { '7Zip' }
        elseif ($p -match 'winscp') { 'WinSCP' } elseif ($p -match 'winrar') { 'WinRAR' } elseif ($p -match 'notepad\+\+') { 'NotepadPP' }
        elseif ($v -match 'adobe' -and $p -match 'acrobat|reader') { 'AcroReader' } elseif ($v -match 'oracle' -and $p -match '\bjdk\b') { 'JavaJDK' }
        elseif ($v -match 'oracle' -and $p -match '\bjre\b|java se|\bjava\b') { 'JavaJRE' } elseif ($v -match 'vmware' -and $p -match '\btools\b') { 'VMwareTools' } else { $null }
    if ($std -and $ProductInfo.Contains($std)) { return [pscustomobject]@{ Std = $std; Item = $null; Name = $ProductInfo[$std] } }
    # The Windows app list (AppCatalog.csv): same name, or the name with the vendor in front.
    $key = (([string]$Info.Product) -replace '[^a-zA-Z0-9]', '').ToLower()
    if ($key.Length -lt 3) { return $null }
    $hit = @($catalogRows | Where-Object { $n = ($_.Name -replace '[^a-zA-Z0-9]', '').ToLower(); $n -eq $key -or $n -eq (($v -replace '[^a-z0-9]', '') + $key) } | Select-Object -First 1)[0]
    if (-not $hit) { $hit = @($catalogRows | Where-Object { ($_.Name -replace '[^a-zA-Z0-9]', '').ToLower() -like "$key*" -and $_.Publisher -match [regex]::Escape(($v -split '\s')[0]) } | Select-Object -First 1)[0] }
    if ($hit) { [pscustomobject]@{ Std = $null; Item = $hit; Name = $hit.Name } } else { $null }
}
function Show-CveResult($Result, $Items) {
    $script:CveItems = @($Items)
    $script:CveRows = @(foreach ($i in @($Result)) {
        $app = if (-not $i.Kbs) { Find-CveApp $i } else { $null }
        $fix = if ($i.Kbs) { "$((@($i.Kbs) | Select-Object -First 3) -join ', ')$(if (@($i.Kbs).Count -gt 3) { " +$(@($i.Kbs).Count - 3) more" })" }
               elseif ($i.FixedVersion) { "Version $($i.FixedVersion) or later" } elseif ($app) { 'Latest version (official site)' } elseif ($i.KevAction) { $i.KevAction } elseif ($i.AiFix) { "$($i.AiFix) (AI: check it)" }
               elseif ($i.Links) { 'See the vendor advisory' } else { '-' }
        $o = [pscustomobject]@{ Cve = $i.Cve; Product = $(if ($i.Product) { $i.Product } elseif ($i.Vendor) { $i.Vendor } else { '-' }); Title = ([string]$i.Title -replace '\s+', ' ').Trim(); Fix = $fix
            Rank = [int]$script:CveRankUi[[string]$i.Severity] + $(if ($i.Exploited) { 10 } else { 0 }); Info = $i; App = $app
            Downloads = @($script:CveItems | Where-Object { $_.Cves -match [regex]::Escape($i.Cve) }).Count }
        $sev = if ($i.Exploited) { 'Exploited' } elseif ($i.Severity) { [string]$i.Severity } else { '-' }
        Set-Pill $o "$sev$(if ($i.Score -and -not $i.Exploited) { " $($i.Score)" })" $(if ($i.Exploited -or $sev -eq 'Critical') { 'bad' } elseif ($sev -in 'High', 'Important') { 'warn' } elseif ($sev -eq '-') { 'none' } else { 'info' }) -Sev
        if ($i.Kbs -and $o.Downloads) { Set-Pill $o "$($o.Downloads) Microsoft download(s)" 'good' }
        elseif ($i.Kbs) { Set-Pill $o 'Microsoft KB (see link)' 'info' }
        elseif ($app) { Set-Pill $o "$($app.Name): can download" 'good' }
        elseif ($i.AiFix) { Set-Pill $o 'AI suggestion: check it' 'warn' }
        elseif ($i.Source -eq 'Not found') { Set-Pill $o 'Not found' 'none' }
        elseif ($i.Errors -and -not $i.Source) { Set-Pill $o 'Lookup failed' 'bad' }
        else { Set-Pill $o 'Vendor advisory only' 'warn' }
        $o })
    $script:CveRows = @($script:CveRows | Sort-Object Rank -Descending)
    $El.CveGrid.ItemsSource = @($script:CveRows)
    $El.CveEmpty.Visibility = if ($script:CveRows) { 'Collapsed' } else { 'Visible' }
    $apps = @($script:CveRows | Where-Object App).Count
    $El.CveInfo.Text = if (-not $script:CveRows) { '' } else { "$($script:CveRows.Count) CVE(s): $(@($script:CveRows | Where-Object { $_.Info.Kbs }).Count) fixed by Microsoft updates ($(@($script:CveItems).Count) download(s)), $apps by an application this tool downloads, $(@($script:CveRows | Where-Object { $_.Info.Exploited }).Count) exploited in the wild." }
    $El.CveStrip.Visibility = if ($script:CveRows) { 'Visible' } else { 'Collapsed' }
    if ($script:CveRows) {
        $ex = @($script:CveRows | Where-Object { $_.Info.Exploited }).Count
        $hi = @($script:CveRows | Where-Object { -not $_.Info.Exploited -and [string]$_.Info.Severity -in 'Critical', 'High', 'Important' }).Count
        $fix = @($script:CveRows | Where-Object { $_.Info.Kbs -or $_.App }).Count
        Update-StackBar $El.CveStrip @(@('bad', 'Exploited', $ex), @('warn', 'Critical or high', $hi), @('info', 'Other', ($script:CveRows.Count - $ex - $hi))) "$($script:CveRows.Count) CVE(s), $fix can be fixed from this tool"
    }
    $El.CveWin.IsEnabled = [bool]@($script:CveItems).Count
    $El.CveApps.IsEnabled = [bool]$apps
    if ($script:CveRows) { $El.CveGrid.SelectedIndex = 0 }
    Show-CveDetail
}
# The panel on the right: the explanation of the selected CVE and its fix in one click.
function Show-CveDetail {
    $r = $El.CveGrid.SelectedItem
    if (-not $r) { $El.CveDetailCard.Visibility = 'Collapsed'; return }
    $El.CveDetailCard.Visibility = 'Visible'
    $El.CveDetailHead.Text = "$($r.Cve) - $($r.Product)"
    $El.CveDetail.Text = if ($r.Info.Explain) { [string]$r.Info.Explain } else { "$($r.Title)`n`nFix: $($r.Fix)" }
    $El.CveDetailActions.Visibility = if ($r.App) { 'Visible' } else { 'Collapsed' }
    if ($r.App) { $El.CveDlApp.Content = "Download latest $($r.App.Name)"; $El.CveSccm.Content = 'Download + create package in SCCM' }
}
$El.CveGrid.Add_SelectionChanged({ Show-CveDetail })
# Download the latest version of the selected CVE's application (official site, same as Third-party apps); with $Sccm,
# Publish to SCCM opens afterwards with only that application ticked and option 1 (create package), ready to confirm.
$script:CvePendingApp = $null
function Start-CveAppDownload([bool]$Sccm) {
    $r = $El.CveGrid.SelectedItem
    if (-not $r -or -not $r.App) { Show-Toast 'No application for this CVE' 'Select a CVE whose product this tool downloads.' 'warn'; return }
    if ($script:sync -and -not $script:sync.Done) { Show-Toast 'A run is already going' 'Wait until it finishes or cancel it.' 'warn'; return }
    foreach ($x in @(@($script:StdRows) + @($script:Added))) { $x.Pick = $false }
    if ($r.App.Std) { $id = $r.App.Std; foreach ($x in $script:StdRows) { if ($x.Id -eq $id) { $x.Pick = $true } } }
    else { Add-CatalogApp $r.App.Item; $id = "cat:$($r.App.Item.WingetId)"; foreach ($x in $script:Added) { if ($x.Id -eq $id) { $x.Pick = $true } } }
    if (-not @(@($script:StdRows) + @($script:Added) | Where-Object { $_.Pick -and $_.Id -eq $id }).Count) { return }
    $El.TabStd.IsChecked = [bool]$r.App.Std; $El.TabAdded.IsChecked = -not $r.App.Std
    Show-Page 'NavApps'; Update-AppsTabs; $El.AppsGrid.Items.Refresh(); Update-AppsSelection
    $script:CvePendingApp = if ($Sccm) { [pscustomobject]@{ Id = $id; Name = $r.App.Name; Cve = $r.Cve } } else { $null }
    if ($Sccm) { $script:AfterRun = { Send-CveAppToSccm } }
    Start-Run $false
    if (-not $script:sync -or $script:sync.Done -or $script:RunKind -ne 'Products') { $script:CvePendingApp = $null; $script:AfterRun = $null }   # the download did not start
}
function Send-CveAppToSccm {
    $p = $script:CvePendingApp; $script:CvePendingApp = $null
    if (-not $p) { return }
    $res = @(@($script:sync.Summary) | Where-Object Product -eq $p.Id)[0]
    if ($res -and $res.Result -eq 'FAILED') { Show-Toast "$($p.Name) was not downloaded" 'Double-click the red row on Third-party apps to see why. No package was created.' 'bad'; return }
    Show-Page 'NavPublish'
    if (-not $script:SccmModule) { return }
    $found = & $script:SccmModule { param($k) $hit = $false; foreach ($row in $grid.Rows) { $on = ([string]$row.Tag -eq $k); $row.Cells['Publish'].Value = $on; if ($on) { $hit = $true } }; $script:OptButtons[0].Checked = $true; $grid.Refresh(); $hit } $p.Id
    if (-not $found) { Show-Toast "$($p.Name) is not in the Publish to SCCM list" 'Click Sync, tick it and Run with option 1.' 'warn'; return }
    Show-Toast "$($p.Name) downloaded for $($p.Cve)" 'It is ticked on Publish to SCCM with option 1 (create package). Confirm to create the package; deploy it with option 3 when ready.' 'good'
    Invoke-Sccm { Start-Publish $false }
}
$El.CveDlApp.Add_Click({ Start-CveAppDownload $false })
$El.CveSccm.Add_Click({ Start-CveAppDownload $true })
function Update-CveCount { $n = @(Get-CveNumbers $El.CveInput.Text).Count; $El.CveCount.Text = if ($n) { "$n CVE number(s) found in the text" } else { '' } }
$El.CveInput.Add_TextChanged({ Update-CveCount })
$El.CveClear.Add_Click({ $El.CveInput.Text = ''; Show-CveResult @() @() })
$El.CveFind.Add_Click({
    $cves = @(Get-CveNumbers $El.CveInput.Text)
    if (-not $cves) { Show-Toast 'No CVE number' 'Type or paste numbers like CVE-2024-38063.' 'warn'; return }
    if ($cves.Count -gt 50) { Show-Toast 'Only the first 50 CVEs' 'NVD answers about 5 requests per 30 seconds without a key, so long lists are slow.' 'warn'; $cves = @($cves | Select-Object -First 50) }
    Set-PrefValue 'CveLast' ($cves -join ', '); Save-Pref
    Start-Engine 'Cve' "Looking up $($cves.Count) CVE(s)" ($cves.Count + 1) {
        param($CorePath, $Sync, $Cves, $Target, $LogFolder, $UseCatalog)
        try {
            . $CorePath
            . (Join-Path (Split-Path $CorePath) 'SccmExtras.ps1')
            Start-CveLookupRun -Sync $Sync -Cves $Cves -TargetFolder $Target -LogFolder $LogFolder -Catalog ([bool]$UseCatalog)
        } catch {
            $Sync.Status = "Failed: $($_.Exception.Message)"
            $Sync.LogQueue.Enqueue(('{0:yyyy-MM-dd HH:mm:ss} [ERROR] CVE lookup could not start: {1} at {2} {3}' -f (Get-Date), $_.Exception.Message, ($_.InvocationInfo.PositionMessage -replace '\s+', ' '), $_.ScriptStackTrace))
            if ($null -eq $Sync.CveResult) { $Sync.CveResult = @() }; if ($null -eq $Sync.CveItems) { $Sync.CveItems = @() }
            $Sync.Done = $true
        }
    } @($CorePath, $null, $cves, $El.SetTarget.Text, $El.SetLog.Text, [bool]$El.CveCatalog.IsChecked)
})
$El.CveWin.Add_Click({
    if (-not $script:CveItems) { return }
    Show-WinUpdItems @($script:CveItems); $script:WinChecked = $true
    Show-Page 'NavWinUpd'
    Show-Toast "$(@($script:CveItems).Count) Microsoft download(s) for your CVEs" 'They are listed here: tick what you need, then Download or Send to SCCM.' 'info'
})
$El.CveApps.Add_Click({
    $added = @()
    foreach ($r in @($script:CveRows | Where-Object App)) {
        if ($r.App.Std) { foreach ($x in $script:StdRows) { if ($x.Id -eq $r.App.Std) { $x.Pick = $true } }; $added += $r.App.Name }
        else { $before = $script:Added.Count; Add-CatalogApp $r.App.Item; if ($script:Added.Count -gt $before -or ($script:Added | Where-Object WingetId -eq $r.App.Item.WingetId)) { $added += $r.App.Name } }
    }
    $added = @($added | Select-Object -Unique)
    if (-not $added) { return }
    $El.TabStd.IsChecked = -not @($script:CveRows | Where-Object { $_.App -and -not $_.App.Std }).Count
    $El.TabAdded.IsChecked = -not $El.TabStd.IsChecked
    Show-Page 'NavApps'; Update-AppsTabs; $El.AppsGrid.Items.Refresh(); Update-AppsSelection
    Show-Toast "$($added.Count) application(s) ticked" "$($added -join ', '). Click Download (the latest version contains the fix), then Send to SCCM." 'good'
})
$El.CveOpen.Add_Click({
    $r = $El.CveGrid.SelectedItem
    if (-not $r) { Show-Toast 'Select a CVE first' '' 'warn'; return }
    $u = @($r.Info.Links)[0]; if (-not $u) { $u = "https://nvd.nist.gov/vuln/detail/$($r.Cve)" }
    Start-Process $u
})
$El.CveGrid.Add_MouseDoubleClick({ $r = $El.CveGrid.SelectedItem; if ($r) {
    $i = $r.Info
    $t = "$($i.Cve)  $(if ($i.Severity) { "($($i.Severity)$(if ($i.Score) { ", CVSS $($i.Score)" }))" })`n`n$($r.Title)`n`nProduct: $($r.Product)`nFix: $(if ($i.Kbs) { (@($i.Kbs) -join ', ') } else { $r.Fix })"
    if ($i.Explain) { $t = "$($i.Cve)`n`n$($i.Explain)" }
    else {
        if ($i.Kbs) { $t += "`n`n" + ((@($i.Kbs) | Select-Object -First 12 | ForEach-Object { "$_ : $((@($i.KbProducts[$_]) | Select-Object -First 3) -join '; ')" }) -join "`n") }
        if ($i.Exploited) { $t += "`n`nEXPLOITED in the wild$(if ($i.KevDue) { " (CISA: fix by $($i.KevDue))" })" }
        if ($i.Links) { $t += "`n`nAdvisory: $(@($i.Links)[0])" }
    }
    if ($i.Trail) { $t += "`n`nWhere the tool looked (in this order):`n$((@($i.Trail) | ForEach-Object { "$(if ($_.Ok) { 'OK ' } else { '-- ' }) $($_.Source): $($_.Detail)" }) -join "`n")" }
    if ($i.Errors) { $t += "`n`nLookups that failed:`n$(@($i.Errors) -join "`n")" }
    Show-Message $t 'CVE lookup' } })
$El.CveCopy.Add_Click({
    if (-not $script:CveRows) { return }
    $txt = "CVE`tSeverity`tExploited`tProduct`tFix`tWhat it is`n" + (($script:CveRows | ForEach-Object { "$($_.Cve)`t$($_.Info.Severity) $($_.Info.Score)`t$(if ($_.Info.Exploited) { 'Yes' })`t$($_.Product)`t$(if ($_.Info.Kbs) { @($_.Info.Kbs) -join ', ' } else { $_.Fix })`t$($_.Title)" }) -join "`n")
    try { [Windows.Clipboard]::SetText($txt); Show-Toast 'Copied' 'Paste it into Excel or an e-mail.' 'good' } catch { Show-Toast 'The clipboard is busy' 'Try again in a moment.' 'warn' }
})
$El.CveInput.Text = [string](Get-PrefValue 'CveLast' '')
Show-CveResult @() @()

# ---------------------------------------------------------------- background runs (one at a time) and the run panel
$script:sync = $null; $script:ps = $null; $script:handle = $null
$script:lastBytes = 0L; $script:lastTick = [DateTime]::Now; $script:speed = 0
$script:RunTimer = New-Object Windows.Threading.DispatcherTimer -Property @{ Interval = [TimeSpan]::FromMilliseconds(300) }
function Set-Running([bool]$Running) {
    foreach ($b in 'WinCheck', 'DashCheck', 'SetSave', 'CveFind') { $El[$b].IsEnabled = -not $Running }
    $El.RunCancel.Visibility = if ($Running) { 'Visible' } else { 'Collapsed' }
    $El.CveStop.Visibility = if ($Running -and $script:RunKind -eq 'Cve') { 'Visible' } else { 'Collapsed' }; $El.CveStop.IsEnabled = $true
    $El.CveFind.Visibility = if ($El.CveStop.Visibility -eq 'Visible') { 'Collapsed' } else { 'Visible' }
    $El.RunHide.Visibility = if ($Running) { 'Collapsed' } else { 'Visible' }
    Update-WinSelection; Update-AppsSelection
}
function Start-Engine([string]$Kind, [string]$Title, [int]$Steps, [scriptblock]$Body, [object[]]$Arguments) {
    if ($script:sync -and -not $script:sync.Done) { Show-Toast 'A run is already going' 'Wait until it finishes or cancel it.' 'warn'; return }
    $script:RunKind = $Kind
    $El.RunLog.Clear(); $El.RunTitle.Text = $Title
    $El.RunOverall.Maximum = [Math]::Max(1, $Steps); $El.RunOverall.Value = 0; $El.RunCurrent.Value = 0; $El.RunCurrent.IsIndeterminate = $true
    $El.RunPanel.Visibility = 'Visible'
    $script:sync = New-PatchSync
    $script:sync.Status = 'Starting...'
    $Arguments[1] = $script:sync
    Set-Running $true
    $rs = [runspacefactory]::CreateRunspace(); $rs.ApartmentState = 'STA'; $rs.Open()
    $script:ps = [powershell]::Create(); $script:ps.Runspace = $rs
    [void]$script:ps.AddScript($Body)
    foreach ($a in $Arguments) { [void]$script:ps.AddArgument($a) }
    $script:handle = $script:ps.BeginInvoke()
    $script:lastBytes = 0L; $script:lastTick = [DateTime]::Now; $script:speed = 0
    $script:RunTimer.Start()
}
$El.CveStop.Add_Click({ if ($script:sync) { $script:sync.Cancel = $true }; $El.CveStop.IsEnabled = $false; $El.RunCancel.IsEnabled = $false; $El.RunCurrentText.Text = 'Stopping the search...' })
$El.RunCancel.Add_Click({ if ($script:sync) { $script:sync.Cancel = $true }; $El.RunCancel.IsEnabled = $false; $El.RunCurrentText.Text = 'Cancelling...' })
$El.RunHide.Add_Click({ $El.RunPanel.Visibility = 'Collapsed' })
$El.RunLogToggle.Add_Click({ $show = $El.RunLog.Visibility -ne 'Visible'; $El.RunLog.Visibility = if ($show) { 'Visible' } else { 'Collapsed' }; $El.RunLogToggle.Content = if ($show) { 'Hide log' } else { 'Show log' } })
$El.RunOpenLog.Add_Click({ if ($script:sync.LogFile -and (Test-Path $script:sync.LogFile)) { Start-Process notepad.exe $script:sync.LogFile } else { Show-Toast 'No log file yet' '' 'warn' } })
$script:TickBody = {
    $s = $script:sync; if (-not $s) { return }
    $line = $null
    while ($s.LogQueue.TryDequeue([ref]$line)) { Add-LogLine $line }
    if ($s.Steps -gt 0 -and $El.RunOverall.Maximum -ne $s.Steps) { $El.RunOverall.Maximum = $s.Steps }
    $El.RunOverall.Value = [Math]::Min($s.Step, $El.RunOverall.Maximum)
    $El.RunOverallText.Text = if ($script:RunKind -eq 'Cve') { "Overall: step $($s.Step) of $($s.Steps)$(if ($s.Where) { "  -  now: $($s.Where)" })" } elseif ($script:RunKind -eq 'WinUpd') { "Overall: $($s.Step) of $($s.Steps) done" } else { "Overall: $($s.Step) of $($s.Steps) applications done" }
    $now = [DateTime]::Now; $elapsed = ($now - $script:lastTick).TotalSeconds
    if ($elapsed -ge 1) { $delta = $s.Bytes - $script:lastBytes; $script:speed = if ($delta -gt 0) { $delta / $elapsed } else { 0 }; $script:lastBytes = $s.Bytes; $script:lastTick = $now }
    $speedText = if ($script:speed -gt 0) { " at $(Format-Size $script:speed)/s" } else { '' }
    if (-not $s.Done -and $script:handle -and $script:handle.IsCompleted) {
        # The run stopped without finishing (an error before it could report): say why instead of waiting forever.
        # The real error: a terminating one comes back from EndInvoke / InvocationStateInfo, not from the Error stream.
        $why = @()
        try { $script:ps.EndInvoke($script:handle) | Out-Null } catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; $why += $e.Message }
        try { $r = $script:ps.InvocationStateInfo.Reason; if ($r -and $why -notcontains $r.Message) { $why += $r.Message }; if ($r.ErrorRecord) { Add-LogLine ('{0:yyyy-MM-dd HH:mm:ss} [ERROR] at {1} {2}' -f (Get-Date), ($r.ErrorRecord.InvocationInfo.PositionMessage -replace '\s+', ' '), $r.ErrorRecord.ScriptStackTrace) } } catch { }
        try { foreach ($er in @($script:ps.Streams.Error)) { $why += $er.Exception.Message; Add-LogLine ('{0:yyyy-MM-dd HH:mm:ss} [ERROR] {1} at {2}' -f (Get-Date), $er.Exception.Message, ($er.InvocationInfo.PositionMessage -replace '\s+', ' ')) } } catch { }
        $why = @($why | Where-Object { $_ } | Select-Object -Unique -First 3)
        $s.Status = "Failed: $(if ($why) { $why -join '; ' } else { 'the background run stopped unexpectedly' })"
        Add-LogLine ('{0:yyyy-MM-dd HH:mm:ss} [ERROR] {1}' -f (Get-Date), $s.Status)
        if ($null -eq $s.CveResult) { $s.CveResult = @() }; if ($null -eq $s.CveItems) { $s.CveItems = @() }
        $s.Done = $true
    }
    if ($s.Done) { Complete-Run; return }
    if ($s.Total -gt 0) {
        $El.RunCurrent.IsIndeterminate = $false; $El.RunCurrent.Value = [int][Math]::Min(1000, 1000 * $s.Bytes / $s.Total)
        $El.RunCurrentText.Text = '{0}  ({1} of {2}{3})' -f $s.Status, (Format-Size $s.Bytes), (Format-Size $s.Total), $speedText
    } else {
        $El.RunCurrent.IsIndeterminate = $true
        $El.RunCurrentText.Text = if ($s.Bytes -gt 0) { '{0}  ({1} so far{2})' -f $s.Status, (Format-Size $s.Bytes), $speedText } else { $s.Status }
    }
}
$script:RunTimer.Add_Tick({ try { & $script:TickBody } catch { $script:RunTimer.Stop(); try { Add-LogLine ('{0:yyyy-MM-dd HH:mm:ss} [ERROR] Window update failed: {1}' -f (Get-Date), $_.Exception.Message); Set-Running $false } catch { } } })
$script:AfterRun = $null
function Complete-Run {
    $s = $script:sync
    $script:RunTimer.Stop()
    $El.RunCurrent.IsIndeterminate = $false; $El.RunCurrent.Value = 0; $El.RunOverall.Value = $El.RunOverall.Maximum
    $El.RunCurrentText.Text = $s.Status; $El.RunCancel.IsEnabled = $true
    try { $script:ps.EndInvoke($script:handle) | Out-Null } catch { }
    try { $script:ps.Runspace.Close(); $script:ps.Dispose() } catch { }
    Set-Running $false
    $ok = $s.Status -eq 'Finished'
    if ($script:RunKind -eq 'Cve') {
        Show-CveResult $s.CveResult $s.CveItems
        $El.RunTitle.Text = "CVE lookup: $($s.Status)"
        $ms = @($s.CveResult | Where-Object { $_.Kbs }).Count; $other = @($s.CveResult | Where-Object { -not $_.Kbs -and $_.Source -ne 'Not found' }).Count
        Show-Toast "CVE lookup: $($s.Status)" "$ms fixed by Microsoft updates, $other by other vendors$(if (@($s.CveItems).Count) { "; $(@($s.CveItems).Count) Microsoft download(s) found" })" $(if ($ok) { 'good' } else { 'warn' })
        Add-Activity "CVE lookup: $(@($s.CveResult).Count) CVE(s), $ms Microsoft, $other other vendors" $(if ($ok) { 'info' } else { 'bad' })
    } elseif ($script:RunKind -eq 'WinUpd') {
        Show-WinUpdItems $s.WinUpdResult
        $failed = @($s.WinUpdResult | Where-Object { $_.Result -like 'FAILED*' }); $errs = @($s.WinUpdErrors)
        $El.RunTitle.Text = "Windows updates: $($s.Status)"
        if ($errs) {
            Show-Message ("$(if (-not $s.WinUpdResult) { 'No updates could be listed. These lookups failed:' } else { "$(@($s.WinUpdResult).Count) update(s) listed, but these lookups failed:" })`n`n" + (($errs | Select-Object -First 12) -join "`n") + "`n`nIf this machine reaches the internet through a proxy or firewall, ask for the Microsoft sites to be allowed, then check again.") 'Windows updates' 'Warning'
        } elseif ($failed) { Show-Toast "$($failed.Count) Windows update(s) failed" (($failed | Select-Object -First 3 | ForEach-Object { "$($_.KB): $($_.Result -replace '^FAILED: ', '')" }) -join "`n") 'bad' }
        else { Show-Toast "Windows updates: $($s.Status)" $El.WinInfo.Text $(if ($ok) { 'good' } else { 'warn' }) }
        Add-Activity "Windows updates: $(@($s.WinUpdResult).Count) listed, $(@($script:WinItems | Where-Object { -not $_.Downloaded }).Count) not downloaded$(if ($failed) { ", $($failed.Count) failed" })" $(if ($failed -or $errs) { 'bad' } else { 'good' })
        if ($s.ReportPath) { Send-ManualRunAlert 'Windows security update downloads' @($s.WinUpdResult | ForEach-Object { New-ReportRow 'Windows updates' "$($_.Name) $($_.KB)" '' ([string]$_.Version) $(if ($_.Result -like 'FAILED*') { 'FAILED' } else { [string]$_.Result }) ([string]$_.SeverityText) }) $s.ReportPath }
    } else {
        Show-AppResults $s.Summary
        $failed = @($s.Summary | Where-Object Result -eq 'FAILED')
        $new = @($s.Summary | Where-Object { $_.Result -in 'Update available', 'Not downloaded' } | ForEach-Object Product)
        if ($script:CheckOnlyRun) {
            foreach ($r in @(@($script:StdRows) + @($script:Added))) { if (@($s.Summary | Where-Object Product -eq $r.Id)) { $r.Pick = $new -contains $r.Id } }
            $El.AppsGrid.Items.Refresh(); Update-AppsSelection
            $El.RunTitle.Text = "Check finished: $(if ($new) { "$($new.Count) newer version(s), now ticked" } else { 'everything is up to date' })"
            Show-Toast $(if ($new) { "$($new.Count) application(s) have a newer version" } else { 'Everything is up to date' }) $(if ($new) { "$((@($new | ForEach-Object { Get-CatalogDisplayName $_ })) -join ', '). They are ticked: click Download." }) $(if ($failed) { 'warn' } elseif ($new) { 'info' } else { 'good' })
            Add-Activity "Checked $(@($s.Summary).Count) application(s): $($new.Count) newer$(if ($failed) { ", $($failed.Count) failed" })" $(if ($failed) { 'bad' } else { 'info' })
        } else {
            $done = @($s.Summary | Where-Object Result -eq 'Downloaded').Count
            $El.RunTitle.Text = "Download: $($s.Status)"
            Show-Toast "Download: $($s.Status)" "$done downloaded$(if ($failed) { ", $($failed.Count) failed (double-click the red row)" })" $(if ($failed) { 'bad' } else { 'good' })
            Add-Activity "Downloaded $done application(s)$(if ($failed) { ", $($failed.Count) failed" })" $(if ($failed) { 'bad' } else { 'good' })
            if ($s.ReportPath) { Send-ManualRunAlert 'Third-party application downloads' (ConvertTo-ReportRows 'Download' $s.Summary) $s.ReportPath }
        }
    }
    if ($script:AfterRun) { $next = $script:AfterRun; $script:AfterRun = $null; & $next }
}

# ---------------------------------------------------------------- dashboard
$script:AttnRows = @()
function Get-RecentReports([int]$Days = 30) {
    $dir = Get-ReportsFolder
    @(Get-ChildItem -LiteralPath $dir -Filter 'RunReport_*.csv' -ErrorAction SilentlyContinue | Where-Object LastWriteTime -ge (Get-Date).AddDays(-$Days) | Sort-Object LastWriteTime -Descending | Select-Object -First 60 | ForEach-Object {
        $rows = @(); try { $rows = @(Import-Csv -LiteralPath $_.FullName -Encoding UTF8) } catch { }
        $kind = (($_.BaseName -split '_', 4)[3]) -creplace '([a-z])([A-Z])', '$1 $2'
        [pscustomobject]@{ File = $_.FullName; Time = $_.LastWriteTime; Kind = $(if ($kind) { $kind } else { 'Run' }); Rows = $rows; Counts = (Get-ReportCounts $rows) } })
}
function Update-Dashboard {
    $h = (Get-Date).Hour
    $El.DashHello.Text = if ($h -lt 12) { 'Good morning' } elseif ($h -lt 18) { 'Good afternoon' } else { 'Good evening' }
    $reports = Get-RecentReports 30
    $last = @($script:Activity)[0]
    $El.DashSub.Text = if ($last) { "Last: $($last.Text) at $($last.Time.ToString('HH:mm'))." } elseif ($reports) { "Last run: $($reports[0].Kind), $($reports[0].Time.ToString('yyyy-MM-dd HH:mm'))." } else { 'Run Check for updates to see what is new.' }
    # Attention: newer versions and failures from this session, waiting or held pilots.
    $attn = New-Object System.Collections.ArrayList
    foreach ($r in @(@($script:StdRows) + @($script:Added) | Where-Object { $_.Result -and $_.Result.Result -in 'Update available', 'Not downloaded', 'FAILED' })) {
        $o = [pscustomobject]@{ Key = $r.Title; Title = $(if ($r.Latest) { $r.Latest } else { '' }); Type = 'App'; Go = 'NavApps' }
        Set-Pill $o '-' 'none' -Sev; Set-Pill $o $r.Pill $r.PillKind; [void]$attn.Add($o)
    }
    foreach ($r in @($script:WinRows | Where-Object { -not $_.Item.Downloaded -or $_.PillKind -eq 'bad' } | Sort-Object { if ($_.SevKind -eq 'bad') { 0 } elseif ($_.SevKind -eq 'warn') { 1 } else { 2 } } | Select-Object -First 40)) {
        $o = [pscustomobject]@{ Key = $r.Key; Title = $r.Title; Type = 'Windows'; Go = 'NavWinUpd' }
        Set-Pill $o $r.Sev $r.SevKind -Sev; Set-Pill $o $r.Pill $r.PillKind; [void]$attn.Add($o)
    }
    $ro = @((Read-JsonFile (Join-Path $script:CptData 'rollouts.json')).Rollouts | Where-Object { $_.App })
    foreach ($r in @($ro | Where-Object Status -in 'Waiting', 'Held')) {
        $o = [pscustomobject]@{ Key = $r.App; Title = "pilot $($r.Pilot) then $($r.Target)"; Type = 'Pilot'; Go = 'NavPilot' }
        Set-Pill $o '-' 'none' -Sev; Set-Pill $o $r.Status $(if ($r.Status -eq 'Held') { 'bad' } else { 'warn' }); [void]$attn.Add($o)
    }
    $script:AttnRows = @($attn)
    $El.AttnGrid.ItemsSource = @($script:AttnRows)
    $El.AttnEmpty.Visibility = if ($script:AttnRows) { 'Collapsed' } else { 'Visible' }
    $El.AttnCount.Text = if ($script:AttnRows) { "$($script:AttnRows.Count) item(s)" } else { '' }
    # Cards
    $newApps = @(@($script:StdRows) + @($script:Added) | Where-Object { $_.Result -and $_.Result.Result -in 'Update available', 'Not downloaded' }).Count
    $newWin = @($script:WinRows | Where-Object { -not $_.Item.Downloaded }).Count
    $checked = [bool](@(@($script:StdRows) + @($script:Added) | Where-Object Result)) -or $script:WinChecked
    Set-CountUp $El.CardNew $(if ($checked) { [string]($newApps + $newWin) } else { '-' })
    $El.CardNewSub.Text = if ($checked) { "$newApps app(s), $newWin Windows update(s)" } else { 'Not checked in this session' }
    $repRows = @($reports | ForEach-Object { $_.Rows })
    $pub = @($repRows | Where-Object { $_.Result -in 'Published', 'Deployed', 'Update group created', 'Update group updated', 'Promoted' }).Count
    $fail = @($repRows | Where-Object { $_.Result -like 'FAILED*' -or $_.Result -eq 'Held' }).Count
    Set-CountUp $El.CardPub $pub; $El.CardPubSub.Text = 'last 30 days (reports)'
    Set-CountUp $El.CardFail $fail; $El.CardFailSub.Text = if ($fail) { 'last 30 days: see the reports' } else { 'last 30 days' }
    $El.CardFail.Foreground = if ($fail) { ConvertTo-Brush (Get-PillColor 'bad')[1] } else { $win.Resources['Text'] }
    $wait = @($ro | Where-Object Status -eq 'Waiting').Count; $held = @($ro | Where-Object Status -eq 'Held').Count
    Set-CountUp $El.CardPilot $wait; $El.CardPilotSub.Text = if ($held) { "$held held" } else { 'promoted when healthy' }
    # Ring: share of the checked apps and Windows updates that need nothing.
    $appRows = @(@($script:StdRows) + @($script:Added) | Where-Object Result)
    $appNew = @($appRows | Where-Object { $_.Result.Result -in 'Update available', 'Not downloaded' }).Count
    $appFail = @($appRows | Where-Object { $_.Result.Result -eq 'FAILED' }).Count
    $winAll = @($script:WinRows).Count
    $total = $appRows.Count + $winAll
    $okCount = [Math]::Max(0, $total - $appNew - $appFail - $newWin)
    $good = ConvertTo-Brush (Get-PillColor 'good')[1]
    if ($checked -and $total) {
        Update-DonutChart $El.DashDonut ($okCount / $total) "$([int][Math]::Round(100 * $okCount / $total))%" 'up to date' $good
    } else { Update-DonutChart $El.DashDonut 0 '-' 'not checked' $good }
    $El.DashDonutLegend.Children.Clear()
    foreach ($l in @(@('good', 'Up to date', $okCount), @('warn', 'To download', ($appNew + $newWin)), @('bad', 'Failed', $appFail))) {
        $row = New-Object Windows.Controls.StackPanel -Property @{ Orientation = 'Horizontal'; Margin = '0,4,0,4' }
        [void]$row.Children.Add((New-Object Windows.Shapes.Ellipse -Property @{ Width = 10; Height = 10; Margin = '0,0,8,0'; Fill = (ConvertTo-Brush (Get-PillColor $l[0])[1]) }))
        [void]$row.Children.Add((New-TextBlock "$($l[1])  "))
        $num = New-TextBlock '' ; $num.FontWeight = 'SemiBold'; Set-CountUp $num $(if ($checked) { $l[2] } else { '-' }); [void]$row.Children.Add($num)
        [void]$El.DashDonutLegend.Children.Add($row)
    }
    # Columns: what was published to SCCM on each of the last 14 days (from the run reports).
    $days = @(13..0 | ForEach-Object { (Get-Date).Date.AddDays(-$_) })
    $perDay = @(foreach ($d in $days) { [double]@($reports | Where-Object { $_.Time.Date -eq $d } | ForEach-Object { $_.Rows } | Where-Object { $_.Result -in 'Published', 'Deployed', 'Update group created', 'Update group updated', 'Promoted' }).Count })
    Update-BarChart $El.DashChart $perDay @($days | ForEach-Object { $_.ToString('dd') }) 'AccentSoft' 'Accent' 96
    $sum14 = ($perDay | Measure-Object -Sum).Sum
    $El.DashChartSum.Text = if ($sum14) { "$sum14 item(s) in total" } else { 'Nothing published in the last 14 days' }
    # Schedule
    $sch = $null; try { $sch = Get-ToolSchedule $Root } catch { }
    $El.DashScheduleText.Text = if ($sch) {
        $when = switch ($sch.Kind) { 'Once' { "Once on $($sch.At.ToString('yyyy-MM-dd HH:mm'))" } 'Daily' { "Daily at $($sch.At.ToString('HH:mm'))" } default { "Weekly on $(($sch.Days | ForEach-Object { $_.ToString().Substring(0, 3) }) -join ', ') at $($sch.At.ToString('HH:mm'))" } }
        "$when$(if ($sch.Publish) { ', then publish to SCCM' }).`n$(if ($sch.Next) { "Next run $($sch.Next.ToString('yyyy-MM-dd HH:mm')). " })$($sch.LastResult)."
    } else { 'No schedule on this PC. Click Change to run the tool unattended.' }
    # Recent activity: this session first, then the reports.
    $El.ActivityList.Children.Clear()
    $items = @(@($script:Activity | Select-Object -First 6 | ForEach-Object { [pscustomobject]@{ Title = $_.Text; Sub = $_.Time.ToString('HH:mm') + ' today'; Kind = $_.Kind; File = '' } }) +
               @($reports | Select-Object -First 8 | ForEach-Object { [pscustomobject]@{ Title = "$($_.Kind): $($_.Counts.Done) done$(if ($_.Counts.Failed) { ", $($_.Counts.Failed) failed" })"; Sub = $_.Time.ToString('yyyy-MM-dd HH:mm'); Kind = $(if ($_.Counts.Failed) { 'bad' } else { 'good' }); File = ($_.File -replace '\.csv$', '.html') } }))
    if (-not $items) { [void]$El.ActivityList.Children.Add((New-TextBlock 'Nothing yet. Reports of each run appear here.' 'Sub')) }
    foreach ($i in $items | Select-Object -First 10) {
        $row = New-Object Windows.Controls.DockPanel -Property @{ Margin = '0,6,0,6' }
        $dot = New-Object Windows.Shapes.Ellipse -Property @{ Width = 8; Height = 8; Margin = '0,6,10,0'; VerticalAlignment = 'Top'; Fill = (ConvertTo-Brush (Get-PillColor $i.Kind)[1]) }
        [Windows.Controls.DockPanel]::SetDock($dot, 'Left'); [void]$row.Children.Add($dot)
        $sp = New-Object Windows.Controls.StackPanel
        $t = New-TextBlock $i.Title; if ($i.File -and (Test-Path -LiteralPath $i.File)) { $t.Cursor = 'Hand'; $t.Tag = $i.File; $t.ToolTip = 'Open the report'; $t.Add_MouseLeftButtonUp({ param($s) Start-Process $s.Tag }) }
        [void]$sp.Children.Add($t); [void]$sp.Children.Add((New-TextBlock $i.Sub 'Sub' 12))
        [void]$row.Children.Add($sp); [void]$El.ActivityList.Children.Add($row)
    }
}
$El.AttnGrid.Add_MouseDoubleClick({ $r = $El.AttnGrid.SelectedItem; if ($r) { Show-Page $r.Go } })
$El.DashOpenReports.Add_Click({ Open-Folder (Get-ReportsFolder) })
$El.DashSchedule.Add_Click({ Show-ScheduleDialog; Update-Dashboard })
$El.DashViewLog.Add_Click({
    $f = if ($script:sync.LogFile) { $script:sync.LogFile } else { Get-ChildItem -LiteralPath (Get-LogRoot) -Filter *.log -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName }
    if ($f -and (Test-Path -LiteralPath $f)) { Start-Process notepad.exe $f } else { Show-Toast 'No log yet' 'Logs are written by each check or download.' 'warn' }
})
# Check everything: the ticked applications, then the Windows updates.
$El.DashCheck.Add_Click({
    $haveWin = (Get-WinSelection).OS.Count -or (Get-WinSelection).Products.Count
    if (@(@($script:StdRows) + @($script:Added) | Where-Object Pick)) {
        if ($haveWin) { $script:AfterRun = { Start-WinUpd 'Check' } }
        Start-Run $true
    } elseif ($haveWin) { Start-WinUpd 'Check' }
    else { Show-Toast 'Nothing to check' 'Tick applications on Third-party apps or Windows versions on Windows updates.' 'warn' }
})

# ---------------------------------------------------------------- Updates to SCCM
. (Join-Path $Root 'SoftwareUpdates-Page.ps1')

# ---------------------------------------------------------------- closing
$win.Add_Closing({
    param($sender, $e)
    if ($script:sync -and -not $script:sync.Done) {
        if (-not (Ask 'A download is still running. Stop it and close?')) { $e.Cancel = $true; return }
        $script:sync.Cancel = $true; Start-Sleep -Milliseconds 500
    }
    if ($script:SccmModule) {
        $busy = $false; try { $busy = & $script:SccmModule { [bool]($script:sync -and -not $script:sync.Done) } } catch { }
        if ($busy) { if (-not (Ask 'SCCM work is still running. Stop it and close?')) { $e.Cancel = $true; return }; & $script:SccmModule { $script:sync.Cancel = $true } }
        if ($script:CurrentNav -eq 'NavPublish') { Read-FromSccm }
        else { try { & $script:SccmModule { param($d, $l) $txtDl.Text = $d; $txtLogDir.Text = $l; try { Save-Cfg } catch { } } $El.SetTarget.Text $El.SetLog.Text } catch { } }
    }
    if (-not $Probe) { try { Save-Settings } catch { } }
})
$win.Add_SourceInitialized({
    $script:Owner.AssignHandle((New-Object Windows.Interop.WindowInteropHelper($win)).Handle); $script:OwnerReady = $true
})
$win.Add_Closed({ try { if ($script:OwnerReady) { $script:Owner.ReleaseHandle() } } catch { } })

# ---------------------------------------------------------------- start
$El.FooterRight.Text = $env:COMPUTERNAME
Set-Theme
$script:UiReady = $true
Update-AppsTabs; Update-WinGrid; Update-SccmBadge
foreach ($n in $script:PathNotes) { Add-Activity $n 'warn' }
Update-Dashboard

# ---------------------------------------------------------------- requests from the SCCM console
$script:ConsolePages = @{ Dashboard = 'NavDashboard'; WinUpd = 'NavWinUpd'; Apps = 'NavApps'; Publish = 'NavPublish'; Scan = 'NavScan'; Status = 'NavStatus'
    Pilot = 'NavPilot'; Detect = 'NavDetect'; Members = 'NavMembers'; Vuln = 'NavVuln'; Scripts = 'NavScripts'; Schedule = 'NavSchedule'; Settings = 'NavSettings'
    Health = 'NavHealth'; Cve = 'NavCve' }
function Invoke-ConsoleRequest($Req) {
    if (-not $Req) { return }
    $nav = $script:ConsolePages[[string]$Req.Page]
    if (-not $nav) { Show-Toast 'Unknown page' "The SCCM console asked for page '$($Req.Page)'." 'warn'; return }
    if ($win.WindowState -eq 'Minimized') { $win.WindowState = 'Normal' }
    [void]$win.Activate(); $win.Topmost = $true; $win.Topmost = $false
    $kind = [string]$Req.Page
    $needsSccm = $kind -in 'Scan', 'Members', 'Status', 'Publish'
    if ($needsSccm -and (Initialize-Sccm)) {
        # A new tool with no SCCM server yet: take the console's server and site code.
        $site = if ([string]$Req.SiteNamespace -match 'site_(\w{3})\s*$') { $Matches[1].ToUpper() } else { '' }
        & $script:SccmModule { param($srv, $sc) if ($srv -and -not $txtServer.Text.Trim()) { $txtServer.Text = $srv }; if ($sc -and -not $txtSite.Text.Trim()) { $txtSite.Text = $sc } } ([string]$Req.SiteServer) $site
    }
    Show-Page $nav
    if ($kind -notin 'Scan', 'Members', 'Status' -or -not $script:SccmModule) { return }
    $loaded = [bool](& $script:SccmModule { $script:Lists })
    if ($loaded -or $kind -eq 'Status') {
        $script:PendingReq = $Req
        $win.Dispatcher.BeginInvoke([Action]{ Invoke-Sccm { param($r) Invoke-ConsoleAction $r.Page $r.App $r.Collection } @(, $script:PendingReq) }, [Windows.Threading.DispatcherPriority]::Background) | Out-Null
    } else {
        # Connect first; the window opens when the SCCM lists are loaded.
        Show-Page 'NavPublish'
        $what = @{ Scan = 'Version scan'; Members = 'Collection members' }[$kind]
        Show-Toast 'Connecting to SCCM' "$what opens when the SCCM lists are loaded." 'info'
        & $script:SccmModule { param($r) $script:PendingConsole = $r; Invoke-ButtonClick $btnTest } $Req
    }
}
$script:ConsoleTimer = New-Object Windows.Threading.DispatcherTimer -Property @{ Interval = [TimeSpan]::FromSeconds(1) }
$script:ConsoleTimer.Add_Tick({ $r = Read-ConsoleRequest; if ($r) { Invoke-ConsoleRequest $r } })
# Is the menu in the SCCM console on this PC? NoConsole, None, Old or Installed.
function Get-ConsoleMenuState {
    try { (& (Join-Path $Root 'Install-ConsoleExtension.ps1') -Check -PassThru -Quiet).State } catch { 'NoConsole' }
}
function Show-ConsoleNote([string]$Text) {
    $El.ConNoteText.Text = $Text; $El.ConNote.Visibility = $(if ($Text) { 'Visible' } else { 'Collapsed' })
    if ($Text -and (Test-Motion)) { $El.ConNote.BeginAnimation([Windows.UIElement]::OpacityProperty, (New-Object Windows.Media.Animation.DoubleAnimation(0, 1, [Windows.Duration][TimeSpan]::FromMilliseconds(350)))) }
}
$script:ConsoleUi = @{
    NoConsole = @{ Pill = 'No console on this PC'; Kind = 'warn'; Done = 0; Button = 'Add to SCCM console'
        Text = 'The menu goes on the PC or server where you open the SCCM console. Run Setup.exe there: it installs the tool and adds the menu.' }
    None = @{ Pill = 'Menu not added yet'; Kind = 'warn'; Done = 1; Button = 'Add to SCCM console'
        Text = 'Right-click a collection, application, device or software update in the console and open it here, already filled in.' }
    Old = @{ Pill = 'Menu needs an update'; Kind = 'warn'; Done = 1; Button = 'Update the menu'
        Text = 'The menu in the console is from another version or folder of the tool. Update it to get every entry.' }
    Installed = @{ Pill = 'Menu is in place'; Kind = 'good'; Done = 2; Button = 'Add the menu again'
        Text = 'Right-click a collection, application, device or software update in the console. No menu there? The site only allows approved extensions: make the console extension file and import it.' }
}
function Update-ConsoleCard([string]$State = (Get-ConsoleMenuState)) {
    $u = $script:ConsoleUi[$State]; $script:ConsoleState = $State
    $good = '#2E9E63'; $warn = '#B7791F'
    $El.ConPillText.Text = $u.Pill; $El.ConText.Text = $u.Text; $El.SetConsole.Content = $u.Button
    $El.ConPill.Background = ConvertTo-Brush $(if ($u.Kind -eq 'good') { '#262E9E63' } else { '#26D9922B' })
    $El.ConPillText.Foreground = ConvertTo-Brush $(if ($u.Kind -eq 'good') { $(if ($script:IsDark) { '#6FD6A0' } else { '#1E7A4A' }) } else { $(if ($script:IsDark) { '#F0C070' } else { '#8A5A12' }) })
    $El.ConSub1.Text = if ($u.Done -ge 1) { $env:COMPUTERNAME } else { "Not on $env:COMPUTERNAME" }
    $El.ConSub2.Text = if ($State -eq 'Installed') { 'Collections, applications, devices, updates' } elseif ($State -eq 'Old') { 'An older menu is there' } else { 'Asks for administrator rights' }
    foreach ($i in 1..3) {
        $dot = $El["ConDot$i"]; $num = $El["ConNum$i"]
        if ($i -le $u.Done) { $dot.Background = ConvertTo-Brush $good; $num.Text = [string][char]0x2713; $num.Foreground = ConvertTo-Brush '#FFFFFF' }
        elseif ($i -eq $u.Done + 1) { $num.Text = "$i"; $dot.SetResourceReference([Windows.Controls.Border]::BackgroundProperty, 'Accent'); $num.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty, 'AccentText') }
        else { $num.Text = "$i"; $dot.SetResourceReference([Windows.Controls.Border]::BackgroundProperty, 'Hover'); $num.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty, 'SubText') }
        if ($i -le 2) { if ($i -le $u.Done) { $El["ConLine$i"].Stroke = ConvertTo-Brush $good } else { $El["ConLine$i"].SetResourceReference([Windows.Shapes.Shape]::StrokeProperty, 'Line') } }
    }
    if (Test-Motion) {
        foreach ($i in 1..3) {   # the steps pop in one after another
            $st = New-Object Windows.Media.ScaleTransform(0.8, 0.8); $El["ConStep$i"].RenderTransform = $st
            $an = New-Object Windows.Media.Animation.DoubleAnimation(0.8, 1, [Windows.Duration][TimeSpan]::FromMilliseconds(450))
            $an.BeginTime = [TimeSpan]::FromMilliseconds(140 * $i); $an.EasingFunction = New-Object Windows.Media.Animation.BackEase -Property @{ EasingMode = 'EaseOut'; Amplitude = 0.4 }
            $st.BeginAnimation([Windows.Media.ScaleTransform]::ScaleXProperty, $an); $st.BeginAnimation([Windows.Media.ScaleTransform]::ScaleYProperty, $an)
        }
    }
}
# The moving picture runs only while Settings is open.
$script:ConsoleDemo = $win.FindResource('ConsoleDemo'); $script:ConsoleBusy = $win.FindResource('ConsoleBusy')
$El.PageSettings.Add_IsVisibleChanged({
    if ($El.PageSettings.IsVisible) {
        Show-ConsoleNote ''
        if (-not $script:ConsoleJob) { Update-ConsoleCard }
        if (Test-Motion) { $script:ConsoleDemo.Begin($win, $true) }
    } else { $script:ConsoleDemo.Stop($win) }
})
$El.SetMotion.Add_Click({ if (Test-Motion) { $script:ConsoleDemo.Begin($win, $true) } else { $script:ConsoleDemo.Stop($win) } })
function Set-ConsoleBusy([bool]$On) {
    $El.SetConsole.IsEnabled = -not $On; $El.ConSpin.Visibility = $(if ($On) { 'Visible' } else { 'Collapsed' })
    if ($On) { $El.ConPillText.Text = 'Adding the menu...'; if (Test-Motion) { $script:ConsoleBusy.Begin($win, $true) } } else { $script:ConsoleBusy.Stop($win) }
}
$script:ConsoleJob = $null
$script:ConsoleJobTimer = New-Object Windows.Threading.DispatcherTimer -Property @{ Interval = [TimeSpan]::FromMilliseconds(400) }
$script:ConsoleJobTimer.Add_Tick({
    if (-not $script:ConsoleJob.HasExited) { return }
    $script:ConsoleJobTimer.Stop(); $script:ConsoleJob = $null
    Set-ConsoleBusy $false; Update-ConsoleCard
    if ($script:ConsoleState -eq 'Installed') { Show-ConsoleNote 'Done. Close and reopen the SCCM console, then right-click a collection > Customized Patching Tool.'; Show-Toast 'The menu is in the SCCM console' 'Close and reopen the console to see it.' 'good' }
    else { Show-ConsoleNote 'The menu was not added. Close the SCCM console and try again; the account needs administrator rights on this PC.'; Show-Toast 'The menu was not added' '' 'bad' }
})
$El.SetConsole.Add_Click({
    if ((Get-ConsoleMenuState) -eq 'NoConsole') { Show-ConsoleNote "$env:COMPUTERNAME has no SCCM console. Copy the install folder (Setup.exe and the .msi) to the PC or server where you open the console, and run Setup.exe there."; return }
    $inst = Join-Path $Root 'Install-ConsoleExtension.ps1'
    try {
        $script:ConsoleJob = Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -PassThru -ArgumentList ((ConvertTo-CptArgumentString (Get-CptPowerShellArgs -Hidden)) + " -File `"$inst`" -Quiet")
        Show-ConsoleNote ''; Set-ConsoleBusy $true; $script:ConsoleJobTimer.Start()
    } catch { $script:ConsoleJob = $null; Show-ConsoleNote "Not added: $($_.Exception.Message)" }
})
$El.SetConsoleCab.Add_Click({
    try {
        $d = Get-CptDataFolder 'ConsoleExtension'
        & (Join-Path $Root 'Install-ConsoleExtension.ps1') -ExportCab $d -Quiet
        Show-ConsoleNote "The file is ready: $d\CustomizedPatchingTool-ConsoleExtension.cab`n1. In Sites > Hierarchy Settings, tick `"Hierarchy approved console extensions can be unsigned`".`n2. Administration > Updates and Servicing > Console Extensions > Import Console Extension, and allow the unsigned file.`n3. Approve Installation, Install, then reopen the console."
        if (-not $Probe) { Open-Folder $d }
    } catch { Show-ConsoleNote "Not made: $($_.Exception.Message)" }
})

# Tests: save a picture of each page (the SCCM screen is WinForms inside the window, drawn on top).
function Save-ModernShot([string]$Name) {
    $win.UpdateLayout()
    [void]$win.Dispatcher.Invoke([Action]{ }, [Windows.Threading.DispatcherPriority]::ApplicationIdle)
    $c = $win.Content; $wd = [int]$c.ActualWidth; $ht = [int]$c.ActualHeight
    $rtb = New-Object Windows.Media.Imaging.RenderTargetBitmap($wd, $ht, 96, 96, [Windows.Media.PixelFormats]::Pbgra32)
    $rtb.Render($c)
    $enc = New-Object Windows.Media.Imaging.PngBitmapEncoder; $enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($rtb))
    $ms = New-Object IO.MemoryStream; $enc.Save($ms); $ms.Position = 0
    $bmp = New-Object Drawing.Bitmap($ms)
    if ($El.PagePublish.Visibility -eq 'Visible' -and $script:SccmPanel -and $El.SccmHostBox.ActualHeight -gt 0) {
        $pt = $El.SccmHost.TransformToAncestor($c).Transform((New-Object Windows.Point(0, 0)))
        $pw = [int]$El.SccmHost.ActualWidth; $ph = [int]$El.SccmHost.ActualHeight
        if ($pw -gt 0 -and $ph -gt 0) {
            $sub = New-Object Drawing.Bitmap($pw, $ph); $script:SccmPanel.DrawToBitmap($sub, (New-Object Drawing.Rectangle(0, 0, $pw, $ph)))
            $g = [Drawing.Graphics]::FromImage($bmp); $g.DrawImage($sub, [int]$pt.X, [int]$pt.Y, $pw, $ph); $g.Dispose(); $sub.Dispose()
        }
    }
    if ($El.PageHealth.Visibility -eq 'Visible' -and $El.HealthHost.Child) {
        $pt = $El.HealthHost.TransformToAncestor($c).Transform((New-Object Windows.Point(0, 0)))
        $pw = [int]$El.HealthHost.ActualWidth; $ph = [int]$El.HealthHost.ActualHeight
        if ($pw -gt 0 -and $ph -gt 0) {
            $sub = New-Object Drawing.Bitmap($pw, $ph); $El.HealthHost.Child.DrawToBitmap($sub, (New-Object Drawing.Rectangle(0, 0, $pw, $ph)))
            $g = [Drawing.Graphics]::FromImage($bmp); $g.DrawImage($sub, [int]$pt.X, [int]$pt.Y, $pw, $ph); $g.Dispose(); $sub.Dispose()
        }
    }
    $p = Join-Path $Probe $Name; $bmp.Save($p, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose(); $ms.Dispose()
    $p
}
if ($Probe) {
    $win.WindowStartupLocation = 'Manual'; $win.Left = -4000; $win.Top = 0; $win.ShowInTaskbar = $false
    $win.Add_ContentRendered({
        try {
            if ($script:ModernProbe) { & $script:ModernProbe }
            else { foreach ($n in @($script:Pages.Keys)) { Show-Page $n; [void](Save-ModernShot "modern-$($n.Substring(3).ToLower()).png") } }
        } catch { $script:ProbeError = $_ }
        $win.Close()
    })
    $script:WindowStarted = $true
    if (Get-Command Set-CptWindowIdentity -ErrorAction SilentlyContinue) { Set-CptWindowIdentity $win }   # tool icon in the taskbar
    [void]$win.ShowDialog()
    return
}
$script:WindowStarted = $true
[void](Read-ConsoleRequest)   # an old request left over from before this window: ignore it
$win.Add_ContentRendered({
    $script:ConsoleTimer.Start()
    if ($script:ConsoleReq) { $r = $script:ConsoleReq; $script:ConsoleReq = $null; Invoke-ConsoleRequest $r }
    elseif ((Get-ConsoleMenuState) -in 'None', 'Old') { Show-Toast 'Use this tool inside the SCCM console' 'This PC has the console, but the right-click menu is missing or out of date. Add it on the Settings page.' 'info' }
})
if (Get-Command Set-CptWindowIdentity -ErrorAction SilentlyContinue) { Set-CptWindowIdentity $win }   # tool icon in the taskbar
[void]$win.ShowDialog()
if ($script:OpenClassic) {
    try { $script:InstanceMutex.ReleaseMutex(); $script:InstanceMutex.Dispose() } catch { }
    Start-CptWindow 'PatchingTool-GUI.ps1' @('-Classic')   # through the signed launcher when installed
}
