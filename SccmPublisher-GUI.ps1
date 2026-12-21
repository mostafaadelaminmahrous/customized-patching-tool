<#
.SYNOPSIS
    Customized Patching Tool, SCCM publisher window. Open it from the main window ("Publish to SCCM...")
    or with Start-SccmPublisher.cmd.

    Takes the installers downloaded by the main window and, for each selected product:
    copies it to <source share>\<product>\<version>, creates the SCCM application (copying the
    previous version's publisher, description and install command), adds the deployment type and
    detection method, supersedes the previous version, distributes the content to the DP group and
    deploys it to the chosen collection. Versions already in SCCM are skipped.
    All settings and per-product choices are saved in sccm-settings.json; the credential is saved
    encrypted (Windows DPAPI) in sccm-credential.xml.
#>
# -HostPage: build this screen inside a tab of the main window (one console) instead of its own window.
param($HostPage = $null)
# If anything stops the window from opening, say why (message box + startup-error.log) instead of closing silently.
trap {
    if ($HostPage -and -not $script:WindowStarted) { break }   # inside the main window: the main window reports it
    # After the window is open, an error must never open message box after message box: log it once and carry on.
    if ($script:WindowStarted) {
        try { Add-Content -Path (& { $d = if ($env:CPT_DATA) { $env:CPT_DATA } elseif ($env:ProgramData) { Join-Path $env:ProgramData 'CustomizedPatchingTool' } else { $PSScriptRoot }; [void](New-Item -ItemType Directory -Force -Path $d -ErrorAction SilentlyContinue); Join-Path $d 'startup-error.log' }) -Value ("{0:yyyy-MM-dd HH:mm:ss} error while running: {1}" -f (Get-Date), $_.Exception.Message) } catch { }
        try { Add-LogLine ("{0:yyyy-MM-dd HH:mm:ss} [ERROR] {1}" -f (Get-Date), $_.Exception.Message) } catch { }
        continue
    }
    $info = "{0:yyyy-MM-dd HH:mm:ss} SccmPublisher-GUI could not start: {1}`r`n  at {2}`r`n  PowerShell {3}, language mode {4}, {5}`r`n" -f (Get-Date), $_.Exception.Message,
        $_.InvocationInfo.PositionMessage, $PSVersionTable.PSVersion, $ExecutionContext.SessionState.LanguageMode, [Environment]::OSVersion.VersionString
    try { Add-Content -Path (& { $d = if ($env:CPT_DATA) { $env:CPT_DATA } elseif ($env:ProgramData) { Join-Path $env:ProgramData 'CustomizedPatchingTool' } else { $PSScriptRoot }; [void](New-Item -ItemType Directory -Force -Path $d -ErrorAction SilentlyContinue); Join-Path $d 'startup-error.log' }) -Value $info } catch { }
    Write-Host $info -ForegroundColor Red
    try { [void][Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms'); [void][Windows.Forms.MessageBox]::Show($info, 'Customized Patching Tool could not start', 'OK', 'Error') } catch { }
    exit 1
}
. (Join-Path $PSScriptRoot 'StartupCheck.ps1')

$Root = $PSScriptRoot
$CorePath = Join-Path $Root 'PatchingCore.ps1'
$SccmCorePath = Join-Path $Root 'SccmCore.ps1'
. $CorePath
. $SccmCorePath
. (Join-Path $PSScriptRoot 'Branding.ps1')
$Root = ConvertTo-PlainPath $Root   # \\server\share form when started from a network share
if (-not $HostPage) { Enter-SingleInstance 'Sccm' }
$SettingsFile = Get-SettingsFile $script:CptData 'sccm-settings'   # sccm-settings.<COMPUTERNAME>.json
$SettingsPath = $SettingsFile.Save

# ---------------------------------------------------------------- settings
# Every location defaults to the tool's own folder (or the main window's choice on this machine).
$mainSettings = $null
$mainFile = (Get-SettingsFile $script:CptData 'settings').Load
if ($mainFile) { try { $mainSettings = Get-Content $mainFile -Raw | ConvertFrom-Json } catch { } }
$cfg = [pscustomobject]@{
    Server = ''; SiteCode = ''; Share = ''; DPGroup = ''; UseCurrentAccount = $false; ConnectionMode = 'Auto'; SuppressRestart = $true; UserNotification = 'DisplayAll'
    DownloadsFolder = $(if ($mainSettings.TargetFolder) { $mainSettings.TargetFolder } else { Join-Path $script:CptData 'Downloads' })
    LogFolder = $(if ($mainSettings.LogFolder) { $mainSettings.LogFolder } else { '' })
    Products = [pscustomobject]@{}
}
if ($SettingsFile.Load) {
    try {
        $saved = Get-Content $SettingsFile.Load -Raw | ConvertFrom-Json
        foreach ($p in $saved.PSObject.Properties) { $cfg | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value -Force }
    } catch { }
}
# One shared setting: the installers folder always comes from the download window, so both screens
# look at the same files. Changing it here (Browse) also changes it for the download window.
if ($mainSettings.TargetFolder) { $cfg.DownloadsFolder = $mainSettings.TargetFolder }
if ($mainSettings.LogFolder) { $cfg.LogFolder = $mainSettings.LogFolder }
# Settings copied from another computer may point to a drive this machine does not have.
$script:PathNotes = @()
foreach ($p in @(@('DownloadsFolder', (Join-Path $script:CptData 'Downloads')), @('LogFolder', ''))) {
    $r = Resolve-SavedPath $cfg.($p[0]) $p[1]
    if ($r.Changed) { $script:PathNotes += "$($cfg.($p[0])) does not exist on this computer, using $(if ($r.Path) { $r.Path } else { 'the default' }) instead." }
    $cfg.($p[0]) = $r.Path
}

# ---------------------------------------------------------------- server profiles
# Each SCCM server (own domain, site code, share, DP group, collections...) is a profile, saved in
# sccm-profiles.json in the tool folder, so copying the folder to another server brings them all.
# Passwords are never in that file (see Set-SccmCredentialProfile: one encrypted file per PC/user/profile).
$ProfilesPath = Join-Path $script:CptData 'sccm-profiles.json'
$script:ProfileFields = 'Server', 'SiteCode', 'Share', 'DPGroup', 'DefaultFolder', 'UseCurrentAccount', 'ConnectionMode', 'SuppressRestart', 'UserNotification', 'DeadlineHours', 'AvailableAsap', 'DeadlineAsap', 'Products',
    'PilotEnabled', 'PilotCollection', 'PilotDays', 'PilotMaxFailPercent', 'RetireOld', 'KeepVersions', 'WinUpd'   # see SccmExtras-GUI.ps1
$script:MachineDomain = try { (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).Domain } catch { $env:USERDNSDOMAIN }
function Read-Profiles {
    $list = @()
    if (Test-Path -LiteralPath $ProfilesPath) { try { $list = @((Get-Content -LiteralPath $ProfilesPath -Raw | ConvertFrom-Json).Profiles) } catch { } }
    @($list | Where-Object { $_.Name })
}
function Write-Profiles($list) {
    [pscustomobject]@{ Profiles = @($list) } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $ProfilesPath -Encoding UTF8
}
function New-ProfileFrom($c, [string]$Name, [string]$Domain) {
    $p = [ordered]@{ Name = $Name; Domain = $Domain }
    foreach ($k in $script:ProfileFields) { $p[$k] = $c.$k }
    [pscustomobject]$p
}
$script:Profiles = @(Read-Profiles)
if (-not $script:Profiles) {
    # First start: today's settings become the first profile.
    $first = if ($cfg.Server) { "$($cfg.Server) (site $($cfg.SiteCode))" } else { 'Default' }
    $script:Profiles = @(New-ProfileFrom $cfg $first $script:MachineDomain)
    try { Write-Profiles $script:Profiles } catch { }
}
# Which profile: the one last used on this PC, else the one for this server's domain, else the first.
$script:ActiveProfile = @($script:Profiles | Where-Object Name -eq $cfg.ProfileName)[0]
$script:AutoPicked = $false
if (-not $script:ActiveProfile -and $script:MachineDomain) { $script:ActiveProfile = @($script:Profiles | Where-Object { $_.Domain -and $_.Domain -eq $script:MachineDomain })[0]; $script:AutoPicked = [bool]$script:ActiveProfile }
if (-not $script:ActiveProfile) { $script:ActiveProfile = $script:Profiles[0] }
foreach ($k in $script:ProfileFields) { if ($script:ActiveProfile.PSObject.Properties[$k] -and $script:ActiveProfile.$k -ne $null) { $cfg | Add-Member -NotePropertyName $k -NotePropertyValue $script:ActiveProfile.$k -Force } }
Set-SccmCredentialProfile $script:ActiveProfile.Name

# ---------------------------------------------------------------- layout
$form = New-Object Windows.Forms.Form -Property @{
    Text = 'Customized Patching Tool - Publish to SCCM'; Size = New-Object Drawing.Size(1080, 890); StartPosition = 'CenterScreen'
    Font = New-Object Drawing.Font('Segoe UI', 9); MinimumSize = New-Object Drawing.Size(1080, 790)
}
if ($HostPage) {
    # Inside the main window this screen is a plain panel, drawn at the size the layout below was made for.
    $form.Dispose()
    $form = New-Object Windows.Forms.Panel -Property @{ Size = New-Object Drawing.Size(1064, 851); Font = New-Object Drawing.Font('Segoe UI', 9) }
}
# Owner window for dialogs (the main window when this screen is a tab of it).
function Get-OwnerForm { if ($HostPage) { $HostPage.FindForm() } else { $form } }
function Add-Control($parent, $type, $props) {
    try { $c = New-Object "Windows.Forms.$type" -Property $props }
    catch { throw "Add-Control $type ($(($props.Keys | Sort-Object) -join ', ')): $($_.Exception.Message)" }
    $parent.Controls.Add($c); $c
}
$LR = [Windows.Forms.AnchorStyles]'Top, Left, Right'
$R = [Windows.Forms.AnchorStyles]'Top, Right'

# Connection
$grpConn = Add-Control $form GroupBox @{ Text = 'SCCM connection'; Location = '12,8'; Size = '1040,150'; Anchor = $LR }
Add-Control $grpConn Label @{ Text = 'SCCM server (with console):'; Location = '12,26'; AutoSize = $true } | Out-Null
$txtServer = Add-Control $grpConn TextBox @{ Location = '190,22'; Width = 260; Text = $cfg.Server }
Add-Control $grpConn Label @{ Text = 'Site code:'; Location = '470,26'; AutoSize = $true } | Out-Null
$txtSite = Add-Control $grpConn TextBox @{ Location = '540,22'; Width = 70; Text = $cfg.SiteCode; CharacterCasing = 'Upper' }
Add-Control $grpConn Label @{ Text = 'Distribution point group:'; Location = '630,26'; AutoSize = $true } | Out-Null
$cmbDP = Add-Control $grpConn ComboBox @{ Location = '790,22'; Width = 236; Text = $cfg.DPGroup; Anchor = $LR }
Add-Control $grpConn Label @{ Text = 'Source share (UNC):'; Location = '12,58'; AutoSize = $true } | Out-Null
$txtShare = Add-Control $grpConn TextBox @{ Location = '190,54'; Width = 420; Text = $cfg.Share }
$btnShare = Add-Control $grpConn Button @{ Text = 'Browse...'; Location = '616,53'; Width = 80 }
Add-Control $grpConn Label @{ Text = '(each version goes to <share>\<product>\<version>)'; Location = '704,58'; AutoSize = $true; ForeColor = 'Gray' } | Out-Null

$rbSaved = Add-Control $grpConn RadioButton @{ Text = 'Saved account:'; Location = '12,88'; AutoSize = $true; Checked = -not $cfg.UseCurrentAccount }
$lblCred = Add-Control $grpConn Label @{ Location = '130,90'; Size = '260,18' }
$btnCred = Add-Control $grpConn Button @{ Text = 'Set credential...'; Location = '400,85'; Size = '120,26' }
$rbCurrent = Add-Control $grpConn RadioButton @{ Text = "My current Windows account ($env:USERDOMAIN\$env:USERNAME)"; Location = '540,88'; AutoSize = $true; Checked = [bool]$cfg.UseCurrentAccount }
$btnTest = Add-Control $grpConn Button @{ Text = 'Test connection and load SCCM lists'; Location = '12,116'; Size = '250,28' }
$cmbMode = Add-Control $grpConn ComboBox @{ Location = '272,119'; Width = 330; DropDownStyle = 'DropDownList' }
$script:ModeItems = [ordered]@{
    Auto   = $(if ($env:SMS_ADMIN_UI_PATH) { 'Auto (SCCM console found on this PC: use it)' } else { 'Auto (no SCCM console on this PC: use remoting)' })
    Local  = 'SCCM console on this PC (needs only SCCM rights)'
    Remote = 'PowerShell remoting to the server'
}
$cmbMode.Items.AddRange(@($script:ModeItems.Values))
$cmbMode.SelectedIndex = [Math]::Max(0, @($script:ModeItems.Keys).IndexOf([string]$cfg.ConnectionMode))
$lblConn = Add-Control $grpConn Label @{ Text = 'Not connected yet'; Location = '612,122'; AutoSize = $true; ForeColor = 'Gray' }

function Update-CredLabel {
    $c = Get-SccmCredential
    if ($c) { $lblCred.Text = "$($c.UserName) (password saved encrypted)"; $lblCred.ForeColor = 'Black' }
    elseif ($script:SccmCredentialProblem) { $lblCred.Text = 'Saved on another PC/user: set it again'; $lblCred.ForeColor = 'Red' }
    else { $lblCred.Text = '(none saved yet)'; $lblCred.ForeColor = 'Gray' }
}
Update-CredLabel

# Downloads folder and available date
Add-Control $form Label @{ Text = 'Downloads folder:'; Location = '12,170'; AutoSize = $true } | Out-Null
$txtDl = Add-Control $form TextBox @{ Location = '130,166'; Width = 440; Text = $cfg.DownloadsFolder }
$btnDl = Add-Control $form Button @{ Text = 'Browse...'; Location = '576,165'; Width = 80 }
# Deployment time: a date box and a time box (hour:minute arrows) for each, so the time is easy to set.
function New-WhenBox($parent, [int]$x, [int]$y, [datetime]$value) {
    $d = New-Object Windows.Forms.DateTimePicker -Property @{ Location = "$x,$y"; Width = 110 }
    $d.Format = 'Custom'; $d.CustomFormat = 'yyyy-MM-dd'; $d.Value = $value
    $t = New-Object Windows.Forms.DateTimePicker -Property @{ Location = "$($x + 114),$y"; Width = 72; ShowUpDown = $true }
    $t.Format = 'Custom'; $t.CustomFormat = 'HH:mm'; $t.Value = $value
    # "As soon as possible": the time is taken when the work starts (like ASAP in the SCCM console).
    $a = New-Object Windows.Forms.CheckBox -Property @{ Text = 'ASAP'; Location = "$($x + 192),$($y + 2)"; AutoSize = $true }
    $parent.Controls.AddRange(@($d, $t, $a))
    $o = [pscustomobject]@{ Date = $d; Time = $t; Asap = $a; On = $true }
    $a.Add_CheckedChanged({ $d.Enabled = $o.On -and -not $a.Checked; $t.Enabled = $d.Enabled }.GetNewClosure())
    $o | Add-Member ScriptProperty Value { if ($this.Asap.Checked) { Get-Date } else { $this.Date.Value.Date + $this.Time.Value.TimeOfDay } } { param($v) $this.Date.Value = $v; $this.Time.Value = $v }
    $o | Add-Member ScriptProperty Text { if ($this.Asap.Checked) { 'as soon as possible' } else { $this.Value.ToString('yyyy-MM-dd HH:mm') } }
    $o | Add-Member ScriptProperty Enabled { $this.On } { param($v) $this.On = $v; $this.Asap.Enabled = $v; $this.Date.Enabled = $v -and -not $this.Asap.Checked; $this.Time.Enabled = $this.Date.Enabled }
    $o
}
$now = Get-Date; $now = $now.Date.AddHours($now.Hour).AddMinutes([Math]::Ceiling($now.Minute / 15) * 15)   # next quarter hour
Add-Control $form Label @{ Text = 'Available from:'; Location = '688,170'; AutoSize = $true } | Out-Null
$dtAvail = New-WhenBox $form 800 166 $now
$dtAvail.Asap.Checked = [bool]$cfg.AvailableAsap
Add-Control $form Label @{ Text = 'Deadline (Required):'; Location = '668,200'; AutoSize = $true } | Out-Null
$deadlineHours = if ($cfg.DeadlineHours) { [double]$cfg.DeadlineHours } else { 168 }
$dtDeadline = New-WhenBox $form 800 196 $now.AddHours($deadlineHours)
$dtDeadline.Asap.Checked = [bool]$cfg.DeadlineAsap
Add-Control $form Label @{ Text = 'Log folder:'; Location = '12,200'; AutoSize = $true } | Out-Null
$txtLogDir = Add-Control $form TextBox @{ Location = '130,196'; Width = 440; Text = $cfg.LogFolder }
$btnLogDir = Add-Control $form Button @{ Text = 'Browse...'; Location = '576,195'; Width = 80 }
$tipDl = New-Object Windows.Forms.ToolTip
$tipDl.SetToolTip($txtLogDir, 'Leave empty to use the Logs folder inside the downloads folder.')
$chkNoReboot = Add-Control $form CheckBox @{ Text = 'Suppress restarts (no reboot after install)'; Location = '688,228'; AutoSize = $true; Checked = [bool]$cfg.SuppressRestart }
$tipDl.SetToolTip($chkNoReboot, 'Deployment types get "No specific action" after install, install commands get their no-restart switches (REBOOT=ReallySuppress /norestart), and deployments never restart outside maintenance windows.')
Add-Control $form Label @{ Text = 'User notifications:'; Location = '12,230'; AutoSize = $true } | Out-Null
$cmbNotify = Add-Control $form ComboBox @{ Location = '130,226'; Width = 460; DropDownStyle = 'DropDownList' }
$cmbNotify.Items.AddRange(@($script:SccmNotifyOptions.Values))
$cmbNotify.SelectedIndex = [Math]::Max(0, @($script:SccmNotifyOptions.Keys).IndexOf([string]$cfg.UserNotification))
$tipDl.SetToolTip($cmbNotify, 'Same 3 choices as the SCCM console. Used for step 1, scheduled runs, and as the default in step 2.')
$tipDl.SetToolTip($dtDeadline.Date, 'Installation deadline for rows with Purpose = Required. Scheduled runs keep the same gap between available time and deadline.')

# Product grid
Add-Control $form Label @{ Text = 'Packages (tick Publish). The collection column is used only by option 2:'; Location = '12,258'; AutoSize = $true; Font = New-Object Drawing.Font('Segoe UI', 9, [Drawing.FontStyle]::Bold) } | Out-Null
# SCCM console folder for new applications (Software Library > Applications > ...); a row's own folder wins.
Add-Control $form Label @{ Text = 'Console folder for new apps:'; Location = '530,258'; AutoSize = $true } | Out-Null
$cmbFolder = Add-Control $form ComboBox @{ Location = '700,254'; Width = 352; DropDownStyle = 'DropDown'; Text = [string]$cfg.DefaultFolder; MaxDropDownItems = 20 }
$tipDl.SetToolTip($cmbFolder, 'SCCM console folder for the new applications, for example Third-party\Browsers (Software Library > Applications). Created if it does not exist. Empty = Applications root. A row''s own Console folder wins.')
$grid = Add-Control $form DataGridView @{
    Location = '12,278'; Size = '1040,280'; Anchor = $LR; AllowUserToAddRows = $false; AllowUserToDeleteRows = $false
    RowHeadersVisible = $false; SelectionMode = 'CellSelect'; AutoSizeColumnsMode = 'Fill'; EditMode = 'EditOnEnter'
}
function New-Col($type, $name, $header, $weight, [bool]$ro = $false) {
    $c = New-Object "Windows.Forms.DataGridView$($type)Column"
    $c.Name = $name; $c.HeaderText = $header; $c.FillWeight = $weight; $c.ReadOnly = $ro
    [void]$grid.Columns.Add($c); $c
}
New-Col CheckBox Publish 'Publish' 45 | Out-Null
New-Col TextBox Product 'Product' 75 $true | Out-Null
New-Col TextBox Downloaded 'Downloaded' 85 $true | Out-Null
New-Col TextBox InSccm 'Newest in SCCM' 150 $true | Out-Null
New-Col TextBox AppName 'App name (version is added)' 130 | Out-Null
$colMode = New-Col ComboBox Mode 'How to create' 115
$colSrc = New-Col ComboBox SourceApp 'Existing app (copy from / supersede)' 160
New-Col CheckBox Supersede 'Supersede it' 55 | Out-Null
$colCol = New-Col ComboBox Collection 'Target collection (option 2)' 140
$colPur = New-Col ComboBox Purpose 'Purpose' 70
New-Col TextBox Folder 'Console folder (empty = default)' 120 | Out-Null
New-Col TextBox Result 'Result' 110 $true | Out-Null
$colMode.Items.AddRange(@('Copy from existing', 'Create new'))
$colPur.Items.AddRange(@('Available', 'Required'))
foreach ($c in @($colMode, $colSrc, $colCol, $colPur)) { $c.DisplayStyle = 'DropDownButton'; $c.FlatStyle = 'Flat' }
$grid.Add_DataError({ param($s, $e) $e.ThrowException = $false })   # a saved value not in the list yet
$grid.ShowCellToolTips = $true
# Double-click a failed Result cell to see why it failed and what to do.
$grid.Add_CellDoubleClick({
    param($s, $e)
    if ($e.RowIndex -lt 0) { return }
    $r = $grid.Rows[$e.RowIndex].Cells['Result'].Tag
    if ($r -and $grid.Columns[$e.ColumnIndex].Name -eq 'Result') {
        [Windows.Forms.MessageBox]::Show("Why it failed:`n$($r.Reason)`n`nWhat to do:`n$($r.Fix)`n`nTechnical details:`n$($r.Detail)",
            "$($r.Product) failed", 'OK', 'Warning') | Out-Null
    }
})

function Set-ComboItems($col, [string[]]$fixed, [string[]]$items) {
    # Keep values already chosen in the rows, so a saved choice stays visible before the lists load.
    $current = @($grid.Rows | ForEach-Object { [string]$_.Cells[$col.Name].Value } | Where-Object { $_ })
    $col.Items.Clear()
    $col.Items.AddRange(@(@($fixed) + @($items) + @($current) | Where-Object { $_ -ne $null } | Select-Object -Unique))
}

# Fill one row per product.
# Rows: the 13 standard apps, then the apps added under More applications in the main window.
# Called again when the download tab adds apps, so new ones appear here too (existing rows are kept).
$catNames = @{}
function Add-ProductRows([string[]]$CatalogIds) {
foreach ($id in @($CatalogIds)) { if (-not $id) { continue }; $e = (Get-AppCatalog)[$id]; if ($e) { $catNames["cat:$id"] = $e.Name } }
$have = @($grid.Rows | ForEach-Object { [string]$_.Tag })
foreach ($k in @(@($script:SccmProducts.Keys) + @($catNames.Keys | Sort-Object { $catNames[$_] }))) {
    if ($have -contains $k) { continue }
    $m = $cfg.Products.$k
    $pkg = Get-LocalPackage $txtDl.Text $k
    $i = $grid.Rows.Add()
    $row = $grid.Rows[$i]
    $row.Cells['Publish'].Value = [bool]$m.Publish
    $row.Tag = $k                                       # product key (cat:<id> for More applications)
    $row.Cells['Product'].Value = $(if ($catNames[$k]) { $catNames[$k] } else { $k })
    $row.Cells['Downloaded'].Value = $(if ($pkg) { $pkg.Version } else { '-' })
    $row.Cells['InSccm'].Value = '(connect to see)'
    $row.Cells['AppName'].Value = $(if ($m.AppName) { $m.AppName } elseif ($catNames[$k]) { $catNames[$k] } else { $script:SccmProducts[$k].AppName })
    if ($catNames[$k]) { $row.Cells['Product'].ToolTipText = $catNames[$k]; $row.Cells['Mode'].Value = $(if ($m.Mode) { $m.Mode } else { 'Create new' }) }
    $row.Cells['Mode'].Value = $(if ($m.Mode) { $m.Mode } elseif ($catNames[$k]) { 'Create new' } else { 'Copy from existing' })
    $row.Cells['SourceApp'].Value = $(if ($m.SourceApp) { $m.SourceApp } else { '(auto)' })
    $row.Cells['Supersede'].Value = $(if ($m.Supersede -ne $null) { [bool]$m.Supersede } else { $true })
    $row.Cells['Collection'].Value = $(if ($m.Collection -ne $null) { [string]$m.Collection } else { '' })
    $row.Cells['Purpose'].Value = $(if ($m.Purpose) { $m.Purpose } else { 'Available' })
    $row.Cells['Folder'].Value = [string]$m.Folder
}
}
Add-ProductRows @($mainSettings.Catalog)
$script:FixedCollections = @('', '(same as existing app)')
Set-ComboItems $colSrc @('(auto)') @()
Set-ComboItems $colCol $script:FixedCollections @()

$lblOptions = Add-Control $form Label @{ Text = 'Copy from existing = clone the existing app; Create new = tool template. Options: 1 = packages only, 2 = create + deploy to the Target collection, 3 = deploy packages already in SCCM.'
    Location = '12,562'; AutoSize = $true; ForeColor = 'Gray' }

# Buttons, progress, log
$btnPublish = Add-Control $form Button @{ Text = '1. Create packages only'; Location = '12,586'; Size = '170,32' }
$btnPublishDeploy = Add-Control $form Button @{ Text = '2. Create + deploy to collection'; Location = '188,586'; Size = '210,32' }
$btnCancel = Add-Control $form Button @{ Text = 'Cancel'; Location = '608,586'; Size = '64,32'; Enabled = $false }
$btnSave = Add-Control $form Button @{ Text = 'Save settings'; Location = '678,586'; Size = '100,32' }
$btnDeploy = Add-Control $form Button @{ Text = '3. Deploy existing package...'; Location = '404,586'; Size = '198,32' }
$btnDeploy.Add_Click({ Show-DeployDialog @($script:LastPublished) })
# Pull in what the download tab has now: its installers and log folders, the apps added there, and the downloaded versions.
$btnSync = Add-Control $form Button @{ Text = 'Sync with download tab'; Location = '784,586'; Size = '170,32' }
$tipDl.SetToolTip($btnSync, 'Reads the download tab''s installers folder, log folder and app list again, and refreshes the Downloaded column.')
function Sync-FromDownloads {
    $mf = (Get-SettingsFile $script:CptData 'settings').Load
    $ms = $null; if ($mf) { try { $ms = Get-Content $mf -Raw | ConvertFrom-Json } catch { } }
    $before = $grid.Rows.Count
    if ($ms) {
        Add-ProductRows @($ms.Catalog)
        if ($ms.LogFolder -ne $null) { $txtLogDir.Text = [string]$ms.LogFolder }
        if ($ms.TargetFolder) { $txtDl.Text = [string]$ms.TargetFolder }
    }
    if ($script:Lists) { Update-InSccm $script:Lists.Apps }
    Set-DownloadsFolder $txtDl.Text $false
    $ready = @($grid.Rows | Where-Object { $_.Cells['Downloaded'].Value -and $_.Cells['Downloaded'].Value -ne '-' }).Count
    $lblCurrent.Text = "Synced with the download tab: $ready of $($grid.Rows.Count) products downloaded$(if ($grid.Rows.Count -gt $before) { ", $($grid.Rows.Count - $before) new app(s) added" }) ($($txtDl.Text))"
}
$btnSync.Add_Click({ if ($script:SyncHook) { & $script:SyncHook }; Sync-FromDownloads })
$btnLog = Add-Control $form Button @{ Text = 'Open log'; Location = '960,586'; Size = '92,32'; Anchor = $R; Enabled = $false }
$lblOverall = Add-Control $form Label @{ Text = ''; Location = '12,626'; Size = '1040,18'; Anchor = $LR }
$barOverall = Add-Control $form ProgressBar @{ Location = '12,644'; Size = '1040,18'; Anchor = $LR }
$lblCurrent = Add-Control $form Label @{ Text = 'Ready'; Location = '12,666'; Size = '1040,18'; Anchor = $LR; AutoEllipsis = $true }   # one line; a long status ends with ... (full text on hover)
$barCurrent = Add-Control $form ProgressBar @{ Location = '12,684'; Size = '1040,18'; Anchor = $LR; Maximum = 1000; MarqueeAnimationSpeed = 30 }
$txtLog = Add-Control $form RichTextBox @{
    Location = '12,710'; Size = '1040,130'; ReadOnly = $true; BackColor = 'White'; Font = New-Object Drawing.Font('Consolas', 9)
    Anchor = [Windows.Forms.AnchorStyles]'Top, Bottom, Left, Right'
}

# ---------------------------------------------------------------- server profile bar (top of the connection box)
$shift = 34
foreach ($c in @($grpConn.Controls)) { $c.Top += $shift }
$grpConn.Height += $shift
foreach ($c in @($form.Controls)) { if ($c -ne $grpConn -and $c.Top -lt $grid.Top) { $c.Top += $shift } }
$grid.Top += $shift; $grid.Height -= $shift
Add-Control $grpConn Label @{ Text = 'Server profile:'; Location = '12,26'; AutoSize = $true; Font = New-Object Drawing.Font('Segoe UI', 9, [Drawing.FontStyle]::Bold) } | Out-Null
$cmbProfile = Add-Control $grpConn ComboBox @{ Location = '130,22'; Width = 320; DropDownStyle = 'DropDownList' }
$btnPNew = Add-Control $grpConn Button @{ Text = 'New'; Location = '460,21'; Size = '60,26' }
$btnPSave = Add-Control $grpConn Button @{ Text = 'Save'; Location = '526,21'; Size = '60,26' }
$btnPRen = Add-Control $grpConn Button @{ Text = 'Rename'; Location = '592,21'; Size = '70,26' }
$btnPDel = Add-Control $grpConn Button @{ Text = 'Delete'; Location = '668,21'; Size = '64,26' }
$btnPExp = Add-Control $grpConn Button @{ Text = 'Export...'; Location = '738,21'; Size = '76,26' }
$btnPImp = Add-Control $grpConn Button @{ Text = 'Import...'; Location = '820,21'; Size = '76,26' }
$lblProfile = Add-Control $grpConn Label @{ Location = '904,26'; AutoSize = $true; ForeColor = 'Green' }
$tipDl.SetToolTip($cmbProfile, 'Each SCCM server is a profile (server, site code, share, DP group, collections, options). Saved in sccm-profiles.json in the tool folder, so they travel with it. Passwords are not in that file.')
function Get-ProfileLabel($p) { if ($p.Domain) { "$($p.Name)  [$($p.Domain)]" } else { $p.Name } }
function Update-ProfileList {
    $script:ProfileSwitching = $true
    $cmbProfile.Items.Clear()
    foreach ($p in $script:Profiles) { [void]$cmbProfile.Items.Add((Get-ProfileLabel $p)) }
    $cmbProfile.SelectedIndex = [Math]::Max(0, [array]::IndexOf(@($script:Profiles | ForEach-Object Name), $script:ActiveProfile.Name))
    $script:ProfileSwitching = $false
    $lblProfile.Text = if ($script:ActiveProfile.Domain -and $script:ActiveProfile.Domain -eq $script:MachineDomain) { 'Matches this domain' } elseif ($script:ActiveProfile.Domain) { "Profile for $($script:ActiveProfile.Domain)" } else { '' }
    $lblProfile.ForeColor = if ($script:ActiveProfile.Domain -eq $script:MachineDomain) { 'Green' } else { 'Gray' }
}
# Puts a profile's values in the window (the folders and the download list stay as they are).
function Show-Profile($p) {
    $script:ActiveProfile = $p
    Set-SccmCredentialProfile $p.Name
    $txtServer.Text = [string]$p.Server; $txtSite.Text = [string]$p.SiteCode; $txtShare.Text = [string]$p.Share
    $cmbDP.Items.Clear(); $cmbDP.Text = [string]$p.DPGroup
    $cmbFolder.Items.Clear(); $cmbFolder.Text = [string]$p.DefaultFolder
    $rbCurrent.Checked = [bool]$p.UseCurrentAccount; $rbSaved.Checked = -not [bool]$p.UseCurrentAccount
    $cmbMode.SelectedIndex = [Math]::Max(0, @($script:ModeItems.Keys).IndexOf([string]$p.ConnectionMode))
    if ($p.SuppressRestart -ne $null) { $chkNoReboot.Checked = [bool]$p.SuppressRestart }
    $cmbNotify.SelectedIndex = [Math]::Max(0, @($script:SccmNotifyOptions.Keys).IndexOf([string]$p.UserNotification))
    $dtAvail.Asap.Checked = [bool]$p.AvailableAsap; $dtDeadline.Asap.Checked = [bool]$p.DeadlineAsap
    $dtDeadline.Value = $dtAvail.Value.AddHours($(if ($p.DeadlineHours) { [double]$p.DeadlineHours } else { 168 }))
    foreach ($row in $grid.Rows) {
        $m = $p.Products.([string]$row.Tag)
        if ($m) {
            $row.Cells['Publish'].Value = [bool]$m.Publish
            if ($m.AppName) { $row.Cells['AppName'].Value = $m.AppName }
            if ($m.Mode) { $row.Cells['Mode'].Value = $m.Mode }
            $row.Cells['SourceApp'].Value = $(if ($m.SourceApp) { $m.SourceApp } else { '(auto)' })
            $row.Cells['Supersede'].Value = $(if ($m.Supersede -ne $null) { [bool]$m.Supersede } else { $true })
            if (-not $colCol.Items.Contains([string]$m.Collection)) { [void]$colCol.Items.Add([string]$m.Collection) }
            $row.Cells['Collection'].Value = [string]$m.Collection
            $row.Cells['Purpose'].Value = $(if ($m.Purpose) { $m.Purpose } else { 'Available' })
            $row.Cells['Folder'].Value = [string]$m.Folder
        }
        $row.Cells['InSccm'].Value = '(connect to see)'; $row.Cells['Result'].Value = ''
    }
    # Pilot rollouts, clean-up and Windows updates settings of this profile.
    $script:Extra.PilotEnabled = $false; $script:Extra.PilotCollection = ''; $script:Extra.RetireOld = $false; $script:Extra.WinUpd = $null
    Set-ExtraFrom $p
    # Another server: the loaded lists belong to the old one.
    $script:Lists = $null
    $lblConn.Text = 'Not connected yet'; $lblConn.ForeColor = 'Gray'
    Update-CredLabel
    Update-ProfileList
}
# Small dialog: profile name and the domain of that SCCM server (used to pick the profile automatically).
function Read-ProfileInfo([string]$Title, [string]$Name, [string]$Domain) {
    $dlg = New-Object Windows.Forms.Form -Property @{ Text = $Title; Size = New-Object Drawing.Size(460, 210); StartPosition = 'CenterParent'; Font = $form.Font; FormBorderStyle = 'FixedDialog'; MaximizeBox = $false; MinimizeBox = $false }
    [void](Register-UiScale $dlg)
    $dlg.Controls.Add((New-Object Windows.Forms.Label -Property @{ Text = 'Profile name:'; Location = '12,20'; AutoSize = $true }))
    $tn = New-Object Windows.Forms.TextBox -Property @{ Location = '150,16'; Width = 280; Text = $Name }
    $dlg.Controls.Add((New-Object Windows.Forms.Label -Property @{ Text = 'Domain of that server:'; Location = '12,54'; AutoSize = $true }))
    $td = New-Object Windows.Forms.TextBox -Property @{ Location = '150,50'; Width = 280; Text = $Domain }
    $dlg.Controls.Add((New-Object Windows.Forms.Label -Property @{ Text = "This server's domain: $script:MachineDomain"; Location = '150,76'; AutoSize = $true; ForeColor = 'Gray' }))
    $ok = New-Object Windows.Forms.Button -Property @{ Text = 'OK'; Location = '250,120'; Size = '85,28'; DialogResult = 'OK' }
    $cx = New-Object Windows.Forms.Button -Property @{ Text = 'Cancel'; Location = '345,120'; Size = '85,28'; DialogResult = 'Cancel' }
    $dlg.Controls.AddRange(@($tn, $td, $ok, $cx)); $dlg.AcceptButton = $ok; $dlg.CancelButton = $cx
    if ($dlg.ShowDialog((Get-OwnerForm)) -ne 'OK' -or -not $tn.Text.Trim()) { return $null }
    [pscustomobject]@{ Name = $tn.Text.Trim(); Domain = $td.Text.Trim() }
}
$cmbProfile.Add_SelectedIndexChanged({
    if ($script:ProfileSwitching -or $cmbProfile.SelectedIndex -lt 0) { return }
    $next = $script:Profiles[$cmbProfile.SelectedIndex]
    if ($next.Name -eq $script:ActiveProfile.Name) { return }
    $grid.EndEdit() | Out-Null
    Save-Cfg                                  # keep the changes made to the profile being left
    Show-Profile @($script:Profiles | Where-Object Name -eq $next.Name)[0]
    Save-Cfg
})
$btnPNew.Add_Click({
    $i = Read-ProfileInfo 'New server profile' '' $script:MachineDomain
    if (-not $i) { return }
    if ($script:Profiles | Where-Object Name -eq $i.Name) { [Windows.Forms.MessageBox]::Show("A profile named '$($i.Name)' already exists.", 'Server profiles') | Out-Null; return }
    $grid.EndEdit() | Out-Null; Save-Cfg
    # Starts from the current choices (apps, options) with an empty server part to fill in.
    $p = New-ProfileFrom (Get-Cfg) $i.Name $i.Domain
    $p.Server = ''; $p.SiteCode = ''; $p.Share = ''; $p.DPGroup = ''; $p.PilotEnabled = $false; $p.PilotCollection = ''; $p.WinUpd = $null
    foreach ($m in $p.Products.PSObject.Properties) { $m.Value.Collection = ''; $m.Value.SourceApp = '(auto)' }
    $script:Profiles = @(@($script:Profiles) + $p | Sort-Object Name)
    Show-Profile $p; Save-Cfg
    $lblCurrent.Text = "Profile '$($p.Name)' created: fill in the SCCM server details, then Save."
})
$btnPSave.Add_Click({ $grid.EndEdit() | Out-Null; Save-Cfg; $lblCurrent.Text = "Profile '$($script:ActiveProfile.Name)' saved to $ProfilesPath" })
$btnPRen.Add_Click({
    $old = $script:ActiveProfile
    $i = Read-ProfileInfo 'Rename server profile' $old.Name $old.Domain
    if (-not $i) { return }
    if ($i.Name -ne $old.Name -and ($script:Profiles | Where-Object Name -eq $i.Name)) { [Windows.Forms.MessageBox]::Show("A profile named '$($i.Name)' already exists.", 'Server profiles') | Out-Null; return }
    $grid.EndEdit() | Out-Null
    $oldCred = $script:SccmCredentialPath
    $script:Profiles = @($script:Profiles | Where-Object Name -ne $old.Name)
    $script:ActiveProfile = [pscustomobject]@{ Name = $i.Name; Domain = $i.Domain }
    Set-SccmCredentialProfile $i.Name
    if ((Test-Path $oldCred) -and -not (Test-Path $script:SccmCredentialPath)) { Move-Item $oldCred $script:SccmCredentialPath; Set-SccmCredentialProfile $i.Name }   # keep its saved account
    Save-Cfg; Update-ProfileList; Update-CredLabel
})
$btnPDel.Add_Click({
    if (@($script:Profiles).Count -le 1) { [Windows.Forms.MessageBox]::Show('This is the only profile. Create another one first.', 'Server profiles') | Out-Null; return }
    $p = $script:ActiveProfile
    if ([Windows.Forms.MessageBox]::Show("Delete the server profile '$($p.Name)'?`n`n(Its saved account on this PC is deleted too. Nothing changes in SCCM.)", 'Server profiles', 'YesNo', 'Warning') -ne 'Yes') { return }
    Set-SccmCredentialProfile $p.Name
    if ($script:SccmCredentialPath -ne $script:SccmCredentialLegacy) { Remove-Item $script:SccmCredentialPath -ErrorAction SilentlyContinue }
    $script:Profiles = @($script:Profiles | Where-Object Name -ne $p.Name)
    Write-Profiles $script:Profiles
    Show-Profile $script:Profiles[0]; Save-Cfg
})
$btnPExp.Add_Click({
    $grid.EndEdit() | Out-Null; Save-Cfg
    $d = New-Object Windows.Forms.SaveFileDialog -Property @{ Filter = 'Server profile (*.json)|*.json'; FileName = ('sccm-profile-' + ($script:ActiveProfile.Name -replace '[^\w\.\-]', '_') + '.json') }
    if ($d.ShowDialog() -ne 'OK') { return }
    [pscustomobject]@{ Profiles = @($script:ActiveProfile) } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $d.FileName -Encoding UTF8
    $lblCurrent.Text = "Profile exported to $($d.FileName) (no password inside)"
})
$btnPImp.Add_Click({
    $d = New-Object Windows.Forms.OpenFileDialog -Property @{ Filter = 'Server profile (*.json)|*.json' }
    if ($d.ShowDialog() -ne 'OK') { return }
    try { $in = @((Get-Content -LiteralPath $d.FileName -Raw | ConvertFrom-Json).Profiles | Where-Object { $_.Name }) } catch { $in = @() }
    if (-not $in) { [Windows.Forms.MessageBox]::Show('That file has no server profile in it.', 'Server profiles', 'OK', 'Warning') | Out-Null; return }
    $grid.EndEdit() | Out-Null; Save-Cfg
    $names = @($in | ForEach-Object Name)
    $script:Profiles = @(@($script:Profiles | Where-Object { $names -notcontains $_.Name }) + $in | Sort-Object Name)
    Write-Profiles $script:Profiles
    Show-Profile $in[0]; Save-Cfg
    $lblCurrent.Text = "Imported: $($names -join ', '). Click 'Set credential...' once on this server for its account."
})
Update-ProfileList
if ($script:AutoPicked) { $lblProfile.Text = 'Auto-picked: domain match' }

# Collection members, deployment status, pilot rollouts and clean-up, Windows updates to SCCM (second button row).
. (Join-Path $PSScriptRoot 'SccmExtras-GUI.ps1')

# ---------------------------------------------------------------- helpers
function Get-Cfg {
    $maps = [ordered]@{}
    foreach ($row in $grid.Rows) {
        $maps[[string]$row.Tag] = [pscustomobject]@{
            Publish = [bool]$row.Cells['Publish'].Value; AppName = [string]$row.Cells['AppName'].Value
            Mode = [string]$row.Cells['Mode'].Value; SourceApp = [string]$row.Cells['SourceApp'].Value
            Supersede = [bool]$row.Cells['Supersede'].Value; Collection = [string]$row.Cells['Collection'].Value
            Purpose = [string]$row.Cells['Purpose'].Value; Folder = ([string]$row.Cells['Folder'].Value).Trim().Trim('\')
        }
    }
    [pscustomobject]@{
        ProfileName = [string]$script:ActiveProfile.Name
        Server = $txtServer.Text.Trim(); SiteCode = $txtSite.Text.Trim(); Share = $txtShare.Text.Trim().TrimEnd('\')
        DPGroup = $cmbDP.Text.Trim(); DefaultFolder = $cmbFolder.Text.Trim().Trim('\'); UseCurrentAccount = $rbCurrent.Checked; ConnectionMode = @($script:ModeItems.Keys)[[Math]::Max(0, $cmbMode.SelectedIndex)]; DownloadsFolder = $txtDl.Text.Trim(); LogFolder = $txtLogDir.Text.Trim(); SuppressRestart = $chkNoReboot.Checked
        DeadlineHours = [Math]::Round(($dtDeadline.Value - $dtAvail.Value).TotalHours, 2); AvailableAsap = $dtAvail.Asap.Checked; DeadlineAsap = $dtDeadline.Asap.Checked
        UserNotification = @($script:SccmNotifyOptions.Keys)[[Math]::Max(0, $cmbNotify.SelectedIndex)]
        Products = [pscustomobject]$maps
        # Pilot rollouts, clean-up and Windows updates to SCCM (SccmExtras-GUI.ps1)
        PilotEnabled = [bool]$script:Extra.PilotEnabled; PilotCollection = [string]$script:Extra.PilotCollection
        PilotDays = $script:Extra.PilotDays; PilotMaxFailPercent = $script:Extra.PilotMaxFailPercent
        RetireOld = [bool]$script:Extra.RetireOld; KeepVersions = $script:Extra.KeepVersions; WinUpd = $script:Extra.WinUpd
    }
}
function Save-Cfg {
    $c = Get-Cfg
    $c | Select-Object * -ExcludeProperty DownloadsFolder, LogFolder | ConvertTo-Json -Depth 4 | Set-Content $SettingsPath -Encoding UTF8
    # The active server profile gets the same values (sccm-profiles.json travels with the tool folder).
    $list = @($script:Profiles)
    $upd = New-ProfileFrom $c $script:ActiveProfile.Name $script:ActiveProfile.Domain
    $script:Profiles = @(@($list | Where-Object Name -ne $upd.Name) + $upd | Sort-Object Name)
    $script:ActiveProfile = $upd
    try { Write-Profiles $script:Profiles } catch { Add-LogLine ('{0:yyyy-MM-dd HH:mm:ss} [WARN] Could not save the server profiles to {1}: {2}' -f (Get-Date), $ProfilesPath, $_.Exception.Message) }
    # The installers folder and log folder are shared with the download window: save them there.
    $mf = Get-SettingsFile $script:CptData 'settings'
    $m = $null
    if ($mf.Load) { try { $m = Get-Content $mf.Load -Raw | ConvertFrom-Json } catch { } }
    if (-not $m) { $m = [pscustomobject]@{} }
    $m | Add-Member -NotePropertyName TargetFolder -NotePropertyValue $c.DownloadsFolder -Force
    $m | Add-Member -NotePropertyName LogFolder -NotePropertyValue $c.LogFolder -Force
    $m | ConvertTo-Json | Set-Content $mf.Save -Encoding UTF8
}

# Shows the downloaded versions for a folder. If that folder has no downloads (no versions.json)
# but a folder next to it does, offer to use that one instead.
function Set-DownloadsFolder([string]$Path, [bool]$Ask = $true) {
    $Path = ConvertTo-PlainPath $Path
    $hasData = { param($f) $f -and (Test-Path -LiteralPath (Join-Path $f 'versions.json')) }
    if ($Ask -and -not (& $hasData $Path)) {
        $near = @((Join-Path $Path 'Downloads'), (Split-Path $Path -Parent)) | Where-Object { & $hasData $_ } | Select-Object -First 1
        if ($near) {
            $a = [Windows.Forms.MessageBox]::Show("No downloaded installers were found in:`n$Path`n`nBut they were found in:`n$near`n`nUse that folder?", 'Publish to SCCM', 'YesNo', 'Question')
            if ($a -eq 'Yes') { $Path = $near }
        }
    }
    $txtDl.Text = $Path
    foreach ($row in $grid.Rows) {
        $pkg = Get-LocalPackage $Path $row.Tag
        $row.Cells['Downloaded'].Value = $(if ($pkg) { $pkg.Version } else { '-' })
    }
}

function Add-LogLine([string]$line) {
    $color = switch -Regex ($line) { '\[OK\]' { 'Green' } '\[SKIP\]' { 'Teal' } '\[WARN\]' { 'DarkOrange' } '\[ERROR\]' { 'Red' } default { 'Black' } }
    $txtLog.SelectionStart = $txtLog.TextLength; $txtLog.SelectionColor = [Drawing.Color]::$color
    $txtLog.AppendText($line + [Environment]::NewLine); $txtLog.ScrollToCaret()
}
function Format-Size([double]$b) { if ($b -ge 1GB) { '{0:N2} GB' -f ($b / 1GB) } else { '{0:N1} MB' -f ($b / 1MB) } }
function Set-Busy([bool]$busy) {
    foreach ($c in @($grpConn, $btnPublish, $btnPublishDeploy, $btnSave, $btnDeploy, $txtDl, $btnDl, $txtLogDir, $btnLogDir, $grid, $cmbNotify, $btnSync, $cmbFolder) + @($script:ExtraButtons)) { if ($c) { $c.Enabled = -not $busy } }
    $dtAvail.Enabled = -not $busy; $dtDeadline.Enabled = -not $busy
    $btnCancel.Enabled = $busy
    if ($busy) { $btnLog.Enabled = $true }
}

# Newest SCCM app per product (names "<App name> <version>"), shown in the grid after loading.
function Update-InSccm($apps) {
    foreach ($row in $grid.Rows) {
        $prefix = "$($row.Cells['AppName'].Value) "
        $match = @($apps | Where-Object { $_.StartsWith($prefix, 'OrdinalIgnoreCase') })
        $row.Cells['InSccm'].Value = if ($match) {
            ($match | Sort-Object { try { [version](ConvertTo-DetectVersion $_.Substring($prefix.Length)) } catch { [version]'0.0' } } | Select-Object -Last 1)
        } else { '(none)' }
    }
}

function Test-Inputs([bool]$forPublish) {
    $c = Get-Cfg
    $missing = @()
    if (-not $c.Server) { $missing += 'SCCM server' }
    if (-not $c.SiteCode) { $missing += 'site code' }
    if ($forPublish) {
        if ($c.Share -notmatch '^\\\\[^\\]+\\[^\\]+') { $missing += 'source share (\\server\share\...)' }
        if (-not $c.DPGroup) { $missing += 'distribution point group' }
    }
    if (-not $c.UseCurrentAccount -and -not (Get-SccmCredential)) {
        $missing += $(if ($script:SccmCredentialProblem) { 'the SCCM account again (the saved one was made on another PC or by another user): click "Set credential..."' } else { 'saved credential (Set credential...)' })
    }
    # Folders must exist on THIS machine.
    $problems = @()
    if ($forPublish -and -not (Test-Path -LiteralPath $c.DownloadsFolder)) { $problems += "Downloads folder '$($c.DownloadsFolder)' does not exist on this computer." }
    if ($c.LogFolder) { $problems += Test-WritableFolder $c.LogFolder 'Log folder' }
    $problems = @($problems | Where-Object { $_ })
    if ($missing -or $problems) {
        $text = @()
        if ($missing) { $text += "Please fill in: $($missing -join ', ')" }
        if ($problems) { $text += ($problems -join "`n") + "`nUse the Browse buttons to pick folders on this computer." }
        [Windows.Forms.MessageBox]::Show(($text -join "`n`n"), 'Publish to SCCM', 'OK', 'Warning') | Out-Null; return $false
    }
    $true
}

# ---------------------------------------------------------------- background run
$script:sync = $null; $script:ps = $null; $script:handle = $null; $script:action = ''
# The separate deploy step: pick applications (the ones just published are ticked), a collection,
# Available/Required, the times and restart behaviour, then deploy.
function Show-DeployDialog([string[]]$Preselect = @()) {
    if (-not $script:Lists) {
        [Windows.Forms.MessageBox]::Show('Click "Test connection and load SCCM lists" first, so the packages and collections can be shown.', 'Option 3 - Deploy', 'OK', 'Information') | Out-Null
        return
    }
    $dlg = New-Object Windows.Forms.Form -Property @{ Text = 'Option 3 - Deploy existing packages to a collection'; Size = New-Object Drawing.Size(660, 640)
        StartPosition = 'CenterParent'; Font = $form.Font; FormBorderStyle = 'FixedDialog'; MaximizeBox = $false; MinimizeBox = $false }
    $add = { param($t, $p) $c = New-Object "Windows.Forms.$t" -Property $p; $dlg.Controls.Add($c); $c }
    & $add Label @{ Text = 'Deploy packages that are already in SCCM (for example after option 1). Pick the packages and the collection to deploy to.'; Location = '12,10'; Size = '620,34'; ForeColor = 'Gray' } | Out-Null
    & $add Label @{ Text = 'Package (application in SCCM):'; Location = '12,52'; AutoSize = $true } | Out-Null
    $cmbApp = & $add ComboBox @{ Location = '12,72'; Width = 520; DropDownStyle = 'DropDown'; AutoCompleteMode = 'SuggestAppend'; AutoCompleteSource = 'ListItems'; MaxDropDownItems = 20 }
    $cmbApp.Items.AddRange(@(@($Preselect) + @($script:Lists.Apps) | Where-Object { $_ } | Select-Object -Unique))
    $btnAdd = & $add Button @{ Text = 'Add'; Location = '540,70'; Size = '92,27' }
    & $add Label @{ Text = 'Packages to deploy (untick to leave one out):'; Location = '12,106'; AutoSize = $true } | Out-Null
    $lst = & $add CheckedListBox @{ Location = '12,126'; Size = '520,170'; CheckOnClick = $true }
    foreach ($p in $Preselect) { if ($p) { [void]$lst.Items.Add($p, $true) } }
    $btnRemove = & $add Button @{ Text = 'Remove'; Location = '540,126'; Size = '92,27' }
    $btnAdd.Add_Click({
        $n = $cmbApp.Text.Trim()
        if (-not $n) { return }
        if ($script:Lists.Apps -notcontains $n -and $Preselect -notcontains $n) { [Windows.Forms.MessageBox]::Show("'$n' is not an application in SCCM. Pick it from the dropdown.", 'Option 3 - Deploy', 'OK', 'Warning') | Out-Null; return }
        if (-not $lst.Items.Contains($n)) { [void]$lst.Items.Add($n, $true) }
        $cmbApp.Text = ''
    })
    $btnRemove.Add_Click({ if ($lst.SelectedIndex -ge 0) { $lst.Items.RemoveAt($lst.SelectedIndex) } })

    & $add Label @{ Text = 'Collection:'; Location = '12,314'; AutoSize = $true } | Out-Null
    $cmbC = & $add ComboBox @{ Location = '140,310'; Width = 492; DropDownStyle = 'DropDown'; AutoCompleteMode = 'SuggestAppend'; AutoCompleteSource = 'ListItems'; MaxDropDownItems = 20 }
    $cmbC.Items.AddRange(@($script:Lists.Collections))
    & $add Label @{ Text = 'Purpose:'; Location = '12,346'; AutoSize = $true } | Out-Null
    $cmbP = & $add ComboBox @{ Location = '140,342'; Width = 140; DropDownStyle = 'DropDownList' }
    $cmbP.Items.AddRange(@('Available', 'Required')); $cmbP.SelectedIndex = 0
    & $add Label @{ Text = 'Available from:'; Location = '12,378'; AutoSize = $true } | Out-Null
    $dtA = New-WhenBox $dlg 140 374 $dtAvail.Value; $dtA.Asap.Checked = $dtAvail.Asap.Checked
    & $add Label @{ Text = 'Deadline:'; Location = '12,410'; AutoSize = $true } | Out-Null
    $dtD = New-WhenBox $dlg 140 406 $dtDeadline.Value; $dtD.Asap.Checked = $dtDeadline.Asap.Checked; $dtD.Enabled = $false
    $cmbP.Add_SelectedIndexChanged({ $dtD.Enabled = $cmbP.Text -eq 'Required' })
    & $add Label @{ Text = 'User notifications:'; Location = '12,442'; AutoSize = $true } | Out-Null
    $cmbN = & $add ComboBox @{ Location = '140,438'; Width = 492; DropDownStyle = 'DropDownList' }
    $cmbN.Items.AddRange(@($script:SccmNotifyOptions.Values)); $cmbN.SelectedIndex = [Math]::Max(0, $cmbNotify.SelectedIndex)
    $chkR = & $add CheckBox @{ Text = 'Suppress restarts (no restart outside maintenance windows)'; Location = '12,474'; AutoSize = $true; Checked = $chkNoReboot.Checked }
    $btnGo = & $add Button @{ Text = 'Deploy'; Location = '432,540'; Size = '95,30' }
    $btnX = & $add Button @{ Text = 'Close'; Location = '537,540'; Size = '95,30'; DialogResult = 'Cancel' }
    $dlg.CancelButton = $btnX
    $btnGo.Add_Click({
        $apps = @($lst.CheckedItems | ForEach-Object { [string]$_ })
        $col = $cmbC.Text.Trim()
        $un = @($script:SccmNotifyOptions.Keys)[[Math]::Max(0, $cmbN.SelectedIndex)]
        $msg = @()
        if (-not $apps) { $msg += 'Add at least one package (pick it in the dropdown and click Add).' }
        if (-not $col) { $msg += 'Choose a collection.' } elseif ($script:Lists.Collections -notcontains $col) { $msg += "Collection '$col' is not in the SCCM list. Pick it from the dropdown." }
        if ($cmbP.Text -eq 'Required' -and -not $dtD.Asap.Checked -and -not $dtA.Asap.Checked -and $dtD.Value -lt $dtA.Value) { $msg += 'The deadline must be after the available time.' }
        if ($un -eq 'HideAll' -and $cmbP.Text -ne 'Required') { $msg += '"Hide in Software Center" works only with Purpose = Required.' }
        if ($msg) { [Windows.Forms.MessageBox]::Show(($msg -join "`n"), 'Option 3 - Deploy', 'OK', 'Warning') | Out-Null; return }
        $when = if ($cmbP.Text -eq 'Required') { "available $($dtA.Text), deadline $($dtD.Text)" } else { "available $($dtA.Text)" }
        $ok = [Windows.Forms.MessageBox]::Show("Deploy as $($cmbP.Text) to '$col' ($when)`nUser notifications: $($cmbN.Text)`n`n$($apps -join "`n")`n`nContinue?", 'Option 3 - Deploy', 'YesNo', 'Question')
        if ($ok -ne 'Yes') { return }
        $script:DeployRequest = [pscustomobject]@{ Apps = $apps; Collection = $col; Purpose = $cmbP.Text; Available = $dtA.Value; Deadline = $dtD.Value; SuppressRestart = $chkR.Checked; UserNotification = $un }
        $dlg.DialogResult = 'OK'; $dlg.Close()
    })
    $script:DeployRequest = $null
    Set-Branding $dlg 'Deploy' -FooterOnly
    if ($script:DeployDialogProbe) { & $script:DeployDialogProbe $dlg; return }
    if ($dlg.ShowDialog((Get-OwnerForm)) -eq 'OK' -and $script:DeployRequest) {
        Start-Background 'Deploy' $script:DeployRequest.Apps $script:DeployRequest
    }
}
function Start-Background([string]$Action, [string[]]$Products, $Deploy = $null, $RunCfg = $null) {
    if (-not $RunCfg) { $RunCfg = Get-Cfg }
    Save-Cfg
    $txtLog.Clear()
    Set-Busy $true
    $script:action = $Action
    $script:sync = New-PatchSync
    $script:sync.Lists = $null
    $barOverall.Maximum = [Math]::Max(1, $Products.Count); $barOverall.Value = 0
    $rs = [runspacefactory]::CreateRunspace(); $rs.ApartmentState = 'STA'; $rs.Open()
    $script:ps = [powershell]::Create(); $script:ps.Runspace = $rs
    [void]$script:ps.AddScript({
        param($CorePath, $SccmCorePath, $Sync, $Cfg, $Action, $Products, $Available, $Deploy, $Deadline)
        . $CorePath; . $SccmCorePath
        Start-SccmRun -Sync $Sync -Cfg $Cfg -Action $Action -Products $Products -Maps $Cfg.Products -Available $Available -Deadline $Deadline -Deploy $Deploy
    }).AddArgument($CorePath).AddArgument($SccmCorePath).AddArgument($script:sync).AddArgument($RunCfg).AddArgument($Action).AddArgument($Products).AddArgument($dtAvail.Value).AddArgument($Deploy).AddArgument($dtDeadline.Value)
    $script:handle = $script:ps.BeginInvoke()
    $timer.Start()
}

$timer = New-Object Windows.Forms.Timer -Property @{ Interval = 300 }
$script:TickBody = {
    $s = $script:sync
    if (-not $s) { return }
    $line = $null
    while ($s.LogQueue.TryDequeue([ref]$line)) { Add-LogLine $line }
    $barOverall.Value = [Math]::Min($s.Step, $barOverall.Maximum)
    if ($script:action -in 'Publish', 'Deploy') { $lblOverall.Text = "Overall: $($s.Step) of $($s.Steps) $(if ($script:action -eq 'Deploy') { 'applications' } else { 'products' })" }

    if ($s.Done) {
        $timer.Stop()
        $barCurrent.Style = 'Blocks'; $barCurrent.Value = 0
        $lblCurrent.Text = $s.Status
        try { $script:ps.EndInvoke($script:handle) | Out-Null } catch { }
        $script:ps.Runspace.Close(); $script:ps.Dispose()
        Set-Busy $false
        if ($script:action -eq 'Test') {
            if ($s.Lists) {
                $script:Lists = $s.Lists
                # The site's software update products, for the Windows updates page (kept for the next start).
                if ($s.UpdateProducts) { try { @($s.UpdateProducts) | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $script:CptData 'sccm-products.json') -Encoding UTF8 } catch { } }
                $cmbDP.Items.Clear(); $cmbDP.Items.AddRange(@($s.Lists.DPGroups))
                $keep = $cmbFolder.Text; $cmbFolder.Items.Clear(); $cmbFolder.Items.AddRange(@($s.Lists.AppFolders | Where-Object { $_ })); $cmbFolder.Text = $keep
                Set-ComboItems $colSrc @('(auto)') $s.Lists.Apps
                Set-ComboItems $colCol $script:FixedCollections $s.Lists.Collections
                Update-InSccm $s.Lists.Apps
                $lblConn.Text = "Connected: $($s.Lists.Collections.Count) collections, $($s.Lists.Apps.Count) applications"
                $lblConn.ForeColor = 'Green'
                if ($script:PendingConsole) { $pc = $script:PendingConsole; $script:PendingConsole = $null; Invoke-ConsoleAction $pc.Kind $pc.App $pc.Collection }
            } else {
                $f = $s.Failure
                $lblConn.Text = "Connection failed: $($f.Reason)"; $lblConn.ForeColor = 'Red'
                $script:PendingConsole = $null
                [Windows.Forms.MessageBox]::Show("Could not connect to SCCM.`n`nWhy: $($f.Reason)`n`nWhat to do: $($f.Fix)`n`nTechnical details:`n$($f.Detail)", 'Publish to SCCM', 'OK', 'Warning') | Out-Null
            }
        } elseif ($script:action -eq 'Deploy') {
            $icon = if ($s.Status -eq 'Finished') { 'Information' } else { 'Warning' }
            $lines = $s.Summary | ForEach-Object { if ($_.Result -eq 'FAILED') { "$($_.Product): FAILED - $($_.Reason)`n   What to do: $($_.Fix)" } else { "$($_.Product): $($_.Result)" } }
            if ($s.Failure) { $lines = @("Could not connect: $($s.Failure.Reason)`n   What to do: $($s.Failure.Fix)") }
            [Windows.Forms.MessageBox]::Show("$($s.Status).`n`n$($lines -join "`n")`n`nLog: $($s.LogFile)", 'Deploy', 'OK', $icon) | Out-Null
        } else {
            $script:LastPublished = @($s.Summary | Where-Object { $_.Result -in 'Published', 'Already in SCCM' } | ForEach-Object Version)
            foreach ($r in $s.Summary) {
                $row = $grid.Rows | Where-Object { $_.Tag -eq $r.Product }
                if ($row) {
                    $row.Cells['Result'].Value = if ($r.Result -eq 'FAILED') { "FAILED: $($r.Reason)" } else { $r.Result }
                    $row.Cells['Result'].ToolTipText = if ($r.Result -eq 'FAILED') { "Why: $($r.Reason)`nWhat to do: $($r.Fix)`n(double-click for details)" } else { '' }
                    $row.Cells['Result'].Tag = if ($r.Result -eq 'FAILED') { $r } else { $null }
                    $row.Cells['Result'].Style.ForeColor = switch ($r.Result) { 'Published' { 'Green' } 'Already in SCCM' { 'Teal' } default { 'Red' } }
                    if ($r.Result -in 'Published', 'Already in SCCM') { $row.Cells['InSccm'].Value = $r.Version }
                }
            }
            $icon = if ($s.Status -eq 'Finished') { 'Information' } else { 'Warning' }
            $failed = @($s.Summary | Where-Object Result -eq 'FAILED')
            if ($s.Failure) { $failed = @($s.Failure) }
            $text = if ($failed) { "`n`n" + (($failed | ForEach-Object { "$(Get-CatalogDisplayName $_.Product): $($_.Reason)`n   What to do: $($_.Fix)" }) -join "`n`n") + "`n`nDouble-click a red Result cell for the technical details." } else { '' }
            [Windows.Forms.MessageBox]::Show("$($s.Status).$text`n`nLog: $($s.LogFile)$(if ($s.ReportPath) { "`nReport: $($s.ReportPath)" })", 'Publish to SCCM', 'OK', $icon) | Out-Null
            Update-ExtraLabel
            if ($script:LastPublished -and -not $script:LastWithDeploy) {
                $a = [Windows.Forms.MessageBox]::Show("The packages are created. Deploy them to a collection now (option 3)?`n`n$($script:LastPublished -join "`n")", 'Publish to SCCM', 'YesNo', 'Question')
                if ($a -eq 'Yes') { Show-DeployDialog $script:LastPublished }
            }
        }
        return
    }
    if ($s.Total -gt 0) {
        $barCurrent.Style = 'Blocks'
        $barCurrent.Value = [int][Math]::Min(1000, 1000 * $s.Bytes / $s.Total)
        $lblCurrent.Text = '{0}  ({1} of {2})' -f $s.Status, (Format-Size $s.Bytes), (Format-Size $s.Total)
    } else {
        $barCurrent.Style = 'Marquee'; $lblCurrent.Text = $s.Status
    }
}
# Any error while refreshing the window stops the timer once (no repeated pop-ups) and is shown in the log.
$timer.Add_Tick({
    try { & $script:TickBody }
    catch {
        $timer.Stop()
        try { Add-LogLine ('{0:yyyy-MM-dd HH:mm:ss} [ERROR] Window update failed: {1}' -f (Get-Date), $_.Exception.Message); Set-Busy $false } catch { }
    }
})

# ---------------------------------------------------------------- events
$btnCred.Add_Click({
    $c = $host.UI.PromptForCredential('SCCM account', 'Account with rights to create and deploy applications in SCCM and write to the source share (DOMAIN\user).', '', '')
    if ($c) { Save-SccmCredential $c; Update-CredLabel; $rbSaved.Checked = $true }
})
$btnShare.Add_Click({
    $d = New-Object Windows.Forms.FolderBrowserDialog -Property @{ Description = 'Source share for SCCM content (pick it under Network, or type \\server\share in the box)'; SelectedPath = $txtShare.Text }
    if ($d.ShowDialog() -eq 'OK') {
        if ($d.SelectedPath -notmatch '^\\\\') {
            [Windows.Forms.MessageBox]::Show("SCCM needs a network path (\\server\share\...), not a local folder like '$($d.SelectedPath)'.", 'Publish to SCCM', 'OK', 'Warning') | Out-Null
        } else { $txtShare.Text = $d.SelectedPath }
    }
})
$btnLogDir.Add_Click({
    $d = New-Object Windows.Forms.FolderBrowserDialog -Property @{ Description = 'Folder for the log files'; SelectedPath = $txtLogDir.Text }
    if ($d.ShowDialog() -eq 'OK') { $txtLogDir.Text = $d.SelectedPath }
})
$btnDl.Add_Click({
    $d = New-Object Windows.Forms.FolderBrowserDialog -Property @{ SelectedPath = $txtDl.Text }
    if ($d.ShowDialog() -eq 'OK') { Set-DownloadsFolder $d.SelectedPath; Save-Cfg }
})
if (-not $HostPage) { $form.Add_Shown({ Set-DownloadsFolder $txtDl.Text }) }   # check the shared folder once the window is visible
$btnTest.Add_Click({ if (Test-Inputs $false) { Start-Background 'Test' @() } })
$btnSave.Add_Click({ Save-Cfg; $lblCurrent.Text = "Settings saved to $SettingsPath" })
$btnLog.Add_Click({ if ($script:sync.LogFile -and (Test-Path $script:sync.LogFile)) { Start-Process notepad.exe $script:sync.LogFile } })
$btnCancel.Add_Click({ $script:sync.Cancel = $true; $btnCancel.Enabled = $false; $lblCurrent.Text = 'Cancelling after the current step...' })
# Option 1 = create the packages only; option 2 = create them and deploy each to its Target collection.
function Start-Publish([bool]$WithDeploy) {
    $grid.EndEdit() | Out-Null
    if (-not (Test-Inputs $true)) { return }
    $rows = @($grid.Rows | Where-Object { $_.Cells['Publish'].Value -eq $true })
    if (-not $rows) { [Windows.Forms.MessageBox]::Show('Tick at least one product in the Publish column.', 'Publish to SCCM') | Out-Null; return }
    if ($WithDeploy) {
        $none = @($rows | Where-Object { -not $_.Cells['Collection'].Value } | ForEach-Object { $_.Cells['AppName'].Value })
        if ($none) { [Windows.Forms.MessageBox]::Show("Pick a Target collection for:`n$($none -join "`n")`n`n(Load the lists with 'Test connection and load SCCM lists' to get the dropdown.)", 'Publish to SCCM', 'OK', 'Warning') | Out-Null; return }
        $req = @($rows | Where-Object { $_.Cells['Purpose'].Value -eq 'Required' })
        if ($req -and -not $dtDeadline.Asap.Checked -and $dtDeadline.Value -le $dtAvail.Value) { [Windows.Forms.MessageBox]::Show('The deadline must be after the available time (or tick ASAP).', 'Publish to SCCM', 'OK', 'Warning') | Out-Null; return }
    }
    $cfgRun = Get-Cfg
    $lines = foreach ($row in $rows) {
        $how = if ($row.Cells['Mode'].Value -eq 'Create new') { 'new' } else { "copy of $($row.Cells['SourceApp'].Value)" }
        $sup = if ($row.Cells['Supersede'].Value) { ', supersedes existing' } else { '' }
        $dep = if ($WithDeploy) { ", deploy $($row.Cells['Purpose'].Value) to '$($row.Cells['Collection'].Value)'" } else { ', package only' }
        "$($row.Cells['AppName'].Value) $($row.Cells['Downloaded'].Value): $how$sup$dep"
    }
    if (-not $WithDeploy) { foreach ($p in $cfgRun.Products.PSObject.Properties) { $p.Value.Collection = '' } }   # no deployment at all
    $when = if ($WithDeploy) { "`n`nAvailable: $($dtAvail.Text); deadline for Required: $($dtDeadline.Text); user notifications: $($cmbNotify.Text)." } else { '' }
    $title = if ($WithDeploy) { 'Option 2 - create + deploy' } else { 'Option 1 - create packages only' }
    $ok = [Windows.Forms.MessageBox]::Show("This will create in SCCM:`n`n$($lines -join "`n")$when`n`nContinue?", $title, 'YesNo', 'Question')
    if ($ok -ne 'Yes') { return }
    $script:LastWithDeploy = $WithDeploy
    Start-Background 'Publish' @($rows | ForEach-Object { [string]$_.Tag }) $null $cfgRun
}
$btnPublish.Add_Click({ Start-Publish $false })
$btnPublishDeploy.Add_Click({ Start-Publish $true })
if (-not $HostPage) { $form.Add_FormClosing({
    param($sender, $e)
    if ($script:sync -and -not $script:sync.Done) {
        if ([Windows.Forms.MessageBox]::Show('Work is still running. Stop it and close?', 'Publish to SCCM', 'YesNo') -ne 'Yes') { $e.Cancel = $true; return }
        $script:sync.Cancel = $true
    }
    try { Save-Cfg } catch { }
}) }

# ---------------------------------------------------------------- layout (2026-12 redesign)
# Everything above builds the controls and their logic; this part only arranges them:
#   top bar  : server profile, connection status, Connection... and Tools menu
#   left     : the packages (find box, quick filters, status column; rarely used columns on demand)
#   right    : Schedule, Behaviour and "Ready to run" (summary + pre-flight check)
#   bottom   : what should happen (1 / 2 / 3), Run, then progress and log.
# The connection settings and the two folders open in their own window (Connection...);
# the extra SCCM tools are in the Tools menu. Hidden buttons keep working through Invoke-ButtonClick.
$script:Accent = [Drawing.Color]::FromArgb(31, 78, 121)
$fontB = New-Object Drawing.Font('Segoe UI', 9, [Drawing.FontStyle]::Bold)
$fontH = New-Object Drawing.Font('Segoe UI Semibold', 10)
$TBLR = [Windows.Forms.AnchorStyles]'Top, Bottom, Left, Right'; $TBR = [Windows.Forms.AnchorStyles]'Top, Bottom, Right'
$TRx = [Windows.Forms.AnchorStyles]'Top, Right'   # ($R is reused as a row variable above)
$BLx = [Windows.Forms.AnchorStyles]'Bottom, Left'; $BRx = [Windows.Forms.AnchorStyles]'Bottom, Right'; $BLRx = [Windows.Forms.AnchorStyles]'Bottom, Left, Right'
# A click on a button that is hidden (PerformClick needs it visible); does nothing if it is disabled.
function Invoke-ButtonClick([Windows.Forms.Button]$b) {
    if (-not $b -or -not $b.Enabled) { return }
    $b.GetType().GetMethod('OnClick', [Reflection.BindingFlags]'Instance, NonPublic').Invoke($b, @([EventArgs]::Empty)) | Out-Null
}
function New-FlatButton($parent, [string]$text, $loc, $size, $anchor = $null) {
    $b = Add-Control $parent Button @{ Text = $text; Location = $loc; Size = $size; FlatStyle = 'Flat'; BackColor = [Drawing.Color]::White; UseVisualStyleBackColor = $false }
    $b.FlatAppearance.BorderColor = [Drawing.Color]::FromArgb(206, 212, 220)
    if ($anchor) { $b.Anchor = $anchor }
    $b
}
function New-Card($parent, [string]$title, $loc, $size, $anchor) {
    $g = Add-Control $parent GroupBox @{ Text = $title; Location = $loc; Size = $size; Anchor = $anchor; Font = $fontH; ForeColor = $script:Accent }
    $g
}
function Add-CardControl($card, $c, $loc) { $card.Controls.Add($c); $c.Location = $loc; $c.Font = $form.Font; if ($c -isnot [Windows.Forms.Button]) { $c.ForeColor = [Drawing.Color]::Black }; $c }

# The old placement: labels that are not kept in a variable are found by their text.
$oldLabels = @{}
foreach ($c in @($form.Controls)) { if ($c -is [Windows.Forms.Label] -and $c.Text) { $oldLabels[$c.Text] = $c } }
foreach ($c in @($grpConn.Controls)) { if ($c -is [Windows.Forms.Label] -and $c.Text) { $oldLabels[$c.Text] = $c } }
foreach ($t in @($oldLabels.Keys)) { if ($t -like 'Packages (tick Publish)*' -or $t -in 'Available from:', 'Deadline (Required):', 'User notifications:', 'Console folder for new apps:') { $oldLabels[$t].Visible = $false } }
foreach ($c in @($btnPublish, $btnPublishDeploy, $btnDeploy, $btnLog, $btnSync, $lblOptions, $lblExtra) + @($script:ExtraButtons)) { $c.Visible = $false }

# ---- connection window: the connection box, laid out top to bottom, plus the two folders
$pnlConn = New-Object Windows.Forms.Panel -Property @{ Size = '680,500'; Font = $form.Font }
$place = {
    param($c, [int]$x, [int]$y, [int]$w = 0)
    $c.Parent.Controls.Remove($c); $pnlConn.Controls.Add($c); $c.Location = New-Object Drawing.Point($x, $y); $c.Anchor = [Windows.Forms.AnchorStyles]'Top, Left'
    if ($w) { $c.Width = $w }
}
# One label column, as wide as the longest label (measured, so big fonts never push a label under its box).
$connLabels = 'Server profile:', 'SCCM server (with console):', 'Distribution point group:', 'Source share (UNC):', 'Downloads folder:', 'Log folder:', 'Run as:', 'How to reach SCCM:'
$colX = 16 + [Math]::Max(130, (($connLabels | ForEach-Object { Get-TextWidth $_ $fontB }) | Measure-Object -Maximum).Maximum) + 14
$rX = 664
$lc = { param([string]$text, [int]$y)
    $l = $oldLabels[$text]
    if ($l) { & $place $l 16 ($y + 4) } else { $l = Add-Control $pnlConn Label @{ Text = $text; Location = "16,$($y + 4)"; AutoSize = $true } }
    $l.Font = $form.Font; $l.AutoSize = $true; $l }
$bw = { param([string]$t) (Get-TextWidth $t $form.Font) + 26 }
$y = 16
& $lc 'Server profile:' $y | Out-Null; & $place $cmbProfile $colX $y ($rX - $colX)
$y += 34; $x = $colX
foreach ($b in $btnPNew, $btnPSave, $btnPRen, $btnPDel, $btnPExp, $btnPImp) {
    $w = & $bw $b.Text
    if ($x + $w -gt $rX) { $x = $colX; $y += 34 }
    & $place $b $x $y $w; $b.Height = 28; $x += $w + 6
}
$y += 32; & $place $lblProfile $colX $y
$y += 28
$siteW = 70; $siteLblW = Get-TextWidth 'Site code:' $form.Font
& $lc 'SCCM server (with console):' $y | Out-Null; & $place $txtServer $colX $y ($rX - $siteW - $siteLblW - 18 - $colX)
& $lc 'Site code:' $y | Out-Null; $oldLabels['Site code:'].Left = $rX - $siteW - $siteLblW - 8; & $place $txtSite ($rX - $siteW) $y $siteW
$y += 36; & $lc 'Distribution point group:' $y | Out-Null; & $place $cmbDP $colX $y ($rX - $colX)
$brW = & $bw 'Browse...'
$y += 36; & $lc 'Source share (UNC):' $y | Out-Null; & $place $txtShare $colX $y ($rX - $brW - 6 - $colX); & $place $btnShare ($rX - $brW) ($y - 1) $brW; $btnShare.Height = 26
$hint = $oldLabels['(each version goes to <share>\<product>\<version>)']; if ($hint) { & $place $hint $colX ($y + 28) }
$y += 54; & $lc 'Downloads folder:' $y | Out-Null; & $place $txtDl $colX $y ($rX - $brW - 6 - $colX); & $place $btnDl ($rX - $brW) ($y - 1) $brW; $btnDl.Height = 26
$y += 36; & $lc 'Log folder:' $y | Out-Null; & $place $txtLogDir $colX $y ($rX - $brW - 6 - $colX); & $place $btnLogDir ($rX - $brW) ($y - 1) $brW; $btnLogDir.Height = 26
$y += 42; & $lc 'Run as:' $y | Out-Null
& $place $rbCurrent $colX ($y + 2)
$y += 32; & $place $rbSaved $colX ($y + 2); $rbSaved.AutoSize = $true
$crW = & $bw 'Set credential...'; & $place $btnCred ($rX - $crW) ($y - 1) $crW; $btnCred.Height = 28
$credX = $colX + (Get-TextWidth $rbSaved.Text $form.Font) + 24
& $place $lblCred $credX ($y + 5) ($rX - $crW - 8 - $credX); $lblCred.AutoEllipsis = $true
$y += 42; & $lc 'How to reach SCCM:' $y | Out-Null; & $place $cmbMode $colX $y ($rX - $colX)
$y += 40
$lblConnDlg = Add-Control $pnlConn Label @{ Location = "16,$y"; Size = "$($rX - 16),40"; ForeColor = 'Gray' }
$y += 48
$btnConnClose = Add-Control $pnlConn Button @{ Text = 'Close'; Size = "$([Math]::Max(100, (& $bw 'Close'))),32" }
$btnConnClose.Location = New-Object Drawing.Point(($rX - $btnConnClose.Width), $y)
$btnTest.Text = 'Test connection and load SCCM lists'
& $place $btnTest 0 $y ((Get-TextWidth $btnTest.Text $fontB) + 30); $btnTest.Height = 32; $btnTest.Font = $fontB
$btnTest.Left = $btnConnClose.Left - 8 - $btnTest.Width
$pnlConn.Height = $y + 32 + 16
$btnConnClose.Add_Click({ $f = $this.FindForm(); if ($f) { $f.Close() } })
$grpConn.Visible = $false
function Show-ConnectionDialog {
    $dlg = New-Object Windows.Forms.Form -Property @{ Text = 'SCCM connection'; ClientSize = $pnlConn.Size; StartPosition = 'CenterParent'; Font = $form.Font
        FormBorderStyle = 'FixedDialog'; MaximizeBox = $false; MinimizeBox = $false; ShowInTaskbar = $false }
    # 125% / 150%: the panel is enlarged once (it is reused by every opening of this window), then the window fits it.
    if (Get-Command Set-UiScale -ErrorAction SilentlyContinue) { [void](Set-UiScale $pnlConn) }
    $dlg.ClientSize = $pnlConn.Size
    $dlg.Controls.Add($pnlConn); $pnlConn.Location = '0,0'
    if (Get-Command Set-ModernTheme -ErrorAction SilentlyContinue) { $dlg.BackColor = [Drawing.Color]::White; Set-ModernTheme $dlg }
    # Take the panel back before the window is disposed (Close on a modeless window disposes its controls).
    $dlg.Add_FormClosed({ $this.Controls.Remove($pnlConn) })
    $lblConnDlg.Text = $lblConn.Text; $lblConnDlg.ForeColor = $lblConn.ForeColor
    $dlg.CancelButton = $btnConnClose
    try {
        if ($script:ConnDialogProbe) { & $script:ConnDialogProbe $dlg } else { [void]$dlg.ShowDialog((Get-OwnerForm)) }
    } finally {
        $dlg.Controls.Remove($pnlConn); $dlg.Dispose()
        try { $grid.EndEdit() | Out-Null; Save-Cfg } catch { }
        Update-ConnChip
    }
}
# The connection status shows in the window too (it changes while a test runs).
$lblConn.Add_TextChanged({ $lblConnDlg.Text = $lblConn.Text; $lblConnDlg.ForeColor = $lblConn.ForeColor; Update-ConnChip })

# ---- top bar
Add-Control $form Label @{ Text = 'Profile:'; Location = '12,14'; AutoSize = $true; Font = $fontB } | Out-Null
$cmbProfileTop = Add-Control $form ComboBox @{ Location = '70,10'; Width = 260; DropDownStyle = 'DropDownList' }
$lblChip = Add-Control $form Label @{ Location = '342,9'; Size = '470,26'; TextAlign = 'MiddleLeft'; Font = $fontB; AutoEllipsis = $true; Padding = (New-Object Windows.Forms.Padding(10, 0, 10, 0)) }
$btnConn = New-FlatButton $form 'Connection...' '840,7' '104,30' $TRx
$btnTools = New-FlatButton $form 'Tools  ▾' '950,7' '102,30' $TRx
$tipDl.SetToolTip($btnConn, 'SCCM server, site code, distribution point group, source share, account, downloads and log folders, server profiles; and Test connection.')
function Update-ConnChip {
    $t = $lblConn.Text
    if (-not $txtServer.Text.Trim()) { $t = 'Not set up yet: click Connection...' ; $c = 'Amber' }
    elseif ($t -like 'Connected*') { $c = 'Ok' } elseif ($t -like 'Connection failed*') { $c = 'Bad' } else { $c = 'Grey' }
    $lblChip.Text = $(if ($c -eq 'Grey') { "$($txtServer.Text.Trim())  ·  not connected (Connection... > Test)" } elseif ($c -eq 'Ok') { "$($txtServer.Text.Trim()) ($($txtSite.Text.Trim()))  ·  $t" } else { $t })
    switch ($c) {
        'Ok' { $lblChip.BackColor = [Drawing.Color]::FromArgb(227, 244, 234); $lblChip.ForeColor = [Drawing.Color]::FromArgb(15, 123, 63) }
        'Bad' { $lblChip.BackColor = [Drawing.Color]::FromArgb(253, 231, 229); $lblChip.ForeColor = [Drawing.Color]::FromArgb(196, 43, 28) }
        'Amber' { $lblChip.BackColor = [Drawing.Color]::FromArgb(255, 244, 214); $lblChip.ForeColor = [Drawing.Color]::FromArgb(154, 103, 0) }
        default { $lblChip.BackColor = [Drawing.Color]::FromArgb(237, 240, 243); $lblChip.ForeColor = [Drawing.Color]::FromArgb(95, 107, 122) }
    }
}
# The profile list on top mirrors the one in the connection window.
$script:OrigUpdateProfileList = ${function:Update-ProfileList}
function Update-ProfileList {
    & $script:OrigUpdateProfileList
    $script:TopSwitching = $true
    try {
        $cmbProfileTop.Items.Clear(); foreach ($i in $cmbProfile.Items) { [void]$cmbProfileTop.Items.Add($i) }
        $cmbProfileTop.SelectedIndex = $cmbProfile.SelectedIndex
    } finally { $script:TopSwitching = $false }
    try { Update-ConnChip; Update-Plan } catch { }
}
$cmbProfileTop.Add_SelectedIndexChanged({ if (-not $script:TopSwitching -and $cmbProfileTop.SelectedIndex -ge 0 -and $cmbProfileTop.SelectedIndex -ne $cmbProfile.SelectedIndex) { $cmbProfile.SelectedIndex = $cmbProfileTop.SelectedIndex } })
$btnConn.Add_Click({ Show-ConnectionDialog })
# Tools menu: the extra SCCM windows and the log.
$mnuTools = New-Object Windows.Forms.ContextMenuStrip
$script:ToolItems = @()
foreach ($t in @(@($btnMembers, 'Collection members...'), @($btnStatus, 'Deployment status...'), @($btnRollouts, 'Pilot rollouts and clean-up...'), @($btnWinUpd, 'Windows updates to SCCM...'), @($btnVerScan, 'Version scan...'), @($btnVuln, 'Vulnerabilities (Tenable)...'), @($null, '-'), @($btnSync, 'Sync with the download tab'), @($btnLog, 'Open log'))) {
    if ($t[1] -eq '-') { [void]$mnuTools.Items.Add((New-Object Windows.Forms.ToolStripSeparator)); continue }
    if (-not $t[0]) { continue }
    $it = New-Object Windows.Forms.ToolStripMenuItem($t[1]); $it.Tag = $t[0]
    $it.ToolTipText = $tipDl.GetToolTip($t[0])
    $it.Add_Click({ Invoke-ButtonClick $this.Tag })
    [void]$mnuTools.Items.Add($it); $script:ToolItems += $it
    if ($t[0] -eq $btnVuln -and (Get-Command Show-RunScriptsDialog -ErrorAction SilentlyContinue)) {
        # SCCM Run Scripts has no old button: it opens straight away (enabled together with the Tenable item).
        $rs = New-Object Windows.Forms.ToolStripMenuItem('SCCM Run Scripts...'); $rs.Tag = $btnVuln
        $rs.Add_Click({ Show-RunScriptsDialog })
        [void]$mnuTools.Items.Add($rs); $script:ToolItems += $rs
    }
}
$mnuTools.Add_Opening({ foreach ($it in $script:ToolItems) { $it.Enabled = $it.Tag.Enabled } })
$btnTools.Add_Click({ $mnuTools.Show($btnTools, (New-Object Drawing.Point(0, $btnTools.Height))) })

# ---- packages: toolbar
Add-Control $form Label @{ Text = 'Find:'; Location = '12,52'; AutoSize = $true } | Out-Null
$txtFind = Add-Control $form TextBox @{ Location = '48,48'; Width = 140 }
$script:FilterButtons = @()
$x = 198
foreach ($f in @(@('All', 'All'), @('Update', 'Update available'), @('NotDl', 'Not downloaded'), @('Ticked', 'Ticked'))) {
    $rb = Add-Control $form RadioButton @{ Text = $f[1]; Tag = $f[0]; Appearance = 'Button'; FlatStyle = 'Flat'; Location = "$x,47"; AutoSize = $false; TextAlign = 'MiddleCenter'; Height = 26; Checked = ($f[0] -eq 'All') }
    $rb.Width = (Get-TextWidth $f[1] $form.Font) + 22
    $rb.FlatAppearance.BorderColor = [Drawing.Color]::FromArgb(206, 212, 220); $rb.FlatAppearance.CheckedBackColor = [Drawing.Color]::FromArgb(230, 238, 247)
    $rb.Add_CheckedChanged({ if ($this.Checked) { Set-RowFilter } })
    $x += $rb.Width + 2; $script:FilterButtons += $rb
}
$btnSync2 = New-FlatButton $form '⟳ Sync with downloads' '600,46' "$((Get-TextWidth '⟳ Sync with downloads' $form.Font) + 28),28"
$tipDl.SetToolTip($btnSync2, $tipDl.GetToolTip($btnSync))
$btnSync2.Add_Click({ Invoke-ButtonClick $btnSync; Update-AllStatus; Set-RowFilter })
$btnCols = New-FlatButton $form 'Columns  ▾' "$(796 - ((Get-TextWidth 'Columns  ▾' $form.Font) + 26)),46" "$((Get-TextWidth 'Columns  ▾' $form.Font) + 26),28"
$btnSync2.Left = $btnCols.Left - $btnSync2.Width - 6
if ($btnSync2.Left -lt $x + 4) {   # big fonts: a shorter text, so it never covers the filter buttons
    $btnSync2.Text = '⟳ Sync'; $btnSync2.Width = (Get-TextWidth '⟳ Sync' $form.Font) + 28; $btnSync2.Left = $btnCols.Left - $btnSync2.Width - 6
}

# ---- packages: grid
$grid.Location = '12,80'; $grid.Size = '784,604'; $grid.Anchor = $TBLR
$grid.BackgroundColor = [Drawing.Color]::White; $grid.BorderStyle = 'FixedSingle'
$grid.RowTemplate.Height = 26; foreach ($r in $grid.Rows) { $r.Height = 26 }
$grid.ColumnHeadersDefaultCellStyle.Font = $fontB
$grid.EnableHeadersVisualStyles = $false
$grid.ColumnHeadersDefaultCellStyle.BackColor = [Drawing.Color]::FromArgb(245, 247, 250)
$grid.ColumnHeadersHeightSizeMode = 'DisableResizing'; $grid.ColumnHeadersHeight = 30
$grid.DefaultCellStyle.SelectionBackColor = [Drawing.Color]::FromArgb(230, 238, 247); $grid.DefaultCellStyle.SelectionForeColor = [Drawing.Color]::Black
$grid.Columns['InSccm'].HeaderText = 'In SCCM (newest)'
$grid.Columns['Collection'].HeaderText = 'Target collection (2)'
$colStatus = New-Object Windows.Forms.DataGridViewTextBoxColumn -Property @{ Name = 'Status'; HeaderText = 'Status'; FillWeight = 95; ReadOnly = $true }
$grid.Columns.Insert($grid.Columns['InSccm'].Index + 1, $colStatus)
$grid.Columns['Publish'].HeaderText = '✓'; $grid.Columns['Publish'].FillWeight = 22
$grid.Columns['Publish'].ToolTipText = 'Tick the apps to publish. Click this header to tick or untick all shown.'
foreach ($n in 'AppName', 'SourceApp', 'Supersede', 'Folder') { $grid.Columns[$n].Visible = $false }
$mnuCols = New-Object Windows.Forms.ContextMenuStrip
foreach ($n in 'Downloaded', 'InSccm', 'Status', 'AppName', 'Mode', 'SourceApp', 'Supersede', 'Collection', 'Purpose', 'Folder', 'Result') {
    $it = New-Object Windows.Forms.ToolStripMenuItem($grid.Columns[$n].HeaderText); $it.Tag = $n; $it.CheckOnClick = $true; $it.Checked = $grid.Columns[$n].Visible
    $it.Add_CheckedChanged({ $grid.Columns[$this.Tag].Visible = $this.Checked })
    [void]$mnuCols.Items.Add($it)
}
$btnCols.Add_Click({ $mnuCols.Show($btnCols, (New-Object Drawing.Point(0, $btnCols.Height))) })
$tipDl.SetToolTip($btnCols, 'Show more columns: app name, existing app to copy from, supersede, console folder. Or double-click a row to edit them.')

# Status of a row: compares the downloaded version with the newest one in SCCM.
function Get-RowStatus($row) {
    $dl = [string]$row.Cells['Downloaded'].Value; $in = [string]$row.Cells['InSccm'].Value
    if (-not $dl -or $dl -eq '-') { return @('Not downloaded', 'Grey') }
    if (-not $in -or $in -eq '(connect to see)') { return @('Downloaded', 'Info') }
    if ($in -eq '(none)') { return @('New in SCCM', 'Info') }
    $prefix = "$($row.Cells['AppName'].Value) "
    $v = if ($in.StartsWith($prefix, 'OrdinalIgnoreCase')) { $in.Substring($prefix.Length) } else { @($in -split '\s+')[-1] }
    try { if ([version](ConvertTo-DetectVersion $v) -ge [version](ConvertTo-DetectVersion $dl)) { return @('Up to date', 'Ok') } } catch { if ($v -eq $dl) { return @('Up to date', 'Ok') } }
    @('Update available', 'Warn')
}
function Set-RowStatus($row) {
    $s = Get-RowStatus $row; $c = $row.Cells['Status']
    $c.Value = $s[0]
    $st = $c.Style; $st.Font = $fontB
    switch ($s[1]) {
        'Ok' { $st.ForeColor = [Drawing.Color]::FromArgb(15, 123, 63); $st.BackColor = [Drawing.Color]::FromArgb(227, 244, 234) }
        'Warn' { $st.ForeColor = [Drawing.Color]::FromArgb(154, 103, 0); $st.BackColor = [Drawing.Color]::FromArgb(255, 244, 214) }
        'Info' { $st.ForeColor = $script:Accent; $st.BackColor = [Drawing.Color]::FromArgb(230, 238, 247) }
        default { $st.ForeColor = [Drawing.Color]::FromArgb(95, 107, 122); $st.BackColor = [Drawing.Color]::FromArgb(237, 240, 243) }
    }
    $st.SelectionForeColor = $st.ForeColor; $st.SelectionBackColor = $st.BackColor
}
function Update-AllStatus { foreach ($r in $grid.Rows) { Set-RowStatus $r }; Update-Plan }
$grid.Add_CellValueChanged({
    param($s, $e)
    if ($e.RowIndex -lt 0) { return }
    $n = $grid.Columns[$e.ColumnIndex].Name
    if ($n -in 'Downloaded', 'InSccm', 'AppName') { Set-RowStatus $grid.Rows[$e.RowIndex] }
    if ($n -in 'Publish', 'Collection', 'Purpose', 'Downloaded', 'InSccm') { Update-Plan }
})
# A tick counts at once (not only when the cell is left).
$grid.Add_CurrentCellDirtyStateChanged({ if ($grid.IsCurrentCellDirty -and $grid.CurrentCell -is [Windows.Forms.DataGridViewCheckBoxCell]) { $grid.CommitEdit('CurrentCellChange') | Out-Null } })
$grid.Add_RowsAdded({ param($s, $e) for ($i = $e.RowIndex; $i -lt $e.RowIndex + $e.RowCount; $i++) { $grid.Rows[$i].Height = 26 } })
$grid.Add_ColumnHeaderMouseClick({
    param($s, $e)
    if ($grid.Columns[$e.ColumnIndex].Name -ne 'Publish') { return }
    $grid.EndEdit() | Out-Null
    $shown = @($grid.Rows | Where-Object Visible)
    $on = @($shown | Where-Object { $_.Cells['Publish'].Value -eq $true }).Count -lt $shown.Count
    foreach ($r in $shown) { $r.Cells['Publish'].Value = $on }
})
function Set-RowFilter {
    $f = @($script:FilterButtons | Where-Object Checked)[0].Tag
    $q = $txtFind.Text.Trim()
    $grid.EndEdit() | Out-Null
    $grid.CurrentCell = $null
    foreach ($r in $grid.Rows) {
        $st = [string]$r.Cells['Status'].Value
        $ok = switch ($f) { 'Update' { $st -in 'Update available', 'New in SCCM' } 'NotDl' { $st -eq 'Not downloaded' } 'Ticked' { $r.Cells['Publish'].Value -eq $true } default { $true } }
        if ($ok -and $q) { $ok = ([string]$r.Cells['Product'].Value -like "*$q*") -or ([string]$r.Cells['AppName'].Value -like "*$q*") -or ([string]$r.Cells['Collection'].Value -like "*$q*") }
        $r.Visible = [bool]$ok
    }
}
$txtFind.Add_TextChanged({ Set-RowFilter })
# Double-click a row: its rarely used settings in a small window.
$grid.Add_CellDoubleClick({
    param($s, $e)
    if ($e.RowIndex -lt 0) { return }
    if ($grid.Columns[$e.ColumnIndex].Name -eq 'Result' -and $grid.Rows[$e.RowIndex].Cells['Result'].Tag) { return }   # the failure details window opens instead
    if ($grid.Columns[$e.ColumnIndex].Name -in 'Publish', 'Detection') { return }   # Detection: one click opens its own window
    Show-RowDetails $grid.Rows[$e.RowIndex]
})
function Show-RowDetails($row) {
    $grid.EndEdit() | Out-Null
    $dlg = New-Object Windows.Forms.Form -Property @{ Text = "$($row.Cells['Product'].Value): package settings"; ClientSize = New-Object Drawing.Size(560, 330); StartPosition = 'CenterParent'; Font = $form.Font; FormBorderStyle = 'FixedDialog'; MaximizeBox = $false; MinimizeBox = $false; ShowInTaskbar = $false }
    [void](Register-UiScale $dlg)
    $add = { param($t, $p) $c = New-Object "Windows.Forms.$t" -Property $p; $dlg.Controls.Add($c); $c }
    $y = 16; $boxes = @{}
    foreach ($f in @(@('AppName', 'App name in SCCM (version is added)', 'Text'), @('Mode', 'How to create', 'List'), @('SourceApp', 'Existing app (copy from / supersede)', 'Combo'), @('Supersede', 'Supersede the existing app', 'Check'), @('Collection', 'Target collection (option 2)', 'Combo'), @('Purpose', 'Purpose', 'List'), @('Folder', 'Console folder (empty = default)', 'Text'))) {
        & $add Label @{ Text = $f[1] + ':'; Location = "14,$($y + 4)"; AutoSize = $true } | Out-Null
        $col = $grid.Columns[$f[0]]; $v = $row.Cells[$f[0]].Value
        $b = switch ($f[2]) {
            'Text' { & $add TextBox @{ Location = "250,$y"; Width = 290; Text = [string]$v } }
            'Check' { & $add CheckBox @{ Location = "250,$($y + 2)"; AutoSize = $true; Checked = [bool]$v } }
            default {
                $cb = & $add ComboBox @{ Location = "250,$y"; Width = 290; DropDownStyle = $(if ($f[2] -eq 'List') { 'DropDownList' } else { 'DropDown' }); MaxDropDownItems = 20 }
                foreach ($i in $col.Items) { [void]$cb.Items.Add($i) }
                if ($f[2] -eq 'List') { $cb.SelectedItem = [string]$v } else { $cb.Text = [string]$v; $cb.AutoCompleteMode = 'SuggestAppend'; $cb.AutoCompleteSource = 'ListItems' }
                $cb
            }
        }
        $boxes[$f[0]] = $b; $y += 34
    }
    $ok = & $add Button @{ Text = 'OK'; Location = "350,$($y + 10)"; Size = '90,30'; DialogResult = 'OK' }
    $cx = & $add Button @{ Text = 'Cancel'; Location = "450,$($y + 10)"; Size = '90,30'; DialogResult = 'Cancel' }
    $dlg.AcceptButton = $ok; $dlg.CancelButton = $cx
    if ($script:RowDialogProbe) { $r = & $script:RowDialogProbe $dlg $boxes } else { $r = $dlg.ShowDialog((Get-OwnerForm)) }
    if ($r -eq 'OK') {
        foreach ($k in $boxes.Keys) {
            $b = $boxes[$k]
            $nv = if ($b -is [Windows.Forms.CheckBox]) { $b.Checked } else { $b.Text }
            if ($b -is [Windows.Forms.ComboBox] -and $grid.Columns[$k].Items -notcontains $nv -and $nv) { [void]$grid.Columns[$k].Items.Add($nv) }
            $row.Cells[$k].Value = $nv
        }
    }
    $dlg.Dispose()
}

# ---- right: Schedule
$cardWhen = New-Card $form 'Schedule' '806,42' '246,150' $TRx
$y = 22
Add-CardControl $cardWhen (New-Object Windows.Forms.Label -Property @{ Text = 'Available from'; AutoSize = $true }) "10,$y" | Out-Null
foreach ($w in @(@($dtAvail, ($y + 18)), @($dtDeadline, ($y + 66)))) {
    $o = $w[0]; $yy = $w[1]
    Add-CardControl $cardWhen $o.Date "10,$yy" | Out-Null; $o.Date.Width = 96
    Add-CardControl $cardWhen $o.Time "110,$yy" | Out-Null; $o.Time.Width = 60
    Add-CardControl $cardWhen $o.Asap "176,$($yy + 2)" | Out-Null
}
Add-CardControl $cardWhen (New-Object Windows.Forms.Label -Property @{ Text = 'Deadline (Required rows)'; AutoSize = $true }) "10,$($y + 48)" | Out-Null
$lnkY = $y + 96
Add-CardControl $cardWhen (New-Object Windows.Forms.Label -Property @{ Text = 'Deadline:'; AutoSize = $true; ForeColor = 'Gray' }) "10,$lnkY" | Out-Null
$x = 66
foreach ($d in 1, 3, 7) {
    $ll = New-Object Windows.Forms.LinkLabel -Property @{ Text = "+$d day$(if ($d -gt 1) { 's' })"; AutoSize = $true; Tag = $d; LinkColor = $script:Accent }
    Add-CardControl $cardWhen $ll "$x,$lnkY" | Out-Null; $ll.ForeColor = $script:Accent
    $ll.Add_LinkClicked({ $dtDeadline.Asap.Checked = $false; $dtDeadline.Value = $dtAvail.Value.AddDays([int]$this.Tag) })
    $tipDl.SetToolTip($ll, "Deadline = available time + $($ll.Tag) day(s)")
    $x += 54
}
# ---- right: Behaviour
$cardHow = New-Card $form 'Behaviour' '806,198' '246,214' $TRx
Add-CardControl $cardHow (New-Object Windows.Forms.Label -Property @{ Text = 'User notifications'; AutoSize = $true }) '10,22' | Out-Null
Add-CardControl $cardHow $cmbNotify '10,40' | Out-Null; $cmbNotify.Width = 226; $cmbNotify.DropDownWidth = 440; $cmbNotify.Anchor = 'Top, Left'
Add-CardControl $cardHow (New-Object Windows.Forms.Label -Property @{ Text = 'Console folder for new apps'; AutoSize = $true }) '10,70' | Out-Null
Add-CardControl $cardHow $cmbFolder '10,88' | Out-Null; $cmbFolder.Width = 226; $cmbFolder.DropDownWidth = 360; $cmbFolder.Anchor = 'Top, Left'
Add-CardControl $cardHow $chkNoReboot '10,118' | Out-Null; $chkNoReboot.Text = 'Suppress restarts'; $chkNoReboot.Anchor = 'Top, Left'
$lblExtra2 = Add-CardControl $cardHow (New-Object Windows.Forms.Label -Property @{ Size = '226,34'; ForeColor = 'Gray' }) '10,144'
$lnkPilot = Add-CardControl $cardHow (New-Object Windows.Forms.LinkLabel -Property @{ Text = 'Pilot and clean-up settings...'; AutoSize = $true; LinkColor = $script:Accent }) '10,184'
$lnkPilot.Add_LinkClicked({ Invoke-ButtonClick $btnRollouts })
$script:OrigUpdateExtraLabel = ${function:Update-ExtraLabel}
function Update-ExtraLabel { & $script:OrigUpdateExtraLabel; $lblExtra2.Text = $lblExtra.Text -replace '  \|  ', "`n"; $lblExtra2.ForeColor = $lblExtra.ForeColor }
Update-ExtraLabel
# ---- right: Ready to run
$cardPlan = New-Card $form 'Ready to run' '806,418' '246,266' $TBR
$lblPlan = Add-CardControl $cardPlan (New-Object Windows.Forms.Label -Property @{ Size = '226,182'; Anchor = $TBLR }) '10,22'
$btnPre = New-FlatButton $form '4 · Pre-flight check' '0,692' "$((Get-TextWidth '4 · Pre-flight check' $form.Font) + 26),34" $BLx
$tipDl.SetToolTip($btnPre, 'Checks before you run: connection, account, source share writable, DP group, every ticked installer downloaded and digitally signed, collections and deadline. Nothing is changed in SCCM.')

# ---- bottom: what should happen, Run
$script:OptButtons = @()
$x = 12
foreach ($o in @(@(1, '1 · Create packages only'), @(2, '2 · Create + deploy to collection'), @(3, '3 · Deploy existing package'))) {
    $rb = Add-Control $form RadioButton @{ Text = $o[1]; Tag = $o[0]; Appearance = 'Button'; FlatStyle = 'Flat'; Location = "$x,692"; Size = "$((Get-TextWidth $o[1] $fontB) + 26),34"; TextAlign = 'MiddleCenter'; Anchor = $BLx; Checked = ($o[0] -eq 1) }
    $rb.FlatAppearance.BorderColor = [Drawing.Color]::FromArgb(206, 212, 220); $rb.FlatAppearance.CheckedBackColor = [Drawing.Color]::FromArgb(230, 238, 247)
    $rb.Add_CheckedChanged({ $this.Font = $(if ($this.Checked) { $fontB } else { $form.Font }); $this.ForeColor = $(if ($this.Checked) { $script:Accent } else { [Drawing.Color]::Black }); if ($this.Checked) { Update-Plan } })
    $x += $rb.Width + 2; $script:OptButtons += $rb
}
$btnPre.Left = $x + 6   # 4 · Pre-flight check, right after the three options
$tipDl.SetToolTip($script:OptButtons[0], 'Option 1: create the applications in SCCM (content on the DP group), no deployment.')
$tipDl.SetToolTip($script:OptButtons[1], 'Option 2: create the applications and deploy each one to its Target collection.')
$tipDl.SetToolTip($script:OptButtons[2], 'Option 3: deploy applications that are already in SCCM (for example after option 1).')
$script:OptButtons[0].Font = $fontB; $script:OptButtons[0].ForeColor = $script:Accent
# Run sits at the bottom of the "Ready to run" card (what it will do is written right above it).
$btnRun = Add-Control $cardPlan Button @{ Text = 'Run'; Location = '10,214'; Size = '226,40'; Anchor = $BLRx; Font = $fontB }
$btnSave.Location = '952,692'; $btnSave.Size = '100,34'; $btnSave.Anchor = $BRx
$btnCancel.Location = '872,692'; $btnCancel.Size = '74,34'; $btnCancel.Anchor = $BRx
function Get-Option { [int](@($script:OptButtons | Where-Object Checked)[0].Tag) }
$btnRun.Add_Click({
    switch (Get-Option) { 1 { Start-Publish $false } 2 { Start-Publish $true } 3 { Show-DeployDialog @($script:LastPublished) } }
})
# Run follows the old buttons: disabled while something runs.
$btnPublish.Add_EnabledChanged({ $btnRun.Enabled = $btnPublish.Enabled; $btnPre.Enabled = $btnPublish.Enabled })

# What the Run button will do, and a short plan on the right.
function Update-Plan {
    $t = @($grid.Rows | Where-Object { $_.Cells['Publish'].Value -eq $true })
    $opt = Get-Option
    $btnRun.Text = switch ($opt) { 1 { "▶  Run 1 · create $($t.Count) package(s)" } 2 { "▶  Run 2 · create + deploy $($t.Count)" } 3 { '▶  Run 3 · choose packages to deploy' } }
    $lines = @()
    if ($opt -eq 3) { $lines += 'Option 3 opens a window: pick packages that are already in SCCM and the collection to deploy them to.' }
    elseif (-not $t.Count) { $lines += 'Tick the apps to publish in the ✓ column (click its header to tick all shown).' }
    else {
        $g = @($t | Group-Object { [string]$_.Cells['Status'].Value } | ForEach-Object { "$($_.Count) $($_.Name.ToLower())" })
        $lines += "$($t.Count) app(s) ticked: $($g -join ', ')."
        $nd = @($t | Where-Object { $_.Cells['Status'].Value -eq 'Not downloaded' })
        if ($nd.Count) { $lines += "Not downloaded yet: $(@($nd | ForEach-Object { $_.Cells['Product'].Value }) -join ', ')." }
        if ($opt -eq 2) {
            $c = @($t | Group-Object { $(if ($_.Cells['Collection'].Value) { "$($_.Cells['Collection'].Value) ($($_.Cells['Purpose'].Value))" } else { '(no collection!)' }) } | ForEach-Object { "• $($_.Name): $($_.Count)" })
            $lines += "Deploys to:`n$($c -join "`n")"
        } else { $lines += 'Packages only: nothing is deployed.' }
    }
    if ($script:PreFlightNote) { $lines += $script:PreFlightNote }
    $lblPlan.Text = $lines -join "`n`n"
}

# Pre-flight: everything that can be checked before anything changes in SCCM.
function Get-PreFlight {
    $grid.EndEdit() | Out-Null
    $c = Get-Cfg; $opt = Get-Option
    $out = New-Object System.Collections.Generic.List[object]
    $add = { param($l, $what, $detail) $out.Add([pscustomobject]@{ Level = $l; Check = $what; Detail = $detail }) }
    if ($c.Server -and $c.SiteCode) { & $add 'Ok' 'SCCM server and site' "$($c.Server), site $($c.SiteCode)" } else { & $add 'Bad' 'SCCM server and site' 'Fill them in under Connection...' }
    if ($c.UseCurrentAccount) { & $add 'Ok' 'Account' "$env:USERDOMAIN\$env:USERNAME (current account)" }
    elseif (Get-SccmCredential) { & $add 'Ok' 'Account' "$((Get-SccmCredential).UserName) (saved)" }
    else { & $add 'Bad' 'Account' 'No saved credential: Connection... > Set credential...' }
    if ($script:Lists) { & $add 'Ok' 'Connection' $lblConn.Text } else { & $add 'Warn' 'Connection' 'Not tested yet: Connection... > Test connection (collections and DP group are checked after that)' }
    if ($opt -ne 3) {
        if ($c.Share -notmatch '^\\\\[^\\]+\\[^\\]+') { & $add 'Bad' 'Source share' 'Needs a network path (\\server\share\...)' }
        elseif (-not (Test-Path -LiteralPath $c.Share)) { & $add 'Bad' 'Source share' "$($c.Share) cannot be reached from this computer" }
        else {
            $probe = Join-Path $c.Share ".cpt-preflight-$PID.tmp"
            try { [IO.File]::WriteAllText($probe, 'test'); Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue; & $add 'Ok' 'Source share' "$($c.Share) (writable)" }
            catch { & $add 'Bad' 'Source share' "$($c.Share) is not writable: $($_.Exception.Message)" }
        }
        if (-not $c.DPGroup) { & $add 'Bad' 'Distribution point group' 'Choose one under Connection...' }
        elseif ($script:Lists -and @($script:Lists.DPGroups) -notcontains $c.DPGroup) { & $add 'Bad' 'Distribution point group' "'$($c.DPGroup)' is not in SCCM" }
        else { & $add 'Ok' 'Distribution point group' $c.DPGroup }
        if ($c.DownloadsFolder -and (Test-Path -LiteralPath $c.DownloadsFolder)) { & $add 'Ok' 'Downloads folder' $c.DownloadsFolder } else { & $add 'Bad' 'Downloads folder' "$($c.DownloadsFolder) does not exist on this computer" }
        $rows = @($grid.Rows | Where-Object { $_.Cells['Publish'].Value -eq $true })
        if (-not $rows.Count) { & $add 'Bad' 'Apps' 'Nothing is ticked' }
        foreach ($r in $rows) {
            $name = [string]$r.Cells['Product'].Value
            $pkg = Get-LocalPackage $c.DownloadsFolder ([string]$r.Tag)
            if (-not $pkg) { & $add 'Bad' $name 'Not downloaded: run the download first'; continue }
            $sig = ''
            if ((Test-Path -LiteralPath $pkg.Path -PathType Leaf) -and $pkg.Path -match '\.(msi|exe|msix)$') {
                try {
                    $s = Get-AuthenticodeSignature -LiteralPath $pkg.Path
                    $who = if ($s.SignerCertificate) { ($s.SignerCertificate.Subject -replace '^CN="?([^",]+).*', '$1') } else { '' }
                    $sig = switch ([string]$s.Status) { 'Valid' { "signed by $who" } 'NotSigned' { 'NOT SIGNED' } default { "signature $($s.Status)" } }
                    $lvl = switch ([string]$s.Status) { 'Valid' { 'Ok' } 'NotSigned' { 'Warn' } default { 'Bad' } }
                } catch { $lvl = 'Warn'; $sig = 'signature not checked' }
            } else { $lvl = 'Ok' }
            $detail = "$($pkg.Version), $($pkg.FileName)$(if ($sig) { ", $sig" })"
            if ($opt -eq 2) {
                $col = [string]$r.Cells['Collection'].Value
                if (-not $col) { $lvl = 'Bad'; $detail += '; no Target collection' }
                elseif ($script:Lists -and $col -ne '(same as existing app)' -and @($script:Lists.Collections) -notcontains $col) { $lvl = 'Bad'; $detail += "; collection '$col' is not in SCCM" }
                else { $detail += " -> $col ($($r.Cells['Purpose'].Value))" }
            }
            & $add $lvl $name $detail
        }
        if ($opt -eq 2 -and @($rows | Where-Object { $_.Cells['Purpose'].Value -eq 'Required' }).Count) {
            if (-not $dtDeadline.Asap.Checked -and -not $dtAvail.Asap.Checked -and $dtDeadline.Value -le $dtAvail.Value) { & $add 'Bad' 'Deadline' 'The deadline must be after the available time' }
            else { & $add 'Ok' 'Deadline' "available $($dtAvail.Text), deadline $($dtDeadline.Text)" }
        }
    }
    $out.ToArray()
}
function Show-PreFlight {
    $res = @(Get-PreFlight)
    $bad = @($res | Where-Object Level -eq 'Bad').Count; $warn = @($res | Where-Object Level -eq 'Warn').Count
    $script:PreFlightNote = "Pre-flight $(Get-Date -Format 'HH:mm'): $(@($res).Count - $bad - $warn) OK, $warn warning(s), $bad problem(s)."
    Update-Plan
    $dlg = New-Object Windows.Forms.Form -Property @{ Text = 'Pre-flight check'; ClientSize = New-Object Drawing.Size(760, 420); StartPosition = 'CenterParent'; Font = $form.Font; MinimizeBox = $false; ShowInTaskbar = $false }
    [void](Register-UiScale $dlg)
    $hd = New-Object Windows.Forms.Label -Property @{ Dock = 'Top'; Height = 34; Padding = (New-Object Windows.Forms.Padding(10, 8, 0, 0)); Font = $fontB; Text = $(if ($bad) { "$bad problem(s) to fix before you run." } elseif ($warn) { "Ready, with $warn warning(s)." } else { 'All checks passed: ready to run.' }) }
    $hd.ForeColor = if ($bad) { [Drawing.Color]::FromArgb(196, 43, 28) } elseif ($warn) { [Drawing.Color]::FromArgb(154, 103, 0) } else { [Drawing.Color]::FromArgb(15, 123, 63) }
    $lv = New-Object Windows.Forms.ListView -Property @{ Dock = 'Fill'; View = 'Details'; FullRowSelect = $true; HeaderStyle = 'Nonclickable' }
    [void]$lv.Columns.Add('', 70); [void]$lv.Columns.Add('Check', 180); [void]$lv.Columns.Add('Detail', 480)
    foreach ($r in $res) {
        $it = New-Object Windows.Forms.ListViewItem($(switch ($r.Level) { 'Ok' { 'OK' } 'Warn' { 'Warning' } default { 'Problem' } }))
        [void]$it.SubItems.Add($r.Check); [void]$it.SubItems.Add([string]$r.Detail); $it.UseItemStyleForSubItems = $false
        $it.ForeColor = switch ($r.Level) { 'Ok' { [Drawing.Color]::FromArgb(15, 123, 63) } 'Warn' { [Drawing.Color]::FromArgb(154, 103, 0) } default { [Drawing.Color]::FromArgb(196, 43, 28) } }
        $it.Font = $fontB
        [void]$lv.Items.Add($it)
    }
    $bt = New-Object Windows.Forms.Panel -Property @{ Dock = 'Bottom'; Height = 46 }
    $cl = New-Object Windows.Forms.Button -Property @{ Text = 'Close'; Size = '90,30'; Anchor = $BRx; DialogResult = 'Cancel' }
    $bt.Controls.Add($cl); $cl.Location = New-Object Drawing.Point(($dlg.ClientSize.Width - 102), 8)
    $dlg.Controls.AddRange(@($lv, $hd, $bt)); $dlg.CancelButton = $cl
    if ($script:PreFlightProbe) { & $script:PreFlightProbe $dlg $res } else { [void]$dlg.ShowDialog((Get-OwnerForm)) }
    $dlg.Dispose()
}
$btnPre.Add_Click({ Show-PreFlight })

# ---- bottom: progress and log
$lblOverall.Location = '12,734'; $lblOverall.Size = '380,18'; $lblOverall.Anchor = $BLx
$barOverall.Location = '12,752'; $barOverall.Size = '380,10'; $barOverall.Anchor = $BLx
$lblCurrent.Location = '404,734'; $lblCurrent.Size = '648,18'; $lblCurrent.Anchor = $BLRx
$barCurrent.Location = '404,752'; $barCurrent.Size = '648,10'; $barCurrent.Anchor = $BLRx
$txtLog.Location = '12,768'; $txtLog.Size = '1040,76'; $txtLog.Anchor = $BLRx; $txtLog.BorderStyle = 'FixedSingle'

Set-BrandButton $btnRun
# While something runs: no Test and no connection changes (the connection box used to be disabled as a whole).
$script:OrigSetBusy = ${function:Set-Busy}
function Set-Busy([bool]$busy) { & $script:OrigSetBusy $busy; $btnTest.Enabled = -not $busy; $btnConn.Enabled = -not $busy; $cmbProfileTop.Enabled = -not $busy }
# Detection methods: the Detection column, its window, the Detection check and pre-flight lines.
. (Join-Path $PSScriptRoot 'Detection-GUI.ps1')
$form.BackColor = [Drawing.Color]::White
Update-ProfileList
Update-ConnChip
Update-AllStatus

foreach ($n in $script:PathNotes) { Add-LogLine ('{0:yyyy-MM-dd HH:mm:ss} [WARN] {1}' -f (Get-Date), $n) }
if ($HostPage) {
    # One console: this screen is the "Publish to SCCM" tab of the main window.
    # The grid and the right column shrink with the window (the right column scrolls), so the 1/2/3 buttons, Run and the log stay
    # visible; only below this minimum does the tab scroll.
    # 125% / 150% displays (the main window is DPI aware): the screen grows with its text.
    # The main window has its own log (Show log), so the log box goes and its space goes to the grid and the right column.
    $txtLog.Visible = $false
    foreach ($c in @($script:OptButtons) + @($btnPre, $btnCancel, $btnSave, $lblOverall, $barOverall, $lblCurrent, $barCurrent)) { $c.Top += 84 }
    $grid.Height += 84; $cardPlan.Height += 84
    $s = 1.0; if (Get-Command Set-UiScale -ErrorAction SilentlyContinue) { $s = Set-UiScale $form }
    $form.MinimumSize = New-Object Drawing.Size([int](1064 * $s), [int](620 * $s)); $HostPage.AutoScroll = $true
    $HostPage.Controls.Add($form); $form.Dock = 'Fill'
    if (Get-Command Set-ModernTheme -ErrorAction SilentlyContinue) { Set-ModernTheme $form }
    $script:WindowStarted = $true
    return
}
Set-Branding $form 'Publish to SCCM'
$script:WindowStarted = $true
if (Get-Command Set-CptWindowIdentity -ErrorAction SilentlyContinue) { Set-CptWindowIdentity $form 'Sccm' }   # tool icon in the taskbar
[void]$form.ShowDialog()
