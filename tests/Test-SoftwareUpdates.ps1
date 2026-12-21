# Test-SoftwareUpdates.ps1 - "Updates to SCCM" without SCCM and without WSUS: which installer becomes an update, the rules, the
# installer arguments, and a whole run against stand-ins for the SCCM cmdlets that accept only the documented parameters.
# Run with Windows PowerShell 5.1:  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-SoftwareUpdates.ps1
$ErrorActionPreference = 'Stop'
$tmp = Join-Path ([IO.Path]::GetTempPath()) "cpt-swupd-$PID"
$env:CPT_DATA = Join-Path $tmp 'data'
$root = Split-Path -Parent $PSScriptRoot
$fail = 0
function Check([string]$Name, [bool]$Ok, [string]$Detail = '') { if ($Ok) { Write-Host "PASS  $Name" } else { $script:fail++; Write-Host "FAIL  $Name  $Detail" } }
function Get-Error([scriptblock]$Block) { try { & $Block | Out-Null; '' } catch { $_.Exception.Message } }
Write-Host "PowerShell $($PSVersionTable.PSVersion)"

foreach ($f in 'SoftwareUpdatesCore.ps1', 'SoftwareUpdates-Page.ps1', 'SccmExtras.ps1', 'tests/Test-WsusPublish.ps1') {
    $tok = $null; $err = $null
    [void][Management.Automation.Language.Parser]::ParseFile((Join-Path $root $f), [ref]$tok, [ref]$err)
    Check "$f has no syntax errors" (-not $err) "$($err | Select-Object -First 1)"
    Check "$f is plain ASCII" (-not @([IO.File]::ReadAllBytes((Join-Path $root $f)) | Where-Object { $_ -gt 127 }).Count)
}
. (Join-Path $root 'PatchingCore.ps1'); . (Join-Path $root 'SccmCore.ps1')
if (-not (Get-Command Publish-SccmWindowsUpdates -ErrorAction SilentlyContinue)) { . (Join-Path $root 'SccmExtras.ps1') }
$script:Sync = New-PatchSync

# ---------------------------------------------------------------- versions, arguments, rules
foreach ($t in @('24.09', '24.9.0.0'), @('131.0.6778.86', '131.0.6778.86'), @('17.6.1.24276846', '17.6.1.0'), @('v2.47.1.windows.1', '2.47.1.1')) { Check "version $($t[0]) -> $($t[1])" ((ConvertTo-UpdateVersion $t[0]) -eq $t[1]) (ConvertTo-UpdateVersion $t[0]) }
Check 'version: text without a number is refused' ((Get-Error { ConvertTo-UpdateVersion 'latest' }) -like '*not a version*')
Check 'arguments: EXE switches only' ((Get-UpdateArguments '"setup.exe" /S /norestart' 'Exe') -eq '/S /norestart' -and (Get-UpdateArguments 'setup.exe --silent' 'Exe') -eq '--silent')
$a = Get-UpdateArguments 'msiexec /i "x.msi" /qn /norestart ALLUSERS=1 NAME="a b"' 'Msi'
Check 'arguments: MSI properties only, without the silent switches' ($a -eq 'ALLUSERS=1 NAME="a b" REBOOT=ReallySuppress') $a
$g1 = Get-UpdateGuid 'Chrome' '1.0' 'AA'; $g2 = Get-UpdateGuid 'chrome' '1.0' 'aa'; $g3 = Get-UpdateGuid 'Chrome' '1.0' 'AB'
Check 'update ID: the same for the same installer, another one for another file' ($g1 -eq $g2 -and $g1 -ne $g3 -and [guid]$g1)
$ns = 'xmlns:lar="lar" xmlns:bar="bar"'
function Test-Rules($Pkg) { $r = New-UpdateRules $Pkg; [void][xml]"<r $ns>$($r.Installed)</r>"; [void][xml]"<r $ns>$($r.Installable)</r>"; $r }
$r = Test-Rules ([pscustomobject]@{ X64 = $true; Rule = @{ Kind = 'Arp'; Name = 'Tom & "Jerry" <x>'; Match = 'BeginsWith'; Exclude = @(' ESR'); Contains = @('(x64)'); Floor = '8.0.0.0'; Version = '8.0.11.0' } })
$x = [xml]"<r $ns>$($r.Installable)</r>"
$loops = @($x.GetElementsByTagName('bar:RegKeyLoop'))
Check 'rule: 64-bit and 32-bit Programs and Features, special characters kept' ($loops.Count -eq 2 -and @($loops | Where-Object { $_.RegType32 -eq 'true' }).Count -eq 1 -and @($x.GetElementsByTagName('bar:RegSz'))[0].Data -eq 'Tom & "Jerry" <x>')
Check 'rule: installable = older version on x64, installed = same or newer' ($r.Installable -match 'Processor Architecture="9"' -and $r.Installable -match 'Comparison="LessThan" Data="8.0.11.0"' -and $r.Installed -match 'Comparison="GreaterThanOrEqualTo" Data="8.0.11.0"' -and $r.Installed -notmatch 'Processor')

$r = Test-Rules ([pscustomobject]@{ X64 = $true; Rule = @{ Kind = 'Arp'; Name = 'Plain'; Match = 'EqualTo'; Version = '1.0.0.0' } })
Check 'rule: a plain name has only the name and version conditions' (@(([xml]"<r $ns>$($r.Installable)</r>").GetElementsByTagName('bar:RegSz')).Count -eq 2 -and $r.Installable -match 'RegValueExists') $r.Installable
$r = Test-Rules ([pscustomobject]@{ X64 = $true; Rule = @{ Kind = 'File'; Path = 'A\b.exe'; Version = '1.0.0.0' } })
Check 'rule: a missing file is not an old version' ($r.Installable -match 'FileExists Csidl="38" Path="A\\b.exe"')

# ---------------------------------------------------------------- which product is ticked
$cat = @(foreach ($n in 'Windows 10', 'Windows 10 LTSB', 'Windows 11', 'Windows Server 2019', 'Microsoft Server operating system-21H2') { [pscustomobject]@{ Type = 'Product'; Name = $n; On = $n -eq 'Windows 11' } })
Check 'products: nothing is ticked when one of them is synchronized already' (-not (Select-MissingProduct @('Windows 10', 'Windows 11') 'Windows 10' $cat))
$x = @(Select-MissingProduct @('EU Browser Choice', 'Windows 10', 'Windows 10 LTSB', 'Windows Server 2019') 'Windows Server 2019 (x64)' $cat)
Check 'products: only the one that fits the update is ticked' ($x.Count -eq 1 -and $x[0] -eq 'Windows Server 2019') "$x"
$x = @(Select-MissingProduct @('Windows 10 LTSB', 'Windows 10') 'Windows 10 22H2 (x64)' $cat); Check 'products: Windows 10, not its LTSB edition' ($x[0] -eq 'Windows 10') "$x"

# ---------------------------------------------------------------- every standard application
$dl = Join-Path $tmp 'dl'; New-Item -ItemType Directory -Force -Path $dl | Out-Null
$vers = [ordered]@{}
foreach ($k in @($script:SccmProducts.Keys)) {
    if ($k -eq 'Office') { continue }
    $vers[$k] = [pscustomobject]@{ Version = $(switch ($k) { 'OracleJava8' { '8u431' } 'JavaJRE' { '21.0.5+11-LTS' } 'JavaJDK' { '21.0.5+11-LTS' } default { '12.3.4' } }) }
    New-Item -ItemType Directory -Force -Path (Join-Path $dl $k) | Out-Null
    $ext = if ($script:SccmProducts[$k].Kind -eq 'Msi') { 'msi' } elseif ($script:SccmProducts[$k].Kind -eq 'Msix') { 'msix' } else { 'exe' }
    Set-Content (Join-Path $dl "$k/setup.$ext") 'x'
}
function Add-Cat([string]$Id, $Info, [string]$Ver) { $f = Join-Path $dl ("cat:$Id" -replace '[:\\/]', '_'); New-Item -ItemType Directory -Force -Path $f | Out-Null; $Info | ConvertTo-Json | Set-Content (Join-Path $f 'install.json'); Set-Content (Join-Path $f $Info.FileName) 'x'; $vers["cat:$Id"] = [pscustomobject]@{ Version = $Ver } }
Add-Cat 'Zoom.Zoom' ([pscustomobject]@{ Name = 'Zoom Workplace'; Publisher = 'Zoom'; FileName = 'zoom.msi'; InstallerType = 'msi'; Architecture = 'x64'; InstallCommand = 'msiexec /i "zoom.msi" /qn /norestart'; ArpName = 'Zoom Workplace (64-bit)' }) '6.2.11'
Add-Cat 'Foo.Bar' ([pscustomobject]@{ Name = 'Foo Bar'; Publisher = 'Foo'; FileName = 'foo.exe'; InstallerType = 'exe'; Architecture = 'x64'; InstallCommand = '"foo.exe"'; SilentSwitchKnown = $false }) '1.0'
[pscustomobject]$vers | ConvertTo-Json | Set-Content (Join-Path $dl 'versions.json')
$made = 0
foreach ($k in @($vers.Keys | Where-Object { $_ -notlike 'cat:*' })) {
    try { $p = Get-UpdatePackage $dl $k; [void](Test-Rules $p); $made++
        Check "application ${k}: name, arguments and rule" ($p.Name -and $p.Rule.Version -match '^\d+(\.\d+){3}$' -and ($p.Rule.Path -or $p.Rule.Name.Trim()) -and ($p.Arguments -or $p.Type -eq 'Exe')) ($p | ConvertTo-Json -Compress)
        Write-Host "      $($p.Type) '$($p.Arguments)' $($p.Rule.Kind) $($p.Rule.Name)$($p.Rule.Path) $($p.Rule.Version)"
        if ($p.Type -eq 'Exe' -and -not $p.Arguments) { Check "application ${k}: silent switches" $false }
    } catch { Check "application ${k}: refused only for its file type" ($_.Exception.Message -like '*packages cannot be software updates*') $_.Exception.Message }
}
Check 'applications: most of them can be updates' ($made -ge 8) "$made"
$p = Get-UpdatePackage $dl 'OracleJava8'; Check 'Java 8u431 is compared as 8.0.4310' ($p.Rule.Version -eq '8.0.4310.0') $p.Rule.Version
$p = Get-UpdatePackage $dl 'JavaJDK'; Check 'JDK 21 never replaces JDK 17' ($p.Rule.Version -eq '21.0.5.11' -and $p.Rule.Floor -eq '21.0.0.0') "$($p.Rule.Version) $($p.Rule.Floor)"
$p = Get-UpdatePackage $dl 'cat:Zoom.Zoom'; Check 'an application you added: rule from its Programs and Features name' ($p.Rule.Name -eq 'Zoom Workplace (64-bit)' -and $p.Arguments -eq 'REBOOT=ReallySuppress') "$($p.Rule.Name) / $($p.Arguments)"
Check 'unknown silent switches are refused' ((Get-Error { Get-UpdatePackage $dl 'cat:Foo.Bar' }) -like '*silent install switches*')
Check 'Office is refused with the way to do it' ((Get-Error { Get-UpdatePackage $dl 'Office' }) -like '*Software Updates already*')

# ---------------------------------------------------------------- a whole run: stand-ins for the SCCM cmdlets
# They accept only parameters in Microsoft's documentation, so a wrong parameter name fails here.
$script:Site = $null
function Reset-Site { $script:Site = @{ State = 6702; Time = [datetime]'2026-01-01'; Listed = @{}; InWsus = @{}; On = @('Windows 11', 'Security Updates'); Groups = @{}; Packages = @{}; Saved = @(); Deployed = @(); Syncs = 0; Calls = @(); FailSync = $false } }
function Get-CMSoftwareUpdateSyncStatus { [CmdletBinding()] param() [pscustomobject]@{ WSUSServerName = 'SUP01.lab'; WSUSSourceServer = 'Microsoft Update'; SiteCode = 'LAB'; LastSyncState = $script:Site.State; LastSyncStateTime = $script:Site.Time; LastSuccessfulSyncTime = $script:Site.Time; LastSyncErrorCode = 0 } }
function Get-CMSoftwareUpdateCategory { [CmdletBinding()] param([switch]$Fast) foreach ($n in 'Windows 11', 'Windows Server 2025', $script:SwUpdProduct) { if ($n -ne $script:SwUpdProduct -or $script:Site.Syncs) { [pscustomobject]@{ CategoryTypeName = 'Product'; LocalizedCategoryInstanceName = $n; IsSubscribed = $script:Site.On -contains $n } } }; [pscustomobject]@{ CategoryTypeName = 'UpdateClassification'; LocalizedCategoryInstanceName = 'Security Updates'; IsSubscribed = $true } }
function Set-CMSoftwareUpdatePointComponent { [CmdletBinding()] param([string]$SiteCode, [string[]]$AddProduct, [string[]]$AddUpdateClassification, [bool]$EnableThirdPartyUpdates, [bool]$EnableManualCertManagement) $script:Site.On += @($AddProduct | Where-Object { $_ }); $script:Site.Calls += "Component:$($PSBoundParameters.Keys -join ',')" }
function Set-CMClientSettingSoftwareUpdate { [CmdletBinding()] param([switch]$DefaultSetting, [bool]$Enable, [bool]$EnableThirdPartyUpdates) $script:Site.Calls += "Client:$EnableThirdPartyUpdates" }
function Get-CMClientSetting { [CmdletBinding()] param([string]$SettingType) [pscustomobject]@{ Name = 'Servers'; Priority = 1 } }
function Sync-CMSoftwareUpdate { [CmdletBinding()] param([bool]$FullSync)
    $s = $script:Site; $s.Syncs++; $s.Time = $s.Time.AddHours(1); if ($s.FailSync) { $s.State = 6703; return }
    foreach ($id in @($s.InWsus.Keys)) { if ($s.On -contains $s.InWsus[$id] -and -not $s.Listed.ContainsKey($id)) { $s.Listed[$id] = 1000 + $s.Listed.Count } } }
function Invoke-CMWmiQuery { [CmdletBinding()] param([string]$Query, [string]$Option) foreach ($m in [regex]::Matches($Query, "'([0-9a-f\-]{36})'")) { $id = $m.Groups[1].Value; if ($script:Site.Listed.ContainsKey($id)) { [pscustomobject]@{ CI_ID = $script:Site.Listed[$id]; CI_UniqueID = $id; LocalizedDisplayName = "Update $id"; IsExpired = $false; IsSuperseded = $false; IsDeployed = $false; IsContentProvisioned = $false } } } }
function Get-CMSoftwareUpdate { [CmdletBinding()] param([string]$ArticleId, [switch]$Fast) }
function Get-CMSoftwareUpdateGroup { [CmdletBinding()] param([string]$Name) if ($script:Site.Groups.ContainsKey($Name)) { [pscustomobject]@{ Updates = $script:Site.Groups[$Name] } } }
function New-CMSoftwareUpdateGroup { [CmdletBinding()] param([string]$Name, [int[]]$SoftwareUpdateId, [string]$Description) $script:Site.Groups[$Name] = @($SoftwareUpdateId) }
function Add-CMSoftwareUpdateToGroup { [CmdletBinding()] param([string]$SoftwareUpdateGroupName, [int[]]$SoftwareUpdateId) $script:Site.Groups[$SoftwareUpdateGroupName] += $SoftwareUpdateId }
function Get-CMSoftwareUpdateDeploymentPackage { [CmdletBinding()] param([string]$Name) if ($script:Site.Packages.ContainsKey($Name)) { [pscustomobject]@{ Name = $Name } } }
function New-CMSoftwareUpdateDeploymentPackage { [CmdletBinding()] param([string]$Name, [string]$Path, [string]$Description) $script:Site.Packages[$Name] = $Path }
function Save-CMSoftwareUpdate { [CmdletBinding()] param([string[]]$SoftwareUpdateId, [string]$DeploymentPackageName, [string[]]$SoftwareUpdateLanguage, [string]$Location) $script:Site.Saved += [pscustomobject]@{ Ids = $SoftwareUpdateId; Location = $Location } }
function Start-CMContentDistribution { [CmdletBinding()] param([string]$DeploymentPackageName, [string]$DistributionPointGroupName) $script:Site.Calls += "Distribute:$DistributionPointGroupName" }
function Get-CMDeviceCollection { [CmdletBinding()] param([string]$Name) if ($Name -eq 'Pilot') { [pscustomobject]@{ Name = $Name } } }
function Get-CMDeployment { [CmdletBinding()] param([string]$SoftwareName, [string]$CollectionName) $script:Site.Deployed | Where-Object { $_.SoftwareName -eq $SoftwareName -and $_.CollectionName -eq $CollectionName } }
function New-CMSoftwareUpdateDeployment { [CmdletBinding()] param([string]$SoftwareUpdateGroupName, [string]$CollectionName, [string]$DeploymentName, [string]$DeploymentType, [datetime]$AvailableDateTime, [datetime]$DeadlineDateTime, [string]$TimeBasedOn, [string]$UserNotification, [string]$VerbosityLevel, [string]$ProtectedType, [string]$UnprotectedType, [bool]$DownloadFromMicrosoftUpdate, [switch]$AcceptEula, [bool]$SoftwareInstallation, [bool]$AllowRestart, [bool]$RestartServer, [bool]$RestartWorkstation)
    $o = [pscustomobject]@{ SoftwareName = $SoftwareUpdateGroupName; CollectionName = $CollectionName; Name = $DeploymentName; Type = $DeploymentType; SuppressReboot = 0; Puts = 0 }; $o | Add-Member ScriptMethod Put { $this.Puts++ }; $script:Site.Deployed += $o }
function Get-CMSoftwareUpdateDeployment { [CmdletBinding()] param([string]$Name) $script:Site.Deployed | Where-Object Name -eq $Name }

# WSUS on this computer: only its three calls are stood in for, by the block they run.
$script:Cert = $true
function Open-WsusConnection($Session, $Cfg, [string]$Server) { [pscustomobject]@{ Mode = 'Local'; Session = $null; Own = $false; Server = $Server } }
function Invoke-Wsus($Wsus, [scriptblock]$Block, [object[]]$ArgumentList = @()) {
    if ($Block -eq $script:WsusInfoRemote) { [pscustomobject]@{ Computer = 'SUP01'; Version = '10.0'; Port = 8530; Ssl = $false; Admin = $true; Cert = $(if ($script:Cert) { 'CN=x' } else { '' }); CertExpires = (Get-Date).AddYears(1); CertTrusted = $true } }
    elseif ($Block -eq $script:WsusImportRemote) { foreach ($id in $ArgumentList[0].Ids) { if ($id -like 'dead*') { [pscustomobject]@{ Id = $id; Ok = $false; Status = 'FAILED'; Products = @(); Classification = ''; Error = 'not found' } } else { $script:Site.InWsus[$id] = 'Windows Server 2025'; [pscustomobject]@{ Id = $id; Ok = $true; Status = 'Imported into WSUS'; Products = @('Windows Server 2025'); Classification = 'Security Updates'; Error = '' } } } }
    elseif ($Block -eq $script:WsusFindRemote) { $script:Site.InWsus.ContainsKey([string]$ArgumentList[0]) }
    elseif ($Block -eq $script:WsusFolderRemote) { $f = Join-Path $tmp "wsus-$($ArgumentList[0])"; New-Item -ItemType Directory -Force -Path (Join-Path $f 'content') | Out-Null; $f }
    elseif ($Block -eq $script:WsusPublishRemote) { $s = $ArgumentList[0]; if ($s.Vendor -ne $script:SwUpdVendor -or -not (Test-Path (Join-Path $s.Folder "content/$($s.FileName)"))) { throw 'wrong package' }; $script:Site.InWsus[[string]$s.Id] = $script:SwUpdProduct }
    elseif ($Block -ne $script:WsusCleanRemote) { throw 'unexpected WSUS block' }
}
$session = [pscustomobject]@{ Mode = 'Local'; Session = $null }
function Invoke-Sccm($Conn, [scriptblock]$Block, [object[]]$ArgumentList = @()) { & $Block @ArgumentList }
function Start-Sleep { }
$cfg = [pscustomobject]@{ DownloadsFolder = $dl; Server = 'CM01'; UseCurrentAccount = $true; Share = $tmp; ContentShare = $tmp; SharePath = $tmp; DPGroup = 'All DPs' }
$inSccm = '11111111-1111-1111-1111-111111111111'; $newId = '22222222-2222-2222-2222-222222222222'; $badId = 'deadbeef-3333-3333-3333-333333333333'
function New-Win([string]$Id, [string]$KB) { [pscustomobject]@{ KB = $KB; Title = "Update $KB"; Name = 'Windows'; Group = 'Windows'; Kind = 'catalog'; CatalogId = $Id; Match = ''; All = $false; Downloaded = $true } }
function New-Spec($Items, $Products, [string]$Col = 'Pilot') { [pscustomobject]@{ Items = @($Items); Products = @($Products); Classification = 'Security Updates'; Severity = 'Important'; Import = $true; AllowCategories = $true; SugName = 'SUG'; PackageName = 'PKG'; FromInternet = $true; Collection = $Col; Purpose = 'Required'; Available = (Get-Date); Deadline = (Get-Date).AddDays(7); SuppressRestart = $true; UserNotification = 'DisplayAll' } }
function Show-Rows($Rows) { foreach ($r in $Rows) { Write-Host "      $($r.Item) | $($r.Status) | $($r.Detail)" } }

Reset-Site; $script:Site.Listed[$inSccm] = 500
$rows = @(Publish-SccmSoftwareUpdates $session $cfg (New-Spec @((New-Win $inSccm 'KB1'), (New-Win $newId 'KB2'), (New-Win $badId 'KB3')) @()))
Show-Rows $rows
Check 'Windows: the missing update is imported, its product ticked, and it is in the group' (@($script:Site.Groups['SUG']).Count -eq 2 -and $script:Site.On -contains 'Windows Server 2025' -and $script:Site.Listed.ContainsKey($newId))
Check 'Windows: an update WSUS cannot import fails alone, with a reason' (@($rows | Where-Object Status -eq 'FAILED').Count -eq 1 -and @($rows | Where-Object Status -eq 'FAILED')[0].Detail -like 'WSUS import failed*')
Check 'Windows: files come from Microsoft (no location)' (@($script:Site.Saved).Count -eq 1 -and -not $script:Site.Saved[0].Location)
Check 'deployed to the collection, restarts suppressed on both (SuppressReboot 3)' (@($script:Site.Deployed).Count -eq 1 -and $script:Site.Deployed[0].SuppressReboot -eq 3 -and $script:Site.Deployed[0].Puts -eq 1)
Check 'stage for the window: Deployed' ($script:Sync.Stage -eq 'Deployed') $script:Sync.Stage

Reset-Site
$rows = @(Publish-SccmSoftwareUpdates $session $cfg (New-Spec @() @('7Zip', 'Chrome')))
Show-Rows $rows
Check 'applications: published, listed after the second synchronization, in the group and deployed' (@($script:Site.Groups['SUG']).Count -eq 2 -and $script:Site.Syncs -eq 2 -and @($script:Site.Deployed).Count -eq 1 -and -not @($rows | Where-Object Status -eq 'FAILED').Count) "syncs $($script:Site.Syncs)"
$rows = @(Publish-SccmSoftwareUpdates $session $cfg (New-Spec @() @('7Zip', 'Chrome')))
Show-Rows $rows
Check 'applications: a second run publishes and synchronizes nothing twice' ($script:Site.Syncs -eq 2 -and @($rows | Where-Object Status -eq 'Already in WSUS').Count -eq 2 -and @($rows | Where-Object Status -eq 'Already deployed').Count -eq 1 -and @($script:Site.Groups['SUG']).Count -eq 2)

Reset-Site; $script:Cert = $false
$rows = @(Publish-SccmSoftwareUpdates $session $cfg (New-Spec @((New-Win $newId 'KB2')) @('7Zip')))
Check 'without a signing certificate: Windows updates still work, the application says what to do' (@($script:Site.Groups['SUG']).Count -eq 1 -and @($rows | Where-Object { $_.Status -eq 'FAILED' -and $_.Detail -like '*Set up...*' }).Count -eq 1)
$script:Cert = $true
Reset-Site; $spec = New-Spec @((New-Win $newId 'KB2')) @(); $spec.AllowCategories = $false
$rows = @(Publish-SccmSoftwareUpdates $session $cfg $spec)
Check 'product not synchronized and not allowed to tick it: says which one, changes nothing' (@($rows | Where-Object { $_.Status -eq 'FAILED' -and $_.Detail -like '*Windows Server 2025*' }).Count -eq 1 -and -not $script:Site.Groups.Count -and $script:Site.On -notcontains 'Windows Server 2025')
Reset-Site; $script:Site.FailSync = $true; $script:Site.Listed[$inSccm] = 500
$rows = @(Publish-SccmSoftwareUpdates $session $cfg (New-Spec @((New-Win $inSccm 'KB1'), (New-Win $newId 'KB2')) @()))
Check 'synchronization failed: what SCCM already lists still goes in' (@($script:Site.Groups['SUG']).Count -eq 1 -and @($rows | Where-Object { $_.Status -eq 'FAILED' -and $_.Detail -like '*synchronization failed*' }).Count -eq 1)
Reset-Site; $script:Site.Listed[$inSccm] = 500
$rows = @(Publish-SccmSoftwareUpdates $session $cfg (New-Spec @((New-Win $inSccm 'KB1')) @() ''))
Check 'no collection: group and package only, no synchronization' (@($script:Site.Groups['SUG']).Count -eq 1 -and -not @($script:Site.Deployed).Count -and $script:Site.Syncs -eq 0 -and $script:Sync.Stage -eq 'Done')

# The checks and the one-time setup
Reset-Site; $script:Site.Listed[$inSccm] = 500
$st = Get-SwUpdSetup $session $cfg ([pscustomobject]@{ Ids = @($inSccm, $newId); Products = @('7Zip', 'Office') })
Check 'check: software update point, certificate, what SCCM has, what cannot be an update' ($st.Site.Wsus -eq 'SUP01.lab' -and $st.Wsus.Cert -and @($st.InSccm).Count -eq 1 -and @($st.Products | Where-Object Ok).Count -eq 1)
$t = @(Invoke-Sccm $session $script:SwUpdSetupRemote @(,@{ SiteCode = 'LAB'; HasCert = $false }))
Check 'setup: third-party updates on for the site and the clients, custom settings named' ($script:Site.Calls -join '|' -match 'EnableManualCertManagement' -and $script:Site.Calls -contains 'Client:True' -and $t[-1] -like '*Servers*') ($script:Site.Calls -join '|')

Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
Write-Host ''
Write-Host $(if ($fail) { "RESULT: $fail check(s) failed" } else { 'RESULT: all checks passed' })
exit [int]($fail -gt 0)
