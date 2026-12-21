# SoftwareUpdatesCore.ps1 - puts updates into SCCM's normal Software Updates (Software Library > Software Updates
# > All Software Updates), not Applications. Dot-sourced by SccmExtras.ps1.
#
#   Windows updates : an update SCCM does not list yet is imported from the Microsoft Update Catalog into WSUS
#                     (the method Microsoft documents: ImportUpdateFromCatalogSite), its product and classification are
#                     ticked on the software update point, and SCCM is synchronized.
#   Applications    : the downloaded installer is published into WSUS as a third-party update (the WSUS publishing
#                     API, as System Center Updates Publisher did), signed with the WSUS signing certificate.
#   Then for both   : software update group, deployment package, distribution and deployment (SccmWinUpdRemote).
#
# An application update is offered only to devices that already have the application in an older version. New
# installs are still done with an application (Publish to SCCM).

$script:SwUpdVendor = 'Customized Patching Tool'
$script:SwUpdProduct = 'Third-party applications (Customized Patching Tool)'
$script:SwUpdClasses = [ordered]@{ 'Security Updates' = 'SecurityUpdates'; 'Critical Updates' = 'CriticalUpdates'; 'Updates' = 'Updates' }

# ---------------------------------------------------------------- applicability rules (pure text, tested offline)
function ConvertTo-XmlText([string]$Text) { [Security.SecurityElement]::Escape($Text) }

# WSUS versions have exactly four parts of at most 65535. A longer build number (VMware 12.5.0.24276846) ends the version.
function ConvertTo-UpdateVersion([string]$Version) {
    $out = @()
    foreach ($p in ($Version -split '[^\d]+' | Where-Object { $_ } | Select-Object -First 4)) { if ([long]$p -gt 65535) { break }; $out += [string][int]$p }
    if (-not $out) { throw "'$Version' is not a version number" }
    while ($out.Count -lt 4) { $out += '0' }
    $out -join '.'
}

# Programs and Features entries (64-bit and 32-bit) whose name matches and whose version is in the range.
# A value or file that is missing counts as version 0.0.0.0, "older" than everything: so both rules also ask that it exists.
# ($Rule['Contains'], not $Rule.Contains: that is a method of the hashtable.)
#   $Rule: Name, Match (EqualTo / BeginsWith), Contains, Exclude (texts), Floor (lowest version that counts), Version (the new one)
function New-ArpRule($Rule, [string]$Comparison) {
    $key = 'Key="HKEY_LOOP_TARGET" Subkey="\"'
    $loops = foreach ($bit in '', ' RegType32="true"') {
        $parts = @("<bar:RegSz $key$bit Value=`"DisplayName`" Comparison=`"$($Rule.Match)`" Data=`"$(ConvertTo-XmlText $Rule.Name)`"/>")
        foreach ($c in @($Rule['Contains'] | Where-Object { $_ })) { $parts += "<bar:RegSz $key$bit Value=`"DisplayName`" Comparison=`"Contains`" Data=`"$(ConvertTo-XmlText $c)`"/>" }
        foreach ($x in @($Rule['Exclude'] | Where-Object { $_ })) { $parts += "<lar:Not><bar:RegSz $key$bit Value=`"DisplayName`" Comparison=`"Contains`" Data=`"$(ConvertTo-XmlText $x)`"/></lar:Not>" }
        $parts += "<bar:RegValueExists $key$bit Value=`"DisplayVersion`"/>"
        if ($Rule.Floor) { $parts += "<bar:RegSzToVersion $key$bit Value=`"DisplayVersion`" Comparison=`"GreaterThanOrEqualTo`" Data=`"$($Rule.Floor)`"/>" }
        $parts += "<bar:RegSzToVersion $key$bit Value=`"DisplayVersion`" Comparison=`"$Comparison`" Data=`"$($Rule.Version)`"/>"
        "<bar:RegKeyLoop Key=`"HKEY_LOCAL_MACHINE`" Subkey=`"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`"$bit TrueIf=`"Any`"><lar:And>$($parts -join '')</lar:And></bar:RegKeyLoop>"
    }
    "<lar:Or>$($loops -join '')</lar:Or>"
}
# File version under %ProgramFiles% (CSIDL 38).
function New-FileRule($Rule, [string]$Comparison) {
    $f = "Csidl=`"38`" Path=`"$(ConvertTo-XmlText $Rule.Path)`""
    "<lar:And><bar:FileExists $f/><bar:FileVersion $f Comparison=`"$Comparison`" Version=`"$($Rule.Version)`"/></lar:And>"
}
function New-UpdateRules($Pkg) {
    $r = $Pkg.Rule
    $make = { param($cmp) if ($r.Kind -eq 'File') { New-FileRule $r $cmp } else { New-ArpRule $r $cmp } }
    $older = & $make 'LessThan'
    if ($Pkg.X64) { $older = "<lar:And><bar:Processor Architecture=`"9`"/>$older</lar:And>" }
    [pscustomobject]@{ Installed = (& $make 'GreaterThanOrEqualTo'); Installable = $older }
}

# ---------------------------------------------------------------- what is published for each application
# Same download as "Publish to SCCM"; returns the description of one update, or throws why it cannot be one.
function Get-UpdatePackage([string]$DownloadsFolder, [string]$Product) {
    if ($Product -eq 'Office') { throw 'Office gets its updates from Microsoft in Software Updates already (product "Microsoft 365 Apps/Office 2019/Office LTSC"). Tick that product in SCCM instead of publishing the installer.' }
    $pkg = Get-LocalPackage $DownloadsFolder $Product
    if (-not $pkg) { throw "No downloaded version found. Run 'Check for updates' or download it in the main window first." }
    $type = if ($pkg.FileName -like '*.msi') { 'Msi' } elseif ($pkg.FileName -like '*.exe') { 'Exe' } else { '' }
    if (-not $type) { throw "$([IO.Path]::GetExtension($pkg.FileName)) packages cannot be software updates. Publish it as an application." }
    $u = [ordered]@{ Key = $Product; Name = ''; Publisher = ''; Version = $pkg.Version; File = $pkg.Path; FileName = $pkg.FileName; Type = $type; Arguments = ''; X64 = $true; Rule = $null }
    if ($Product -like 'cat:*') {
        $i = $pkg.Info
        if ($type -eq 'Exe' -and $i.SilentSwitchKnown -eq $false) { throw "The silent install switches of $($i.Name) are unknown, so it cannot install as an update." }
        $arp = ([string]$(if ($i.ArpName) { $i.ArpName } else { $i.Name })).Trim()
        # "7-Zip 24.08 (x64)" -> "7-Zip": the version in the name changes with every release.
        $arp = ($arp -replace '\s+\(?v?\d+(\.\d+)+.*$', '').Trim()
        if ($arp.Length -lt 3) { throw "No Programs and Features name is known for $($i.Name), so SCCM could not tell which devices need it." }
        $u.Name = [string]$i.Name; $u.Publisher = [string]$i.Publisher; $u.X64 = ($i.Architecture -notin 'x86', 'neutral')
        $u.Arguments = Get-UpdateArguments ([string]$i.InstallCommand) $type
        $u.Rule = @{ Kind = 'Arp'; Name = $arp; Match = 'BeginsWith'; Version = (ConvertTo-UpdateVersion $pkg.Version) }
        return [pscustomobject]$u
    }
    $meta = $script:SccmProducts[$Product]
    if (-not $meta) { throw "Unknown product '$Product'" }
    $u.Name = $meta.AppName; $u.Publisher = $meta.Publisher
    $u.Arguments = if ($type -eq 'Msi') { 'REBOOT=ReallySuppress' } else { Get-UpdateArguments $meta.Install $type }
    $ver = ConvertTo-UpdateVersion $pkg.Version
    $u.Rule = switch ($Product) {
        { $_ -in 'JavaJRE', 'JavaJDK' } {
            # 21.0.5+11-LTS shows as 21.0.5.11; Java 8, 11, 17 and 21 live side by side, so only the same major counts.
            $a, $b = $pkg.Version -split '\+', 2
            $n = @($a -split '\.' | Select-Object -First 3); while ($n.Count -lt 3) { $n += '0' }
            $build = if ($b -match '^(\d+)') { $Matches[1] } else { '0' }
            @{ Kind = 'Arp'; Name = "$($meta.AppName) "; Match = 'BeginsWith'; Version = ConvertTo-UpdateVersion ((@($n) + $build) -join '.'); Floor = "$($n[0]).0.0.0" }; break }
        'OracleJava8' {
            # 8u431 shows as 8.0.4310.x
            if ($pkg.Version -notmatch '^8u(\d+)$') { throw "Unexpected Java version '$($pkg.Version)'" }
            @{ Kind = 'Arp'; Name = 'Java 8 Update'; Match = 'BeginsWith'; Contains = @('(64-bit)'); Version = "8.0.$([int]$Matches[1] * 10).0" }; break }
        'Firefox' { @{ Kind = 'Arp'; Name = 'Mozilla Firefox'; Match = 'BeginsWith'; Exclude = @(' ESR'); Version = $ver }; break }
        default {
            if ($meta.DetectFile) { @{ Kind = 'File'; Path = (($meta.DetectPath -replace '^%ProgramFiles%\\', '') + '\' + $meta.DetectFile); Version = ConvertTo-UpdateVersion (ConvertTo-DetectVersion $pkg.Version $(if ($meta.VersionParts) { $meta.VersionParts } else { 4 })) } }
            else {
                $n = [string]$script:ArpNames[$Product]
                @{ Kind = 'Arp'; Name = $n.TrimEnd('*'); Match = $(if ($n.EndsWith('*')) { 'BeginsWith' } else { 'EqualTo' }); Version = $ver }
            }
        }
    }
    [pscustomobject]$u
}

# The part after the installer: '"setup.exe" /S' -> '/S'; for an MSI only its PROPERTY=value pairs (Windows Update adds the silent switches).
function Get-UpdateArguments([string]$Command, [string]$Type) {
    if ($Type -eq 'Msi') {
        $p = @([regex]::Matches($Command, '(?<=^|\s)[A-Z][A-Z0-9_]*=("[^"]*"|\S+)') | ForEach-Object Value)
        if (-not ($p -match '^REBOOT=')) { $p += 'REBOOT=ReallySuppress' }
        return ($p -join ' ')
    }
    if ($Command -match '^\s*"[^"]*"\s*(.*)$') { $Matches[1].Trim() } elseif ($Command -match '^\s*\S+\s*(.*)$') { $Matches[1].Trim() } else { '' }
}

# .NET runtimes and SQL drivers from the Windows updates page: Microsoft installers that are not in the Update Catalog list.
function Get-LinkUpdatePackage($Item, [string]$DownloadsFolder) {
    $script:TargetFolder = $DownloadsFolder
    $file = Join-Path (Get-WinUpdFolder $Item) ([string]$Item.FileName)
    $rule = $null; $install = ''
    if ($Item.Group -eq '.NET' -and $Item.Version -match '^(\d+)\.(\d+)\.\d+$') {
        $band = "$($Matches[1]).$($Matches[2])"; $install = '/install /quiet /norestart'
        $rule = switch -Regex ($Item.Name) {
            'Hosting Bundle' { @{ Kind = 'Arp'; Name = "Microsoft .NET $band"; Match = 'BeginsWith'; Contains = @('Windows Server Hosting') }; break }
            'Desktop runtime' { @{ Kind = 'Arp'; Name = "Microsoft Windows Desktop Runtime - $band"; Match = 'BeginsWith'; Contains = @('(x64)') }; break }
            default { @{ Kind = 'Arp'; Name = "Microsoft .NET Runtime - $band"; Match = 'BeginsWith'; Contains = @('(x64)') } }
        }
    } elseif ($Item.Group -eq 'SQL drivers' -and $Item.Version) {
        $major = ([string]$Item.Version -split '\.')[0]
        if ($Item.Name -match 'ODBC') { $rule = @{ Kind = 'Arp'; Name = "Microsoft ODBC Driver $major for SQL Server"; Match = 'BeginsWith' }; $install = 'IACCEPTMSODBCSQLLICENSETERMS=YES REBOOT=ReallySuppress' }
        else { $rule = @{ Kind = 'Arp'; Name = 'Microsoft OLE DB Driver'; Match = 'BeginsWith'; Contains = @('SQL Server'); Floor = "$major.0.0.0" }; $install = 'IACCEPTMSOLEDBSQLLICENSETERMS=YES REBOOT=ReallySuppress' }
    }
    if (-not $rule) {
        throw $(if ($Item.Group -eq 'Defender') { 'Defender definitions come through SCCM''s own automatic deployment rule (product "Microsoft Defender Antivirus"), several times a day.' }
                else { 'This is a full installer without a version the tool can compare, so it cannot be a software update. Deploy it as an application.' })
    }
    if (-not (Test-Path -LiteralPath $file)) { throw "No downloaded version found for $($Item.Name). Download it on the Windows updates page first." }
    $rule.Version = ConvertTo-UpdateVersion ([string]$Item.Version)
    [pscustomobject]@{ Key = "ms:$($Item.Name)"; Name = ($Item.Name -replace '\s*\(x64\)$', ''); Publisher = 'Microsoft'; Version = [string]$Item.Version; File = $file; FileName = [string]$Item.FileName
        Type = $(if ($Item.FileName -like '*.msi') { 'Msi' } else { 'Exe' }); Arguments = $install; X64 = $true; Rule = $rule }
}

# The same installer always gets the same update ID, so publishing it twice finds the first one.
function Get-UpdateGuid([string]$Key, [string]$Version, [string]$Sha256) {
    $md5 = [Security.Cryptography.SHA256]::Create()
    try { $h = $md5.ComputeHash([Text.Encoding]::UTF8.GetBytes("CustomizedPatchingTool|$Key|$Version|$Sha256".ToLowerInvariant())) } finally { $md5.Dispose() }
    ([guid][byte[]]($h[0..15])).ToString()
}

# ---------------------------------------------------------------- blocks that run on the WSUS server (software update point)
$script:WsusInfoRemote = {
    $ErrorActionPreference = 'Stop'
    if (-not [Reflection.Assembly]::LoadWithPartialName('Microsoft.UpdateServices.Administration')) { throw "WSUS is not installed on $env:COMPUTERNAME" }
    $w = [Microsoft.UpdateServices.Administration.AdminProxy]::GetUpdateServer()
    $cert = @(Get-ChildItem Cert:\LocalMachine\WSUS -ErrorAction SilentlyContinue | Sort-Object NotAfter -Descending)[0]
    $trusted = $false
    if ($cert) { $trusted = (Test-Path "Cert:\LocalMachine\TrustedPublisher\$($cert.Thumbprint)") }
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    [pscustomobject]@{ Computer = $env:COMPUTERNAME; Version = [string]$w.Version; Port = [int]$w.PortNumber; Ssl = [bool]$w.UseSecureConnection
        Admin = (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        Cert = $(if ($cert) { $cert.Subject } else { '' }); CertThumbprint = $(if ($cert) { $cert.Thumbprint } else { '' }); CertExpires = $(if ($cert) { $cert.NotAfter } else { $null }); CertTrusted = $trusted }
}
# Imports Microsoft updates by their catalog ID. The products and classification come back, so SCCM can be told to synchronize them.
$script:WsusImportRemote = {
    param($S)   # Ids
    $ErrorActionPreference = 'Stop'
    [void][Reflection.Assembly]::LoadWithPartialName('Microsoft.UpdateServices.Administration')
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $w = [Microsoft.UpdateServices.Administration.AdminProxy]::GetUpdateServer()
    foreach ($id in @($S.Ids)) {
        $find = { try { $w.GetUpdate((New-Object Microsoft.UpdateServices.Administration.UpdateRevisionId ([guid]$id))) } catch { $null } }
        try {
            $u = & $find; $st = 'Already in WSUS'
            if (-not $u) { [void]$w.ImportUpdateFromCatalogSite($id, @()); $u = & $find; $st = 'Imported into WSUS' }
            if (-not $u) { throw 'WSUS accepted the import but does not list the update yet.' }
            [pscustomobject]@{ Id = $id; Ok = $true; Status = $st; Title = [string]$u.Title; Products = @($u.ProductTitles | ForEach-Object { [string]$_ }); Classification = [string]$u.UpdateClassificationTitle; Error = '' }
        } catch {
            $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
            [pscustomobject]@{ Id = $id; Ok = $false; Status = 'FAILED'; Title = ''; Products = @(); Classification = ''; Error = $e.Message }
        }
    }
}
# A private folder on the WSUS server for one installer: only administrators can write to it, because WSUS signs what is in it.
$script:WsusFolderRemote = {
    param($Id)
    $ErrorActionPreference = 'Stop'
    $base = Join-Path $env:ProgramData 'CustomizedPatchingTool-WSUS'
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))) }
    if (-not (Test-Path -LiteralPath $base)) { New-Item -ItemType Directory -Path $base | Out-Null }
    Set-Acl -LiteralPath $base -AclObject $acl
    $f = Join-Path $base $Id
    if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Recurse -Force }
    New-Item -ItemType Directory -Path (Join-Path $f 'content') -Force | Out-Null
    $f
}
$script:WsusFindRemote = {
    param($Id)
    [void][Reflection.Assembly]::LoadWithPartialName('Microsoft.UpdateServices.Administration')
    $w = [Microsoft.UpdateServices.Administration.AdminProxy]::GetUpdateServer()
    try { $u = $w.GetUpdate((New-Object Microsoft.UpdateServices.Administration.UpdateRevisionId ([guid]$Id))); [bool]($u -and -not $u.IsDeclined) } catch { $false }
}
$script:WsusPublishRemote = {
    param($S)   # Id, Name, Version, Title, Description, Vendor, Product, Classification, Severity, Type, FileName, Sha256, Arguments, Installed, Installable, Folder
    $ErrorActionPreference = 'Stop'
    [void][Reflection.Assembly]::LoadWithPartialName('Microsoft.UpdateServices.Administration')
    $ns = 'Microsoft.UpdateServices.Administration'
    $w = [Microsoft.UpdateServices.Administration.AdminProxy]::GetUpdateServer()
    $content = Join-Path $S.Folder 'content'
    $file = Join-Path $content $S.FileName
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $S.Sha256) { throw "SHA256 mismatch: $($S.FileName) changed while it was copied to $env:COMPUTERNAME" }

    # WSUS refuses files above its publishing limit (384 MB by default): raise it for this file.
    $notes = @()
    $mb = [int][Math]::Ceiling((Get-Item -LiteralPath $file).Length / 1MB) + 20
    $conf = $w.GetConfiguration()
    if ($conf.LocalPublishingMaxCabSize -lt $mb) {
        $old = $conf.LocalPublishingMaxCabSize; $conf.LocalPublishingMaxCabSize = $mb
        # WSUS refuses a change while it still works on the previous one (SCCM changes settings too): wait for it.
        for ($n = 1; ; $n++) { try { $conf.Save(); break } catch { if ($n -ge 24 -or "$_" -notmatch 'still processing') { throw }; Start-Sleep -Seconds 5 } }
        $notes += "WSUS publishing size limit raised from $old MB to $mb MB"
    }

    $p = New-Object "$ns.SoftwareDistributionPackage"
    if ($S.Type -eq 'Msi') { $p.PopulatePackageFromWindowsInstaller($file) } else { $p.PopulatePackageFromExe($file) }
    $p.PackageId = [guid]$S.Id
    $p.Title = $S.Title; $p.Description = $S.Description; $p.VendorName = $S.Vendor
    $p.ProductNames.Clear(); [void]$p.ProductNames.Add($S.Product)
    $p.PackageType = [Microsoft.UpdateServices.Administration.PackageType]::Update
    $p.PackageUpdateClassification = [Microsoft.UpdateServices.Administration.PackageUpdateClassification]($S.Classification)
    if ($S.Severity) { $p.SecurityRating = [Microsoft.UpdateServices.Administration.SecurityRating]($S.Severity) }
    $p.IsInstalled = ''; $p.IsInstallable = ''
    $item = $p.InstallableItems[0]
    $item.IsInstalledApplicabilityRule = $S.Installed
    $item.IsInstallableApplicabilityRule = $S.Installable
    $item.InstallBehavior.CanRequestUserInput = $false
    $item.InstallBehavior.RequiresNetworkConnectivity = $false
    $item.InstallBehavior.RebootBehavior = [Microsoft.UpdateServices.Administration.RebootBehavior]::CanRequestReboot
    if ($S.Type -eq 'Msi') { $item.InstallCommandLine = $S.Arguments }
    else {
        $item.Arguments = $S.Arguments
        $item.ReturnCodes.Clear()
        foreach ($rc in @(0, $false), @(3010, $true), @(1641, $true)) {
            $c = New-Object "$ns.ReturnCode"; $c.ReturnCodeValue = $rc[0]; $c.InstallationResult = [Microsoft.UpdateServices.Administration.InstallationResult]::Succeeded; $c.IsRebootRequired = $rc[1]
            [void]$item.ReturnCodes.Add($c)
        }
        $item.DefaultResult = [Microsoft.UpdateServices.Administration.InstallationResult]::Failed
    }

    # Older versions this tool published are superseded, so SCCM shows them as replaced.
    $ver = { param($t) $x = ($t -split '[^\d]+' | Where-Object { $_ } | Select-Object -First 4) -join '.'; if ($x -notmatch '\.') { $x += '.0' }; try { [version]$x } catch { $null } }
    $mine = & $ver $S.Version; $older = 0
    foreach ($u in @($w.SearchUpdates($S.Name))) {
        if ([string]$u.UpdateSource -ne 'Other' -or @($u.CompanyTitles) -notcontains $S.Vendor -or $u.Id.UpdateId -eq [guid]$S.Id) { continue }
        if ($u.Title -notmatch ('^' + [regex]::Escape($S.Name) + ' (\d\S*)')) { continue }
        $v = & $ver $Matches[1]
        if ($mine -and $v -and $v -lt $mine) { [void]$p.SupersededPackages.Add($u.Id.UpdateId); $older++ }
    }
    if ($older) { $notes += "replaces $older older version(s)" }

    $xml = Join-Path $S.Folder 'package.xml'
    $p.Save($xml)
    try { $w.GetPublisher($xml).PublishPackage($content, $null) }
    catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; throw "WSUS publishing failed: $($e.Message)" }
    $notes -join '; '
}
$script:WsusCleanRemote = {
    param($Folder)
    if ($Folder -like (Join-Path $env:ProgramData 'CustomizedPatchingTool-WSUS\*')) { Remove-Item -LiteralPath $Folder -Recurse -Force -ErrorAction SilentlyContinue }
}

# ---------------------------------------------------------------- blocks that run in SCCM
# Sync state of the top software update point, and the products and classifications SCCM synchronizes.
$script:SwUpdSiteRemote = {
    $ErrorActionPreference = 'Stop'
    $all = @(Get-CMSoftwareUpdateSyncStatus)
    if (-not $all) { throw 'This SCCM site has no software update point. Add the role first (Administration > Site Configuration > Servers and Site System Roles).' }
    # The top one synchronizes from Microsoft Update; the others from it.
    $names = @($all | ForEach-Object { [string]$_.WSUSServerName })
    $top = @($all | Where-Object { $names -notcontains [string]$_.WSUSSourceServer })[0]; if (-not $top) { $top = $all[0] }
    $cats = @(Get-CMSoftwareUpdateCategory -Fast | Where-Object { $_.CategoryTypeName -in 'Product', 'UpdateClassification' } | ForEach-Object { [pscustomobject]@{ Type = [string]$_.CategoryTypeName; Name = [string]$_.LocalizedCategoryInstanceName; On = [bool]$_.IsSubscribed } })
    [pscustomobject]@{ Wsus = [string]$top.WSUSServerName; Source = [string]$top.WSUSSourceServer; SiteCode = [string]$top.SiteCode; State = [int]$top.LastSyncState; StateTime = $top.LastSyncStateTime
        LastSuccess = $top.LastSuccessfulSyncTime; Error = [int64]$top.LastSyncErrorCode; Categories = $cats }
}
$script:SwUpdSyncStateRemote = {
    param($Wsus)
    $x = @(Get-CMSoftwareUpdateSyncStatus | Where-Object { [string]$_.WSUSServerName -eq $Wsus })[0]
    if ($x) { [pscustomobject]@{ State = [int]$x.LastSyncState; StateTime = $x.LastSyncStateTime; Error = [int64]$x.LastSyncErrorCode } }
}
# Which of these updates SCCM lists (CI_UniqueID = the update's ID in WSUS and in the Microsoft Update Catalog).
$script:SwUpdFindRemote = {
    param($S)   # Ids
    $ids = @($S.Ids)
    for ($i = 0; $i -lt $ids.Count; $i += 50) {
        $in = (@($ids[$i..([Math]::Min($i + 49, $ids.Count - 1))]) | ForEach-Object { "'" + ([guid]$_).ToString() + "'" }) -join ','
        foreach ($u in @(Invoke-CMWmiQuery -Query "SELECT CI_ID, CI_UniqueID, LocalizedDisplayName, IsExpired, IsSuperseded, IsDeployed, IsContentProvisioned FROM SMS_SoftwareUpdate WHERE CI_UniqueID IN ($in)" -Option Fast)) {
            [pscustomobject]@{ Id = ([string]$u.CI_UniqueID).ToLowerInvariant(); CiId = [int]$u.CI_ID; Title = [string]$u.LocalizedDisplayName; Expired = [bool]$u.IsExpired; Superseded = [bool]$u.IsSuperseded; Deployed = [bool]$u.IsDeployed; Content = [bool]$u.IsContentProvisioned }
        }
    }
}
$script:SwUpdCategoryRemote = {
    param($S)   # SiteCode, Products, Classifications
    $ErrorActionPreference = 'Stop'
    $p = @{ SiteCode = $S.SiteCode }
    if (@($S.Products).Count) { $p.AddProduct = [string[]]@($S.Products) }
    if (@($S.Classifications).Count) { $p.AddUpdateClassification = [string[]]@($S.Classifications) }
    Set-CMSoftwareUpdatePointComponent @p
}
$script:SwUpdStartSyncRemote = { $ErrorActionPreference = 'Stop'; Sync-CMSoftwareUpdate -FullSync $false }
# One-time setup for third-party updates: SCCM makes and manages the signing certificate, clients trust it.
$script:SwUpdSetupRemote = {
    param($S)   # SiteCode, HasCert
    $ErrorActionPreference = 'Stop'
    $p = @{ SiteCode = $S.SiteCode; EnableThirdPartyUpdates = $true }
    if (-not $S.HasCert) { $p.EnableManualCertManagement = $false }   # a certificate that is already there keeps its owner
    Set-CMSoftwareUpdatePointComponent @p
    'Third-party software updates turned on for the software update point'
    Set-CMClientSettingSoftwareUpdate -DefaultSetting -Enable $true -EnableThirdPartyUpdates $true
    'Third-party software updates turned on in the default client settings (clients get the signing certificate with their next policy)'
    $custom = @(Get-CMClientSetting -SettingType Device | Where-Object { [int]$_.Priority -lt 10000 } | ForEach-Object { [string]$_.Name })
    if ($custom) { "Custom client settings are not changed: $($custom -join ', '). If one of them has a Software Updates section, turn on third-party updates there too." }
}

# ---------------------------------------------------------------- connection to the WSUS server
# Publishing works only on the WSUS server itself (or over SSL), so the blocks run there with PowerShell remoting,
# with the same account as SCCM. No new connection when it is this computer or the SCCM server already connected.
function Test-SameHost([string]$A, [string]$B) { $A -and $B -and (($A -split '\.')[0] -eq ($B -split '\.')[0]) }
function Open-WsusConnection($Session, $Cfg, [string]$Server) {
    if (Test-SameHost $Server $env:COMPUTERNAME) { return [pscustomobject]@{ Mode = 'Local'; Session = $null; Own = $false; Server = $Server } }
    if ($Session.Mode -eq 'Remote' -and (Test-SameHost $Server $Cfg.Server)) { return [pscustomobject]@{ Mode = 'Remote'; Session = $Session.Session; Own = $false; Server = $Server } }
    $p = @{ ComputerName = $Server; ErrorAction = 'Stop' }
    $cred = if (-not $Cfg.UseCurrentAccount) { Get-SccmCredential }
    if ($cred) { $p.Credential = $cred }
    Write-Log "Connecting to the WSUS server $Server"
    try { $s = New-PSSession @p } catch { throw "WSUS server connection failed ($Server): $($_.Exception.Message)" }
    [pscustomobject]@{ Mode = 'Remote'; Session = $s; Own = $true; Server = $Server }
}
function Invoke-Wsus($Wsus, [scriptblock]$Block, [object[]]$ArgumentList = @()) {
    if ($Wsus.Mode -eq 'Remote') {
        # A session shared with SCCM stands on the site drive, where file paths do not work: go to the system drive and back.
        Invoke-Command -Session $Wsus.Session -ArgumentList $Block.ToString(), $ArgumentList -ScriptBlock {
            param($Text, $A)
            Push-Location "$env:SystemDrive\"
            try { & ([scriptblock]::Create($Text)) @A } finally { Pop-Location }
        }
    } else {
        Push-Location "$env:SystemDrive\"
        try { & $Block @ArgumentList } finally { Pop-Location }
    }
}
function Close-WsusConnection($Wsus) { if ($Wsus -and $Wsus.Own -and $Wsus.Session) { Remove-PSSession $Wsus.Session } }

# Publishes one application into WSUS; returns its update ID.
function Publish-WsusPackage($Wsus, $Pkg, [string]$Classification, [string]$Severity) {
    $sha = (Get-FileHash -LiteralPath $Pkg.File -Algorithm SHA256).Hash
    $id = Get-UpdateGuid $Pkg.Key $Pkg.Version $sha
    if (Invoke-Wsus $Wsus $script:WsusFindRemote @($id)) { return [pscustomobject]@{ Id = $id; Status = 'Already in WSUS'; Note = '' } }
    $rules = New-UpdateRules $Pkg
    $folder = Invoke-Wsus $Wsus $script:WsusFolderRemote @($id)
    try {
        Set-Status "$($Pkg.Name): copying the installer to $($Wsus.Server)"
        $dest = Join-Path $folder 'content'
        if ($Wsus.Mode -eq 'Remote') { Copy-Item -LiteralPath $Pkg.File -Destination $dest -ToSession $Wsus.Session -Force } else { Copy-WithProgress $Pkg.File $dest }
        Assert-NotCancelled
        $script:Sync.Total = 0; $script:Sync.Bytes = 0
        Set-Status "$($Pkg.Name): publishing into WSUS (signing and compressing the installer)"
        $note = Invoke-Wsus $Wsus $script:WsusPublishRemote @(,@{
            Id = $id; Name = $Pkg.Name; Version = $Pkg.Version; Title = "$($Pkg.Name) $($Pkg.Version)$(if ($Pkg.X64) { ' (x64)' })"
            Description = "$($Pkg.Name) $($Pkg.Version) by $($Pkg.Publisher). Updates devices that have an older version. Published by Customized Patching Tool on $(Get-Date -Format 'yyyy-MM-dd')."
            Vendor = $script:SwUpdVendor; Product = $script:SwUpdProduct; Classification = $script:SwUpdClasses[$Classification]; Severity = $(if ($Classification -eq 'Updates') { '' } else { $Severity })
            Type = $Pkg.Type; FileName = $Pkg.FileName; Sha256 = $sha; Arguments = $Pkg.Arguments; Installed = $rules.Installed; Installable = $rules.Installable; Folder = $folder })
        [pscustomobject]@{ Id = $id; Status = 'Published into WSUS'; Note = [string](@($note) -join '; ') }
    } finally { try { Invoke-Wsus $Wsus $script:WsusCleanRemote @($folder) } catch { } }
}

# ---------------------------------------------------------------- synchronize until SCCM lists the updates
# A Microsoft update often belongs to many products; SCCM lists it as soon as one of them is synchronized. So nothing is
# ticked when one is on already, else only the one that fits the item's name best (not every Windows version there is).
function Select-MissingProduct([string[]]$Products, [string]$Name, $Categories) {
    $known = @($Products | Where-Object { $n = $_; @($Categories | Where-Object { $_.Type -eq 'Product' -and $_.Name -eq $n }).Count })
    if (@($known | Where-Object { $n = $_; @($Categories | Where-Object { $_.Type -eq 'Product' -and $_.Name -eq $n -and $_.On }).Count })) { return }
    $words = @([regex]::Matches($Name.ToLowerInvariant(), '[a-z0-9]+') | ForEach-Object Value)
    $known | Sort-Object @{ Expression = { $c = @([regex]::Matches($_.ToLowerInvariant(), '[a-z0-9]+') | ForEach-Object Value); $hit = @($c | Where-Object { $words -contains $_ }).Count; 10 * $hit - @($c).Count }; Descending = $true }, @{ Expression = { $_ } } | Select-Object -First 1
}
# $Needs: one entry per update (Name, Products). $Want: update IDs. Ticks products/classifications as they appear, synchronizes (three rounds at most), and returns the IDs that are still missing.
function Sync-UntilListed($Session, [string[]]$Want, [object[]]$Needs, [string[]]$Classes, [bool]$AllowCategories, [int]$TimeoutMinutes = 60, [int]$PollSeconds = 15) {
    $end = (Get-Date).AddMinutes($TimeoutMinutes)
    # An update that was published or imported in an earlier run may be listed already: then nothing is synchronized.
    $have = @(Invoke-Sccm $Session $script:SwUpdFindRemote @(,@{ Ids = $Want }) | Where-Object { -not $_.Expired } | ForEach-Object Id)
    $missing = @($Want | Where-Object { $have -notcontains $_ })
    for ($round = 1; $round -le 3 -and $missing; $round++) {
        $site = Invoke-Sccm $Session $script:SwUpdSiteRemote
        $off = { param($type, $names) @($names | Where-Object { $n = $_; $n -and @($site.Categories | Where-Object { $_.Type -eq $type -and $_.Name -eq $n -and -not $_.On }).Count } | Select-Object -Unique) }
        $addP = @(@($Needs | Where-Object { $missing -contains $_.Id } | ForEach-Object { Select-MissingProduct $_.Products $_.Name $site.Categories }) | Select-Object -Unique); $addC = @(& $off 'UpdateClassification' $Classes)
        if ($addP -or $addC) {
            $what = (@($addP) + @($addC)) -join ', '
            if (-not $AllowCategories) { throw "SCCM does not synchronize: $what. Tick them in Administration > Site Configuration > Sites > Configure Site Components > Software Update Point, or allow the tool to do it." }
            Invoke-Sccm $Session $script:SwUpdCategoryRemote @(,@{ SiteCode = $site.SiteCode; Products = $addP; Classifications = $addC }) | Out-Null
            Write-Log "SCCM now also synchronizes: $what" 'OK'
        }
        $before = $site.StateTime
        Invoke-Sccm $Session $script:SwUpdStartSyncRemote | Out-Null
        Write-Log "SCCM software update synchronization started (round $round)"
        $phase = @{ 6702 = 'finishing'; 6704 = 'synchronizing WSUS'; 6705 = 'writing to the site database'; 6706 = 'synchronizing WSUS'; 6708 = 'finishing' }
        while ($true) {
            Assert-NotCancelled
            $st = Invoke-Sccm $Session $script:SwUpdSyncStateRemote @($site.Wsus)
            $done = $st -and $st.StateTime -ne $before -and $st.State -in 6702, 6708
            if ($st -and $st.StateTime -ne $before -and $st.State -eq 6703) { throw "SCCM software update synchronization failed (error $($st.Error)). See wsyncmgr.log on the site server." }
            Set-Status "Waiting for SCCM to synchronize: $(if ($st -and $phase[$st.State] -and $st.StateTime -ne $before) { $phase[$st.State] } else { 'starting' }) (round $round)"
            $have = @(Invoke-Sccm $Session $script:SwUpdFindRemote @(,@{ Ids = $missing }) | ForEach-Object Id)
            $missing = @($missing | Where-Object { $have -notcontains $_ })
            if (-not $missing -or $done) { break }
            if ((Get-Date) -gt $end) { Write-Log "SCCM did not finish synchronizing in $TimeoutMinutes minutes" 'WARN'; return $missing }
            for ($i = 0; $i -lt $PollSeconds; $i++) { Assert-NotCancelled; Start-Sleep -Seconds 1 }
        }
    }
    $missing
}

# ---------------------------------------------------------------- the whole run
# $Spec: Items (Windows updates of the Windows updates page), Products (application keys), Classification, Severity, Import (bool:
#        bring missing updates in), AllowCategories, and the group / package / deployment fields of Publish-SccmWindowsUpdates.
# $Sync.Stage tells the window where the run is: Prepare, Wsus, Sync, Group, Deploy.
function Publish-SccmSoftwareUpdates($Session, $Cfg, $Spec) {
    $rows = New-Object System.Collections.Generic.List[object]
    $note = { param($item, $st, $det) $rows.Add([pscustomobject]@{ Item = $item; Status = $st; Detail = $det }) }
    $failed = { param($item, $err) $f = Get-SwUpdError $err; Write-Log "${item}: $f" 'ERROR'; & $note $item 'FAILED' $f }
    $script:Sync.Stage = 'Prepare'
    $import = if ($null -ne $Spec.Import) { [bool]$Spec.Import } else { $true }
    $allow = [bool]$Spec.AllowCategories
    $class = if ($Spec.Classification) { [string]$Spec.Classification } else { 'Security Updates' }

    # What goes in: Microsoft updates by catalog ID, and installers.
    $ms = @($Spec.Items | Where-Object { $_ -and ($_.Kind -eq 'catalog' -or -not $_.Kind) })
    $packages = New-Object System.Collections.Generic.List[object]
    foreach ($i in @($Spec.Items | Where-Object { $_ -and $_.Kind -and $_.Kind -ne 'catalog' })) { try { $packages.Add((Get-LinkUpdatePackage $i $Cfg.DownloadsFolder)) } catch { & $note $i.Name 'Skipped' $_.Exception.Message } }
    foreach ($p in @($Spec.Products | Where-Object { $_ })) { try { $packages.Add((Get-UpdatePackage $Cfg.DownloadsFolder $p)) } catch { & $failed (Get-CatalogDisplayName $p) $_ } }

    # Microsoft updates SCCM does not list yet (by ID; without an ID the KB number is looked up later).
    $withId = @($ms | Where-Object { $_.CatalogId })
    $have = @(); if ($withId) { $have = @(Invoke-Sccm $Session $script:SwUpdFindRemote @(,@{ Ids = @($withId | ForEach-Object { [string]$_.CatalogId }) }) | ForEach-Object Id) }
    $missing = @($withId | Where-Object { $have -notcontains ([string]$_.CatalogId).ToLowerInvariant() })
    if ($missing) { Write-Log "$($missing.Count) of $($ms.Count) Microsoft update(s) are not in SCCM yet: $(($missing | ForEach-Object KB) -join ', ')" }

    $want = New-Object System.Collections.Generic.List[string]; $needs = @(); $classNames = @(); $published = @()
    if (($missing -and $import) -or $packages.Count) {
        $site = Invoke-Sccm $Session $script:SwUpdSiteRemote
        $script:Sync.Stage = 'Wsus'
        $wsus = $null
        try {
            $wsus = Open-WsusConnection $Session $Cfg $site.Wsus
            $info = Invoke-Wsus $wsus $script:WsusInfoRemote
            Write-Log "WSUS $($info.Version) on $($info.Computer), port $($info.Port)$(if ($info.Ssl) { ' (SSL)' })" 'OK'
            if ($missing -and $import) {
                Set-Status "Importing $($missing.Count) update(s) from the Microsoft Update Catalog into WSUS"
                foreach ($r in @(Invoke-Wsus $wsus $script:WsusImportRemote @(,@{ Ids = @($missing | ForEach-Object { [string]$_.CatalogId }) }))) {
                    $it = @($missing | Where-Object { [string]$_.CatalogId -eq $r.Id })[0]
                    if ($r.Ok) { $want.Add(([string]$r.Id).ToLowerInvariant()); $needs += [pscustomobject]@{ Id = ([string]$r.Id).ToLowerInvariant(); Name = "$($it.Name) $($it.Title)"; Products = @($r.Products) }; $classNames += $r.Classification; & $note "$($it.Name) $($it.KB)" $r.Status "$($r.Products -join ', ') / $($r.Classification)" }
                    else { & $failed "$($it.Name) $($it.KB)" "WSUS import failed: $($r.Error)" }
                }
            }
            if ($packages.Count -and -not $info.Cert) { foreach ($p in $packages.ToArray()) { & $failed "$($p.Name) $($p.Version)" 'No WSUS signing certificate' } }
            elseif ($packages.Count) {
                if ($info.CertExpires -and [datetime]$info.CertExpires -lt (Get-Date)) { throw "The WSUS signing certificate expired on $(([datetime]$info.CertExpires).ToString('yyyy-MM-dd'))" }
                foreach ($p in $packages.ToArray()) {
                    Assert-NotCancelled
                    try {
                        $r = Publish-WsusPackage $wsus $p $class ([string]$Spec.Severity)
                        $want.Add($r.Id); $needs += [pscustomobject]@{ Id = $r.Id; Name = $p.Name; Products = @($script:SwUpdProduct) }; $classNames += $class
                        $published += [pscustomobject]@{ Name = $p.Name; Version = $p.Version; Id = $r.Id }
                        & $note "$($p.Name) $($p.Version)" $r.Status $(if ($r.Note) { $r.Note } else { 'offered to devices that have an older version' })
                        Write-Log "$($p.Name) $($p.Version): $($r.Status) $($r.Note)" 'OK'
                    } catch { if ("$_" -match 'Cancelled by user') { throw }; & $failed "$($p.Name) $($p.Version)" $_ }
                }
            }
        } finally { Close-WsusConnection $wsus }
    } elseif ($missing) { foreach ($m in $missing) { & $failed "$($m.Name) $($m.KB)" "$($m.KB) is not in SCCM and importing is turned off" } }

    $still = @()
    if ($want.Count) {
        $script:Sync.Stage = 'Sync'
        $why = 'SCCM has not listed it after synchronizing'
        # A synchronization problem stops only the new updates; what SCCM already lists still goes into the group.
        try { $still = @(Sync-UntilListed $Session @($want.ToArray()) $needs @($classNames | Select-Object -Unique) $allow) }
        catch { if ("$_" -match 'Cancelled by user') { throw }; $why = $_; $still = @($want.ToArray()) }
        foreach ($id in $still) {
            $n = @($published | Where-Object Id -eq $id | ForEach-Object { "$($_.Name) $($_.Version)" }) + @($missing | Where-Object { [string]$_.CatalogId -eq $id } | ForEach-Object { "$($_.Name) $($_.KB)" })
            & $failed ([string]@($n)[0]) $why
        }
    }

    # Group, package and deployment, with what SCCM lists now.
    $bad = @($still) + @($missing | Where-Object { $want -notcontains ([string]$_.CatalogId).ToLowerInvariant() } | ForEach-Object { ([string]$_.CatalogId).ToLowerInvariant() })
    $go = @($ms | Where-Object { -not $_.CatalogId -or $bad -notcontains ([string]$_.CatalogId).ToLowerInvariant() } | ForEach-Object { [pscustomobject]@{ KB = $_.KB; Title = $_.Title; Name = $_.Name; Group = $_.Group; Match = $_.Match; All = $_.All; UpdateId = [string]$_.CatalogId; Published = $false } })
    $go += @($published | Where-Object { $still -notcontains $_.Id } | ForEach-Object { [pscustomobject]@{ KB = ''; Title = "$($_.Name) $($_.Version)"; Name = "$($_.Name) $($_.Version)"; Group = ''; Match = ''; All = $false; UpdateId = $_.Id; Published = $true } })
    if (-not $go) { return $rows.ToArray() }
    $script:Sync.Stage = 'Group'
    $s2 = $Spec | Select-Object *; $s2 | Add-Member -NotePropertyName Items -NotePropertyValue $go -Force
    foreach ($r in @(Publish-SccmWindowsUpdates $Session $Cfg $s2)) { $rows.Add($r) }
    $script:Sync.Stage = if (@($rows | Where-Object Status -eq 'Deployed').Count) { 'Deployed' } else { 'Done' }
    $rows.ToArray()
}

# Plain words for what usually goes wrong here.
function Get-SwUpdError($Err) {
    $t = if ($Err -is [Management.Automation.ErrorRecord]) { $Err.Exception.Message } else { [string]$Err }
    $fix = switch -Regex ($t) {
        'No WSUS signing certificate' { 'Third-party updates are not set up yet: click "Set up..." next to Signing certificate (once), wait for the synchronization to finish, then publish again.'; break }
        'certificate expired' { 'Renew it: Administration > Site Configuration > Sites > Configure Site Components > Software Update Point > Third-Party Updates.'; break }
        'verification of file signature|signature.*(fail|invalid)' { 'The WSUS server does not trust its own signing certificate. Put it in Trusted Root and Trusted Publishers of the WSUS server (Local Computer).'; break }
        'WSUS server connection failed' { 'Turn on PowerShell remoting on the WSUS server (Enable-PSRemoting) and use an account that is a local administrator there.'; break }
        'WSUS import failed' { 'The WSUS server needs internet access to catalog.update.microsoft.com and TLS 1.2 for .NET (registry value SchUseStrongCrypto = 1 under SOFTWARE\Microsoft\.NETFramework\v4.0.30319, then restart the WSUS service).'; break }
        'has not listed it' { 'Look at wsyncmgr.log on the site server, then run this again: what is already in WSUS is not published twice.'; break }
        'is not in SCCM and importing' { 'Tick "Bring missing updates into SCCM".'; break }
        'denied|not authorized|SecurityException' { 'The account must be a local administrator on the WSUS server.'; break }
        default { '' }
    }
    if ($fix) { "$t. $fix" -replace '\.\. ', '. ' } else { $t }
}

# ---------------------------------------------------------------- the checks of the page
# State of the software update point, the signing certificate, and which of the listed updates SCCM already has.
function Get-SwUpdSetup($Session, $Cfg, $Spec) {
    $script:Sync.Stage = 'Check'
    Set-Status 'Reading the software update point from SCCM'
    $site = Invoke-Sccm $Session $script:SwUpdSiteRemote
    $info = $null; $err = ''; $wsus = $null
    Set-Status "Checking WSUS on $($site.Wsus)"
    try { $wsus = Open-WsusConnection $Session $Cfg $site.Wsus; $info = Invoke-Wsus $wsus $script:WsusInfoRemote } catch { $err = Get-SwUpdError $_; Write-Log $err 'WARN' } finally { Close-WsusConnection $wsus }
    $ids = @($Spec.Ids | Where-Object { $_ }); $found = @()
    foreach ($p in @($Spec.Products | Where-Object { $_ })) {
        try { $k = Get-UpdatePackage $Cfg.DownloadsFolder $p; $id = Get-UpdateGuid $k.Key $k.Version (Get-FileHash -LiteralPath $k.File -Algorithm SHA256).Hash; $found += [pscustomobject]@{ Key = $p; Id = $id; Ok = $true; Why = '' }; $ids += $id }
        catch { $found += [pscustomobject]@{ Key = $p; Id = ''; Ok = $false; Why = $_.Exception.Message } }
    }
    $in = @(); if ($ids) { Set-Status 'Looking up the updates in SCCM'; $in = @(Invoke-Sccm $Session $script:SwUpdFindRemote @(,@{ Ids = $ids })) }
    [pscustomobject]@{ Site = $site; Wsus = $info; WsusError = $err; Products = $found; InSccm = $in
        CategoryOn = [bool]@($site.Categories | Where-Object { $_.Type -eq 'Product' -and $_.Name -eq $script:SwUpdProduct -and $_.On }).Count }
}
