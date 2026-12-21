# SccmCore.ps1
# SCCM publishing engine used by SccmPublisher-GUI.ps1. Dot-source PatchingCore.ps1 first.
#
# How it works: this PC opens a PowerShell remoting session (WinRM) to the SCCM server, where the
# Configuration Manager console (and its PowerShell module) is installed, using the saved credential.
# Installers are copied from this PC to the source share; the application, deployment type,
# detection method, supersedence, distribution and deployment are then created on the server.

# How each product is packaged in SCCM.
#   Kind Msi    : MSI deployment type; SCCM creates the detection method from the MSI product code.
#   Kind Exe    : script deployment type; detection = file version (or file exists) after install.
#   Kind Office : script deployment type running setup.exe /configure; detection = Click-to-Run version.
#   FileRegex   : matches the installer file name inside an old install command, so a command copied
#                 from the previous app gets the new file name.
$script:SccmProducts = [ordered]@{
    Office      = @{ AppName = 'Microsoft Office LTSC Professional Plus 2024'; Publisher = 'Microsoft'; Kind = 'Office'; MaxRuntime = 120 }
    Edge        = @{ AppName = 'Microsoft Edge'; Publisher = 'Microsoft'; Kind = 'Msi'; FileRegex = 'MicrosoftEdgeEnterpriseX64[\w\.\-]*\.msi' }
    Firefox     = @{ AppName = 'Mozilla Firefox'; Publisher = 'Mozilla'; Kind = 'Msi'; FileRegex = 'Firefox[\w\.\-]*\.msi' }
    Chrome      = @{ AppName = 'Google Chrome'; Publisher = 'Google'; Kind = 'Msi'; FileRegex = 'GoogleChromeStandaloneEnterprise64[\w\.\-]*\.msi' }
    '7Zip'      = @{ AppName = '7-Zip'; Publisher = 'Igor Pavlov'; Kind = 'Msi'; FileRegex = '7z\d+-x64\.msi' }
    WinSCP      = @{ AppName = 'WinSCP'; Publisher = 'Martin Prikryl'; Kind = 'Msi'; FileRegex = 'WinSCP[\w\.\-]*\.msi' }
    WinRAR      = @{ AppName = 'WinRAR'; Publisher = 'win.rar GmbH'; Kind = 'Exe'; FileRegex = 'winrar[\w\.\-]*\.exe'
                     Install = '"{file}" /S'; DetectPath = '%ProgramFiles%\WinRAR'; DetectFile = 'WinRAR.exe'; NoRestart = '' }
    JavaJRE     = @{ AppName = 'Eclipse Temurin JRE'; Publisher = 'Eclipse Adoptium'; Kind = 'Msi'; FileRegex = 'OpenJDK[\w\.\-]*jre[\w\.\-]*\.msi' }
    JavaJDK     = @{ AppName = 'Eclipse Temurin JDK'; Publisher = 'Eclipse Adoptium'; Kind = 'Msi'; FileRegex = 'OpenJDK[\w\.\-]*jdk[\w\.\-]*\.msi' }
    OracleJava8 = @{ AppName = 'Oracle Java 8'; Publisher = 'Oracle'; Kind = 'Exe'; FileRegex = 'jre-[\w\.\-]*\.exe'
                     Install = '"{file}" /s REBOOT=0'; DetectPath = '%ProgramFiles%\Java\jre1.8.0_{update}\bin'; DetectFile = 'java.exe'; DetectExists = $true; NoRestart = 'REBOOT=0' }
    NotepadPP   = @{ AppName = 'Notepad++'; Publisher = 'Notepad++ Team'; Kind = 'Msi'; FileRegex = 'npp\.[\w\.\-]*\.msi' }
    AcroReader  = @{ AppName = 'Adobe Acrobat Reader'; Publisher = 'Adobe'; Kind = 'Exe'; FileRegex = 'AcroRdr[\w\.\-]*\.exe'; MaxRuntime = 60
                     Install = '"{file}" /sAll /rs /msi EULA_ACCEPT=YES REBOOT=ReallySuppress'; DetectPath = '%ProgramFiles%\Adobe\Acrobat DC\Acrobat'; DetectFile = 'Acrobat.exe'; NoRestart = 'REBOOT=ReallySuppress' }
    VMwareTools = @{ AppName = 'VMware Tools'; Publisher = 'Broadcom'; Kind = 'Exe'; FileRegex = 'VMware-tools[\w\.\-]*\.exe'; VersionParts = 3
                     Install = '"{file}" /S /v "/qn REBOOT=ReallySuppress"'; DetectPath = '%ProgramFiles%\VMware\VMware Tools'; DetectFile = 'vmtoolsd.exe'; NoRestart = 'REBOOT=ReallySuppress' }
}

# Saved credential: Export-Clixml encrypts the password with Windows DPAPI, so only the same
# Windows user on the same PC can read it back. The password is never stored as plain text.
# The file name includes the computer and user, so a copied tool folder keeps one per person/PC.
# Saved files (settings, sign-ins, branding, libraries) live in %ProgramData%\CustomizedPatchingTool (ToolHost.ps1),
# so the tool's own folder can be Program Files. A copy without ToolHost.ps1 keeps them next to its scripts.
if (-not (Get-Command Get-CptDataFolder -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'ToolHost.ps1'))) { . (Join-Path $PSScriptRoot 'ToolHost.ps1') }
# Detection methods chosen per app (Detection column of Publish to SCCM) and the Detection check.
. (Join-Path $PSScriptRoot 'DetectionCore.ps1')
$script:CptData = if (Get-Command Get-CptDataFolder -ErrorAction SilentlyContinue) { Get-CptDataFolder } else { $PSScriptRoot }
$script:SccmCredentialPath = Join-Path $script:CptData ("sccm-credential.{0}.{1}.xml" -f $env:COMPUTERNAME, $env:USERNAME)
$script:SccmCredentialProblem = $null
# One saved account per server profile (each SCCM server can be in another domain).
# A profile without its own file falls back to the older single file.
$script:SccmCredentialLegacy = $script:SccmCredentialPath
function Set-SccmCredentialProfile([string]$ProfileName) {
    $safe = ($ProfileName -replace '[^\w\.\-]', '_')
    $script:SccmCredentialPath = if ($safe) { Join-Path $script:CptData ("sccm-credential.{0}.{1}.{2}.xml" -f $env:COMPUTERNAME, $env:USERNAME, $safe) } else { $script:SccmCredentialLegacy }
    $script:SccmCredentialRead = if ((Test-Path $script:SccmCredentialPath) -or -not $safe) { $script:SccmCredentialPath } else { $script:SccmCredentialLegacy }
}
$script:SccmCredentialRead = $script:SccmCredentialPath
function Save-SccmCredential([pscredential]$Credential) { $Credential | Export-Clixml -Path $script:SccmCredentialPath; $script:SccmCredentialRead = $script:SccmCredentialPath }
function Get-SccmCredential {
    $script:SccmCredentialProblem = $null
    if (-not (Test-Path $script:SccmCredentialRead)) { return $null }
    try { Import-Clixml -Path $script:SccmCredentialRead -ErrorAction Stop }
    catch {
        $script:SccmCredentialProblem = 'The saved credential cannot be read on this computer (it was saved by another user or PC, or the Windows profile changed). Click "Set credential..." to save it again.'
        $null
    }
}

# Turns "26.002.22031" into "26.2.22031" (SCCM compares file versions numerically).
function ConvertTo-DetectVersion([string]$Version, [int]$Parts = 4) {
    $v = (($Version -split '[^\d]+' | Where-Object { $_ } | Select-Object -First $Parts | ForEach-Object { [long]$_ }) -join '.')
    if ($v -notmatch '\.') { $v += '.0' }   # SCCM and [version] need at least two parts
    $v
}

# The downloaded installer for a product: version from versions.json, file from the product folder.
function Get-LocalPackage([string]$DownloadsFolder, [string]$Product) {
    if (-not $DownloadsFolder -or -not (Test-Path -LiteralPath $DownloadsFolder)) { return $null }
    $script:TargetFolder = $DownloadsFolder
    $version = Get-CurrentVersion $Product
    $folder = Join-Path $DownloadsFolder ($Product -replace '[:\\/]', '_')     # cat:Zoom.Zoom -> cat_Zoom.Zoom
    if (-not $version -or -not (Test-Path -LiteralPath $folder)) { return $null }
    if ($Product -like 'cat:*') {
        $info = Get-Content -LiteralPath (Join-Path $folder 'install.json') -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json
        if (-not $info -or -not (Test-Path -LiteralPath (Join-Path $folder $info.FileName))) { return $null }
        return [pscustomobject]@{ Product = $Product; Version = $version; Path = (Join-Path $folder $info.FileName); FileName = $info.FileName; Info = $info }
    }
    if ($Product -eq 'Office') {
        if (-not (Test-Path (Join-Path $folder "Office\Data\$version"))) { return $null }
        return [pscustomobject]@{ Product = $Product; Version = $version; Path = $folder; FileName = 'setup.exe' }
    }
    $file = Get-ChildItem $folder -File | Where-Object { $_.Extension -in '.msi', '.exe', '.msix' } |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $file) { return $null }
    [pscustomobject]@{ Product = $Product; Version = $version; Path = $file.FullName; FileName = $file.Name }
}

# How a More-applications app is packaged in SCCM, from the install.json saved at download time.
function Get-CatalogSccmMeta($Pkg) {
    $i = $Pkg.Info
    $kind = if ($i.InstallerType -in 'msi', 'wix') { 'Msi' } else { 'Exe' }
    $meta = @{ AppName = $i.Name; Publisher = $i.Publisher; Kind = $kind; FileRegex = '[\w\.\-]+\.(msi|exe)'; MaxRuntime = 60
               Install = $i.InstallCommand; Is64 = ($i.Architecture -ne 'x86') }
    if ($i.InstallerType -eq 'exe' -and $i.SilentSwitchKnown -eq $false) {
        throw "Silent install switches are unknown for $($i.Name) (EXE from the vendor's download page). Publish it as 'Create new' and add the vendor's silent switch in SCCM, or deploy it manually"
    }
    if ($i.InstallerType -eq 'msix') {
        # MSIX: installed by provisioning; detected by the provisioned package name and version.
        if (-not $i.MsixName) { throw "No package name to detect $($i.WingetId) after install; download it again so the tool can read its details" }
        $ver = ConvertTo-DetectVersion $Pkg.Version 4
        $meta.DetectKind = 'Script'
        $meta.DetectScript = @"
`$p = Get-AppxProvisionedPackage -Online | Where-Object { `$_.DisplayName -eq '$($i.MsixName)' }
if (`$p -and [version]`$p.Version -ge [version]'$ver') { 'Installed' }
"@
    } elseif ($kind -eq 'Exe') {
        if ($i.ProductCode) {
            $meta.DetectKind = 'Registry'
            $meta.DetectKey = "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$($i.ProductCode)"
        } else {
            # No product code in the manifest: look for the app's Programs and Features name instead.
            $arp = if ($i.ArpName) { [string]$i.ArpName } else { [string]$i.Name }
            if ($arp.Trim().Length -lt 3) { throw "No name to detect $($i.WingetId) after install; download it again so the tool can read its details" }
            $name = $arp.Replace("'", "''")
            $ver = ConvertTo-DetectVersion $Pkg.Version 4
            $meta.DetectKind = 'Script'
            $meta.DetectScript = @"
`$keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
foreach (`$e in Get-ItemProperty `$keys -ErrorAction SilentlyContinue | Where-Object { `$_.DisplayName -like '$name*' }) {
    try { if ([version]((`$e.DisplayVersion -split '[^\d\.]')[0]) -ge [version]'$ver') { 'Installed'; break } } catch { }
}
"@
        }
    }
    $meta
}

function Get-ShareRoot([string]$Unc) {
    $parts = $Unc.TrimStart('\').Split('\')
    if ($parts.Count -lt 2) { throw "Source share must be a UNC path like \\server\share\Apps (got '$Unc')" }
    "\\$($parts[0])\$($parts[1])"
}

# ---------------------------------------------------------------- remote session

# Runs on the SCCM server when the session opens.
$script:SccmInit = {
    param($SiteCode, $Provider, $ShareRoot, $Cred)
    $ErrorActionPreference = 'Stop'
    if (-not $env:SMS_ADMIN_UI_PATH) { throw "The Configuration Manager console is not installed on $env:COMPUTERNAME. Use a server that has it." }
    Import-Module (Join-Path (Split-Path $env:SMS_ADMIN_UI_PATH) 'ConfigurationManager.psd1') -Verbose:$false
    if (-not (Get-PSDrive -Name $SiteCode -PSProvider CMSite -ErrorAction SilentlyContinue)) {
        New-PSDrive -Name $SiteCode -PSProvider CMSite -Root $Provider | Out-Null
    }
    Set-Location "$($SiteCode):"
    # Connect to the source share with the same credential, so SCCM can read the content from this
    # remote session (without it, Windows blocks the second network hop).
    if ($Cred -and $ShareRoot) {
        New-PSDrive -Name SPTSRC -PSProvider FileSystem -Root $ShareRoot -Credential $Cred -ErrorAction SilentlyContinue | Out-Null
    }
    "Connected to site $SiteCode on $env:COMPUTERNAME as $env:USERDOMAIN\$env:USERNAME"
}

function Open-SccmSession($Cfg) {
    $cred = if (-not $Cfg.UseCurrentAccount) { Get-SccmCredential }
    if (-not $Cfg.UseCurrentAccount -and -not $cred) {
        if ($script:SccmCredentialProblem) { throw "No saved credential: $($script:SccmCredentialProblem)" }
        throw 'No saved credential. Click "Set credential..." first.'
    }
    # Connect this PC to the source share with the same account, so the installers can be copied there.
    if ($cred -and $Cfg.Share) {
        try {
            New-PSDrive -Name SPTLOCAL -PSProvider FileSystem -Root (Get-ShareRoot $Cfg.Share) -Credential $cred -ErrorAction Stop | Out-Null
            Write-Log "Connected to $(Get-ShareRoot $Cfg.Share) as $($cred.UserName)"
        } catch {
            # Already connected with another account (error 1219) or no access with this one: try the current connection.
            Write-Log "Could not connect to the share as $($cred.UserName) ($($_.Exception.Message)); trying with the existing connection" 'WARN'
        }
    }
    if ($Cfg.Share -and -not (Test-Path -LiteralPath $Cfg.Share)) {
        try { New-Item -ItemType Directory -Force -Path $Cfg.Share -ErrorAction Stop | Out-Null }
        catch { throw "The source share '$($Cfg.Share)' cannot be reached from this PC: $($_.Exception.Message)" }
    }
    $who = if ($cred) { $cred.UserName } else { "$env:USERDOMAIN\$env:USERNAME (current account)" }
    $mode = Get-SccmConnectionMode $Cfg

    if ($mode -eq 'Local') {
        # The console is installed on this PC: talk to the SMS Provider directly. Only SCCM rights
        # are needed, no PowerShell remoting on the server.
        Write-Log "Connecting to site $($Cfg.SiteCode) on $($Cfg.Server) as $who, using the SCCM console on this PC"
        Import-Module (Join-Path (Split-Path $env:SMS_ADMIN_UI_PATH) 'ConfigurationManager.psd1') -Verbose:$false -Global
        try {
            if (Get-PSDrive -Name $Cfg.SiteCode -PSProvider CMSite -ErrorAction SilentlyContinue) {
                if ($cred) { Remove-PSDrive -Name $Cfg.SiteCode -Force }
            }
            if (-not (Get-PSDrive -Name $Cfg.SiteCode -PSProvider CMSite -ErrorAction SilentlyContinue)) {
                $d = @{ Name = $Cfg.SiteCode; PSProvider = 'CMSite'; Root = $Cfg.Server; Scope = 'Global'; ErrorAction = 'Stop' }
                if ($cred) { $d.Credential = $cred }
                New-PSDrive @d | Out-Null
            }
            Push-Location "$($Cfg.SiteCode):"
            try { Get-CMSite -SiteCode $Cfg.SiteCode -ErrorAction Stop | Out-Null } finally { Pop-Location }
        } catch {
            throw "Connecting to SCCM site $($Cfg.SiteCode) on $($Cfg.Server) failed: $($_.Exception.Message)"
        }
        Write-Log "Connected to site $($Cfg.SiteCode) as $who" 'OK'
        return [pscustomobject]@{ Mode = 'Local'; Site = $Cfg.SiteCode; Session = $null }
    }

    $p = @{ ComputerName = $Cfg.Server; ErrorAction = 'Stop' }
    if ($cred) { $p.Credential = $cred }
    Write-Log "Connecting to $($Cfg.Server) as $who, using PowerShell remoting"
    try { $s = New-PSSession @p }
    catch { throw "PowerShell remoting to $($Cfg.Server) failed: $($_.Exception.Message)" }
    $shareRoot = if ($Cfg.Share) { Get-ShareRoot $Cfg.Share }
    Invoke-Command -Session $s -ScriptBlock $script:SccmInit -ArgumentList $Cfg.SiteCode, $Cfg.Server, $shareRoot, $cred |
        ForEach-Object { Write-Log $_ }
    [pscustomobject]@{ Mode = 'Remote'; Site = $Cfg.SiteCode; Session = $s }
}

# 'Local' when the SCCM console is installed on this PC (unless remoting was chosen), else 'Remote'.
function Get-SccmConnectionMode($Cfg) {
    switch ($Cfg.ConnectionMode) {
        'Remote' { 'Remote' }
        'Local' {
            if (-not $env:SMS_ADMIN_UI_PATH) { throw "The Configuration Manager console is not installed on this computer ($env:COMPUTERNAME). Install it, or choose 'PowerShell remoting' as the connection." }
            'Local'
        }
        default { if ($env:SMS_ADMIN_UI_PATH) { 'Local' } else { 'Remote' } }
    }
}

# Runs a block against SCCM: on the server (remoting) or here on the site drive (local console).
function Invoke-Sccm($Conn, [scriptblock]$Block, [object[]]$ArgumentList = @()) {
    if ($Conn.Mode -eq 'Remote') {
        Invoke-Command -Session $Conn.Session -ScriptBlock $Block -ArgumentList $ArgumentList
    } else {
        Push-Location "$($Conn.Site):"
        try { & $Block @ArgumentList } finally { Pop-Location }
    }
}

function Close-SccmConnection($Conn) {
    if ($Conn -and $Conn.Mode -eq 'Remote' -and $Conn.Session) { Remove-PSSession $Conn.Session }
}

# Reads collections, applications and distribution point groups for the dropdowns.
function Get-SccmLists($Session) {
    Invoke-Sccm $Session {
        [pscustomobject]@{
            Collections = @(Get-CMDeviceCollection | Select-Object -ExpandProperty Name | Sort-Object)
            Apps        = @(Get-CMApplication -Fast | Select-Object -ExpandProperty LocalizedDisplayName | Sort-Object)
            DPGroups    = @(Get-CMDistributionPointGroup | Select-Object -ExpandProperty Name | Sort-Object)
            # Console folders under Software Library > Applications ("Office\2024" style paths).
            AppFolders  = @(try {
                $site = (Get-Location).Drive.Name; $base = "$($site):\Application"
                $walk = { param($p, $rel) foreach ($c in @(Get-ChildItem -LiteralPath $p -ErrorAction Stop | Where-Object { $_.PSObject.Properties['ContainerNodeID'] -or $_.PSIsContainer })) {
                        $n = if ($c.Name) { $c.Name } else { $c.PSChildName }; $r = if ($rel) { "$rel\$n" } else { $n }; $r; & $walk "$p\$n" $r } }
                & $walk $base '' | Sort-Object -Unique
            } catch { })
        }
    }
}

# The software update products of the site (the products list of the software update point):
# Name, Vendor and whether the site syncs it. For the Windows updates page's product picker.
function Get-SccmUpdateProducts($Session) {
    Invoke-Sccm $Session {
        @(Get-CMSoftwareUpdateCategory -TypeName 'Product' -Fast -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{ Name = [string]$_.LocalizedCategoryInstanceName; Subscribed = [bool]$_.IsSubscribed }
        } | Sort-Object Name -Unique)
    }
}

# Creates everything in SCCM for one new version. Runs on the SCCM server; returns log lines.
$script:SccmPublishRemote = {
    param($S)
    $ErrorActionPreference = 'Stop'
    $out = New-Object System.Collections.Generic.List[string]

    # The existing app: chosen by name, or "(auto)" = newest app named "<App name> *".
    # Mode "Copy" uses it as the template; "Supersede" replaces it with the new version.
    $old = $null
    if ($S.Mode -eq 'Copy' -or $S.Supersede) {
        if (-not $S.SourceApp -or $S.SourceApp -eq '(auto)') {
            $old = Get-CMApplication -Name "$($S.BaseName) *" -Fast | Where-Object LocalizedDisplayName -ne $S.AppName |
                Sort-Object DateCreated -Descending | Select-Object -First 1
        } else {
            $old = Get-CMApplication -Name $S.SourceApp -Fast
            if (-not $old) { throw "Existing application '$($S.SourceApp)' was not found in SCCM" }
        }
        if (-not $old -and $S.Mode -eq 'Copy') { throw "No existing application named '$($S.BaseName) *' to copy from. Pick one, or use 'Create new'." }
        if ($old) { $out.Add("Existing application: $($old.LocalizedDisplayName)") }
    }

    $installCmd = $S.InstallCommand
    $uninstallCmd = $null
    $maxRun = $S.MaxRuntime; $estRun = [Math]::Min(30, $S.MaxRuntime)
    $appProps = @{ Publisher = $S.Publisher; Description = $S.Description }
    if ($S.Mode -eq 'Copy') {
        # Copy the existing app's settings; only version, content and detection change.
        $oldFull = Get-CMApplication -Name $old.LocalizedDisplayName
        if ($oldFull.Manufacturer) { $appProps.Publisher = $oldFull.Manufacturer }
        if ($oldFull.LocalizedDescription) { $appProps.Description = $oldFull.LocalizedDescription }
        $ax = [xml]$oldFull.SDMPackageXML
        $owner = $ax.AppMgmtDigest.Application.Owners.User.Id
        $contact = $ax.AppMgmtDigest.Application.Contacts.User.Id
        if ($owner) { $appProps.Owner = @($owner) }
        if ($contact) { $appProps.SupportContact = @($contact) }
        $oldDt = Get-CMDeploymentType -ApplicationName $old.LocalizedDisplayName | Select-Object -First 1
        if ($oldDt) {
            $x = [xml]$oldDt.SDMPackageXML
            $arg = { param($action, $n) ($x.AppMgmtDigest.DeploymentType.Installer.$action.Args.Arg | Where-Object Name -eq $n).'#text' }
            $cmd = & $arg 'InstallAction' 'InstallCommandLine'
            if ($cmd) {
                $installCmd = if ($S.FileRegex -and $cmd -match $S.FileRegex) { $cmd -replace $S.FileRegex, $S.FileName } else { $cmd }
            }
            $u = & $arg 'UninstallAction' 'InstallCommandLine'
            if ($u) { $uninstallCmd = if ($S.FileRegex -and $u -match $S.FileRegex) { $u -replace $S.FileRegex, $S.FileName } else { $u } }
            $m = & $arg 'InstallAction' 'MaxExecuteTime'; if ($m) { $maxRun = [int]$m }
            $e = & $arg 'InstallAction' 'ExecuteTime'; if ($e) { $estRun = [int]$e }
            $out.Add("Copied settings from '$($old.LocalizedDisplayName)': install command '$installCmd', max run $maxRun min")
        }
    }

    # No restarts: add the "don't reboot" switches to the install command (also a copied one),
    # and set the deployment type to "No specific action" after install.
    if ($S.SuppressRestart) {
        if ($S.Kind -eq 'Msi') {
            if (-not $installCmd) { $installCmd = "msiexec /i `"$($S.FileName)`" /qn" }
            if ($installCmd -notmatch 'REBOOT\s*=') { $installCmd += ' REBOOT=ReallySuppress' }
            if ($installCmd -notmatch '/norestart') { $installCmd += ' /norestart' }
        } elseif ($S.Kind -eq 'Exe' -and $S.NoRestartSwitch -and $installCmd -notmatch [regex]::Escape($S.NoRestartSwitch)) {
            if ($installCmd -match 'REBOOT\s*=\s*\w+') { $installCmd = $installCmd -replace 'REBOOT\s*=\s*\w+', $S.NoRestartSwitch }
            else { $installCmd += " $($S.NoRestartSwitch)" }
        }
        $out.Add("Restarts suppressed: '$installCmd', after install: No specific action")
    }
    $reboot = if ($S.SuppressRestart) { 'NoAction' } else { 'BasedOnExitCode' }

    New-CMApplication -Name $S.AppName -SoftwareVersion $S.Version -AutoInstall $true @appProps | Out-Null
    $out.Add("Application created: $($S.AppName) ($(if ($S.Mode -eq 'Copy') { 'copied from existing' } else { 'new' }))")

    $dtName = "$($S.AppName) - $($S.Kind)"
    # A detection method chosen in the tool (Detection column) replaces the automatic one.
    $own = $null
    if ($S.Detect) {
        $mkDetect = [scriptblock]::Create([string]$S.Detect.Builder)
        $own = & $mkDetect $S.Detect.Rule ([string]$S.Detect.ScriptText)
    }
    if ($S.Kind -eq 'Msi') {
        $p = @{ ApplicationName = $S.AppName; DeploymentTypeName = $dtName; ContentLocation = $S.ContentFile
                InstallationBehaviorType = 'InstallForSystem'; LogonRequirementType = 'WhetherOrNotUserLoggedOn'
                UserInteractionMode = 'Hidden'; MaximumRuntimeMins = $maxRun; EstimatedRuntimeMins = $estRun
                RebootBehavior = $reboot; Force = $true }
        if ($installCmd) { $p.InstallCommand = $installCmd }
        if ($own -and $own.ScriptText) { $p.ScriptLanguage = 'PowerShell'; $p.ScriptText = [string]$own.ScriptText }
        elseif ($own) { $p.AddDetectionClause = @($own.Clauses); if (@($own.Connectors).Count) { $p.DetectionClauseConnector = @($own.Connectors) } }
        Add-CMMsiDeploymentType @p | Out-Null
        $out.Add("MSI deployment type added (detection: $(if ($own) { "$($S.Detect.Text), chosen in the tool" } else { 'MSI product code' }))")
    } else {
        if ($own) {
            $clause = if ($own.ScriptText) { $null } else { @($own.Clauses) }
            $S.DetectScript = [string]$own.ScriptText
            $detectText = "$($S.Detect.Text), chosen in the tool"
        } elseif ($S.Kind -eq 'Office') {
            $clause = New-CMDetectionClauseRegistryKeyValue -Hive LocalMachine -KeyName 'SOFTWARE\Microsoft\Office\ClickToRun\Configuration' `
                -ValueName 'VersionToReport' -PropertyType Version -ExpressionOperator GreaterEquals -ExpectedValue $S.DetectVersion -Value -Is64Bit
            $detectText = "registry VersionToReport >= $($S.DetectVersion)"
        } elseif ($S.DetectKind -eq 'Registry') {
            $rk = @{ Hive = 'LocalMachine'; KeyName = $S.DetectKey; ValueName = 'DisplayVersion'; PropertyType = 'Version'
                     ExpressionOperator = 'GreaterEquals'; ExpectedValue = $S.DetectVersion; Value = $true }
            if ($S.Is64) { $rk.Is64Bit = $true }
            $clause = New-CMDetectionClauseRegistryKeyValue @rk
            $detectText = "registry HKLM\$($S.DetectKey) DisplayVersion >= $($S.DetectVersion)"
        } elseif ($S.DetectKind -eq 'Script') {
            $clause = $null
            $detectText = 'script: Programs and Features entry with this name and version or newer'
        } elseif ($S.DetectExists) {
            $clause = New-CMDetectionClauseFile -Path $S.DetectPath -FileName $S.DetectFile -Existence -Is64Bit
            $detectText = "file exists $($S.DetectPath)\$($S.DetectFile)"
        } else {
            $clause = New-CMDetectionClauseFile -Path $S.DetectPath -FileName $S.DetectFile -PropertyType Version `
                -ExpressionOperator GreaterEquals -ExpectedValue $S.DetectVersion -Value -Is64Bit
            $detectText = "file version $($S.DetectPath)\$($S.DetectFile) >= $($S.DetectVersion)"
        }
        $p = @{ ApplicationName = $S.AppName; DeploymentTypeName = $dtName; ContentLocation = $S.ContentFolder
                InstallCommand = $installCmd; InstallationBehaviorType = 'InstallForSystem'
                LogonRequirementType = 'WhetherOrNotUserLoggedOn'; UserInteractionMode = 'Hidden'
                MaximumRuntimeMins = $maxRun; EstimatedRuntimeMins = $estRun; RebootBehavior = $reboot; Force = $true }
        if ($clause) { $p.AddDetectionClause = $clause; if ($own -and @($own.Connectors).Count) { $p.DetectionClauseConnector = @($own.Connectors) } } else { $p.ScriptLanguage = 'PowerShell'; $p.ScriptText = $S.DetectScript }
        if ($uninstallCmd) { $p.UninstallCommand = $uninstallCmd }
        Add-CMScriptDeploymentType @p | Out-Null
        $out.Add("Script deployment type added: $installCmd (detection: $detectText)")
    }

    if ($old -and $S.Supersede) {
        $newDt = Get-CMDeploymentType -ApplicationName $S.AppName | Select-Object -First 1
        $oldDts = Get-CMDeploymentType -ApplicationName $old.LocalizedDisplayName
        foreach ($o in $oldDts) {
            Add-CMDeploymentTypeSupersedence -SupersedingDeploymentType $newDt -SupersededDeploymentType $o -IsUninstall $false | Out-Null
        }
        $out.Add("Supersedes: $($old.LocalizedDisplayName) (upgrade, no uninstall)")
    }

    # Console folder (Software Library > Applications > <folder>), created when it is not there yet.
    if ($S.Folder) {
        $site = (Get-Location).Drive.Name
        $path = "$($site):\Application"
        foreach ($part in ($S.Folder.Trim('\') -split '\\' | Where-Object { $_ })) {
            $next = "$path\$part"
            if (-not (Test-Path -LiteralPath $next)) { New-Item -Path $path -Name $part -ItemType Directory -ErrorAction Stop | Out-Null; $out.Add("Console folder created: Applications\$($S.Folder)") }
            $path = $next
        }
        Get-CMApplication -Name $S.AppName -Fast | Move-CMObject -FolderPath $path -ErrorAction Stop
        $out.Add("Moved to the console folder: Applications\$($S.Folder)")
    }

    Start-CMContentDistribution -ApplicationName $S.AppName -DistributionPointGroupName $S.DPGroup | Out-Null
    $out.Add("Content sent to distribution point group: $($S.DPGroup)")

    $collections = @($S.Collection)
    if ($S.Collection -eq '(same as existing app)') {
        $collections = @()
        if ($old) { $collections = @(Get-CMApplicationDeployment -Name $old.LocalizedDisplayName | ForEach-Object CollectionName | Select-Object -Unique) }
        if (-not $collections) { $out.Add("The existing app has no deployments to copy") }
    }
    foreach ($col in @($collections | Where-Object { $_ })) {
        # "Hide in Software Center" is only allowed for Required deployments.
        $un = if ($S.UserNotification) { $S.UserNotification } else { 'DisplayAll' }
        if ($un -eq 'HideAll' -and $S.Purpose -ne 'Required') { $un = 'DisplayAll'; $out.Add("'Hide in Software Center' works only for Required deployments: '$col' gets 'Display in Software Center and show all notifications'") }
        $d = @{ Name = $S.AppName; CollectionName = $col; DeployAction = 'Install'; DeployPurpose = $S.Purpose
                AvailableDateTime = $S.Available; TimeBaseOn = 'LocalTime'; UserNotification = $un }
        # Never restart outside a maintenance window because of this deployment.
        if ($S.SuppressRestart) { $d.RebootOutsideServiceWindow = $false }
        if ($S.Purpose -eq 'Required') { $d.DeadlineDateTime = $S.Deadline }
        New-CMApplicationDeployment @d | Out-Null
        $when = if ($S.Purpose -eq 'Required') { "available $($S.Available.ToString('yyyy-MM-dd HH:mm')), deadline $($S.Deadline.ToString('yyyy-MM-dd HH:mm'))" } else { "available $($S.Available.ToString('yyyy-MM-dd HH:mm'))" }
        $out.Add("Deployed to '$col' as $($S.Purpose), $when, user notifications: $un")
    }
    if (-not @($collections | Where-Object { $_ })) { $out.Add('No collection, application created but not deployed') }
    $out
}

# The 3 "User notifications" choices of the SCCM console (deployment wizard, User Experience page).
$script:SccmNotifyOptions = [ordered]@{
    'DisplayAll'                = 'Display in Software Center and show all notifications'
    'DisplaySoftwareCenterOnly' = 'Display in Software Center, and only show notifications for computer restarts'
    'HideAll'                   = 'Hide in Software Center and all notifications (Required only)'
}
# Deploys one existing application to one collection (the separate "Deploy..." step).
$script:SccmDeployRemote = {
    param($S)
    $ErrorActionPreference = 'Stop'
    if (-not (Get-CMApplication -Name $S.App -Fast)) { throw "Deploy: application '$($S.App)' does not exist in SCCM" }
    if (-not (Get-CMDeviceCollection -Name $S.Collection)) { throw "Deploy: collection '$($S.Collection)' does not exist in SCCM" }
    if (Get-CMApplicationDeployment -Name $S.App -CollectionName $S.Collection) { return "already deployed to '$($S.Collection)', skipped" }
    $un = if ($S.UserNotification) { $S.UserNotification } else { 'DisplayAll' }
    if ($un -eq 'HideAll' -and $S.Purpose -ne 'Required') { $un = 'DisplayAll' }   # Hide is only allowed for Required
    $d = @{ Name = $S.App; CollectionName = $S.Collection; DeployAction = 'Install'; DeployPurpose = $S.Purpose
            AvailableDateTime = $S.Available; TimeBaseOn = 'LocalTime'; UserNotification = $un }
    if ($S.Purpose -eq 'Required') { $d.DeadlineDateTime = $S.Deadline }
    if ($S.SuppressRestart) { $d.RebootOutsideServiceWindow = $false }
    New-CMApplicationDeployment @d | Out-Null
    $when = "available $($S.Available.ToString('yyyy-MM-dd HH:mm'))"
    if ($S.Purpose -eq 'Required') { $when += ", deadline $($S.Deadline.ToString('yyyy-MM-dd HH:mm'))" }
    "deployed as $($S.Purpose), $when, user notifications: $un$(if ($S.SuppressRestart) { ', no restart outside maintenance windows' })"
}

# Copies a file or a whole folder, reporting progress through $Sync.
function Copy-WithProgress([string]$Source, [string]$Destination) {
    $files = if (Test-Path $Source -PathType Container) {
        Get-ChildItem $Source -Recurse -File | ForEach-Object { @{ From = $_.FullName; To = Join-Path $Destination $_.FullName.Substring($Source.TrimEnd('\').Length + 1); Size = $_.Length } }
    } else {
        @(@{ From = $Source; To = Join-Path $Destination (Split-Path $Source -Leaf); Size = (Get-Item $Source).Length })
    }
    $script:Sync.Total = ($files | ForEach-Object { $_.Size } | Measure-Object -Sum).Sum
    $script:Sync.Bytes = 0
    $buffer = New-Object byte[] 1048576
    foreach ($f in $files) {
        Assert-NotCancelled
        New-Item -ItemType Directory -Force -Path (Split-Path $f.To) | Out-Null
        $in = [IO.File]::OpenRead($f.From)
        $outS = [IO.File]::Create($f.To)
        try {
            while (($n = $in.Read($buffer, 0, $buffer.Length)) -gt 0) {
                Assert-NotCancelled
                $outS.Write($buffer, 0, $n); $script:Sync.Bytes += $n
            }
        } finally { $in.Close(); $outS.Close() }
    }
}

# Publishes one product: skip if that version is already in SCCM, copy the content, create the app.
function Publish-SccmProduct($Session, $Cfg, [string]$Product, $Map, [datetime]$Available, $Deadline = $null) {
    $pkg = Get-LocalPackage $Cfg.DownloadsFolder $Product
    if (-not $pkg) { throw "No downloaded version found. Run 'Check for updates' or download it in the main window first." }
    $meta = if ($Product -like 'cat:*') { Get-CatalogSccmMeta $pkg } else { $script:SccmProducts[$Product] }
    $base = if ($Map.AppName) { $Map.AppName } else { $meta.AppName }
    $appName = "$base $($pkg.Version)"
    Set-Status "${Product}: checking SCCM for $appName"
    $exists = Invoke-Sccm $Session { param($n) [bool](Get-CMApplication -Name $n -Fast) } @($appName)
    if ($exists) {
        Write-Log "$appName is already in SCCM, skipped" 'SKIP'
        return [pscustomobject]@{ Product = $Product; Current = $pkg.Version; Version = $appName; Result = 'Already in SCCM'; File = '' }
    }

    # Content goes to <share>\<Product>\<version>.
    $contentFolder = Join-Path (Join-Path $Cfg.Share ($Product -replace '[:\\/]', '_')) $pkg.Version
    Set-Status "${Product}: copying $($pkg.Version) to the source share"
    Write-Log "${Product}: copying to $contentFolder"
    if ($Product -eq 'Office') {
        Test-OfficeContent $pkg.Path $pkg.Version          # stop now if the download is incomplete
        Copy-WithProgress (Join-Path $pkg.Path 'Office') (Join-Path $contentFolder 'Office')
        Copy-Item (Join-Path $pkg.Path 'setup.exe') $contentFolder -Force
        # Install configuration: no SourcePath (setup.exe uses the SCCM content folder), Version =
        # this build, no internet fallback. Built from the download configuration (your XML + SourcePath).
        $srcXml = Join-Path $pkg.Path 'Configuration-Download.xml'
        if (-not (Test-Path $srcXml)) { $srcXml = Join-Path $pkg.Path 'Configuration.xml' }
        New-OfficeInstallConfig $srcXml (Join-Path $contentFolder 'Configuration.xml') $pkg.Version -Silent
        Test-OfficeContent $contentFolder $pkg.Version     # make sure the share copy is complete
        Write-Log "Office: content verified on the share, Configuration.xml pinned to build $($pkg.Version)"
    } else {
        Copy-WithProgress $pkg.Path $contentFolder
    }

    $spec = @{
        AppName = $appName; BaseName = $base; Version = $pkg.Version; Kind = $meta.Kind; Publisher = $meta.Publisher
        Description = "Downloaded by Customized Patching Tool on $(Get-Date -Format 'yyyy-MM-dd')"
        FileName = $pkg.FileName; FileRegex = $meta.FileRegex
        ContentFolder = $contentFolder; ContentFile = Join-Path $contentFolder $pkg.FileName
        Mode = $(if ($Map.Mode -eq 'Create new') { 'New' } else { 'Copy' }); SourceApp = $Map.SourceApp
        SuppressRestart = [bool]$Cfg.SuppressRestart; NoRestartSwitch = $meta.NoRestart
        Supersede = [bool]$Map.Supersede; Collection = $Map.Collection; Folder = $(if ($Map.Folder) { $Map.Folder } else { $Cfg.DefaultFolder }); UserNotification = $(if ($Cfg.UserNotification) { $Cfg.UserNotification } else { 'DisplayAll' }); Purpose = $(if ($Map.Purpose) { $Map.Purpose } else { 'Available' })
        # Deadline: the time picked in the window; scheduled runs keep the saved gap after the available time.
        Available = $Available; Deadline = $(if ($Deadline) { [datetime]$Deadline } elseif ($Cfg.DeadlineAsap) { $Available } elseif ($Cfg.DeadlineHours) { $Available.AddHours([double]$Cfg.DeadlineHours) } elseif ($Map.DeadlineDays) { $Available.AddDays([double]$Map.DeadlineDays) } else { $Available.AddDays(7) })
        DPGroup = $Cfg.DPGroup; MaxRuntime = $(if ($meta.MaxRuntime) { $meta.MaxRuntime } else { 30 })
        DetectPath = $meta.DetectPath; DetectFile = $meta.DetectFile; DetectExists = [bool]$meta.DetectExists
    }
    if ($meta.Kind -eq 'Office') {
        $spec.InstallCommand = 'setup.exe /configure Configuration.xml'
        $spec.DetectVersion = $pkg.Version
    } elseif ($meta.Kind -eq 'Exe' -and $meta.DetectKind) {
        # More-applications EXE: install command from the winget manifest, detection by
        # Programs and Features (product code, or a small script that looks up the app's name).
        $spec.InstallCommand = $meta.Install
        $spec.DetectKind = $meta.DetectKind; $spec.DetectKey = $meta.DetectKey; $spec.DetectScript = $meta.DetectScript
        $spec.DetectVersion = ConvertTo-DetectVersion $pkg.Version 4
        $spec.Is64 = $meta.Is64
    } elseif ($meta.Kind -eq 'Exe') {
        $spec.InstallCommand = $meta.Install.Replace('{file}', $pkg.FileName)
        $spec.DetectVersion = ConvertTo-DetectVersion $pkg.Version $(if ($meta.VersionParts) { $meta.VersionParts } else { 4 })
        if ($Product -eq 'OracleJava8') { $spec.DetectPath = $meta.DetectPath.Replace('{update}', ($pkg.Version -split 'u')[1]) }
    }

    # The detection method chosen for this app in the Detection column ({version} = this version).
    $own = Get-DetectionRule $Product
    if ($own -and $own.Type -and $own.Type -ne 'Auto') {
        $r = Resolve-DetectionRule $own $pkg.Version
        $err = @(Get-DetectionErrors $r)
        if ($err.Count) { throw "The detection method chosen for $Product is not complete: $($err -join '; '). Fix it in the Detection column" }
        $spec.Detect = Get-DetectionSpec $r
        Write-Log "${Product}: detection method chosen in the tool: $($spec.Detect.Text)"
    }

    # Pilot first: the deployment goes to the pilot collection; the target collection follows later
    # (Pilot rollouts), when the pilot devices installed it without too many failures.
    $target = [string]$spec.Collection
    $pilot = $Cfg.PilotEnabled -and $Cfg.PilotCollection -and $target -and $target -ne $Cfg.PilotCollection
    if ($pilot) {
        $spec.Collection = [string]$Cfg.PilotCollection
        Write-Log "${Product}: pilot first: deploying to '$($Cfg.PilotCollection)'; '$target' follows after $(if ("$($Cfg.PilotDays)" -ne '') { $Cfg.PilotDays } else { 3 }) day(s) if the pilot is healthy"
    }

    Set-Status "${Product}: creating $appName in SCCM"
    $script:Sync.Total = 0; $script:Sync.Bytes = 0
    Invoke-Sccm $Session $script:SccmPublishRemote @(,$spec) | ForEach-Object { Write-Log "${Product}: $_" }
    Write-Log "$appName published" 'OK'
    $note = ''
    if ($pilot) {
        $ro = Add-Rollout $Cfg $appName $base $target $spec.Purpose
        $note = "pilot '$($Cfg.PilotCollection)', then '$target' after $(([datetime]$ro.PromoteAfter).ToString('yyyy-MM-dd HH:mm'))"
        Write-Log "${Product}: pilot rollout recorded: $note" 'OK'
    }
    if ($Cfg.RetireOld) {
        Set-Status "${Product}: retiring older versions"
        try {
            $ret = @(Invoke-RetireOld $Session $Cfg $base)
            $done = @($ret | Where-Object Status -eq 'Retired' | ForEach-Object App)
            if ($done) { $note = (@($note, "retired: $($done -join ', ')") | Where-Object { $_ }) -join '; ' }
        } catch { Write-Log "${Product}: clean-up of older versions failed: $($_.Exception.Message)" 'WARN' }
    }
    [pscustomobject]@{ Product = $Product; Current = $pkg.Version; Version = $appName; Result = 'Published'; File = $contentFolder; Note = $note; Previous = '' }
}

# Whole run, in the background runspace of the window.
#   Action 'Test'    : connect and load collections / apps / DP groups into $Sync.Lists
#   Action 'Publish' : publish the selected products
#   Action 'Deploy'  : deploy existing applications ($Products = app names) as described by $Deploy
function Start-SccmRun {
    param([hashtable]$Sync, $Cfg, [string]$Action, [string[]]$Products, $Maps, [datetime]$Available, $Deploy, $Deadline = $null)
    $script:Sync = $Sync
    if ($Cfg.ProfileName) { Set-SccmCredentialProfile $Cfg.ProfileName }   # this profile's saved account
    foreach ($p in 'DownloadsFolder', 'LogFolder', 'Share') { if ($Cfg.$p) { $Cfg.$p = ConvertTo-PlainPath $Cfg.$p } }
    $logDir = if ($Cfg.LogFolder) { $Cfg.LogFolder } else { Join-Path $Cfg.DownloadsFolder 'Logs' }
    New-Item -ItemType Directory -Force -Path $logDir | Out-Null
    $script:LogFile = Join-Path $logDir ("SccmLog_{0:yyyy-MM-dd_HHmmss}.log" -f (Get-Date))
    $Sync.LogFile = $script:LogFile
    $Sync.Steps = if ($Action -in 'Publish', 'Deploy') { $Products.Count } else { 1 }
    $Sync.Result = $null
    $session = $null
    $summary = @()
    try {
        Set-Status "Connecting to $($Cfg.Server)"
        $session = Open-SccmSession $Cfg
        if ($Action -eq 'Test') {
            Set-Status 'Loading collections, applications and distribution point groups'
            $Sync.Lists = Get-SccmLists $session
            try { $Sync.UpdateProducts = @(Get-SccmUpdateProducts $session); Write-Log "Loaded $($Sync.UpdateProducts.Count) software update products" 'OK' }
            catch { Write-Log "Software update products not read: $($_.Exception.Message)" 'WARN' }
            Write-Log ("Loaded {0} collections, {1} applications, {2} distribution point groups" -f `
                $Sync.Lists.Collections.Count, $Sync.Lists.Apps.Count, $Sync.Lists.DPGroups.Count) 'OK'
            $Sync.Step = 1
        } elseif ($Action -eq 'Deploy') {
            Write-Log "Deploying to '$($Deploy.Collection)': $($Products -join ', ')"
            foreach ($app in $Products) {
                $Sync.Product = $app
                try {
                    Assert-NotCancelled
                    Set-Status "Deploying $app to $($Deploy.Collection)"
                    $spec = @{ App = $app; Collection = $Deploy.Collection; Purpose = $Deploy.Purpose; Available = $Deploy.Available
                               Deadline = $Deploy.Deadline; SuppressRestart = [bool]$Deploy.SuppressRestart; UserNotification = $Deploy.UserNotification }
                    $res = @(Invoke-Sccm $session $script:SccmDeployRemote @(,$spec))
                    $res | ForEach-Object { Write-Log "${app}: $_" }
                    $state = if ($res -match 'already deployed') { 'Already deployed' } else { 'Deployed' }
                    Write-Log "$app -> $($Deploy.Collection): $state" $(if ($state -eq 'Deployed') { 'OK' } else { 'SKIP' })
                    $summary += [pscustomobject]@{ Product = $app; Current = ''; Version = $app; Result = $state; File = $Deploy.Collection; Note = "$($Deploy.Purpose) to '$($Deploy.Collection)'" }
                } catch {
                    $summary += New-FailResult $app $_
                }
                $Sync.Step++
            }
        } elseif ($script:SccmExtraActions -contains $Action) {
            $Sync.Steps = 1
            try { $summary = @(Invoke-SccmExtra $session $Cfg $Action $Deploy) }
            catch { $summary = @(New-FailResult $Action $_) }
            $Sync.Step = 1
        } else {
            Write-Log "Publishing: $($Products -join ', ')"
            foreach ($p in $Products) {
                $Sync.Product = $p
                try {
                    Assert-NotCancelled
                    $summary += Publish-SccmProduct $session $Cfg $p $Maps.$p $Available $Deadline
                } catch {
                    $summary += New-FailResult $p $_
                }
                $Sync.Step++
            }
        }
        $Sync.Status = if ($summary.Result -contains 'FAILED') { 'Finished with errors' } elseif ($Sync.Cancel) { 'Cancelled' } else { 'Finished' }
        # HTML/CSV report of what changed in SCCM (not for reading lists or status).
        $area = @{ Publish = 'SCCM publish'; Deploy = 'SCCM deploy'; DetectFix = 'Detection method change'; Members = 'Collection'; WinUpd = 'Windows updates to SCCM'; Rollouts = 'Pilot rollout'; VerCollection = 'Version scan collection'; VulnDeploy = 'Vulnerability remediation'; VulnPromote = 'Vulnerability remediation' }[$Action]
        if ($area -and $summary -and -not $Cfg.NoReport -and -not ($Action -eq 'Members' -and $Deploy.DryRun)) {
            try {
                $rows = foreach ($r in $summary) {
                    $det = if ($r.Result -eq 'FAILED') { "$($r.Reason) $(if ($r.Fix) { 'What to do: ' + $r.Fix })".Trim() } elseif ($r.Note) { $r.Note } else { [string]$r.File }
                    New-ReportRow $area (Get-CatalogDisplayName $r.Product) '' ([string]$r.Version) ([string]$r.Result) $det
                }
                $Sync.ReportRows = @($rows)
                $Sync.ReportPath = Write-RunReport -Title "SCCM: $area" -Rows $rows -Folder $logDir -Kind ($Action)
                Write-Log "Report: $($Sync.ReportPath)"
            } catch { Write-Log "The run report could not be written: $($_.Exception.Message)" 'WARN' }
        }
    } catch {
        $fail = New-FailResult 'SCCM connection' $_
        $Sync.Status = "Failed: $($fail.Reason)"
        $Sync.Failure = $fail
    } finally {
        Close-SccmConnection $session
        Write-Log "Log file: $($script:LogFile)"
        $Sync.Summary = $summary
        $Sync.Done = $true
    }
}

# Collection members, Windows updates to SCCM, pilot rollouts, deployment status, clean-up: see SccmExtras.ps1.
. (Join-Path $PSScriptRoot 'SccmExtras.ps1')
