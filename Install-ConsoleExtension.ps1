<#
.SYNOPSIS
    Adds a "Customized Patching Tool" menu to the Configuration Manager (SCCM) console, or removes it.
.DESCRIPTION
    Run it as administrator on the PC or server where the SCCM console is opened (the tool must be installed
    there too), then close and reopen the console. The menu is on the right-click menu and on the ribbon (Home tab) of:
      Device collections, applications, devices, software updates and software update groups,
      and the Device Collections, Applications and Software Updates nodes themselves.
    The tool opens in the modern window on the right page, with the application or collection already filled in.
    If the tool is already open, that window is used.

    These are standard console "action" files (XML) in the console's XmlStorage\Extensions\Actions folder.
    Nothing is installed on the SCCM site.

    When the hierarchy setting "Only allow console extensions that are approved for the hierarchy" is on (the default
    of sites installed from version 2103 or later), the console hides menus added this way without any message.
    Then use -ExportCab and import the .cab in the console, or turn the setting off.
.PARAMETER Uninstall
    Removes the menu.
.PARAMETER Check
    Changes nothing: says whether the console is here and the menu is in place. With -PassThru: returns an object.
.PARAMETER ExportCab
    Makes CustomizedPatchingTool-ConsoleExtension.cab in this folder, to import in the console:
    Administration > Updates and Servicing > Console Extensions > Import Console Extension.
.PARAMETER ConsolePath
    The console folder (AdminConsole). Found automatically when the console is installed.
.PARAMETER ToolPath
    The tool folder the menu starts. Default: the folder of this script.
.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\Install-ConsoleExtension.ps1
.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\Install-ConsoleExtension.ps1 -ExportCab C:\Temp
.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\Install-ConsoleExtension.ps1 -Uninstall
#>
param([switch]$Uninstall, [switch]$Check, [switch]$PassThru, [string]$ExportCab = '', [string]$ConsolePath = '', [string]$ToolPath = $PSScriptRoot, [switch]$Quiet)
$ErrorActionPreference = 'Stop'
$th = Join-Path $ToolPath 'ToolHost.ps1'
if (Test-Path -LiteralPath $th) { . $th }

# Console node GUIDs = folder names under XmlStorage\Extensions\Actions. Some differ between console versions,
# so every known one is written; a folder for a GUID the console does not have is ignored by it.
$script:ConsoleNodes = [ordered]@{
    Collections  = @('a92615d6-9df3-49ba-a8c9-6ecb0e8b956b', 'e92615d6-9df3-49ba-a8c9-6ecb0e8b956b')   # a device collection (e9...: consoles from 2010 on some sites)
    Applications = @('968164ab-af86-459c-b89e-d3a49c05d367')                                           # an application
    Devices      = @('ed9dee86-eadd-4ac8-82a1-7234a4646e62', '3fd01cd1-9e01-461e-92cd-94866b8d1f39')   # a device: Devices node, inside a collection
    Updates      = @('84703961-b1a7-4185-bc9c-d1a428050a46', '23e7a3fe-b0f0-4b24-813a-dc425239f9a2', '2853886b-cce5-4ed4-af43-df69efb2e7d8',   # all software updates, update groups
                     'f5445252-da1d-450f-a772-7c3d3cb929fb', '392b72f3-1c83-42e1-90ed-611798bc0dd0')   # Software Updates node
    Nodes        = @('6d357b6b-96b3-45f4-ba09-b74e8ce5a509', 'd2e2cba7-98f5-4d3b-bc2f-b670f0621207')   # Device Collections and Applications nodes
}
# The same items under a GUID this list does not know: found by pattern in the console's own ConsoleRoot files.
$script:NodePatterns = @{ Collections = '[0-9a-f]{2}2615d6-9df3-49ba-a8c9-6ecb0e8b956b'; Applications = '968164ab-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' }
$script:OldNodes = @('968164ab-76f9-41f6-9b1f-9b5ae3d9ab7d')   # a wrong application GUID used before 2026-12-21: cleaned up
$script:FileName = 'CustomizedPatchingTool.xml'
$script:ExtensionId = '5b0f7c52-6a0e-4a53-9c1d-7e2f4b8d1a36'

function Find-ConsoleFolder([string]$Given) {
    $c = @()
    if ($Given) { $c += $Given }
    if ($env:SMS_ADMIN_UI_PATH) { $c += (Split-Path (Split-Path $env:SMS_ADMIN_UI_PATH)) }   # ...\AdminConsole\bin\i386 -> AdminConsole
    foreach ($k in 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\ConfigMgr10\Setup', 'HKLM:\SOFTWARE\Microsoft\ConfigMgr10\Setup') {
        try { $v = (Get-ItemProperty -Path $k -ErrorAction Stop).'UI Installation Directory'; if ($v) { $c += $v } } catch { }
    }
    foreach ($pf in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
        if (-not $pf) { continue }
        foreach ($n in 'Microsoft Endpoint Manager\AdminConsole', 'Microsoft Configuration Manager Console\AdminConsole', 'Microsoft Configuration Manager\AdminConsole') { $c += (Join-Path $pf $n) }
    }
    foreach ($p in $c) { if ($p -and (Test-Path -LiteralPath $p -PathType Container)) { return (Resolve-Path -LiteralPath $p).ProviderPath } }
    $null
}

function ConvertTo-XmlText([string]$s) { [Security.SecurityElement]::Escape($s) }

# One menu entry: starts the modern window with the given arguments (##SUB:x## = a property of the selected item).
function New-ActionXml([string]$Name, [string]$Description, [string]$ToolArgs) {
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $script = Join-Path $script:ToolFolder 'ModernUI.ps1'
    # -ExecutionPolicy Bypass only for an unsigned tool (or launch mode Bypass), see ToolHost.ps1.
    $bypass = if (Get-Command Test-CptUseBypass -ErrorAction SilentlyContinue) { Test-CptUseBypass } else { $true }
    $params = ("-NoProfile " + $(if ($bypass) { '-ExecutionPolicy Bypass ' } else { '' }) + "-STA -WindowStyle Hidden -File `"$script`" $ToolArgs").Trim()
@"
    <ActionDescription Class="Executable" DisplayName="$(ConvertTo-XmlText $Name)" MnemonicDisplayName="$(ConvertTo-XmlText $Name)" Description="$(ConvertTo-XmlText $Description)">
      <ShowOn>
        <string>ContextMenu</string>
        <string>DefaultHomeTab</string>
      </ShowOn>
      <Executable>
        <FilePath>$(ConvertTo-XmlText $ps)</FilePath>
        <Parameters>$(ConvertTo-XmlText $params)</Parameters>
      </Executable>
    </ActionDescription>
"@
}
function New-MenuXml([string[]]$Actions) {
@"
<ActionDescription Class="Group" DisplayName="Customized Patching Tool" MnemonicDisplayName="Customized Patching Tool" Description="Customized Patching Tool - Developed by Mostafa Adel Amin">
  <ShowOn>
    <string>ContextMenu</string>
    <string>DefaultHomeTab</string>
  </ShowOn>
  <ActionGroups>
$($Actions -join "`r`n")
  </ActionGroups>
</ActionDescription>
"@
}
function Get-ConsoleMenus {
    $site = '-SiteServer "##SUB:__Server##" -SiteNamespace "##SUB:__Namespace##"'
    $col = '-Collection "##SUB:Name##"'; $app = '-App "##SUB:LocalizedDisplayName##"'
    # Entries every menu ends with, so any page of the tool is one click away.
    $all = @{
        Publish = New-ActionXml 'Publish applications to SCCM' 'Create packages and deploy them.' "-Page Publish $site"
        WinUpd  = New-ActionXml 'Windows updates' 'Check, download and publish Windows security updates.' "-Page WinUpd $site"
        Apps    = New-ActionXml 'Third-party applications' 'Check and download the latest versions.' "-Page Apps $site"
        Health  = New-ActionXml 'SCCM agent health' 'Health of the SCCM agents and port checks.' "-Page Health $site"
        Cve     = New-ActionXml 'CVE lookup' 'Find the fix for a CVE number.' "-Page Cve $site"
        Open    = New-ActionXml 'Open Customized Patching Tool' 'Open the tool on the Dashboard.' "-Page Dashboard $site"
    }
    [ordered]@{
        Collections = New-MenuXml @(
            (New-ActionXml 'Add or remove devices' 'Paste server names to add them to this collection or remove them.' "-Page Members $col $site")
            (New-ActionXml 'Deployment status' 'Deployments to this collection: installed, in progress and failed devices.' "-Page Status $col $site")
            $all.Publish; $all.WinUpd; $all.Apps; $all.Health; $all.Open)
        Applications = New-MenuXml @(
            (New-ActionXml 'Version scan: who needs this update' 'Find the devices with an older version of this application and make a collection of them.' "-Page Scan $app $site")
            (New-ActionXml 'Deployment status' 'Installed, in progress and failed devices for this application.' "-Page Status $app $site")
            $all.Publish; $all.Apps; $all.Open)
        Devices = New-MenuXml @($all.Health; $all.WinUpd; $all.Publish; $all.Open)
        Updates = New-MenuXml @($all.WinUpd; $all.Cve; $all.Open)
        Nodes   = New-MenuXml @($all.Publish; $all.WinUpd; $all.Apps; $all.Health; $all.Open)
    }
}

# Every folder the menu goes to: GUID -> kind of menu.
function Get-MenuTargets([string]$Console) {
    $t = [ordered]@{}
    foreach ($k in $script:ConsoleNodes.Keys) { foreach ($g in $script:ConsoleNodes[$k]) { $t[$g] = $k } }
    $roots = if ($Console) { Join-Path $Console 'XmlStorage\ConsoleRoot' } else { '' }
    if ($roots -and (Test-Path -LiteralPath $roots)) {
        foreach ($f in Get-ChildItem -LiteralPath $roots -Filter *.xml -ErrorAction SilentlyContinue) {
            $text = [IO.File]::ReadAllText($f.FullName)
            foreach ($k in $script:NodePatterns.Keys) {
                foreach ($m in [regex]::Matches($text, $script:NodePatterns[$k], 'IgnoreCase')) { $g = $m.Value.ToLower(); if (-not $t.Contains($g)) { $t[$g] = $k } }
            }
        }
    }
    $t
}
# None, Old (another tool folder, or menus of an older version) or Installed.
function Get-MenuState([string]$Console) {
    $actions = Join-Path $Console 'XmlStorage\Extensions\Actions'
    $menus = Get-ConsoleMenus; $targets = Get-MenuTargets $Console
    $have = 0; $same = 0
    foreach ($g in $targets.Keys) {
        $f = Join-Path (Join-Path $actions $g) $script:FileName
        if (Test-Path -LiteralPath $f) { $have++; if ([IO.File]::ReadAllText($f) -eq $menus[$targets[$g]]) { $same++ } }
    }
    if (-not $have) { 'None' } elseif ($same -eq $targets.Count) { 'Installed' } else { 'Old' }
}

# The package for Administration > Updates and Servicing > Console Extensions (works with the approval setting on).
function Export-ExtensionCab([string]$Folder, [string]$Console) {
    New-Item -ItemType Directory -Force -Path $Folder | Out-Null
    $Folder = (Resolve-Path -LiteralPath $Folder).ProviderPath
    $work = Join-Path $Folder ('cab-' + [guid]::NewGuid().ToString('n'))
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        $utf8 = New-Object Text.UTF8Encoding($false)
        $menus = Get-ConsoleMenus; $targets = Get-MenuTargets $Console
        $names = @(); $dep = @(); $i = 0
        foreach ($g in $targets.Keys) {
            $i++; $n = 'CustomizedPatchingTool{0:00}.xml' -f $i; $f = Join-Path $work $n
            [IO.File]::WriteAllText($f, $menus[$targets[$g]], $utf8)
            $names += $n
            $dep += "    <ActionExtensionDeployment ParentNode=`"$g`"><FileList><File Name=`"$n`"><Hash Algorithm=`"sha256`">$((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash)</Hash></File></FileList></ActionExtensionDeployment>"
        }
        $xml = "<CustomExtensionManifest ExtensionID=`"$($script:ExtensionId)`" Name=`"Customized Patching Tool`" Description=`"Right-click menu that opens the Customized Patching Tool`" Version=`"1.2`" Author=`"Mostafa Adel Amin`">`r`n  <Deployments>`r`n$($dep -join "`r`n")`r`n  </Deployments>`r`n</CustomExtensionManifest>"
        [void][xml]$xml
        [IO.File]::WriteAllText((Join-Path $work 'manifest.xml'), $xml, $utf8)
        $cab = 'CustomizedPatchingTool-ConsoleExtension.cab'
        $ddf = @('.Set Cabinet=on', '.Set Compress=on', '.Set MaxDiskSize=0', ".Set DiskDirectoryTemplate=`"$Folder`"", ".Set CabinetNameTemplate=$cab", '.Set RptFileName=nul', '.Set InfFileName=nul') +
            @(@('manifest.xml') + $names | ForEach-Object { "`"$(Join-Path $work $_)`" `"$_`"" })
        $d = Join-Path $work 'files.ddf'
        Set-Content -LiteralPath $d -Value $ddf -Encoding Default
        $o = & (Join-Path $env:SystemRoot 'System32\makecab.exe') /F $d 2>&1
        if ($LASTEXITCODE -ne 0) { throw "makecab failed ($LASTEXITCODE): $($o | Select-Object -Last 2)" }
        Join-Path $Folder $cab
    } finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}

function Say([string]$t, [string]$Color = 'Gray') { if (-not $Quiet) { Write-Host $t -ForegroundColor $Color } }

# ---------------------------------------------------------------- main
if ($MyInvocation.InvocationName -eq '.') { return }   # dot-sourced by the tests: functions only
$script:ToolFolder = (Resolve-Path -LiteralPath $ToolPath).ProviderPath
$console = Find-ConsoleFolder $ConsolePath
if ($Check) {
    $state = if ($console) { Get-MenuState $console } else { 'NoConsole' }
    if ($PassThru) { [pscustomobject]@{ State = $state; Console = $console }; exit 0 }
    Say "SCCM console: $(if ($console) { $console } else { 'not on this computer' })"
    Say "Menu: $state"
    exit 0
}
if ($ExportCab) {
    $cab = Export-ExtensionCab $ExportCab $console
    Say "Made $cab" Green
    Say 'In the SCCM console: Administration > Updates and Servicing > Console Extensions > Import Console Extension.'
    Say 'The .cab is not signed: tick "Hierarchy approved console extensions can be unsigned" in Sites > Hierarchy Settings first, and "Allow extension to be unsigned" in the wizard.'
    Say "Then: Approve Installation, Install, and reopen the console. The tool must be installed in $script:ToolFolder on each PC with the console."
    exit 0
}
if (-not $console) {
    Say "The SCCM console is not installed on this computer ($env:COMPUTERNAME), so there is nothing to add the menu to." Red
    Say 'Install the tool (Setup.exe) on the PC or server where you open the SCCM console, and add the menu there.' Yellow
    exit 2
}
$actions = Join-Path $console 'XmlStorage\Extensions\Actions'
Say "SCCM console: $console"
$targets = Get-MenuTargets $console
$done = @{}
try {
    foreach ($g in $script:OldNodes) {
        $file = Join-Path (Join-Path $actions $g) $script:FileName
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force; if ($Uninstall) { $done['Applications'] = 1 } }
    }
    $menus = Get-ConsoleMenus
    foreach ($g in $targets.Keys) {
        $dir = Join-Path $actions $g
        $file = Join-Path $dir $script:FileName
        if ($Uninstall) {
            if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force; $done[$targets[$g]] = 1 }
            continue
        }
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $xml = $menus[$targets[$g]]
        [void][xml]$xml   # must be valid XML
        [IO.File]::WriteAllText($file, $xml, (New-Object Text.UTF8Encoding($false)))
        $done[$targets[$g]] = 1
    }
} catch [UnauthorizedAccessException] {
    Say "No permission to write in $actions. Run this as an administrator (right-click PowerShell > Run as administrator)." Red
    exit 3
}
foreach ($d in $done.Keys) { Say "$(if ($Uninstall) { 'Removed from' } else { 'Added to' }) $d" Green }
if (-not $done.Count) { Say 'Nothing to do.' }
elseif ($Uninstall) { Say 'Restart the SCCM console to remove the menu.' }
else {
    Say "The menu starts the tool from: $script:ToolFolder"
    Say 'Close and reopen the SCCM console, then right-click a device collection > Customized Patching Tool.'
    Say 'No menu after that? The site only allows approved console extensions and hides this one without a message. Either:' Yellow
    Say '  - Administration > Site Configuration > Sites > Hierarchy Settings > General: untick "Only allow console extensions that are approved for the hierarchy", or' Yellow
    Say '  - keep it ticked and import the menu as an approved extension: run this script with -ExportCab <folder>.' Yellow
}
exit 0
