<#
.SYNOPSIS
    Adds a "Customized Patching Tool" menu to the Configuration Manager (SCCM) console, or removes it.
.DESCRIPTION
    Right-click an application (Software Library > Applications) or a device collection
    (Assets and Compliance > Device Collections) and pick Customized Patching Tool:
      Application:        Version scan for this application, Deployment status, Open the tool
      Device collection:  Add or remove devices, Deployment status, Open the tool
    The same menu is on the ribbon (Home tab). The tool opens in the modern window on the right page,
    with the application or collection already filled in. If the tool is already open, that window is used.

    These are standard console "action" files (XML) in the console's XmlStorage\Extensions\Actions folder.
    Nothing is installed on the SCCM site server. Run this on each PC or server that has the SCCM console,
    as an administrator (the console folder is under Program Files), then restart the console.
.PARAMETER Uninstall
    Removes the menu.
.PARAMETER ConsolePath
    The console folder (AdminConsole). Found automatically when the console is installed.
.PARAMETER ToolPath
    The tool folder the menu starts. Default: the folder of this script.
.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\Install-ConsoleExtension.ps1
.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\Install-ConsoleExtension.ps1 -Uninstall
#>
param([switch]$Uninstall, [string]$ConsolePath = '', [string]$ToolPath = $PSScriptRoot, [switch]$Quiet)
$ErrorActionPreference = 'Stop'
$th = Join-Path $ToolPath 'ToolHost.ps1'
if (Test-Path -LiteralPath $th) { . $th }

# Console node GUIDs (the right-click menu of the selected item).
$script:ConsoleNodes = [ordered]@{
    Applications = '968164ab-76f9-41f6-9b1f-9b5ae3d9ab7d'   # Software Library > Applications (SMS_ApplicationLatest)
    Collections  = 'a92615d6-9df3-49ba-a8c9-6ecb0e8b956b'   # Assets and Compliance > Device Collections (SMS_Collection)
}
$script:FileName = 'CustomizedPatchingTool.xml'

function Find-ConsoleFolder([string]$Given) {
    $c = @()
    if ($Given) { $c += $Given }
    if ($env:SMS_ADMIN_UI_PATH) { $c += (Split-Path (Split-Path $env:SMS_ADMIN_UI_PATH)) }   # ...\AdminConsole\bin\i386 -> AdminConsole
    foreach ($k in 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\ConfigMgr10\Setup', 'HKLM:\SOFTWARE\Microsoft\ConfigMgr10\Setup') {
        try { $v = (Get-ItemProperty -Path $k -ErrorAction Stop).'UI Installation Directory'; if ($v) { $c += $v } } catch { }
    }
    foreach ($pf in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
        if (-not $pf) { continue }
        foreach ($n in 'Microsoft Endpoint Manager\AdminConsole', 'Microsoft Configuration Manager\AdminConsole') { $c += (Join-Path $pf $n) }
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
    [ordered]@{
        Applications = New-MenuXml @(
            (New-ActionXml 'Version scan: who needs this update' 'Find the devices with an older version of this application and make a collection of them.' "-Page Scan -App `"##SUB:LocalizedDisplayName##`" $site")
            (New-ActionXml 'Deployment status' 'Installed, in progress and failed devices for this application.' "-Page Status -App `"##SUB:LocalizedDisplayName##`" $site")
            (New-ActionXml 'Open Customized Patching Tool' 'Open the tool on the Publish to SCCM page.' "-Page Publish $site"))
        Collections = New-MenuXml @(
            (New-ActionXml 'Add or remove devices' 'Paste server names to add them to this collection or remove them.' "-Page Members -Collection `"##SUB:Name##`" $site")
            (New-ActionXml 'Deployment status' 'Deployments to this collection: installed, in progress and failed devices.' "-Page Status -Collection `"##SUB:Name##`" $site")
            (New-ActionXml 'Open Customized Patching Tool' 'Open the tool on the Dashboard.' "-Page Dashboard $site"))
    }
}

function Say([string]$t, [string]$Color = 'Gray') { if (-not $Quiet) { Write-Host $t -ForegroundColor $Color } }

# ---------------------------------------------------------------- main
if ($MyInvocation.InvocationName -eq '.') { return }   # dot-sourced by the tests: functions only
$script:ToolFolder = (Resolve-Path -LiteralPath $ToolPath).ProviderPath
$console = Find-ConsoleFolder $ConsolePath
if (-not $console) {
    Say 'The Configuration Manager console was not found on this computer. Install the console, or give its folder with -ConsolePath.' Red
    exit 2
}
$actions = Join-Path $console 'XmlStorage\Extensions\Actions'
Say "SCCM console: $console"
$done = @()
try {
    foreach ($k in $script:ConsoleNodes.Keys) {
        $dir = Join-Path $actions $script:ConsoleNodes[$k]
        $file = Join-Path $dir $script:FileName
        if ($Uninstall) {
            if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force; $done += "Removed from $k" }
            continue
        }
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $xml = (Get-ConsoleMenus)[$k]
        [void][xml]$xml   # must be valid XML
        [IO.File]::WriteAllText($file, $xml, (New-Object Text.UTF8Encoding($false)))
        $done += "Added to $k"
    }
} catch [UnauthorizedAccessException] {
    Say "No permission to write in $actions. Run this as an administrator (right-click PowerShell > Run as administrator)." Red
    exit 3
}
foreach ($d in $done) { Say $d Green }
if (-not $done) { Say 'Nothing to do.' }
elseif ($Uninstall) { Say 'Restart the SCCM console to remove the menu.' }
else {
    Say "The menu starts the tool from: $script:ToolFolder"
    Say 'Restart the SCCM console, then right-click an application or a device collection > Customized Patching Tool.'
    Say 'If your site only allows approved console extensions (Administration > Updates and Servicing > Console Extensions), allow this one or ask your SCCM admin.' DarkYellow
}
exit 0
