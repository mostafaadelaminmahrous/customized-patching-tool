<#
.SYNOPSIS
    Command-line version of the Customized Patching Tool (the window version is PatchingTool-GUI.ps1).
    Downloads the latest installers (Office LTSC 2024, browsers, tools) from official vendor
    sources. See PatchingCore.ps1 for the products and sources.

.EXAMPLE
    .\Get-LatestInstallers.ps1 -TargetFolder D:\Patches
.EXAMPLE
    .\Get-LatestInstallers.ps1 -Products Edge,7Zip
#>
[CmdletBinding()]
param(
    [string]$TargetFolder,   # default: Downloads next to this script
    # Office, Edge, Firefox, Chrome, 7Zip, WinSCP, WinRAR, JavaJRE, JavaJDK, OracleJava8, NotepadPP, AcroReader, VMwareTools.
    # Leave empty for all of them.
    [string[]]$Products = @(),
    [string]$OfficeConfig,   # default: Configuration.xml next to this script
    [switch]$Force,
    [switch]$CheckOnly,      # only show the latest versions, download nothing
    [string]$LogFolder       # default: <TargetFolder>\Logs
)

# The script's own folder. $PSScriptRoot can be empty when started from a network share, so fall back.
$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Definition }
$here = $here -replace '^(Microsoft\.PowerShell\.Core\\)?FileSystem::', ''
. (Join-Path $here 'PatchingCore.ps1')
if (-not $TargetFolder) { $TargetFolder = Join-Path $script:CptData 'Downloads' }
if (-not $OfficeConfig) { $OfficeConfig = Join-Path $script:CptData 'Configuration.xml' }
$script:Echo = $true
# "-Products Edge,7Zip" arrives as one text when started with powershell.exe -File (scheduled tasks).
$Products = @($Products | ForEach-Object { $_ -split '[,; ]+' } | Where-Object { $_ })
if (-not $Products) { $Products = $script:AllProducts }
$sync = New-PatchSync
$summary = Start-PatchRun -Sync $sync -TargetFolder $TargetFolder -Products $Products -OfficeConfig $OfficeConfig -Force:$Force -CheckOnly:$CheckOnly -LogFolder $LogFolder
if ($CheckOnly) {
    $summary | Format-Table Product, @{ n = 'Downloaded'; e = { $_.Current } }, @{ n = 'Latest'; e = { $_.Version } }, @{ n = 'Status'; e = { $_.Result } } -AutoSize
} else {
    $summary | Format-Table Product, Version, Result, File -AutoSize
}
if ($summary.Result -contains 'FAILED') { exit 1 }
