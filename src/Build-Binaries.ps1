<#
.SYNOPSIS
    Builds the tool's compiled files from the sources in this folder, with the C# compiler that comes
    with Windows (.NET Framework 4): no Visual Studio or SDK needed.
      CustomizedPatchingTool.exe       launcher (main window; /window:sccm, health, sccmports, agentports)
      CustomizedPatchingTool-SCCM.exe  launcher (Publish to SCCM window)
      CptNative.dll                    native helpers (winget index SQLite, DPI) used by the scripts
      setup\Setup.exe                  modern install wizard, shipped next to the MSI
      portable\SccmPortChecker.exe, portable\SccmToAgentPortChecker.exe   the portable port checkers: real compiled
                                       WPF programs (src\PortCheckers), no PowerShell inside, one file each
    Sign them afterwards with Sign-Tool.ps1, together with the scripts.
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File src\Build-Binaries.ps1
#>
param([string]$OutFolder = (Split-Path $PSScriptRoot))
$ErrorActionPreference = 'Stop'
$csc = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { $csc = Join-Path $env:windir 'Microsoft.NET\Framework\v4.0.30319\csc.exe' }
if (-not (Test-Path $csc)) { throw "csc.exe of the .NET Framework 4 was not found ($csc)." }
$src = $PSScriptRoot
$common = @('/nologo', '/optimize+', '/platform:anycpu', '/warn:4', "/win32icon:$(Join-Path $src 'app.ico')", "/win32manifest:$(Join-Path $src 'app.manifest')")
$wpf = Join-Path (Split-Path $csc) 'WPF'
$port = @('/nologo', '/optimize+', '/platform:anycpu', '/warn:4', '/target:winexe', "/win32icon:$(Join-Path $src 'app.ico')", "/win32manifest:$(Join-Path $src 'PortCheckers\port.manifest')",
    "/lib:$wpf", '/r:PresentationFramework.dll', '/r:PresentationCore.dll', '/r:WindowsBase.dll', '/r:System.Xaml.dll', '/r:System.Xml.dll', '/r:System.Management.dll',
    '/r:System.IO.Compression.dll', '/r:System.IO.Compression.FileSystem.dll', '/r:System.Drawing.dll', '/r:System.Windows.Forms.dll')
$jobs = @(
    @{ Out = 'CustomizedPatchingTool.exe'; Args = $common + @('/target:winexe', '/r:System.Windows.Forms.dll', (Join-Path $src 'Launcher.cs')) }
    @{ Out = 'CustomizedPatchingTool-SCCM.exe'; Args = $common + @('/target:winexe', '/define:SCCM', '/r:System.Windows.Forms.dll', (Join-Path $src 'Launcher.cs')) }
    # The portable port checkers: complete programs in C# (no script, no PowerShell), one .exe each, nothing installed, nothing in TEMP.
    @{ Out = 'portable\SccmPortChecker.exe'; Args = $port + @((Join-Path $src 'PortCheckers\Common.cs'), (Join-Path $src 'PortCheckers\AgentToSccm.cs')) }
    @{ Out = 'portable\SccmToAgentPortChecker.exe'; Args = $port + @((Join-Path $src 'PortCheckers\Common.cs'), (Join-Path $src 'PortCheckers\SccmToAgent.cs')) }
    @{ Out = 'CptNative.dll'; Args = @('/nologo', '/optimize+', '/platform:anycpu', '/target:library', (Join-Path $src 'CptNative.cs')) }
    # The modern install wizard; it goes next to the MSI, not into it (see src\Setup.cs).
    @{ Out = 'setup\Setup.exe'; Args = @('/nologo', '/optimize+', '/platform:anycpu', '/target:winexe', "/win32icon:$(Join-Path $src 'app.ico')", "/win32manifest:$(Join-Path $src 'setup.manifest')",
        "/lib:$(Join-Path (Split-Path $csc) 'WPF')", '/r:PresentationFramework.dll', '/r:PresentationCore.dll', '/r:WindowsBase.dll', '/r:System.Xaml.dll', '/r:System.Windows.Forms.dll', (Join-Path $src 'Setup.cs')) }
)
foreach ($j in $jobs) {
    $out = Join-Path $OutFolder $j.Out
    New-Item -ItemType Directory -Force -Path (Split-Path $out) | Out-Null
    & $csc @(@("/out:$out") + $j.Args)
    if ($LASTEXITCODE) { throw "Build of $($j.Out) failed." }
    Write-Host ("Built {0,-34} {1,8:N0} bytes" -f $j.Out, (Get-Item $out).Length)
}
