# ToolHost.ps1
# How the tool starts its own PowerShell processes, and where it writes files while it runs.
#
# Launch mode (Auto by default), saved in %ProgramData%\CustomizedPatchingTool\launch-mode.txt:
#   Auto   - the tool's files are signed and valid, and the execution policy runs signed scripts
#            (AllSigned / RemoteSigned / Unrestricted): no -ExecutionPolicy Bypass. Otherwise Bypass.
#   Signed - never Bypass (the execution policy decides; the files must be signed for AllSigned).
#   Bypass - always -ExecutionPolicy Bypass (unsigned copies, labs).
# Change it with:  Sign-Tool.ps1 -LaunchMode Auto|Signed|Bypass
#
# Files written while the tool runs (scripts it builds and runs, temporary lists, logs) go to
# %ProgramData%\CustomizedPatchingTool\ instead of %TEMP%. The tool's own files stay in its install
# folder (Program Files / C:\CustomizedPatchingTool), which is only read while the tool runs.

# The folder for everything the tool saves: %ProgramData%\CustomizedPatchingTool (or $env:CPT_DATA).
# The first time, settings, profiles, saved sign-ins, branding and libraries of an older install
# (C:\CustomizedPatchingTool, or a copy of the tool that kept them next to its scripts) are copied in.
function Get-CptDataFolder([string]$Sub = '') {
    $base = if ($env:CPT_DATA) { $env:CPT_DATA } elseif ($env:ProgramData) { Join-Path $env:ProgramData 'CustomizedPatchingTool' } else { Join-Path $env:TEMP 'CustomizedPatchingTool' }
    if (-not (Test-Path -LiteralPath $base)) { New-Item -ItemType Directory -Path $base -Force | Out-Null }
    if (-not $script:CptDataChecked) { $script:CptDataChecked = $true; Copy-CptOldData $base }
    $d = if ($Sub) { Join-Path $base $Sub } else { $base }
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    $d
}
function Copy-CptOldData([string]$Base) {
    $mark = Join-Path $Base 'copied-from-old-folder.txt'
    if ((Test-Path -LiteralPath $mark) -or $env:CPT_DATA) { return }
    $tool = '\.(ps1|psm1|psd1|cmd|exe|dll|xaml|md|ico)$|^(AppCatalog|WindowsAppsNoDownload)\.csv$'
    $skipDirs = 'Downloads', 'Logs', 'Reports', 'portable', 'setup', 'tests', 'src', '.git', '.github'
    $done = @()
    foreach ($old in @('C:\CustomizedPatchingTool', $PSScriptRoot) | Select-Object -Unique) {
        if (-not $old -or -not (Test-Path -LiteralPath $old) -or ((Resolve-Path -LiteralPath $old).ProviderPath.TrimEnd('\') -eq $Base.TrimEnd('\'))) { continue }
        foreach ($i in @(Get-ChildItem -LiteralPath $old -Force -ErrorAction SilentlyContinue)) {
            if ($i.PSIsContainer) { if ($i.Name -in $skipDirs) { continue } }
            elseif ($i.Name -match $tool -and $i.Name -ne 'Configuration.xml') { continue }
            $dest = Join-Path $Base $i.Name
            if (Test-Path -LiteralPath $dest) { continue }
            try { Copy-Item -LiteralPath $i.FullName -Destination $dest -Recurse -Force -ErrorAction Stop; $done += $i.FullName } catch { }
        }
    }
    # The Office download configuration the tool ships with, as the editable starting copy.
    $cfg = Join-Path $Base 'Configuration.xml'; $shipped = Join-Path $PSScriptRoot 'Configuration.xml'
    if (-not (Test-Path -LiteralPath $cfg) -and (Test-Path -LiteralPath $shipped)) { Copy-Item -LiteralPath $shipped -Destination $cfg -ErrorAction SilentlyContinue }
    try { Set-Content -LiteralPath $mark -Value (@("Copied $(Get-Date -Format 'yyyy-MM-dd HH:mm') by $env:USERNAME") + $done) -Encoding UTF8 } catch { }
}
# A new file name in the work folder, e.g. New-CptWorkFile 'cpt-detect' '.ps1'.
function New-CptWorkFile([string]$Prefix = 'cpt', [string]$Extension = '.tmp') {
    Join-Path (Get-CptDataFolder 'work') ($Prefix + '-' + [guid]::NewGuid().ToString('n') + $Extension)
}

function Get-CptLaunchMode {
    $f = Join-Path (Get-CptDataFolder) 'launch-mode.txt'
    $m = if (Test-Path -LiteralPath $f) { ([string](Get-Content -LiteralPath $f -TotalCount 1 -ErrorAction SilentlyContinue)).Trim() } else { '' }
    if ($m -in 'Auto', 'Signed', 'Bypass') { (Get-Culture).TextInfo.ToTitleCase($m.ToLower()) } else { 'Auto' }
}
function Set-CptLaunchMode([ValidateSet('Auto', 'Signed', 'Bypass')][string]$Mode) {
    Set-Content -LiteralPath (Join-Path (Get-CptDataFolder) 'launch-mode.txt') -Value $Mode -Encoding ASCII
}

# The execution policy that applies to a new powershell.exe started without -ExecutionPolicy
# (group policy first, then the user's and the computer's setting; the Process scope is left out).
function Get-CptEffectivePolicy {
    $l = @(Get-ExecutionPolicy -List)
    foreach ($scope in 'MachinePolicy', 'UserPolicy', 'CurrentUser', 'LocalMachine') {
        $p = $l | Where-Object { "$($_.Scope)" -eq $scope } | Select-Object -First 1
        if ($p -and "$($p.ExecutionPolicy)" -ne 'Undefined') { return "$($p.ExecutionPolicy)" }
    }
    'Restricted'
}
function Get-CptToolSignature { Get-AuthenticodeSignature -FilePath (Join-Path $PSScriptRoot 'ToolHost.ps1') }
function Test-CptToolSigned { if ($null -eq $script:CptToolSigned) { $script:CptToolSigned = (Get-CptToolSignature).Status -eq 'Valid' }; $script:CptToolSigned }

# True when new PowerShell processes of the tool need -ExecutionPolicy Bypass.
function Test-CptUseBypass {
    switch (Get-CptLaunchMode) {
        'Bypass' { return $true }
        'Signed' { return $false }
    }
    -not ((Test-CptToolSigned) -and ((Get-CptEffectivePolicy) -in 'AllSigned', 'RemoteSigned', 'Unrestricted', 'Bypass'))
}

# The arguments for powershell.exe: -NoProfile, then -ExecutionPolicy Bypass only when it is needed.
function Get-CptPowerShellArgs([switch]$Sta, [switch]$Hidden, [switch]$NonInteractive, $Bypass = $null) {
    if ($null -eq $Bypass) { $Bypass = Test-CptUseBypass }
    $a = @('-NoProfile')
    if ($NonInteractive) { $a += '-NonInteractive' }
    if ($Bypass) { $a += '-ExecutionPolicy', 'Bypass' }
    if ($Sta) { $a += '-STA' }
    if ($Hidden) { $a += '-WindowStyle', 'Hidden' }
    , $a
}
function ConvertTo-CptArgumentString([string[]]$Arguments) {
    ($Arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
}

# The certificate the tool itself is signed with, when this user (or the computer) has its private key.
function Get-CptSigningCert {
    $s = Get-CptToolSignature
    if ($s.Status -ne 'Valid' -or -not $s.SignerCertificate) { return $null }
    $t = $s.SignerCertificate.Thumbprint
    @(Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert -ErrorAction SilentlyContinue |
        Where-Object { $_.Thumbprint -eq $t -and $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) }) | Select-Object -First 1
}

# Writes a script the tool built to the work folder and says how to run it. When the tool is signed
# and the signing certificate is here, the script is signed too; Bypass is used only when the
# execution policy would otherwise refuse it.
function New-CptWorkScript([string]$Code, [string]$Prefix = 'cpt-script') {
    $f = New-CptWorkFile $Prefix '.ps1'
    Set-Content -LiteralPath $f -Value $Code -Encoding UTF8
    $signed = $false
    $cert = if (-not (Test-CptUseBypass)) { Get-CptSigningCert } else { $null }
    if ($cert) {
        try { $signed = (Set-AuthenticodeSignature -FilePath $f -Certificate $cert -HashAlgorithm SHA256 -ErrorAction Stop).Status -eq 'Valid' } catch { $signed = $false }
    }
    $policy = Get-CptEffectivePolicy
    $bypass = (Test-CptUseBypass) -or ((-not $signed) -and $policy -notin 'RemoteSigned', 'Unrestricted', 'Bypass')
    [pscustomobject]@{ Path = $f; Signed = $signed; Bypass = $bypass }
}

# Starts one of the tool's windows in a new process: through the signed launcher when it is there
# (CustomizedPatchingTool.exe), otherwise powershell.exe with the arguments above.
function Start-CptWindow([string]$Script, [string[]]$ScriptArgs = @()) {
    $exe = Join-Path $PSScriptRoot 'CustomizedPatchingTool.exe'
    $window = @{ 'PatchingTool-GUI.ps1' = 'main'; 'SccmPublisher-GUI.ps1' = 'sccm'; 'ClientHealth-GUI.ps1' = 'health' }[$Script]
    if ($window -and (Test-Path -LiteralPath $exe) -and -not $env:SPT_TEST) {
        Start-Process -FilePath $exe -ArgumentList (ConvertTo-CptArgumentString (@("/window:$window") + $ScriptArgs))
        return
    }
    $a = (Get-CptPowerShellArgs -Sta -Hidden) + @('-File', (Join-Path $PSScriptRoot $Script)) + $ScriptArgs
    Start-Process -FilePath 'powershell.exe' -ArgumentList (ConvertTo-CptArgumentString $a)
}

# Where a window writes why it could not start (the launcher shows the last lines).
function Get-CptStartupLog { Join-Path (Get-CptDataFolder) 'startup-error.log' }

# The tool's own icon and taskbar identity for a window (otherwise Windows shows PowerShell's icon and groups the
# window with PowerShell). Each window kind has its own ID (main, Sccm, Health, SccmPorts, AgentPorts), the same
# as its Start menu shortcut in the MSI, so a window pinned to the taskbar starts that same window again.
$script:CptAppId = 'MostafaAdelAmin.CustomizedPatchingTool'
function Get-CptAppId([string]$Kind = '') { if ($Kind) { "$script:CptAppId.$Kind" } else { $script:CptAppId } }
function Set-CptWindowIdentity($Window, [string]$Kind = '') {
    try {
        $dll = Join-Path $PSScriptRoot 'CptNative.dll'
        if (-not ('CptShell.App' -as [type]) -and (Test-Path -LiteralPath $dll)) { Add-Type -Path $dll }
        if ('CptShell.App' -as [type]) { [void][CptShell.App]::SetCurrentProcessExplicitAppUserModelID((Get-CptAppId $Kind)) }
    } catch { }
    # The icon of the tool's launcher (the portable port checkers have their own launcher).
    $exe = @('CustomizedPatchingTool.exe', 'SccmPortChecker.exe', 'SccmToAgentPortChecker.exe' | ForEach-Object { Join-Path $PSScriptRoot $_ } | Where-Object { Test-Path -LiteralPath $_ })[0]
    if (-not $Window -or -not $exe) { return }
    try {
        Add-Type -AssemblyName System.Drawing
        $ico = [Drawing.Icon]::ExtractAssociatedIcon($exe)
        if ($Window.GetType().FullName -eq 'System.Windows.Window' -or $Window.GetType().BaseType.FullName -eq 'System.Windows.Window') {
            $Window.Icon = [Windows.Interop.Imaging]::CreateBitmapSourceFromHIcon($ico.Handle, [Windows.Int32Rect]::Empty, [Windows.Media.Imaging.BitmapSizeOptions]::FromEmptyOptions())
        } else { $Window.Icon = $ico }
    } catch { }
}
