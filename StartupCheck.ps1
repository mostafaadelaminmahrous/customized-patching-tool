# StartupCheck.ps1
# Dot-sourced first by both windows. Checks the things that commonly stop a PowerShell window
# from opening on a server, and stops with a clear reason instead of failing silently.

if ($PSVersionTable.PSVersion.Major -lt 5) {
    throw "This tool needs Windows PowerShell 5.1 (this machine has $($PSVersionTable.PSVersion)). Install Windows Management Framework 5.1."
}
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    throw "PowerShell runs in $($ExecutionContext.SessionState.LanguageMode) mode here (AppLocker or Device Guard/WDAC policy), which blocks windows made with .NET. Ask IT to allow scripts from this folder, or run the tool on another machine."
}
try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing -ErrorAction Stop
} catch {
    throw "Windows Forms is not available on this machine (Server Core has no desktop). Run the tool on a server or PC with the desktop experience. ($($_.Exception.Message))"
}
[System.Windows.Forms.Application]::EnableVisualStyles()

# Files copied from another computer or downloaded are often "blocked" by Windows; unblock them
# so dot-sourcing the other scripts works. Not needed (and not done) for a signed install.
if ($env:CPT_LAUNCH_MODE -ne 'Signed') { Get-ChildItem -LiteralPath $PSScriptRoot -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Extension -in '.ps1', '.cmd', '.xml', '.json', '.dll' } |
    ForEach-Object { Unblock-File -LiteralPath $_.FullName -ErrorAction SilentlyContinue } }

# Only one copy of each window per user: a second start just brings a message and exits, so
# double-clicking several times (or a slow start) can never pile up windows.
function Enter-SingleInstance([string]$Name) {
    if ($env:SPT_TEST -eq 'nomutex') { return }   # automated screenshot tests only
    $created = $false
    $script:InstanceMutex = New-Object Threading.Mutex($true, "Local\SimplePatchingTool_$Name", [ref]$created)
    if (-not $created) {
        if ($env:SPT_TEST) { Write-Host 'ALREADY OPEN' }
        else { [void][Windows.Forms.MessageBox]::Show('This Customized Patching Tool window is already open. Look for it on the taskbar.', 'Customized Patching Tool', 'OK', 'Information') }
        $script:AlreadyRunning = $true
        exit 0
    }
}

# (The console behind the windows is not hidden by the tool any more: CustomizedPatchingTool.exe starts
# PowerShell with no console at all, and the .cmd launchers keep theirs for troubleshooting.)
