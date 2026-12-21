# Test-PortCheckers.ps1 - opens the two small port checkers (modern WPF windows) at their normal and their
# smallest size, saves a picture of each (tests\results\ports-<Tag>-*.png) and lists text that does not fit.
# Run with Windows PowerShell 5.1:  powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\tests\Test-PortCheckers.ps1 [-Tag 100]
param([string]$Tag = '', [switch]$NoFail, [switch]$Print)
$ErrorActionPreference = 'Stop'
# Saved files of this test run go to a temporary folder, not this PC's %ProgramData%\CustomizedPatchingTool.
$env:CPT_DATA = Join-Path $env:TEMP ("cpt-data-" + [IO.Path]::GetFileNameWithoutExtension($PSCommandPath) + "-$PID")
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $PSScriptRoot 'results'
New-Item -ItemType Directory -Force -Path $out | Out-Null
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms, System.Drawing
$log = New-Object System.Collections.Generic.List[string]
$script:fail = 0
function Say([string]$t) { $log.Add($t); Write-Host $t }
$g = [Drawing.Graphics]::FromHwnd([IntPtr]::Zero); $dpi = [int]$g.DpiX; $g.Dispose()
if (-not $Tag) { $Tag = [string][Math]::Round($dpi * 100 / 96) }
Say "PowerShell $($PSVersionTable.PSVersion); $dpi DPI; screen $([Windows.Forms.Screen]::PrimaryScreen.Bounds.Size); work area $([Windows.SystemParameters]::WorkArea); tag $Tag"

# Text that is cut: a one-line text (no ...) wider than its box, a wrapped text taller than its box,
# a button whose text is wider than the button, or anything that sticks out of the window.
function Get-WpfCut($Win) {
    $res = New-Object System.Collections.Generic.List[string]
    $rootEl = $Win.Content; $rw = $rootEl.ActualWidth; $rh = $rootEl.ActualHeight
    $stack = New-Object System.Collections.Stack; $stack.Push($rootEl)
    while ($stack.Count) {
        $e = $stack.Pop()
        if ($e -is [Windows.UIElement] -and -not $e.IsVisible) { continue }
        if ($e -is [Windows.Controls.DataGrid] -or $e -is [Windows.Controls.Primitives.ScrollBar]) { continue }
        $inf = New-Object Windows.Size([double]::PositiveInfinity, [double]::PositiveInfinity)
        if ($e -is [Windows.Controls.TextBlock] -and $e.ActualWidth -gt 0 -and $e.Text) {
            $name = "TextBlock[$($e.Text.Substring(0, [Math]::Min(40, $e.Text.Length)))]"
            if ($e.TextWrapping -eq 'NoWrap' -and $e.TextTrimming -eq 'None') {
                $e.Measure($inf); if ($e.DesiredSize.Width - $e.Margin.Left - $e.Margin.Right -gt $e.ActualWidth + 1) { $res.Add("CUT   $name needs width $([int]$e.DesiredSize.Width), has $([int]$e.ActualWidth)") }
            } elseif ($e.TextWrapping -ne 'NoWrap') {
                $e.Measure((New-Object Windows.Size(($e.ActualWidth + $e.Margin.Left + $e.Margin.Right), [double]::PositiveInfinity))); if ($e.DesiredSize.Height - $e.Margin.Top - $e.Margin.Bottom -gt $e.ActualHeight + 1) { $res.Add("CUT   $name needs height $([int]$e.DesiredSize.Height), has $([int]$e.ActualHeight)") }
            }
            try {
                $pt = $e.TransformToAncestor($rootEl).Transform((New-Object Windows.Point(0, 0)))
                if ($pt.X + $e.ActualWidth -gt $rw + 1 -or $pt.Y + $e.ActualHeight -gt $rh + 1) {
                    # inside a scroll viewer that scrolls is fine
                    $p = $e; $sv = $false; while ($p) { if ($p -is [Windows.Controls.ScrollViewer]) { $sv = $true; break }; $p = [Windows.Media.VisualTreeHelper]::GetParent($p) }
                    if (-not $sv) { $res.Add("OUT   $name at $([int]$pt.X),$([int]$pt.Y) size $([int]$e.ActualWidth)x$([int]$e.ActualHeight), window $([int]$rw)x$([int]$rh)") }
                }
            } catch { }
        }
        if ($e -is [Windows.Controls.Button] -and $e.ActualWidth -gt 0) {
            $e.Measure($inf); if ($e.DesiredSize.Width - $e.Margin.Left - $e.Margin.Right -gt $e.ActualWidth + 1) { $res.Add("CUT   Button[$($e.Content)] needs width $([int]$e.DesiredSize.Width), has $([int]$e.ActualWidth)") }
        }
        if ($e -is [Windows.Media.Visual]) { for ($i = 0; $i -lt [Windows.Media.VisualTreeHelper]::GetChildrenCount($e); $i++) { $stack.Push([Windows.Media.VisualTreeHelper]::GetChild($e, $i)) } }
    }
    $Win.UpdateLayout()
    , $res.ToArray()
}
function Save-Shot($Win, [string]$Path) {
    $Win.UpdateLayout(); [void]$Win.Dispatcher.Invoke([Action]{ }, [Windows.Threading.DispatcherPriority]::ApplicationIdle)
    $c = $Win.Content; $sc = [Windows.Media.VisualTreeHelper]::GetDpi($c).DpiScaleX
    $rtb = [Windows.Media.Imaging.RenderTargetBitmap]::new([int]($c.ActualWidth * $sc), [int]($c.ActualHeight * $sc), [double](96 * $sc), [double](96 * $sc), [Windows.Media.PixelFormats]::Pbgra32)
    $rtb.Render($c)
    $enc = New-Object Windows.Media.Imaging.PngBitmapEncoder; $enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($rtb))
    $fs = [IO.File]::Create($Path); try { $enc.Save($fs) } finally { $fs.Close() }
    Say "screenshot $Path"
    Write-Shot $Path
}
# (temporary, while the CI artifact store cannot be reached) -Print writes the picture as JPEG text into the log
function Write-Shot([string]$Path) {
    if (-not $Print) { return }
    $b = New-Object Drawing.Bitmap($Path); $ms = New-Object IO.MemoryStream
    $jp = [Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object MimeType -eq 'image/jpeg'
    $ep = New-Object Drawing.Imaging.EncoderParameters(1); $ep.Param[0] = New-Object Drawing.Imaging.EncoderParameter([Drawing.Imaging.Encoder]::Quality, [long]80)
    $b.Save($ms, $jp, $ep); $b.Dispose()
    $s = [Convert]::ToBase64String($ms.ToArray()); Write-Host "IMG-BEGIN $([IO.Path]::GetFileName($Path))"
    for ($i = 0; $i -lt $s.Length; $i += 4000) { Write-Host ("IMG " + $s.Substring($i, [Math]::Min(4000, $s.Length - $i))) }
    Write-Host 'IMG-END'
}
function Report([string]$Name, $Issues) {
    if ($Issues.Count) { $script:fail += $Issues.Count; foreach ($i in $Issues) { Say "  $i" } } else { Say "  OK    $($Name): nothing cut or outside the window" }
}

# 1. Agent to SCCM (client side): a real check of this computer.
$listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0); $listener.Start()
$cli = Join-Path $env:TEMP "spt-ports-$PID"; New-Item -ItemType Directory -Force -Path $cli | Out-Null
foreach ($size in @('', '900x600')) {
    $name = "ports-$Tag-1-agent-to-sccm$(if ($size) { '-small' })"
    Say "-- agent to SCCM $(if ($size) { "at $size" } else { 'normal size' })"
    $env:SPT_TEST = 'portchecker'; $env:SPT_SHOT = Join-Path $out "$name.png"; $env:SPT_SIZE = $size
    $global:SptCut = @(); $global:SptProbe = { param($w) $global:SptCut = Get-WpfCut $w }
    try {
        & (Join-Path $root 'SccmPortChecker.ps1') -Servers '127.0.0.1', 'localhost', 'no-such-host-spt.invalid' -OutFolder $cli -NoDomainController
        $r = $global:SptPortChecker
        if ($r.Error) { $script:fail++; Say "  ERROR $($r.Error)" }
        Say "  $($r.GridRows) rows, $($r.ClosedRed) red; $($r.Summary)"
        Report $name $global:SptCut
        if (Test-Path -LiteralPath $env:SPT_SHOT) { Say "screenshot $env:SPT_SHOT"; Write-Shot $env:SPT_SHOT } else { $script:fail++; Say '  ERROR no screenshot' }
    } catch { $script:fail++; Say "  ERROR $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)" }
}
$env:SPT_TEST = ''; $env:SPT_SHOT = ''; $env:SPT_SIZE = ''; $global:SptProbe = $null

# 2. SCCM to agent: sample results (no SCCM or remoting needed).
try {
    $env:SPT_TEST = 'clienthealth'
    $work = Join-Path $env:TEMP "spt-ports2-$PID"; New-Item -ItemType Directory -Force -Path $work | Out-Null
    foreach ($n in 'SccmToAgentPortChecker.cmd', 'ClientHealth-GUI.ps1', 'ClientHealthCore.ps1', 'StartupCheck.ps1', 'Branding.ps1', 'CptNative.dll') { Copy-Item -LiteralPath (Join-Path $root $n) -Destination $work }
    $m = New-Module -Name PortsUi -ArgumentList (Join-Path $work 'ClientHealth-GUI.ps1') -ScriptBlock { param($Path) . $Path -PortsOnly }
    $w = & $m { $chWin }
    $ports = & $m { @($script:ServerToClientPorts | Where-Object Default) }
    $rows = @(
        [pscustomobject]@{ Host = 'WS-FIN-014'; Name = 'WS-FIN-014'; IP = '10.20.4.14'; Resolved = $true; Problem = ''; From = 'CM01'; FromIP = '10.10.1.20'; Ports = @{ '445' = @{ Status = 'Open' }; '135' = @{ Status = 'Open' }; 'RPC' = @{ Status = 'Open' }; '2701' = @{ Status = 'Open' }; '3389' = @{ Status = 'Open' }; '5985' = @{ Status = 'Open' }; 'Ping' = @{ Status = 'Open' } } }
        [pscustomobject]@{ Host = 'WS-HR-022'; Name = 'WS-HR-022'; IP = '10.20.5.22'; Resolved = $true; Problem = ''; From = 'CM01'; FromIP = '10.10.1.20'; Ports = @{ '445' = @{ Status = 'Closed'; Detail = 'No answer' }; '135' = @{ Status = 'Closed'; Detail = 'No answer' }; 'RPC' = @{ Status = 'Closed'; Detail = 'Not tested: TCP 135 is closed' }; '2701' = @{ Status = 'Open' }; '3389' = @{ Status = 'Open' }; '5985' = @{ Status = 'Closed'; Detail = 'Refused' }; 'Ping' = @{ Status = 'Open' } } }
        [pscustomobject]@{ Host = 'WS-SAL-031'; Name = 'WS-SAL-031'; IP = '10.20.3.31'; Resolved = $true; Problem = ''; From = 'CM01'; FromIP = '10.10.1.20'; Ports = @{ '445' = @{ Status = 'Closed' }; '135' = @{ Status = 'Closed' }; 'RPC' = @{ Status = 'Closed' }; '2701' = @{ Status = 'Closed' }; '3389' = @{ Status = 'Closed' }; '5985' = @{ Status = 'Closed' }; 'Ping' = @{ Status = 'Closed' } } }
        [pscustomobject]@{ Host = 'srv-app-07.contoso.local'; Name = 'srv-app-07.contoso.local'; IP = ''; Resolved = $false; Problem = 'Name not found in DNS'; From = 'CM01'; FromIP = '10.10.1.20'; Ports = @{ } }
    )
    & $m { param($r, $p) $El.ServerBox.Text = "CM01`r`n10.10.1.21"; $El.HostBox.Text = (($r | ForEach-Object Name) -join "`r`n"); $El.RadServer.IsChecked = $true; Show-PtSample $r $p } $rows $ports
    $w.WindowStartupLocation = 'Manual'; $w.Left = -4000; $w.Top = 0; $w.ShowInTaskbar = $false
    foreach ($size in @('', '960x600')) {
        $name = "ports-$Tag-2-sccm-to-agent$(if ($size) { '-small' })"
        Say "-- SCCM to agent $(if ($size) { "at $size" } else { 'normal size' })"
        if ($size) { $w.Width, $w.Height = [double[]]($size -split 'x') }
        if (-not $w.IsVisible) { $w.Show() }
        Save-Shot $w (Join-Path $out "$name.png")
        Report $name (Get-WpfCut $w)
    }
    $gr = & $m { $El.Results }
    Say "  grid: $($gr.Items.Count) rows, $($gr.Columns.Count) columns"
    $w.Close()
} catch { $script:fail++; Say "  ERROR $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)" } finally { $env:SPT_TEST = '' }
$listener.Stop()
Say "$($script:fail) problem(s) at $Tag%"
$log | Set-Content -LiteralPath (Join-Path $out "ports-$Tag-results.txt") -Encoding UTF8
if ($script:fail -and -not $NoFail) { exit 1 }
exit 0
