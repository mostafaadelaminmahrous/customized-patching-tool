<#
    Tests the two compiled portable port checkers (portable\SccmPortChecker.exe, portable\SccmToAgentPortChecker.exe):
    no PowerShell inside, real checks against this computer, closed ports red, reports next to the .exe,
    nothing written to TEMP, command line exit codes, CSV merge, and a picture of each window.
    -Tag 100: names the pictures (display scale). -Print: pictures as base64 in the log (IMG-BEGIN / IMG-END).
#>
param([string]$Tag = '100', [switch]$Print, [switch]$NoFail)
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot
$out = Join-Path $repo "tests\out\portexe-$Tag"
Remove-Item -Recurse -Force $out -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $out | Out-Null
$fail = 0
function Check([string]$Name, [bool]$Ok, [string]$Info = '') {
    if ($Ok) { Write-Host "PASS  $Name $Info" -ForegroundColor Green } else { Write-Host "FAIL  $Name $Info" -ForegroundColor Red; $script:fail++ }
}
function Read-Kv([string]$File) {
    $h = @{ row = @() }
    foreach ($l in (Get-Content -LiteralPath $File)) { $i = $l.IndexOf('='); if ($i -lt 1) { continue }; $k = $l.Substring(0, $i); $v = $l.Substring($i + 1); if ($k -eq 'row') { $h.row += $v } else { $h[$k] = $v } }
    $h
}
# A fresh portable folder, as a user would unzip it.
$port = Join-Path $out 'portable'
New-Item -ItemType Directory -Force -Path $port | Out-Null
foreach ($n in 'SccmPortChecker.exe', 'SccmToAgentPortChecker.exe') { Copy-Item (Join-Path $repo "portable\$n") $port }
$agent = Join-Path $port 'SccmPortChecker.exe'; $sccm = Join-Path $port 'SccmToAgentPortChecker.exe'

# A port that listens, so a check is surely Open, and one that surely is closed (refused).
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); $listener.Start()

function Get-TempFiles { @(Get-ChildItem -LiteralPath $env:TEMP -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object FullName) }
$tempBefore = Get-TempFiles

function Run([string]$Exe, [string[]]$ArgList, [int]$Sec = 120) {
    $p = Start-Process -FilePath $Exe -ArgumentList $ArgList -PassThru -WindowStyle Normal
    if (-not $p.WaitForExit($Sec * 1000)) { try { $p.Kill() } catch { }; return -1 }
    $p.ExitCode
}

# ---------------------------------------------------------------- 1. nothing of PowerShell inside
foreach ($exe in $agent, $sccm) {
    $n = Split-Path $exe -Leaf
    $asm = [Reflection.Assembly]::ReflectionOnlyLoadFrom($exe)
    $refs = @($asm.GetReferencedAssemblies() | ForEach-Object Name)
    Check "$n is a .NET program without PowerShell" (-not ($refs -match 'Automation|PowerShell')) ("refs: " + ($refs -join ', '))
    $bytes = [IO.File]::ReadAllBytes($exe)
    $txt = [Text.Encoding]::ASCII.GetString($bytes) + [Text.Encoding]::Unicode.GetString($bytes)
    Check "$n has no script, Bypass or Add-Type text" (-not ($txt -match 'powershell\.exe|ExecutionPolicy|Add-Type|Invoke-Expression|\.ps1\b')) ''
    Check "$n is one file under 400 KB" ($bytes.Length -lt 400KB) "($([int]($bytes.Length / 1KB)) KB)"
}

# ---------------------------------------------------------------- 2. client side: real check, picture
$code = Run $agent @("/test:$out", "/tag:-$Tag", "/servers:127.0.0.1,no-such-host-cpt.invalid", '/ports:80,443,10123,135,445,Ping', '/nodc', '/timeout:1500')
$f = Join-Path $out "agent-$Tag.txt"
Check 'SccmPortChecker window ran the check' ($code -eq 0 -and (Test-Path $f)) "(exit $code)"
if (Test-Path $f) {
    $r = Read-Kv $f
    if ($r.error) { Write-Host $r.error }
    Check 'client side: 12 results (2 servers x 6 ports)' ($r.rows -eq '12') "rows=$($r.rows)"
    Check 'client side: closed ports found on 127.0.0.1' ([int]$r.closed -ge 1) "closed=$($r.closed) open=$($r.open)"
    Check 'client side: TCP 135 open on 127.0.0.1' (@($r.row | Where-Object { $_ -like '127.0.0.1|*|TCP 135|Open|*' }).Count -eq 1) ''
    Check 'client side: unknown name is "not tested"' ([int]$r.unknown -eq 6) "unknown=$($r.unknown)"
    Check 'client side: every closed port is a red pill' ($r.closedred -eq $r.closed) "red=$($r.closedred)"
    Check 'client side: report saved in Reports next to the exe' ($r.saved -like "$port\Reports\SCCM-Ports-*.html" -and (Test-Path $r.saved)) $r.saved
    if ($r.saved -and (Test-Path $r.saved)) {
        Check 'client side: CSV and ticket text next to the HTML' ((Test-Path ([IO.Path]::ChangeExtension($r.saved, '.csv'))) -and (Test-Path ([IO.Path]::ChangeExtension($r.saved, '.txt')))) ''
        $html = Get-Content -Raw $r.saved
        Check 'client side: report lists closed port, server IP and purpose' ($html -match 'Ports to open' -and $html -match '127\.0\.0\.1' -and $html -match 'Used by SCCM for') ''
    }
    Write-Host "summary: $($r.summary)"
}
$code = Run $agent @("/test:$out", "/tag:-$Tag", '/demo')
Check 'SccmPortChecker demo picture' ($code -eq 0 -and (Test-Path (Join-Path $out "agent-demo-$Tag.png"))) "(exit $code)"

# command line: exit 1 = something closed, report in /out
$cli = Join-Path $out 'cli-agent'
$code = Run $agent @('/nogui', '/servers:127.0.0.1', '/ports:135,10123', '/nodc', "/out:$cli")
Check 'SccmPortChecker /nogui: exit 1 when a port is closed, report saved' ($code -eq 1 -and @(Get-ChildItem $cli -Filter *.html -ErrorAction SilentlyContinue).Count -eq 1) "(exit $code)"
$code = Run $agent @('/nogui', '/servers:127.0.0.1', '/ports:135', '/nodc', "/out:$cli")
Check 'SccmPortChecker /nogui: exit 0 when all open' ($code -eq 0) "(exit $code)"

# ---------------------------------------------------------------- 3. SCCM side: real check, merge, picture
$code = Run $sccm @("/test:$out", "/tag:-$Tag", "/agents:127.0.0.1,no-such-host-cpt.invalid", '/ports:445,135,RPC,2701,3389,5985,Ping', '/timeout:1500') 180
$f = Join-Path $out "sccm-$Tag.txt"
Check 'SccmToAgentPortChecker window ran the check' ($code -eq 0 -and (Test-Path $f)) "(exit $code)"
if (Test-Path $f) {
    $r = Read-Kv $f
    if ($r.error) { Write-Host $r.error }
    Check 'SCCM side: 2 agents' ($r.rows -eq '2') "rows=$($r.rows)"
    $lo = @($r.row | Where-Object { $_ -like '*|127.0.0.1|*' })[0]
    Write-Host "127.0.0.1: $lo"
    Check 'SCCM side: 135 open on 127.0.0.1' ($lo -match '135:Open') ''
    Check 'SCCM side: RPC tested with WMI' ($lo -match 'RPC:(Open|Closed)') ''
    Check 'SCCM side: closed cells are red' ([int]$r.closedred -ge 1) "red=$($r.closedred)"
    Check 'SCCM side: unknown name listed' (@($r.row | Where-Object { $_ -like '*no-such-host-cpt.invalid*' }).Count -eq 1) ''
    Check 'SCCM side: report saved in Reports next to the exe' ($r.saved -like "$port\Reports\SCCM-to-Agent-Ports-*.html" -and (Test-Path $r.saved)) $r.saved
    Check 'SCCM side: its CSV reads back for the merge' ($r.csvback -like '2|*') "csvback=$($r.csvback)"
    Write-Host "summary: $($r.summary)"
}
$code = Run $sccm @("/test:$out", "/tag:-$Tag", '/demo')
Check 'SccmToAgentPortChecker demo picture' ($code -eq 0 -and (Test-Path (Join-Path $out "sccm-demo-$Tag.png"))) "(exit $code)"
$cli = Join-Path $out 'cli-sccm'
$code = Run $sccm @('/nogui', '/agents:127.0.0.1', '/ports:135,2701', "/out:$cli")
Check 'SccmToAgentPortChecker /nogui: exit 1 when a port is closed' ($code -eq 1 -and @(Get-ChildItem $cli -Filter *.csv -ErrorAction SilentlyContinue).Count -eq 1) "(exit $code)"

# With motion on (as on a normal PC): the animations load and run without an error.
$code = Run $agent @("/test:$out", "/tag:-$Tag-motion", '/demo', '/motion')
Check 'SccmPortChecker with animations' ($code -eq 0) "(exit $code)"
$code = Run $sccm @("/test:$out", "/tag:-$Tag-motion", '/demo', '/motion')
Check 'SccmToAgentPortChecker with animations' ($code -eq 0) "(exit $code)"

$listener.Stop()

# ---------------------------------------------------------------- 4. nothing in TEMP
$new = @(Get-TempFiles | Where-Object { $tempBefore -notcontains $_ })
$ours = @($new | Where-Object { $_ -match 'SCCM|Ports|\.ps1$|\.cs$|\.dll$|\.exe$|\.html$|\.csv$' })
if ($new.Count) { Write-Host "new files in TEMP during the run (any process): $($new.Count)"; $new | Select-Object -First 15 | ForEach-Object { Write-Host "  $_" } }
Check 'nothing of the checkers written to TEMP' ($ours.Count -eq 0) ($ours -join ', ')

foreach ($c in Get-ChildItem $out -Filter 'crash-*.txt') { Write-Host "---- $($c.Name)"; Get-Content $c.FullName | Select-Object -First 25 | ForEach-Object { Write-Host $_ } }
if ($Print) {
    foreach ($p in Get-ChildItem $out -Filter *.png) { Write-Host "IMG-BEGIN $($p.Name)"; [Convert]::ToBase64String([IO.File]::ReadAllBytes($p.FullName)) -split '(.{4000})' | Where-Object { $_ } | ForEach-Object { Write-Host "IMG $_" }; Write-Host "IMG-END $($p.Name)" }
}
Write-Host "$fail failure(s)"
if ($fail -and -not $NoFail) { exit 1 }
