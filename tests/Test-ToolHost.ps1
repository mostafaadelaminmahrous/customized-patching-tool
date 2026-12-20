# Test-ToolHost.ps1 - launch modes (signed / Bypass), the data folder in ProgramData and the launcher EXE.
# Run with Windows PowerShell 5.1 as administrator (CI): powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-ToolHost.ps1
# Uses a throw-away self-signed code-signing certificate (removed at the end) and a temporary data folder.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $PSScriptRoot 'results'; New-Item -ItemType Directory -Force -Path $out | Out-Null
$tmp = Join-Path $env:TEMP "cpt-toolhost-$PID"; New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$log = New-Object System.Collections.Generic.List[string]
$fail = 0
function Say([string]$t) { $log.Add($t); Write-Host $t }
function Check([string]$Name, [bool]$Ok, [string]$Detail = '') { if ($Ok) { Say "PASS  $Name" } else { $script:fail++; Say "FAIL  $Name  $Detail" } }
$cert = $null; $oldPolicy = Get-ExecutionPolicy -Scope CurrentUser
try {
    # (Set-ExecutionPolicy reports a 'Security error' because this test's own process runs with Bypass; the setting is saved anyway.)
    function Set-UserPolicy([string]$P) { try { Set-ExecutionPolicy -Scope CurrentUser $P -Force -ErrorAction Stop } catch { } }
    # 1. ToolHost.ps1 in an unsigned copy: Auto = Bypass; the mode file switches it.
    $env:CPT_DATA = Join-Path $tmp 'data'
    . (Join-Path $root 'ToolHost.ps1')
    Check 'data folder follows CPT_DATA' ((Get-CptDataFolder) -eq $env:CPT_DATA -and (Test-Path $env:CPT_DATA))
    Check 'launch mode default is Auto' ((Get-CptLaunchMode) -eq 'Auto')
    Check 'unsigned tool: Auto uses Bypass' (Test-CptUseBypass)
    Check 'Bypass args' (((Get-CptPowerShellArgs -Sta -Bypass $true) -join ' ') -eq '-NoProfile -ExecutionPolicy Bypass -STA')
    Check 'signed args have no Bypass' (((Get-CptPowerShellArgs -Sta -Hidden -Bypass $false) -join ' ') -eq '-NoProfile -STA -WindowStyle Hidden')
    Set-CptLaunchMode Signed; Check 'mode Signed: no Bypass' (-not (Test-CptUseBypass))
    Set-CptLaunchMode Bypass; Check 'mode Bypass: Bypass' (Test-CptUseBypass)
    Set-CptLaunchMode Auto
    $w = New-CptWorkScript "'hello from work'" 'cpt-test'
    Check 'work script is in the data folder, not TEMP' ($w.Path -like "$env:CPT_DATA\work\cpt-test-*.ps1" -and (Test-Path $w.Path)) $w.Path
    $psArgs = @(Get-CptPowerShellArgs -NonInteractive -Bypass $w.Bypass) + @('-File', $w.Path)
    $o = & powershell.exe @psArgs
    Check 'work script runs' ("$o" -eq 'hello from work') "$o"
    # Taskbar identity: the tool's own AppUserModelID and icon, not PowerShell's
    $idScript = "`$env:CPT_DATA='$env:CPT_DATA'; . '$root\ToolHost.ps1'; Add-Type -AssemblyName PresentationFramework; `$w = New-Object Windows.Window; Set-CptWindowIdentity `$w; 'AUMID=' + [CptShell.App]::CurrentAppId(); 'ICON=' + [bool]`$w.Icon"
    $idOut = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -Command $idScript 2>&1) -join ' '
    Check 'taskbar identity is the tool, not PowerShell' ($idOut -match 'AUMID=MostafaAdelAmin\.CustomizedPatchingTool' -and $idOut -match 'ICON=True') $idOut

    # 2. Old saved files are copied to the data folder once (settings next to the scripts of an older copy).
    $old = Join-Path $tmp 'oldtool'; New-Item -ItemType Directory -Force -Path (Join-Path $old 'fix-library'), (Join-Path $old 'Downloads') | Out-Null
    Copy-Item (Join-Path $root 'ToolHost.ps1'), (Join-Path $root 'Configuration.xml') $old
    '{"a":1}' | Set-Content (Join-Path $old 'settings.json'); '{}' | Set-Content (Join-Path $old 'fix-library\x.json'); 'big' | Set-Content (Join-Path $old 'Downloads\x.msi')
    $r = & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Remove-Item Env:\CPT_DATA; `$env:ProgramData = '$tmp\pd'; . '$old\ToolHost.ps1'; Get-CptDataFolder"
    $pd = Join-Path $tmp 'pd\CustomizedPatchingTool'
    Check 'old settings copied' ((Test-Path (Join-Path $pd 'settings.json')) -and (Test-Path (Join-Path $pd 'fix-library\x.json'))) "$r"
    Check 'Configuration.xml copied, scripts and Downloads not' ((Test-Path (Join-Path $pd 'Configuration.xml')) -and -not (Test-Path (Join-Path $pd 'ToolHost.ps1')) -and -not (Test-Path (Join-Path $pd 'Downloads')))

    # 3. Signed copy: a self-signed code-signing certificate, trusted on this (CI) machine.
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=CPT Test Signing' -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddDays(2)
    $cer = Join-Path $tmp 'test-signing.cer'; [IO.File]::WriteAllBytes($cer, $cert.Export('Cert'))
    foreach ($st in 'Root', 'TrustedPublisher') { $null = & certutil.exe -f -addstore $st $cer; Check "trust the test certificate ($st)" ($LASTEXITCODE -eq 0) "certutil exit $LASTEXITCODE" }
    $signed = Join-Path $tmp 'signed'; New-Item -ItemType Directory -Force -Path $signed | Out-Null
    Copy-Item (Join-Path $root 'ToolHost.ps1'), (Join-Path $root 'CustomizedPatchingTool.exe') $signed
    # A stand-in window script: writes how it was started.
    $probe = Join-Path $tmp 'probe.txt'
    Set-Content (Join-Path $signed 'PatchingTool-GUI.ps1') "param([switch]`$Classic)`r`nSet-Content -LiteralPath '$probe' -Value ([Environment]::CommandLine + ' | MODE=' + `$env:CPT_LAUNCH_MODE + ' | CLASSIC=' + `$Classic)" -Encoding UTF8
    Set-UserPolicy RemoteSigned
    $env:CPT_LAUNCHER_NOUI = Join-Path $tmp 'launcher-messages.txt'
    $exe = Join-Path $signed 'CustomizedPatchingTool.exe'
    function Start-Launcher([string[]]$a = @()) { Remove-Item $probe -ErrorAction SilentlyContinue; $sp = @{ FilePath = $exe; Wait = $true; PassThru = $true }; if ($a) { $sp.ArgumentList = $a }; (Start-Process @sp).ExitCode }

    $code = Start-Launcher @('-Classic')
    $t = if (Test-Path $probe) { Get-Content $probe -Raw } else { '' }
    Check 'launcher, unsigned: starts with Bypass' ($code -eq 0 -and $t -match 'ExecutionPolicy Bypass' -and $t -match 'MODE=Bypass') "exit $code $t"
    Check 'launcher passes arguments through' ($t -match 'CLASSIC=True') $t

    foreach ($f in Get-ChildItem $signed -File) { $s = Set-AuthenticodeSignature -FilePath $f.FullName -Certificate $cert -HashAlgorithm SHA256; Check "sign $($f.Name)" ($s.Status -eq 'Valid') $s.StatusMessage }
    $code = Start-Launcher
    $t = if (Test-Path $probe) { Get-Content $probe -Raw } else { '' }
    Check 'launcher, signed + RemoteSigned: no Bypass' ($code -eq 0 -and $t -notmatch 'Bypass' -and $t -match 'MODE=Signed') "exit $code $t"
    $r = & powershell.exe -NoProfile -Command "`$env:CPT_DATA = '$env:CPT_DATA'; . '$signed\ToolHost.ps1'; Test-CptUseBypass; (Get-CptSigningCert).Thumbprint"
    Check 'ToolHost, signed: no Bypass and finds the signing certificate' ($r[0] -eq 'False' -and $r[1] -eq $cert.Thumbprint) ($r -join ' ')

    Set-UserPolicy Restricted
    $code = Start-Launcher
    $t = if (Test-Path $probe) { Get-Content $probe -Raw } else { '' }
    Check 'launcher, signed but policy Restricted: Auto falls back to Bypass' ($code -eq 0 -and $t -match 'MODE=Bypass') "exit $code $t"
    Set-UserPolicy RemoteSigned

    Add-Content (Join-Path $signed 'PatchingTool-GUI.ps1') '# changed after signing'
    $code = Start-Launcher
    $m = if (Test-Path $env:CPT_LAUNCHER_NOUI) { Get-Content $env:CPT_LAUNCHER_NOUI -Raw } else { '' }
    Check 'launcher refuses a file changed after signing' ($code -eq 3 -and -not (Test-Path $probe) -and $m -match 'changed after they were signed') "exit $code $m"
    Set-CptLaunchMode Bypass
    $code = Start-Launcher
    Check 'launch mode Bypass still starts a changed copy (lab)' ($code -eq 0 -and (Test-Path $probe))
    # Portable port checker: its own .exe next to its scripts, report written to the folder asked for (not TEMP).
    $pp = Join-Path $env:CPT_DATA 'portable-test'; New-Item -ItemType Directory -Force -Path $pp | Out-Null
    $pexe = Join-Path $root 'portable\SccmPortChecker.exe'
    if (Test-Path $pexe) {
        Copy-Item $pexe, (Join-Path $root 'SccmPortChecker.ps1'), (Join-Path $root 'ToolHost.ps1') $pp
        $rep = Join-Path $pp 'reports'; New-Item -ItemType Directory -Force -Path $rep | Out-Null
        $pr = Start-Process (Join-Path $pp 'SccmPortChecker.exe') -ArgumentList '-Servers', '127.0.0.1', '-Ports', '135', '-NoGui', '-OutFolder', "`"$rep`"" -Wait -PassThru
        Check 'portable port checker runs from its own .exe and saves its report there' (@(Get-ChildItem $rep -Filter 'SCCM-Ports-*.html').Count -eq 1) "exit $($pr.ExitCode)"
    } else { $fail++; Say "FAIL  portable\SccmPortChecker.exe was not built" }
    Set-CptLaunchMode Auto
} catch {
    $fail++; Say "FAIL  unexpected error: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)"
} finally {
    try { Set-ExecutionPolicy -Scope CurrentUser $oldPolicy -Force -ErrorAction Stop } catch { }
    if ($cert) {
        foreach ($s in 'Root', 'TrustedPublisher') { $null = & certutil.exe -delstore $s $cert.Thumbprint 2>&1 }
        Remove-Item "Cert:\CurrentUser\My\$($cert.Thumbprint)" -ErrorAction SilentlyContinue
    }
    Remove-Item Env:\CPT_DATA, Env:\CPT_LAUNCHER_NOUI -ErrorAction SilentlyContinue
}
$log | Set-Content (Join-Path $out 'toolhost-results.txt')
Say $(if ($fail) { "$fail check(s) FAILED" } else { 'All checks passed' })
exit $fail
