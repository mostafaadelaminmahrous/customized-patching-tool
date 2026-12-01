# Test-Tenable.ps1 - offline checks for the Tenable vulnerability feature (no SCCM, no changes to this PC's settings).
# Run with Windows PowerShell 5.1:  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-Tenable.ps1
# Writes tests\results\tenable-results.txt and screenshots tests\results\tenable-*.png.
# Registry fixes are tested in a sandbox key under HKCU\SOFTWARE\CPT-Test (deleted at the end), never in HKLM.
$ErrorActionPreference = 'Stop'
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
Check 'TenableCore loaded by SccmExtras' ([bool](Get-Command Import-TenableReport -ErrorAction SilentlyContinue))
Check 'Vuln actions are SCCM actions' (@('VulnMatch', 'VulnDeploy', 'VulnStatus', 'VulnPromote' | Where-Object { $script:SccmExtraActions -notcontains $_ }).Count -eq 0)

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
foreach ($t in $script:VulnTemplates) {
    Check "template $($t.Key): scripts pass the safety check" (-not @(Test-VulnScript $t.Detect).Count -and -not @(Test-VulnScript $t.Fix).Count) ((@(Test-VulnScript $t.Detect) + @(Test-VulnScript $t.Fix)) -join ' | ')
}

# 5. Templates for real, in a registry sandbox: detect = affected, fix, detect = not affected.
$sandbox = { param([string]$s) $s.Replace("OpenBaseKey('LocalMachine', 'Registry64').OpenSubKey(`$Key)", "OpenBaseKey('CurrentUser', 'Registry64').OpenSubKey('SOFTWARE\CPT-Test\' + `$Key)").Replace("OpenBaseKey('LocalMachine', 'Registry64').CreateSubKey(`$Key)", "OpenBaseKey('CurrentUser', 'Registry64').CreateSubKey('SOFTWARE\CPT-Test\' + `$Key)") }
try {
    foreach ($k in 'smb-signing', 'wintrust', 'tls-legacy', 'ssl-legacy', 'sweet32', 'rc4') {
        $t = @($script:VulnTemplates | Where-Object Key -eq $k)[0]
        $d = & $sandbox $t.Detect; $f = & $sandbox $t.Fix
        if ($d -match 'LocalMachine' -or $f -match 'LocalMachine') { Check "sandbox $k" $false 'the script still writes to HKLM'; continue }
        $a = Invoke-Ps $d; $b = Invoke-Ps $f; $c = Invoke-Ps $d
        Check "template $k round trip: affected -> fix -> not affected" ($a.Code -eq 1 -and $b.Code -in 0, 3010 -and $c.Code -eq 0) "detect $($a.Code) ($($a.Out)); fix $($b.Code) ($($b.Out)); detect $($c.Code) ($($c.Out))"
        Check "template $k fix is safe to run twice" ((Invoke-Ps $f).Code -in 0, 3010)
    }
} finally { Remove-Item -LiteralPath 'HKCU:\SOFTWARE\CPT-Test' -Recurse -Force -ErrorAction SilentlyContinue }
Check 'sandbox key removed' (-not (Test-Path 'HKCU:\SOFTWARE\CPT-Test'))

# Read-only detections on this PC (exit 0 or 1, no error).
foreach ($k in 'unquoted-path', 'smbv1', 'smb-signing', 'tls-legacy') {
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
Check 'run: wrapper says installed only when not affected' ($wrapOk -eq 'Not affected' -and $wrapAff -ne 'Not affected') "ok='$wrapOk' affected='$wrapAff'"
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

# 10. The window.
. (Join-Path $root 'PatchingCore.ps1'); . (Join-Path $root 'SccmCore.ps1')   # real functions again
$script:VulnStatePath = Join-Path $tmp 'vulnerabilities.json'; $script:VulnRunsPath = Join-Path $tmp 'remediation.json'
Remove-Item -LiteralPath $script:VulnStatePath -ErrorAction SilentlyContinue
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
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
    Check 'Vulnerabilities button is on the tab' ($btnVuln.Parent -eq $form -and $btnVuln.Text -eq 'Vulnerabilities (Tenable)...')
    $row = @($script:ExtraButtons | Sort-Object Left)
    $overlap = @(for ($i = 1; $i -lt $row.Count; $i++) { if ($row[$i].Left -lt $row[$i - 1].Right) { $row[$i].Text } })
    Check 'buttons on the row do not overlap' (-not $overlap -and $lblExtra.Left -ge $row[-1].Right) ($overlap -join ', ')
    $host1.Show(); [Windows.Forms.Application]::DoEvents()
    Save-Shot $host1 'tenable-sccm-tab.png'
    $script:Lists = [pscustomobject]@{ Collections = @('All Systems', 'All Servers', 'Pilot - IT Devices'); Apps = @('Mozilla Firefox 146.0', 'VMware Tools 13.0.5'); DPGroups = @('All DPs') }
    $script:VulnNoConfirm = $true
    $script:DialogProbe = {
        param($dlg, $name)
        if ($name -eq 'claudeapi') {
            $dlg.StartPosition = 'Manual'; $dlg.Location = New-Object Drawing.Point(-3000, 0); $dlg.Show(); [Windows.Forms.Application]::DoEvents()
            Check 'Claude API window opens with the model list' ($script:ClaudeDlg.Model.Items.Count -eq 3)
            Save-Shot $dlg 'tenable-claude-api.png'; $dlg.Close(); $dlg.Dispose(); return
        }
        $T = $script:VulnDlg
        $dlg.StartPosition = 'Manual'; $dlg.Location = New-Object Drawing.Point(-3000, 0)
        $dlg.Show(); [Windows.Forms.Application]::DoEvents()
        & $script:VulnLoadReport (Join-Path $data 'tenable-sample.csv'); [Windows.Forms.Application]::DoEvents()
        Check 'dialog: 9 vulnerabilities listed' ($T.Lv.Items.Count -eq 9) "got $($T.Lv.Items.Count)"
        $smb = @($T.Lv.Items | Where-Object { $_.Text -eq '57608' })[0]
        $T.Lv.SelectedItems.Clear(); $smb.Selected = $true; [Windows.Forms.Application]::DoEvents()
        Check 'dialog: detection and fix scripts shown' ($T.Detect.Text -match 'RequireSecuritySignature' -and $T.Fix.Text -match 'Set-RegValue' -and $T.Approve.Enabled)
        $T.TestHere.PerformClick(); [Windows.Forms.Application]::DoEvents()
        Check "dialog: Test detection on this PC ($($T.Note.Text))" ($T.Note.Text -match 'exit [01] =')
        Save-Shot $dlg 'tenable-1-fixes.png'
        $T.Approve.PerformClick(); [Windows.Forms.Application]::DoEvents()
        $smb = @($T.Lv.Items | Where-Object { $_.Text -eq '57608' })[0]   # the list is rebuilt after approval
        Check 'dialog: approval saved' ((Read-VulnState)['57608'].Status -eq 'Approved' -and $smb.SubItems[7].Text -eq 'Approved')
        $tom = @($T.Lv.Items | Where-Object { $_.Text -eq '200001' })[0]; $T.Lv.SelectedItems.Clear(); $tom.Selected = $true; [Windows.Forms.Application]::DoEvents()
        Check 'dialog: app upgrade without a package shows read-only fix' ($T.Fix.ReadOnly)
        $man = @($T.Lv.Items | Where-Object { $_.Text -eq '99999' })[0]; $T.Lv.SelectedItems.Clear(); $man.Selected = $true; [Windows.Forms.Application]::DoEvents()
        [Windows.Forms.Clipboard]::SetText($answer); $T.Paste.PerformClick(); [Windows.Forms.Application]::DoEvents()
        Check 'dialog: pasted answer fills the scripts' ($T.Detect.Text -match 'exit 1' -and $T.Fix.Text -match 'Set-ItemProperty')
        $T.Approve.PerformClick(); [Windows.Forms.Application]::DoEvents()
        Check 'dialog: pasted fix approved as a script from Claude' ((Read-VulnState)['99999'].Fix.Source -eq 'Claude (pasted)' -and (Read-VulnState)['99999'].Fix.Type -eq 'Script')
        & $script:VulnApplyAi '200001' $aiFix
        $tom = @($T.Lv.Items | Where-Object { $_.Text -eq '200001' })[0]; $T.Lv.SelectedItems.Clear(); $tom.Selected = $true; [Windows.Forms.Application]::DoEvents()
        Check 'dialog: Claude fix shown for review (editable, Needs review)' (-not $T.Fix.ReadOnly -and $T.Fix.Text -match 'Set-ItemProperty' -and $T.Action.Text -match 'Claude' -and $tom.SubItems[6].Text -eq 'Needs review' -and $T.Sources.Text -match 'vendor.example.com')
        $T.Lv.SelectedItems.Clear(); foreach ($x in @($T.Lv.Items | Select-Object -First 3)) { $x.Selected = $true }; [Windows.Forms.Application]::DoEvents()
        Check 'dialog: Ask Claude counts the selected rows' ($T.AskAi.Text -eq 'Ask Claude (3)') $T.AskAi.Text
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
        $dlg.Close(); $dlg.Dispose()
    }
    Show-VulnerabilitiesDialog
    Show-ClaudeApiDialog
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
