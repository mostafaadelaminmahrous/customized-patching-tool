# Test-ClientHealth.ps1 - checks for the SCCM client health section and the SCCM Port Checker.
# No SCCM needed: the port checks run against this computer (127.0.0.1 and a local TCP listener),
# the health check runs against this computer (no SCCM client: "Not installed").
# Run with Windows PowerShell 5.1:  powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\tests\Test-ClientHealth.ps1
# Writes tests\results\clienthealth-results.txt, screenshots and sample reports.
$ErrorActionPreference = 'Stop'
# Saved files of this test run go to a temporary folder, not this PC's %ProgramData%\CustomizedPatchingTool.
$env:CPT_DATA = Join-Path $env:TEMP ("cpt-data-" + [IO.Path]::GetFileNameWithoutExtension($PSCommandPath) + "-$PID")
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $PSScriptRoot 'results'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$log = New-Object System.Collections.Generic.List[string]
$fail = 0
function Say([string]$t) { $log.Add($t); Write-Host $t }
function Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
    if ($Ok) { Say "PASS  $Name" } else { $script:fail++; Say "FAIL  $Name  $Detail" }
}
Say "PowerShell $($PSVersionTable.PSVersion) on $([Environment]::OSVersion.VersionString)"

# 1. The new scripts parse.
foreach ($n in 'ClientHealthCore.ps1', 'ClientHealth-GUI.ps1', 'SccmPortChecker.ps1', 'PatchingTool-GUI.ps1', 'ModernUI.ps1') {
    $tok = $null; $err = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root $n), [ref]$tok, [ref]$err)
    Check "parse $n" (-not $err) (($err | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }) -join ' | ')
}
try { [xml](Get-Content -LiteralPath (Join-Path $root 'ModernUI.xaml') -Raw) | Out-Null; Check 'ModernUI.xaml is valid XML' $true } catch { Check 'ModernUI.xaml is valid XML' $false $_.Exception.Message }

. (Join-Path $root 'ClientHealthCore.ps1')

# 2. Host lists.
$l = @(ConvertTo-HostList "WS-FIN-014`r`nws-fin-014`n10.20.5.22, SRV-APP-07; CONTOSO\WS-HR-022`n# comment`n\\SRV-SQL-01`n`nsrv-web.contoso.local  WS-SAL-031$`nHost Name")
Check 'host list: duplicates, separators, DOMAIN\name, \\name, name$' (($l -join '|') -eq 'WS-FIN-014|10.20.5.22|SRV-APP-07|WS-HR-022|SRV-SQL-01|srv-web.contoso.local|WS-SAL-031|Host|Name') ($l -join '|')
$tmp = Join-Path $env:TEMP "cpt-ch-$PID"; New-Item -ItemType Directory -Force -Path $tmp | Out-Null
"Server,Owner`nCM01,IT`n10.10.1.21,IT`n" | Set-Content -LiteralPath (Join-Path $tmp 'a.csv')
"WS-01`nWS-02`n" | Set-Content -LiteralPath (Join-Path $tmp 'b.csv')
"WS-03`r`nWS-04" | Set-Content -LiteralPath (Join-Path $tmp 'c.txt')
Check 'import csv with Server column' ((@(Import-HostListFile (Join-Path $tmp 'a.csv')) -join '|') -eq 'CM01|10.10.1.21') (@(Import-HostListFile (Join-Path $tmp 'a.csv')) -join '|')
Check 'import csv without header' ((@(Import-HostListFile (Join-Path $tmp 'b.csv')) -join '|') -eq 'WS-01|WS-02') (@(Import-HostListFile (Join-Path $tmp 'b.csv')) -join '|')
Check 'import txt' ((@(Import-HostListFile (Join-Path $tmp 'c.txt')) -join '|') -eq 'WS-03|WS-04')
$x = @(Import-HostListFile (Join-Path $PSScriptRoot 'data\hosts-sample.xlsx'))
Check 'import xlsx (DNS Name column)' ($x.Count -ge 3 -and $x -contains 'srv-file-01.contoso.local') ($x -join '|')

# 3. Port scan against this computer: a port that listens, one that does not, ping, RPC/WMI, a name that does not exist.
$listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Any, 0); $listener.Start()
$openPort = $listener.LocalEndpoint.Port
$tmpL = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0); $tmpL.Start(); $closedPort = $tmpL.LocalEndpoint.Port; $tmpL.Stop()
$ports = @(
    [pscustomobject]@{ Key = 'open'; Kind = 'Tcp'; Port = $openPort; Label = "TCP $openPort"; Name = 'Test open'; Purpose = 'Test port that listens' }
    [pscustomobject]@{ Key = 'closed'; Kind = 'Tcp'; Port = $closedPort; Label = "TCP $closedPort"; Name = 'Test closed'; Purpose = 'Test port that nothing listens on' }
    [pscustomobject]@{ Key = '135'; Kind = 'Tcp'; Port = 135; Label = 'TCP 135'; Name = 'RPC'; Purpose = 'RPC endpoint mapper' }
    [pscustomobject]@{ Key = 'RPC'; Kind = 'Wmi'; Port = 0; Label = 'TCP 49152-65535'; Name = 'RPC dynamic'; Purpose = 'RPC dynamic ports' }
    [pscustomobject]@{ Key = 'Ping'; Kind = 'Icmp'; Port = 0; Label = 'ICMP'; Name = 'Ping'; Purpose = 'Ping' }
)
$sw = [Diagnostics.Stopwatch]::StartNew()
$rows = @(Invoke-SccmPortScan @('127.0.0.1', 'no-such-host-cpt.invalid') $ports 1500)
Say "port scan took $([int]$sw.ElapsedMilliseconds) ms"
$me = @($rows | Where-Object Host -eq '127.0.0.1')[0]; $nx = @($rows | Where-Object Host -eq 'no-such-host-cpt.invalid')[0]
Check 'scan: one row per host' ($rows.Count -eq 2)
Check 'scan: listening port is Open' ($me.Ports['open'].Status -eq 'Open') "$($me.Ports['open'].Status) $($me.Ports['open'].Detail)"
Check 'scan: unused port is Closed' ($me.Ports['closed'].Status -eq 'Closed') "$($me.Ports['closed'].Status) $($me.Ports['closed'].Detail)"
Check 'scan: TCP 135 Open' ($me.Ports['135'].Status -eq 'Open') $me.Ports['135'].Detail
Check 'scan: dynamic RPC (WMI) Open' ($me.Ports['RPC'].Status -eq 'Open') $me.Ports['RPC'].Detail
Check 'scan: ping Open' ($me.Ports['Ping'].Status -eq 'Open') $me.Ports['Ping'].Detail
Check 'scan: unknown name not resolved, ports Unknown' (-not $nx.Resolved -and $nx.Ports['open'].Status -eq 'Unknown') "$($nx.Problem)"
Check 'scan: source is this computer' ($me.From -eq $env:COMPUTERNAME)
$v = Get-PortScanVerdict $me $ports
Check 'verdict: 1 closed' ($v.Level -eq 'Bad' -and $v.Text -eq '1 closed') $v.Text
Check 'verdict: not found' ((Get-PortScanVerdict $nx $ports).Level -eq 'Unknown')
$t = New-PortTicketText $rows $ports
Check 'ticket text: closed port with purpose, no open ports' ($t -match "TCP $closedPort\s+Test port that nothing listens on" -and $t -notmatch "TCP $openPort ") $t
$h = New-PortScanHtml $rows $ports 'Contoso' '#1F4E79'
Check 'port report html: closed port, purpose, branding' ($h -match "TCP $closedPort" -and $h -match 'nothing listens on' -and $h -match 'Contoso' -and $h -match 'Developed by Mostafa Adel Amin')
[IO.File]::WriteAllText((Join-Path $out 'sample-port-check.html'), $h)
Check 'csv rows: hosts x ports' (@(ConvertTo-PortScanCsvRows $rows $ports).Count -eq 10)
Check 'server-to-client list has 445, 135, RPC, 2701, 3389, ping' (@('445', '135', 'RPC', '2701', '3389', 'Ping' | Where-Object { @($script:ServerToClientPorts.Key) -notcontains $_ }).Count -eq 0)
Check 'every port has a purpose' (@($script:ServerToClientPorts | Where-Object { -not $_.Purpose }).Count -eq 0)

# 4. Health verdicts.
$now = Get-Date
function New-Raw($o) { $r = [ordered]@{ Host = 'X'; Name = 'X'; IP = '10.0.0.1'; Resolved = $true; Ping = $true; Rpc = $true; WmiError = ''; AccessDenied = $false; ServiceState = 'Running'; ServiceStartMode = 'Auto'; ClientVersion = '5.00.9132.1011'; SiteCode = 'ACM'; ManagingMP = 'CM01'; LastPolicy = $now.AddHours(-2); LastHwInventory = $now.AddDays(-1); CcmWmiOk = $true; RebootPending = $false; DiskFreeGB = 40; DiskFreePercent = 40; MpPing = $true; MpTarget = 'CM01' }; foreach ($k in $o.Keys) { $r[$k] = $o[$k] }; [pscustomobject]$r }
$opt = @{ ExpectedSite = 'ACM'; PolicyDays = 7; Now = $now }
$cases = @(
    @('healthy', @{}, 'Ok', 'Healthy'),
    @('not in DNS', @{ Resolved = $false }, 'Offline', 'Name not found'),
    @('offline', @{ Ping = $false; Rpc = $false }, 'Offline', 'Offline'),
    @('RPC blocked', @{ Rpc = $false }, 'Bad', 'RPC blocked'),
    @('access denied', @{ WmiError = 'Access is denied'; AccessDenied = $true }, 'Bad', 'Access denied'),
    @('not installed', @{ ServiceState = 'Missing' }, 'Bad', 'Not installed'),
    @('stopped', @{ ServiceState = 'Stopped' }, 'Bad', 'Service stopped'),
    @('wrong site', @{ SiteCode = 'OLD' }, 'Bad', 'Wrong site'),
    @('client WMI broken', @{ CcmWmiOk = $false; SiteCode = '' }, 'Bad', 'Client WMI broken'),
    @('stale policy', @{ LastPolicy = $now.AddDays(-12) }, 'Warn', 'Stale policy'),
    @('reboot pending', @{ RebootPending = $true }, 'Warn', 'Reboot pending'),
    @('low disk', @{ DiskFreePercent = 4; DiskFreeGB = 2.1 }, 'Warn', 'Low disk'),
    @('MP not reachable', @{ MpPing = $false }, 'Warn', 'MP not reachable')
)
$items = New-Object System.Collections.Generic.List[object]
$i = 0
foreach ($c in $cases) {
    $r = New-Raw $c[1]; $r.Name = 'WS-TEST-{0:D2}' -f (++$i); $r.Host = $r.Name
    $vv = Get-ClientHealthVerdict $r $opt
    Check "health: $($c[0]) -> $($c[2]) / $($c[3])" ($vv.Level -eq $c[2] -and $vv.Status -eq $c[3]) "$($vv.Level) / $($vv.Status)"
    $items.Add([pscustomobject]@{ Raw = $r; Verdict = $vv })
}
$two = Get-ClientHealthVerdict (New-Raw @{ ServiceState = 'Stopped'; RebootPending = $true }) $opt
Check 'health: broken wins over warning, both listed' ($two.Status -eq 'Service stopped' -and @($two.Issues).Count -eq 2 -and $two.Action -eq 'StartService')
$hh = New-HealthHtml $items.ToArray() 'Contoso'
Check 'health report html' ($hh -match 'Wrong site' -and $hh -match 'Healthy 1' -and $hh -match 'Developed by Mostafa Adel Amin')
[IO.File]::WriteAllText((Join-Path $out 'sample-client-health.html'), $hh)
Check 'health csv rows' (@(ConvertTo-HealthCsvRows $items.ToArray()).Count -eq $cases.Count)

# 5. Real health check of this computer over WMI (no SCCM client here).
$sw = [Diagnostics.Stopwatch]::StartNew()
$raw = Get-ClientHealthRaw $env:COMPUTERNAME $null 30
$vr = Get-ClientHealthVerdict $raw @{}
Say "health of $env:COMPUTERNAME in $([int]$sw.ElapsedMilliseconds) ms: $($vr.Status) | OS $($raw.Os) | service '$($raw.ServiceState)' | disk $($raw.DiskFreePercent)% | error '$($raw.WmiError)'"
Check 'health: this computer resolves, answers RPC and WMI' ($raw.Resolved -and $raw.Rpc -and -not $raw.WmiError -and $raw.Os) $raw.WmiError
Check 'health: SCCM client state read' ($raw.ServiceState -ne '') $raw.ServiceState
if ($raw.ServiceState -eq 'Missing') { Check 'health: no client here -> Not installed' ($vr.Status -eq 'Not installed') $vr.Status }

# 6. SCCM Port Checker (client side): functions, command line, window.
$pc = Join-Path $root 'SccmPortChecker.ps1'
$sv = @(& { . $pc; ConvertTo-ServerList "CM01`nhttp://cm02.contoso.local/sms_mp`n10.10.1.21;CM01" })
Check 'port checker: server list (dedupe, URL)' (($sv -join '|') -eq 'CM01|cm02.contoso.local|10.10.1.21') ($sv -join '|')
$ports2 = @(& { . $pc; $script:ClientPorts })
Check 'port checker: client ports 80, 443, 10123, 8530, 8531, 445, 135, ping' (($ports2.Key -join ',') -eq '80,443,10123,8530,8531,445,135,Ping') ($ports2.Key -join ',')
Check 'port checker: every port has role and purpose' (@($ports2 | Where-Object { -not $_.Role -or -not $_.Purpose }).Count -eq 0)
"Server`n127.0.0.1`nno-such-host-cpt.invalid" | Set-Content -LiteralPath (Join-Path $tmp 'servers.csv')
$cli = Join-Path $out 'portchecker-cli'; New-Item -ItemType Directory -Force -Path $cli | Out-Null
Get-ChildItem -LiteralPath $cli -File | Remove-Item -Force
$p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$pc`" -ServerFile `"$(Join-Path $tmp 'servers.csv')`" -NoGui -NoDomainController -OutFolder `"$cli`" -Ports 135,445,10123" -Wait -PassThru -NoNewWindow
$html = @(Get-ChildItem -LiteralPath $cli -Filter *.html)[0]
Check 'port checker CLI: exit 1 (10123 closed here)' ($p.ExitCode -eq 1) "exit $($p.ExitCode)"
Check 'port checker CLI: html, csv and txt saved' ($html -and @(Get-ChildItem -LiteralPath $cli -Filter *.csv).Count -eq 1 -and @(Get-ChildItem -LiteralPath $cli -Filter *.txt).Count -eq 1)
if ($html) {
    $hc = Get-Content -LiteralPath $html.FullName -Raw
    Check 'port checker report: server, IP, closed port and purpose' ($hc -match '127\.0\.0\.1' -and $hc -match 'TCP 10123' -and $hc -match 'Client notification' -and $hc -match $env:COMPUTERNAME)
    Check 'port checker report: unknown server reported' ($hc -match 'no-such-host-cpt\.invalid' -and $hc -match 'not found in DNS|DNS lookup')
    $csv = @(Import-Csv -LiteralPath (@(Get-ChildItem -LiteralPath $cli -Filter *.csv)[0].FullName))
    Check 'port checker csv: 2 servers x 3 ports' ($csv.Count -eq 6 -and @($csv | Where-Object { $_.Destination -eq '127.0.0.1' -and $_.Port -eq 'TCP 135' -and $_.Status -eq 'Open' }).Count -eq 1)
    $txt = Get-Content -LiteralPath (@(Get-ChildItem -LiteralPath $cli -Filter *.txt)[0].FullName) -Raw
    Check 'port checker ticket text' ($txt -match 'TCP 10123' -and $txt -match '127\.0\.0\.1' -and $txt -notmatch 'TCP 135 ')
}
$env:SPT_TEST = 'portchecker'; $env:SPT_SHOT = Join-Path $out 'portchecker-window.png'
try {
    & $pc -Servers '127.0.0.1', 'localhost' -OutFolder $cli -NoDomainController
    $g = $global:SptPortChecker
    Check 'port checker window: checked 2 servers' ($g -and @($g.Rows | Select-Object -ExpandProperty Server -Unique).Count -eq 2) "$($g.Summary)"
    Check 'port checker window: closed ports shown red' ($g.ClosedRed -ge 1) "red rows $($g.ClosedRed)"
    Check 'port checker window: screenshot' (Test-Path -LiteralPath $env:SPT_SHOT)
} catch { $script:fail++; Say "FAIL  port checker window: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)" }
$env:SPT_TEST = ''; $env:SPT_SHOT = ''


# 6a. Port check from several SCCM servers: the ticket and the report name every source.
$p445 = @($script:ServerToClientPorts | Where-Object { $_.Key -in '445', '135' })
$two = @(
    [pscustomobject]@{ Host = 'WS-1'; Name = 'WS-1'; IP = '10.0.0.1'; Resolved = $true; Problem = ''; From = 'CM01'; FromIP = '10.10.1.20'; Ports = @{ '445' = @{ Status = 'Closed'; Detail = 'No answer' }; '135' = @{ Status = 'Open' } } }
    [pscustomobject]@{ Host = 'WS-1'; Name = 'WS-1'; IP = '10.0.0.1'; Resolved = $true; Problem = ''; From = 'DP02'; FromIP = '10.10.2.30'; Ports = @{ '445' = @{ Status = 'Closed'; Detail = 'No answer' }; '135' = @{ Status = 'Open' } } }
)
$tt2 = New-PortTicketText $two $p445
Check 'several servers: ticket names both sources' ($tt2 -match 'from the SCCM servers' -and $tt2 -match 'CM01\s+10\.10\.1\.20' -and $tt2 -match 'DP02\s+10\.10\.2\.30') $tt2
$h2 = New-PortScanHtml $two $p445
Check 'several servers: report has a From column' ($h2 -match '<th>From</th>' -and $h2 -match 'DP02')

# 6b. All agents from SCCM: verdicts from SMS_CombinedDeviceResources + SMS_CH_ClientSummary rows.
$now = (Get-Date).Date.AddHours(12)   # sample data relative to today (the window compares with the clock)
$dev = @(
    [pscustomobject]@{ ResourceID = 1; Name = 'WS-OK-01'; IsClient = 1; ClientActiveStatus = 1; ClientCheckPass = 1; ClientVersion = '5.0.9132.1000'; LastActiveTime = $now.AddHours(-2); LastPolicyRequest = $now.AddHours(-3); LastHardwareScan = $now.AddDays(-2); CNIsOnline = $true; LastMPServerName = 'CM01.contoso.local'; DeviceOS = 'Microsoft Windows NT Workstation 10.0' }
    [pscustomobject]@{ ResourceID = 2; Name = 'WS-NOAGENT'; IsClient = 0; ClientActiveStatus = $null; ClientCheckPass = $null; ClientVersion = ''; DeviceOS = '' }
    [pscustomobject]@{ ResourceID = 3; Name = 'WS-INACTIVE'; IsClient = 1; ClientActiveStatus = 0; ClientCheckPass = 1; ClientVersion = '5.0.9132.1000'; LastActiveTime = $now.AddDays(-40); LastPolicyRequest = $now.AddDays(-40); LastHardwareScan = $now.AddDays(-41); CNIsOnline = $false }
    [pscustomobject]@{ ResourceID = 4; Name = 'SRV-CHKFAIL'; IsClient = 1; ClientActiveStatus = 1; ClientCheckPass = 2; ClientVersion = '5.0.9132.1000'; LastPolicyRequest = $now.AddHours(-5); LastHardwareScan = $now.AddDays(-1) }
    [pscustomobject]@{ ResourceID = 5; Name = 'WS-OLDVER'; IsClient = 1; ClientActiveStatus = 1; ClientCheckPass = 1; ClientVersion = '5.0.9068.1008'; LastPolicyRequest = $now.AddHours(-5); LastHardwareScan = $now.AddDays(-1) }
    [pscustomobject]@{ ResourceID = 6; Name = 'WS-STALE'; IsClient = 1; ClientActiveStatus = 1; ClientCheckPass = 1; ClientVersion = '5.0.9132.1000'; LastPolicyRequest = $now.AddDays(-12); LastHardwareScan = $now.AddDays(-30) }
    [pscustomobject]@{ ResourceID = 7; Name = 'WS-EVALFAIL'; IsClient = 1; ClientActiveStatus = 1; ClientCheckPass = $null; ClientVersion = '5.0.9132.1000'; LastPolicyRequest = $now.AddHours(-4).ToString('yyyy-MM-dd HH:mm:ss'); LastHardwareScan = $now.AddDays(-1) }
)
$sum = @([pscustomobject]@{ ResourceID = 7; LastHealthEvaluationResult = 3; ClientStateDescription = 'Active/Fail' })
$ar = @(ConvertTo-SccmAgentRows ([pscustomobject]@{ Devices = $dev; Summary = $sum }) @{ PolicyDays = 7; InventoryDays = 14; Now = $now })
$by = @{}; foreach ($r in $ar) { $by[$r.Name] = $r }
Check 'agents: healthy' ($by['WS-OK-01'].Level -eq 'Ok' -and $by['WS-OK-01'].Status -eq 'Healthy' -and $by['WS-OK-01'].Online -eq 'Yes') "$($by['WS-OK-01'].Status)"
Check 'agents: no agent' ($by['WS-NOAGENT'].Level -eq 'Bad' -and $by['WS-NOAGENT'].Status -eq 'No agent' -and $by['WS-NOAGENT'].Active -eq '-') "$($by['WS-NOAGENT'].Status)"
Check 'agents: inactive (+ stale)' ($by['WS-INACTIVE'].Status -eq 'Inactive' -and $by['WS-INACTIVE'].Level -eq 'Bad' -and @($by['WS-INACTIVE'].Issues).Count -ge 2) "$(@($by['WS-INACTIVE'].Issues | ForEach-Object Status) -join ',')"
Check 'agents: client check failed' ($by['SRV-CHKFAIL'].Status -eq 'Health check failed' -and $by['SRV-CHKFAIL'].ClientCheck -eq 'Failed') "$($by['SRV-CHKFAIL'].Status)"
Check 'agents: ccmeval failed from the health summary' ($by['WS-EVALFAIL'].Status -eq 'Health check failed' -and $by['WS-EVALFAIL'].HealthState -eq 'Active/Fail') "$($by['WS-EVALFAIL'].Status)"
Check 'agents: old version against the newest in the site' ($by['WS-OLDVER'].Status -eq 'Old agent version' -and $by['WS-OLDVER'].Level -eq 'Warn') "$($by['WS-OLDVER'].Status)"
Check 'agents: stale policy and inventory' ((@($by['WS-STALE'].Issues | ForEach-Object Status) -join ',') -eq 'Stale policy,Stale inventory') "$(@($by['WS-STALE'].Issues | ForEach-Object Status) -join ',')"
$cnt = Get-SccmAgentCounts $ar
Check 'agents: counts' ($cnt.Total -eq 7 -and $cnt.Healthy -eq 1 -and $cnt.NoAgent -eq 1 -and $cnt.Inactive -eq 1 -and $cnt.CheckFailed -eq 2 -and $cnt.OldVersion -eq 1) ($cnt | Out-String)
$ah = New-AgentHtml $ar 'site PS1 (CM01)' 'Contoso' '#1F4E79'
Check 'agents: html report' ($ah -match 'SCCM agent health report' -and $ah -match 'WS-NOAGENT' -and $ah -match 'Healthy 1')
[IO.File]::WriteAllText((Join-Path $out 'sample-agent-health.html'), $ah)
Check 'agents: csv rows' (@(ConvertTo-AgentCsvRows $ar).Count -eq 7)
try { Get-SccmAgentRaw '' | Out-Null; Check 'agents: empty server refused' $false } catch { Check 'agents: empty server refused' ($_.Exception.Message -match 'site server') $_.Exception.Message }
$agentRaw = [pscustomobject]@{ Server = 'CM01'; SiteCode = 'PS1'; Collection = ''; Devices = $dev; Summary = $sum }

# 7. The client health section, built inside a window like the main window does, with sample data.
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()
function Save-Shot($ctl, [string]$name) {
    $bmp = New-Object Drawing.Bitmap($ctl.Width, $ctl.Height)
    $ctl.DrawToBitmap($bmp, (New-Object Drawing.Rectangle(0, 0, $ctl.Width, $ctl.Height)))
    $bmp.Save((Join-Path $out $name), [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose(); Say "screenshot $name"
}
$f = New-Object Windows.Forms.Form -Property @{ Size = New-Object Drawing.Size(1260, 780); StartPosition = 'Manual'; Location = New-Object Drawing.Point(-3000, 0); ShowInTaskbar = $false; Font = New-Object Drawing.Font('Segoe UI', 9) }
$tabs = New-Object Windows.Forms.TabControl -Property @{ Dock = 'Fill' }
$pg = New-Object Windows.Forms.TabPage -Property @{ Text = '3. SCCM client health' }
$tabs.TabPages.Add($pg); $f.Controls.Add($tabs)
try {
    $m = New-Module -Name TestHealth -ArgumentList (Join-Path $root 'ClientHealth-GUI.ps1'), $pg -ScriptBlock { param($Path, $Page) . $Path -HostPage $Page }
    Check 'section builds inside a tab page' ($pg.Controls.Count -ge 1)
    $f.Show(); [Windows.Forms.Application]::DoEvents()
    $srv = @($script:ServerToClientPorts)
    $prow = @(
        [pscustomobject]@{ Host = 'WS-FIN-014'; Name = 'WS-FIN-014'; IP = '10.20.4.14'; Resolved = $true; Problem = ''; From = 'CM01'; FromIP = '10.10.1.20'; Ports = @{ '445' = @{ Status = 'Open' }; '135' = @{ Status = 'Open' }; 'RPC' = @{ Status = 'Open' }; '2701' = @{ Status = 'Open' }; '3389' = @{ Status = 'Open' }; '5985' = @{ Status = 'Open' }; 'Ping' = @{ Status = 'Open' } } }
        [pscustomobject]@{ Host = 'WS-HR-022'; Name = 'WS-HR-022'; IP = '10.20.5.22'; Resolved = $true; Problem = ''; From = 'CM01'; FromIP = '10.10.1.20'; Ports = @{ '445' = @{ Status = 'Closed'; Detail = 'No answer' }; '135' = @{ Status = 'Closed'; Detail = 'No answer' }; 'RPC' = @{ Status = 'Closed'; Detail = 'Not tested: TCP 135 is closed' }; '2701' = @{ Status = 'Open' }; '3389' = @{ Status = 'Open' }; '5985' = @{ Status = 'Closed'; Detail = 'Refused' }; 'Ping' = @{ Status = 'Open' } } }
        [pscustomobject]@{ Host = 'WS-SAL-031'; Name = 'WS-SAL-031'; IP = '10.20.3.31'; Resolved = $true; Problem = ''; From = 'CM01'; FromIP = '10.10.1.20'; Ports = @{ '445' = @{ Status = 'Closed' }; '135' = @{ Status = 'Closed' }; 'RPC' = @{ Status = 'Closed' }; '2701' = @{ Status = 'Closed' }; '3389' = @{ Status = 'Closed' }; '5985' = @{ Status = 'Closed' }; 'Ping' = @{ Status = 'Closed' } } }
    )
    $dp = @($srv | Where-Object Default)
    & $m { param($a, $b, $c, $d) Show-ChSample $a $b $c $d } $items.ToArray() $prow $dp $agentRaw
    [Windows.Forms.Application]::DoEvents()
    $ag = & $m { $agGrid }
    Check 'agents tab opens first' ((& $m { $chTabs.SelectedIndex }) -eq 0)
    Check 'agents grid: problems only by default (6 of 7), problems first in red' ($ag.Rows.Count -eq 6 -and $ag.Rows[0].Cells['Status'].Style.BackColor.ToArgb() -eq [Drawing.Color]::FromArgb(196, 43, 28).ToArgb()) "$($ag.Rows.Count)"
    Save-Shot $f 'clienthealth-agents.png'
    & $m { $agChkProblems.Checked = $false }; [Windows.Forms.Application]::DoEvents()
    Check 'agents grid: all 7 when problems only is off' ($ag.Rows.Count -eq 7)
    & $m { $agTxtFind.Text = 'SRV' }; [Windows.Forms.Application]::DoEvents()
    Check 'agents grid: find filters' ($ag.Rows.Count -eq 1) "$($ag.Rows.Count)"
    & $m { $agTxtFind.Text = ''; $agBtnPorts.PerformClick() }; [Windows.Forms.Application]::DoEvents()
    Check 'agents: "Port check these" fills the port tab with the problem machines' ((& $m { $chTabs.SelectedIndex }) -eq 2 -and (@(ConvertTo-HostList (& $m { $ptTxtHosts.Text })).Count -eq 6))
    & $m { Select-ChTab 'Live' }; [Windows.Forms.Application]::DoEvents()
    Check 'Select-ChTab Live' ((& $m { $chTabs.SelectedIndex }) -eq 1)
    $hg = & $m { $chGrid }; $pgd = & $m { $ptGrid }; $tt = & $m { $ptTxtTicket.Text }
    Check 'health grid: one row per machine' ($hg.Rows.Count -eq $cases.Count) "$($hg.Rows.Count)"
    Check 'health grid: broken first, red status' ($hg.Rows[0].Cells['Status'].Style.BackColor.ToArgb() -eq [Drawing.Color]::FromArgb(196, 43, 28).ToArgb()) "$($hg.Rows[0].Cells['Status'].Value)"
    Save-Shot $f 'clienthealth-health.png'
    & $m { $chTabs.SelectedTab = $tabPorts }; [Windows.Forms.Application]::DoEvents()
    Check 'port grid: one row per client, a column per port' ($pgd.Rows.Count -eq 3 -and $pgd.Columns.Count -eq ($dp.Count + 3)) "$($pgd.Rows.Count) rows, $($pgd.Columns.Count) cols"
    Check 'port grid: closed port red' ($pgd.Rows[1].Cells['P_445'].Style.BackColor.ToArgb() -eq [Drawing.Color]::FromArgb(196, 43, 28).ToArgb())
    Check 'ticket text: WS-HR-022 445 and 135, not the offline machine' ($tt -match 'WS-HR-022\s+10\.20\.5\.22\s+TCP 445' -and $tt -match 'TCP 135' -and $tt -notmatch 'WS-SAL-031') $tt
    Save-Shot $f 'clienthealth-ports.png'
    & $m { $ptChkClosed.Checked = $true }; [Windows.Forms.Application]::DoEvents()
    Check 'closed only hides the all-open client' ($pgd.Rows.Count -eq 2)
} catch {
    $script:fail++; Say "FAIL  section GUI: $($_.Exception.Message) at $($_.InvocationInfo.ScriptName):$($_.InvocationInfo.ScriptLineNumber)"
} finally { try { $f.Close() } catch { } }

# 8. The standalone SCCM to Agent Port Checker (its own modern window, port check only).
try {
    $env:SPT_TEST = 'clienthealth'
    $m2 = New-Module -Name TestAgentPorts -ArgumentList (Join-Path $root 'ClientHealth-GUI.ps1') -ScriptBlock { param($Path) . $Path -PortsOnly }
    $w2 = & $m2 { $chWin }
    Check 'agent port checker: modern (WPF) window' ($w2 -is [Windows.Window])
    Check 'agent port checker: own title' ($w2.Title -eq 'SCCM to Agent Port Checker') $w2.Title
    & $m2 { $El.ServerBox.Text = "CM01`r`n10.10.1.21`r`nDP02.contoso.local"; $El.HostBox.Text = "WS-FIN-014`r`n10.20.5.22" }
    Check 'agent port checker: several SCCM servers' (@(ConvertTo-HostList (& $m2 { $El.ServerBox.Text })).Count -eq 3)
    Check 'agent port checker: agent count' ((& $m2 { $El.CountText.Text }) -eq '2 agents') (& $m2 { $El.CountText.Text })
    & $m2 { param($r, $p) Show-PtSample $r $p } $prow $dp
    $g2 = & $m2 { $El.Results }; $it2 = @($g2.ItemsSource)
    Check 'agent port checker: one row per agent, a column per port' ($it2.Count -eq 3 -and $g2.Columns.Count -eq ($dp.Count + 3)) "$($it2.Count) rows, $($g2.Columns.Count) cols"
    Check 'agent port checker: closed port red' ($it2[1].Name -eq 'WS-HR-022' -and $it2[1].S_445 -eq 'Closed' -and $it2[1].B_445 -eq '#C42B1C') "$($it2[1].Name) $($it2[1].S_445) $($it2[1].B_445)"
    Check 'agent port checker: ticket text' ((& $m2 { $El.TicketBox.Text }) -match 'WS-HR-022\s+10\.20\.5\.22\s+TCP 445')
    & $m2 { $El.ChkClosed.IsChecked = $true; Show-PtRows }
    Check 'agent port checker: closed only hides the all-open agent' (@($g2.ItemsSource).Count -eq 2)
    $w2.WindowStartupLocation = 'Manual'; $w2.Left = -4000; $w2.Top = 0; $w2.ShowInTaskbar = $false; $w2.Show()
    $shot2 = Join-Path $out 'agent-portchecker-window.png'
    & $m2 { param($p) Save-ApShot $p } $shot2
    Check 'agent port checker: screenshot' (Test-Path -LiteralPath $shot2)
    $w2.Close()
} catch { $script:fail++; Say "FAIL  agent port checker: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)" } finally { $env:SPT_TEST = '' }
# 9. The two small tools also work from a folder of their own (the files shipped as separate zips).
try {
    $solo1 = Join-Path $tmp 'solo-agent-to-sccm'; New-Item -ItemType Directory -Force -Path $solo1 | Out-Null
    foreach ($n in 'SccmPortChecker.ps1', 'SccmPortChecker.cmd') { Copy-Item -LiteralPath (Join-Path $root $n) -Destination $solo1 }
    $cli2 = Join-Path $solo1 'out'; New-Item -ItemType Directory -Force -Path $cli2 | Out-Null
    $p = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $solo1 'SccmPortChecker.ps1')`" -Servers 127.0.0.1 -NoGui -NoDomainController -OutFolder `"$cli2`" -Ports 135,10123" -Wait -PassThru -NoNewWindow
    Check 'own folder: agent to SCCM checker runs alone' ($p.ExitCode -eq 1 -and @(Get-ChildItem -LiteralPath $cli2 -Filter *.html).Count -eq 1) "exit $($p.ExitCode)"
    $solo2 = Join-Path $tmp 'solo-sccm-to-agent'; New-Item -ItemType Directory -Force -Path $solo2 | Out-Null
    foreach ($n in 'SccmToAgentPortChecker.cmd', 'ClientHealth-GUI.ps1', 'ClientHealthCore.ps1', 'StartupCheck.ps1', 'Branding.ps1', 'CptNative.dll') { Copy-Item -LiteralPath (Join-Path $root $n) -Destination $solo2 }
    $env:SPT_TEST = 'clienthealth'
    try { & $m2 { $script:InstanceMutex.ReleaseMutex(); $script:InstanceMutex.Dispose() } } catch { }   # section 8 holds the one-window lock
    $m3 = New-Module -Name TestSoloPorts -ArgumentList (Join-Path $solo2 'ClientHealth-GUI.ps1') -ScriptBlock { param($Path) . $Path -PortsOnly }
    Check 'own folder: SCCM to agent checker opens alone' ((& $m3 { $chWin.Title }) -eq 'SCCM to Agent Port Checker' -and (& $m3 { $El.PortPanel.Children.Count }) -ge 7) "$(& $m3 { $chWin.Title })"
    try { (& $m3 { $chWin }).Close() } catch { }
} catch { $script:fail++; Say "FAIL  own folder: $($_.Exception.Message)" } finally { $env:SPT_TEST = '' }

$listener.Stop()
Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue

Say ''
Say $(if ($fail) { "RESULT: $fail check(s) failed" } else { 'RESULT: all checks passed' })
$log | Set-Content -LiteralPath (Join-Path $out 'clienthealth-results.txt') -Encoding UTF8
exit [int]($fail -gt 0)
