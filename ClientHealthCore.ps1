# ClientHealthCore.ps1 - engine for the "SCCM client health" window (ClientHealth-GUI.ps1).
# No windows here, so the tests and background runspaces can dot-source it.
#
#   SCCM client health : for each machine, is the SCCM agent installed, running, on the right site,
#                        getting policy, with a healthy WMI? (WMI/CIM over DCOM from this PC)
#   SCCM port check    : from the SCCM server (or this PC) to each client, are the ports SCCM
#                        needs open? Closed ports are listed with what SCCM uses them for, ready
#                        for a firewall ticket.
#
# The ports come from Microsoft Learn, "Ports used in Configuration Manager":
# https://learn.microsoft.com/en-us/mem/configmgr/core/plan-design/hierarchy/ports
# The client-side check (client -> server) is the separate one-file tool SccmPortChecker.ps1.

# ---------------------------------------------------------------- ports: SCCM server -> client
# Key is what the grid column shows. Kind: Tcp, Icmp, or Wmi (RPC 135 + the dynamic RPC range,
# tested with a real WMI call, because a range of ports cannot be tested one by one).
$script:ServerToClientPorts = @(
    [pscustomobject]@{ Key = '445';  Kind = 'Tcp';  Port = 445;  Label = 'TCP 445';  Name = 'SMB'; Default = $true
        Purpose = 'SMB: client push installation (copies ccmsetup to ADMIN$) and file copy to the client' }
    [pscustomobject]@{ Key = '135';  Kind = 'Tcp';  Port = 135;  Label = 'TCP 135';  Name = 'RPC endpoint mapper'; Default = $true
        Purpose = 'RPC endpoint mapper: client push installation, WMI, remote tools' }
    [pscustomobject]@{ Key = 'RPC';  Kind = 'Wmi';  Port = 0;    Label = 'TCP 49152-65535'; Name = 'RPC dynamic ports (WMI)'; Default = $true
        Purpose = 'RPC dynamic ports: WMI and DCOM after the endpoint mapper (client push, client health checks)' }
    [pscustomobject]@{ Key = '2701'; Kind = 'Tcp';  Port = 2701; Label = 'TCP 2701'; Name = 'Remote Control'; Default = $true
        Purpose = 'SCCM Remote Control (console Start > Remote Control)' }
    [pscustomobject]@{ Key = '3389'; Kind = 'Tcp';  Port = 3389; Label = 'TCP 3389'; Name = 'RDP / Remote Assistance'; Default = $true
        Purpose = 'Remote Desktop and Remote Assistance started from the SCCM console' }
    [pscustomobject]@{ Key = '5985'; Kind = 'Tcp';  Port = 5985; Label = 'TCP 5985'; Name = 'WinRM'; Default = $true
        Purpose = 'WinRM (PowerShell remoting): remote checks and repairs from the SCCM server' }
    [pscustomobject]@{ Key = '80';   Kind = 'Tcp';  Port = 80;   Label = 'TCP 80';   Name = 'HTTP'; Default = $false
        Purpose = 'HTTP on the client: peer cache source and BranchCache (only if you use them)' }
    [pscustomobject]@{ Key = '443';  Kind = 'Tcp';  Port = 443;  Label = 'TCP 443';  Name = 'HTTPS'; Default = $false
        Purpose = 'HTTPS on the client: peer cache source (only if you use it)' }
    [pscustomobject]@{ Key = 'Ping'; Kind = 'Icmp'; Port = 0;    Label = 'ICMP';     Name = 'Ping'; Default = $true
        Purpose = 'Ping: the console and client push check that the client is online' }
)

# ---------------------------------------------------------------- host list
# Accepts names, FQDNs, DOMAIN\name and IPs, one per line or separated by , ; or spaces.
# Lines starting with # are comments. Duplicates are dropped (case-insensitive).
function ConvertTo-HostList([string]$Text) {
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($line in ($Text -split "`r?`n")) {
        $l = $line.Trim()
        if (-not $l -or $l.StartsWith('#')) { continue }
        foreach ($tok in ($l -split '[,;\s]+')) {
            $t = $tok.Trim().Trim('"', "'").TrimStart('\').TrimEnd('$')
            if ($t -match '\\') { $t = ($t -split '\\')[-1] }
            if (-not $t) { continue }
            if ($t -notmatch '^[A-Za-z0-9][A-Za-z0-9\.\-_]{0,253}$') { continue }   # not a host name or IP (header text, etc.)
            if ($seen.Add($t)) { $out.Add($t) }
        }
    }
    $out.ToArray()
}

# Reads a host list from .txt, .csv or .xlsx. CSV/XLSX: the column named like a host or IP, else the first column.
function Import-HostListFile([string]$Path) {
    if ($Path -match '\.(txt|lst|log)$') { return ConvertTo-HostList (Get-Content -LiteralPath $Path -Raw) }
    $rows = if ($Path -match '\.xlsx$') { @(Import-HostXlsx $Path) } else { @(Import-Csv -LiteralPath $Path) }
    if (-not $rows.Count) {
        # A CSV with one value per line and no header.
        return ConvertTo-HostList (Get-Content -LiteralPath $Path -Raw)
    }
    $cols = @($rows[0].PSObject.Properties.Name)
    $want = 'Name', 'Host', 'Hostname', 'Host Name', 'Computer', 'Computer Name', 'ComputerName', 'Device', 'Device Name', 'Server', 'DNS Name', 'FQDN', 'NetBIOS Name', 'IP', 'IP Address', 'IPAddress', 'IPv4', 'Address'
    $col = @($want | Where-Object { $cols -contains $_ })[0]
    if (-not $col) { $col = $cols[0] }
    $values = @($rows | ForEach-Object { [string]$_.$col })
    # With no matching header name, the "header" itself may be a host (no-header file): keep it.
    if ($want -notcontains $col) { $values = @($col) + $values }
    ConvertTo-HostList ($values -join "`n")
}

# Minimal .xlsx reader (first worksheet, first row = header), no Excel needed.
function Import-HostXlsx([string]$Path) {
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $read = { param($name) $e = $zip.GetEntry($name); if (-not $e) { return $null }; $s = New-Object IO.StreamReader($e.Open()); try { $x = New-Object Xml.XmlDocument; $x.XmlResolver = $null; $x.LoadXml($s.ReadToEnd()); $x } finally { $s.Close() } }
        $strings = @()
        $ss = & $read 'xl/sharedStrings.xml'
        if ($ss) { $strings = @($ss.GetElementsByTagName('si') | ForEach-Object { ($_.GetElementsByTagName('t') | ForEach-Object { $_.InnerText }) -join '' }) }
        $sheetName = @($zip.Entries | Where-Object { $_.FullName -like 'xl/worksheets/sheet*.xml' } | Sort-Object { [int](($_.Name -replace '\D', '') + '0') })[0].FullName
        $sheet = & $read $sheetName
        if (-not $sheet) { throw 'The workbook has no worksheet.' }
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($r in $sheet.GetElementsByTagName('row')) {
            $cells = @{}
            foreach ($c in $r.GetElementsByTagName('c')) {
                $ref = $c.GetAttribute('r') -replace '\d', ''
                $col = 0; foreach ($ch in $ref.ToCharArray()) { $col = $col * 26 + ([int][char]$ch - 64) }
                $v = @($c.GetElementsByTagName('v'))[0]; $is = @($c.GetElementsByTagName('t'))[0]
                $val = if ($c.GetAttribute('t') -eq 's' -and $v) { $strings[[int]$v.InnerText] } elseif ($c.GetAttribute('t') -eq 'inlineStr' -and $is) { $is.InnerText } elseif ($v) { $v.InnerText } else { '' }
                $cells[$col - 1] = [string]$val
            }
            $rows.Add($cells)
        }
        if (-not $rows.Count) { return @() }
        $hdr = $rows[0]; $max = ($hdr.Keys | Measure-Object -Maximum).Maximum
        $names = @(for ($i = 0; $i -le $max; $i++) { $n = [string]$hdr[$i]; if (-not $n) { $n = "Column$($i + 1)" }; $n.Trim() })
        for ($r = 1; $r -lt $rows.Count; $r++) {
            $o = [ordered]@{}
            for ($i = 0; $i -lt $names.Count; $i++) { $o[$names[$i]] = [string]$rows[$r][$i] }
            if (@($o.Values | Where-Object { $_ }).Count) { [pscustomobject]$o }
        }
    } finally { $zip.Dispose() }
}

# ---------------------------------------------------------------- port scan (self-contained block)
# Runs here or, with Invoke-Command, on the SCCM server, so it must not use anything outside itself.
# All TCP connects of a batch start at once and are collected after the timeout, so 50 hosts x 8
# ports take about one timeout, not 400.
# Returns one object per host: Host, IP, Resolved, Ports (hashtable Key -> @{ Status; Detail }), From.
$script:PortScanBlock = {
    param([string[]]$Hosts, $Ports, [int]$TimeoutMs = 2000, [int]$WmiTimeoutSec = 20)
    $from = "$env:COMPUTERNAME"
    try { $fromIp = @([Net.Dns]::GetHostAddresses($env:COMPUTERNAME) | Where-Object { $_.AddressFamily -eq 'InterNetwork' -and -not [Net.IPAddress]::IsLoopback($_) })[0].IPAddressToString } catch { $fromIp = '' }
    $res = [ordered]@{}
    # 1. Name -> IP (async, so a bad name does not block the others).
    $dns = @{}
    foreach ($h in $Hosts) { $dns[$h] = [Net.Dns]::BeginGetHostAddresses($h, $null, $null) }
    $deadline = [DateTime]::UtcNow.AddMilliseconds([Math]::Max(3000, $TimeoutMs * 2))
    foreach ($h in $Hosts) {
        $ip = ''; $ok = $false; $why = ''
        $ar = $dns[$h]
        $left = [int]([Math]::Max(0, ($deadline - [DateTime]::UtcNow).TotalMilliseconds))
        if ($ar.AsyncWaitHandle.WaitOne($left)) {
            try {
                $a = @([Net.Dns]::EndGetHostAddresses($ar) | Where-Object { $_.AddressFamily -eq 'InterNetwork' })
                if ($a.Count) { $ip = $a[0].IPAddressToString; $ok = $true } else { $why = 'No IPv4 address' }
            } catch { $why = 'Name not found in DNS' }
        } else { $why = 'DNS lookup timed out' }
        $name = $h
        if ($h -match '^\d{1,3}(\.\d{1,3}){3}$') {
            $ip = $h; $ok = $true
            try { $name = ([Net.Dns]::GetHostEntry($h).HostName -split '\.')[0].ToUpperInvariant() } catch { $name = $h }
        }
        $res[$h] = [pscustomobject]@{ Host = $h; Name = $name; IP = $ip; Resolved = $ok; Problem = $why; From = $from; FromIP = $fromIp; Ports = @{} }
    }
    $targets = @($res.Values | Where-Object Resolved)
    # 2. TCP connects, all at once.
    $pending = New-Object System.Collections.Generic.List[object]
    foreach ($t in $targets) {
        foreach ($p in @($Ports | Where-Object Kind -eq 'Tcp')) {
            $c = New-Object Net.Sockets.TcpClient
            try { $ar = $c.BeginConnect($t.IP, [int]$p.Port, $null, $null); $pending.Add(@($t, $p, $c, $ar)) }
            catch { $t.Ports[$p.Key] = @{ Status = 'Closed'; Detail = $_.Exception.InnerException.Message }; $c.Close() }
        }
    }
    # 3. Pings, all at once (each Ping object sends one).
    $pings = New-Object System.Collections.Generic.List[object]
    if (@($Ports | Where-Object Kind -eq 'Icmp').Count) {
        foreach ($t in $targets) { $pg = New-Object Net.NetworkInformation.Ping; $pings.Add(@($t, $pg, $pg.SendPingAsync($t.IP, $TimeoutMs))) }
    }
    $deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMs)
    foreach ($x in $pending) {
        $t, $p, $c, $ar = $x
        $left = [int]([Math]::Max(0, ($deadline - [DateTime]::UtcNow).TotalMilliseconds))
        if ($ar.AsyncWaitHandle.WaitOne($left)) {
            try { $c.EndConnect($ar); $t.Ports[$p.Key] = @{ Status = 'Open'; Detail = 'Connected' } }
            catch {
                $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
                $d = if ($e -is [Net.Sockets.SocketException] -and $e.SocketErrorCode -eq 'ConnectionRefused') { 'Refused: nothing listens on this port, or a firewall rejects it' } else { $e.Message }
                $t.Ports[$p.Key] = @{ Status = 'Closed'; Detail = $d }
            }
        } else { $t.Ports[$p.Key] = @{ Status = 'Closed'; Detail = 'No answer: blocked by a firewall (or the machine is off)' } }
        $c.Close()
    }
    foreach ($x in $pings) {
        $t, $pg, $task = $x
        try {
            [void]$task.Wait($TimeoutMs + 1000)
            $ok = $task.IsCompleted -and -not $task.IsFaulted -and $task.Result.Status -eq 'Success'
            $t.Ports['Ping'] = @{ Status = $(if ($ok) { 'Open' } else { 'Closed' }); Detail = $(if ($ok) { "Reply in $($task.Result.RoundtripTime) ms" } else { 'No reply' }) }
        } catch { $t.Ports['Ping'] = @{ Status = 'Closed'; Detail = 'No reply' } }
        $pg.Dispose()
    }
    # 4. Dynamic RPC: a real WMI call (only where 135 answered; WMI jobs run in parallel).
    if (@($Ports | Where-Object Kind -eq 'Wmi').Count) {
        $jobs = @{}
        foreach ($t in $targets) {
            $epm = $t.Ports['135']
            if ($epm -and $epm.Status -ne 'Open') { $t.Ports['RPC'] = @{ Status = 'Closed'; Detail = 'Not tested: TCP 135 is closed' }; continue }
            try { $jobs[$t.Host] = Get-WmiObject -Class Win32_OperatingSystem -ComputerName $t.IP -AsJob -ErrorAction Stop }
            catch { $t.Ports['RPC'] = @{ Status = 'Closed'; Detail = $_.Exception.Message } }
        }
        if ($jobs.Count) { [void](Wait-Job -Job @($jobs.Values) -Timeout $WmiTimeoutSec) }
        foreach ($h in @($jobs.Keys)) {
            $j = $jobs[$h]; $t = $res[$h]
            if ($j.State -eq 'Completed' -and -not $j.ChildJobs[0].Error.Count) { $t.Ports['RPC'] = @{ Status = 'Open'; Detail = 'WMI answered' } }
            elseif ($j.State -in 'Running', 'NotStarted') { $t.Ports['RPC'] = @{ Status = 'Closed'; Detail = 'No answer from WMI: dynamic RPC ports blocked' } }
            else {
                $err = (@($j.ChildJobs[0].Error) + @($j.ChildJobs[0].JobStateInfo.Reason) | Where-Object { $_ } | Select-Object -First 1)
                $msg = "$err"
                if ($msg -match 'denied|0x80070005') { $t.Ports['RPC'] = @{ Status = 'Open'; Detail = 'Ports open (WMI answered "access denied": the account has no rights there)' } }
                elseif ($msg -match 'RPC server is unavailable|0x800706BA') { $t.Ports['RPC'] = @{ Status = 'Closed'; Detail = 'RPC server unavailable: dynamic RPC ports blocked' } }
                else { $t.Ports['RPC'] = @{ Status = 'Closed'; Detail = $(if ($msg) { $msg } else { 'WMI call failed' }) } }
            }
            Remove-Job -Job $j -Force -ErrorAction SilentlyContinue
        }
    }
    foreach ($t in @($res.Values | Where-Object { -not $_.Resolved })) {
        foreach ($p in $Ports) { $t.Ports[$p.Key] = @{ Status = 'Unknown'; Detail = $t.Problem } }
    }
    @($res.Values)
}

# Runs the scan here or on another computer (the SCCM server) with PowerShell remoting.
# $Session: an open PSSession to run it there; $null runs it on this computer.
function Invoke-SccmPortScan([string[]]$Hosts, $Ports, [int]$TimeoutMs = 2000, $Session = $null) {
    # Plain objects, so they cross a remoting session unchanged.
    $p = @($Ports | ForEach-Object { [pscustomobject]@{ Key = $_.Key; Kind = $_.Kind; Port = $_.Port } })
    $rows = if ($Session) { Invoke-Command -Session $Session -ScriptBlock $script:PortScanBlock -ArgumentList $Hosts, $p, $TimeoutMs }
            else { & $script:PortScanBlock $Hosts $p $TimeoutMs }
    foreach ($r in @($rows)) {
        # Ports hashtable comes back as a hashtable locally and as a deserialized one remotely; normalize.
        $h = @{}
        foreach ($k in @($r.Ports.Keys)) { $v = $r.Ports[$k]; $h[[string]$k] = @{ Status = [string]$v.Status; Detail = [string]$v.Detail } }
        [pscustomobject]@{ Host = [string]$r.Host; Name = [string]$r.Name; IP = [string]$r.IP; Resolved = [bool]$r.Resolved; Problem = [string]$r.Problem; From = [string]$r.From; FromIP = [string]$r.FromIP; Ports = $h }
    }
}

# Summary per host for the grid: All open / n closed / Offline / Name not found.
function Get-PortScanVerdict($Row, $Ports) {
    if (-not $Row.Resolved) { return [pscustomobject]@{ Text = $Row.Problem; Level = 'Unknown'; Closed = @() } }
    $closed = @($Ports | Where-Object { $Row.Ports[$_.Key] -and $Row.Ports[$_.Key].Status -eq 'Closed' })
    $tested = @($Ports | Where-Object { $Row.Ports[$_.Key] })
    if ($tested.Count -and $closed.Count -eq $tested.Count) { return [pscustomobject]@{ Text = 'Offline (nothing answers)'; Level = 'Offline'; Closed = $closed } }
    if ($closed.Count) { return [pscustomobject]@{ Text = "$($closed.Count) closed"; Level = 'Bad'; Closed = $closed } }
    [pscustomobject]@{ Text = 'All open'; Level = 'Ok'; Closed = @() }
}

# One line per closed port (offline machines are left out: there is nothing for the firewall team to open).
function Get-PortTicketLines($Rows, $Ports) {
    foreach ($r in $Rows) {
        $v = Get-PortScanVerdict $r $Ports
        if ($v.Level -ne 'Bad') { continue }
        foreach ($p in $v.Closed) {
            [pscustomobject]@{ Source = $r.From; SourceIP = $r.FromIP; Destination = $r.Name; DestinationIP = $r.IP; Port = $p.Label; Purpose = $p.Purpose; Detail = $r.Ports[$p.Key].Detail }
        }
    }
}

function New-PortTicketText($Rows, $Ports) {
    $lines = @(Get-PortTicketLines $Rows $Ports)
    if (-not $lines.Count) { return 'All tested SCCM ports are open. Nothing to request.' }
    $src = $lines[0]
    $sb = New-Object Text.StringBuilder
    if (@($lines | ForEach-Object Source | Select-Object -Unique).Count -gt 1) {
        # Several SCCM servers: the source is on every line.
        [void]$sb.AppendLine('Please open the following ports from the SCCM servers to the clients below. They are needed by Microsoft Configuration Manager (SCCM).')
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine(('{0,-20} {1,-16} {2,-22} {3,-16} {4,-18} {5}' -f 'Source', 'Source IP', 'Destination', 'Destination IP', 'Port', 'Used by SCCM for'))
        foreach ($l in $lines) { [void]$sb.AppendLine(('{0,-20} {1,-16} {2,-22} {3,-16} {4,-18} {5}' -f $l.Source, $l.SourceIP, $l.Destination, $l.DestinationIP, $l.Port, $l.Purpose)) }
    } else {
        [void]$sb.AppendLine("Please open the following ports from the SCCM server $($src.Source) ($($src.SourceIP)) to the clients below. They are needed by Microsoft Configuration Manager (SCCM).")
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine(('{0,-22} {1,-16} {2,-18} {3}' -f 'Destination', 'Destination IP', 'Port', 'Used by SCCM for'))
        foreach ($l in $lines) { [void]$sb.AppendLine(('{0,-22} {1,-16} {2,-18} {3}' -f $l.Destination, $l.DestinationIP, $l.Port, $l.Purpose)) }
    }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('Port list: Microsoft Learn, "Ports used in Configuration Manager".')
    $sb.ToString()
}

function ConvertTo-HtmlText([string]$s) { [Net.WebUtility]::HtmlEncode([string]$s) }

# HTML report: header, summary, ports to open, then every host with every port.
function New-PortScanHtml($Rows, $Ports, [string]$Company = '', [string]$Color = '#1F4E79') {
    $e = { param($s) ConvertTo-HtmlText $s }
    $lines = @(Get-PortTicketLines $Rows $Ports)
    $src = @($Rows)[0]
    $bad = @($Rows | Where-Object { (Get-PortScanVerdict $_ $Ports).Level -eq 'Bad' }).Count
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append("<!doctype html><html><head><meta charset='utf-8'><title>SCCM port check report</title><style>body{font-family:'Segoe UI',Arial,sans-serif;font-size:13px;color:#1B1F24;margin:32px}h1{color:$Color;font-size:22px;margin:0}h2{font-size:15px;margin:22px 0 8px}.sub{color:#5F6B7A}.bar{border-bottom:3px solid $Color;padding-bottom:10px;margin-bottom:16px}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #E3E6EB;vertical-align:top}th{background:#F5F7FA;color:#5F6B7A}.bad{background:#FDE7E5}.c{background:#C42B1C;color:#fff;font-weight:700;border-radius:4px;padding:1px 6px}.o{color:#0F7B3F;font-weight:600}.u{color:#8A95A3}.foot{margin-top:24px;color:#8A95A3;font-size:11.5px}</style></head><body>")
    [void]$sb.Append("<div class='bar'><h1>SCCM port check report</h1><div class='sub'>$(& $e $Company)$(if ($Company) { ' &middot; ' })$(Get-Date -Format 'd MMM yyyy HH:mm') &middot; SCCM server to clients</div></div>")
    $froms = @($Rows | ForEach-Object { "<b>$(& $e $_.From)</b> &middot; $(& $e $_.FromIP)" } | Select-Object -Unique)
    $multi = $froms.Count -gt 1
    [void]$sb.Append("<table style='width:auto'><tr><td class='u'>Tested from</td><td>$($froms -join '<br>')</td></tr><tr><td class='u'>Clients</td><td>$(@($Rows).Count)</td></tr><tr><td class='u'>Result</td><td>$(if ($bad) { "<b style='color:#C42B1C'>$bad client(s) with closed ports</b>, $($lines.Count) rule(s) to open" } else { '<b class=o>All tested ports are open</b>' })</td></tr></table>")
    if ($lines.Count) {
        [void]$sb.Append("<h2>Ports to open (SCCM server &rarr; client)</h2><table><tr><th>Source</th><th>Source IP</th><th>Destination</th><th>Destination IP</th><th>Port</th><th>Used by SCCM for</th><th>What happened</th></tr>")
        foreach ($l in $lines) { [void]$sb.Append("<tr class='bad'><td>$(& $e $l.Source)</td><td>$(& $e $l.SourceIP)</td><td>$(& $e $l.Destination)</td><td>$(& $e $l.DestinationIP)</td><td><b>$(& $e $l.Port)</b></td><td>$(& $e $l.Purpose)</td><td class='u'>$(& $e $l.Detail)</td></tr>") }
        [void]$sb.Append('</table>')
    }
    [void]$sb.Append("<h2>All clients</h2><table><tr>$(if ($multi) { '<th>From</th>' })<th>Client</th><th>IP</th>")
    foreach ($p in $Ports) { [void]$sb.Append("<th>$(& $e $p.Label)</th>") }
    [void]$sb.Append('<th>Result</th></tr>')
    foreach ($r in $Rows) {
        $v = Get-PortScanVerdict $r $Ports
        [void]$sb.Append("<tr>$(if ($multi) { "<td>$(& $e $r.From)</td>" })<td><b>$(& $e $r.Name)</b></td><td>$(& $e $r.IP)</td>")
        foreach ($p in $Ports) {
            $s = $r.Ports[$p.Key]
            $cell = if (-not $s) { "<span class='u'>-</span>" } elseif ($s.Status -eq 'Open') { "<span class='o'>Open</span>" } elseif ($s.Status -eq 'Closed') { "<span class='c' title='$(& $e $s.Detail)'>Closed</span>" } else { "<span class='u'>?</span>" }
            [void]$sb.Append("<td>$cell</td>")
        }
        [void]$sb.Append("<td>$(& $e $v.Text)</td></tr>")
    }
    [void]$sb.Append("</table><h2>What each port is for</h2><table><tr><th>Port</th><th>Used by SCCM for</th></tr>")
    foreach ($p in $Ports) { [void]$sb.Append("<tr><td><b>$(& $e $p.Label)</b></td><td>$(& $e $p.Purpose)</td></tr>") }
    [void]$sb.Append("</table><div class='foot'>Port list based on Microsoft Learn &quot;Ports used in Configuration Manager&quot;. Generated by Customized Patching Tool &middot; Developed by Mostafa Adel Amin</div></body></html>")
    $sb.ToString()
}

# Flat CSV rows: one per host and port.
function ConvertTo-PortScanCsvRows($Rows, $Ports) {
    foreach ($r in $Rows) {
        foreach ($p in $Ports) {
            $s = $r.Ports[$p.Key]
            [pscustomobject]@{ Source = $r.From; SourceIP = $r.FromIP; Destination = $r.Name; DestinationIP = $r.IP; Port = $p.Label; Status = $(if ($s) { $s.Status } else { 'Not tested' }); Detail = $(if ($s) { $s.Detail }); UsedFor = $p.Purpose }
        }
    }
}

# ---------------------------------------------------------------- client health
# Raw facts about one machine, read over WMI/CIM (DCOM) from this computer. Never throws.
# Runs in a background runspace: dot-source this file there first.
function Get-ClientHealthRaw([string]$ComputerName, [pscredential]$Credential = $null, [int]$TimeoutSec = 20, [string]$ManagementPoint = '') {
    $r = [ordered]@{
        Host = $ComputerName; Name = $ComputerName; IP = ''; Resolved = $false; Ping = $false; Rpc = $null
        WmiError = ''; AccessDenied = $false; Os = ''; LastBoot = $null
        ServiceState = ''; ServiceStartMode = ''; ClientVersion = ''; SiteCode = ''; ManagingMP = ''
        LastPolicy = $null; LastHwInventory = $null; CcmWmiOk = $null; CcmWmiError = ''
        RebootPending = $null; DiskFreeGB = $null; DiskFreePercent = $null
        MpPing = $null; MpTarget = ''; CheckedAt = Get-Date
    }
    try {
        $a = @([Net.Dns]::GetHostAddresses($ComputerName) | Where-Object { $_.AddressFamily -eq 'InterNetwork' })
        if ($a.Count) { $r.IP = $a[0].IPAddressToString; $r.Resolved = $true }
    } catch { }
    if (-not $r.Resolved) { return [pscustomobject]$r }
    if ($ComputerName -match '^\d{1,3}(\.\d{1,3}){3}$') { try { $r.Name = ([Net.Dns]::GetHostEntry($ComputerName).HostName -split '\.')[0].ToUpperInvariant() } catch { } }
    try { $pg = New-Object Net.NetworkInformation.Ping; $r.Ping = ($pg.Send($r.IP, 1500).Status -eq 'Success'); $pg.Dispose() } catch { }
    $c = New-Object Net.Sockets.TcpClient
    try { $ar = $c.BeginConnect($r.IP, 135, $null, $null); $r.Rpc = $ar.AsyncWaitHandle.WaitOne(2000) -and $c.Connected } catch { $r.Rpc = $false } finally { $c.Close() }
    if (-not $r.Rpc) { $r.WmiError = 'TCP 135 (RPC) does not answer'; return [pscustomobject]$r }

    $s = $null
    try {
        $p = @{ ComputerName = $ComputerName; SessionOption = (New-CimSessionOption -Protocol Dcom); OperationTimeoutSec = $TimeoutSec; ErrorAction = 'Stop' }
        if ($Credential) { $p.Credential = $Credential }
        $s = New-CimSession @p
        $os = Get-CimInstance -CimSession $s -ClassName Win32_OperatingSystem -ErrorAction Stop
        $r.Os = $os.Caption; $r.LastBoot = $os.LastBootUpTime
    } catch {
        $r.WmiError = $_.Exception.Message
        $r.AccessDenied = $r.WmiError -match 'denied|0x80070005'
        if ($s) { Remove-CimSession $s -ErrorAction SilentlyContinue }
        return [pscustomobject]$r
    }
    try {
        $svc = Get-CimInstance -CimSession $s -ClassName Win32_Service -Filter "Name='CcmExec'" -ErrorAction Stop
        if ($svc) { $r.ServiceState = $svc.State; $r.ServiceStartMode = $svc.StartMode } else { $r.ServiceState = 'Missing' }
        $d = Get-CimInstance -CimSession $s -ClassName Win32_LogicalDisk -Filter "DeviceID='C:'" -ErrorAction SilentlyContinue
        if ($d -and $d.Size) { $r.DiskFreeGB = [Math]::Round($d.FreeSpace / 1GB, 1); $r.DiskFreePercent = [Math]::Round(100 * $d.FreeSpace / $d.Size) }
        if ($r.ServiceState -ne 'Missing') {
            try {
                $cl = Get-CimInstance -CimSession $s -Namespace root\ccm -ClassName SMS_Client -ErrorAction Stop
                $r.ClientVersion = [string]$cl.ClientVersion
                $au = @(Get-CimInstance -CimSession $s -Namespace root\ccm -ClassName SMS_Authority -ErrorAction Stop)[0]
                if ($au) { $r.SiteCode = ([string]$au.Name) -replace '^SMS:', ''; $r.ManagingMP = [string]$au.CurrentManagingMP }
                $r.CcmWmiOk = $true
            } catch { $r.CcmWmiOk = $false; $r.CcmWmiError = $_.Exception.Message }
            try {
                $h = Get-CimInstance -CimSession $s -Namespace root\ccm\Scheduler -ClassName CCM_Scheduler_History -Filter "ScheduleID='{00000000-0000-0000-0000-000000000021}' and UserSID='Machine'" -ErrorAction Stop
                if ($h) { $r.LastPolicy = @($h)[0].LastTriggerTime }
            } catch { }
            try {
                $i = Get-CimInstance -CimSession $s -Namespace root\ccm\invagt -ClassName InventoryActionStatus -Filter "InventoryActionID='{00000000-0000-0000-0000-000000000001}'" -ErrorAction Stop
                if ($i) { $r.LastHwInventory = @($i)[0].LastCycleStartedDate }
            } catch { }
            try {
                $rb = Invoke-CimMethod -CimSession $s -Namespace root\ccm\ClientSDK -ClassName CCM_ClientUtilities -MethodName DetermineIfRebootPending -ErrorAction Stop
                $r.RebootPending = [bool]($rb.RebootPending -or $rb.IsHardRebootPending)
            } catch { }
            # Can the client reach its management point? Win32_PingStatus runs ON the client.
            $mp = if ($r.ManagingMP) { $r.ManagingMP } else { $ManagementPoint }
            if ($mp) {
                $r.MpTarget = $mp
                try {
                    $ps = Get-CimInstance -CimSession $s -ClassName Win32_PingStatus -Filter "Address='$($mp -replace "'", '')' and Timeout=2000" -ErrorAction Stop
                    $r.MpPing = (@($ps)[0].StatusCode -eq 0)
                } catch { }
            }
        }
    } finally { Remove-CimSession $s -ErrorAction SilentlyContinue }
    [pscustomobject]$r
}

# Turns the raw facts into a status, a level (Ok / Warn / Bad / Offline) and a suggested fix.
# $Opt: ExpectedSite, PolicyDays (default 7), InventoryDays (default 14), MinDiskPercent (default 10)
function Get-ClientHealthVerdict($Raw, $Opt = @{}) {
    $policyDays = if ($Opt.PolicyDays) { [int]$Opt.PolicyDays } else { 7 }
    $invDays = if ($Opt.InventoryDays) { [int]$Opt.InventoryDays } else { 14 }
    $minDisk = if ($Opt.MinDiskPercent) { [int]$Opt.MinDiskPercent } else { 10 }
    $now = if ($Opt.Now) { $Opt.Now } else { Get-Date }
    $issues = New-Object System.Collections.Generic.List[object]
    $add = { param($lvl, $status, $fix, $action) $issues.Add([pscustomobject]@{ Level = $lvl; Status = $status; Fix = $fix; Action = $action }) }
    if (-not $Raw.Resolved) { & $add 'Offline' 'Name not found' 'Check the name: it is not in DNS' '' }
    elseif (-not $Raw.Rpc -and -not $Raw.Ping) { & $add 'Offline' 'Offline' 'Ping and TCP 135 fail: machine off, or a firewall blocks it (run the port check)' '' }
    elseif (-not $Raw.Rpc) { & $add 'Bad' 'RPC blocked' 'Ping works but TCP 135 is closed: open RPC in the firewall (run the port check)' '' }
    elseif ($Raw.AccessDenied) { & $add 'Bad' 'Access denied' 'Your account has no admin rights on this machine: use "Run as..." with an admin account' '' }
    elseif ($Raw.WmiError) { & $add 'Bad' 'WMI unreachable' "WMI did not answer ($($Raw.WmiError)): open the dynamic RPC ports, or repair WMI" '' }
    elseif ($Raw.ServiceState -eq 'Missing') { & $add 'Bad' 'Not installed' 'Install the SCCM client (client push from the console, or ccmsetup.exe)' '' }
    else {
        if ($Raw.ServiceState -ne 'Running') { & $add 'Bad' 'Service stopped' "Start the SMS Agent Host service (CcmExec, start mode $($Raw.ServiceStartMode))" 'StartService' }
        if ($Raw.CcmWmiOk -eq $false) { & $add 'Bad' 'Client WMI broken' 'The root\ccm namespace does not answer: repair the client' 'Repair' }
        if ($Opt.ExpectedSite -and $Raw.SiteCode -and $Raw.SiteCode -ne $Opt.ExpectedSite) { & $add 'Bad' 'Wrong site' "Assigned to site $($Raw.SiteCode), expected $($Opt.ExpectedSite): reassign the client" '' }
        if ($Raw.ServiceState -eq 'Running' -and $Raw.CcmWmiOk -ne $false -and -not $Raw.SiteCode) { & $add 'Bad' 'No site assigned' 'The client has no site: assign it (site code) or reinstall with SMSSITECODE' 'Repair' }
        if ($Raw.MpPing -eq $false) { & $add 'Warn' 'MP not reachable' "The client cannot ping its management point $($Raw.MpTarget): run SccmPortChecker on it" '' }
        if ($Raw.LastPolicy) {
            $age = ($now - [datetime]$Raw.LastPolicy).TotalDays
            if ($age -gt $policyDays) { & $add 'Warn' 'Stale policy' "Last machine policy $([int]$age) day(s) ago: trigger policy; if it stays old, check the MP ports" 'Policy' }
        } elseif ($Raw.ServiceState -eq 'Running' -and $Raw.CcmWmiOk) { & $add 'Warn' 'No policy yet' 'The client never requested machine policy: trigger policy, check the MP ports' 'Policy' }
        if ($Raw.LastHwInventory) {
            $age = ($now - [datetime]$Raw.LastHwInventory).TotalDays
            if ($age -gt $invDays) { & $add 'Warn' 'Old inventory' "Hardware inventory $([int]$age) day(s) old: trigger inventory" 'Policy' }
        }
        if ($Raw.RebootPending) { & $add 'Warn' 'Reboot pending' 'Restart the machine to finish installs' '' }
        if ($null -ne $Raw.DiskFreePercent -and $Raw.DiskFreePercent -lt $minDisk) { & $add 'Warn' 'Low disk' "C: has $($Raw.DiskFreeGB) GB ($($Raw.DiskFreePercent)%) free: clean up (the ccmcache needs room)" '' }
    }
    $order = @{ Offline = 0; Bad = 1; Warn = 2 }
    $first = @($issues | Sort-Object { $order[$_.Level] })[0]
    if (-not $first) { return [pscustomobject]@{ Level = 'Ok'; Status = 'Healthy'; Fix = ''; Action = ''; Issues = @() } }
    [pscustomobject]@{ Level = $first.Level; Status = $first.Status; Fix = $first.Fix; Action = $first.Action; Issues = $issues.ToArray() }
}

# Repairs run over WMI on the client: StartService, Repair (ccmrepair), Policy (machine policy + evaluation + hardware inventory).
function Invoke-ClientHealthAction([string]$ComputerName, [string]$Action, [pscredential]$Credential = $null) {
    $p = @{ ComputerName = $ComputerName; SessionOption = (New-CimSessionOption -Protocol Dcom); OperationTimeoutSec = 30; ErrorAction = 'Stop' }
    if ($Credential) { $p.Credential = $Credential }
    $s = New-CimSession @p
    try {
        switch ($Action) {
            'StartService' {
                $svc = Get-CimInstance -CimSession $s -ClassName Win32_Service -Filter "Name='CcmExec'" -ErrorAction Stop
                if (-not $svc) { throw 'The CcmExec service is not installed' }
                if ($svc.StartMode -eq 'Disabled') { [void](Invoke-CimMethod -InputObject $svc -CimSession $s -MethodName ChangeStartMode -Arguments @{ StartMode = 'Automatic' }) }
                $rv = (Invoke-CimMethod -InputObject $svc -CimSession $s -MethodName StartService).ReturnValue
                if ($rv -notin 0, 10) { throw "StartService returned $rv" }
                'CcmExec started'
            }
            'Repair' {
                [void](Invoke-CimMethod -CimSession $s -Namespace root\ccm -ClassName SMS_Client -MethodName RepairClient -ErrorAction Stop)
                'Client repair started (ccmrepair); it takes 10-20 minutes, check again later'
            }
            'Policy' {
                foreach ($id in '{00000000-0000-0000-0000-000000000021}', '{00000000-0000-0000-0000-000000000022}', '{00000000-0000-0000-0000-000000000001}') {
                    [void](Invoke-CimMethod -CimSession $s -Namespace root\ccm -ClassName SMS_Client -MethodName TriggerSchedule -Arguments @{ sScheduleID = $id } -ErrorAction Stop)
                }
                'Machine policy, policy evaluation and hardware inventory triggered'
            }
            default { throw "Unknown action $Action" }
        }
    } finally { Remove-CimSession $s -ErrorAction SilentlyContinue }
}

function ConvertTo-HealthCsvRows($Items) {
    foreach ($i in $Items) {
        $r = $i.Raw; $v = $i.Verdict
        [pscustomobject]@{ Machine = $r.Name; IP = $r.IP; Status = $v.Status; Level = $v.Level; Fix = $v.Fix
            AllIssues = (@($v.Issues | ForEach-Object Status) -join '; '); ClientVersion = $r.ClientVersion; Site = $r.SiteCode; ManagementPoint = $r.ManagingMP
            Service = $r.ServiceState; LastPolicy = $r.LastPolicy; LastHwInventory = $r.LastHwInventory; ClientWmi = $(if ($null -eq $r.CcmWmiOk) { '' } elseif ($r.CcmWmiOk) { 'OK' } else { 'Broken' })
            MpReachable = $(if ($null -eq $r.MpPing) { '' } elseif ($r.MpPing) { 'Yes' } else { 'No' }); RebootPending = $r.RebootPending; DiskFreeGB = $r.DiskFreeGB; DiskFreePercent = $r.DiskFreePercent
            OS = $r.Os; LastBoot = $r.LastBoot; Error = $r.WmiError; CheckedAt = $r.CheckedAt }
    }
}

function New-HealthHtml($Items, [string]$Company = '', [string]$Color = '#1F4E79') {
    $e = { param($s) ConvertTo-HtmlText $s }
    $cnt = @{ Ok = 0; Bad = 0; Warn = 0; Offline = 0 }
    foreach ($i in $Items) { $cnt[$i.Verdict.Level]++ }
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append("<!doctype html><html><head><meta charset='utf-8'><title>SCCM client health report</title><style>body{font-family:'Segoe UI',Arial,sans-serif;font-size:13px;color:#1B1F24;margin:32px}h1{color:$Color;font-size:22px;margin:0}.sub{color:#5F6B7A}.bar{border-bottom:3px solid $Color;padding-bottom:10px;margin-bottom:16px}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #E3E6EB}th{background:#F5F7FA;color:#5F6B7A}.p{border-radius:10px;padding:1px 8px;font-weight:600;font-size:12px}.Ok{background:#E3F4EA;color:#0F7B3F}.Bad{background:#FDE7E5;color:#C42B1C}.Warn{background:#FFF4D6;color:#9A6700}.Offline{background:#EDF0F3;color:#5F6B7A}.foot{margin-top:24px;color:#8A95A3;font-size:11.5px}</style></head><body>")
    [void]$sb.Append("<div class='bar'><h1>SCCM client health report</h1><div class='sub'>$(& $e $Company)$(if ($Company) { ' &middot; ' })$(Get-Date -Format 'd MMM yyyy HH:mm') &middot; checked from $(& $e $env:COMPUTERNAME)</div></div>")
    [void]$sb.Append("<p><span class='p Ok'>Healthy $($cnt.Ok)</span> <span class='p Bad'>Broken $($cnt.Bad)</span> <span class='p Warn'>Warning $($cnt.Warn)</span> <span class='p Offline'>Offline $($cnt.Offline)</span></p>")
    [void]$sb.Append('<table><tr><th>Machine</th><th>IP</th><th>Status</th><th>Client version</th><th>Site</th><th>Last policy</th><th>HW inventory</th><th>Client WMI</th><th>MP reachable</th><th>Disk C:</th><th>Suggested fix</th></tr>')
    foreach ($i in $Items) {
        $r = $i.Raw; $v = $i.Verdict
        $d = { param($x) if ($x) { ([datetime]$x).ToString('d MMM yyyy HH:mm') } else { '-' } }
        [void]$sb.Append("<tr><td><b>$(& $e $r.Name)</b></td><td>$(& $e $r.IP)</td><td><span class='p $($v.Level)'>$(& $e $v.Status)</span>$(if (@($v.Issues).Count -gt 1) { ' <small>+' + (@($v.Issues).Count - 1) + '</small>' })</td><td>$(& $e $r.ClientVersion)</td><td>$(& $e $r.SiteCode)</td><td>$(& $d $r.LastPolicy)</td><td>$(& $d $r.LastHwInventory)</td><td>$(if ($null -eq $r.CcmWmiOk) { '-' } elseif ($r.CcmWmiOk) { 'OK' } else { 'Broken' })</td><td>$(if ($null -eq $r.MpPing) { '-' } elseif ($r.MpPing) { 'Yes' } else { 'No' })</td><td>$(if ($null -ne $r.DiskFreePercent) { "$($r.DiskFreeGB) GB ($($r.DiskFreePercent)%)" } else { '-' })</td><td>$(& $e (@($v.Issues | ForEach-Object Fix) -join ' | '))</td></tr>")
    }
    [void]$sb.Append("</table><div class='foot'>Generated by Customized Patching Tool &middot; Developed by Mostafa Adel Amin</div></body></html>")
    $sb.ToString()
}

# ---------------------------------------------------------------- all agents, from SCCM
# What SCCM itself knows about every agent, read from the SMS Provider (WMI over DCOM) on the site
# server: SMS_CombinedDeviceResources (agent installed, active, client check, last policy, inventory,
# online) and SMS_CH_ClientSummary (the client health summary). The clients do not need to answer.
function ConvertTo-ChDate($v) {
    if ($null -eq $v -or $v -eq '') { return $null }
    if ($v -is [datetime]) { if ($v.Year -lt 1990) { return $null } else { return $v } }
    try { $d = [datetime]::Parse([string]$v, [Globalization.CultureInfo]::InvariantCulture) } catch { try { $d = [Management.ManagementDateTimeConverter]::ToDateTime([string]$v) } catch { return $null } }
    if ($d.Year -lt 1990) { $null } else { $d }
}
function Get-ChProp($o, [string]$Name) { if ($o -and $o.PSObject.Properties[$Name]) { $o.$Name } else { $null } }

# Runs in a background runspace (dot-source this file there). Throws a plain-language error.
function Get-SccmAgentRaw([string]$Server, [string]$SiteCode = '', [pscredential]$Credential = $null, [string]$Collection = '', [int]$TimeoutSec = 300) {
    if (-not $Server) { throw 'Enter the SCCM site server (or the SMS Provider server).' }
    $open = {
        param($Name)
        $p = @{ ComputerName = $Name; SessionOption = (New-CimSessionOption -Protocol Dcom); OperationTimeoutSec = $TimeoutSec; ErrorAction = 'Stop' }
        if ($Credential) { $p.Credential = $Credential }
        try { New-CimSession @p }
        catch {
            $m = $_.Exception.Message
            if ($m -match 'denied|0x80070005') { throw "Access denied on $Name. Use an account with SCCM read rights (Run as...)." }
            throw "Cannot reach WMI on $Name ($m). Check the name, and that TCP 135 and the RPC ports to the server are open."
        }
    }
    $s = & $open $Server; $s2 = $null
    try {
        # Where the SMS Provider for this site is (it can be another server than the site server).
        $loc = @(Get-CimInstance -CimSession $s -Namespace root\SMS -ClassName SMS_ProviderLocation -ErrorAction Stop | Where-Object { $_.ProviderForLocalSite })
        if (-not $loc.Count) { throw "No SCCM site found on $Server (root\SMS has no provider). Enter the site server or the SMS Provider server." }
        $l = if ($SiteCode) { @($loc | Where-Object { $_.SiteCode -eq $SiteCode })[0] } else { $loc[0] }
        if (-not $l) { throw "Site $SiteCode is not on $Server (found: $((@($loc | ForEach-Object SiteCode) | Select-Object -Unique) -join ', '))." }
        $site = [string]$l.SiteCode; $ns = "root\SMS\site_$site"; $prov = [string]$l.Machine
        $cs = $s
        if ($prov -and ($prov -split '\.')[0] -ne ($Server -split '\.')[0] -and $Server -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { $s2 = & $open $prov; $cs = $s2 }
        $collId = ''; $ids = $null
        if ($Collection) {
            $c = @(Get-CimInstance -CimSession $cs -Namespace $ns -ClassName SMS_Collection -Filter "Name='$($Collection.Replace("'", "''"))'" -ErrorAction Stop)[0]
            if (-not $c) { throw "Collection '$Collection' was not found in site $site." }
            $collId = [string]$c.CollectionID
            $ids = New-Object 'System.Collections.Generic.HashSet[int]'
            foreach ($m in @(Get-CimInstance -CimSession $cs -Namespace $ns -ClassName SMS_FullCollectionMembership -Filter "CollectionID='$collId'" -ErrorAction Stop)) { [void]$ids.Add([int]$m.ResourceID) }
        }
        $dev = @(Get-CimInstance -CimSession $cs -Namespace $ns -ClassName SMS_CombinedDeviceResources -ErrorAction Stop | Where-Object { $_.Name -and $_.Name -notmatch '^(x86|x64|ARM64) Unknown Computer' })
        if ($ids) { $dev = @($dev | Where-Object { $ids.Contains([int]$_.ResourceID) }) }
        $sum = @()
        try { $sum = @(Get-CimInstance -CimSession $cs -Namespace $ns -ClassName SMS_CH_ClientSummary -ErrorAction Stop) } catch { }
        [pscustomobject]@{ Server = $Server; Provider = $prov; SiteCode = $site; Collection = $Collection; CollectionId = $collId; Devices = $dev; Summary = $sum; ReadAt = Get-Date }
    } finally {
        Remove-CimSession $s -ErrorAction SilentlyContinue
        if ($s2) { Remove-CimSession $s2 -ErrorAction SilentlyContinue }
    }
}

# One row per device with a verdict. $Opt: PolicyDays (default 7), InventoryDays (default 14), Now.
function ConvertTo-SccmAgentRows($Raw, $Opt = @{}) {
    $pd = if ($Opt.PolicyDays) { [int]$Opt.PolicyDays } else { 7 }
    $idays = if ($Opt.InventoryDays) { [int]$Opt.InventoryDays } else { 14 }
    $now = if ($Opt.Now) { [datetime]$Opt.Now } else { Get-Date }
    $sum = @{}
    foreach ($x in @($Raw.Summary)) { if ($x) { $sum[[string](Get-ChProp $x 'ResourceID')] = $x } }
    # The newest agent version seen: older agents are flagged.
    $newest = $null
    foreach ($d in @($Raw.Devices)) {
        $v = [string](Get-ChProp $d 'ClientVersion'); $pv = $null
        if ($v -and [version]::TryParse($v, [ref]$pv) -and (-not $newest -or $pv -gt $newest)) { $newest = $pv }
    }
    foreach ($d in @($Raw.Devices)) {
        $id = [string](Get-ChProp $d 'ResourceID'); $s = $sum[$id]
        $isClient = [int](Get-ChProp $d 'IsClient') -eq 1 -or (Get-ChProp $d 'IsClient') -eq $true
        $active = Get-ChProp $d 'ClientActiveStatus'; if ($null -eq $active -and $s) { $active = Get-ChProp $s 'ClientActiveStatus' }
        $check = Get-ChProp $d 'ClientCheckPass'
        $eval = if ($s) { Get-ChProp $s 'LastHealthEvaluationResult' } else { $null }
        $lastAct = ConvertTo-ChDate (Get-ChProp $d 'LastActiveTime'); if (-not $lastAct -and $s) { $lastAct = ConvertTo-ChDate (Get-ChProp $s 'LastActiveTime') }
        $pol = ConvertTo-ChDate (Get-ChProp $d 'LastPolicyRequest'); if (-not $pol -and $s) { $pol = ConvertTo-ChDate (Get-ChProp $s 'LastPolicyRequest') }
        $hw = ConvertTo-ChDate (Get-ChProp $d 'LastHardwareScan'); if (-not $hw -and $s) { $hw = ConvertTo-ChDate (Get-ChProp $s 'LastHW') }
        $online = Get-ChProp $d 'CNIsOnline'
        $ver = [string](Get-ChProp $d 'ClientVersion')
        $issues = New-Object System.Collections.Generic.List[object]
        $add = { param($l, $st, $fx) $issues.Add([pscustomobject]@{ Level = $l; Status = $st; Fix = $fx }) }
        if (-not $isClient) {
            & $add 'Bad' 'No agent' 'Install the SCCM client (client push from the console, or ccmsetup.exe), then check the ports'
        } else {
            if ([int](Get-ChProp $d 'IsBlocked') -eq 1 -or (Get-ChProp $d 'IsBlocked') -eq $true) { & $add 'Bad' 'Blocked' 'Unblock the device in the console (Devices, right-click, Unblock)' }
            if ([int](Get-ChProp $d 'IsObsolete') -eq 1 -or (Get-ChProp $d 'IsObsolete') -eq $true) { & $add 'Warn' 'Obsolete record' 'A newer record exists for this machine: delete this one' }
            if ($null -ne $active -and [int]$active -eq 0) { & $add 'Bad' 'Inactive' 'No contact with SCCM in the client activity period: check that it is on, run the live check and the port check, repair the agent' }
            if (($null -ne $check -and [int]$check -eq 2) -or ($null -ne $eval -and [int]$eval -in 3, 4, 5)) { & $add 'Bad' 'Health check failed' 'The agent health check (ccmeval) found problems it could not fix: repair the agent' }
            if ($pol -and ($now - $pol).TotalDays -gt $pd) { & $add 'Warn' 'Stale policy' "No machine policy for $([int]($now - $pol).TotalDays) days: trigger policy, check ports 80/443 to the management point" }
            elseif (-not $pol -and ($null -eq $active -or [int]$active -ne 0)) { & $add 'Warn' 'No policy yet' 'The agent never asked for policy: trigger policy, check ports 80/443 to the management point' }
            if ($hw -and ($now - $hw).TotalDays -gt $idays) { & $add 'Warn' 'Stale inventory' "Hardware inventory is $([int]($now - $hw).TotalDays) days old: trigger hardware inventory" }
            $pv = $null
            if ($newest -and $ver -and [version]::TryParse($ver, [ref]$pv) -and $pv -lt $newest) { & $add 'Warn' 'Old agent version' "Agent $ver, newest in the site is $($newest): upgrade it (automatic client upgrade or client push)" }
        }
        $lvl = if (@($issues | Where-Object Level -eq 'Bad').Count) { 'Bad' } elseif ($issues.Count) { 'Warn' } else { 'Ok' }
        [pscustomobject]@{
            Name = [string](Get-ChProp $d 'Name'); ResourceId = $id; Level = $lvl
            Status = $(if ($issues.Count) { $issues[0].Status } else { 'Healthy' }); Issues = $issues.ToArray()
            Fix = (@($issues | ForEach-Object Fix) -join '  |  ')
            IsClient = $isClient; ClientVersion = $ver
            Active = $(if (-not $isClient -or $null -eq $active) { '-' } elseif ([int]$active -eq 1) { 'Yes' } else { 'No' })
            ClientCheck = $(if (-not $isClient) { '-' } elseif ($null -ne $check -and [int]$check -eq 1) { 'Passed' } elseif ($null -ne $check -and [int]$check -eq 2) { 'Failed' } else { 'Unknown' })
            HealthState = $(if ($s) { [string](Get-ChProp $s 'ClientStateDescription') } else { '' })
            LastActive = $lastAct; LastPolicy = $pol; LastHwInventory = $hw
            Online = $(if ($null -eq $online) { '-' } elseif ([int]$online -eq 1 -or $online -eq $true) { 'Yes' } else { 'No' })
            ManagementPoint = [string](Get-ChProp $d 'LastMPServerName'); OS = [string](Get-ChProp $d 'DeviceOS')
            Domain = [string](Get-ChProp $d 'Domain'); ADSite = [string](Get-ChProp $d 'ADSiteName')
        }
    }
}

function Get-SccmAgentCounts($Rows) {
    $c = [ordered]@{ Total = 0; Healthy = 0; Problems = 0; NoAgent = 0; Inactive = 0; CheckFailed = 0; Stale = 0; OldVersion = 0 }
    foreach ($r in @($Rows)) {
        $c.Total++
        if ($r.Level -eq 'Ok') { $c.Healthy++ } else { $c.Problems++ }
        $st = @($r.Issues | ForEach-Object Status)
        if ($st -contains 'No agent') { $c.NoAgent++ }
        if ($st -contains 'Inactive') { $c.Inactive++ }
        if ($st -contains 'Health check failed') { $c.CheckFailed++ }
        if ($st -contains 'Stale policy' -or $st -contains 'Stale inventory' -or $st -contains 'No policy yet') { $c.Stale++ }
        if ($st -contains 'Old agent version') { $c.OldVersion++ }
    }
    [pscustomobject]$c
}

function ConvertTo-AgentCsvRows($Rows) {
    foreach ($r in @($Rows)) {
        [pscustomobject]@{ Machine = $r.Name; Status = $r.Status; Level = $r.Level; AllIssues = (@($r.Issues | ForEach-Object Status) -join '; '); Fix = $r.Fix
            AgentInstalled = $r.IsClient; AgentVersion = $r.ClientVersion; Active = $r.Active; ClientCheck = $r.ClientCheck; HealthState = $r.HealthState
            LastContact = $r.LastActive; LastPolicy = $r.LastPolicy; LastHwInventory = $r.LastHwInventory; OnlineNow = $r.Online
            ManagementPoint = $r.ManagementPoint; OS = $r.OS; Domain = $r.Domain; ADSite = $r.ADSite; ResourceId = $r.ResourceId }
    }
}

function New-AgentHtml($Rows, [string]$Source = '', [string]$Company = '', [string]$Color = '#1F4E79') {
    $e = { param($s) ConvertTo-HtmlText $s }
    $d = { param($x) if ($x) { ([datetime]$x).ToString('d MMM yyyy HH:mm') } else { '-' } }
    $c = Get-SccmAgentCounts $Rows
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append("<!doctype html><html><head><meta charset='utf-8'><title>SCCM agent health report</title><style>body{font-family:'Segoe UI',Arial,sans-serif;font-size:13px;color:#1B1F24;margin:32px}h1{color:$Color;font-size:22px;margin:0}.sub{color:#5F6B7A}.bar{border-bottom:3px solid $Color;padding-bottom:10px;margin-bottom:16px}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #E3E6EB}th{background:#F5F7FA;color:#5F6B7A}.p{border-radius:10px;padding:1px 8px;font-weight:600;font-size:12px}.Ok{background:#E3F4EA;color:#0F7B3F}.Bad{background:#FDE7E5;color:#C42B1C}.Warn{background:#FFF4D6;color:#9A6700}.Offline{background:#EDF0F3;color:#5F6B7A}.foot{margin-top:24px;color:#8A95A3;font-size:11.5px}</style></head><body>")
    [void]$sb.Append("<div class='bar'><h1>SCCM agent health report</h1><div class='sub'>$(& $e $Company)$(if ($Company) { ' &middot; ' })$(Get-Date -Format 'd MMM yyyy HH:mm') &middot; from SCCM $(& $e $Source)</div></div>")
    [void]$sb.Append("<p><span class='p Offline'>Agents $($c.Total)</span> <span class='p Ok'>Healthy $($c.Healthy)</span> <span class='p Bad'>No agent $($c.NoAgent)</span> <span class='p Bad'>Inactive $($c.Inactive)</span> <span class='p Bad'>Health check failed $($c.CheckFailed)</span> <span class='p Warn'>Stale $($c.Stale)</span> <span class='p Warn'>Old version $($c.OldVersion)</span></p>")
    [void]$sb.Append('<table><tr><th>Machine</th><th>Status</th><th>Agent version</th><th>Active</th><th>Client check</th><th>Last contact</th><th>Last policy</th><th>HW inventory</th><th>Online</th><th>Management point</th><th>OS</th><th>Suggested fix</th></tr>')
    foreach ($r in @($Rows)) {
        [void]$sb.Append("<tr><td><b>$(& $e $r.Name)</b></td><td><span class='p $($r.Level)'>$(& $e $r.Status)</span>$(if (@($r.Issues).Count -gt 1) { ' <small>+' + (@($r.Issues).Count - 1) + '</small>' })</td><td>$(& $e $r.ClientVersion)</td><td>$(& $e $r.Active)</td><td>$(& $e $r.ClientCheck)</td><td>$(& $d $r.LastActive)</td><td>$(& $d $r.LastPolicy)</td><td>$(& $d $r.LastHwInventory)</td><td>$(& $e $r.Online)</td><td>$(& $e $r.ManagementPoint)</td><td>$(& $e $r.OS)</td><td>$(& $e $r.Fix)</td></tr>")
    }
    [void]$sb.Append("</table><div class='foot'>Generated by Customized Patching Tool &middot; Developed by Mostafa Adel Amin</div></body></html>")
    $sb.ToString()
}
