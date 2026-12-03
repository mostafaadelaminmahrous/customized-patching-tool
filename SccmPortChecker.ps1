<#
.SYNOPSIS
    SCCM Port Checker (client side) - part of the Customized Patching Tool.
    Run it ON A CLIENT. Enter one or many SCCM servers (management point, distribution point,
    software update point), by name or IP, and it checks every port the client needs to reach them.
    Closed ports are red. The report (HTML, CSV and ticket text) lists, for each server: its name,
    its IP, each closed port and what SCCM uses that port for, ready for a firewall ticket.

    One file, no install, no admin rights needed. Windows PowerShell 5.1.
    Port list: Microsoft Learn, "Ports used in Configuration Manager".

.EXAMPLE
    SccmPortChecker.cmd                                     (window)
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File SccmPortChecker.ps1 -Servers CM01,10.10.1.21 -NoGui
    Checks both servers and saves the report on the desktop. Exit code: 0 all open, 1 something closed, 2 error.
#>
param(
    [string[]]$Servers = @(),
    [string]$ServerFile = '',
    [switch]$NoGui,
    [string]$OutFolder = '',
    [int]$TimeoutMs = 2000,
    [switch]$NoDomainController,
    [string[]]$Ports = @()     # only these keys (for example 80,443); default: all
)
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------- ports: client -> SCCM servers
$script:ClientPorts = @(
    [pscustomobject]@{ Key = '80';    Kind = 'Tcp';  Port = 80;    Label = 'TCP 80';    Role = 'Management point / distribution point (HTTP)'; Purpose = 'Client gets policy, sends inventory and status, downloads content over HTTP' }
    [pscustomobject]@{ Key = '443';   Kind = 'Tcp';  Port = 443;   Label = 'TCP 443';   Role = 'Management point / distribution point (HTTPS)'; Purpose = 'Same as TCP 80 when the site uses HTTPS or Enhanced HTTP; also cloud management gateway' }
    [pscustomobject]@{ Key = '10123'; Kind = 'Tcp';  Port = 10123; Label = 'TCP 10123'; Role = 'Management point (client notification)'; Purpose = 'Client notification: "Download computer policy" from the console, run scripts, CMPivot, restart notifications' }
    [pscustomobject]@{ Key = '8530';  Kind = 'Tcp';  Port = 8530;  Label = 'TCP 8530';  Role = 'Software update point (WSUS HTTP)'; Purpose = 'Windows Update scan against WSUS: software updates do not work without it' }
    [pscustomobject]@{ Key = '8531';  Kind = 'Tcp';  Port = 8531;  Label = 'TCP 8531';  Role = 'Software update point (WSUS HTTPS)'; Purpose = 'Windows Update scan against WSUS over HTTPS (when WSUS uses SSL)' }
    [pscustomobject]@{ Key = '445';   Kind = 'Tcp';  Port = 445;   Label = 'TCP 445';   Role = 'Distribution point / site server (SMB)'; Purpose = 'Package content over SMB (packages run from the DP share), client installation files' }
    [pscustomobject]@{ Key = '135';   Kind = 'Tcp';  Port = 135;   Label = 'TCP 135';   Role = 'Site server (RPC endpoint mapper)'; Purpose = 'RPC endpoint mapper: client installation and remote tools' }
    [pscustomobject]@{ Key = 'Ping';  Kind = 'Icmp'; Port = 0;     Label = 'ICMP';      Role = 'Ping'; Purpose = 'The server is reachable on the network (some sites block ping on purpose)' }
)
$script:DcPorts = @(
    [pscustomobject]@{ Key = '389';  Kind = 'Tcp';  Port = 389;  Label = 'TCP 389';  Role = 'Domain controller (LDAP)'; Purpose = 'The client finds its site and management point in Active Directory' }
    [pscustomobject]@{ Key = '3268'; Kind = 'Tcp';  Port = 3268; Label = 'TCP 3268'; Role = 'Global catalog'; Purpose = 'Site and management point lookup in the global catalog' }
    [pscustomobject]@{ Key = 'Ping'; Kind = 'Icmp'; Port = 0;    Label = 'ICMP';     Role = 'Ping'; Purpose = 'The domain controller is reachable on the network' }
)
$Ports = @($Ports | ForEach-Object { $_ -split '[,;\s]+' } | Where-Object { $_ })   # -File passes '80,443' as one string
if ($Ports.Count) { $script:ClientPorts = @($script:ClientPorts | Where-Object { $Ports -contains $_.Key }) }

# ---------------------------------------------------------------- helpers
function ConvertTo-ServerList([string]$Text) {
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($line in ($Text -split "`r?`n")) {
        $l = $line.Trim()
        if (-not $l -or $l.StartsWith('#')) { continue }
        foreach ($tok in ($l -split '[,;\s]+')) {
            $t = $tok.Trim().Trim('"', "'").TrimStart('\').TrimEnd('$')
            if ($t -match '\\') { $t = ($t -split '\\')[-1] }
            if ($t -match '^https?://([^/:]+)') { $t = $Matches[1] }
            if (-not $t -or $t -notmatch '^[A-Za-z0-9][A-Za-z0-9\.\-_]{0,253}$') { continue }
            if ($seen.Add($t)) { $out.Add($t) }
        }
    }
    $out.ToArray()
}

# .txt, .csv (column named like Server/Name/Host/IP, else the first) or .xlsx (first sheet, same rule).
function Import-ServerListFile([string]$Path) {
    if ($Path -match '\.xlsx$') {
        Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
        try {
            $read = { param($n) $e = $zip.GetEntry($n); if (-not $e) { return $null }; $s = New-Object IO.StreamReader($e.Open()); try { $x = New-Object Xml.XmlDocument; $x.XmlResolver = $null; $x.LoadXml($s.ReadToEnd()); $x } finally { $s.Close() } }
            $strings = @(); $ss = & $read 'xl/sharedStrings.xml'
            if ($ss) { $strings = @($ss.GetElementsByTagName('si') | ForEach-Object { ($_.GetElementsByTagName('t') | ForEach-Object { $_.InnerText }) -join '' }) }
            $sheetName = @($zip.Entries | Where-Object { $_.FullName -like 'xl/worksheets/sheet*.xml' } | Sort-Object { [int](($_.Name -replace '\D', '') + '0') })[0].FullName
            $sheet = & $read $sheetName
            $vals = New-Object System.Collections.Generic.List[string]
            $col = $null; $first = $true
            foreach ($r in $sheet.GetElementsByTagName('row')) {
                $cells = @{}
                foreach ($c in $r.GetElementsByTagName('c')) {
                    $ref = $c.GetAttribute('r') -replace '\d', ''; $ci = 0; foreach ($ch in $ref.ToCharArray()) { $ci = $ci * 26 + ([int][char]$ch - 64) }
                    $v = @($c.GetElementsByTagName('v'))[0]; $is = @($c.GetElementsByTagName('t'))[0]
                    $cells[$ci] = if ($c.GetAttribute('t') -eq 's' -and $v) { $strings[[int]$v.InnerText] } elseif ($c.GetAttribute('t') -eq 'inlineStr' -and $is) { $is.InnerText } elseif ($v) { $v.InnerText } else { '' }
                }
                if ($first) {
                    $first = $false
                    foreach ($k in ($cells.Keys | Sort-Object)) { if ([string]$cells[$k] -match '^(server|servers|name|host|hostname|host name|computer|ip|ip address|address|fqdn|dns name)$') { $col = $k; break } }
                    if ($col) { continue }
                    $col = @($cells.Keys | Sort-Object)[0]
                }
                if ($null -ne $col) { $vals.Add([string]$cells[$col]) }
            }
            return ConvertTo-ServerList ($vals -join "`n")
        } finally { $zip.Dispose() }
    }
    $text = Get-Content -LiteralPath $Path -Raw
    if ($Path -match '\.csv$') {
        $rows = @(Import-Csv -LiteralPath $Path)
        if ($rows.Count) {
            $names = @($rows[0].PSObject.Properties.Name)
            $col = @($names | Where-Object { $_ -match '^(server|servers|name|host|hostname|host name|computer|ip|ip address|address|fqdn|dns name)$' })[0]
            if ($col) { return ConvertTo-ServerList (@($rows | ForEach-Object { [string]$_.$col }) -join "`n") }
            return ConvertTo-ServerList ((@($names[0]) + @($rows | ForEach-Object { [string]$_.($names[0]) })) -join "`n")
        }
    }
    ConvertTo-ServerList $text
}

function Get-LocalInfo {
    $ip = ''
    try {
        # The address used to reach the network (the one a firewall rule needs).
        $u = New-Object Net.Sockets.UdpClient; $u.Connect('10.255.255.255', 9); $ip = $u.Client.LocalEndPoint.Address.IPAddressToString; $u.Close()
    } catch { }
    if (-not $ip -or $ip -eq '0.0.0.0') {
        try { $ip = @([Net.Dns]::GetHostAddresses($env:COMPUTERNAME) | Where-Object { $_.AddressFamily -eq 'InterNetwork' -and -not [Net.IPAddress]::IsLoopback($_) })[0].IPAddressToString } catch { }
    }
    $dc = ''
    try { $dc = ([DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain().FindDomainController()).Name } catch { }
    if (-not $dc -and $env:LOGONSERVER -and $env:LOGONSERVER.TrimStart('\') -ne $env:COMPUTERNAME) { $dc = $env:LOGONSERVER.TrimStart('\') }
    [pscustomobject]@{ Name = $env:COMPUTERNAME; IP = $ip; Domain = $env:USERDNSDOMAIN; DomainController = $dc }
}

# Checks every target (Name + port list). All connects and pings start at once, so many servers
# take about one timeout. Returns one row per target and port.
function Invoke-PortCheck($Targets, [int]$TimeoutMs = 2000) {
    $rows = New-Object System.Collections.Generic.List[object]
    $dns = @{}
    foreach ($t in $Targets) { if (-not $dns.ContainsKey($t.Name)) { $dns[$t.Name] = [Net.Dns]::BeginGetHostAddresses($t.Name, $null, $null) } }
    $deadline = [DateTime]::UtcNow.AddMilliseconds([Math]::Max(3000, 2 * $TimeoutMs))
    $ips = @{}
    foreach ($n in @($dns.Keys)) {
        $ar = $dns[$n]; $left = [int]([Math]::Max(0, ($deadline - [DateTime]::UtcNow).TotalMilliseconds))
        $ips[$n] = @{ IP = ''; Problem = 'DNS lookup timed out' }
        if ($n -match '^\d{1,3}(\.\d{1,3}){3}$') { $ips[$n] = @{ IP = $n; Problem = '' }; continue }
        if ($ar.AsyncWaitHandle.WaitOne($left)) {
            try {
                $a = @([Net.Dns]::EndGetHostAddresses($ar) | Where-Object { $_.AddressFamily -eq 'InterNetwork' })
                $ips[$n] = if ($a.Count) { @{ IP = $a[0].IPAddressToString; Problem = '' } } else { @{ IP = ''; Problem = 'No IPv4 address in DNS' } }
            } catch { $ips[$n] = @{ IP = ''; Problem = 'Name not found in DNS' } }
        }
    }
    $pending = New-Object System.Collections.Generic.List[object]
    foreach ($t in $Targets) {
        $ip = $ips[$t.Name].IP
        foreach ($p in $t.Ports) {
            $row = [pscustomobject]@{ Server = $t.Name; ServerIP = $ip; Group = $t.Group; Key = $p.Key; Port = $p.Label; Role = $p.Role; Purpose = $p.Purpose; Status = ''; Detail = '' }
            $rows.Add($row)
            if (-not $ip) { $row.Status = 'Unknown'; $row.Detail = $ips[$t.Name].Problem; continue }
            if ($p.Kind -eq 'Icmp') {
                $pg = New-Object Net.NetworkInformation.Ping
                $pending.Add(@($row, 'Ping', $pg, $pg.SendPingAsync($ip, $TimeoutMs)))
            } else {
                $c = New-Object Net.Sockets.TcpClient
                try { $pending.Add(@($row, 'Tcp', $c, $c.BeginConnect($ip, [int]$p.Port, $null, $null))) }
                catch { $row.Status = 'Closed'; $row.Detail = $_.Exception.Message; $c.Close() }
            }
        }
    }
    $deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMs)
    foreach ($x in $pending) {
        $row, $kind, $obj, $ar = $x
        $left = [int]([Math]::Max(0, ($deadline - [DateTime]::UtcNow).TotalMilliseconds))
        if ($kind -eq 'Ping') {
            try {
                [void]$ar.Wait($left + 1000)
                $ok = $ar.IsCompleted -and -not $ar.IsFaulted -and $ar.Result.Status -eq 'Success'
                $row.Status = if ($ok) { 'Open' } else { 'Closed' }; $row.Detail = if ($ok) { "Reply in $($ar.Result.RoundtripTime) ms" } else { 'No reply to ping' }
            } catch { $row.Status = 'Closed'; $row.Detail = 'No reply to ping' }
            $obj.Dispose(); continue
        }
        if ($ar.AsyncWaitHandle.WaitOne($left)) {
            try { $obj.EndConnect($ar); $row.Status = 'Open'; $row.Detail = 'Connected' }
            catch {
                $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
                $row.Status = 'Closed'
                $row.Detail = if ($e -is [Net.Sockets.SocketException] -and "$($e.SocketErrorCode)" -eq 'ConnectionRefused') { 'Refused: nothing listens on this port (role not on this server), or a firewall rejects it' } else { $e.Message }
            }
        } else { $row.Status = 'Closed'; $row.Detail = 'No answer: blocked by a firewall' }
        $obj.Close()
    }
    $rows.ToArray()
}

function New-Targets([string[]]$ServerNames, [bool]$WithDc, $Local) {
    $t = @(foreach ($s in $ServerNames) { [pscustomobject]@{ Name = $s; Group = 'SCCM server'; Ports = $script:ClientPorts } })
    if ($WithDc -and $Local.DomainController -and -not ($ServerNames -contains $Local.DomainController)) {
        $t += [pscustomobject]@{ Name = $Local.DomainController; Group = 'Domain controller'; Ports = $script:DcPorts }
    }
    $t
}

function ConvertTo-Html1([string]$s) { [Net.WebUtility]::HtmlEncode([string]$s) }

function New-TicketText($Rows, $Local) {
    $closed = @($Rows | Where-Object Status -eq 'Closed')
    $unknown = @($Rows | Where-Object Status -eq 'Unknown' | Select-Object -ExpandProperty Server -Unique)
    $sb = New-Object Text.StringBuilder
    if (-not $closed.Count) { [void]$sb.AppendLine("All tested SCCM ports are open from $($Local.Name) ($($Local.IP)). Nothing to request.") }
    else {
        [void]$sb.AppendLine("Please open the following ports from the client $($Local.Name) ($($Local.IP)) to the servers below. They are needed by Microsoft Configuration Manager (SCCM).")
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine(('{0,-16} {1,-16} {2,-28} {3,-16} {4,-11} {5}' -f 'Source', 'Source IP', 'Destination server', 'Destination IP', 'Port', 'Used by SCCM for'))
        foreach ($r in $closed) { [void]$sb.AppendLine(('{0,-16} {1,-16} {2,-28} {3,-16} {4,-11} {5}' -f $Local.Name, $Local.IP, $r.Server, $r.ServerIP, $r.Port, $r.Purpose)) }
    }
    if ($unknown.Count) { [void]$sb.AppendLine(''); [void]$sb.AppendLine("Not tested (name not found): $($unknown -join ', ')") }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('Port list: Microsoft Learn, "Ports used in Configuration Manager".')
    $sb.ToString()
}

function New-ReportHtml($Rows, $Local, [string]$Company = '', [string]$Color = '#1F4E79') {
    $e = { param($s) ConvertTo-Html1 $s }
    $closed = @($Rows | Where-Object Status -eq 'Closed')
    $servers = @($Rows | Select-Object -ExpandProperty Server -Unique)
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append("<!doctype html><html><head><meta charset='utf-8'><title>SCCM port check report - $(& $e $Local.Name)</title><style>body{font-family:'Segoe UI',Arial,sans-serif;font-size:13px;color:#1B1F24;margin:32px}h1{color:$Color;font-size:22px;margin:0}h2{font-size:15px;margin:22px 0 8px}h3{font-size:14px;margin:16px 0 6px}.sub{color:#5F6B7A}.bar{border-bottom:3px solid $Color;padding-bottom:10px;margin-bottom:16px}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #E3E6EB;vertical-align:top}th{background:#F5F7FA;color:#5F6B7A}.bad{background:#FDE7E5}.c{background:#C42B1C;color:#fff;font-weight:700;border-radius:4px;padding:1px 6px}.o{color:#0F7B3F;font-weight:600}.u{color:#8A95A3}.foot{margin-top:24px;color:#8A95A3;font-size:11.5px}</style></head><body>")
    [void]$sb.Append("<div class='bar'><h1>SCCM port check report</h1><div class='sub'>$(& $e $Company)$(if ($Company) { ' &middot; ' })$(Get-Date -Format 'd MMM yyyy HH:mm') &middot; client to SCCM servers &middot; request for firewall change</div></div>")
    [void]$sb.Append("<table style='width:auto'><tr><td class='u'>Source (client)</td><td><b>$(& $e $Local.Name)</b> &middot; $(& $e $Local.IP)$(if ($Local.Domain) { ' &middot; ' + (& $e $Local.Domain) })</td></tr><tr><td class='u'>Servers tested</td><td>$($servers.Count)</td></tr><tr><td class='u'>Result</td><td>$(if ($closed.Count) { "<b style='color:#C42B1C'>$($closed.Count) port(s) closed</b> on $(@($closed | Select-Object -ExpandProperty Server -Unique).Count) server(s)" } else { "<b class='o'>All tested ports are open</b>" })</td></tr></table>")
    if ($closed.Count) {
        [void]$sb.Append("<h2>Ports to open (client &rarr; server)</h2><table><tr><th>Source</th><th>Source IP</th><th>Destination server</th><th>Destination IP</th><th>Port</th><th>Used by SCCM for</th><th>What happened</th></tr>")
        foreach ($r in $closed) { [void]$sb.Append("<tr class='bad'><td>$(& $e $Local.Name)</td><td>$(& $e $Local.IP)</td><td><b>$(& $e $r.Server)</b></td><td>$(& $e $r.ServerIP)</td><td><b>$(& $e $r.Port)</b></td><td>$(& $e $r.Purpose)</td><td class='u'>$(& $e $r.Detail)</td></tr>") }
        [void]$sb.Append('</table>')
    }
    [void]$sb.Append('<h2>Every server</h2>')
    foreach ($s in $servers) {
        $sr = @($Rows | Where-Object Server -eq $s)
        $nc = @($sr | Where-Object Status -eq 'Closed').Count
        [void]$sb.Append("<h3>$(& $e $s) &middot; $(& $e $sr[0].ServerIP) <span class='u'>($(& $e $sr[0].Group))</span> &mdash; $(if ($sr[0].Status -eq 'Unknown') { "<span class='u'>$(& $e $sr[0].Detail)</span>" } elseif ($nc) { "<span style='color:#C42B1C'>$nc closed</span>" } else { "<span class='o'>all open</span>" })</h3>")
        [void]$sb.Append('<table><tr><th>Port</th><th>To role</th><th>Used by SCCM for</th><th>Status</th><th>Detail</th></tr>')
        foreach ($r in $sr) {
            $st = switch ($r.Status) { 'Open' { "<span class='o'>Open</span>" } 'Closed' { "<span class='c'>Closed</span>" } default { "<span class='u'>Not tested</span>" } }
            [void]$sb.Append("<tr$(if ($r.Status -eq 'Closed') { " class='bad'" })><td><b>$(& $e $r.Port)</b></td><td>$(& $e $r.Role)</td><td>$(& $e $r.Purpose)</td><td>$st</td><td class='u'>$(& $e $r.Detail)</td></tr>")
        }
        [void]$sb.Append('</table>')
    }
    [void]$sb.Append("<p class='u'>Not tested here: UDP ports (PXE 67/68/69/4011, Wake on LAN 9, multicast 63000-64000) cannot be checked with a connection test. A port that answers &quot;Refused&quot; usually means that SCCM role is not installed on that server, so check which roles each server has before asking to open it.</p>")
    [void]$sb.Append("<div class='foot'>Port list based on Microsoft Learn &quot;Ports used in Configuration Manager&quot;. Generated by SCCM Port Checker (Customized Patching Tool) &middot; Developed by Mostafa Adel Amin</div></body></html>")
    $sb.ToString()
}

function Save-Report($Rows, $Local, [string]$Folder, $Brand) {
    if (-not $Folder) { $Folder = [Environment]::GetFolderPath('Desktop') }
    if (-not $Folder -or -not (Test-Path -LiteralPath $Folder)) { $Folder = $PSScriptRoot }
    $base = Join-Path $Folder ("SCCM-Ports-{0}-{1:yyyyMMdd-HHmm}" -f $Local.Name, (Get-Date))
    [IO.File]::WriteAllText("$base.html", (New-ReportHtml $Rows $Local $Brand.Company $Brand.Color), (New-Object Text.UTF8Encoding($true)))
    $Rows | Select-Object @{ n = 'Source'; e = { $Local.Name } }, @{ n = 'SourceIP'; e = { $Local.IP } }, @{ n = 'Destination'; e = { $_.Server } }, @{ n = 'DestinationIP'; e = { $_.ServerIP } }, Group, Port, Role, Status, Detail, @{ n = 'UsedFor'; e = { $_.Purpose } } |
        Export-Csv -LiteralPath "$base.csv" -NoTypeInformation -Encoding UTF8
    [IO.File]::WriteAllText("$base.txt", (New-TicketText $Rows $Local), (New-Object Text.UTF8Encoding($true)))
    [pscustomobject]@{ Html = "$base.html"; Csv = "$base.csv"; Txt = "$base.txt" }
}

function Get-PortBrand {
    $b = [pscustomobject]@{ Company = ''; Color = '#1F4E79' }
    $f = Join-Path $PSScriptRoot 'branding.json'
    if (Test-Path -LiteralPath $f) { try { $s = Get-Content -LiteralPath $f -Raw | ConvertFrom-Json; if ($s.Company) { $b.Company = $s.Company }; if ($s.Color) { $b.Color = $s.Color } } catch { } }
    $b
}

# Dot-sourced by the tests: stop here (functions only).
if ($MyInvocation.InvocationName -eq '.') { return }

$brand = Get-PortBrand
if ($ServerFile) { $Servers = @($Servers) + @(Import-ServerListFile $ServerFile) }
$Servers = @(ConvertTo-ServerList (@($Servers) -join "`n"))

# ---------------------------------------------------------------- command line
if ($NoGui) {
    try {
        if (-not $Servers.Count) { Write-Host 'Give at least one server: -Servers CM01,10.10.1.20 or -ServerFile servers.txt' -ForegroundColor Red; exit 2 }
        $local = Get-LocalInfo
        Write-Host "Checking $($Servers.Count) server(s) from $($local.Name) ($($local.IP))..."
        $rows = Invoke-PortCheck (New-Targets $Servers (-not $NoDomainController) $local) $TimeoutMs
        foreach ($r in $rows) { Write-Host ('{0,-28} {1,-16} {2,-10} {3,-7} {4}' -f $r.Server, $r.ServerIP, $r.Port, $r.Status, $r.Detail) -ForegroundColor $(switch ($r.Status) { 'Open' { 'Green' } 'Closed' { 'Red' } default { 'Gray' } }) }
        $f = Save-Report $rows $local $OutFolder $brand
        Write-Host "Report: $($f.Html)"
        exit $(if (@($rows | Where-Object Status -eq 'Closed').Count) { 1 } else { 0 })
    } catch { Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red; exit 2 }
}

# ---------------------------------------------------------------- window
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()
$accent = try { [Drawing.ColorTranslator]::FromHtml($brand.Color) } catch { [Drawing.ColorTranslator]::FromHtml('#1F4E79') }
$red = [Drawing.Color]::FromArgb(196, 43, 28); $redBg = [Drawing.Color]::FromArgb(253, 231, 229)
$green = [Drawing.Color]::FromArgb(15, 123, 63); $greenBg = [Drawing.Color]::FromArgb(227, 244, 234)
$font = New-Object Drawing.Font('Segoe UI', 9)
$bold = New-Object Drawing.Font('Segoe UI', 9, [Drawing.FontStyle]::Bold)

$form = New-Object Windows.Forms.Form -Property @{ Text = 'SCCM Port Checker (client side)'; Size = New-Object Drawing.Size(1060, 720); MinimumSize = New-Object Drawing.Size(900, 600); StartPosition = 'CenterScreen'; Font = $font; BackColor = [Drawing.Color]::White }
function Add-C($parent, $type, $props) {
    # Properties are set one by one (Minimum/Maximum before Value), so a bad one is named in the error.
    $c = New-Object "Windows.Forms.$type"
    foreach ($k in @($props.Keys | Sort-Object { if ($_ -in 'Minimum', 'Maximum') { 0 } elseif ($_ -eq 'Value') { 2 } else { 1 } })) {
        try { $c.$k = $props[$k] } catch { throw "$type.$k = '$($props[$k])': $($_.Exception.Message)" }
    }
    $parent.Controls.Add($c); $c
}
$LR = [Windows.Forms.AnchorStyles]'Top, Left, Right'; $R = [Windows.Forms.AnchorStyles]'Top, Right'
$ALL = [Windows.Forms.AnchorStyles]'Top, Bottom, Left, Right'; $BL = [Windows.Forms.AnchorStyles]'Bottom, Left'; $BR = [Windows.Forms.AnchorStyles]'Bottom, Right'

$head = Add-C $form Panel @{ Dock = 'Top'; Height = 52; BackColor = $accent }
$fore = if ((0.299 * $accent.R + 0.587 * $accent.G + 0.114 * $accent.B) / 255 -gt 0.6) { [Drawing.Color]::Black } else { [Drawing.Color]::White }
Add-C $head Label @{ Text = 'SCCM Port Checker'; Location = '14,7'; AutoSize = $true; ForeColor = $fore; Font = New-Object Drawing.Font('Segoe UI', 13, [Drawing.FontStyle]::Bold) } | Out-Null
Add-C $head Label @{ Text = "$(if ($brand.Company) { $brand.Company + '  |  ' })Checks the ports this client needs to reach the SCCM servers"; Location = '16,31'; AutoSize = $true; ForeColor = $fore } | Out-Null
$foot = Add-C $form Panel @{ Dock = 'Bottom'; Height = 24; BackColor = [Drawing.Color]::FromArgb(45, 45, 48) }
Add-C $foot Label @{ Text = 'Developed by Mostafa Adel Amin'; Dock = 'Fill'; TextAlign = 'MiddleCenter'; ForeColor = [Drawing.Color]::White; Font = New-Object Drawing.Font('Segoe UI', 8.5, [Drawing.FontStyle]::Bold) } | Out-Null
# Fixed design size (1044 x 605) so anchors are measured right; it fills the window at the end.
$body = Add-C $form Panel @{ Location = '0,52'; Size = '1044,605' }
$body.BringToFront()

Add-C $body Label @{ Text = 'SCCM servers to check (name or IP, one per line: management point, distribution point, update point...)'; Location = '14,12'; AutoSize = $true; Font = $bold } | Out-Null
$txt = Add-C $body TextBox @{ Location = '16,34'; Size = '520,110'; Multiline = $true; ScrollBars = 'Vertical'; Font = New-Object Drawing.Font('Consolas', 10); Text = ($Servers -join "`r`n") }
$btnImport = Add-C $body Button @{ Text = 'Import list...'; Location = '546,34'; Size = '110,28' }
$btnClear = Add-C $body Button @{ Text = 'Clear'; Location = '546,66'; Size = '110,28' }
$lblCount = Add-C $body Label @{ Text = ''; Location = '546,100'; Size = '120,40'; ForeColor = [Drawing.Color]::Gray }

$grpPorts = Add-C $body GroupBox @{ Text = 'Ports to check on every server'; Location = '672,8'; Size = '360,136'; Anchor = $LR }
$chkPorts = Add-C $grpPorts CheckedListBox @{ Location = '10,20'; Size = '340,84'; CheckOnClick = $true; BorderStyle = 'None'; MultiColumn = $true; ColumnWidth = 110; Anchor = $LR }
foreach ($p in $script:ClientPorts) { [void]$chkPorts.Items.Add($p.Label, $true) }
$local = Get-LocalInfo
$chkDc = Add-C $grpPorts CheckBox @{ Text = $(if ($local.DomainController) { "Also check the domain controller ($($local.DomainController)): LDAP 389, GC 3268" } else { 'Also check the domain controller (none found)' }); Location = '10,106'; Size = '345,24'; Checked = [bool]$local.DomainController; Enabled = [bool]$local.DomainController; Anchor = $LR }

$lblInfo = Add-C $body Label @{ Text = "This client: $($local.Name)   IP: $($local.IP)$(if ($local.Domain) { "   Domain: $($local.Domain)" })"; Location = '16,154'; Size = '700,20'; Anchor = $LR }
$btnRun = Add-C $body Button @{ Text = 'Check ports'; Location = '892,150'; Size = '140,32'; Anchor = $R; BackColor = $accent; ForeColor = $fore; FlatStyle = 'Flat'; Font = $bold }
$lblSum = Add-C $body Label @{ Text = 'Enter the servers and click "Check ports". Red = closed: needs a firewall rule.'; Location = '16,180'; Size = '860,22'; Anchor = $LR; Font = $bold; ForeColor = [Drawing.Color]::Gray }

$grid = Add-C $body DataGridView @{ Location = '16,206'; Size = '1016,340'; Anchor = $ALL; ReadOnly = $true; AllowUserToAddRows = $false; AllowUserToDeleteRows = $false; RowHeadersVisible = $false; SelectionMode = 'FullRowSelect'; BackgroundColor = [Drawing.Color]::White; BorderStyle = 'FixedSingle'; AutoSizeRowsMode = 'None'; ColumnHeadersHeightSizeMode = 'AutoSize' }
foreach ($c in @(@('Server', 'Server', 140), @('IP', 'IP', 100), @('Port', 'Port', 78), @('Status', 'Status', 70), @('Role', 'To role', 210), @('Purpose', 'What SCCM uses it for', 330), @('Detail', 'Detail', 220))) {
    $col = New-Object Windows.Forms.DataGridViewTextBoxColumn -Property @{ Name = $c[0]; HeaderText = $c[1]; Width = $c[2] }
    [void]$grid.Columns.Add($col)
}
$grid.Columns['Purpose'].AutoSizeMode = 'Fill'
$grid.DefaultCellStyle.SelectionBackColor = [Drawing.Color]::FromArgb(230, 236, 243); $grid.DefaultCellStyle.SelectionForeColor = [Drawing.Color]::Black

$chkClosedOnly = Add-C $body CheckBox @{ Text = 'Show closed only'; Location = '16,562'; AutoSize = $true; Anchor = $BL }
$btnCopy = Add-C $body Button @{ Text = 'Copy ticket text'; Location = '150,558'; Size = '130,30'; Anchor = $BL; Enabled = $false }
$btnHtml = Add-C $body Button @{ Text = 'Save report'; Location = '286,558'; Size = '110,30'; Anchor = $BL; Enabled = $false }
$btnOpen = Add-C $body Button @{ Text = 'Open report'; Location = '402,558'; Size = '110,30'; Anchor = $BL; Enabled = $false }
$lblSaved = Add-C $body Label @{ Text = 'UDP ports (PXE, Wake on LAN, multicast) cannot be tested with a connection test.'; Location = '524,565'; Size = '508,20'; Anchor = [Windows.Forms.AnchorStyles]'Bottom, Left, Right'; ForeColor = [Drawing.Color]::Gray; AutoEllipsis = $true }

$script:Rows = @(); $script:Saved = $null
function Update-Count { $n = @(ConvertTo-ServerList $txt.Text).Count; $lblCount.Text = "$n server(s)" }
function Show-Rows {
    $grid.Rows.Clear()
    foreach ($r in $script:Rows) {
        if ($chkClosedOnly.Checked -and $r.Status -ne 'Closed') { continue }
        $i = $grid.Rows.Add($r.Server, $r.ServerIP, $r.Port, $(switch ($r.Status) { 'Open' { 'Open' } 'Closed' { 'CLOSED' } default { 'Not tested' } }), $r.Role, $r.Purpose, $r.Detail)
        $row = $grid.Rows[$i]
        $st = $row.Cells['Status'].Style
        switch ($r.Status) {
            'Closed' { $st.BackColor = $red; $st.ForeColor = [Drawing.Color]::White; $st.Font = $bold; $row.DefaultCellStyle.BackColor = $redBg }
            'Open' { $st.BackColor = $greenBg; $st.ForeColor = $green; $st.Font = $bold }
            default { $st.ForeColor = [Drawing.Color]::Gray }
        }
    }
}
function Invoke-Run {
    $list = @(ConvertTo-ServerList $txt.Text)
    if (-not $list.Count) { [void][Windows.Forms.MessageBox]::Show('Enter at least one SCCM server name or IP.', 'SCCM Port Checker', 'OK', 'Information'); return }
    $sel = @($script:ClientPorts | Where-Object { $chkPorts.CheckedItems -contains $_.Label })
    if (-not $sel.Count) { [void][Windows.Forms.MessageBox]::Show('Tick at least one port.', 'SCCM Port Checker', 'OK', 'Information'); return }
    $form.Cursor = 'WaitCursor'; $btnRun.Enabled = $false; $lblSum.ForeColor = [Drawing.Color]::Gray; $lblSum.Text = "Checking $($list.Count) server(s)..."; $form.Refresh()
    try {
        $old = $script:ClientPorts; $script:ClientPorts = $sel
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $script:Rows = @(Invoke-PortCheck (New-Targets $list $chkDc.Checked $local) $TimeoutMs)
        $script:ClientPorts = $old
        $closed = @($script:Rows | Where-Object Status -eq 'Closed')
        $unk = @($script:Rows | Where-Object Status -eq 'Unknown' | Select-Object -ExpandProperty Server -Unique)
        $lblSum.Text = "$(@($script:Rows | Select-Object -ExpandProperty Server -Unique).Count) server(s), $($script:Rows.Count) checks in $([Math]::Round($sw.Elapsed.TotalSeconds, 1)) s:  $($closed.Count) CLOSED,  $(@($script:Rows | Where-Object Status -eq 'Open').Count) open$(if ($unk.Count) { ",  not found: $($unk -join ', ')" })"
        $lblSum.ForeColor = if ($closed.Count -or $unk.Count) { $red } else { $green }
        Show-Rows
        $script:Saved = Save-Report $script:Rows $local $OutFolder $brand
        $lblSaved.Text = "Report saved: $($script:Saved.Html)"; $lblSaved.ForeColor = [Drawing.Color]::Black
        $btnCopy.Enabled = $btnHtml.Enabled = $btnOpen.Enabled = $true
    } catch {
        $lblSum.Text = "Error: $($_.Exception.Message)"; $lblSum.ForeColor = $red
    } finally { $form.Cursor = 'Default'; $btnRun.Enabled = $true }
}

$txt.Add_TextChanged({ Update-Count })
$btnClear.Add_Click({ $txt.Clear() })
$btnImport.Add_Click({
    $d = New-Object Windows.Forms.OpenFileDialog -Property @{ Filter = 'Server lists (*.txt;*.csv;*.xlsx)|*.txt;*.csv;*.xlsx|All files (*.*)|*.*'; Title = 'Import a list of SCCM servers' }
    if ($d.ShowDialog($form) -ne 'OK') { return }
    try {
        $l = @(Import-ServerListFile $d.FileName)
        $all = @(ConvertTo-ServerList (($txt.Text, ($l -join "`n")) -join "`n"))
        $txt.Text = $all -join "`r`n"
        $lblSum.ForeColor = [Drawing.Color]::Gray; $lblSum.Text = "Imported $($l.Count) server(s) from $([IO.Path]::GetFileName($d.FileName))."
    } catch { [void][Windows.Forms.MessageBox]::Show("Could not read the file: $($_.Exception.Message)", 'SCCM Port Checker', 'OK', 'Warning') }
})
$btnRun.Add_Click({ Invoke-Run })
$chkClosedOnly.Add_CheckedChanged({ Show-Rows })
$btnCopy.Add_Click({
    $t = New-TicketText $script:Rows $local
    $ok = $false
    for ($i = 0; $i -lt 5 -and -not $ok; $i++) { try { [Windows.Forms.Clipboard]::SetText($t); $ok = $true } catch { Start-Sleep -Milliseconds 150 } }
    if ($ok) { $lblSaved.Text = 'Ticket text copied. Paste it into the ticket for the security team.' }
    else { $lblSaved.Text = "Another program holds the clipboard. The ticket text is in $($script:Saved.Txt)" }
})
$btnHtml.Add_Click({
    $d = New-Object Windows.Forms.FolderBrowserDialog -Property @{ Description = 'Save the report (HTML, CSV and ticket text) to this folder' }
    if ($d.ShowDialog($form) -ne 'OK') { return }
    $script:Saved = Save-Report $script:Rows $local $d.SelectedPath $brand
    $lblSaved.Text = "Report saved: $($script:Saved.Html)"
})
$btnOpen.Add_Click({ if ($script:Saved) { Start-Process $script:Saved.Html } })
$body.Dock = 'Fill'
$form.Add_Shown({ $txt.SelectionLength = 0; $txt.SelectionStart = $txt.TextLength })
$form.AcceptButton = $null
Update-Count
if ($env:SPT_TEST -eq 'portchecker') {
    # Automated test: show the window off screen, run the check on -Servers, screenshot, close.
    $form.StartPosition = 'Manual'; $form.Location = New-Object Drawing.Point(-3000, 0); $form.ShowInTaskbar = $false
    $form.Show(); [Windows.Forms.Application]::DoEvents()
    Invoke-Run; [Windows.Forms.Application]::DoEvents()
    if ($env:SPT_SHOT) {
        $bmp = New-Object Drawing.Bitmap($form.Width, $form.Height)
        $form.DrawToBitmap($bmp, (New-Object Drawing.Rectangle(0, 0, $form.Width, $form.Height))); $bmp.Save($env:SPT_SHOT, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
    }
    $global:SptPortChecker = [pscustomobject]@{ Rows = $script:Rows; GridRows = $grid.Rows.Count; Summary = $lblSum.Text; Saved = $script:Saved; ClosedRed = @($grid.Rows | Where-Object { $_.Cells['Status'].Value -eq 'CLOSED' -and $_.Cells['Status'].Style.BackColor.ToArgb() -eq $red.ToArgb() }).Count }
    $form.Close(); return
}
[void]$form.ShowDialog()
