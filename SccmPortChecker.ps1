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
# Saved files (settings, sign-ins, branding, libraries) live in %ProgramData%\CustomizedPatchingTool (ToolHost.ps1),
# so the tool's own folder can be Program Files. A copy without ToolHost.ps1 keeps them next to its scripts.
if (-not (Get-Command Get-CptDataFolder -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'ToolHost.ps1'))) { . (Join-Path $PSScriptRoot 'ToolHost.ps1') }
$script:CptData = if (Get-Command Get-CptDataFolder -ErrorAction SilentlyContinue) { Get-CptDataFolder } else { $PSScriptRoot }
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
    # Default: a Reports folder next to the checker (portable copy); where that is not writable
    # (Program Files, a read-only share) the Desktop. Never the TEMP folder.
    if (-not $Folder) {
        $r = Join-Path $PSScriptRoot 'Reports'
        try { [void](New-Item -ItemType Directory -Force -Path $r -ErrorAction Stop); $t = Join-Path $r '.write-test'; [IO.File]::WriteAllText($t, ''); Remove-Item -LiteralPath $t -Force; $Folder = $r }
        catch { $Folder = [Environment]::GetFolderPath('Desktop') }
    }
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
    $f = Join-Path $script:CptData 'branding.json'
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

# ---------------------------------------------------------------- window (WPF, same look as the main tool's modern window)
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms, System.Drawing
$local = Get-LocalInfo
$accentHex = if ($brand.Color -match '^#[0-9A-Fa-f]{6}$') { $brand.Color } else { '#1F4E79' }
$ac = [Drawing.ColorTranslator]::FromHtml($accentHex)
$onAccent = if ((0.299 * $ac.R + 0.587 * $ac.G + 0.114 * $ac.B) / 255 -gt 0.6) { '#1B1F24' } else { '#FFFFFF' }
$soft = '#{0:X2}{1:X2}{2:X2}' -f [int](255 - (255 - $ac.R) * 0.12), [int](255 - (255 - $ac.G) * 0.12), [int](255 - (255 - $ac.B) * 0.12)

[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="SCCM Port Checker (client side)" Width="1140" Height="800" MinWidth="900" MinHeight="600"
        WindowStartupLocation="CenterScreen" FontFamily="Segoe UI" FontSize="13" Background="#F5F6F8" Foreground="#1B1F24"
        UseLayoutRounding="True" TextOptions.TextFormattingMode="Display">
  <Window.Resources>
    <SolidColorBrush x:Key="Accent" Color="#1F4E79"/>
    <SolidColorBrush x:Key="AccentText" Color="#FFFFFF"/>
    <SolidColorBrush x:Key="AccentSoft" Color="#E4ECF4"/>
    <SolidColorBrush x:Key="Line" Color="#E3E6EA"/>
    <SolidColorBrush x:Key="SubText" Color="#5F6670"/>
    <Style x:Key="Sub" TargetType="TextBlock"><Setter Property="Foreground" Value="{StaticResource SubText}"/><Setter Property="TextWrapping" Value="Wrap"/></Style>
    <Style x:Key="H2" TargetType="TextBlock"><Setter Property="FontSize" Value="15"/><Setter Property="FontWeight" Value="SemiBold"/></Style>
    <Style x:Key="Card" TargetType="Border">
      <Setter Property="Background" Value="White"/><Setter Property="BorderBrush" Value="{StaticResource Line}"/>
      <Setter Property="BorderThickness" Value="1"/><Setter Property="CornerRadius" Value="8"/><Setter Property="Padding" Value="16,14"/>
    </Style>
    <Style TargetType="Button">
      <Setter Property="Background" Value="White"/><Setter Property="Foreground" Value="#1B1F24"/>
      <Setter Property="BorderBrush" Value="#D5DAE0"/><Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="14,6"/><Setter Property="Margin" Value="0,0,8,0"/><Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="b" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="6" Padding="{TemplateBinding Padding}">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="Opacity" Value="0.85"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter TargetName="b" Property="Opacity" Value="0.45"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="Primary" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
      <Setter Property="Background" Value="{DynamicResource Accent}"/><Setter Property="Foreground" Value="{DynamicResource AccentText}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource Accent}"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Padding" Value="22,8"/>
    </Style>
    <!-- a port is a chip: ticked = accent border and a check mark -->
    <Style x:Key="PortChip" TargetType="CheckBox">
      <Setter Property="Margin" Value="0,0,8,8"/><Setter Property="Cursor" Value="Hand"/><Setter Property="Foreground" Value="#1B1F24"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="CheckBox">
            <Border x:Name="b" BorderThickness="1" BorderBrush="#D5DAE0" Background="White" CornerRadius="15" Padding="10,5,12,5">
              <StackPanel Orientation="Horizontal">
                <TextBlock x:Name="m" Text="&#xE73E;" FontFamily="Segoe MDL2 Assets" FontSize="11" Margin="0,1,6,0" VerticalAlignment="Center" Foreground="{DynamicResource Accent}" Visibility="Hidden"/>
                <ContentPresenter VerticalAlignment="Center"/>
              </StackPanel>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsChecked" Value="True"><Setter TargetName="b" Property="BorderBrush" Value="{DynamicResource Accent}"/><Setter TargetName="b" Property="Background" Value="{DynamicResource AccentSoft}"/><Setter TargetName="m" Property="Visibility" Value="Visible"/></Trigger>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="BorderBrush" Value="{DynamicResource Accent}"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="CheckBox"><Setter Property="VerticalContentAlignment" Value="Center"/></Style>
    <Style TargetType="TextBox"><Setter Property="BorderBrush" Value="#D5DAE0"/><Setter Property="Padding" Value="6,5"/></Style>
    <!-- result tiles -->
    <Style x:Key="Tile" TargetType="Border">
      <Setter Property="Background" Value="#F7F8FA"/><Setter Property="BorderBrush" Value="{StaticResource Line}"/><Setter Property="BorderThickness" Value="1"/>
      <Setter Property="CornerRadius" Value="8"/><Setter Property="Padding" Value="14,6"/><Setter Property="Margin" Value="8,0,0,0"/><Setter Property="MinWidth" Value="92"/>
    </Style>
    <Style x:Key="TileNum" TargetType="TextBlock"><Setter Property="FontSize" Value="22"/><Setter Property="FontWeight" Value="SemiBold"/></Style>
    <Style x:Key="TileLbl" TargetType="TextBlock"><Setter Property="FontSize" Value="11.5"/><Setter Property="Foreground" Value="{StaticResource SubText}"/></Style>
    <!-- table -->
    <Style TargetType="DataGrid">
      <Setter Property="Background" Value="White"/><Setter Property="BorderThickness" Value="0"/><Setter Property="GridLinesVisibility" Value="Horizontal"/>
      <Setter Property="HorizontalGridLinesBrush" Value="{StaticResource Line}"/><Setter Property="VerticalGridLinesBrush" Value="Transparent"/><Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="RowHeight" Value="36"/><Setter Property="AutoGenerateColumns" Value="False"/><Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="CanUserDeleteRows" Value="False"/><Setter Property="IsReadOnly" Value="True"/><Setter Property="SelectionMode" Value="Extended"/>
    </Style>
    <Style TargetType="DataGridColumnHeader">
      <Setter Property="Background" Value="White"/><Setter Property="Foreground" Value="{StaticResource SubText}"/><Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Padding" Value="10,8"/><Setter Property="BorderBrush" Value="{StaticResource Line}"/><Setter Property="BorderThickness" Value="0,0,0,1"/>
    </Style>
    <Style TargetType="DataGridRow"><Setter Property="Background" Value="{Binding RowBg}"/><Setter Property="ToolTip" Value="{Binding Tip}"/></Style>
    <Style TargetType="DataGridCell">
      <Style.Resources><Style TargetType="TextBlock"><Setter Property="TextTrimming" Value="CharacterEllipsis"/></Style></Style.Resources>
      <Setter Property="BorderThickness" Value="0"/><Setter Property="Padding" Value="10,0"/><Setter Property="Background" Value="Transparent"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="DataGridCell">
            <Border Background="{TemplateBinding Background}" Padding="{TemplateBinding Padding}"><ContentPresenter VerticalAlignment="Center"/></Border>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
      <Style.Triggers><Trigger Property="IsSelected" Value="True"><Setter Property="Background" Value="{DynamicResource AccentSoft}"/><Setter Property="Foreground" Value="#1B1F24"/></Trigger></Style.Triggers>
    </Style>
    <DataTemplate x:Key="StatusPill">
      <Border Background="{Binding PillBg}" CornerRadius="10" Padding="10,2" HorizontalAlignment="Left"><TextBlock Text="{Binding Pill}" Foreground="{Binding PillFg}" FontSize="12" FontWeight="SemiBold"/></Border>
    </DataTemplate>
  </Window.Resources>

  <Grid Background="#F5F6F8">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>

    <!-- header -->
    <Border Grid.Row="0" Background="{DynamicResource Accent}" Padding="20,12">
      <Grid>
        <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
        <Border Width="42" Height="42" CornerRadius="10" Background="#26FFFFFF" VerticalAlignment="Center">
          <TextBlock Text="&#xE968;" FontFamily="Segoe MDL2 Assets" FontSize="20" Foreground="{DynamicResource AccentText}" HorizontalAlignment="Center" VerticalAlignment="Center"/>
        </Border>
        <StackPanel Grid.Column="1" Margin="14,0,16,0" VerticalAlignment="Center">
          <TextBlock Text="SCCM Port Checker" FontSize="20" FontWeight="SemiBold" Foreground="{DynamicResource AccentText}" TextTrimming="CharacterEllipsis"/>
          <TextBlock x:Name="SubTitle" Text="Client side: checks the ports this computer needs to reach the SCCM servers" Foreground="{DynamicResource AccentText}" Opacity="0.85" TextTrimming="CharacterEllipsis"/>
        </StackPanel>
        <Border Grid.Column="2" Background="#1FFFFFFF" CornerRadius="8" Padding="14,6" VerticalAlignment="Center">
          <StackPanel>
            <TextBlock Text="THIS CLIENT" FontSize="10.5" FontWeight="SemiBold" Foreground="{DynamicResource AccentText}" Opacity="0.75"/>
            <TextBlock x:Name="ClientName" FontWeight="SemiBold" Foreground="{DynamicResource AccentText}" MaxWidth="320" TextTrimming="CharacterEllipsis"/>
            <TextBlock x:Name="ClientMore" FontSize="12" Foreground="{DynamicResource AccentText}" Opacity="0.85" MaxWidth="320" TextTrimming="CharacterEllipsis"/>
          </StackPanel>
        </Border>
      </Grid>
    </Border>

    <!-- body -->
    <!-- the body fills the window; on a very small screen it keeps a usable size and scrolls -->
    <ScrollViewer Grid.Row="1" x:Name="BodyScroll" Margin="16,14,16,12" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto">
    <Grid MinWidth="840" MinHeight="560" Width="{Binding ViewportWidth, ElementName=BodyScroll}" Height="{Binding ViewportHeight, ElementName=BodyScroll}">
      <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
      <Grid Grid.Row="0">
        <Grid.ColumnDefinitions><ColumnDefinition Width="*" MinWidth="320"/><ColumnDefinition Width="14"/><ColumnDefinition Width="1.25*" MinWidth="400"/></Grid.ColumnDefinitions>
        <!-- 1. servers -->
        <Border Grid.Column="0" Style="{StaticResource Card}">
          <DockPanel>
            <StackPanel DockPanel.Dock="Top" Margin="0,0,0,8">
              <TextBlock Text="1. SCCM servers" Style="{StaticResource H2}"/>
              <TextBlock Text="Name or IP, one per line: management point, distribution point, software update point." Style="{StaticResource Sub}" Margin="0,2,0,0"/>
            </StackPanel>
            <Grid DockPanel.Dock="Bottom" Margin="0,10,0,0">
              <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
              <Button x:Name="BtnImport" Content="Import list..." ToolTip="A .txt, .csv or .xlsx file with one server per line or a Server / Name / IP column"/>
              <Button x:Name="BtnClear" Grid.Column="1" Content="Clear"/>
              <TextBlock x:Name="CountText" Grid.Column="2" Style="{StaticResource Sub}" HorizontalAlignment="Right" VerticalAlignment="Center" TextWrapping="NoWrap"/>
            </Grid>
            <TextBox x:Name="ServerBox" AcceptsReturn="True" TextWrapping="NoWrap" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto" FontFamily="Consolas" FontSize="13.5" MinHeight="96"/>
          </DockPanel>
        </Border>
        <!-- 2. ports -->
        <Border Grid.Column="2" Style="{StaticResource Card}">
          <DockPanel>
            <StackPanel DockPanel.Dock="Top" Margin="0,0,0,10">
              <TextBlock Text="2. Ports to check on every server" Style="{StaticResource H2}"/>
              <TextBlock Text="Point at a port to see what SCCM uses it for." Style="{StaticResource Sub}" Margin="0,2,0,0"/>
            </StackPanel>
            <Grid DockPanel.Dock="Bottom" Margin="0,6,0,0">
              <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
              <CheckBox x:Name="ChkDc" VerticalAlignment="Center" Margin="0,0,12,0">
                <TextBlock x:Name="ChkDcText" TextWrapping="Wrap"/>
              </CheckBox>
              <Button x:Name="BtnRun" Grid.Column="1" Style="{StaticResource Primary}" Margin="0">
                <StackPanel Orientation="Horizontal"><TextBlock Text="&#xE768;" FontFamily="Segoe MDL2 Assets" FontSize="12" Margin="0,1,8,0" VerticalAlignment="Center"/><TextBlock x:Name="BtnRunText" Text="Check ports"/></StackPanel>
              </Button>
            </Grid>
            <WrapPanel x:Name="PortPanel"/>
          </DockPanel>
        </Border>
      </Grid>

      <!-- 3. results -->
      <Border Grid.Row="1" Style="{StaticResource Card}" Margin="0,14,0,0" Padding="16,14,16,12">
        <Grid>
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*" MinHeight="150"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
          <Grid Grid.Row="0">
            <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
            <StackPanel VerticalAlignment="Center" Margin="0,0,8,0">
              <TextBlock Text="3. Result" Style="{StaticResource H2}"/>
              <Border x:Name="SumBox" Background="#EEF0F3" CornerRadius="6" Padding="10,6" Margin="0,6,0,0" HorizontalAlignment="Left">
                <TextBlock x:Name="SumText" Text="Enter the servers and click &quot;Check ports&quot;. Red = closed: needs a firewall rule." Foreground="#5F6670" FontWeight="SemiBold" TextWrapping="Wrap"/>
              </Border>
            </StackPanel>
            <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
              <Border Style="{StaticResource Tile}"><StackPanel><TextBlock x:Name="NumServers" Text="-" Style="{StaticResource TileNum}"/><TextBlock Text="Servers" Style="{StaticResource TileLbl}"/></StackPanel></Border>
              <Border Style="{StaticResource Tile}"><StackPanel><TextBlock x:Name="NumClosed" Text="-" Style="{StaticResource TileNum}" Foreground="#C42B1C"/><TextBlock Text="Closed" Style="{StaticResource TileLbl}"/></StackPanel></Border>
              <Border Style="{StaticResource Tile}"><StackPanel><TextBlock x:Name="NumOpen" Text="-" Style="{StaticResource TileNum}" Foreground="#1E7B34"/><TextBlock Text="Open" Style="{StaticResource TileLbl}"/></StackPanel></Border>
              <Border Style="{StaticResource Tile}"><StackPanel><TextBlock x:Name="NumUnknown" Text="-" Style="{StaticResource TileNum}" Foreground="#5F6670"/><TextBlock Text="Not tested" Style="{StaticResource TileLbl}"/></StackPanel></Border>
            </StackPanel>
          </Grid>
          <Border Grid.Row="1" BorderBrush="{StaticResource Line}" BorderThickness="1" CornerRadius="6" Margin="0,12,0,10" Padding="1">
            <DataGrid x:Name="Results" MinHeight="120">
              <DataGrid.Columns>
                <DataGridTextColumn Header="Server" Binding="{Binding Server}" Width="1.1*" MinWidth="130"/>
                <DataGridTextColumn Header="IP" Binding="{Binding IP}" Width="118" MinWidth="118"/>
                <DataGridTextColumn Header="Port" Binding="{Binding Port}" Width="96" MinWidth="96"/>
                <DataGridTemplateColumn Header="Status" Width="112" MinWidth="112" CellTemplate="{StaticResource StatusPill}" SortMemberPath="Pill"/>
                <DataGridTextColumn Header="To role" Binding="{Binding Role}" Width="1.3*" MinWidth="150"/>
                <DataGridTextColumn Header="What SCCM uses it for" Binding="{Binding Purpose}" Width="2*" MinWidth="180"/>
                <DataGridTextColumn Header="Detail" Binding="{Binding Detail}" Width="1.4*" MinWidth="140"/>
              </DataGrid.Columns>
            </DataGrid>
          </Border>
          <Grid Grid.Row="2">
            <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
            <CheckBox x:Name="ChkClosedOnly" Content="Show closed only" VerticalAlignment="Center" Margin="0,0,16,0"/>
            <StackPanel Grid.Column="1" Orientation="Horizontal">
              <Button x:Name="BtnCopy" Content="Copy ticket text" IsEnabled="False" ToolTip="The ports to open, ready to paste into a ticket for the security / firewall team"/>
              <Button x:Name="BtnSave" Content="Save report to..." IsEnabled="False"/>
              <Button x:Name="BtnOpen" Content="Open report" IsEnabled="False"/>
            </StackPanel>
            <TextBlock x:Name="SavedText" Grid.Column="2" Style="{StaticResource Sub}" TextWrapping="NoWrap" TextTrimming="CharacterEllipsis" VerticalAlignment="Center" Margin="8,0,0,0"
                       Text="UDP ports (PXE, Wake on LAN, multicast) cannot be tested with a connection test."/>
          </Grid>
        </Grid>
      </Border>
    </Grid>
    </ScrollViewer>


    <!-- footer -->
    <Border Grid.Row="2" Background="#EDEFF2" BorderBrush="{StaticResource Line}" BorderThickness="0,1,0,0" Padding="14,5">
      <Grid>
        <TextBlock x:Name="FooterLeft" Style="{StaticResource Sub}" FontSize="12" HorizontalAlignment="Left" TextWrapping="NoWrap" TextTrimming="CharacterEllipsis" MaxWidth="330"/>
        <TextBlock Text="Developed by Mostafa Adel Amin" FontWeight="SemiBold" FontSize="12" HorizontalAlignment="Center"/>
        <TextBlock Text="Port list: Microsoft Learn" Style="{StaticResource Sub}" FontSize="12" HorizontalAlignment="Right" TextWrapping="NoWrap"/>
      </Grid>
    </Border>
  </Grid>
</Window>
'@
$win = [Windows.Markup.XamlReader]::Load((New-Object Xml.XmlNodeReader $xaml))
$El = @{}; foreach ($n in $xaml.SelectNodes('//*[@*[local-name()="Name"]]')) { $k = $n.GetAttribute('Name', 'http://schemas.microsoft.com/winfx/2006/xaml'); if ($k -and $k -notin 'b', 'm') { $El[$k] = $win.FindName($k) } }
function ConvertTo-Brush([string]$Hex) { $b = New-Object Windows.Media.SolidColorBrush ([Windows.Media.ColorConverter]::ConvertFromString($Hex)); $b.Freeze(); $b }
$win.Resources['Accent'] = (ConvertTo-Brush $accentHex).PSObject.BaseObject
$win.Resources['AccentText'] = (ConvertTo-Brush $onAccent).PSObject.BaseObject
$win.Resources['AccentSoft'] = (ConvertTo-Brush $soft).PSObject.BaseObject
$script:Pill = @{ Closed = @('#C42B1C', '#FFFFFF', 'CLOSED', '#FDF0EE'); Open = @('#E6F4EA', '#1E7B34', 'Open', '#FFFFFF'); Unknown = @('#EEF0F3', '#5F6670', 'Not tested', '#FFFFFF') }

if ($brand.Company) { $El.SubTitle.Text = "$($brand.Company)  |  client side: checks the ports this computer needs to reach the SCCM servers"; $El.FooterLeft.Text = $brand.Company }
$El.ClientName.Text = $local.Name
$El.ClientMore.Text = (@("IP $(if ($local.IP) { $local.IP } else { 'unknown' })", $local.Domain) | Where-Object { $_ }) -join '  |  '
$El.ServerBox.Text = $Servers -join "`r`n"
$El.ChkDcText.Text = if ($local.DomainController) { "Also check the domain controller $($local.DomainController) (LDAP 389, GC 3268)" } else { 'Also check the domain controller (none found)' }
$El.ChkDc.IsChecked = [bool]$local.DomainController; $El.ChkDc.IsEnabled = [bool]$local.DomainController

# One chip per port; the tooltip says what SCCM uses it for.
$script:PortChips = @{}
foreach ($p in $script:ClientPorts) {
    $cb = New-Object Windows.Controls.CheckBox
    $cb.Style = $win.Resources['PortChip']; $cb.IsChecked = $true
    $cb.Content = if ($p.Kind -eq 'Icmp') { 'Ping (ICMP)' } else { $p.Label }
    $cb.ToolTip = "$($p.Label): $($p.Role)`n$($p.Purpose)"
    [void]$El.PortPanel.Children.Add($cb); $script:PortChips[$p.Key] = $cb
}

$script:Rows = @(); $script:Saved = $null; $script:Job = $null
function Set-Summary([string]$Text, [string]$Kind = '') {
    $c = switch ($Kind) { 'Bad' { @('#FDE7E5', '#B3261E') } 'Ok' { @('#E6F4EA', '#1E7B34') } 'Busy' { @($soft, $accentHex) } default { @('#EEF0F3', '#5F6670') } }
    $El.SumBox.Background = ConvertTo-Brush $c[0]; $El.SumText.Foreground = ConvertTo-Brush $c[1]; $El.SumText.Text = $Text
}
function Update-Count { $n = @(ConvertTo-ServerList $El.ServerBox.Text).Count; $El.CountText.Text = if ($n -eq 1) { '1 server' } else { "$n servers" } }
function Show-Rows {
    $items = foreach ($r in $script:Rows) {
        if ($El.ChkClosedOnly.IsChecked -and $r.Status -ne 'Closed') { continue }
        $c = $script:Pill[$(if ($r.Status -in 'Open', 'Closed') { $r.Status } else { 'Unknown' })]
        [pscustomobject]@{ Server = $r.Server; IP = $(if ($r.ServerIP) { $r.ServerIP } else { '-' }); Port = $r.Port; Status = $r.Status; Pill = $c[2]; PillBg = $c[0]; PillFg = $c[1]; RowBg = $c[3]
            Role = $r.Role; Purpose = $r.Purpose; Detail = $r.Detail; Tip = "$($r.Port) on $($r.Server): $($r.Purpose)$(if ($r.Detail) { "`n$($r.Detail)" })" }
    }
    $El.Results.ItemsSource = @($items)
}
function Complete-Check($Rows, [double]$Seconds) {
    $script:Rows = @($Rows)
    $closed = @($script:Rows | Where-Object Status -eq 'Closed')
    $open = @($script:Rows | Where-Object Status -eq 'Open')
    $unk = @($script:Rows | Where-Object Status -eq 'Unknown' | Select-Object -ExpandProperty Server -Unique)
    $nsrv = @($script:Rows | Select-Object -ExpandProperty Server -Unique).Count
    $El.NumServers.Text = $nsrv; $El.NumClosed.Text = $closed.Count; $El.NumOpen.Text = $open.Count; $El.NumUnknown.Text = @($script:Rows | Where-Object Status -eq 'Unknown').Count
    $t = "$nsrv server(s), $($script:Rows.Count) checks in $([Math]::Round($Seconds, 1)) s: "
    $t += if ($closed.Count) { "$($closed.Count) closed on $(@($closed | Select-Object -ExpandProperty Server -Unique).Count) server(s), they need a firewall rule." } else { 'every port is open.' }
    if ($unk.Count) { $t += "  Not found: $($unk -join ', ')" }
    Set-Summary $t $(if ($closed.Count -or $unk.Count) { 'Bad' } else { 'Ok' })
    Show-Rows
    try {
        $script:Saved = Save-Report $script:Rows $local $OutFolder $brand
        $El.SavedText.Text = "Report saved: $($script:Saved.Html)"; $El.SavedText.ToolTip = $script:Saved.Html
    } catch { $El.SavedText.Text = "The report could not be saved: $($_.Exception.Message)" }
    $El.BtnCopy.IsEnabled = $El.BtnSave.IsEnabled = $true; $El.BtnOpen.IsEnabled = [bool]$script:Saved
}
function Set-Busy([bool]$On) {
    $El.BtnRun.IsEnabled = -not $On; $El.BtnRunText.Text = if ($On) { 'Checking...' } else { 'Check ports' }
    $win.Cursor = if ($On) { [Windows.Input.Cursors]::AppStarting } else { $null }
}
# The check runs in the background so the window stays responsive; -Wait runs it here (tests).
$script:CheckCode = [scriptblock]::Create("param(`$T, `$Ms) function Invoke-PortCheck {${function:Invoke-PortCheck}}; Invoke-PortCheck `$T `$Ms")
$script:JobTimer = New-Object Windows.Threading.DispatcherTimer -Property @{ Interval = [TimeSpan]::FromMilliseconds(200) }
$script:JobTimer.Add_Tick({
    $j = $script:Job; if (-not $j) { $script:JobTimer.Stop(); return }
    if (-not $j.Handle.IsCompleted) { Set-Summary "Checking $($j.Count) server(s)... $([int]$j.Watch.Elapsed.TotalSeconds) s" 'Busy'; return }
    $script:JobTimer.Stop(); $script:Job = $null
    try {
        $rows = $j.PS.EndInvoke($j.Handle)
        if ($j.PS.Streams.Error.Count) { throw $j.PS.Streams.Error[0].Exception }
        Complete-Check @($rows) $j.Watch.Elapsed.TotalSeconds
    } catch { Set-Summary "Error: $($_.Exception.Message)" 'Bad' }
    finally { try { $j.PS.Runspace.Close(); $j.PS.Dispose() } catch { }; Set-Busy $false }
})
function Start-Check([switch]$Wait) {
    if ($script:Job) { return }
    $list = @(ConvertTo-ServerList $El.ServerBox.Text)
    if (-not $list.Count) { Set-Summary 'Enter at least one SCCM server name or IP (box 1).' 'Bad'; $El.ServerBox.Focus() | Out-Null; return }
    $sel = @($script:ClientPorts | Where-Object { $script:PortChips[$_.Key].IsChecked })
    if (-not $sel.Count) { Set-Summary 'Tick at least one port (box 2).' 'Bad'; return }
    $old = $script:ClientPorts; $script:ClientPorts = $sel
    try { $targets = @(New-Targets $list ([bool]$El.ChkDc.IsChecked) $local) } finally { $script:ClientPorts = $old }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    if ($Wait) {
        try { Complete-Check @(Invoke-PortCheck $targets $TimeoutMs) $watch.Elapsed.TotalSeconds } catch { Set-Summary "Error: $($_.Exception.Message)" 'Bad' }
        return
    }
    Set-Busy $true; Set-Summary "Checking $($targets.Count) server(s)..." 'Busy'
    $ps = [powershell]::Create(); [void]$ps.AddScript($script:CheckCode).AddArgument($targets).AddArgument($TimeoutMs)
    $script:Job = @{ PS = $ps; Handle = $ps.BeginInvoke(); Watch = $watch; Count = $targets.Count }
    $script:JobTimer.Start()
}

$El.ServerBox.Add_TextChanged({ Update-Count })
$El.BtnClear.Add_Click({ $El.ServerBox.Clear(); $El.ServerBox.Focus() | Out-Null })
$El.BtnImport.Add_Click({
    $d = New-Object Microsoft.Win32.OpenFileDialog -Property @{ Filter = 'Server lists (*.txt;*.csv;*.xlsx)|*.txt;*.csv;*.xlsx|All files (*.*)|*.*'; Title = 'Import a list of SCCM servers' }
    if (-not $d.ShowDialog($win)) { return }
    try {
        $l = @(Import-ServerListFile $d.FileName)
        $El.ServerBox.Text = @(ConvertTo-ServerList (($El.ServerBox.Text, ($l -join "`n")) -join "`n")) -join "`r`n"
        Set-Summary "Imported $($l.Count) server(s) from $([IO.Path]::GetFileName($d.FileName))."
    } catch { Set-Summary "Could not read the file: $($_.Exception.Message)" 'Bad' }
})
$El.BtnRun.Add_Click({ Start-Check })
$El.ChkClosedOnly.Add_Click({ Show-Rows })
$El.BtnCopy.Add_Click({
    $t = New-TicketText $script:Rows $local
    $ok = $false
    for ($i = 0; $i -lt 5 -and -not $ok; $i++) { try { [Windows.Clipboard]::SetText($t); $ok = $true } catch { Start-Sleep -Milliseconds 150 } }
    $El.SavedText.Text = if ($ok) { 'Ticket text copied. Paste it into the ticket for the security team.' } else { "Another program holds the clipboard. The ticket text is in $($script:Saved.Txt)" }
})
$El.BtnSave.Add_Click({
    $d = New-Object Windows.Forms.FolderBrowserDialog -Property @{ Description = 'Save the report (HTML, CSV and ticket text) to this folder' }
    if ($d.ShowDialog() -ne 'OK') { return }
    try { $script:Saved = Save-Report $script:Rows $local $d.SelectedPath $brand; $El.SavedText.Text = "Report saved: $($script:Saved.Html)"; $El.BtnOpen.IsEnabled = $true }
    catch { $El.SavedText.Text = "Not saved: $($_.Exception.Message)" }
})
$El.BtnOpen.Add_Click({ if ($script:Saved) { try { Start-Process $script:Saved.Html } catch { } } })
$win.Add_Closing({ if ($script:Job) { try { $script:Job.PS.Stop() } catch { } } })
# Never bigger than the screen (a 125% or 150% display on a small laptop).
$wa = [Windows.SystemParameters]::WorkArea
if ($win.Height -gt $wa.Height) { $win.MinHeight = [Math]::Min($win.MinHeight, $wa.Height); $win.Height = $wa.Height }
if ($win.Width -gt $wa.Width) { $win.MinWidth = [Math]::Min($win.MinWidth, $wa.Width); $win.Width = $wa.Width }
Update-Count

if ($env:SPT_TEST -eq 'portchecker') {
    # Automated test: open the window off screen, check -Servers, save a picture, close.
    $win.WindowStartupLocation = 'Manual'; $win.Left = -4000; $win.Top = 0; $win.ShowInTaskbar = $false
    if ($env:SPT_SIZE) { $win.Width, $win.Height = [double[]]($env:SPT_SIZE -split 'x') }
    $win.Add_ContentRendered({
        try {
            Start-Check -Wait
            $win.UpdateLayout(); [void]$win.Dispatcher.Invoke([Action]{ }, [Windows.Threading.DispatcherPriority]::ApplicationIdle)
            if ($env:SPT_SHOT) {
                $c = $win.Content; $sc = [Windows.Media.VisualTreeHelper]::GetDpi($c).DpiScaleX
                $rtb = [Windows.Media.Imaging.RenderTargetBitmap]::new([int]($c.ActualWidth * $sc), [int]($c.ActualHeight * $sc), [double](96 * $sc), [double](96 * $sc), [Windows.Media.PixelFormats]::Pbgra32)
                $rtb.Render($c)
                $enc = New-Object Windows.Media.Imaging.PngBitmapEncoder; $enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($rtb))
                $fs = [IO.File]::Create($env:SPT_SHOT); try { $enc.Save($fs) } finally { $fs.Close() }
            }
            $items = @($El.Results.ItemsSource)
            $global:SptPortChecker = [pscustomobject]@{ Rows = $script:Rows; GridRows = $El.Results.Items.Count; Summary = $El.SumText.Text; Saved = $script:Saved
                ClosedRed = @($items | Where-Object { $_.Pill -eq 'CLOSED' -and $_.PillBg -eq '#C42B1C' }).Count; El = $El }
            if ($global:SptProbe) { & $global:SptProbe $win }
        } catch { $global:SptPortChecker = [pscustomobject]@{ Error = $_.Exception.Message; Rows = @(); ClosedRed = 0 } }
        $win.Close()
    })
    if (Get-Command Set-CptWindowIdentity -ErrorAction SilentlyContinue) { Set-CptWindowIdentity $win 'AgentPorts' }   # tool icon in the taskbar
    [void]$win.ShowDialog()
    return
}
if (Get-Command Set-CptWindowIdentity -ErrorAction SilentlyContinue) { Set-CptWindowIdentity $win 'AgentPorts' }   # tool icon in the taskbar
[void]$win.ShowDialog()
