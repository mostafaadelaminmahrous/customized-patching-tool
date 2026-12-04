# WindowsUpdatesCore.ps1 - "Windows security updates" page of the Customized Patching Tool.
# Dot-sourced by PatchingCore.ps1. All sources are Microsoft's own:
#   - Microsoft Update Catalog (catalog.update.microsoft.com): Windows, .NET Framework, servicing stack, SQL Server
#   - .NET release metadata (builds.dotnet.microsoft.com): .NET / ASP.NET Core runtimes (with SHA512)
#   - Microsoft download links (go.microsoft.com / aka.ms): Defender definitions, MSRT, ODBC/OLE DB drivers, SSMS, Visual Studio
# Every file is checked: SHA512 where Microsoft publishes it, otherwise a valid Microsoft digital signature.

# ---------------------------------------------------------------- what the page offers
$script:WinUpdOS = [ordered]@{
    'Win11-25H2' = @{ Label = 'Windows 11 25H2 (x64)'; Query = 'Windows 11, version 25H2 for x64-based Systems'; Net = 'Windows 11, version 25H2 for x64' }
    'Win11-24H2' = @{ Label = 'Windows 11 24H2 (x64)'; Query = 'Windows 11, version 24H2 for x64-based Systems'; Net = 'Windows 11, version 24H2 for x64' }
    'Win10-22H2' = @{ Label = 'Windows 10 22H2 (x64, ESU)'; Query = 'Windows 10 Version 22H2 for x64-based Systems'; Net = 'Windows 10 Version 22H2 for x64' }
    'Srv2025'    = @{ Label = 'Windows Server 2025'; Query = 'Microsoft server operating system version 24H2 for x64-based Systems'; Net = 'Microsoft server operating system version 24H2 for x64' }
    'Srv2022'    = @{ Label = 'Windows Server 2022'; Query = 'Microsoft server operating system version 21H2 for x64-based Systems'; Net = 'Microsoft server operating system version 21H2 for x64' }
    'Srv2019'    = @{ Label = 'Windows Server 2019'; Query = 'Windows Server 2019 for x64-based Systems'; Net = 'Windows Server 2019 for x64' }
    'Srv2016'    = @{ Label = 'Windows Server 2016'; Query = 'Windows Server 2016 for x64-based Systems'; Net = 'Windows Server 2016 for x64' }
}
$script:WinUpdTypes = [ordered]@{
    'LCU'      = 'Cumulative security update (monthly)'
    'NET'      = '.NET Framework cumulative update'
    'SSU'      = 'Servicing stack update'
    'Defender' = 'Microsoft Defender antivirus updates'
    'MSRT'     = 'Malicious Software Removal Tool'
    'OOB'      = 'Out-of-band / emergency updates'
}
$script:WinUpdProducts = [ordered]@{
    'SQL Server'          = [ordered]@{ 'SQL2017' = 'SQL Server 2017'; 'SQL2019' = 'SQL Server 2019'; 'SQL2022' = 'SQL Server 2022'; 'SQL2025' = 'SQL Server 2025' }
    'SQL drivers'         = [ordered]@{ 'ODBC17' = 'ODBC Driver 17'; 'ODBC18' = 'ODBC Driver 18'; 'OLEDB18' = 'OLE DB Driver 18'; 'OLEDB19' = 'OLE DB Driver 19' }
    '.NET / ASP.NET Core' = [ordered]@{ 'DotNetRuntime' = '.NET runtime'; 'AspNetHosting' = 'ASP.NET Hosting Bundle'; 'DesktopRuntime' = 'Desktop runtime' }
    'Visual Studio'       = [ordered]@{ 'VS2019' = 'VS 2019 (16.11)'; 'VS2022' = 'VS 2022 (17.x)'; 'VS2026' = 'VS 2026 (18.x)' }
    'SSMS'                = [ordered]@{ 'SSMS20' = 'SSMS 20'; 'SSMS21' = 'SSMS 21'; 'SSMS22' = 'SSMS 22' }
}

# Second Tuesday of the month ("Patch Tuesday"); before it, the previous month's release is the latest.
function Get-PatchTuesday([datetime]$Month) {
    $d = Get-Date -Year $Month.Year -Month $Month.Month -Day 1
    while ($d.DayOfWeek -ne 'Tuesday') { $d = $d.AddDays(1) }
    $d.AddDays(7).Date
}
function Get-LatestPatchMonth {
    $now = Get-Date
    $pt = Get-PatchTuesday $now
    if ($now.Date -ge $pt) { $now } else { $now.AddMonths(-1) }
}

# ---------------------------------------------------------------- Microsoft Update Catalog
function Search-MsCatalog([string]$Query) {
    $u = 'https://www.catalog.update.microsoft.com/Search.aspx?q=' + [uri]::EscapeDataString($Query)
    try { $html = (Invoke-WebRequest $u -UseBasicParsing).Content }
    catch { throw "The Microsoft Update Catalog (www.catalog.update.microsoft.com) could not be reached: $($_.Exception.Message)" }
    # A proxy or firewall block page is not the catalog: say so instead of reporting "nothing found".
    if ($html -notmatch 'catalog\.update\.microsoft\.com|Microsoft Update Catalog|ctl00_catalogBody') {
        throw 'The Microsoft Update Catalog did not answer (a proxy or firewall returned another page). Ask for www.catalog.update.microsoft.com and catalog.s.download.windowsupdate.com to be allowed.'
    }
    $rows = [regex]::Matches($html, '(?s)<tr id="([0-9a-f\-]{36})_R\d+".*?</tr>')
    foreach ($r in $rows) {
        $id = $r.Groups[1].Value; $t = $r.Value
        $cell = { param($n) ([regex]::Match($t, "(?s)id=""${id}_C${n}_R\d+"">(.*?)</td>").Groups[1].Value -replace '<[^>]+>', '' -replace '\s+', ' ').Trim() }
        $title = ([regex]::Match($t, '(?s)_link''[^>]*>\s*(.*?)\s*</a>').Groups[1].Value -replace '\s+', ' ').Trim()
        $size = [regex]::Match($t, '_originalSize">(\d+)<').Groups[1].Value
        $date = & $cell 4
        [pscustomobject]@{ Id = $id; Title = [Net.WebUtility]::HtmlDecode($title); Products = & $cell 2; Classification = & $cell 3
            Date = $(try { [datetime]::Parse($date, [Globalization.CultureInfo]'en-US') } catch { [datetime]::MinValue }); Size = [long]$(if ($size) { $size } else { 0 })
            KB = [regex]::Match($title, 'KB\d+').Value }
    }
}
function Get-MsCatalogUrls([string]$Id) {
    $body = 'updateIDs=' + [uri]::EscapeDataString('[{"size":0,"languages":"","uidInfo":"' + $Id + '","updateID":"' + $Id + '"}]')
    $d = Invoke-WebRequest 'https://www.catalog.update.microsoft.com/DownloadDialog.aspx' -Method Post -Body $body -ContentType 'application/x-www-form-urlencoded' -UseBasicParsing
    @([regex]::Matches($d.Content, "url = '([^']+)'") | ForEach-Object { $_.Groups[1].Value })
}

# One catalog lookup: newest entry whose title matches all of $Must and none of $Not.
function Find-CatalogUpdate([string]$Query, [string[]]$Must, [string[]]$Not = @(), [int]$Take = 1) {
    $res = @(Search-MsCatalog $Query | Where-Object {
        $t = $_.Title; (@($Must | Where-Object { $t -notlike "*$_*" }).Count -eq 0) -and (@($Not | Where-Object { $t -like "*$_*" }).Count -eq 0)
    } | Sort-Object Date -Descending)
    $res | Select-Object -First $Take
}

$script:CatalogNot = @('Dynamic', 'Preview', 'ARM64', 'arm64', 'Embedded', 'Insider')
function Test-CatalogNot([string]$Title) { foreach ($n in $script:CatalogNot) { if ($Title -like "*$n*") { return $true } }; $false }

# ---------------------------------------------------------------- building the list
# Returns items: Group, Name, KB, Title, Version, Date, Size, Urls (array), Sha512, Kind, Folder
function Get-WindowsUpdateItems([string[]]$OS, [string[]]$Types, [string[]]$Products, [datetime]$Month) {
    $ym = $Month.ToString('yyyy-MM')
    # Nothing ticked in a group arrives as $null: make each an empty list so the loops below skip it.
    $OS = @($OS | Where-Object { $_ }); $Types = @($Types | Where-Object { $_ }); $Products = @($Products | Where-Object { $_ })
    $script:WinUpdErrors = New-Object System.Collections.Generic.List[string]
    # One lookup failing (site blocked, page changed) must not hide the others: log it and carry on.
    $try = { param($what, [scriptblock]$sb) try { & $sb } catch { $m = "${what}: $($_.Exception.Message)"; Write-Log $m 'ERROR'; $script:WinUpdErrors.Add($m) } }
    $items = New-Object System.Collections.Generic.List[object]
    $add = { param($g, $n, $c) if ($c) { foreach ($x in @($c)) { $items.Add([pscustomobject]@{ Group = $g; Name = $n; KB = $x.KB; Title = $x.Title; Version = $x.KB; Date = $x.Date; Size = $x.Size; CatalogId = $x.Id; Urls = $null; Sha512 = $null; Kind = 'catalog' }) } } else { Write-Log "${n}: nothing found for $ym in the Microsoft Update Catalog" 'WARN' } }

    foreach ($o in $OS) {
        $info = $script:WinUpdOS[$o]; if (-not $info) { continue }
        Set-Status "Looking up $($info.Label)"
        if ($Types -contains 'LCU') {
            $lcu = & $try "$($info.Label) cumulative update" { Find-CatalogUpdate "$ym Cumulative Update for $($info.Query)" @("$ym Cumulative Update for $($info.Query)") ($script:CatalogNot + '.NET') }
            if (-not $lcu -and -not ($script:WinUpdErrors | Where-Object { $_ -like "$($info.Label) cumulative*" })) {   # nothing for that month yet: newest available
                $lcu = & $try "$($info.Label) cumulative update" { Find-CatalogUpdate "Cumulative Update for $($info.Query)" @("Cumulative Update for $($info.Query)") ($script:CatalogNot + '.NET') }
                if ($lcu) { Write-Log "$($info.Label): no $ym update yet, newest is $($lcu.Title)" 'WARN' }
            }
            if ($lcu -or -not ($script:WinUpdErrors | Where-Object { $_ -like "$($info.Label) cumulative*" })) { & $add 'Windows' $info.Label $lcu }
        }
        # .NET Framework updates are not released every month: take the newest one for this Windows version.
        if ($Types -contains 'NET') { & $try "$($info.Label) .NET Framework" { & $add '.NET Framework' $info.Label (Find-CatalogUpdate "Cumulative Update for .NET Framework $($info.Net)" @('Cumulative Update for .NET Framework', $info.Net) $script:CatalogNot) } }
        if ($Types -contains 'SSU' -and $o -in 'Srv2016') { & $try "$($info.Label) servicing stack" { & $add 'Servicing stack' $info.Label (Find-CatalogUpdate "Servicing Stack Update for $($info.Query)" @('Servicing Stack Update', $info.Query) $script:CatalogNot) } }
        if ($Types -contains 'OOB') {
            $oob = & $try "$($info.Label) out-of-band" { Find-CatalogUpdate "$ym Cumulative Update for $($info.Query) Out-of-band" @('Out-of-band', $info.Query) $script:CatalogNot }
            if ($oob) { & $add 'Out-of-band' $info.Label $oob }
        }
    }
    if ($Types -contains 'Defender') {
        $items.Add([pscustomobject]@{ Group = 'Defender'; Name = 'Microsoft Defender antivirus definitions (x64)'; KB = 'KB2267602'; Title = 'Security Intelligence Update for Microsoft Defender Antivirus (mpam-fe.exe, latest)'
            Version = (Get-Date -Format 'yyyy-MM-dd'); Date = Get-Date; Size = 0; CatalogId = $null; Urls = @('https://go.microsoft.com/fwlink/?LinkID=121721&arch=x64'); Sha512 = $null; Kind = 'link'; FileName = 'mpam-fe_x64.exe' })
    }
    if ($Types -contains 'MSRT') {
        & $try 'Malicious Software Removal Tool' { & $add 'MSRT' 'Malicious Software Removal Tool (x64)' (Find-CatalogUpdate 'Windows Malicious Software Removal Tool x64' @('Malicious Software Removal Tool x64 - v') @()) }
    }
    # Products ticked from the SCCM software update point's list ("SCCM:<product name>"): that month's
    # security and critical updates of the product in the Microsoft Update Catalog.
    foreach ($p in $Products | Where-Object { $_ -like 'SCCM:*' }) {
        $name = $p.Substring(5)
        Set-Status "Looking up $name"
        & $try $name {
            $hits = @(Search-MsCatalog "$ym $name" | Where-Object {
                $_.Products -like "*$name*" -and $_.Classification -in 'Security Updates', 'Critical Updates', 'Updates' -and
                $_.Title -like "*$ym*" -and -not (Test-CatalogNot $_.Title) })
            if (-not $hits) {   # titles without the month: that month's release date
                $hits = @(Search-MsCatalog $name | Where-Object { $_.Products -like "*$name*" -and $_.Classification -in 'Security Updates', 'Critical Updates' -and $_.Date.ToString('yyyy-MM') -eq $ym })
            }
            & $add $name $name @($hits | Sort-Object Date -Descending | Select-Object -First 40)
        }
    }
    # SQL Server: newest security update(s) of each version (GDR and CU branches).
    foreach ($p in $Products | Where-Object { $_ -like 'SQL20*' }) {
        $v = $p.Substring(3)
        Set-Status "Looking up SQL Server $v"
        & $try "SQL Server $v" { & $add 'SQL Server' "SQL Server $v" (Find-CatalogUpdate "Security Update for SQL Server $v" @("Security Update for SQL Server $v") $script:CatalogNot -Take 2) }
    }
    # .NET runtimes (supported channels only) from Microsoft's release metadata, with SHA512.
    $dotnetWanted = @($Products | Where-Object { $_ -in 'DotNetRuntime', 'AspNetHosting', 'DesktopRuntime' })
    if ($dotnetWanted) {
        Set-Status 'Looking up .NET releases'
        $index = & $try '.NET release data (builds.dotnet.microsoft.com)' { Invoke-RestMethod 'https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json' }
        foreach ($ch in $index.'releases-index' | Where-Object { $_.'support-phase' -in 'active', 'maintenance' -and $_.'release-type' -in 'lts', 'sts' -and [version]($_.'channel-version' + '.0') -ge [version]'5.0' }) {
            $rel = (& $try ".NET $($ch.'channel-version') release data" { Invoke-RestMethod $ch.'releases.json' }).releases | Where-Object { $_.'release-version' -eq $ch.'latest-release' } | Select-Object -First 1
            if (-not $rel) { continue }
            $pick = @()
            if ($dotnetWanted -contains 'DotNetRuntime') { $pick += @{ Label = ".NET $($ch.'channel-version') runtime"; File = ($rel.runtime.files | Where-Object { $_.rid -eq 'win-x64' -and $_.name -like '*.exe' } | Select-Object -First 1) } }
            if ($dotnetWanted -contains 'AspNetHosting') { $pick += @{ Label = "ASP.NET Core $($ch.'channel-version') Hosting Bundle"; File = ($rel.'aspnetcore-runtime'.files | Where-Object { $_.name -like '*hosting-win.exe' } | Select-Object -First 1) } }
            if ($dotnetWanted -contains 'DesktopRuntime') { $pick += @{ Label = ".NET $($ch.'channel-version') Windows Desktop runtime"; File = ($rel.windowsdesktop.files | Where-Object { $_.rid -eq 'win-x64' -and $_.name -like '*.exe' } | Select-Object -First 1) } }
            foreach ($x in $pick) {
                if (-not $x.File) { continue }
                $items.Add([pscustomobject]@{ Group = '.NET'; Name = $x.Label; KB = $rel.'release-version'; Title = "$($x.Label) $($rel.'release-version') ($($ch.'release-type'.ToUpper()), support until $($ch.'eol-date'))"
                    Version = $rel.'release-version'; Date = [datetime]$rel.'release-date'; Size = 0; CatalogId = $null; Urls = @($x.File.url); Sha512 = $x.File.hash; Kind = 'link'; FileName = [IO.Path]::GetFileName($x.File.url) })
            }
        }
    }
    # Microsoft fixed links that always point to the current version.
    $links = @{
        'SSMS20'  = @('SSMS', 'SQL Server Management Studio 20', 'https://aka.ms/ssmsfullsetup', 'SSMS-Setup-ENU.exe')
        'SSMS21'  = @('SSMS', 'SQL Server Management Studio 21 (installer)', 'https://aka.ms/ssms/21/release/vs_SSMS.exe', 'vs_SSMS_21.exe')
        'SSMS22'  = @('SSMS', 'SQL Server Management Studio 22 (installer)', 'https://aka.ms/ssms/22/release/vs_SSMS.exe', 'vs_SSMS_22.exe')
        'VS2019'  = @('Visual Studio', 'Visual Studio 2019 Enterprise (installer, latest 16.11)', 'https://aka.ms/vs/16/release/vs_enterprise.exe', 'vs2019_enterprise.exe')
        'VS2022'  = @('Visual Studio', 'Visual Studio 2022 Enterprise (installer, latest 17.x)', 'https://aka.ms/vs/17/release/vs_enterprise.exe', 'vs2022_enterprise.exe')
        'VS2026'  = @('Visual Studio', 'Visual Studio 2026 Enterprise (installer, latest 18.x)', 'https://aka.ms/vs/18/release/vs_enterprise.exe', 'vs2026_enterprise.exe')
    }
    # SQL drivers: newest version of each major from Microsoft's release-notes pages (x64 installer link).
    $drv = @{ 'ODBC17' = @('ODBC', 17); 'ODBC18' = @('ODBC', 18); 'OLEDB18' = @('OLE DB', 18); 'OLEDB19' = @('OLE DB', 19) }
    foreach ($p in $Products | Where-Object { $drv.ContainsKey($_) }) {
        $kind, $major = $drv[$p]
        Set-Status "Looking up $kind Driver $major for SQL Server"
        $l = & $try "$kind Driver $major (learn.microsoft.com)" { Get-SqlDriverLink $kind $major }
        if (-not $l) { if (-not ($script:WinUpdErrors | Where-Object { $_ -like "$kind Driver $major*" })) { Write-Log "$kind Driver $major for SQL Server: no x64 download found in Microsoft's release notes" 'WARN' }; continue }
        $file = "{0}{1}_{2}_x64.msi" -f $(if ($kind -eq 'ODBC') { 'msodbcsql' } else { 'msoledbsql' }), $major, $l.Version
        $items.Add([pscustomobject]@{ Group = 'SQL drivers'; Name = "Microsoft $kind Driver $major for SQL Server (x64)"; KB = $l.Version; Title = "Microsoft $kind Driver $major for SQL Server $($l.Version) (x64 MSI)"
            Version = $l.Version; Date = Get-Date; Size = 0; CatalogId = $null; Urls = @($l.Url); Sha512 = $null; Kind = 'link'; FileName = $file })
    }
    foreach ($p in $Products) {
        $l = $links[$p]; if (-not $l) { continue }
        $items.Add([pscustomobject]@{ Group = $l[0]; Name = $l[1]; KB = ''; Title = $l[1] + ' - current version from Microsoft'; Version = ''; Date = Get-Date; Size = 0
            CatalogId = $null; Urls = @($l[2]); Sha512 = $null; Kind = 'link'; FileName = $l[3] })
    }
    $items
}

# Newest x64 download of ODBC/OLE DB driver <major> from Microsoft's release notes on learn.microsoft.com.
function Get-SqlDriverLink([string]$Kind, [int]$Major) {
    $page = if ($Kind -eq 'ODBC') { 'https://learn.microsoft.com/en-us/sql/connect/odbc/windows/release-notes-odbc-sql-server-windows' } else { 'https://learn.microsoft.com/en-us/sql/connect/oledb/release-notes-for-oledb-driver-for-sql-server' }
    $h = (Invoke-WebRequest $page -UseBasicParsing).Content
    foreach ($m in [regex]::Matches($h, '(?s)<h2[^>]*>(.*?)</h2>(.*?)(?=<h2|$)')) {
        $ver = (($m.Groups[1].Value -replace '<[^>]+>', '').Trim())
        if ($ver -notmatch "^$Major\.\d+(\.\d+)*$") { continue }
        $l = [regex]::Match($m.Groups[2].Value, 'href="(https://go\.microsoft\.com/fwlink/\?linkid=\d+)"[^>]*>[^<]*x64')
        if ($l.Success) { return [pscustomobject]@{ Version = $ver; Url = $l.Groups[1].Value } }
    }
    $null
}

# ---------------------------------------------------------------- severity and CVEs (Microsoft Security Response Center)
# Microsoft's monthly security release (CVRF document, api.msrc.microsoft.com) lists every CVE, its
# severity, whether it is exploited, and the KB that fixes it. Returns KB number -> severity info.
$script:SeverityRank = @{ 'Critical' = 4; 'Important' = 3; 'Moderate' = 2; 'Low' = 1 }
function Get-MsrcKbInfo([datetime[]]$Months) {
    $map = @{}
    $ids = @($Months | ForEach-Object { '{0}-{1}' -f $_.Year, ([Globalization.CultureInfo]::InvariantCulture.DateTimeFormat.GetAbbreviatedMonthName($_.Month)) } | Select-Object -Unique)
    foreach ($id in $ids) {
        Set-Status "Reading Microsoft's security release for $id (severity and CVEs)"
        $doc = Invoke-RestMethod -Uri "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/$id" -Headers @{ Accept = 'application/json' } -UseBasicParsing
        foreach ($v in @($doc.Vulnerability)) {
            $sev = @($v.Threats | Where-Object { $_.Type -eq 3 } | ForEach-Object { [string]$_.Description.Value } | Where-Object { $script:SeverityRank[$_] } |
                Sort-Object { $script:SeverityRank[$_] } -Descending | Select-Object -First 1)
            $exploited = [bool](@($v.Threats | Where-Object { $_.Type -eq 1 -and [string]$_.Description.Value -match 'Exploited:Yes' }).Count)
            foreach ($r in @($v.Remediations | Where-Object { $_.Type -eq 2 })) {
                $kb = [string]$r.Description.Value
                if ($kb -notmatch '^\d{6,8}$') { continue }
                $kb = "KB$kb"
                if (-not $map.ContainsKey($kb)) { $map[$kb] = [pscustomobject]@{ Severity = ''; Cves = New-Object System.Collections.Generic.HashSet[string]; Exploited = $false } }
                $e = $map[$kb]
                [void]$e.Cves.Add([string]$v.CVE)
                if ($sev -and ((-not $e.Severity) -or $script:SeverityRank[$sev[0]] -gt $script:SeverityRank[$e.Severity])) { $e.Severity = $sev[0] }
                if ($exploited) { $e.Exploited = $true }
            }
        }
    }
    $map
}

# Adds Severity, CveCount, Cves, Exploited and SeverityText to each listed update.
function Add-UpdateSeverity($Items, [datetime]$Month) {
    $months = @($Month.Date.AddDays(1 - $Month.Day)) + @($Items | Where-Object { $_.Kind -eq 'catalog' -and $_.Date -gt [datetime]'2016-01-01' } | ForEach-Object { $_.Date.Date.AddDays(1 - $_.Date.Day) }) |
        Sort-Object -Unique | Select-Object -Last 4
    $map = @{}
    try { $map = Get-MsrcKbInfo $months }
    catch {
        $m = "Severity and CVE information (api.msrc.microsoft.com): $($_.Exception.Message)"
        Write-Log $m 'WARN'
        if ($script:WinUpdErrors) { $script:WinUpdErrors.Add($m) }
    }
    foreach ($i in @($Items)) {
        $e = if ($i.KB) { $map[[string]$i.KB] }
        $sev = if ($e) { $e.Severity } elseif ($i.Group -eq 'Defender') { 'Definitions' } else { '' }
        $text = if ($e) { "$(if ($e.Severity) { $e.Severity } else { 'Security' }) ($($e.Cves.Count) CVE$(if ($e.Cves.Count -ne 1) { 's' })$(if ($e.Exploited) { ', exploited' }))" } elseif ($i.Group -eq 'Defender') { 'Definitions' } else { '-' }
        $i | Add-Member -NotePropertyName Severity -NotePropertyValue $sev -Force
        $i | Add-Member -NotePropertyName CveCount -NotePropertyValue $(if ($e) { $e.Cves.Count } else { 0 }) -Force
        $i | Add-Member -NotePropertyName Cves -NotePropertyValue $(if ($e) { (@($e.Cves) | Sort-Object) -join ', ' } else { '' }) -Force
        $i | Add-Member -NotePropertyName Exploited -NotePropertyValue $(if ($e) { $e.Exploited } else { $false }) -Force
        $i | Add-Member -NotePropertyName SeverityText -NotePropertyValue $text -Force
    }
    $found = @($Items | Where-Object { $_.CveCount -gt 0 }).Count
    if ($map.Count) { Write-Log "Severity: $found of $(@($Items).Count) update(s) matched to Microsoft's security release ($(@($Items | Where-Object Exploited).Count) fix exploited vulnerabilities)" 'OK' }
}

# Where a downloaded update is kept: <installers folder>\WindowsUpdates\<group>\<file>
function Get-WinUpdFolder($Item) { Join-Path (Join-Path $script:TargetFolder 'WindowsUpdates') ($Item.Group -replace '[^\w\.\- ]', '_') }

# Downloads one item; skips files already there (catalog files carry the KB and hash in their names).
function Save-WindowsUpdate($Item) {
    $folder = Get-WinUpdFolder $Item
    New-Item -ItemType Directory -Force -Path $folder | Out-Null
    if ($Item.Kind -eq 'catalog') {
        Set-Status "$($Item.KB): getting the download link"
        $Item.Urls = Get-MsCatalogUrls $Item.CatalogId
        if (-not $Item.Urls) { throw "The Microsoft Update Catalog gave no download link for $($Item.KB)" }
    }
    $saved = @()
    foreach ($u in $Item.Urls) {
        $name = if ($Item.FileName -and $Item.Urls.Count -eq 1) { $Item.FileName } else { [IO.Path]::GetFileName(([uri]$u).AbsolutePath) }
        $dest = Join-Path $folder $name
        if ($Item.Kind -eq 'link' -and -not $Item.Sha512 -and (Test-Path -LiteralPath $dest)) {
            # Fixed Microsoft links: download again only when the file on the server changed.
            $req = [Net.HttpWebRequest]::Create($u); $req.Method = 'HEAD'; $req.UserAgent = 'CustomizedPatchingTool/1.0'; $resp = $req.GetResponse()
            try { $len = $resp.ContentLength } finally { $resp.Close() }
            if ($len -gt 0 -and $len -eq (Get-Item -LiteralPath $dest).Length) { Write-Log "$($Item.Name) is already downloaded ($dest)" 'SKIP'; $saved += $dest; continue }
        } elseif ((Test-Path -LiteralPath $dest) -and -not $script:Force) { Write-Log "$($Item.Name) $($Item.KB) is already downloaded ($dest)" 'SKIP'; $saved += $dest; continue }
        Set-Status "$($Item.Name) $($Item.KB): downloading"
        Write-Log "$($Item.Name) $($Item.KB): downloading $u"
        Invoke-Download $u "$dest.part"
        try {
            if ($Item.Sha512) {
                $h = (Get-FileHash -LiteralPath "$dest.part" -Algorithm SHA512).Hash
                if ($h -ne $Item.Sha512.ToUpper()) { throw "SHA512 mismatch for $name" }
                $check = 'SHA512 matches Microsoft''s release data'
            } else {
                $sig = Get-AuthenticodeSignature -FilePath "$dest.part"
                if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notlike '*Microsoft*') { throw "Signature check failed for $name ($($sig.Status))" }
                $check = 'signed by Microsoft'
            }
        } catch { Remove-Item -LiteralPath "$dest.part" -Force -ErrorAction SilentlyContinue; throw }
        Move-Item -LiteralPath "$dest.part" $dest -Force
        Write-Log "$($Item.Name) $($Item.KB) saved to $dest ($([math]::Round((Get-Item -LiteralPath $dest).Length / 1MB, 1)) MB, $check)" 'OK'
        $saved += $dest
    }
    $saved
}

function Test-WindowsUpdateDownloaded($Item) {
    $folder = Get-WinUpdFolder $Item
    if (-not (Test-Path -LiteralPath $folder)) { return $false }
    if ($Item.FileName) { return Test-Path -LiteralPath (Join-Path $folder $Item.FileName) }
    if ($Item.KB) { return [bool](Get-ChildItem -LiteralPath $folder -File | Where-Object { $_.Name -like "*$($Item.KB.ToLower())*" -and $_.Extension -ne '.part' }) }
    $false
}

# Whole run (background runspace of the window): Action 'Check' lists the items, 'Download' gets the ticked ones.
function Start-WindowsUpdateRun {
    param([hashtable]$Sync, [string]$TargetFolder, [string]$LogFolder, [string]$Action, [string[]]$OS, [string[]]$Types, [string[]]$Products, [datetime]$Month, $Items, [switch]$NoReport, [datetime[]]$Months = @())
    $script:Sync = $Sync
    New-Item -ItemType Directory -Force -Path $TargetFolder | Out-Null
    $script:TargetFolder = ConvertTo-PlainPath (Resolve-Path -LiteralPath (ConvertTo-PlainPath $TargetFolder)).ProviderPath
    $logDir = if ($LogFolder) { $LogFolder } else { Join-Path $script:TargetFolder 'Logs' }
    New-Item -ItemType Directory -Force -Path $logDir | Out-Null
    $script:LogFile = Join-Path $logDir ("WindowsUpdates_{0:yyyy-MM-dd_HHmmss}.log" -f (Get-Date))
    $Sync.LogFile = $script:LogFile
    $result = @()
    try {
        if ($Action -eq 'Check') {
            # One or more Patch Tuesdays (newest first); an update found for two months is listed once.
            $Months = @(@($Months) + @(if (-not $Months.Count) { $Month }) | Sort-Object -Descending -Unique)
            $Sync.Steps = $Months.Count
            $all = New-Object System.Collections.Generic.List[object]; $errs = New-Object System.Collections.Generic.List[string]; $seen = @{}
            foreach ($m in $Months) {
                Write-Log "Looking up Microsoft updates for $($m.ToString('MMMM yyyy'))"
                $part = @(Get-WindowsUpdateItems $OS $Types $Products $m)
                foreach ($e in $script:WinUpdErrors) { if (-not $errs.Contains($e)) { $errs.Add($e) } }
                if ($part) { Add-UpdateSeverity $part $m }
                foreach ($i in $part) {
                    $k = "$($i.Name)|$($i.KB)|$($i.Title)"; if ($seen[$k]) { continue }; $seen[$k] = $true
                    $i | Add-Member -NotePropertyName Month -NotePropertyValue $m -Force; $all.Add($i)
                }
                $Sync.Step++
            }
            $script:WinUpdErrors = $errs
            $list = @($all.ToArray())
            foreach ($i in $list) { $i | Add-Member -NotePropertyName Downloaded -NotePropertyValue (Test-WindowsUpdateDownloaded $i) -Force }
            # Most urgent first: exploited, then by severity, then by name.
            $list = @($list | Sort-Object @{ e = { [int]$_.Exploited }; Descending = $true }, @{ e = { [int]$script:SeverityRank[[string]$_.Severity] }; Descending = $true }, Group, Name)
            $new = @($list | Where-Object { -not $_.Downloaded }).Count
            Write-Log "$($list.Count) update(s) found, $new not downloaded yet" $(if ($script:WinUpdErrors.Count) { 'WARN' } else { 'OK' })
            $Sync.WinUpdErrors = @($script:WinUpdErrors)
            $Sync.Step = $Months.Count
            $result = $list
        } else {
            $Sync.Steps = @($Items).Count
            foreach ($i in $Items) {
                try { Assert-NotCancelled; [void](Save-WindowsUpdate $i); $i | Add-Member -NotePropertyName Downloaded -NotePropertyValue $true -Force; $i | Add-Member -NotePropertyName Result -NotePropertyValue 'Downloaded' -Force }
                catch { $f = New-FailResult $i.Name $_; $i | Add-Member -NotePropertyName Result -NotePropertyValue "FAILED: $($f.Reason)" -Force }
                $Sync.Step++
            }
            $result = @($Items)
            if (-not $NoReport) {
                try {
                    $rows = foreach ($i in $result) { New-ReportRow 'Windows updates' "$($i.Name) $($i.KB)" '' ([string]$i.Version) $(if ($i.Result -like 'FAILED*') { 'FAILED' } else { [string]$i.Result }) $(if ($i.Result -like 'FAILED*') { $i.Result -replace '^FAILED: ', '' } else { "$($i.SeverityText) $($i.Title)".Trim() }) }
                    $Sync.ReportPath = Write-RunReport -Title 'Windows security update downloads' -Rows $rows -Folder $logDir -Kind 'WindowsUpdates'
                    Write-Log "Report: $($Sync.ReportPath)"
                } catch { Write-Log "The run report could not be written: $($_.Exception.Message)" 'WARN' }
            }
        }
        $Sync.Status = if ($Action -eq 'Check' -and -not $result -and $Sync.WinUpdErrors) { 'Failed: Microsoft''s update sites could not be reached' } elseif (@($result | Where-Object { $_.Result -like 'FAILED*' }).Count -or $Sync.WinUpdErrors) { 'Finished with errors' } elseif ($Sync.Cancel) { 'Cancelled' } else { 'Finished' }
    } catch {
        $f = New-FailResult 'Windows updates' $_
        $Sync.Status = "Failed: $($f.Reason)"
    } finally {
        Write-Log "Log file: $($script:LogFile)"
        $Sync.WinUpdResult = $result
        $Sync.Done = $true
    }
}
