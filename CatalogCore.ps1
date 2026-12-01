# CatalogCore.ps1
# "More applications": apps from your application list that have an official download.
# Dot-sourced by PatchingCore.ps1.
#
# AppCatalog.csv (next to the scripts) lists every app from your list that has an official
# MSI or EXE installer in Microsoft's Windows Package Manager (winget) catalog. Apps without an
# official download were left out. At run time the tool:
#   1. downloads Microsoft's winget catalog index (cdn.winget.microsoft.com, cached for 12 hours),
#   2. finds the newest version of each chosen app and reads its manifest,
#   3. downloads the vendor's installer from the vendor's own address in that manifest, and
#   4. checks the file against the SHA256 checksum in the manifest before keeping it.
# Catalog apps are handled as products named "cat:<winget id>", for example "cat:Zoom.Zoom".

$script:CatalogPath = Join-Path $PSScriptRoot 'AppCatalog.csv'
$script:Catalog = $null

function Get-AppCatalog {
    if ($null -eq $script:Catalog) {
        $script:Catalog = @{}
        if (Test-Path -LiteralPath $script:CatalogPath) {
            foreach ($r in Import-Csv -LiteralPath $script:CatalogPath -Encoding UTF8) { $script:Catalog[$r.WingetId] = $r }
        }
    }
    $script:Catalog
}

function Get-CatalogDisplayName([string]$Product) {
    if ($Product -notlike 'cat:*') { return $Product }
    $e = (Get-AppCatalog)[$Product.Substring(4)]
    if ($e) { $e.Name } else { $Product.Substring(4) }
}

# ---------------------------------------------------------------- SQLite (Windows' built-in winsqlite3.dll)
if (-not ('SptSqlite' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class SptSqlite {
    [DllImport("winsqlite3.dll")] static extern int sqlite3_open_v2(byte[] filename, out IntPtr db, int flags, IntPtr vfs);
    [DllImport("winsqlite3.dll")] static extern int sqlite3_close(IntPtr db);
    [DllImport("winsqlite3.dll")] static extern int sqlite3_prepare_v2(IntPtr db, byte[] sql, int n, out IntPtr stmt, IntPtr tail);
    [DllImport("winsqlite3.dll")] static extern int sqlite3_bind_text(IntPtr stmt, int i, byte[] v, int n, IntPtr destructor);
    [DllImport("winsqlite3.dll")] static extern int sqlite3_step(IntPtr stmt);
    [DllImport("winsqlite3.dll")] static extern int sqlite3_column_count(IntPtr stmt);
    [DllImport("winsqlite3.dll")] static extern IntPtr sqlite3_column_text(IntPtr stmt, int i);
    [DllImport("winsqlite3.dll")] static extern int sqlite3_column_bytes(IntPtr stmt, int i);
    [DllImport("winsqlite3.dll")] static extern int sqlite3_finalize(IntPtr stmt);
    [DllImport("winsqlite3.dll")] static extern IntPtr sqlite3_errmsg(IntPtr db);
    static byte[] Z(string s) { return Encoding.UTF8.GetBytes(s + "\0"); }
    static string Err(IntPtr db) { return Marshal.PtrToStringAnsi(sqlite3_errmsg(db)); }
    public static List<string[]> Query(string file, string sql, string[] args) {
        IntPtr db; var rows = new List<string[]>();
        if (sqlite3_open_v2(Z(file), out db, 1, IntPtr.Zero) != 0) throw new Exception("Cannot open winget index: " + Err(db));
        try {
            IntPtr st;
            if (sqlite3_prepare_v2(db, Z(sql), -1, out st, IntPtr.Zero) != 0) throw new Exception("winget index query failed: " + Err(db));
            try {
                for (int i = 0; args != null && i < args.Length; i++) sqlite3_bind_text(st, i + 1, Z(args[i]), -1, new IntPtr(-1));
                int cols = sqlite3_column_count(st);
                while (sqlite3_step(st) == 100) {
                    var r = new string[cols];
                    for (int c = 0; c < cols; c++) {
                        IntPtr p = sqlite3_column_text(st, c); int n = sqlite3_column_bytes(st, c);
                        if (p == IntPtr.Zero) { r[c] = null; continue; }
                        var b = new byte[n]; Marshal.Copy(p, b, 0, n); r[c] = Encoding.UTF8.GetString(b);
                    }
                    rows.Add(r);
                }
            } finally { sqlite3_finalize(st); }
        } finally { sqlite3_close(db); }
        return rows;
    }
}
'@
}

# ---------------------------------------------------------------- winget index

# Downloads Microsoft's winget catalog index (about 21 MB) at most every 12 hours.
function Get-WingetIndex {
    $cache = Join-Path $script:TargetFolder '_cache'
    New-Item -ItemType Directory -Force -Path $cache | Out-Null
    $db = Join-Path $cache 'winget-index.db'
    if ((Test-Path $db) -and ((Get-Date) - (Get-Item $db).LastWriteTime).TotalHours -lt 12) { return $db }
    Set-Status 'Downloading the winget catalog index (about 21 MB)'
    Write-Log 'Catalog: downloading the winget catalog index from cdn.winget.microsoft.com'
    $msix = Join-Path $cache 'source.msix'
    Remove-Item "$msix.part" -ErrorAction SilentlyContinue
    Invoke-Download 'https://cdn.winget.microsoft.com/cache/source.msix' "$msix.part"
    Move-Item "$msix.part" $msix -Force
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($msix)
    try {
        $entry = $zip.Entries | Where-Object FullName -eq 'Public/index.db'
        if (-not $entry) { throw 'The winget catalog index has an unexpected format (no Public/index.db)' }
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, "$db.new", $true)
    } finally { $zip.Dispose() }
    Move-Item "$db.new" $db -Force
    (Get-Item $db).LastWriteTime = Get-Date
    Remove-Item $msix -ErrorAction SilentlyContinue
    $db
}

# Compares versions like 7.2.51704, 3.12.10, 25311.1, 1.0.0-beta (numbers compared as numbers).
function Get-VersionKey([string]$v) {
    ($v -split '[.\-+_ ]' | ForEach-Object { if ($_ -match '^\d+$') { '{0:D12}' -f [long]$_ } else { "zz$_" } }) -join '.'
}

# Newest version of a winget package and the address of its manifest.
function Get-WingetLatest([string]$Db, [string]$Id) {
    $rows = [SptSqlite]::Query($Db, 'select v.version, m.pathpart from manifest m join ids i on m.id = i.rowid join versions v on m.version = v.rowid where i.id = ?', @($Id))
    if (-not $rows.Count) { throw "Package $Id is no longer in the winget catalog" }
    $best = $rows | Sort-Object { Get-VersionKey $_[0] } -Descending | Select-Object -First 1
    $parts = [SptSqlite]::Query($Db, 'with recursive p(id, parent, part, lvl) as (select rowid, parent, pathpart, 0 from pathparts where rowid = ? union all select pp.rowid, pp.parent, pp.pathpart, p.lvl + 1 from pathparts pp join p on pp.rowid = p.parent) select part from p order by lvl desc', @([string]$best[1]))
    [pscustomobject]@{ Version = $best[0]; ManifestUrl = 'https://cdn.winget.microsoft.com/cache/' + (($parts | ForEach-Object { $_[0] }) -join '/') }
}

# Reads the installers out of a winget manifest (YAML) without needing a YAML library.
function Get-WingetInstallers([string]$Yaml) {
    $lines = $Yaml -split "`r?`n"
    $top = @{}
    $inInstallers = $false; $items = @(); $cur = $null; $sub = $null
    foreach ($l in $lines) {
        if ($l -match '^Installers:\s*$') { $inInstallers = $true; continue }
        if ($inInstallers -and $l -match '^\S' -and $l -notmatch '^- ') { $inInstallers = $false }
        if ($inInstallers) {
            if ($l -match '^- (\w+):\s*(.*)$') { if ($cur) { $items += $cur }; $cur = @{}; $sub = $null; $cur[$Matches[1]] = $Matches[2].Trim().Trim("'", '"'); continue }
            if ($l -match '^  (\w+):\s*$') { $sub = $Matches[1]; continue }
            if ($l -match '^  (\w+):\s*(.+)$') { $sub = $null; $cur[$Matches[1]] = $Matches[2].Trim().Trim("'", '"'); continue }
            if ($sub -and $l -match '^    (\w+):\s*(.+)$') { $cur["$sub.$($Matches[1])"] = $Matches[2].Trim().Trim("'", '"'); continue }
            # This installer's own Programs and Features entry (first one only).
            if ($sub -eq 'AppsAndFeaturesEntries' -and $l -match '^  -? +(DisplayName|ProductCode):\s*(.+)$') {
                if (-not $cur["Arp.$($Matches[1])"]) { $cur["Arp.$($Matches[1])"] = $Matches[2].Trim().Trim("'", '"') }
                continue
            }
        } elseif ($l -match '^(\w+):\s*(.+)$') {
            $top[$Matches[1]] = $Matches[2].Trim().Trim("'", '"')
        } elseif ($l -match '^  (Silent|SilentWithProgress|Custom):\s*(.+)$') {
            $top["InstallerSwitches.$($Matches[1])"] = $Matches[2].Trim().Trim("'", '"')
        }
    }
    if ($cur) { $items += $cur }
    # Product code as it appears in Programs and Features (used for SCCM detection).
    foreach ($i in $items) { if (-not $i['ProductCode'] -and $i['Arp.ProductCode']) { $i['ProductCode'] = $i['Arp.ProductCode'] } }
    foreach ($i in $items) {
        foreach ($k in 'InstallerType', 'Scope', 'InstallerLocale', 'InstallerSwitches.Silent', 'InstallerSwitches.Custom', 'ProductCode') {
            if (-not $i[$k] -and $top[$k]) { $i[$k] = $top[$k] }
        }
    }
    [pscustomobject]@{ Name = $top['PackageName']; Publisher = $top['Publisher']; Installers = $items }
}

# Picks the best Windows installer: x64 > neutral > x86, MSI before EXE, machine-wide, English.
function Select-WingetInstaller($Installers) {
    $exeTypes = 'exe', 'nullsoft', 'inno', 'burn'
    $ok = @($Installers | Where-Object { $_['Architecture'] -in 'x64', 'neutral', 'x86' -and ($_['InstallerType'] -in @('msi', 'wix', 'msix') + $exeTypes) -and $_['InstallerUrl'] -like 'https://*' })
    if (-not $ok) { return $null }
    $ok | Sort-Object `
        @{ e = { @{ x64 = 0; neutral = 1; x86 = 2 }[$_['Architecture']] } },
        @{ e = { if ($_['InstallerType'] -in 'msi', 'wix') { 0 } elseif ($_['InstallerType'] -eq 'msix') { 2 } else { 1 } } },
        @{ e = { switch ($_['Scope']) { 'machine' { 0 } $null { 1 } '' { 1 } default { 2 } } } },
        @{ e = { if (-not $_['InstallerLocale'] -or $_['InstallerLocale'] -like 'en*') { 0 } else { 1 } } } |
        Select-Object -First 1
}

# Silent install command for SCCM, from the manifest's switches or the installer type's usual ones.
function Get-SilentCommand([string]$File, $Inst) {
    $t = $Inst['InstallerType']
    if ($t -in 'msi', 'wix') { return "msiexec /i `"$File`" /qn REBOOT=ReallySuppress /norestart" }
    # MSIX: provision for every user on the machine (the vendor's way to deploy MSIX apps to all users).
    if ($t -eq 'msix') { return "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command `"Add-AppxProvisionedPackage -Online -PackagePath '.\$File' -SkipLicense`"" }
    $sw = $Inst['InstallerSwitches.Silent']
    if (-not $sw) {
        $sw = switch ($t) { 'nullsoft' { '/S' } 'inno' { '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-' } 'burn' { '/quiet /norestart' } default { '' } }
    }
    if ($Inst['InstallerSwitches.Custom']) { $sw = "$sw $($Inst['InstallerSwitches.Custom'])" }
    "`"$File`" $sw".Trim()
}

# True when the download address is on the vendor's official site, as recorded in AppCatalog.csv:
#   "zoom.us"                 -> zoom.us or any *.zoom.us server
#   "github.com/dbgate"       -> only that project owner's pages on GitHub
#   "sourceforge.net/projects/x" -> only that project on SourceForge
function Test-OfficialUrl([string]$Url, [string]$Official) {
    if (-not $Official -or $Url -notlike 'https://*') { return $false }
    $u = [uri]$Url; $h = $u.Host.ToLowerInvariant(); $path = $u.AbsolutePath.ToLowerInvariant()
    if ($Official -like 'github.com/*') {
        return $h -eq 'github.com' -and $path -like "/$($Official.Substring(11).ToLowerInvariant())/*"
    }
    if ($Official -like 'sourceforge.net/projects/*') {
        $proj = $Official.Substring(25).ToLowerInvariant()
        return ($h -eq 'sourceforge.net' -or $h -like '*.sourceforge.net') -and ($path -like "/projects/$proj/*" -or $path -like "/project/$proj/*")
    }
    # A vendor can have several official domains (for example Cisco: cisco.com;webex.com).
    foreach ($d in ($Official.ToLowerInvariant() -split ';' | Where-Object { $_ })) {
        if ($d -eq 'microsoft') { if ($h.EndsWith('.microsoft')) { return $true } }
        elseif ($h -eq $d -or $h.EndsWith(".$d")) { return $true }
    }
    $false
}

# ---------------------------------------------------------------- product handler

# Apps found on the vendor's own download page (not in the winget catalog). The vendor's link
# always points to its current version, so the tool:
#   - checks for updates by the file's date/size on the vendor server (no download),
#   - downloads it, requires a valid digital signature (there is no published checksum),
#   - reads the version from the file itself (MSI ProductVersion / EXE version).
function Get-LinkApp([string]$Product, $Entry) {
    $label = $Entry.Name
    $url = $Entry.InstallerUrl
    if (-not (Test-OfficialUrl $url $Entry.OfficialDomain)) { throw "Not downloaded: $label's link $url is not on the vendor's official site ($($Entry.OfficialDomain))" }
    $folderName = $Product -replace '[:\\/]', '_'
    $folder = Join-Path $script:TargetFolder $folderName
    $infoFile = Join-Path $folder 'install.json'
    $old = if (Test-Path -LiteralPath $infoFile) { Get-Content -LiteralPath $infoFile -Raw | ConvertFrom-Json }
    Set-Status "${label}: checking the vendor's download link"
    $req = [Net.HttpWebRequest]::Create($url); $req.Method = 'HEAD'; $req.UserAgent = 'Mozilla/5.0 CustomizedPatchingTool/1.0'; $req.Timeout = 60000
    $resp = $req.GetResponse()
    try { $finger = '{0}|{1}|{2}' -f $resp.Headers['ETag'], $resp.Headers['Last-Modified'], $resp.ContentLength } finally { $resp.Close() }
    $current = Get-CurrentVersion $Product
    $have = $old -and $old.Fingerprint -eq $finger -and (Test-Path -LiteralPath (Join-Path $folder $old.FileName))
    if ($script:CheckOnly) {
        if ($have) { return New-CheckResult $Product $current $current }
        return New-CheckResult $Product $current $(if ($current) { 'newer file on vendor site' } else { 'vendor link' })
    }
    if ($have -and -not $script:Force) {
        Write-Log "$label $current is already downloaded (vendor file unchanged)" 'SKIP'
        return [pscustomobject]@{ Product = $Product; Current = $current; Version = $current; Result = 'Up to date'; File = (Join-Path $folder $old.FileName) }
    }
    New-Item -ItemType Directory -Force -Path $folder | Out-Null
    $ext = if ($url.ToLower().Split('?')[0].EndsWith('.msi')) { '.msi' } else { '.exe' }
    $tmp = Join-Path $folder ("download$ext.part")
    Set-Status "${label}: downloading"; Write-Log "${label}: downloading $url"
    Invoke-Download $url $tmp
    $sig = Get-AuthenticodeSignature -FilePath $tmp
    if ($sig.Status -ne 'Valid') { Remove-Item -LiteralPath $tmp -Force; throw "Signature check failed for $label ($($sig.Status)); a file from a vendor link must be digitally signed" }
    # Version from the file itself
    $ver = $null
    if ($ext -eq '.msi') {
        try { $wi = New-Object -ComObject WindowsInstaller.Installer; $db = $wi.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $wi, @([string]$tmp, 0))
              $v = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @("SELECT ``Value`` FROM ``Property`` WHERE ``Property`` = 'ProductVersion'"))
              [void]$v.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $v, $null); $rec = $v.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $v, $null)
              if ($rec) { $ver = $rec.GetType().InvokeMember('StringData', 'GetProperty', $null, $rec, @(1)) }
              [void]$v.GetType().InvokeMember('Close', 'InvokeMethod', $null, $v, $null) } catch { }
    } else {
        $vi = (Get-Item -LiteralPath $tmp).VersionInfo; $ver = if ($vi.ProductVersion) { $vi.ProductVersion } else { $vi.FileVersion }
    }
    if (-not $ver) { $ver = (Get-Date -Format 'yyyy.MM.dd') }
    $ver = ($ver -replace '[^\w\.\-]', '').Trim('.')
    $fileName = (($label -replace '[^\w\.\-]', '_') + "_$ver$ext")
    Get-ChildItem -LiteralPath $folder -File | Where-Object { $_.Extension -in '.msi', '.exe' -and $_.Name -ne $fileName } | Remove-Item -Force
    Move-Item -LiteralPath $tmp (Join-Path $folder $fileName) -Force
    Set-CurrentVersion $Product $ver
    $type = if ($ext -eq '.msi') { 'msi' } else { 'exe' }
    $info = [ordered]@{ Name = $label; WingetId = ''; Version = $ver; FileName = $fileName; InstallerType = $type; Architecture = 'x64'; Scope = 'machine'
        InstallCommand = $(if ($type -eq 'msi') { "msiexec /i `"$fileName`" /qn REBOOT=ReallySuppress /norestart" } else { "`"$fileName`"" }); ProductCode = $null
        Url = $url; Publisher = $Entry.Publisher; ArpName = $label; Fingerprint = $finger; SilentSwitchKnown = ($type -eq 'msi') }
    $info | ConvertTo-Json | Set-Content -LiteralPath $infoFile -Encoding UTF8
    $mb = [math]::Round((Get-Item -LiteralPath (Join-Path $folder $fileName)).Length / 1MB, 1)
    Write-Log "$label $ver saved ($mb MB, signed by $((($sig.SignerCertificate.Subject) -split ',')[0]))" 'OK'
    [pscustomobject]@{ Product = $Product; Current = $ver; Version = $ver; Result = 'Downloaded'; File = (Join-Path $folder $fileName) }
}

function Get-CatalogApp([string]$Product) {
    $id = $Product.Substring(4)
    $entry = (Get-AppCatalog)[$id]
    $label = if ($entry) { $entry.Name } else { $id }
    Set-Status "${label}: checking the latest version"
    if ($entry -and $entry.Source -eq 'Link') { return Get-LinkApp $Product $entry }
    $db = Get-WingetIndex
    $latest = Get-WingetLatest $db $id
    $yaml = Invoke-WebRequest $latest.ManifestUrl -UseBasicParsing
    $text = if ($yaml.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($yaml.Content) } else { [string]$yaml.Content }
    $m = Get-WingetInstallers $text
    $inst = Select-WingetInstaller $m.Installers
    if (-not $inst) { throw "No Windows MSI or EXE installer for $label $($latest.Version) in the winget catalog" }
    $url = $inst['InstallerUrl']
    # Your rule: only downloads from the vendor's official website.
    if (-not $entry) { throw "Not downloaded: $id is not in the list of applications with an official download (AppCatalog.csv)" }
    if (-not (Test-OfficialUrl $url $entry.OfficialDomain)) {
        throw "Not downloaded: $label's installer is now at $(([uri]$url).Host), which is not the vendor's official site ($($entry.OfficialDomain))"
    }
    $leaf = [IO.Path]::GetFileName(([uri]$url).AbsolutePath)
    $ext = if ($inst['InstallerType'] -in 'msi', 'wix') { '.msi' } elseif ($inst['InstallerType'] -eq 'msix') { '.msix' } else { '.exe' }
    if (-not $leaf -or [IO.Path]::GetExtension($leaf) -notin '.msi', '.exe', '.msix') { $leaf = ($id -replace '[^\w\.-]', '_') + "_$($latest.Version)$ext" }
    $leaf = $leaf -replace '[^\w\.\-]', '_'
    $folderName = $Product -replace '[:\\/]', '_'          # cat_Zoom.Zoom
    # Keep the version in the file name so an already downloaded version is recognised.
    $fileName = if ($leaf -match [regex]::Escape($latest.Version)) { $leaf } else { [IO.Path]::GetFileNameWithoutExtension($leaf) + "_$($latest.Version)" + [IO.Path]::GetExtension($leaf) }
    $sha = ([string]$inst['InstallerSha256']).ToUpper()
    if ($sha -notmatch '^[0-9A-F]{64}$') { throw "The winget manifest for $label has no SHA256 checksum, so the download cannot be verified" }

    $res = Save-Installer -Name $Product -Version $latest.Version -Url $url -FileName $fileName -CleanupPattern '*' -Sha256 $sha -FolderName $folderName -Label $label
    if (-not $script:CheckOnly) {
        # Remember how to install it silently and how to detect it (used by the SCCM screen).
        $info = [ordered]@{ Name = $label; WingetId = $id; Version = $latest.Version; FileName = $fileName
            InstallerType = $inst['InstallerType']; Architecture = $inst['Architecture']; Scope = $inst['Scope']
            InstallCommand = Get-SilentCommand $fileName $inst; ProductCode = $inst['ProductCode']; Url = $url; Publisher = $m.Publisher
            ArpName = $(if ($inst['Arp.DisplayName']) { $inst['Arp.DisplayName'] } else { $m.Name })
            MsixName = $(if ($inst['InstallerType'] -eq 'msix' -and $text -match '(?m)^\s*PackageFamilyName:\s*(\S+)') { ($Matches[1].Trim("'", '"') -split '_')[0] }) }
        $info | ConvertTo-Json | Set-Content (Join-Path (Join-Path $script:TargetFolder $folderName) 'install.json') -Encoding UTF8
    }
    $res
}
