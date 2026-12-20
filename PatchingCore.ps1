# PatchingCore.ps1
# Shared download engine used by both PatchingTool-GUI.ps1 (window) and Get-LatestInstallers.ps1 (command line).
# Do not run this file directly; it is dot-sourced.
#
# Progress and log lines are reported through $Sync, a synchronized hashtable:
#   $Sync.LogQueue      ConcurrentQueue of log lines (the GUI empties it)
#   $Sync.Product       product currently being processed
#   $Sync.Status        one-line status text
#   $Sync.Bytes/Total   bytes downloaded / total for the current file (Total 0 = unknown size)
#   $Sync.Step/Steps    products finished / products selected (overall progress)
#   $Sync.Cancel        set to $true to stop after the current read
#   $Sync.Done          set to $true when the run finishes
#   $Sync.Summary       list of result objects

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
# Saved files (settings, sign-ins, branding, libraries) live in %ProgramData%\CustomizedPatchingTool (ToolHost.ps1),
# so the tool's own folder can be Program Files. A copy without ToolHost.ps1 keeps them next to its scripts.
if (-not (Get-Command Get-CptDataFolder -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'ToolHost.ps1'))) { . (Join-Path $PSScriptRoot 'ToolHost.ps1') }
$script:CptData = if (Get-Command Get-CptDataFolder -ErrorAction SilentlyContinue) { Get-CptDataFolder } else { $PSScriptRoot }

# Every product the tool knows: key (also the subfolder name) and the description shown in the window.
$script:ProductCatalog = [ordered]@{
    Office     = 'Office LTSC Pro Plus 2024 (Office Deployment Tool)'
    Edge       = 'Microsoft Edge for Business, x64 MSI'
    Firefox    = 'Mozilla Firefox, x64 MSI (en-US)'
    Chrome     = 'Google Chrome Enterprise, x64 MSI'
    '7Zip'     = '7-Zip, x64 MSI'
    WinSCP     = 'WinSCP, MSI'
    WinRAR     = 'WinRAR, x64 EXE (no official MSI)'
    JavaJRE    = 'Java JRE: Eclipse Temurin, latest LTS, x64 MSI'
    JavaJDK    = 'Java JDK: Eclipse Temurin, latest LTS, x64 MSI'
    OracleJava8 = 'Oracle Java 8 (java.com), Windows Offline x64 EXE'
    NotepadPP  = 'Notepad++, x64 MSI'
    AcroReader = 'Adobe Acrobat Reader, x64 MUI EXE (no official MSI)'
    VMwareTools = 'VMware Tools, x64 EXE (no official MSI)'
}
$script:AllProducts = @($script:ProductCatalog.Keys)

# Never wait forever on a vendor site (a proxy can hold a request open): give up after 60 seconds.
$PSDefaultParameterValues['Invoke-RestMethod:TimeoutSec'] = 60
$PSDefaultParameterValues['Invoke-WebRequest:TimeoutSec'] = 60

# Use the Windows proxy with the signed-in user's credentials (for company proxies that need a login).
try { [Net.WebRequest]::DefaultWebProxy.Credentials = [Net.CredentialCache]::DefaultNetworkCredentials } catch { }

# Turns an error into plain words: what went wrong (Reason), what to do (Fix) and the original
# message (Detail). Used for download, update check, verification, Office and SCCM errors.
function Get-FriendlyError($ErrorRecord) {
    $ex = if ($ErrorRecord -is [Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } else { $ErrorRecord }
    $detail = $ex.Message
    $all = @(); $e = $ex
    while ($e) { $all += $e; $e = $e.InnerException }
    $text = ($all | ForEach-Object { $_.Message }) -join ' | '
    $web = $all | Where-Object { $_ -is [Net.WebException] } | Select-Object -First 1
    $code = if ($web -and $web.Response) { [int]$web.Response.StatusCode } elseif ($text -match '\((\d{3})\)') { [int]$Matches[1] } else { 0 }
    $hostName = if ($web -and $web.Response) { $web.Response.ResponseUri.Host }
                elseif ($text -match 'https?://([^/\s:]+)') { $Matches[1] }
                elseif ($text -match "resolved: '([^']+)'") { $Matches[1] }
                else { 'the vendor site' }

    $r, $f = switch -Regex ($text) {
        'Cancelled by user' { 'You cancelled it.', 'Start it again when you are ready.'; break }
        'Scheduled task could not be saved' {
            if ($text -match 'password is incorrect|logon failure|0x8007052E') { 'Windows rejected the account name or password for the schedule.', 'Enter the account as DOMAIN\user and its current password.' }
            elseif ($text -match 'Access is denied|0x80070005') { 'Windows did not allow this account to create the scheduled task.', 'Start the tool with "Run as administrator", or choose "only while I am signed in".' }
            else { 'The scheduled task could not be created or changed.', 'See the details; running the tool as administrator usually helps.' }
            break }
        'not the vendor''s official site' { 'The vendor now publishes this installer somewhere other than its official website, so it was not downloaded (your official-site rule).', 'Nothing to do; it is downloaded again automatically once it is back on the vendor''s site. Or remove it from More applications.'; break }
        'no longer in the winget catalog|No Windows MSI or EXE installer' { 'This application is no longer offered as a Windows MSI/EXE download.', 'Remove it from More applications.'; break }
        'Deploy: collection' { 'The chosen collection does not exist in SCCM (any more).', 'Click "Test connection" in the SCCM screen to reload the collections, then pick it again.'; break }
        'Deploy: application' { 'The application to deploy does not exist in SCCM (any more).', 'Click "Test connection" to reload the application list, then pick it again.'; break }
        'No downloaded version found' { 'This product has not been downloaded yet (or "Check for updates" was not run since).', 'Download it in the main window, then open this screen again.'; break }
        'Unknown product' { 'A product name given on the command line is not known.', 'Use one of the names listed in the message.'; break }
        'cannot be read on this computer' { 'The saved SCCM credential was saved by another user or on another computer, so it cannot be used here.', 'Click "Set credential..." and enter the account again on this computer.'; break }
        'cannot be reached from this PC' { 'The source share could not be reached from this PC.', 'Check the share path, that the account can write to it, and that this PC can open it in Explorer.'; break }
        'No saved credential' { 'No SCCM account is saved yet.', 'Click "Set credential..." and enter the SCCM account.'; break }
        'SHA256 mismatch' { 'The downloaded file does not match the checksum the vendor publishes, so it was deleted.', 'Download again. If it happens again, a proxy or antivirus is changing downloads; ask IT to allow the vendor site.'; break }
        'Signature check failed|Unexpected signer' { 'The downloaded file is not correctly signed by the vendor, so it was deleted.', 'Download again. If it happens again, a proxy or antivirus is changing downloads; ask IT to allow the vendor site.'; break }
        'Office source files .* incomplete' { 'The Office source files are incomplete.', 'Download Office again in the main window before publishing it.'; break }
        'setup\.exe /download exited' { 'The Office Deployment Tool could not download Office.', 'See the ODT error below. Common causes: no internet or a proxy blocking officecdn.microsoft.com, or not enough disk space (about 4 GB).'; break }
        'Office configuration file not found' { 'The Office configuration file was not found.', 'Choose the right Configuration.xml in the main window.'; break }
        'console is not installed on this computer' { 'The SCCM console is not installed on this PC, so the "SCCM console on this PC" connection cannot be used.', 'Install the Configuration Manager console on this PC (from the site server''s AdminConsole setup), or choose "PowerShell remoting to the server".'; break }
        'console is not installed' { 'The SCCM server you entered does not have the Configuration Manager console.', 'Enter the name of a server where the console is installed (usually the site server).'; break }
        'Connecting to SCCM site' {
            if ($text -match 'denied|not authorized|unauthorized|permission') { 'The account is not allowed to use this SCCM site.', 'Give the account an SCCM security role (for example Application Administrator) in Administration > Security > Administrative Users, or use an account that has one.' }
            elseif ($text -match 'user name or password|logon failure') { 'The SCCM account name or password is wrong.', 'Click "Set credential..." and enter it again (DOMAIN\user).' }
            else { 'Could not reach the SCCM site through the console on this PC.', 'Check the server name (the SMS Provider, usually the site server) and the site code, and that this PC can reach the server.' }
            break }
        'PowerShell remoting|WinRM|WS-Management|PSRemotingTransport|cannot connect to the destination|connecting to remote server .* failed' {
            if ($text -match 'Access is denied') { 'The account is not allowed to use PowerShell remoting on the SCCM server (or remoting is turned off there).', 'Easiest: install the SCCM console on this PC and choose connection "SCCM console on this PC"; then only SCCM rights are needed. Or add the account to the local Administrators or Remote Management Users group on the server and run "Enable-PSRemoting" there.' }
            elseif ($text -match 'TrustedHosts') { 'This PC could not find the SCCM server in the domain (or this PC is not in the domain), so Windows refused to connect.', 'Enter the full server name (for example cm01.company.local) and check that this PC is joined to the same domain.' }
            elseif ($text -match 'user name or password|logon failure|incorrect') { 'The SCCM account name or password is wrong.', 'Click "Set credential..." and enter it again (DOMAIN\user).' }
            else { 'Could not connect to the SCCM server with PowerShell remoting.', 'Check the server name, run "Enable-PSRemoting" on the server once, and make sure port 5985 is open from this PC.' }
            break }
        'not authorized|insufficient|SMS_Provider|Access denied.*SMS|does not have (the )?permission' { 'The account does not have enough rights in SCCM.', 'Give the account an SCCM role that can create and deploy applications (for example Application Administrator).'; break }
        'already exists' { 'Something with this name already exists in SCCM.', 'Rename or delete the existing item in SCCM, or change the App name in the table.'; break }
        'was not found in SCCM|No existing application named' { 'The existing SCCM application to copy or supersede was not found.', 'Pick the existing app from the dropdown after "Test connection", or choose "Create new".'; break }
        'collection .*not found|Cannot find .*collection|No object corresponds' { 'A collection, DP group or application name was not found in SCCM.', 'Click "Test connection" and choose the names from the dropdowns.'; break }
        'path''s format is not supported|Illegal characters in path|FileSystem::' { 'A folder path is written in a form Windows cannot use for files.', 'Pick the folder again with Browse. Network folders must look like \\server\share\folder.'; break }
        'There is not enough space|disk is full|0x80070070' { 'The disk is full.', 'Free up space in the target folder or choose another folder.'; break }
        'Access( to the path .*)? is denied|UnauthorizedAccess|Access is denied' { 'Windows denied access to a file or folder.', 'Check that the account can write to the folder or share, and that the file is not open in another program.'; break }
        'being used by another process' { 'A file was locked by another program (often antivirus).', 'Try again in a minute; if it repeats, exclude the download folder from real-time scanning.'; break }
        'network path was not found|network name cannot be found|BadNetPath|Cannot find path ''\\\\' { 'The source share could not be reached.', 'Check the UNC path and that this PC (and the SCCM server) can open it.'; break }
        'No .* (found|link)|has no .*(MSI|installer)|returned no|has no channel' { "The vendor page or feed has changed, so the tool could not find the download.", 'Check the vendor website. If the product still exists there, the tool needs an update for the new page layout.'; break }
        'Connection closed before the file was complete|interrupted' { 'The connection kept dropping during the download.', 'Try again on a more stable connection; the download resumes where it stopped.'; break }
        default {
            if ($code -eq 407) { 'The company proxy needs a login and refused the request.', 'Ask IT to allow the vendor site through the proxy for your account.' }
            elseif ($code -in 401, 403) { "$hostName refused the request (HTTP $code).", 'A firewall or proxy may block the site, or the vendor changed access. Try the link in a browser.' }
            elseif ($code -eq 404) { "The file is no longer at the address the vendor gave (HTTP 404 on $hostName).", 'The vendor may have moved it; try again later, or the tool needs an update.' }
            elseif ($code -eq 429 -or $code -ge 500) { "$hostName is busy or having problems (HTTP $code).", 'Try again later.' }
            elseif ($web -and "$($web.Status)" -match 'NameResolution') { "This PC cannot find $hostName (no internet or DNS problem).", 'Check the internet connection and proxy settings.' }
            elseif ($web -and "$($web.Status)" -match 'ConnectFailure|Timeout|ConnectionClosed|ReceiveFailure|KeepAlive') { "Could not connect to $hostName, or the connection timed out.", 'Check the internet connection; a firewall or proxy may be blocking the site.' }
            elseif ($web -and "$($web.Status)" -match 'TrustFailure|SecureChannel') { "The secure (HTTPS) connection to $hostName failed.", 'A proxy doing SSL inspection or an old TLS setting may be the cause. Ask IT to allow the site.' }
            elseif ($text -match 'remote name could not be resolved') { "This PC cannot find $hostName (no internet or DNS problem).", 'Check the internet connection and proxy settings.' }
            elseif ($text -match 'Unable to connect|timed out|operation has timed out') { "Could not connect to $hostName, or the connection timed out.", 'Check the internet connection; a firewall or proxy may be blocking the site.' }
            else { (($detail -split "`n")[0]).Trim(), 'See the details and the log file.' }
        }
    }
    [pscustomobject]@{ Reason = $r; Fix = $f; Detail = $text }
}

# Writes a failure to the log and returns the result row for the summary.
function New-FailResult([string]$Name, $ErrorRecord) {
    $fe = Get-FriendlyError $ErrorRecord
    $cancelled = $fe.Reason -eq 'You cancelled it.'
    $level = if ($cancelled) { 'WARN' } else { 'ERROR' }
    Write-Log "$Name failed: $($fe.Reason)" $level
    if (-not $cancelled) {
        Write-Log "$Name what to do: $($fe.Fix)" $level
        Write-Log "$Name details: $($fe.Detail)" $level
    }
    [pscustomobject]@{ Product = $Name; Current = ''; Version = ''; Result = $(if ($cancelled) { 'Cancelled' } else { 'FAILED' })
        File = $fe.Reason; Reason = $fe.Reason; Fix = $fe.Fix; Detail = $fe.Detail }
}

function New-PatchSync {
    [hashtable]::Synchronized(@{
        LogQueue = New-Object 'System.Collections.Concurrent.ConcurrentQueue[string]'
        Product = ''; Status = 'Idle'; Bytes = 0L; Total = 0L; Step = 0; Steps = 0
        Cancel = $false; Done = $false; Summary = @(); LogFile = ''
    })
}

function Write-Log([string]$Message, [string]$Level = 'INFO') {
    $line = '{0:yyyy-MM-dd HH:mm:ss} [{1}] {2}' -f (Get-Date), $Level, $Message
    if ($script:LogFile) {
        # Antivirus can hold the log file for a moment; retry, and never fail a download over logging.
        for ($i = 0; $i -lt 5; $i++) {
            try { [IO.File]::AppendAllText($script:LogFile, $line + [Environment]::NewLine); break }
            catch { Start-Sleep -Milliseconds 200 }
        }
    }
    if ($script:Echo) {
        $color = @{ INFO = 'Gray'; OK = 'Green'; SKIP = 'Cyan'; WARN = 'Yellow'; ERROR = 'Red' }[$Level]
        Write-Host $line -ForegroundColor $color
    } else {
        $script:Sync.LogQueue.Enqueue($line)
    }
}

function Set-Status([string]$Text) { $script:Sync.Status = $Text }

function Assert-NotCancelled { if ($script:Sync.Cancel) { throw 'Cancelled by user' } }

function Get-ProductFolder([string]$Name) {
    $p = Join-Path $script:TargetFolder $Name
    New-Item -ItemType Directory -Force -Path $p | Out-Null
    $p
}

function Test-Signature([string]$Path, [string[]]$ExpectedSigner) {
    $sig = Get-AuthenticodeSignature -FilePath $Path
    if ($sig.Status -ne 'Valid') { throw "Signature check failed for $(Split-Path $Path -Leaf): $($sig.Status)" }
    $subject = $sig.SignerCertificate.Subject
    if (-not ($ExpectedSigner | Where-Object { $subject -like "*$_*" })) {
        throw "Unexpected signer for $(Split-Path $Path -Leaf): $subject"
    }
    $subject
}

# Streams $Url to $OutFile, reporting progress. If the connection stalls for 60 s it retries,
# resuming from where it stopped when the server supports it (all five vendors do).
function Invoke-Download([string]$Url, [string]$OutFile, [int]$Retries = 5) {
    $buffer = New-Object byte[] 262144
    for ($attempt = 1; ; $attempt++) {
        Assert-NotCancelled
        $have = if (Test-Path $OutFile) { (Get-Item $OutFile).Length } else { 0L }
        $resp = $null; $fs = $null
        try {
            $req = [Net.HttpWebRequest]::Create($Url)
            $req.UserAgent = 'SimplePatchingTool/1.0'
            $req.Timeout = 60000
            $req.ReadWriteTimeout = 60000
            if ($have -gt 0) { $req.AddRange($have) }
            $resp = $req.GetResponse()
            if ($have -gt 0 -and [int]$resp.StatusCode -ne 206) { $have = 0L }   # server ignored the range: start over
            $mode = if ($have -gt 0) { 'Append' } else { 'Create' }
            $total = if ($resp.ContentLength -gt 0) { $have + $resp.ContentLength } else { 0L }
            $script:Sync.Total = $total
            $script:Sync.Bytes = $have
            $fs = New-Object IO.FileStream($OutFile, [IO.FileMode]::$mode, [IO.FileAccess]::Write)
            $stream = $resp.GetResponseStream()
            while (($n = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                Assert-NotCancelled
                $fs.Write($buffer, 0, $n)
                $script:Sync.Bytes += $n
            }
            $fs.Close(); $fs = $null
            if ($total -gt 0 -and (Get-Item $OutFile).Length -ne $total) { throw 'Connection closed before the file was complete' }
            return
        } catch {
            if ($script:Sync.Cancel -or $attempt -ge $Retries) { throw }
            # Only network problems are worth retrying. A bad path, missing rights, a full disk or
            # an HTTP 4xx answer will not fix itself, so stop at once and explain it.
            $x = $_.Exception; while ($x.InnerException) { $x = $x.InnerException }
            $permanent = $x -is [NotSupportedException] -or $x -is [ArgumentException] -or $x -is [UnauthorizedAccessException] -or
                $x -is [IO.DirectoryNotFoundException] -or $x -is [IO.PathTooLongException] -or ($x.HResult -band 0xFFFF) -in 0x70, 0x27 -or
                ($x -is [Net.WebException] -and $x.Response -and [int]$x.Response.StatusCode -ge 400 -and [int]$x.Response.StatusCode -lt 500 -and [int]$x.Response.StatusCode -ne 408)
            if ($permanent) { throw }
            Write-Log "Download interrupted ($($_.Exception.Message)). Retry $attempt of $($Retries - 1) in 10 s, resuming." 'WARN'
            Start-Sleep -Seconds 10
        } finally {
            if ($fs) { $fs.Close() }
            if ($resp) { $resp.Close() }
        }
    }
}

# Downloads one installer unless that version is already in the target folder.
function Save-Installer {
    param($Name, $Version, $Url, $FileName, $Signer, $CleanupPattern, $Sha256, $FolderName, $Label)
    if (-not $FolderName) { $FolderName = $Name }
    $L = if ($Label) { $Label } else { $Name }
    if ($script:CheckOnly) {
        $folder = Join-Path $script:TargetFolder $FolderName
        $current = Get-CurrentVersion $Name
        if (Test-Path -LiteralPath (Join-Path $folder $FileName)) {
            if ($current -ne $Version) { Set-CurrentVersion $Name $Version }   # record files downloaded before versions.json existed
            $current = $Version
        }
        elseif (-not $current) {
            $old = Get-ChildItem -LiteralPath $folder -Filter $CleanupPattern -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike '*.part' -and $_.Extension -in '.msi', '.exe', '.msix' } | Select-Object -First 1
            if ($old) { $current = "older ($($old.Name))" }
        }
        return New-CheckResult $Name $current $Version
    }
    $folder = Get-ProductFolder $FolderName
    $dest = Join-Path $folder $FileName
    if ((Test-Path -LiteralPath $dest) -and -not $script:Force) {
        Write-Log "$L $Version is already downloaded ($dest)" 'SKIP'
        Set-CurrentVersion $Name $Version
        return [pscustomobject]@{ Product = $Name; Current = $Version; Version = $Version; Result = 'Up to date'; File = $dest }
    }
    $tmp = "$dest.part"
    Set-Status "$L ${Version}: downloading"
    Write-Log "$L ${Version}: downloading $Url"
    Invoke-Download $Url $tmp
    Set-Status "$L ${Version}: verifying"
    try {
        if ($Sha256) {
            $actual = (Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash
            if ($actual -ne $Sha256) { throw "SHA256 mismatch (expected $Sha256, got $actual)" }
            Write-Log "$L SHA256 matches the published checksum"
        }
        if ($Signer) {
            $check = 'signed by ' + ((Test-Signature $tmp $Signer) -split ',')[0]
        } elseif ($Sha256) {
            $sig = Get-AuthenticodeSignature -FilePath $tmp -ErrorAction SilentlyContinue
            $check = if ($sig -and $sig.Status -eq 'Valid') { 'SHA256 verified, signed by ' + (($sig.SignerCertificate.Subject -split ',')[0]) } else { 'SHA256 verified' }
        } else {
            throw "$L has no signature or published hash to verify against"
        }
    } catch {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        throw
    }
    # Older versions: removed, except the newest one when "Keep the previous version" is ticked (quick rollback).
    $olds = @(Get-ChildItem -LiteralPath $folder -Filter $CleanupPattern | Where-Object { $_.Name -ne $FileName -and $_.Extension -in '.msi', '.exe', '.msix' } | Sort-Object LastWriteTime -Descending)
    $keep = if ($script:KeepPrevious) { 1 } else { 0 }
    if ($keep -and $olds) { Write-Log "$L`: keeping the previous version $($olds[0].Name) for rollback" }
    $olds | Select-Object -Skip $keep | ForEach-Object {
        Write-Log "$L`: removing older version $($_.Name)"
        Remove-Item -LiteralPath $_.FullName -Force
    }
    Move-Item -LiteralPath $tmp $dest -Force
    Set-CurrentVersion $Name $Version
    $mb = [math]::Round((Get-Item -LiteralPath $dest).Length / 1MB, 1)
    Write-Log "$L $Version saved to $dest ($mb MB, $check)" 'OK'
    [pscustomobject]@{ Product = $Name; Current = $Version; Version = $Version; Result = 'Downloaded'; File = $dest; Check = $check }
}

# versions.json in the target folder records which version of each product is downloaded.
# ---------------------------------------------------------------- schedule (Windows Task Scheduler)
# One task per tool folder, so copies of the tool in different folders do not overwrite each other.
function Get-ToolTaskName([string]$Root) {
    $sha = [Security.Cryptography.SHA1]::Create()
    $hash = -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Root.ToLowerInvariant().TrimEnd('\'))) | Select-Object -First 3 | ForEach-Object { $_.ToString('x2') })
    "Simple Patching Tool ($hash)"   # task name kept so existing schedules keep working
}

# Returns the existing schedule in plain words, or $null.
function Get-ToolSchedule([string]$Root) {
    $name = Get-ToolTaskName $Root
    $t = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    if (-not $t) { return $null }
    $info = Get-ScheduledTaskInfo -TaskName $name -ErrorAction SilentlyContinue
    $tr = $t.Triggers | Select-Object -First 1
    $at = try { [datetime]$tr.StartBoundary } catch { $null }
    $kind = switch -Regex ($tr.CimClass.CimClassName) { 'Weekly' { 'Weekly' } 'Daily' { 'Daily' } default { 'Once' } }
    $days = @()
    if ($kind -eq 'Weekly') {
        $mask = [int]$tr.DaysOfWeek
        $days = @([DayOfWeek]::Sunday..[DayOfWeek]::Saturday | Where-Object { $mask -band (1 -shl [int]$_) } | ForEach-Object { [DayOfWeek]$_ })
    }
    $resultText = if (-not $info -or $info.LastRunTime.Year -lt 2000) { 'not run yet' }
                  elseif ($info.LastTaskResult -eq 0) { "last run $($info.LastRunTime.ToString('yyyy-MM-dd HH:mm')): OK" }
                  elseif ($info.LastTaskResult -eq 267009) { 'running now' }
                  else { "last run $($info.LastRunTime.ToString('yyyy-MM-dd HH:mm')): finished with errors (see ScheduledRuns.log)" }
    [pscustomobject]@{
        Name = $name; Kind = $kind; At = $at; Days = $days
        Publish = [bool]($t.Actions[0].Arguments -match '-Publish')
        WindowsUpdates = [bool]($t.Actions[0].Arguments -match '-WindowsUpdates')
        User = $t.Principal.UserId; WhenSignedOut = ($t.Principal.LogonType -eq 'Password')
        Enabled = ($t.State -ne 'Disabled')
        Next = $(if ($info -and $info.NextRunTime) { $info.NextRunTime } else { $null })
        LastResult = $resultText
    }
}

# Creates or replaces the task. $Password is only needed to run while the user is signed out.
function Set-ToolSchedule {
    param([string]$Root, [ValidateSet('Once', 'Daily', 'Weekly')][string]$Kind, [datetime]$At, [DayOfWeek[]]$Days,
          [bool]$Publish, [string]$User, [securestring]$Password, [bool]$WindowsUpdates = $false)
    $name = Get-ToolTaskName $Root
    $script = Join-Path $Root 'Run-Scheduled.ps1'
    # -ExecutionPolicy Bypass only when the tool is not signed (or the launch mode is Bypass), see ToolHost.ps1.
    $argText = (ConvertTo-CptArgumentString (@(Get-CptPowerShellArgs -Hidden) + @('-File', $script))) + $(if ($Publish) { ' -Publish' } else { '' }) + $(if ($WindowsUpdates) { ' -WindowsUpdates' } else { '' })
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $argText
    $trigger = switch ($Kind) {
        'Once'   { New-ScheduledTaskTrigger -Once -At $At }
        'Daily'  { New-ScheduledTaskTrigger -Daily -At $At }
        'Weekly' { New-ScheduledTaskTrigger -Weekly -DaysOfWeek $Days -At $At }
    }
    # Run even if the PC was off at the planned time; never start twice; stop after 8 hours.
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 8)
    $p = @{ TaskName = $name; Action = $action; Trigger = $trigger; Settings = $settings; Force = $true
            Description = "Customized Patching Tool: download the latest installers$(if ($WindowsUpdates) { ' and Windows security updates' })$(if ($Publish) { ' and publish them to SCCM' }). Tool folder: $Root" }
    if ($Password) {
        $plain = (New-Object pscredential $User, $Password).GetNetworkCredential().Password
        $p.User = $User; $p.Password = $plain
    } else {
        $p.User = $User   # runs only while this user is signed in
    }
    try { Register-ScheduledTask @p -ErrorAction Stop | Out-Null } catch { throw "Scheduled task could not be saved: $($_.Exception.Message)" }
}

function Remove-ToolSchedule([string]$Root) {
    Unregister-ScheduledTask -TaskName (Get-ToolTaskName $Root) -Confirm:$false -ErrorAction Stop
}

# PowerShell sometimes writes network paths as "Microsoft.PowerShell.Core\FileSystem::\\server\share".
# .NET (file streams, setup.exe) cannot use that form, so every path is cleaned to "\\server\share".
function ConvertTo-PlainPath([string]$Path) {
    if (-not $Path) { return $Path }
    $Path = $Path.Trim().Trim('"')
    $Path = $Path -replace '^(Microsoft\.PowerShell\.Core\\)?FileSystem::', ''
    $Path
}

# A path saved on another computer (for example E:\... copied to a server without an E: drive)
# is replaced by the default instead of crashing. Returns the path to use and whether it changed.
function Resolve-SavedPath([string]$Saved, [string]$Default) {
    $Saved = ConvertTo-PlainPath $Saved; $Default = ConvertTo-PlainPath $Default
    if (-not $Saved) { return @{ Path = $Default; Changed = $false } }
    try {
        $root = [IO.Path]::GetPathRoot($Saved)
        if ($root -and (Test-Path -LiteralPath $root)) { return @{ Path = $Saved; Changed = $false } }
    } catch { }
    @{ Path = $Default; Changed = $true }
}

# Settings are saved per machine (<name>.<COMPUTERNAME>.json), so a copied tool folder never uses
# another computer's settings by accident. A plain <name>.json (for example copied from another PC)
# is only used as a starting point and its paths are checked.
function Get-SettingsFile([string]$Folder, [string]$Name) {
    $own = Join-Path $Folder "$Name.$env:COMPUTERNAME.json"
    $shared = Join-Path $Folder "$Name.json"
    @{ Save = $own; Load = $(if (Test-Path $own) { $own } elseif (Test-Path $shared) { $shared } else { $null }) }
}

# Checks a folder the tool must write to; returns an error text or $null.
function Test-WritableFolder([string]$Path, [string]$What) {
    if (-not $Path) { return "$What is empty." }
    try {
        $root = [IO.Path]::GetPathRoot($Path)
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { return "$What '$Path' is on a drive or share that does not exist here." }
        New-Item -ItemType Directory -Force -Path $Path -ErrorAction Stop | Out-Null
        $probe = Join-Path $Path ".write-test-$PID"
        [IO.File]::WriteAllText($probe, 'x'); Remove-Item -LiteralPath $probe -Force
        $null
    } catch { "$What '$Path' cannot be written to: $($_.Exception.Message)" }
}

# Looks in other likely folders for installers this tool downloaded before. Returns the first folder
# that has product folders the target folder does not have yet, or $null.
function Find-ExistingDownloads([string]$Target, [string[]]$Candidates) {
    $Target = (ConvertTo-PlainPath $Target).TrimEnd('\')
    foreach ($c in $Candidates | ForEach-Object { (ConvertTo-PlainPath $_).TrimEnd('\') } | Select-Object -Unique) {
        if (-not $c -or $c -eq $Target -or -not (Test-Path -LiteralPath $c)) { continue }
        $products = @($script:AllProducts | Where-Object {
            $src = Join-Path $c $_
            (Test-Path -LiteralPath $src) -and (Get-ChildItem -LiteralPath $src -Recurse -File -ErrorAction SilentlyContinue | Where-Object Extension -in '.msi', '.exe', '.cab' | Select-Object -First 1) -and
            -not (Test-Path -LiteralPath (Join-Path $Target $_))
        })
        if ($products) { return [pscustomobject]@{ Folder = $c; Products = $products } }
    }
    $null
}

# Moves those product folders (and their versions.json entries) into the target folder.
function Move-ExistingDownloads($Found, [string]$Target) {
    New-Item -ItemType Directory -Force -Path $Target | Out-Null
    foreach ($p in $Found.Products) { Move-Item -LiteralPath (Join-Path $Found.Folder $p) -Destination (Join-Path $Target $p) -ErrorAction Stop }
    $script:TargetFolder = $Found.Folder; $old = Get-Manifest
    $script:TargetFolder = $Target; $new = Get-Manifest
    foreach ($p in $Found.Products) { if ($old[$p]) { $new[$p] = $old[$p] } }
    [pscustomobject]$new | ConvertTo-Json | Set-Content ([IO.Path]::Combine($Target, 'versions.json')) -Encoding UTF8
}

function Get-Manifest {
    if (-not $script:TargetFolder) { return @{} }
    $path = [IO.Path]::Combine($script:TargetFolder, 'versions.json')
    $m = @{}
    if (Test-Path $path) {
        try { (Get-Content $path -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $m[$_.Name] = $_.Value } } catch { }
    }
    $m
}
function Get-CurrentVersion([string]$Name) { (Get-Manifest)[$Name].Version }
function Set-CurrentVersion([string]$Name, [string]$Version) {
    $m = Get-Manifest
    $m[$Name] = [pscustomobject]@{ Version = $Version; Date = (Get-Date -Format 'yyyy-MM-dd HH:mm') }
    [pscustomobject]$m | ConvertTo-Json | Set-Content ([IO.Path]::Combine($script:TargetFolder, 'versions.json')) -Encoding UTF8
}

function New-CheckResult([string]$Name, [string]$Current, [string]$Latest) {
    $state = if (-not $Current) { 'Not downloaded' } elseif ($Current -eq $Latest) { 'Up to date' } else { 'Update available' }
    $shown = if ($Current) { $Current } else { '-' }
    Write-Log ('{0}: downloaded {1}, latest {2}: {3}' -f $Name, $shown, $Latest, $state) $(if ($state -eq 'Up to date') { 'SKIP' } else { 'OK' })
    [pscustomobject]@{ Product = $Name; Current = $shown; Version = $Latest; Result = $state; File = '' }
}

# Newest build of an Office channel, from Microsoft's Office release feed.
function Get-OfficeLatestBuild([string]$Channel) {
    $feed = Invoke-RestMethod 'https://clients.config.office.net/releases/v1.0/OfficeReleases'
    ($feed | Where-Object channelId -eq $Channel | Select-Object -First 1).latestVersion
}

# ---------------------------------------------------------------- products
# Each Get-<Product> resolves "latest" from the vendor's own feed, then downloads it.

function Get-Edge {
    Set-Status 'Edge: checking the latest version'
    $feed = Invoke-RestMethod 'https://edgeupdates.microsoft.com/api/products?view=enterprise'
    $rel = ($feed | Where-Object Product -eq 'Stable').Releases |
        Where-Object { $_.Platform -eq 'Windows' -and $_.Architecture -eq 'x64' } |
        Sort-Object { [version]$_.ProductVersion } -Descending | Select-Object -First 1
    $msi = $rel.Artifacts | Where-Object ArtifactName -eq 'msi' | Select-Object -First 1
    if (-not $msi) { throw 'Edge feed has no x64 MSI for the Stable channel' }
    Save-Installer -Name 'Edge' -Version $rel.ProductVersion -Url $msi.Location `
        -FileName "MicrosoftEdgeEnterpriseX64_$($rel.ProductVersion).msi" -CleanupPattern 'MicrosoftEdgeEnterpriseX64_*.msi' `
        -Signer 'Microsoft Corporation' -Sha256 $msi.Hash
}

function Get-Firefox {
    Set-Status 'Firefox: checking the latest version'
    $ver = (Invoke-RestMethod 'https://product-details.mozilla.org/1.0/firefox_versions.json').LATEST_FIREFOX_VERSION
    Save-Installer -Name 'Firefox' -Version $ver `
        -Url "https://download-installer.cdn.mozilla.net/pub/firefox/releases/$ver/win64/en-US/Firefox%20Setup%20$ver.msi" `
        -FileName "Firefox_Setup_${ver}_x64_en-US.msi" -CleanupPattern 'Firefox_Setup_*.msi' -Signer 'Mozilla Corporation'
}

function Get-Chrome {
    # Google's enterprise MSI link always serves the current stable build; the version number
    # comes from Google's version history API.
    # If a proxy blocks that API, Google's Chromium Dashboard (also run by Google) is used instead.
    Set-Status 'Chrome: checking the latest version'
    try {
        $ver = (Invoke-RestMethod 'https://versionhistory.googleapis.com/v1/chrome/platforms/win64/channels/stable/versions').versions[0].version
    } catch {
        Write-Log "Chrome: versionhistory.googleapis.com not reachable ($((Get-FriendlyError $_).Reason)), using chromiumdash.appspot.com instead" 'WARN'
        $ver = (Invoke-RestMethod 'https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=Windows&num=1' | Select-Object -First 1).version
    }
    if ($ver -notmatch '^\d+\.\d+\.\d+\.\d+$') { throw 'No Chrome version found in Google''s version feeds' }
    Save-Installer -Name 'Chrome' -Version $ver `
        -Url 'https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi' `
        -FileName "GoogleChromeStandaloneEnterprise64_$ver.msi" -CleanupPattern 'GoogleChromeStandaloneEnterprise64_*.msi' -Signer 'Google LLC'
}

function Get-7Zip {
    Set-Status '7-Zip: checking the latest version'
    try {
        $page = (Invoke-WebRequest 'https://www.7-zip.org/download.html' -UseBasicParsing).Content
    } catch {
        # Proxy blocks 7-zip.org: use 7-Zip's official GitHub releases (same files, same checksums).
        Write-Log "7-Zip: www.7-zip.org not reachable ($((Get-FriendlyError $_).Reason)), using github.com/ip7z/7zip instead" 'WARN'
        $rel = Invoke-RestMethod 'https://api.github.com/repos/ip7z/7zip/releases/latest' -UserAgent 'SimplePatchingTool/1.0'
        $asset = $rel.assets | Where-Object name -match '^7z\d+-x64\.msi$' | Select-Object -First 1
        if (-not $asset) { throw "7-Zip release $($rel.tag_name) on GitHub has no x64 MSI" }
        $sha = if ($asset.digest -match '^sha256:([0-9a-f]{64})$') { $Matches[1].ToUpper() }
        if (-not $sha) { throw "No published SHA256 found for $($asset.name) on github.com/ip7z/7zip" }
        return Save-Installer -Name '7Zip' -Version $rel.tag_name -Url $asset.browser_download_url -FileName $asset.name `
            -CleanupPattern '7z*-x64.msi' -Sha256 $sha
    }
    # The first x64 MSI link on the page is the current release (older releases follow it).
    $href = [regex]::Match($page, 'href="([^"]*?-x64\.msi)"').Groups[1].Value
    if (-not $href) { throw 'No x64 MSI link found on 7-zip.org' }
    $url = if ($href -match '^https?://') { $href } else { "https://www.7-zip.org/$href" }
    if ($url -notmatch '^https://(www\.7-zip\.org|github\.com/ip7z/7zip)/') { throw "7-Zip link points to an unexpected host: $url" }
    $file = [IO.Path]::GetFileName($url)                     # e.g. 7z2606-x64.msi
    $digits = [regex]::Match($file, '7z(\d+)').Groups[1].Value
    $ver = $digits.Substring(0, $digits.Length - 2) + '.' + $digits.Substring($digits.Length - 2)
    # 7-Zip MSIs are not Authenticode signed, so the file is checked against the SHA256 that
    # 7-Zip's official GitHub release (ip7z/7zip) publishes for it.
    $asset = (Invoke-RestMethod "https://api.github.com/repos/ip7z/7zip/releases/tags/$ver" -UserAgent 'SimplePatchingTool/1.0').assets |
        Where-Object name -eq $file
    $sha = if ($asset.digest -match '^sha256:([0-9a-f]{64})$') { $Matches[1].ToUpper() }
    if (-not $sha) { throw "No published SHA256 found for $file on github.com/ip7z/7zip" }
    Save-Installer -Name '7Zip' -Version $ver -Url $url -FileName $file -CleanupPattern '7z*-x64.msi' -Sha256 $sha
}

function Get-WinSCP {
    # winscp.net's own download page hands out a SourceForge link, the official WinSCP mirror.
    Set-Status 'WinSCP: checking the latest version'
    $page = (Invoke-WebRequest 'https://winscp.net/eng/downloads.php' -UseBasicParsing).Content
    $ver = [regex]::Match($page, 'WinSCP-(\d+(?:\.\d+)+)\.msi').Groups[1].Value
    if (-not $ver) { throw 'No WinSCP MSI found on winscp.net' }
    # The direct link is only needed for a real download, not for an update check.
    $url = "https://sourceforge.net/projects/winscp/files/WinSCP/$ver/WinSCP-$ver.msi/download"
    if (-not $script:CheckOnly) {
        for ($i = 0; $i -lt 3; $i++) {
            $dl = (Invoke-WebRequest "https://winscp.net/download/WinSCP-$ver.msi/download" -UseBasicParsing).Content
            $link = [regex]::Match($dl, 'https://downloads\.sourceforge\.net/project/winscp/WinSCP/[^"'' ]+?\.msi[^"'' ]*').Value
            if ($link) { $url = [Net.WebUtility]::HtmlDecode($link); break }
            Start-Sleep -Seconds 2
        }
    }
    Save-Installer -Name 'WinSCP' -Version $ver -Url $url -FileName "WinSCP-$ver.msi" -CleanupPattern 'WinSCP-*.msi' -Signer 'Martin P?ikryl'   # "Přikryl"; ? matches the ř
}

function Get-WinRAR {
    # RARLAB publishes WinRAR only as an EXE installer (silent switch: /S).
    Set-Status 'WinRAR: checking the latest version'
    $page = (Invoke-WebRequest 'https://www.rarlab.com/download.htm' -UseBasicParsing).Content
    $href = [regex]::Match($page, 'href="(/rar/winrar-x64-(\d+)\.exe)"')
    if (-not $href.Success) { throw 'No English x64 WinRAR link found on rarlab.com' }
    $digits = $href.Groups[2].Value
    $ver = $digits.Substring(0, $digits.Length - 2) + '.' + $digits.Substring($digits.Length - 2)
    Save-Installer -Name 'WinRAR' -Version $ver -Url "https://www.rarlab.com$($href.Groups[1].Value)" `
        -FileName "winrar-x64-$digits.exe" -CleanupPattern 'winrar-x64-*.exe' -Signer 'win.rar GmbH'
}

# Eclipse Temurin (Adoptium), the free OpenJDK build: newest LTS release, x64 MSI.
# The SHA256 comes from the Adoptium API.
function Get-Temurin([ValidateSet('jre', 'jdk')] [string]$Type) {
    $name = "Java$($Type.ToUpper())"
    Set-Status "${name}: checking the latest version"
    $lts = (Invoke-RestMethod 'https://api.adoptium.net/v3/info/available_releases').most_recent_lts
    $asset = Invoke-RestMethod "https://api.adoptium.net/v3/assets/latest/$lts/hotspot?os=windows&architecture=x64&image_type=$Type&vendor=eclipse" |
        Where-Object { $_.binary.installer.link -like '*.msi' } | Select-Object -First 1
    if (-not $asset) { throw "Adoptium has no Windows x64 $Type MSI for Java $lts" }
    Save-Installer -Name $name -Version $asset.version.openjdk_version -Url $asset.binary.installer.link `
        -FileName $asset.binary.installer.name -CleanupPattern "OpenJDK*-${Type}_x64_windows_*.msi" `
        -Sha256 $asset.binary.installer.checksum.ToUpper()
}
function Get-JavaJRE { Get-Temurin jre }
function Get-JavaJDK { Get-Temurin jdk }

function Get-OracleJava8 {
    # Oracle Java 8 JRE from java.com's manual download page, "Windows Offline (64-bit)" link.
    # Oracle publishes it only as an EXE (silent: /s). Free for personal use; business use needs an Oracle license.
    Set-Status 'Oracle Java 8: checking the latest version'
    $page = (Invoke-WebRequest 'https://www.java.com/en/download/manual.jsp' -UseBasicParsing).Content
    $v = [regex]::Match($page, 'Version (\d+) Update (\d+)')
    if (-not $v.Success) { throw 'No Java version found on java.com' }
    $ver = "$($v.Groups[1].Value)u$($v.Groups[2].Value)"          # e.g. 8u513
    $url = [regex]::Match($page, 'href="(https://javadl\.oracle\.com/webapps/download/AutoDL\?BundleId=[^"]+)"[^>]*>\s*Windows Offline \(64-bit\)').Groups[1].Value
    if (-not $url) { throw 'No "Windows Offline (64-bit)" link found on java.com' }
    Save-Installer -Name 'OracleJava8' -Version $ver -Url $url -FileName "jre-$ver-windows-x64.exe" `
        -CleanupPattern 'jre-*-windows-x64.exe' -Signer 'Oracle America'
}

function Get-NotepadPP {
    Set-Status 'Notepad++: checking the latest version'
    $rel = Invoke-RestMethod 'https://api.github.com/repos/notepad-plus-plus/notepad-plus-plus/releases/latest' -UserAgent 'SimplePatchingTool/1.0'
    $asset = $rel.assets | Where-Object name -match '^npp\.[\d\.]+\.Installer\.x64\.msi$' | Select-Object -First 1
    if (-not $asset) { throw "Notepad++ release $($rel.tag_name) has no x64 MSI" }
    $ver = $rel.tag_name.TrimStart('v')
    $sha = if ($asset.digest -match '^sha256:([0-9a-f]{64})$') { $Matches[1].ToUpper() }
    Save-Installer -Name 'NotepadPP' -Version $ver -Url $asset.browser_download_url -FileName $asset.name `
        -CleanupPattern 'npp.*.Installer.x64.msi' -Sha256 $sha -Signer 'Notepad++'
}

function Get-AcroReader {
    # Adobe's enterprise feed gives the current version. The 64-bit Reader is published as an
    # EXE that wraps the MSI and patch (silent: /sAll /rs /msi EULA_ACCEPT=YES).
    Set-Status 'Acrobat Reader: checking the latest version'
    $feed = Invoke-RestMethod 'https://rdc.adobe.io/reader/products?lang=mui&site=enterprise&os=Windows%2011&api_key=dc-get-adobereader-cdn'
    $ver = ($feed.products.reader | Where-Object displayName -like '*64bit*' | Select-Object -First 1).version
    if (-not $ver) { throw 'Adobe feed returned no 64-bit Reader version' }
    $id = $ver -replace '\.', ''
    Save-Installer -Name 'AcroReader' -Version $ver `
        -Url "https://ardownload2.adobe.com/pub/adobe/acrobat/win/AcrobatDC/$id/AcroRdrDCx64${id}_MUI.exe" `
        -FileName "AcroRdrDCx64${id}_MUI.exe" -CleanupPattern 'AcroRdrDCx64*_MUI.exe' -Signer 'Adobe'
}

function Get-VMwareTools {
    # packages.vmware.com "latest" folder always holds the current release (silent: /S /v "/qn REBOOT=R").
    Set-Status 'VMware Tools: checking the latest version'
    $base = 'https://packages.vmware.com/tools/releases/latest/windows/x64/'
    $page = (Invoke-WebRequest $base -UseBasicParsing).Content
    $m = [regex]::Match($page, 'href="(VMware-tools-([\d\.]+-\d+)-x64\.exe)"')
    if (-not $m.Success) { throw 'No VMware Tools installer found on packages.vmware.com' }
    Save-Installer -Name 'VMwareTools' -Version $m.Groups[2].Value -Url ($base + $m.Groups[1].Value) `
        -FileName $m.Groups[1].Value -CleanupPattern 'VMware-tools-*-x64.exe' -Signer 'VMware', 'Broadcom'
}

# Install configuration for the downloaded build: the user's XML with
#   - no SourcePath   : setup.exe uses the folder it runs from (the SCCM content / local cache),
#                       never a path from the download PC
#   - Version = build : installs exactly the downloaded build, so setup never looks for another one
#   - AllowCdnFallback=FALSE : if files are missing it fails instead of trying the internet
#   -Silent (used for SCCM): Display Level="None" so setup shows nothing and never waits for a click.
#   Office Click-to-Run setup itself never restarts the computer.
function New-OfficeInstallConfig([string]$Source, [string]$Destination, [string]$Build, [switch]$Silent) {
    [xml]$xml = Get-Content $Source -Raw
    $add = $xml.Configuration.Add
    $add.RemoveAttribute('SourcePath')
    $add.SetAttribute('Version', $Build)
    $add.SetAttribute('AllowCdnFallback', 'FALSE')
    if ($Silent) {
        $display = $xml.Configuration.SelectSingleNode('Display')
        if (-not $display) { $display = $xml.CreateElement('Display'); [void]$xml.Configuration.AppendChild($display) }
        $display.SetAttribute('Level', 'None'); $display.SetAttribute('AcceptEULA', 'TRUE')
    }
    $xml.Save($Destination)
}

# Fails clearly when the Office source files for a build are incomplete.
function Test-OfficeContent([string]$Folder, [string]$Build) {
    $missing = @('setup.exe', "Office\Data\v64_$Build.cab", "Office\Data\$Build") |
        Where-Object { -not (Test-Path (Join-Path $Folder $_)) }
    if ($missing) { throw "Office source files for build $Build are incomplete in $Folder. Missing: $($missing -join ', '). Download Office again." }
}

# Stops Office Deployment Tool processes started from this Office folder (and their child
# processes): a cancelled run otherwise keeps downloading in the background and locks the files.
function Stop-OdtProcesses([string]$Folder, [int]$RootId = 0) {
    $all = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
    $ids = @($all | Where-Object { $_.ExecutablePath -and $_.ExecutablePath -like "$Folder\*" } | ForEach-Object { [int]$_.ProcessId })
    if ($RootId) { $ids += $RootId }
    $queue = [Collections.Generic.Queue[int]]::new(); $ids | ForEach-Object { $queue.Enqueue($_) }
    $seen = @{}
    while ($queue.Count) {
        $id = $queue.Dequeue(); if ($seen[$id]) { continue }; $seen[$id] = $true
        $all | Where-Object { [int]$_.ParentProcessId -eq $id } | ForEach-Object { $queue.Enqueue([int]$_.ProcessId) }
    }
    foreach ($id in $seen.Keys) {
        try { Stop-Process -Id $id -Force -ErrorAction Stop; Write-Log "Office: stopped a leftover Office Deployment Tool process (id $id)" 'WARN' } catch { }
    }
}

function Get-Office {
    $source = $script:OfficeConfig
    if (-not (Test-Path $source)) { throw "Office configuration file not found: $source" }
    if ($script:CheckOnly) {
        Set-Status 'Office: checking the latest build'
        $channel = ([xml](Get-Content $source -Raw)).Configuration.Add.Channel
        $latest = Get-OfficeLatestBuild $channel
        if (-not $latest) { throw "Office release feed has no channel $channel" }
        $have = Get-ChildItem (Join-Path $script:TargetFolder 'Office\Office\Data') -Directory -ErrorAction SilentlyContinue |
            Where-Object Name -match '^\d+\.\d+\.\d+\.\d+$' | Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
        if ($have -and (Get-CurrentVersion 'Office') -ne $have.Name) { Set-CurrentVersion 'Office' $have.Name }
        return New-CheckResult 'Office' $(if ($have) { $have.Name }) $latest
    }
    $folder = Get-ProductFolder 'Office'

    # Skip the whole Office download when the latest build is already complete in the folder
    # (even if versions.json is missing, for example after moving folders).
    if (-not $script:Force) {
        Set-Status 'Office: checking the latest build'
        $latest = $null
        try { $latest = Get-OfficeLatestBuild ([xml](Get-Content $source -Raw)).Configuration.Add.Channel } catch { }
        $haveOk = $false
        if ($latest) { try { Test-OfficeContent $folder $latest; $haveOk = $true } catch { } }
        if ($haveOk) {
            if (-not (Test-Path (Join-Path $folder 'Configuration.xml'))) { New-OfficeInstallConfig $source (Join-Path $folder 'Configuration.xml') $latest }
            Set-CurrentVersion 'Office' $latest
            Write-Log "Office build $latest is already downloaded ($folder)" 'SKIP'
            return [pscustomobject]@{ Product = 'Office'; Current = $latest; Version = $latest; Result = 'Up to date'; File = $folder }
        }
    }

    # Office Deployment Tool, always the current build from Microsoft's CDN.
    Set-Status 'Office: downloading the Office Deployment Tool'
    $odt = Join-Path $folder 'setup.exe'
    Stop-OdtProcesses $folder
    Write-Log 'Office: downloading the Office Deployment Tool'
    Invoke-Download 'https://officecdn.microsoft.com/pr/wsus/setup.exe' "$odt.part"
    Test-Signature "$odt.part" 'Microsoft Corporation' | Out-Null
    Move-Item "$odt.part" $odt -Force

    # Download configuration: a copy of the original (never changed) with SourcePath pointing at
    # the Office folder and no Version, so ODT downloads the latest build of the channel.
    [xml]$xml = Get-Content $source -Raw
    $xml.Configuration.Add.SetAttribute('SourcePath', $folder)
    $xml.Configuration.Add.RemoveAttribute('Version')
    # Everything else is exactly your XML (no extra Logging element: ODT writes its log to %TEMP%
    # as usual, and the tool reads it from there if the download fails).
    $startTime = Get-Date
    $runConfig = Join-Path $folder 'Configuration-Download.xml'
    $xml.Save($runConfig)

    # An Office Deployment Tool still running from an earlier (cancelled) run locks the files and
    # makes the new download fail, so stop it first.
    Stop-OdtProcesses $folder

    $dataDir = Join-Path $folder 'Office\Data'
    $before = Get-ChildItem $dataDir -Directory -ErrorAction SilentlyContinue | Select-Object -Expand Name
    $products = ($xml.Configuration.Add.Product | ForEach-Object { $_.ID }) -join ', '
    Write-Log "Office: running setup.exe /download, channel $($xml.Configuration.Add.Channel), products $products. This can take a long time."
    Set-Status 'Office: downloading source files (setup.exe /download)'

    # ODT reports no progress, so the size of the Office folder is shown instead.
    $script:Sync.Total = 0
    $p = Start-Process -FilePath $odt -ArgumentList "/download `"$runConfig`"" -WorkingDirectory $folder -PassThru -WindowStyle Hidden
    while (-not $p.HasExited) {
        if ($script:Sync.Cancel) { Stop-OdtProcesses $folder $p.Id; throw 'Cancelled by user' }
        $script:Sync.Bytes = (Get-ChildItem (Join-Path $folder 'Office') -Recurse -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
        Start-Sleep -Seconds 2
    }
    if ($p.ExitCode -ne 0) {
        # Pull the error lines out of ODT's own log so the reason is visible without opening it.
        $odtLog = Get-ChildItem @($env:TEMP, (Join-Path $env:windir 'Temp')) -Filter "$env:COMPUTERNAME-*.log" -ErrorAction SilentlyContinue |
            Where-Object LastWriteTime -ge $startTime | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        $why = ''
        if ($odtLog) {
            $lines = Select-String -Path $odtLog.FullName -Pattern 'error|fail|0-\d{4}|\d{4,5}-\d{4}' | Select-Object -Last 4 |
                ForEach-Object { ($_.Line -split "`t" | Where-Object { $_ } | Select-Object -Last 1).Trim() }
            $codes = Select-String -Path $odtLog.FullName -Pattern '\b(\d{1,5}-\d{4})\b' -AllMatches |
                ForEach-Object { $_.Matches.Value } | Select-Object -Unique -Last 3
            if ($codes) { $why += " ODT error code(s): $($codes -join ', ')." }
            if ($lines) { $why += " ODT log: $($lines -join ' / ')" }
            $why += " Full ODT log: $($odtLog.FullName)"
        }
        throw "setup.exe /download exited with code $($p.ExitCode).$why"
    }

    $builds = Get-ChildItem $dataDir -Directory | Where-Object Name -match '^\d+\.\d+\.\d+\.\d+$' |
        Sort-Object { [version]$_.Name } -Descending
    $ver = $builds[0].Name
    $result = if ($before -contains $ver) { 'Up to date' } else { 'Downloaded' }
    # Keep only the newest build so the folder does not grow every month.
    $builds | Select-Object -Skip 1 | ForEach-Object {
        Write-Log "Office: removing older build $($_.Name)"
        Remove-Item $_.FullName -Recurse -Force
        Remove-Item (Join-Path $dataDir "v64_$($_.Name).cab") -Force -ErrorAction SilentlyContinue
    }
    Test-OfficeContent $folder $ver
    New-OfficeInstallConfig $source (Join-Path $folder 'Configuration.xml') $ver
    Write-Log "Office: install configuration written (Configuration.xml: no SourcePath, Version $ver, no internet fallback). Install with: setup.exe /configure Configuration.xml"
    Set-CurrentVersion 'Office' $ver
    Write-Log "Office build $ver is in $folder" $(if ($result -eq 'Downloaded') { 'OK' } else { 'SKIP' })
    [pscustomobject]@{ Product = 'Office'; Current = $ver; Version = $ver; Result = $result; File = $folder }
}

# ---------------------------------------------------------------- run

function Start-PatchRun {
    param(
        [Parameter(Mandatory)] [hashtable]$Sync,
        [Parameter(Mandatory)] [string]$TargetFolder,
        [string[]]$Products = $script:AllProducts,
        [string]$OfficeConfig,
        [switch]$Force,
        [switch]$CheckOnly,    # only look up the latest versions, download nothing
        [string]$LogFolder,    # empty = <TargetFolder>\Logs
        [switch]$KeepPrevious, # keep the previous installer of each product (rollback)
        [switch]$NoReport      # no HTML/CSV report (the scheduled run writes one combined report)
    )
    $TargetFolder = ConvertTo-PlainPath $TargetFolder
    $OfficeConfig = ConvertTo-PlainPath $OfficeConfig
    $LogFolder = ConvertTo-PlainPath $LogFolder
    $script:CheckOnly = [bool]$CheckOnly
    $unknown = $Products | Where-Object { $script:AllProducts -notcontains $_ -and $_ -notlike 'cat:*' }
    if ($unknown) { throw "Unknown product(s): $($unknown -join ', '). Valid: $($script:AllProducts -join ', ')" }
    $script:Sync = $Sync
    $script:Force = [bool]$Force
    $script:KeepPrevious = [bool]$KeepPrevious
    $script:OfficeConfig = $OfficeConfig
    New-Item -ItemType Directory -Force -Path $TargetFolder | Out-Null
    $script:TargetFolder = ConvertTo-PlainPath (Resolve-Path -LiteralPath $TargetFolder).ProviderPath
    $logDir = if ($LogFolder) { $LogFolder } else { Join-Path $script:TargetFolder 'Logs' }
    New-Item -ItemType Directory -Force -Path $logDir | Out-Null
    $script:LogFile = Join-Path $logDir ("PatchLog_{0:yyyy-MM-dd_HHmmss}.log" -f (Get-Date))
    $Sync.LogFile = $script:LogFile
    $Sync.Steps = $Products.Count
    $Sync.Step = 0

    Write-Log "Target folder: $($script:TargetFolder)"
    Write-Log "Products: $($Products -join ', ')"
    if ($CheckOnly) { Write-Log 'Checking for updates only, nothing will be downloaded' }
    $summary = @()
    foreach ($name in $Products) {
        $Sync.Product = $name; $Sync.Bytes = 0; $Sync.Total = 0
        try {
            Assert-NotCancelled
            $prev = Get-CurrentVersion $name
            $res = $(if ($name -like 'cat:*') { Get-CatalogApp $name } else { & "Get-$name" })
            foreach ($x in @($res)) { if ($x) { $x | Add-Member -NotePropertyName Previous -NotePropertyValue ([string]$prev) -Force } }
            $summary += $res
        } catch {
            $summary += New-FailResult $name $_
        }
        $Sync.Step++
    }
    Write-Log '---- Summary ----'
    $summary | ForEach-Object { Write-Log ('{0,-12} have {1,-18} latest {2,-18} {3,-16} {4}' -f $_.Product, $_.Current, $_.Version, $_.Result, $_.File) }
    if ($CheckOnly) {
        $n = @($summary | Where-Object { $_.Result -in 'Update available', 'Not downloaded' }).Count
        Write-Log "$n of $($summary.Count) products have a newer version to download"
    }
    if (-not $CheckOnly -and -not $NoReport) {
        try {
            $Sync.ReportPath = Write-RunReport -Title 'Third-party application downloads' -Rows (ConvertTo-ReportRows 'Download' $summary) -Folder $logDir -Kind 'Download'
            Write-Log "Report: $($Sync.ReportPath)"
        } catch { Write-Log "The run report could not be written: $($_.Exception.Message)" 'WARN' }
    }
    Write-Log "Log file: $($script:LogFile)"
    $Sync.Summary = $summary
    $Sync.Status = if ($summary.Result -contains 'FAILED') { 'Finished with errors' } elseif ($Sync.Cancel) { 'Cancelled' } else { 'Finished' }
    $Sync.Done = $true
    $summary
}

# More applications from your list (AppCatalog.csv): see CatalogCore.ps1.
. (Join-Path $PSScriptRoot 'CatalogCore.ps1')

# Windows security updates page: see WindowsUpdatesCore.ps1.
. (Join-Path $PSScriptRoot 'WindowsUpdatesCore.ps1')

# Run reports (HTML/CSV) and alerts (email, Teams): see NotifyCore.ps1.
. (Join-Path $PSScriptRoot 'NotifyCore.ps1')
