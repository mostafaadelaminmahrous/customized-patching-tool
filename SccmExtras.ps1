# SccmExtras.ps1 - more SCCM work for the Customized Patching Tool. Dot-sourced by SccmCore.ps1.
#
#   Collection members : add or remove devices (a pasted list of server names) to or from a device collection
#   Windows updates    : software update group + deployment package (content from this tool's downloads) + deployment
#   Pilot rollouts     : deploy to a pilot collection first, then to the target collection after N days if the pilot is healthy
#   Deployment status  : success / in progress / error counts per deployment (compliance), and the failed devices
#   Clean-up           : retire older versions of an application in SCCM (keep the newest N)
#   Version scan       : which devices have an application, which version they run, and which are older than the
#                        downloaded version; then a collection of those devices (and a deployment to it)
#   Vulnerabilities    : Tenable report -> fix per vulnerability -> collections of the affected servers (TenableCore.ps1)
#
# Every block that talks to SCCM runs through Invoke-Sccm, so it works with the SCCM console on this PC
# or with PowerShell remoting to the server, exactly like publishing.

$script:SccmExtraActions = @('Members', 'WinUpd', 'Status', 'FailedDevices', 'Rollouts', 'VerScan', 'VerCollection', 'VulnMatch', 'VulnDeploy', 'VulnStatus', 'VulnPromote', 'VulnRollback', 'VulnMwCheck', 'RunScript', 'RunScriptStatus', 'SwUpdCheck', 'SwUpdSetup', 'DetectRead', 'DetectFix')
# Saved files (settings, sign-ins, branding, libraries) live in %ProgramData%\CustomizedPatchingTool (ToolHost.ps1),
# so the tool's own folder can be Program Files. A copy without ToolHost.ps1 keeps them next to its scripts.
if (-not (Get-Command Get-CptDataFolder -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'ToolHost.ps1'))) { . (Join-Path $PSScriptRoot 'ToolHost.ps1') }
$script:CptData = if (Get-Command Get-CptDataFolder -ErrorAction SilentlyContinue) { Get-CptDataFolder } else { $PSScriptRoot }
$script:RolloutsPath = Join-Path $script:CptData 'rollouts.json'

# ---------------------------------------------------------------- device names
# Turns pasted text into a clean list of device names: one per line or separated by commas, semicolons,
# tabs or spaces. "DOMAIN\srv01", "srv01.contoso.com" and "SRV01$" all become SRV01. Duplicates are dropped.
# Lines starting with # are comments.
function ConvertTo-DeviceNameList([string]$Text) {
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($line in ($Text -split "`r?`n")) {
        $l = $line.Trim()
        if (-not $l -or $l.StartsWith('#')) { continue }
        foreach ($tok in ($l -split '[,;\s]+')) {
            $t = $tok.Trim().Trim('"', "'").TrimStart('\').TrimEnd('$')
            if (-not $t) { continue }
            if ($t -match '\\') { $t = ($t -split '\\')[-1] }
            $n = if ($t -match '^\d{1,3}(\.\d{1,3}){3}$') { $t } else { ($t -split '\.')[0] }
            if (-not $n -or -not $seen.Add($n)) { continue }
            $out.Add([pscustomobject]@{ Input = $t; Name = $n.ToUpperInvariant(); Valid = ($n -match '^[A-Za-z0-9][A-Za-z0-9\-_]{0,62}$') })
        }
    }
    , $out.ToArray()
}

# ---------------------------------------------------------------- collection members (runs in SCCM)
$script:SccmMembersRemote = {
    param($S)   # Collection, Names, Action (Add/Remove), DryRun, Refresh
    $ErrorActionPreference = 'Stop'
    $col = @(Get-CMDeviceCollection -Name $S.Collection)[0]
    if (-not $col) { throw "Device collection '$($S.Collection)' does not exist in SCCM" }
    if ($col.CollectionID -like 'SMS*') { throw "'$($S.Collection)' is a built-in SCCM collection; its members cannot be changed. Pick one of your own collections." }
    $cid = $col.CollectionID
    $quote = { param($list) ($list | ForEach-Object { "'" + ([string]$_ -replace "'", "''") + "'" }) -join ',' }
    $names = @($S.Names)
    $devices = @{}; $members = @{}
    # Look the names up in batches (one query per 200 names instead of one per device).
    for ($i = 0; $i -lt $names.Count; $i += 200) {
        $chunk = @($names[$i..([Math]::Min($i + 199, $names.Count - 1))])
        $in = & $quote $chunk
        foreach ($d in @(Invoke-CMWmiQuery -Query "SELECT ResourceId, Name, Client, Obsolete FROM SMS_R_System WHERE Name IN ($in)" -Option Fast)) {
            $k = ([string]$d.Name).ToUpperInvariant()
            if (-not $devices.ContainsKey($k)) { $devices[$k] = New-Object System.Collections.Generic.List[object] }
            $devices[$k].Add($d)
        }
        foreach ($m in @(Invoke-CMWmiQuery -Query "SELECT ResourceID, Name, IsDirect FROM SMS_FullCollectionMembership WHERE CollectionID = '$cid' AND Name IN ($in)" -Option Fast)) {
            $k = ([string]$m.Name).ToUpperInvariant()
            if (-not $members.ContainsKey($k) -or [bool]$m.IsDirect) { $members[$k] = $m }
        }
    }
    $res = New-Object System.Collections.Generic.List[object]
    $row = { param($n, $st, $id, $det) $res.Add([pscustomobject]@{ Name = $n; Status = $st; ResourceId = [string]$id; Detail = $det }) }
    $toAdd = New-Object System.Collections.Generic.List[object]
    $changed = 0
    foreach ($n in $names) {
        $recs = $devices[$n]
        if (-not $recs) { & $row $n 'Not found in SCCM' '' 'No device with this name in SCCM. Check the spelling, or the device was never discovered.'; continue }
        $live = @($recs | Where-Object { -not [int]$_.Obsolete }); if (-not $live) { $live = @($recs) }
        $ids = @($live | ForEach-Object { [int]$_.ResourceId })
        $note = if ($ids.Count -gt 1) { "$($ids.Count) SCCM records with this name (all used)" } elseif (-not [int]@($live)[0].Client) { 'No SCCM client on this device' } else { '' }
        $m = $members[$n]
        if ($S.Action -eq 'Add') {
            if ($m) { & $row $n 'Already a member' ($ids -join ', ') $note }
            elseif ($S.DryRun) { & $row $n 'Will be added' ($ids -join ', ') $note }
            else { $toAdd.Add([pscustomobject]@{ Name = $n; Ids = $ids; Note = $note }) }
        } else {
            if (-not $m) { & $row $n 'Not a member' ($ids -join ', ') $note }
            elseif (-not [bool]$m.IsDirect) { & $row $n 'Member by query rule (not removed)' ($ids -join ', ') 'Only direct members can be removed. It is in the collection through a query, include or limiting rule.' }
            elseif ($S.DryRun) { & $row $n 'Will be removed' ($ids -join ', ') $note }
            else {
                try {
                    foreach ($id in $ids) { Remove-CMDeviceCollectionDirectMembershipRule -CollectionId $cid -ResourceId $id -Force -ErrorAction Stop }
                    & $row $n 'Removed' ($ids -join ', ') $note; $changed++
                } catch { & $row $n 'FAILED' ($ids -join ', ') $_.Exception.Message }
            }
        }
    }
    # Add in batches of 100 (one SCCM call each); if a batch fails, add its devices one by one.
    $arr = $toAdd.ToArray()
    for ($i = 0; $i -lt $arr.Count; $i += 100) {
        $chunk = @($arr[$i..([Math]::Min($i + 99, $arr.Count - 1))])
        try {
            Add-CMDeviceCollectionDirectMembershipRule -CollectionId $cid -ResourceId ([int[]]@($chunk | ForEach-Object { $_.Ids })) -ErrorAction Stop | Out-Null
            foreach ($c in $chunk) { & $row $c.Name 'Added' ($c.Ids -join ', ') $c.Note; $changed++ }
        } catch {
            foreach ($c in $chunk) {
                try { foreach ($id in $c.Ids) { Add-CMDeviceCollectionDirectMembershipRule -CollectionId $cid -ResourceId $id -ErrorAction Stop | Out-Null }; & $row $c.Name 'Added' ($c.Ids -join ', ') $c.Note; $changed++ }
                catch { & $row $c.Name 'FAILED' ($c.Ids -join ', ') $_.Exception.Message }
            }
        }
    }
    $refreshed = $false
    if ($S.Refresh -and $changed -gt 0) { try { Invoke-CMCollectionUpdate -CollectionId $cid -ErrorAction Stop; $refreshed = $true } catch { } }
    [pscustomobject]@{ Collection = $col.Name; CollectionId = $cid; MemberCount = [int]$col.MemberCount; Changed = $changed; Refreshed = $refreshed; Results = $res.ToArray() }
}

# ---------------------------------------------------------------- Windows updates to SCCM (runs in SCCM)
$script:SccmWinUpdRemote = {
    param($S)   # Items (KB, Title, Name, UpdateId, Published), SugName, PackageName, PackagePath, Location, FromInternet, DPGroup, Collection, Purpose, Available, Deadline, SuppressRestart, UserNotification
    $ErrorActionPreference = 'Stop'
    $out = New-Object System.Collections.Generic.List[object]
    $note = { param($item, $st, $det) $out.Add([pscustomobject]@{ Item = $item; Status = $st; Detail = $det }) }
    $ids = New-Object System.Collections.Generic.List[int]
    $thirdParty = New-Object System.Collections.Generic.List[int]   # their files come from WSUS, not from the share
    foreach ($i in @($S.Items)) {
        # The exact update, by the ID it has in the Microsoft Update Catalog and in WSUS.
        if ($i.UpdateId) {
            $u = @(Invoke-CMWmiQuery -Query "SELECT CI_ID, LocalizedDisplayName, IsExpired FROM SMS_SoftwareUpdate WHERE CI_UniqueID = '$(([guid]$i.UpdateId).ToString())'" -Option Fast | Where-Object { -not $_.IsExpired })[0]
            if ($u) {
                if (-not $ids.Contains([int]$u.CI_ID)) { $ids.Add([int]$u.CI_ID); if ($i.Published) { $thirdParty.Add([int]$u.CI_ID) } }
                & $note "$($i.Name) $($i.KB)".Trim() 'Found' $u.LocalizedDisplayName; continue
            }
        }
        $num = ([string]$i.KB) -replace '[^\d]', ''
        if (-not $num) { & $note $i.Name 'Skipped' 'No KB number: this is not a Windows Update item. Publish it as an application instead.'; continue }
        $cands = @(Get-CMSoftwareUpdate -ArticleId $num -Fast | Where-Object { -not $_.IsExpired })
        $pick = @($cands | Where-Object { $_.LocalizedDisplayName -eq $i.Title })
        if (-not $pick -and $cands.Count -eq 1) { $pick = $cands }
        if (-not $pick -and $i.All) { $pick = @($cands | Where-Object { -not $_.IsSuperseded }); if (-not $pick) { $pick = $cands } }   # every OS version of this KB
        if (-not $pick -and $i.Match) { $pick = @($cands | Where-Object { $_.LocalizedDisplayName -like "*$($i.Match)*" }) }
        if (-not $pick) {
            $why = if ($cands) { "$($cands.Count) updates have KB$num, none named '$($i.Title)'" } else { "KB$num is not in SCCM's software update catalog. Synchronize the software update point and make sure this product and classification are selected in its settings." }
            & $note "$($i.Name) KB$num" 'FAILED' $why; continue
        }
        foreach ($u in $pick) { if (-not $ids.Contains([int]$u.CI_ID)) { $ids.Add([int]$u.CI_ID) } }
        & $note "$($i.Name) KB$num" 'Found' (@($pick | ForEach-Object { $_.LocalizedDisplayName }) -join ' | ')
    }
    if (-not $ids.Count) { & $note $S.SugName 'FAILED' 'None of the updates were found in SCCM, so no update group was made.'; return $out }

    # Software update group: created, or the new updates are added to it.
    $sug = Get-CMSoftwareUpdateGroup -Name $S.SugName
    if (-not $sug) {
        New-CMSoftwareUpdateGroup -Name $S.SugName -SoftwareUpdateId $ids.ToArray() -Description "Created by Customized Patching Tool on $(Get-Date -Format 'yyyy-MM-dd')" | Out-Null
        & $note $S.SugName 'Update group created' "$($ids.Count) update(s)"
    } else {
        $have = @($sug.Updates)
        $new = @($ids | Where-Object { $have -notcontains $_ })
        foreach ($id in $new) { Add-CMSoftwareUpdateToGroup -SoftwareUpdateGroupName $S.SugName -SoftwareUpdateId $id | Out-Null }
        & $note $S.SugName 'Update group updated' "$($new.Count) update(s) added, $($ids.Count - $new.Count) already in it"
    }

    # Deployment package (content) and download of the update files into it.
    if (-not (Get-CMSoftwareUpdateDeploymentPackage -Name $S.PackageName)) {
        New-CMSoftwareUpdateDeploymentPackage -Name $S.PackageName -Path $S.PackagePath -Description 'Customized Patching Tool' | Out-Null
        & $note $S.PackageName 'Package created' $S.PackagePath
    }
    # Without -Location, Save-CMSoftwareUpdate downloads from the source of each update: Microsoft Update, or WSUS for third-party updates.
    $msIds = @($ids | Where-Object { -not $thirdParty.Contains($_) })
    foreach ($part in @(@{ Ids = $msIds; Local = -not $S.FromInternet; Text = $(if ($S.FromInternet) { 'SCCM downloaded the files from Microsoft Update' } else { "from the files this tool downloaded ($($S.Location))" }) },
                        @{ Ids = $thirdParty.ToArray(); Local = $false; Text = 'the application installers, from WSUS' })) {
        if (-not @($part.Ids).Count) { continue }
        $save = @{ SoftwareUpdateId = [string[]]@($part.Ids); DeploymentPackageName = $S.PackageName; SoftwareUpdateLanguage = @('English') }
        if ($part.Local) { $save.Location = $S.Location }
        try { Save-CMSoftwareUpdate @save }
        catch {
            $m = $_.Exception.Message
            if (-not $part.Local -and $thirdParty.Count -and $m -match 'signature|certificate|trust|0x800b') { $m += " $env:COMPUTERNAME must trust the WSUS signing certificate: import it (Local Computer) into Trusted Root and Trusted Publishers." }
            throw "Downloading the files into '$($S.PackageName)' failed: $m"
        }
        & $note $S.PackageName 'Content added' "$(@($part.Ids).Count) update(s): $($part.Text)"
    }
    try { Start-CMContentDistribution -DeploymentPackageName $S.PackageName -DistributionPointGroupName $S.DPGroup -ErrorAction Stop | Out-Null; & $note $S.PackageName 'Distributed' "to distribution point group $($S.DPGroup)" }
    catch { if ($_.Exception.Message -match 'already|exist') { & $note $S.PackageName 'Distributed' 'already on the distribution points; SCCM updates them with the new files' } else { throw } }

    if ($S.Collection) {
        if (-not (Get-CMDeviceCollection -Name $S.Collection)) { throw "Collection '$($S.Collection)' does not exist in SCCM" }
        if (Get-CMDeployment -SoftwareName $S.SugName -CollectionName $S.Collection) { & $note $S.SugName 'Already deployed' "to '$($S.Collection)'"; return $out }
        $un = if ($S.UserNotification) { $S.UserNotification } else { 'DisplayAll' }
        if ($un -eq 'HideAll' -and $S.Purpose -ne 'Required') { $un = 'DisplayAll' }
        $d = @{ SoftwareUpdateGroupName = $S.SugName; CollectionName = $S.Collection; DeploymentName = "$($S.SugName) - $($S.Collection)"
                DeploymentType = $S.Purpose; AvailableDateTime = $S.Available; TimeBasedOn = 'LocalTime'; UserNotification = $un
                VerbosityLevel = 'AllMessages'; ProtectedType = 'RemoteDistributionPoint'; UnprotectedType = 'UnprotectedDistributionPoint'
                DownloadFromMicrosoftUpdate = $false; AcceptEula = $true; SoftwareInstallation = $false; AllowRestart = $false }
        if ($S.Purpose -eq 'Required') { $d.DeadlineDateTime = $S.Deadline }
        # Suppress restarts = updates install, the restart waits for the maintenance window / the admin.
        if ($S.SuppressRestart) { $d.RestartServer = $true; $d.RestartWorkstation = $true }
        New-CMSoftwareUpdateDeployment @d | Out-Null
        # Read the deployment back: whatever the cmdlet made of the two restart switches, SCCM must hold what was asked for
        # (SuppressReboot: 0 = restarts allowed, 1 = suppressed on workstations, 2 = on servers, 3 = on both).
        $wantReboot = if ($S.SuppressRestart) { 3 } else { 0 }
        $made = @(Get-CMSoftwareUpdateDeployment -Name $d.DeploymentName)[0]
        if ($made -and [int]$made.SuppressReboot -ne $wantReboot) { $made.SuppressReboot = $wantReboot; $made.Put() }
        elseif (-not $made) { & $note $d.DeploymentName 'Check' 'The restart setting could not be read back. Look at the deployment''s User Experience tab in SCCM.' }
        $when = "available $($S.Available.ToString('yyyy-MM-dd HH:mm'))$(if ($S.Purpose -eq 'Required') { ", deadline $($S.Deadline.ToString('yyyy-MM-dd HH:mm'))" })"
        & $note $S.SugName 'Deployed' "to '$($S.Collection)' as $($S.Purpose), $when$(if ($S.SuppressRestart) { ', restarts suppressed' })"
    }
    $out
}

# ---------------------------------------------------------------- deployment status (runs in SCCM)
$script:SccmStatusRemote = {
    param($S)   # Filter, Kind (All / Apps / Updates)
    $ErrorActionPreference = 'Stop'
    $types = switch ($S.Kind) { 'Apps' { @(1) } 'Updates' { @(5) } default { @(1, 5) } }
    $deps = @(Get-CMDeployment | Where-Object { $types -contains [int]$_.FeatureType })
    if ($S.Filter) { $f = "*$($S.Filter)*"; $deps = @($deps | Where-Object { $_.SoftwareName -like $f -or $_.CollectionName -like $f }) }
    $deps | Sort-Object DeploymentTime -Descending | Select-Object -First 1000 | ForEach-Object {
        $t = [int]$_.NumberTargeted
        [pscustomobject]@{
            Software = [string]$_.SoftwareName; Collection = [string]$_.CollectionName
            Type = $(if ([int]$_.FeatureType -eq 5) { 'Updates' } else { 'Application' }); Purpose = $(if ([int]$_.DeploymentIntent -eq 1) { 'Required' } else { 'Available' })
            Targeted = $t; Success = [int]$_.NumberSuccess; InProgress = [int]$_.NumberInProgress; Errors = [int]$_.NumberErrors
            Unknown = [int]$_.NumberUnknown; Other = [int]$_.NumberOther
            Compliance = $(if ($t) { [Math]::Round(100 * [int]$_.NumberSuccess / $t, 1) } else { 0 })
            Deployed = $_.DeploymentTime; Deadline = $_.EnforcementDeadline; Summarized = $_.SummarizationTime
            AssignmentId = [string]$_.AssignmentID; FeatureType = [int]$_.FeatureType
        }
    }
}
$script:SccmFailedDevicesRemote = {
    param($S)   # AssignmentId, FeatureType
    $ErrorActionPreference = 'Stop'
    $id = [int]$S.AssignmentId
    $rows = if ([int]$S.FeatureType -eq 5) {
        @(Invoke-CMWmiQuery -Query "SELECT * FROM SMS_SUMDeploymentAssetDetails WHERE AssignmentID = $id AND StatusType = 5" -Option Fast)
    } else {
        @(Invoke-CMWmiQuery -Query "SELECT * FROM SMS_AppDeploymentAssetDetails WHERE AssignmentID = $id AND AppStatusType = 5" -Option Fast)
    }
    foreach ($r in $rows) {
        $name = ''; $err = ''
        foreach ($p in 'MachineName', 'DeviceName', 'ResourceName') { try { if ($r.$p) { $name = [string]$r.$p; break } } catch { } }
        foreach ($p in 'ErrorCode', 'StatusErrorCode', 'LastEnforcementErrorCode') { try { if ($r.$p) { $err = '0x{0:X8}' -f ([int64]$r.$p -band 0xFFFFFFFF); break } } catch { } }
        [pscustomobject]@{ Name = $name; Error = $err }
    }
}

# ---------------------------------------------------------------- clean-up: retire older versions (runs in SCCM)
$script:SccmRetireRemote = {
    param($S)   # BaseName, Keep
    $ErrorActionPreference = 'Stop'
    $len = $S.BaseName.Length + 1
    # Only "<App name> <version>" (the tool's naming); "Microsoft Edge WebView2 1.0" never matches "Microsoft Edge".
    $apps = @(Get-CMApplication -Name "$($S.BaseName) *" -Fast | Where-Object { $_.LocalizedDisplayName.Length -gt $len -and $_.LocalizedDisplayName.Substring($len) -match '^\d[\w\.\-]*$' -and -not $_.IsExpired } |
        Sort-Object DateCreated -Descending)
    foreach ($a in @($apps | Select-Object -Skip ([int]$S.Keep))) {
        $n = $a.LocalizedDisplayName
        try {
            $deps = @(Get-CMApplicationDeployment -Name $n)
            foreach ($d in $deps) { Remove-CMApplicationDeployment -Name $n -CollectionName $d.CollectionName -Force -ErrorAction Stop }
            Suspend-CMApplication -Name $n -ErrorAction Stop
            [pscustomobject]@{ App = $n; Status = 'Retired'; Detail = "$($deps.Count) deployment(s) removed first" }
        } catch { [pscustomobject]@{ App = $n; Status = 'FAILED'; Detail = $_.Exception.Message } }
    }
}

# ---------------------------------------------------------------- pilot rollouts
# rollouts.json in the tool folder: one entry per app that went to the pilot collection first.
function Read-Rollouts {
    if (-not (Test-Path -LiteralPath $script:RolloutsPath)) { return @() }
    try { @((Get-Content -LiteralPath $script:RolloutsPath -Raw | ConvertFrom-Json).Rollouts | Where-Object { $_.App }) } catch { @() }
}
function Write-Rollouts($List) {
    [pscustomobject]@{ Rollouts = @($List) } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $script:RolloutsPath -Encoding UTF8
}
function Add-Rollout($Cfg, [string]$App, [string]$BaseName, [string]$Target, [string]$Purpose) {
    $days = if ($Cfg.PilotDays -ne $null -and "$($Cfg.PilotDays)" -ne '') { [double]$Cfg.PilotDays } else { 3 }
    $r = [pscustomobject]@{
        Id = [guid]::NewGuid().ToString('N').Substring(0, 8); Profile = [string]$Cfg.ProfileName; App = $App; BaseName = $BaseName
        Pilot = [string]$Cfg.PilotCollection; Target = $Target; Purpose = $(if ($Purpose) { $Purpose } else { 'Available' })
        UserNotification = [string]$Cfg.UserNotification; SuppressRestart = [bool]$Cfg.SuppressRestart
        DeadlineHours = $(if ($Cfg.DeadlineHours) { [double]$Cfg.DeadlineHours } else { 168 })
        MaxFailPercent = $(if ($Cfg.PilotMaxFailPercent -ne $null -and "$($Cfg.PilotMaxFailPercent)" -ne '') { [double]$Cfg.PilotMaxFailPercent } else { 5 })
        Created = (Get-Date).ToString('s'); PromoteAfter = (Get-Date).AddDays($days).ToString('s')
        Status = 'Waiting'; Note = "Pilot '$($Cfg.PilotCollection)' first; '$Target' after $days day(s) if healthy"
    }
    Write-Rollouts (@(Read-Rollouts) + $r)
    $r
}
$script:SccmPilotStatusRemote = {
    param($S)   # App, Pilot
    $d = @(Get-CMDeployment -SoftwareName $S.App -CollectionName $S.Pilot)[0]
    if (-not $d) { return $null }
    [pscustomobject]@{ Targeted = [int]$d.NumberTargeted; Success = [int]$d.NumberSuccess; Errors = [int]$d.NumberErrors; InProgress = [int]$d.NumberInProgress; Summarized = $d.SummarizationTime }
}
# "(same as existing app)": the collections the previous version is deployed to (without the pilot).
$script:SccmPreviousCollectionsRemote = {
    param($S)   # App, BaseName, Pilot
    $prev = Get-CMApplication -Name "$($S.BaseName) *" -Fast | Where-Object { $_.LocalizedDisplayName -ne $S.App } | Sort-Object DateCreated -Descending | Select-Object -First 1
    if ($prev) { @(Get-CMApplicationDeployment -Name $prev.LocalizedDisplayName | ForEach-Object CollectionName | Where-Object { $_ -ne $S.Pilot } | Select-Object -Unique) }
}

# Checks waiting rollouts of this server profile and promotes the healthy ones.
#   -Ids  : only these rollouts.   -Force : promote now (skip the waiting time and the pilot checks).
#   -Cancel : mark these rollouts as cancelled (nothing changes in SCCM).
function Invoke-RolloutCheck($Session, $Cfg, [string[]]$Ids = @(), [switch]$Force, [switch]$Cancel) {
    $all = @(Read-Rollouts)
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($r in $all) {
        if ($r.Status -ne 'Waiting' -and $r.Status -ne 'Held') { continue }
        if ($Ids -and $Ids -notcontains $r.Id) { continue }
        if (-not $Ids -and $r.Profile -and $Cfg.ProfileName -and $r.Profile -ne $Cfg.ProfileName) { continue }
        if (-not $Ids -and $r.Status -eq 'Held') { continue }   # held ones wait for the admin
        if ($Cancel) { $r.Status = 'Cancelled'; $r.Note = "Cancelled $(Get-Date -Format 'yyyy-MM-dd HH:mm')"; $rows.Add((New-ReportRow 'Pilot rollout' $r.App $r.Pilot $r.Target 'Cancelled' 'Removed from the waiting list (nothing changed in SCCM)')); continue }
        $due = [datetime]$r.PromoteAfter
        try {
            if (-not $Force -and (Get-Date) -lt $due) { $r.Note = "Waiting until $($due.ToString('yyyy-MM-dd HH:mm'))"; $rows.Add((New-ReportRow 'Pilot rollout' $r.App $r.Pilot $r.Target 'Waiting' $r.Note)); continue }
            $st = Invoke-Sccm $Session $script:SccmPilotStatusRemote @(,@{ App = $r.App; Pilot = $r.Pilot })
            $pct = if ($st -and $st.Targeted) { [Math]::Round(100 * $st.Errors / $st.Targeted, 1) } else { 0 }
            $health = if ($st) { "pilot: $($st.Success) of $($st.Targeted) installed, $($st.Errors) failed ($pct%), $($st.InProgress) in progress" } else { 'no deployment to the pilot collection found' }
            if (-not $Force) {
                if (-not $st -or -not $st.Targeted) { $r.Status = 'Held'; $r.Note = "Held: $health"; $rows.Add((New-ReportRow 'Pilot rollout' $r.App $r.Pilot $r.Target 'Held' $r.Note)); continue }
                if ($pct -gt [double]$r.MaxFailPercent) { $r.Status = 'Held'; $r.Note = "Held: $health, more than the $($r.MaxFailPercent)% allowed"; $rows.Add((New-ReportRow 'Pilot rollout' $r.App $r.Pilot $r.Target 'Held' $r.Note)); continue }
                if (-not $st.Success) { $r.Note = "Waiting: $health"; $rows.Add((New-ReportRow 'Pilot rollout' $r.App $r.Pilot $r.Target 'Waiting' $r.Note)); continue }
            }
            $targets = @($r.Target)
            if ($r.Target -eq '(same as existing app)') { $targets = @(Invoke-Sccm $Session $script:SccmPreviousCollectionsRemote @(,@{ App = $r.App; BaseName = $r.BaseName; Pilot = $r.Pilot })) }
            if (-not @($targets | Where-Object { $_ }).Count) { throw 'No target collection to promote to (the previous version has no deployments)' }
            $now = Get-Date
            foreach ($t in @($targets | Where-Object { $_ })) {
                $spec = @{ App = $r.App; Collection = $t; Purpose = $r.Purpose; Available = $now; Deadline = $now.AddHours([double]$r.DeadlineHours); SuppressRestart = [bool]$r.SuppressRestart; UserNotification = $r.UserNotification }
                $res = @(Invoke-Sccm $Session $script:SccmDeployRemote @(,$spec))
                Write-Log "$($r.App) -> ${t}: $($res -join ' ')" 'OK'
            }
            $r.Status = 'Promoted'; $r.Note = "Promoted $(Get-Date -Format 'yyyy-MM-dd HH:mm') to $($targets -join ', ')$(if ($Force) { ' (promoted by the admin)' } else { " ($health)" })"
            $rows.Add((New-ReportRow 'Pilot rollout' $r.App $r.Pilot ($targets -join ', ') 'Promoted' $r.Note))
        } catch {
            $r.Note = "Check failed: $($_.Exception.Message)"
            $rows.Add((New-ReportRow 'Pilot rollout' $r.App $r.Pilot $r.Target 'FAILED' $_.Exception.Message))
        }
    }
    Write-Rollouts $all
    $rows.ToArray()
}

# ---------------------------------------------------------------- Windows updates: copy content, then SCCM
function Publish-SccmWindowsUpdates($Session, $Cfg, $Spec) {
    $script:TargetFolder = $Cfg.DownloadsFolder
    $safe = ($Spec.SugName -replace '[^\w\.\- ]', '_').Trim()
    $root = Join-Path $Cfg.Share 'WindowsUpdates'
    $location = Join-Path (Join-Path $root 'Import') $safe
    $pkgPath = Join-Path (Join-Path $root 'Packages') (($Spec.PackageName -replace '[^\w\.\- ]', '_').Trim())
    if (-not $Spec.FromInternet) {
        # The update files this tool downloaded go to the share, where SCCM reads them (no internet needed on the site server).
        New-Item -ItemType Directory -Force -Path $location | Out-Null
        foreach ($i in @($Spec.Items)) {
            if (-not $i.KB) { continue }
            $folder = Get-WinUpdFolder $i
            $files = @(Get-ChildItem -LiteralPath $folder -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "*$(([string]$i.KB).ToLower())*" -and $_.Extension -ne '.part' })
            if (-not $files) { Write-Log "$($i.Name) $($i.KB): not downloaded yet, SCCM will need it from another source" 'WARN'; continue }
            foreach ($f in $files) {
                if (Test-Path -LiteralPath (Join-Path $location $f.Name)) { continue }
                Set-Status "Copying $($f.Name) to the share"
                Copy-WithProgress $f.FullName $location
            }
        }
        Write-Log "Update files copied to $location" 'OK'
    }
    New-Item -ItemType Directory -Force -Path $pkgPath | Out-Null
    $remote = @{
        Items = @($Spec.Items | ForEach-Object { @{ KB = [string]$_.KB; Title = [string]$_.Title; Name = [string]$_.Name; Match = [string]$_.Match; All = [bool]$_.All; UpdateId = [string]$_.UpdateId; Published = [bool]$_.Published } })
        SugName = $Spec.SugName; PackageName = $Spec.PackageName; PackagePath = $pkgPath; Location = $location; FromInternet = [bool]$Spec.FromInternet
        DPGroup = $Cfg.DPGroup; Collection = $Spec.Collection; Purpose = $(if ($Spec.Purpose) { $Spec.Purpose } else { 'Required' })
        Available = [datetime]$Spec.Available; Deadline = [datetime]$Spec.Deadline; SuppressRestart = [bool]$Spec.SuppressRestart; UserNotification = $Spec.UserNotification
    }
    Set-Status "Creating the software update group '$($Spec.SugName)' in SCCM"
    $script:Sync.Total = 0; $script:Sync.Bytes = 0
    @(Invoke-Sccm $Session $script:SccmWinUpdRemote @(,$remote))
}

# Software updates (Microsoft and third-party) through WSUS.
. (Join-Path $PSScriptRoot 'SoftwareUpdatesCore.ps1')

# ---------------------------------------------------------------- version scan
# Name of each standard product in "Programs and Features" (SCCM hardware inventory). * = any text.
$script:ArpNames = [ordered]@{
    Office = 'Microsoft Office LTSC*'; Edge = 'Microsoft Edge'; Firefox = 'Mozilla Firefox*'; Chrome = 'Google Chrome'
    '7Zip' = '7-Zip*'; WinSCP = 'WinSCP*'; WinRAR = 'WinRAR*'; JavaJRE = 'Eclipse Temurin JRE*'; JavaJDK = 'Eclipse Temurin JDK*'
    OracleJava8 = 'Java 8 Update*'; NotepadPP = 'Notepad++*'; AcroReader = 'Adobe Acrobat*'; VMwareTools = 'VMware Tools'
}
# "12.1.0.20219665" -> [version] 12.1.0.20219665; "25.01" -> 25.1; "v8.8.7 (x64)" -> 8.8.7. $null when there is no number.
function ConvertTo-AppVersion([string]$Text) {
    $m = [regex]::Match([string]$Text, '\d+(\.\d+){0,3}')
    if (-not $m.Success) { return $null }
    $parts = @($m.Value.Split('.') | ForEach-Object { [int64]$_ })
    while ($parts.Count -lt 2) { $parts += 0 }
    try { [version]($parts -join '.') } catch { $null }
}
# -1 = Installed is older, 0 = same, 1 = newer, $null = cannot compare. Compares as many parts as Latest has
# (VMware Tools "12.1.0.20219665" against "13.0.5" compares 12.1.0 with 13.0.5).
function Compare-AppVersion([string]$Installed, [string]$Latest) {
    $a = ConvertTo-AppVersion $Installed; $b = ConvertTo-AppVersion $Latest
    if (-not $a -or -not $b) { return $null }
    $n = [regex]::Match($Latest, '\d+(\.\d+){0,3}').Value.Split('.').Count
    $pa = @($a.Major, $a.Minor, [Math]::Max(0, $a.Build), [Math]::Max(0, $a.Revision))
    $pb = @($b.Major, $b.Minor, [Math]::Max(0, $b.Build), [Math]::Max(0, $b.Revision))
    for ($i = 0; $i -lt [Math]::Max(2, $n); $i++) {
        if ($pa[$i] -lt $pb[$i]) { return -1 }
        if ($pa[$i] -gt $pb[$i]) { return 1 }
    }
    0
}
# Runs in SCCM: every device whose Programs and Features (32 and 64 bit) has a name like Pattern.
$script:SccmVersionScanRemote = {
    param($S)   # Pattern (WQL LIKE: % = any text)
    $ErrorActionPreference = 'Stop'
    $like = ([string]$S.Pattern) -replace "'", "''"
    $inst = @{}
    foreach ($cls in 'SMS_G_System_ADD_REMOVE_PROGRAMS', 'SMS_G_System_ADD_REMOVE_PROGRAMS_64') {
        foreach ($r in @(Invoke-CMWmiQuery -Query "SELECT ResourceID, DisplayName, Version FROM $cls WHERE DisplayName LIKE '$like'" -Option Fast)) {
            $id = [int]$r.ResourceID
            if (-not $inst.ContainsKey($id)) { $inst[$id] = New-Object System.Collections.Generic.List[object] }
            $inst[$id].Add([pscustomobject]@{ Name = [string]$r.DisplayName; Version = [string]$r.Version })
        }
    }
    $ids = @($inst.Keys)
    $sys = @{}; $hw = @{}
    for ($i = 0; $i -lt $ids.Count; $i += 300) {
        $in = @($ids[$i..([Math]::Min($i + 299, $ids.Count - 1))]) -join ','
        foreach ($d in @(Invoke-CMWmiQuery -Query "SELECT ResourceId, Name, OperatingSystemNameandVersion, Client, Obsolete FROM SMS_R_System WHERE ResourceId IN ($in)" -Option Fast)) { $sys[[int]$d.ResourceId] = $d }
        foreach ($w in @(Invoke-CMWmiQuery -Query "SELECT ResourceID, LastHardwareScan FROM SMS_G_System_WORKSTATION_STATUS WHERE ResourceID IN ($in)" -Option Fast)) {
            $t = $w.LastHardwareScan
            if ($t -is [string]) { try { $t = [Management.ManagementDateTimeConverter]::ToDateTime($t) } catch { $t = $null } }
            $hw[[int]$w.ResourceID] = $t
        }
    }
    foreach ($id in $ids) {
        $d = $sys[$id]
        if ($d -and [int]$d.Obsolete) { continue }
        $e = @($inst[$id])
        [pscustomobject]@{
            ResourceId = $id; Name = $(if ($d) { [string]$d.Name } else { "Resource $id" }); OS = $(if ($d) { [string]$d.OperatingSystemNameandVersion } else { '' })
            Products = @($e | ForEach-Object { $_.Name } | Select-Object -Unique) -join '; '
            Versions = @($e | ForEach-Object { $_.Version } | Select-Object -Unique)
            LastInventory = $hw[$id]
        }
    }
}
# Turns the raw scan into one row per device: newest installed version, status, server or workstation.
function ConvertTo-VersionScanRows($Raw, [string]$Latest) {
    foreach ($r in @($Raw)) {
        if (-not $r) { continue }
        $vers = @($r.Versions | Where-Object { $_ })
        $best = $null
        foreach ($v in $vers) { if (-not $best -or (Compare-AppVersion $v $best) -gt 0) { $best = $v } }
        $cmp = if ($best) { Compare-AppVersion $best $Latest } else { $null }
        $status = switch ($cmp) { -1 { 'Needs update' } 0 { 'Up to date' } 1 { 'Newer' } default { 'Unknown version' } }
        $os = [string]$r.OS
        $last = $r.LastInventory
        [pscustomobject]@{
            Name = [string]$r.Name; ResourceId = [int]$r.ResourceId; OS = ($os -replace '^Microsoft Windows NT ', 'Windows NT ')
            Type = $(if ($os -match 'Server') { 'Server' } elseif ($os) { 'Workstation' } else { 'Unknown' })
            Installed = [string]$best; AllVersions = ($vers -join ', '); Latest = $Latest; Status = $status; Products = [string]$r.Products
            LastInventory = $last; Stale = [bool]($last -and $last -is [datetime] -and $last -lt (Get-Date).AddDays(-14))
        }
    }
}
# Runs in SCCM: creates a device collection, fixed (direct members) or a query that keeps itself current.
$script:SccmVersionCollectionRemote = {
    param($S)   # Name, Limiting, Mode (Fixed/Query), Ids, Pattern (WQL LIKE), CurrentVersions, DeviceType (All/Server/Workstation)
    $ErrorActionPreference = 'Stop'
    if (Get-CMDeviceCollection -Name $S.Name) { throw "A collection named '$($S.Name)' already exists in SCCM. Choose another name." }
    $lim = @(Get-CMDeviceCollection -Name $S.Limiting)[0]
    if (-not $lim) { throw "Limiting collection '$($S.Limiting)' does not exist in SCCM" }
    $sched = New-CMSchedule -RecurInterval Days -RecurCount 1
    $refresh = if ($S.Mode -eq 'Query') { 'Both' } else { 'Periodic' }
    $col = New-CMDeviceCollection -Name $S.Name -LimitingCollectionId $lim.CollectionID -RefreshSchedule $sched -RefreshType $refresh `
        -Comment $(if ($S.Comment) { [string]$S.Comment } else { "Created by Customized Patching Tool on $(Get-Date -Format 'yyyy-MM-dd'): $($S.Pattern) older than $($S.Latest)" })
    $cid = $col.CollectionID
    $added = 0; $failed = @()
    if ($S.Mode -eq 'Query') {
        $like = ([string]$S.Pattern) -replace "'", "''"
        $has = "(SMS_R_System.ResourceId in (select ResourceID from SMS_G_System_ADD_REMOVE_PROGRAMS where DisplayName like '$like') or " +
               "SMS_R_System.ResourceId in (select ResourceID from SMS_G_System_ADD_REMOVE_PROGRAMS_64 where DisplayName like '$like'))"
        $q = "select SMS_R_System.ResourceId, SMS_R_System.ResourceType, SMS_R_System.Name, SMS_R_System.SMSUniqueIdentifier, " +
             "SMS_R_System.ResourceDomainORWorkgroup, SMS_R_System.Client from SMS_R_System where $has"
        $cur = @($S.CurrentVersions | Where-Object { $_ } | ForEach-Object { "'" + ([string]$_ -replace "'", "''") + "'" })
        if ($cur) {
            $in = $cur -join ','
            $q += " and SMS_R_System.ResourceId not in (select ResourceID from SMS_G_System_ADD_REMOVE_PROGRAMS where DisplayName like '$like' and Version in ($in))" +
                  " and SMS_R_System.ResourceId not in (select ResourceID from SMS_G_System_ADD_REMOVE_PROGRAMS_64 where DisplayName like '$like' and Version in ($in))"
        }
        if ($S.DeviceType -eq 'Server') { $q += " and SMS_R_System.OperatingSystemNameandVersion like '%Server%'" }
        elseif ($S.DeviceType -eq 'Workstation') { $q += " and SMS_R_System.OperatingSystemNameandVersion not like '%Server%'" }
        Add-CMDeviceCollectionQueryMembershipRule -CollectionId $cid -RuleName "Older than $($S.Latest)" -QueryExpression $q | Out-Null
    } else {
        $ids = @($S.Ids | ForEach-Object { [int]$_ })
        for ($i = 0; $i -lt $ids.Count; $i += 100) {
            $chunk = [int[]]@($ids[$i..([Math]::Min($i + 99, $ids.Count - 1))])
            try { Add-CMDeviceCollectionDirectMembershipRule -CollectionId $cid -ResourceId $chunk -ErrorAction Stop | Out-Null; $added += $chunk.Count }
            catch {
                foreach ($id in $chunk) {
                    try { Add-CMDeviceCollectionDirectMembershipRule -CollectionId $cid -ResourceId $id -ErrorAction Stop | Out-Null; $added++ } catch { $failed += $id }
                }
            }
        }
    }
    try { Invoke-CMCollectionUpdate -CollectionId $cid -ErrorAction Stop } catch { }
    [pscustomobject]@{ Name = $col.Name; CollectionId = $cid; Mode = $S.Mode; Added = $added; Failed = $failed }
}

# ---------------------------------------------------------------- one entry point for Start-SccmRun
# Returns summary rows (Product, Result, Reason...) and puts the full result in $Sync.Result.
function Invoke-SccmExtra($Session, $Cfg, [string]$Action, $Spec) {
    switch ($Action) {
        'Members' {
            $what = if ($Spec.DryRun) { 'Checking' } else { if ($Spec.Action -eq 'Add') { 'Adding' } else { 'Removing' } }
            Set-Status "$what $(@($Spec.Names).Count) device(s) $(if ($Spec.Action -eq 'Add') { 'to' } else { 'from' }) '$($Spec.Collection)'"
            $r = Invoke-Sccm $Session $script:SccmMembersRemote @(,@{ Collection = $Spec.Collection; Names = @($Spec.Names); Action = $Spec.Action; DryRun = [bool]$Spec.DryRun; Refresh = [bool]$Spec.Refresh })
            $script:Sync.Result = $r
            $groups = @($r.Results | Group-Object Status | ForEach-Object { "$($_.Count) $($_.Name.ToLower())" })
            Write-Log "Collection '$($r.Collection)' ($($r.CollectionId)): $($groups -join ', ')$(if ($r.Refreshed) { '; membership update started' })" $(if (@($r.Results | Where-Object Status -eq 'FAILED').Count) { 'WARN' } else { 'OK' })
            foreach ($x in @($r.Results)) {
                if ($x.Status -eq 'FAILED') { Write-Log "$($x.Name): $($x.Detail)" 'ERROR' }
                [pscustomobject]@{ Product = $x.Name; Current = ''; Version = $r.Collection; Result = $x.Status; File = $x.Detail; Reason = $x.Detail; Fix = ''; Detail = $x.Detail }
            }
        }
        'WinUpd' {
            $r = @(Publish-SccmSoftwareUpdates $Session $Cfg $Spec)
            $script:Sync.Result = $r
            foreach ($x in $r) {
                Write-Log "$($x.Item): $($x.Status) - $($x.Detail)" $(if ($x.Status -eq 'FAILED') { 'ERROR' } elseif ($x.Status -eq 'Skipped') { 'SKIP' } else { 'OK' })
                [pscustomobject]@{ Product = $x.Item; Current = ''; Version = $Spec.SugName; Result = $x.Status; File = $x.Detail; Reason = $x.Detail; Fix = ''; Detail = $x.Detail }
            }
        }
        'SwUpdCheck' {
            $script:Sync.Result = Get-SwUpdSetup $Session $Cfg $Spec
            Write-Log 'Software update point checked' 'OK'
        }
        'SwUpdSetup' {
            $site = Invoke-Sccm $Session $script:SwUpdSiteRemote
            foreach ($l in @(Invoke-Sccm $Session $script:SwUpdSetupRemote @(,@{ SiteCode = $site.SiteCode; HasCert = [bool]$Spec.HasCert }))) { Write-Log $l 'OK'; [pscustomobject]@{ Product = 'Third-party updates'; Current = ''; Version = ''; Result = 'Done'; File = $l; Reason = ''; Fix = ''; Detail = $l; Note = $l } }
            # SCCM makes the certificate during a synchronization.
            Invoke-Sccm $Session $script:SwUpdStartSyncRemote | Out-Null
            Write-Log 'Synchronization started: SCCM makes the signing certificate while it runs' 'OK'
        }
        'Status' {
            Set-Status 'Reading deployment status from SCCM'
            $r = @(Invoke-Sccm $Session $script:SccmStatusRemote @(,@{ Filter = $Spec.Filter; Kind = $Spec.Kind }))
            $script:Sync.Result = $r
            Write-Log "$($r.Count) deployment(s) read" 'OK'
        }
        'FailedDevices' {
            Set-Status "Reading failed devices of $($Spec.Software) -> $($Spec.Collection)"
            $r = @(Invoke-Sccm $Session $script:SccmFailedDevicesRemote @(,@{ AssignmentId = $Spec.AssignmentId; FeatureType = $Spec.FeatureType }))
            $script:Sync.Result = $r
            Write-Log "$($r.Count) failed device(s) for $($Spec.Software) -> $($Spec.Collection)" 'OK'
        }
        'VerScan' {
            Set-Status "Scanning SCCM inventory for '$($Spec.Pattern)'"
            $raw = @(Invoke-Sccm $Session $script:SccmVersionScanRemote @(,@{ Pattern = ([string]$Spec.Pattern).Replace('*', '%') }))
            $rows = @(ConvertTo-VersionScanRows $raw $Spec.Latest)
            $script:Sync.Result = $rows
            $old = @($rows | Where-Object Status -eq 'Needs update').Count
            Write-Log "Version scan '$($Spec.Pattern)' against $($Spec.Latest): $($rows.Count) device(s), $old need the update" 'OK'
        }
        'VerCollection' {
            Set-Status "Creating collection '$($Spec.Name)'"
            $r = Invoke-Sccm $Session $script:SccmVersionCollectionRemote @(,@{ Name = $Spec.Name; Limiting = $Spec.Limiting; Mode = $Spec.Mode; Ids = @($Spec.Ids)
                Pattern = ([string]$Spec.Pattern).Replace('*', '%'); Latest = $Spec.Latest; CurrentVersions = @($Spec.CurrentVersions); DeviceType = $Spec.DeviceType })
            $what = if ($r.Mode -eq 'Query') { 'query rule (updates itself)' } else { "$($r.Added) device(s) added" }
            Write-Log "Collection '$($r.Name)' ($($r.CollectionId)) created: $what$(if (@($r.Failed).Count) { ", $(@($r.Failed).Count) could not be added" })" 'OK'
            $out = @([pscustomobject]@{ Product = $r.Name; Current = ''; Version = $r.CollectionId; Result = 'Collection created'; File = $what; Reason = ''; Fix = ''; Detail = $what; Note = $what })
            $dep = $null
            if ($Spec.DeployApp) {
                Set-Status "Deploying $($Spec.DeployApp) to $($r.Name)"
                try {
                    $d = @{ App = $Spec.DeployApp; Collection = $r.Name; Purpose = $Spec.Purpose; Available = $Spec.Available; Deadline = $Spec.Deadline
                            SuppressRestart = [bool]$Spec.SuppressRestart; UserNotification = $Spec.UserNotification }
                    $dep = (@(Invoke-Sccm $Session $script:SccmDeployRemote @(,$d)) -join '; ')
                    Write-Log "$($Spec.DeployApp) -> $($r.Name): $dep" 'OK'
                    $out += [pscustomobject]@{ Product = $Spec.DeployApp; Current = ''; Version = $Spec.DeployApp; Result = 'Deployed'; File = $r.Name; Reason = ''; Fix = ''; Detail = $dep; Note = "$($Spec.Purpose) to '$($r.Name)'" }
                } catch {
                    $dep = "FAILED: $($_.Exception.Message)"
                    Write-Log "$($Spec.DeployApp) -> $($r.Name): $dep" 'ERROR'
                    $out += New-FailResult $Spec.DeployApp $_
                }
            }
            $script:Sync.Result = [pscustomobject]@{ Collection = $r; Deploy = $dep }
            $out
        }
        'VulnMatch' {
            Set-Status "Matching $(@($Spec.Hosts).Count) host row(s) to SCCM devices"
            $devs = @(Invoke-Sccm $Session $script:SccmDeviceIpRemote @(,@{}))
            $rows = @(Resolve-VulnHosts @($Spec.Hosts) $devs)
            $script:Sync.Result = $rows
            Write-Log "$($rows.Count) host row(s): $(@($rows | Where-Object Device).Count) matched to $($devs.Count) SCCM device(s), $(@($rows | Where-Object { -not $_.Device }).Count) not found" 'OK'
        }
        'VulnDeploy' {
            $r = @(Invoke-VulnRemediation $Session $Cfg $Spec)
            $script:Sync.Result = $r
            $r
        }
        'VulnStatus' {
            Set-Status 'Reading the remediation results from SCCM'
            $r = @(Get-VulnResults $Session $Cfg)
            $script:Sync.Result = $r
            Write-Log "$($r.Count) server result(s): $(@($r | Where-Object After -eq 'Fixed').Count) fixed, $(@($r | Where-Object After -eq 'Failed').Count) failed" 'OK'
        }
        'VulnPromote' {
            $r = @(Invoke-VulnPromote $Session $Cfg @($Spec.Ids))
            $script:Sync.Result = $r
            $r
        }
        'RunScript' {
            $r = Invoke-RunScriptJob $Session $Spec
            $script:Sync.Result = $r
            [pscustomobject]@{ Product = $r.Publish.Name; Current = ''; Version = ''; Result = $(if ($r.Run) { 'Started' } elseif ($r.Publish.Approved) { 'Published' } else { 'Waiting for approval' }); File = ''; Reason = ''; Fix = ''; Detail = (@($r.Publish.Messages) -join '; '); Note = (@($r.Publish.Messages) -join '; ') }
        }
        'RunScriptStatus' {
            Set-Status 'Reading the script results from SCCM'
            $r = @(Invoke-Sccm $Session $script:SccmRunScriptStatusRemote @(,@{ OperationId = $Spec.OperationId }))
            $script:Sync.Result = $r
            Write-Log "Operation $($Spec.OperationId): $($r.Count) device result(s)" 'OK'
        }
        'VulnMwCheck' {
            Set-Status "Reading the maintenance windows of $(@($Spec.Names).Count) server(s)"
            $r = @(Invoke-Sccm $Session $script:SccmMwRemote @(,@{ Names = @($Spec.Names) }))
            $script:Sync.Result = $r
            Write-Log "$($r.Count) server(s): $(@($r | Where-Object { $_.Found -and -not @($_.Windows).Count }).Count) without a maintenance window, $(@($r | Where-Object { -not $_.Found }).Count) not found" 'OK'
        }
        'VulnRollback' {
            $r = @(Invoke-VulnRollback $Session $Cfg $Spec)
            $script:Sync.Result = $r
            $r
        }
        'DetectRead' {
            $r = @(Invoke-DetectionRead $Session $Spec)
            $script:Sync.Result = $r
        }
        'DetectFix' {
            $r = @(Invoke-DetectionFix $Session $Cfg $Spec)
            $script:Sync.Result = $r
            $r
        }
        'Rollouts' {
            Set-Status 'Checking pilot rollouts'
            $r = @(Invoke-RolloutCheck $Session $Cfg -Ids @($Spec.Ids | Where-Object { $_ }) -Force:([bool]$Spec.Force) -Cancel:([bool]$Spec.Cancel))
            $script:Sync.Result = $r
            foreach ($x in $r) { Write-Log "$($x.Item): $($x.Result) - $($x.Details)" $(if ($x.Result -eq 'FAILED') { 'ERROR' } elseif ($x.Result -eq 'Promoted') { 'OK' } else { 'INFO' }) }
            if (-not $r) { Write-Log 'No pilot rollout is waiting' }
            foreach ($x in $r) { [pscustomobject]@{ Product = $x.Item; Current = ''; Version = $x.After; Result = $x.Result; File = $x.Details; Reason = $x.Details; Fix = ''; Detail = $x.Details } }
        }
    }
}

# After a new version is published: retire the older ones (keep the newest N), when the profile asks for it.
function Invoke-RetireOld($Session, $Cfg, [string]$BaseName) {
    $keep = if ($Cfg.KeepVersions -and [int]$Cfg.KeepVersions -ge 1) { [int]$Cfg.KeepVersions } else { 2 }
    $r = @(Invoke-Sccm $Session $script:SccmRetireRemote @(,@{ BaseName = $BaseName; Keep = $keep }))
    foreach ($x in $r) { Write-Log "Clean-up: $($x.App): $($x.Status) ($($x.Detail))" $(if ($x.Status -eq 'FAILED') { 'WARN' } else { 'OK' }) }
    if (-not $r) { Write-Log "Clean-up: nothing older than the newest $keep version(s) of '$BaseName' to retire" }
    $r
}

# Vulnerability remediation from Tenable reports (stage 1: fixes without hosts; stage 2: collections + deployment).
. (Join-Path $PSScriptRoot 'TenableCore.ps1')
. (Join-Path $PSScriptRoot 'ScriptsCore.ps1')
