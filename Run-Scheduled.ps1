<#
.SYNOPSIS
    Unattended run of the Customized Patching Tool, started by the scheduled task that the main
    window's "Schedule..." button creates. You can also run it yourself to test the schedule.

    1. Uses the main window's saved settings on this computer (installers folder, Office
       configuration, log folder, the ticked products and "Keep the previous version").
    2. Checks every ticked product and downloads only what is new (already downloaded = skipped).
    3. With -WindowsUpdates: looks up the newest Patch Tuesday month for the items ticked on the
       Windows security updates page and downloads the ones not downloaded yet.
    4. With -Publish: publishes the newly downloaded products to SCCM with the SCCM screen's saved
       settings (only products ticked in its Publish column), including their deployments (pilot first
       when the server profile uses pilot rollouts). Then checks waiting pilot rollouts and promotes the
       healthy ones. With -WindowsUpdates as well, and "use in scheduled runs" ticked in the Windows
       updates to SCCM window, the new Windows updates go into their software update group too.
    5. Writes one HTML/CSV report and sends it by email / Teams when alerts are set up
       (Settings > Reports and alerts). ScheduledRuns.log gets one line per step.
#>
param([switch]$Publish, [switch]$WindowsUpdates)

$ErrorActionPreference = 'Stop'
$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Definition }
$here = $here -replace '^(Microsoft\.PowerShell\.Core\\)?FileSystem::', ''
. (Join-Path $here 'PatchingCore.ps1')
. (Join-Path $here 'SccmCore.ps1')
$script:Echo = $true
$started = Get-Date

# Main window settings for this computer (defaults = the tool's own folder).
$main = $null
$mf = (Get-SettingsFile $script:CptData 'settings').Load
if ($mf) { try { $main = Get-Content $mf -Raw | ConvertFrom-Json } catch { } }
$target = (Resolve-SavedPath $main.TargetFolder (Join-Path $script:CptData 'Downloads')).Path
$office = (Resolve-SavedPath $main.OfficeConfig (Join-Path $script:CptData 'Configuration.xml')).Path
$logDir = (Resolve-SavedPath $main.LogFolder '').Path
$products = @($main.Products | Where-Object { $script:AllProducts -contains $_ -or ($_ -like 'cat:*' -and (Get-AppCatalog)[$_.Substring(4)]) })
if (-not $products) { $products = $script:AllProducts }

$runLogDir = if ($logDir) { $logDir } else { Join-Path $target 'Logs' }
New-Item -ItemType Directory -Force -Path $runLogDir | Out-Null
$runLog = Join-Path $runLogDir 'ScheduledRuns.log'
function Write-RunLine([string]$Text) {
    $line = '{0:yyyy-MM-dd HH:mm:ss} [{1}\{2}] {3}' -f (Get-Date), $env:USERDOMAIN, $env:USERNAME, $Text
    try { [IO.File]::AppendAllText($runLog, $line + [Environment]::NewLine) } catch { }
}

$exit = 0
$report = New-Object System.Collections.Generic.List[object]
$addRows = { param($rows) foreach ($r in @($rows)) { if ($r) { $report.Add($r) } } }
$newWin = @()
try {
    # ---- 1. third-party applications
    $sync = New-PatchSync
    $summary = Start-PatchRun -Sync $sync -TargetFolder $target -Products $products -OfficeConfig $office -LogFolder $logDir -KeepPrevious:([bool]$main.KeepPrevious) -NoReport
    & $addRows (ConvertTo-ReportRows 'Download' $summary)
    $new = @($summary | Where-Object Result -eq 'Downloaded' | ForEach-Object Product)
    $failed = @($summary | Where-Object Result -eq 'FAILED')
    $text = "Download: $(@($summary).Count) checked, $($new.Count) new ($($new -join ', ')), $($failed.Count) failed$(if ($failed) { ' (' + (($failed | ForEach-Object { "$($_.Product): $($_.Reason)" }) -join '; ') + ')' })"
    Write-RunLine $text
    if ($failed) { $exit = 1 }

    # ---- 2. Windows security updates (items ticked on the Windows page, newest Patch Tuesday month)
    if ($WindowsUpdates) {
        try {
            $month = Get-LatestPatchMonth
            $ws = New-PatchSync
            Start-WindowsUpdateRun -Sync $ws -TargetFolder $target -LogFolder $logDir -Action 'Check' -OS @($main.WinOS) -Types @($main.WinTypes) -Products @($main.WinProducts) -Month $month -NoReport
            $list = @($ws.WinUpdResult)
            $todo = @($list | Where-Object { -not $_.Downloaded })
            if ($todo) {
                $ws2 = New-PatchSync
                Start-WindowsUpdateRun -Sync $ws2 -TargetFolder $target -LogFolder $logDir -Action 'Download' -Items $todo -Month $month -NoReport
                $todo = @($ws2.WinUpdResult)
            }
            foreach ($i in $todo) { $report.Add((New-ReportRow 'Windows updates' "$($i.Name) $($i.KB)" '' ([string]$i.Version) $(if ($i.Result -like 'FAILED*') { 'FAILED' } else { 'Downloaded' }) $(if ($i.Result -like 'FAILED*') { $i.Result -replace '^FAILED: ', '' } else { "$($i.SeverityText) $($i.Title)".Trim() }))) }
            $newWin = @($todo | Where-Object { $_.Result -notlike 'FAILED*' })
            $wf = @($todo | Where-Object { $_.Result -like 'FAILED*' }) + @($ws.WinUpdErrors)
            Write-RunLine "Windows updates ($($month.ToString('yyyy-MM'))): $($list.Count) listed, $($newWin.Count) new, $(@($wf).Count) problem(s)$(if ($wf) { ' (' + ((@($wf) | Select-Object -First 5 | ForEach-Object { if ($_ -is [string]) { $_ } else { "$($_.Name): $($_.Result)" } }) -join '; ') + ')' })"
            if ($wf) { $exit = 1 }
        } catch {
            $fe = Get-FriendlyError $_
            Write-RunLine "Windows updates FAILED: $($fe.Reason)"; $report.Add((New-ReportRow 'Windows updates' 'Windows security updates' '' '' 'FAILED' $fe.Reason)); $exit = 1
        }
    }

    # ---- 3. SCCM
    if ($Publish) {
        $sf = (Get-SettingsFile $script:CptData 'sccm-settings').Load
        if (-not $sf) { throw 'Publishing was requested, but the SCCM screen has no saved settings on this computer. Open "Publish to SCCM...", fill it in and click Save settings.' }
        $cfg = Get-Content $sf -Raw | ConvertFrom-Json
        $cfg | Add-Member -NotePropertyName DownloadsFolder -NotePropertyValue $target -Force
        $cfg | Add-Member -NotePropertyName LogFolder -NotePropertyValue $logDir -Force
        $cfg | Add-Member -NotePropertyName NoReport -NotePropertyValue $true -Force
        $toPublish = @($new | Where-Object { $cfg.Products.$_.Publish })
        if (-not $toPublish) {
            Write-RunLine 'Publish: nothing new to publish (or the new products are not ticked in the SCCM screen''s Publish column)'
        } else {
            $s2 = New-PatchSync
            Start-SccmRun -Sync $s2 -Cfg $cfg -Action 'Publish' -Products $toPublish -Maps $cfg.Products -Available (Get-Date)
            $pf = @($s2.Summary | Where-Object Result -eq 'FAILED')
            if ($s2.Failure) { $pf += $s2.Failure }
            foreach ($r in @($s2.Summary)) { $report.Add((New-ReportRow 'SCCM publish' (Get-CatalogDisplayName $r.Product) '' ([string]$r.Version) ([string]$r.Result) $(if ($r.Result -eq 'FAILED') { $r.Reason } elseif ($r.Note) { $r.Note } else { [string]$r.File }))) }
            if ($s2.Failure) { $report.Add((New-ReportRow 'SCCM publish' 'SCCM connection' '' '' 'FAILED' $s2.Failure.Reason)) }
            Write-RunLine ("Publish: {0} - {1}" -f $s2.Status, (($s2.Summary | ForEach-Object { "$($_.Product): $($_.Result)$(if ($_.Reason) { ' (' + $_.Reason + ')' })" }) -join '; '))
            if ($pf) { $exit = 1 }
        }

        # New Windows updates into this month's software update group (when set up for scheduled runs).
        $wu = $cfg.WinUpd
        if ($WindowsUpdates -and $wu -and $wu.Scheduled -and $newWin) {
            $catalogItems = @($newWin | Where-Object { $_.Kind -eq 'catalog' -and $_.KB })
            if ($catalogItems) {
                $month = Get-LatestPatchMonth
                $now = Get-Date
                $spec = [pscustomobject]@{
                    Items = $catalogItems; SugName = (([string]$wu.SugPattern) -replace '\{month\}', $month.ToString('yyyy-MM')); PackageName = (([string]$wu.PackagePattern) -replace '\{month\}', $month.ToString('yyyy-MM'))
                    Import = $true; AllowCategories = [bool]$wu.AllowCategories; FromInternet = [bool]$wu.FromInternet; Collection = [string]$wu.Collection; Purpose = $(if ($wu.Purpose) { $wu.Purpose } else { 'Required' })
                    Available = $now; Deadline = $now.AddHours($(if ($wu.DeadlineHours) { [double]$wu.DeadlineHours } else { 168 })); SuppressRestart = [bool]$wu.SuppressRestart; UserNotification = $cfg.UserNotification
                }
                if (-not $spec.SugName) { $spec.SugName = "Security updates $($month.ToString('yyyy-MM'))" }
                if (-not $spec.PackageName) { $spec.PackageName = "Security updates $($month.ToString('yyyy'))" }
                $s3 = New-PatchSync
                Start-SccmRun -Sync $s3 -Cfg $cfg -Action 'WinUpd' -Products @() -Maps $cfg.Products -Available $now -Deploy $spec
                foreach ($r in @($s3.Summary)) { $report.Add((New-ReportRow 'Windows updates to SCCM' $r.Product '' $spec.SugName ([string]$r.Result) ([string]$r.File))) }
                if ($s3.Failure) { $report.Add((New-ReportRow 'Windows updates to SCCM' 'SCCM connection' '' '' 'FAILED' $s3.Failure.Reason)); $exit = 1 }
                Write-RunLine "Windows updates to SCCM ($($spec.SugName)): $($s3.Status)"
                if (@($s3.Summary | Where-Object Result -eq 'FAILED').Count) { $exit = 1 }
            }
        }

        # Pilot rollouts that are due: promote the healthy ones, hold the others.
        if (@(Read-Rollouts | Where-Object { $_.Status -eq 'Waiting' }).Count) {
            $s4 = New-PatchSync
            Start-SccmRun -Sync $s4 -Cfg $cfg -Action 'Rollouts' -Products @() -Maps $cfg.Products -Available (Get-Date) -Deploy ([pscustomobject]@{ Ids = @(); Force = $false })
            foreach ($r in @($s4.Result)) { if ($r.Result -ne 'Waiting') { $report.Add($r) } }
            if ($s4.Failure) { $report.Add((New-ReportRow 'Pilot rollout' 'SCCM connection' '' '' 'FAILED' $s4.Failure.Reason)); $exit = 1 }
            Write-RunLine ("Pilot rollouts: " + ((@($s4.Result) | ForEach-Object { "$($_.Item): $($_.Result)" }) -join '; '))
        }
    }
} catch {
    $fe = Get-FriendlyError $_
    Write-RunLine "FAILED: $($fe.Reason) What to do: $($fe.Fix) Details: $($fe.Detail)"
    $report.Add((New-ReportRow 'Scheduled run' 'Run' '' '' 'FAILED' "$($fe.Reason) What to do: $($fe.Fix)"))
    $exit = 1
}

# ---- 3b. vulnerability SLA alert (Vulnerabilities window > tab 4 > Settings: send the SLA alert after every scheduled run)
try {
    if (Test-Path -LiteralPath (Join-Path $script:CptData 'vuln-settings.json')) {
        if (-not (Get-Command Send-VulnSlaAlert -ErrorAction SilentlyContinue)) { . (Join-Path $here 'TenableCore.ps1') }
        $vset = Get-VulnSettings
        if ($vset.SlaAlerts) { foreach ($m in @(Send-VulnSlaAlert $vset)) { Write-RunLine "Vulnerabilities: $m" } }
    }
} catch { Write-RunLine "Vulnerability SLA alert failed: $($_.Exception.Message)" }

# ---- 4. one report for the whole run, and the alert
try {
    $html = Write-RunReport -Title 'Scheduled patching run' -Rows $report -Folder $runLogDir -Kind 'Scheduled'
    Write-RunLine "Report: $html"
    foreach ($m in @(Send-RunNotification -Title 'Scheduled patching run' -Rows $report -ReportPath $html)) { Write-RunLine $m }
} catch { Write-RunLine "Report / alert failed: $($_.Exception.Message)" }
Write-RunLine ("Run finished in {0:N0} minutes" -f ((Get-Date) - $started).TotalMinutes)
exit $exit
