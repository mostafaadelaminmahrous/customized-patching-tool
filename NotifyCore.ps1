# NotifyCore.ps1
# Run reports and alerts for the Customized Patching Tool. Dot-sourced by PatchingCore.ps1.
#
#   Write-RunReport        : writes an HTML page and a CSV file for one run into <log folder>\Reports
#   Send-RunNotification   : sends the run summary by email (SMTP) and/or to a Microsoft Teams channel
#
# Settings are saved in notify-settings.json in %ProgramData%\CustomizedPatchingTool.
# The SMTP password, when one is needed, is saved encrypted with Windows DPAPI per PC and user
# (notify-credential.<PC>.<user>.xml), like the SCCM account. It is never in the JSON file.

# Saved files (settings, sign-ins, branding, libraries) live in %ProgramData%\CustomizedPatchingTool (ToolHost.ps1),
# so the tool's own folder can be Program Files. A copy without ToolHost.ps1 keeps them next to its scripts.
if (-not (Get-Command Get-CptDataFolder -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'ToolHost.ps1'))) { . (Join-Path $PSScriptRoot 'ToolHost.ps1') }
$script:CptData = if (Get-Command Get-CptDataFolder -ErrorAction SilentlyContinue) { Get-CptDataFolder } else { $PSScriptRoot }
$script:NotifyPath = Join-Path $script:CptData 'notify-settings.json'
$script:NotifyCredentialPath = Join-Path $script:CptData ("notify-credential.{0}.{1}.xml" -f $env:COMPUTERNAME, $env:USERNAME)

function Get-NotifySettings {
    $n = [pscustomobject]@{
        EmailEnabled = $false; SmtpServer = ''; SmtpPort = 25; UseSsl = $false; UseCredential = $false
        From = ''; To = ''
        TeamsEnabled = $false; TeamsWebhook = ''
        OnlyWhenSomething = $true      # skip the message when nothing was new and nothing failed
        AfterManualRuns = $false       # also after runs started in the window (not only scheduled runs)
        AttachCsv = $true
    }
    if (Test-Path -LiteralPath $script:NotifyPath) {
        try {
            $s = Get-Content -LiteralPath $script:NotifyPath -Raw | ConvertFrom-Json
            foreach ($p in $s.PSObject.Properties) { $n | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value -Force }
        } catch { }
    }
    $n
}
function Save-NotifySettings($n) { $n | ConvertTo-Json | Set-Content -LiteralPath $script:NotifyPath -Encoding UTF8 }
function Save-NotifyCredential([pscredential]$Credential) { $Credential | Export-Clixml -Path $script:NotifyCredentialPath }
function Get-NotifyCredential {
    if (-not (Test-Path -LiteralPath $script:NotifyCredentialPath)) { return $null }
    try { Import-Clixml -Path $script:NotifyCredentialPath -ErrorAction Stop } catch { $null }
}

# ---------------------------------------------------------------- report rows
# One row = one thing the run did. Area: Download, Windows updates, SCCM publish, SCCM deploy,
# Pilot rollout, Clean-up, Collection. Before/After: versions. Result: what happened. Details: why / check.
function New-ReportRow([string]$Area, [string]$Item, [string]$Before, [string]$After, [string]$Result, [string]$Details) {
    [pscustomobject]@{ Area = $Area; Item = $Item; Before = $Before; After = $After; Result = $Result; Details = $Details }
}

# Download summary (Start-PatchRun) -> report rows.
function ConvertTo-ReportRows([string]$Area, $Summary) {
    foreach ($r in @($Summary)) {
        if (-not $r) { continue }
        $name = try { Get-CatalogDisplayName $r.Product } catch { $r.Product }
        $details = if ($r.Result -eq 'FAILED') { "$($r.Reason) What to do: $($r.Fix)" } elseif ($r.Check) { $r.Check } else { [string]$r.File }
        New-ReportRow $Area $name ([string]$r.Previous) ([string]$r.Version) ([string]$r.Result) $details
    }
}

function ConvertTo-HtmlText([string]$s) { [Net.WebUtility]::HtmlEncode([string]$s) }

# Writes RunReport_<when>_<kind>.html and .csv; returns the HTML path.
function Write-RunReport {
    param([string]$Title, $Rows, [string]$Folder, [string]$Kind = 'Run')
    $Rows = @($Rows | Where-Object { $_ })
    if (-not $Folder) { return $null }
    $dir = Join-Path $Folder 'Reports'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $stamp = '{0:yyyy-MM-dd_HHmmss}' -f (Get-Date)
    $base = Join-Path $dir ("RunReport_{0}_{1}" -f $stamp, ($Kind -replace '[^\w\-]', ''))
    $Rows | Select-Object Area, Item, Before, After, Result, Details | Export-Csv -LiteralPath "$base.csv" -NoTypeInformation -Encoding UTF8
    $company = ''
    $bf = Join-Path $script:CptData 'branding.json'
    if (Test-Path -LiteralPath $bf) { try { $company = (Get-Content -LiteralPath $bf -Raw | ConvertFrom-Json).Company } catch { } }
    $html = Get-ReportHtml -Title $Title -Rows $Rows -Company $company
    [IO.File]::WriteAllText("$base.html", $html, [Text.Encoding]::UTF8)
    "$base.html"
}

function Get-ReportCounts($Rows) {
    $Rows = @($Rows)
    [pscustomobject]@{
        Total  = $Rows.Count
        Failed = @($Rows | Where-Object { $_.Result -like 'FAILED*' -or $_.Result -eq 'Held' }).Count
        Done   = @($Rows | Where-Object { $_.Result -in 'Downloaded', 'Published', 'Deployed', 'Added', 'Removed', 'Promoted', 'Retired', 'Update group created', 'Update group updated' }).Count
    }
}

function Get-ReportHtml([string]$Title, $Rows, [string]$Company) {
    $c = Get-ReportCounts $Rows
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append('<!doctype html><html><head><meta charset="utf-8"><title>' + (ConvertTo-HtmlText $Title) + '</title>')
    [void]$sb.Append('<style>body{font-family:Segoe UI,Arial,sans-serif;font-size:13px;color:#222;margin:20px}h1{font-size:18px;margin:0 0 4px}p.sub{color:#666;margin:0 0 14px}')
    [void]$sb.Append('table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:5px 8px;text-align:left;vertical-align:top}th{background:#1F4E79;color:#fff}')
    [void]$sb.Append('tr.fail td{background:#fde8e8}tr.ok td{background:#e9f6ec}tr.skip td{color:#555}.pill{display:inline-block;padding:2px 8px;border-radius:9px;margin-right:6px;background:#eee}</style></head><body>')
    $head = if ($Company) { "$Company - $Title" } else { $Title }
    [void]$sb.Append('<h1>' + (ConvertTo-HtmlText $head) + '</h1>')
    [void]$sb.Append('<p class="sub">' + (ConvertTo-HtmlText ("{0:yyyy-MM-dd HH:mm} on {1} as {2}\{3}" -f (Get-Date), $env:COMPUTERNAME, $env:USERDOMAIN, $env:USERNAME)) + '</p>')
    [void]$sb.Append("<p><span class=""pill"">$($c.Total) item(s)</span><span class=""pill"">$($c.Done) changed</span><span class=""pill"" style=""background:$(if ($c.Failed) { '#f8caca' } else { '#d7f0dc' })"">$($c.Failed) failed</span></p>")
    [void]$sb.Append('<table><tr><th>Area</th><th>Item</th><th>Before</th><th>After</th><th>Result</th><th>Details</th></tr>')
    foreach ($r in @($Rows)) {
        $cls = if ($r.Result -like 'FAILED*' -or $r.Result -eq 'Held') { 'fail' } elseif ($r.Result -in 'Up to date', 'Already in SCCM', 'Already deployed', 'Skipped', 'Already a member', 'Not a member', 'Waiting') { 'skip' } else { 'ok' }
        [void]$sb.Append("<tr class=""$cls""><td>" + (ConvertTo-HtmlText $r.Area) + '</td><td>' + (ConvertTo-HtmlText $r.Item) + '</td><td>' + (ConvertTo-HtmlText $r.Before) +
            '</td><td>' + (ConvertTo-HtmlText $r.After) + '</td><td>' + (ConvertTo-HtmlText $r.Result) + '</td><td>' + (ConvertTo-HtmlText $r.Details) + '</td></tr>')
    }
    if (-not @($Rows).Count) { [void]$sb.Append('<tr><td colspan="6">Nothing to report.</td></tr>') }
    [void]$sb.Append('</table><p class="sub" style="margin-top:14px">Customized Patching Tool</p></body></html>')
    $sb.ToString()
}

# ---------------------------------------------------------------- sending
# Sends the run summary. Returns a list of plain-text results ("Email sent to ...", "Teams: failed ...").
# -Force sends even when OnlyWhenSomething is on and nothing happened (used by "Send test").
function Send-RunNotification {
    param([string]$Title, $Rows, [string]$ReportPath, [switch]$Force, $Settings = $null)
    $n = if ($Settings) { $Settings } else { Get-NotifySettings }
    $Rows = @($Rows | Where-Object { $_ })
    $c = Get-ReportCounts $Rows
    $out = New-Object System.Collections.Generic.List[string]
    if (-not $n.EmailEnabled -and -not $n.TeamsEnabled) { return $out }
    if (-not $Force -and $n.OnlyWhenSomething -and $c.Done -eq 0 -and $c.Failed -eq 0) { $out.Add('Alerts: nothing new and nothing failed, no message sent'); return $out }
    $status = if ($c.Failed) { "$($c.Failed) FAILED" } elseif ($c.Done) { "$($c.Done) changed" } else { 'nothing new' }
    $subject = "[Patching] $Title on $($env:COMPUTERNAME): $status"

    if ($n.EmailEnabled) {
        try {
            if (-not $n.SmtpServer -or -not $n.From -or -not $n.To) { throw 'Email is on, but the SMTP server, From or To address is empty (Settings > Reports and alerts).' }
            $msg = New-Object Net.Mail.MailMessage
            $msg.From = $n.From
            foreach ($a in ($n.To -split '[;,\s]+' | Where-Object { $_ })) { $msg.To.Add($a) }
            $msg.Subject = $subject
            $msg.IsBodyHtml = $true
            $msg.Body = Get-ReportHtml -Title $Title -Rows $Rows -Company ''
            $csv = if ($ReportPath) { [IO.Path]::ChangeExtension($ReportPath, '.csv') }
            if ($n.AttachCsv -and $csv -and (Test-Path -LiteralPath $csv)) { $msg.Attachments.Add((New-Object Net.Mail.Attachment($csv))) }
            $smtp = New-Object Net.Mail.SmtpClient($n.SmtpServer, [int]$n.SmtpPort)
            $smtp.EnableSsl = [bool]$n.UseSsl
            $smtp.Timeout = 30000
            if ($n.UseCredential) {
                $cred = Get-NotifyCredential
                if (-not $cred) { throw 'The SMTP account is not saved for this user on this PC. Open Settings > Reports and alerts and click "SMTP account...".' }
                $smtp.Credentials = $cred.GetNetworkCredential()
            } else { $smtp.UseDefaultCredentials = $true }
            try { $smtp.Send($msg) } finally { $msg.Dispose(); $smtp.Dispose() }
            $out.Add("Email sent to $($n.To)")
        } catch { $out.Add("Email FAILED: $($_.Exception.Message)") }
    }

    if ($n.TeamsEnabled) {
        try {
            if ($n.TeamsWebhook -notmatch '^https://') { throw 'Teams is on, but the webhook address is empty or not https.' }
            $facts = @($Rows | Select-Object -First 25 | ForEach-Object {
                @{ title = [string]$_.Item; value = ("{0}{1}{2}" -f $_.Result, $(if ($_.After) { " ($($_.After))" } else { '' }), $(if ($_.Result -like 'FAILED*') { ": $($_.Details)" } else { '' })) }
            })
            $body = @(
                @{ type = 'TextBlock'; text = $subject; weight = 'Bolder'; size = 'Medium'; wrap = $true },
                @{ type = 'TextBlock'; text = "$($c.Total) item(s), $($c.Done) changed, $($c.Failed) failed. $(if ($ReportPath) { "Report: $ReportPath" })"; wrap = $true; isSubtle = $true }
            )
            if ($facts) { $body += @{ type = 'FactSet'; facts = $facts } }
            if (@($Rows).Count -gt 25) { $body += @{ type = 'TextBlock'; text = "... and $(@($Rows).Count - 25) more (see the report)"; isSubtle = $true } }
            # Adaptive Card message: accepted by Teams Workflows ("When a Teams webhook request is received") and incoming webhooks.
            $payload = @{ type = 'message'; attachments = @(@{ contentType = 'application/vnd.microsoft.card.adaptive'; contentUrl = $null
                content = @{ '$schema' = 'http://adaptivecards.io/schemas/adaptive-card.json'; type = 'AdaptiveCard'; version = '1.4'; body = $body } }) }
            $json = $payload | ConvertTo-Json -Depth 12
            Invoke-RestMethod -Uri $n.TeamsWebhook -Method Post -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($json)) -UseBasicParsing | Out-Null
            $out.Add('Teams message sent')
        } catch { $out.Add("Teams FAILED: $($_.Exception.Message)") }
    }
    $out
}
