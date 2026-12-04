# Test-ModernUI.ps1 - checks the modern window (ModernUI.ps1 + ModernUI.xaml) without SCCM and without downloading.
# Run with Windows PowerShell 5.1:  powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\tests\Test-ModernUI.ps1
# The window opens off screen with sample data, every page is saved as tests\results\modern-*.png, then it closes.
# The tool's own settings are not changed (the window writes to the results folder in test mode).
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $PSScriptRoot 'results'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$log = New-Object System.Collections.Generic.List[string]
$fail = 0
function Say([string]$t) { $log.Add($t); Write-Host $t }
function Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
    if ($Ok) { Say "PASS  $Name" } else { $script:fail++; Say "FAIL  $Name  $Detail" }
}
Say "PowerShell $($PSVersionTable.PSVersion) on $([Environment]::OSVersion.VersionString), apartment $([Threading.Thread]::CurrentThread.ApartmentState)"
try {
foreach ($f in 'ModernUI.ps1', 'MainDialogs-GUI.ps1', 'PatchingTool-GUI.ps1', 'SccmExtras-GUI.ps1', 'SccmPublisher-GUI.ps1') {
    $tok = $null; $err = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root $f), [ref]$tok, [ref]$err)
    Check "parse $f" (-not $err) (($err | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }) -join ' | ')
}
foreach ($f in 'ModernUI.ps1', 'MainDialogs-GUI.ps1', 'ModernUI.xaml', 'CustomizedPatchingTool-Modern.cmd') {
    $b = [IO.File]::ReadAllBytes((Join-Path $root $f))
    Check "$f is plain ASCII" (-not @($b | Where-Object { $_ -gt 127 }))
}
# The classic window still has its schedule and alert windows (now in MainDialogs-GUI.ps1).
$classic = [IO.File]::ReadAllText((Join-Path $root 'PatchingTool-GUI.ps1'))
Check 'classic window loads MainDialogs-GUI.ps1' ($classic -match "MainDialogs-GUI\.ps1" -and $classic -notmatch 'function Show-ScheduleDialog')

$env:SPT_TEST = 'nomutex'
$sampleWin = @(
    [pscustomobject]@{ KB = 'KB5070001'; Title = '2026-11 Cumulative Update for Windows Server 2022'; Name = 'Windows Server 2022'; Severity = 'Critical'; Exploited = $true; Cves = 'CVE-2026-1001, CVE-2026-1002, CVE-2026-1003'; SeverityText = 'Critical (3 CVEs, exploited)'; Size = 512MB; Downloaded = $false; Result = $null }
    [pscustomobject]@{ KB = 'KB5070002'; Title = '2026-11 Cumulative Update for Windows 11 24H2'; Name = 'Windows 11 24H2 (x64)'; Severity = 'Important'; Exploited = $false; Cves = 'CVE-2026-2001'; SeverityText = 'Important (1 CVE)'; Size = 800MB; Downloaded = $false; Result = $null }
    [pscustomobject]@{ KB = 'KB5070003'; Title = '2026-11 .NET Framework 4.8.1 update'; Name = 'Windows Server 2019'; Severity = 'Important'; Exploited = $false; Cves = ''; SeverityText = 'Important'; Size = 90MB; Downloaded = $true; Result = $null }
    [pscustomobject]@{ KB = ''; Title = 'Microsoft Defender antivirus definitions'; Name = 'Defender'; Severity = ''; Exploited = $false; Cves = ''; SeverityText = 'Definitions'; Size = 120MB; Downloaded = $false; Result = $null }
)
$script:ModernProbe = {
    Check 'window: 14 pages in the sidebar' (@($script:Pages.Keys).Count -eq 14)
    Check 'window: footer credit is fixed' ($El.FooterCredit.Text -eq 'Developed by Mostafa Adel Amin')
    Check 'window: every named element was found' (-not @($El.Keys | Where-Object { -not $El[$_] })) (@($El.Keys | Where-Object { -not $El[$_] }) -join ', ')
    Check 'window: standard applications listed' (@($script:StdRows).Count -eq @($ProductInfo.Keys).Count -and @($script:StdRows).Count -gt 5)

    # Windows updates with sample results
    $script:WinChecked = $true
    Show-WinUpdItems $sampleWin
    Show-Page 'NavWinUpd'
    Check 'windows: 4 updates shown, 3 not downloaded ticked' (@($El.WinGrid.ItemsSource).Count -eq 4 -and $El.WinSelText.Text -eq '3 selected') "$(@($El.WinGrid.ItemsSource).Count) / $($El.WinSelText.Text)"
    Check 'windows: exploited update has a red Exploited pill' ($script:WinRows[0].Sev -eq 'Exploited' -and $script:WinRows[0].SevKind -eq 'bad' -and $script:WinRows[0].Cves -eq 'CVE-2026-1001 +2')
    $El.SevExploited.IsChecked = $true
    Check 'windows: Exploited filter shows 1' (@($El.WinGrid.ItemsSource).Count -eq 1)
    $El.SevAll.IsChecked = $true
    $El.WinFind.Text = '5070002'
    Check 'windows: search by KB' (@($El.WinGrid.ItemsSource).Count -eq 1)
    $El.WinFind.Text = ''
    Check 'windows: filter buttons count the ticks' ($El.WinOsBtn.Content -match '^Windows versions \(\d+\)$')
    Save-ModernShot 'modern-winupd.png' | Out-Null

    # Third-party apps with sample check results
    $k = @($ProductInfo.Keys)
    $sum = @(
        [pscustomobject]@{ Product = $k[0]; Current = '146.0'; Version = '146.0'; Result = 'Up to date' }
        [pscustomobject]@{ Product = $k[1]; Current = '1.2'; Version = '1.3'; Result = 'Update available' }
        [pscustomobject]@{ Product = $k[2]; Current = ''; Version = ''; Result = 'FAILED'; Reason = 'The vendor site did not answer.'; Fix = 'Try again later.'; Detail = 'timeout' }
    )
    Show-AppResults $sum
    Show-Page 'NavApps'
    Check 'apps: results shown with pills' ($script:StdRows[0].Pill -eq 'Up to date' -and $script:StdRows[1].PillKind -eq 'warn' -and $script:StdRows[2].PillKind -eq 'bad')
    Save-ModernShot 'modern-apps.png' | Out-Null
    $El.TabList.IsChecked = $true
    Check 'apps: your Windows app list is searchable' (@($El.ListGrid.ItemsSource).Count -gt 0 -and $El.ListPanel.Visibility -eq 'Visible')
    $first = @($script:ListRows | Where-Object { $_.Item.WingetId })[0]
    Save-ModernShot 'modern-apps-list.png' | Out-Null
    if ($first) {
        Add-CatalogApp $first.Item; Update-ListGrid; $El.TabAdded.IsChecked = $true
        Check 'apps: added application appears ticked on Added by you' (@($El.AppsGrid.ItemsSource).Count -eq 1 -and $script:Added[0].Pick -and $El.TabAdded.Content -eq 'Added by you (1)')
    }
    $El.TabStd.IsChecked = $true

    Show-Page 'NavDashboard'
    Check 'dashboard: attention lists new apps and Windows updates' (@($El.AttnGrid.ItemsSource).Count -ge 5) "$(@($El.AttnGrid.ItemsSource).Count)"
    Check 'dashboard: new card counts apps and updates' ($El.CardNew.Text -eq '4') $El.CardNew.Text
    Save-ModernShot 'modern-dashboard.png' | Out-Null

    Show-Page 'NavPublish'
    Check 'publish: the SCCM screen is hosted in the window' ([bool]$script:SccmModule -and $script:SccmPanel.Controls.Count -gt 0) $script:SccmError
    Save-ModernShot 'modern-publish.png' | Out-Null
    foreach ($n in 'NavScan', 'NavStatus', 'NavPilot', 'NavMembers', 'NavVuln', 'NavScripts', 'NavSchedule') {
        Show-Page $n
        Check "page $($n.Substring(3)): title, buttons, steps and cards" ($El.ToolTitle.Text -and $El.ToolButtons.Children.Count -ge 1 -and $El.ToolSteps.Children.Count -ge 3 -and $El.ToolCards.Children.Count -eq 3)
        Save-ModernShot "modern-$($n.Substring(3).ToLower()).png" | Out-Null
    }
    Show-Page 'NavHealth'
    Check 'client health: the section is hosted in the window' ([bool]$script:HealthModule -and $El.HealthHost.Child.Controls.Count -gt 0)
    Check 'agent health: opens on the All agents tab' ((& $script:HealthModule { $chTabs.SelectedIndex }) -eq 0)
    Save-ModernShot 'modern-health.png' | Out-Null
    Show-Page 'NavHealthPorts'
    Check 'agent health: the Port check menu item opens the port tab' ((& $script:HealthModule { $chTabs.SelectedIndex }) -eq 2 -and $El.NavHealthPorts.IsChecked)
    Save-ModernShot 'modern-health-ports.png' | Out-Null
    & $script:HealthModule { $chTabs.SelectedIndex = 0 }
    Check 'agent health: picking the first tab by hand lights Agent health' ($script:CurrentNav -eq 'NavHealth' -and $El.NavHealth.IsChecked)
    Show-Page 'NavSettings'
    Check 'settings: folders filled' ($El.SetTarget.Text -and $El.SetOffice.Text)
    Save-ModernShot 'modern-settings.png' | Out-Null

    $El.ThemeDark.IsChecked = $true
    Check 'theme: dark colors applied' ($win.Resources['Bg'].Color.ToString() -eq '#FF1E1F22' -and $script:WinRows[0].SevBg -eq '#42242A')
    Show-Page 'NavDashboard'; Save-ModernShot 'modern-dashboard-dark.png' | Out-Null
    Show-Page 'NavWinUpd'; Save-ModernShot 'modern-winupd-dark.png' | Out-Null
    $El.ThemeLight.IsChecked = $true

    # Requests from the SCCM console's right-click menu
    Check 'console: unresolved ##SUB## values are ignored' ((Get-ConsoleValue '##SUB:Name##') -eq '' -and (Get-ConsoleValue ' Servers ') -eq 'Servers')
    $f = Write-ConsoleRequest ([pscustomobject]@{ Page = 'Pilot'; App = 'Google Chrome 131.0'; Collection = '' })
    $r = Read-ConsoleRequest
    Check 'console: a request is handed over through a file and removed' ($r.Page -eq 'Pilot' -and $r.App -eq 'Google Chrome 131.0' -and -not (Test-Path -LiteralPath $f))
    Invoke-ConsoleRequest $r
    Check 'console: the request opens its page' ($script:CurrentNav -eq 'NavPilot' -and $El.ToolTitle.Text -eq 'Pilot rollouts')
    Invoke-ConsoleRequest ([pscustomobject]@{ Page = 'Dashboard' })
    Check 'console: dashboard request' ($script:CurrentNav -eq 'NavDashboard')
    Check 'settings: Add to SCCM console button' ($El.SetConsole -and $El.SetConsole.Content -eq 'Add to SCCM console...')

    Save-Settings
    $saved = Get-Content -LiteralPath $SettingsFile.Save -Raw | ConvertFrom-Json
    Check 'settings saved in the same format as the classic window' ($saved.TargetFolder -and @($saved.WinOS).Count -ge 1 -and $saved.PSObject.Properties.Name -contains 'KeepPrevious' -and @($saved.Catalog).Count -eq @($script:Added).Count)
}
. (Join-Path $root 'ModernUI.ps1') -Probe $out
if ($script:ProbeError) { Check 'window ran without errors' $false "$($script:ProbeError) at $($script:ProbeError.InvocationInfo.PositionMessage)" }
else { Check 'window ran without errors' $true }
foreach ($p in 'modern-dashboard.png', 'modern-winupd.png', 'modern-apps.png', 'modern-publish.png', 'modern-vuln.png', 'modern-settings.png', 'modern-dashboard-dark.png') {
    $f = Join-Path $out $p
    Check "screenshot $p" ((Test-Path $f) -and (Get-Item $f).Length -gt 10KB)
}
} catch {
    $fail++; Say "FAIL  unexpected error: $($_.Exception.Message) at $($_.InvocationInfo.PositionMessage)"
}
Say ''
Say "$(@($log | Where-Object { $_ -like 'PASS*' }).Count) passed, $fail failed"
$log | Set-Content -LiteralPath (Join-Path $out 'modern-results.txt') -Encoding UTF8
exit $(if ($fail) { 1 } else { 0 })
