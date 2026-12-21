# Test-Scripts.ps1 - offline checks for the SCCM Run Scripts section: the script library (built-in and yours), the
# hardening pick-list, the SCCM calls (simulated), the AI helpers (simulated) and the window.
# Run with Windows PowerShell 5.1:  powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\tests\Test-Scripts.ps1
# Writes tests\results\scripts-results.txt and screenshots tests\results\scripts-*.png.
# Registry changes are tested in a sandbox key under HKCU\SOFTWARE\CPT-Test (deleted at the end), never in HKLM.
$ErrorActionPreference = 'Stop'
# Saved files of this test run go to a temporary folder, not this PC's %ProgramData%\CustomizedPatchingTool.
$env:CPT_DATA = Join-Path $env:TEMP ("cpt-data-" + [IO.Path]::GetFileNameWithoutExtension($PSCommandPath) + "-$PID")
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $PSScriptRoot 'results'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$tmp = Join-Path $env:TEMP "cpt-scripts-test-$PID"
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$log = New-Object System.Collections.Generic.List[string]
$fail = 0
function Say([string]$t) { $log.Add($t); Write-Host $t }
function Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
    if ($Ok) { Say "PASS  $Name" } else { $script:fail++; Say "FAIL  $Name  $Detail" }
}
function Invoke-Ps([string]$Code) {
    $f = Join-Path $tmp ("s-" + [guid]::NewGuid().ToString('n') + '.ps1')
    Set-Content -LiteralPath $f -Value $Code -Encoding UTF8
    $o = @(& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $f 2>&1 | ForEach-Object { "$_" })
    [pscustomobject]@{ Code = $LASTEXITCODE; Out = ($o -join ' / ') }
}
$rbRoot = Join-Path $tmp 'programdata'
$sandbox = { param([string]$s) $s.Replace("OpenBaseKey('LocalMachine', 'Registry64').OpenSubKey(`$Key)", "OpenBaseKey('CurrentUser', 'Registry64').OpenSubKey('SOFTWARE\CPT-Test\' + `$Key)").Replace("OpenBaseKey('LocalMachine', 'Registry64').CreateSubKey(`$Key)", "OpenBaseKey('CurrentUser', 'Registry64').CreateSubKey('SOFTWARE\CPT-Test\' + `$Key)").Replace('$env:ProgramData', "'$rbRoot'") }
Say "PowerShell $($PSVersionTable.PSVersion) on $([Environment]::OSVersion.VersionString)"

try {
foreach ($n in 'ScriptsCore.ps1', 'ScriptLibrary.ps1', 'Scripts-GUI.ps1') {
    $tok = $null; $err = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root $n), [ref]$tok, [ref]$err)
    Check "parse $n" (-not $err) (($err | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }) -join ' | ')
    $b = [IO.File]::ReadAllBytes((Join-Path $root $n))
    Check "$n is plain ASCII without BOM" (-not ($b | Where-Object { $_ -gt 127 }))
}

# 1. Engine and library.
. (Join-Path $root 'PatchingCore.ps1')
. (Join-Path $root 'SccmCore.ps1')
$script:ScriptLibPath = Join-Path $tmp 'script-library'; $script:ScriptRunsPath = Join-Path $tmp 'script-runs.json'
$script:AiSettingsPath = Join-Path $tmp 'ai-settings.json'; $script:ClaudeKeyPath = Join-Path $tmp 'claude-api.key'; $script:ClaudeSettingsPath = Join-Path $tmp 'claude-api.json'
$sw = [Diagnostics.Stopwatch]::StartNew()
$lib = @(Get-ScriptLibrary)
Say "library loaded in $($sw.ElapsedMilliseconds) ms"
$byCat = @{}; foreach ($g in ($lib | Group-Object Category)) { $byCat[$g.Name] = $g.Count }
Check 'library: at least 350 built-in scripts' ($lib.Count -ge 350) "$($lib.Count)"
Check 'library: vulnerability fixes, CIS settings, diagnostics and maintenance' ($byCat['Vulnerability fix'] -ge 60 -and $byCat['CIS hardening'] -ge 200 -and $byCat['Diagnostics'] -ge 40 -and $byCat['Maintenance'] -ge 15) (($byCat.Keys | ForEach-Object { "$_=$($byCat[$_])" }) -join ' ')
Check 'library: every Id is unique' (@($lib | Group-Object Id | Where-Object Count -gt 1).Count -eq 0)
$bad = New-Object System.Collections.Generic.List[string]
foreach ($s in $lib) {
    foreach ($p in 'Detect', 'Fix', 'Rollback') {
        $c = [string]$s.$p; if (-not $c) { continue }
        $t = $null; $e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($c, [ref]$t, [ref]$e)
        if ($e) { $bad.Add("$($s.Id) $p parse: $($e[0].Message)") }
        foreach ($x in @(Test-RunScript $c | Where-Object Level -eq 'Error')) { $bad.Add("$($s.Id) $($p): $($x.Text)") }
    }
    if (-not $s.ReadOnly -and -not $s.Rollback) { $bad.Add("$($s.Id): no rollback") }
    if (-not $s.ReadOnly -and $s.Category -ne 'Maintenance' -and -not $s.Detect) { $bad.Add("$($s.Id): no detection") }
}
Check 'library: every script parses, passes the safety check, and has detection and rollback' ($bad.Count -eq 0) (($bad | Select-Object -First 8) -join ' | ')
Check 'library: CIS names use the benchmark wording' (@($lib | Where-Object { $_.Category -eq 'CIS hardening' -and $_.Name -notlike "Ensure '*' is set to *" }).Count -eq 0)
Check 'find by Tenable plugin ID' ((Find-ScriptForVuln '41028' '' $lib).Id -eq 'vuln-snmp-public' -and (Find-ScriptForVuln '57608' '' $lib).Id -eq 'tpl-smb-signing')
Check 'find by Tenable name and by the other scanners'' names' ((Find-ScriptForVuln '' 'SSH Weak MAC Algorithms Enabled' $lib).Id -eq 'vuln-ssh-weak-mac' -and (Find-ScriptForVuln '' 'ICMP Timestamp Reply Information Disclosure' $lib).Id -eq 'vuln-icmp-timestamp' -and (Find-ScriptForVuln '' 'SSH Prefix Truncation Vulnerability (Terrapin Attack)' $lib).Id -eq 'vuln-ssh-terrapin')
Check 'find by a plugin name variant (Match)' ((Find-ScriptForVuln '' 'Microsoft Windows Follina MSDT workaround check' $lib).Id -eq 'vuln-follina-msdt')
Check 'search: words and category' (@(Find-LibraryScripts 'sign communications' 'CIS hardening' $lib).Count -ge 4 -and @(Find-LibraryScripts '' 'Diagnostics' $lib).Count -eq $byCat['Diagnostics'])

# 2. Registry scripts for real, in the sandbox: affected -> fix -> fine -> rollback -> affected again.
try {
    foreach ($id in 'cis-no-lm-hash', 'cis-uac-admin-prompt', 'cis-hardened-unc-paths', 'cis-logon-cache-count', 'vuln-tcp-timestamps', 'vuln-kerberos-rc4-des') {
        $s = @($lib | Where-Object Id -eq $id)[0]
        $d = & $sandbox $s.Detect; $f = & $sandbox $s.Fix; $r = & $sandbox $s.Rollback
        if ("$d$f$r" -match 'LocalMachine') { Check "sandbox $id" $false 'still writes to HKLM'; continue }
        $a = Invoke-Ps $d; $b = Invoke-Ps $f; $c = Invoke-Ps $d; $g = Invoke-Ps $r; $h = Invoke-Ps $d
        Check "$id round trip (detect, fix, detect, rollback, detect)" ($a.Code -eq 1 -and $b.Code -in 0, 3010 -and $c.Code -eq 0 -and $g.Code -in 0, 3010 -and $h.Code -eq 1) "$($a.Code) $($b.Code) $($c.Code) $($g.Code) $($h.Code) / $($b.Out) / $($g.Out)"
    }
    # The SCCM text of a fix: detection first, the fix only where needed, then the detection again.
    $s = @($lib | Where-Object Id -eq 'cis-no-lm-hash')[0]
    $w = & $sandbox (New-RunScriptText $s 'Fix')
    $w1 = Invoke-Ps $w; $w2 = Invoke-Ps $w
    Check 'Run Script text: fixes where needed, then "Not needed"' ($w1.Code -eq 0 -and $w1.Out -match 'Fix:' -and $w2.Code -eq 0 -and $w2.Out -match 'Not needed') "$($w1.Code) $($w1.Out) / $($w2.Code) $($w2.Out)"
    [void](Invoke-Ps (& $sandbox $s.Rollback))
    Check 'Run Script text: detection and rollback parts' ((New-RunScriptText $s 'Detect') -match 'NoLMHash' -and (New-RunScriptText $s 'Rollback') -match 'Restore-RegBackup')

    # 3. Hardening pick-list: one script for the chosen settings.
    $hard = @(Get-HardeningItems $lib)
    Check 'pick-list: CIS registry, audit and service settings' ($hard.Count -ge 200 -and @($hard | Where-Object Audit).Count -ge 30 -and @($hard | Where-Object Service).Count -ge 5)
    $pick = @($hard | Where-Object { $_.Id -in 'cis-no-lm-hash', 'cis-uac-admin-prompt', 'cis-hardened-unc-paths', 'cis-smb1-server', 'cis-restrict-remote-sam' })
    $hd = & $sandbox (New-HardeningScript $pick 'Detect'); $hf = & $sandbox (New-HardeningScript $pick 'Fix'); $hr = & $sandbox (New-HardeningScript $pick 'Rollback')
    $a = Invoke-Ps $hd; $b = Invoke-Ps $hf; $c = Invoke-Ps $hd
    Check 'pick-list: detection lists the settings, the fix sets them' ($a.Code -eq 1 -and $a.Out -match '5 of 5' -and $b.Code -in 0, 3010 -and $b.Out -match '5 setting\(s\) changed' -and $c.Code -eq 0) "$($a.Code) $($a.Out) / $($b.Code) $($b.Out) / $($c.Code) $($c.Out)"
    $g = Invoke-Ps $hr; $h = Invoke-Ps $hd
    Check 'pick-list: rollback puts the old values back' ($g.Code -eq 0 -and $g.Out -match '5 of 5' -and $h.Code -eq 1) "$($g.Out) / $($h.Code)"
    $all = New-HardeningScript $hard 'Fix'
    Check 'pick-list: all settings in one script, small enough for SCCM' ($all.Length -lt 200000 -and -not @(Test-RunScript $all | Where-Object Level -eq 'Error'))
    Check 'pick-list: SCCM gets the combined script as it is (no second wrapper)' ((New-RunScriptText (New-LibScript @{ Name = 'H'; Detect = $hd; Fix = $hf }) 'Fix') -notmatch 'detect\.ps1')
} finally { Remove-Item -LiteralPath 'HKCU:\SOFTWARE\CPT-Test' -Recurse -Force -ErrorAction SilentlyContinue }
Check 'rollback files stayed in the test folder' (-not (Test-Path (Join-Path $env:ProgramData 'CustomizedPatchingTool\rollback\cis-no-lm-hash.json')))

# 4. Read-only diagnostics on this PC.
foreach ($id in 'diag-disk-space', 'diag-uptime', 'diag-pending-reboot', 'diag-schannel', 'diag-installed-software', 'diag-dotnet') {
    $s = @($lib | Where-Object Id -eq $id)[0]
    $r = Invoke-ScriptHere $s.Fix
    Check "diagnostic $id runs (exit 0 or 1, output)" ($r.Code -in 0, 1 -and $r.Out) "$($r.Code) $($r.Out) $($r.Err)"
}
$r = Invoke-ScriptHere (@($lib | Where-Object Id -eq 'cis-no-lm-hash')[0].Detect)
Check 'a CIS detection runs on this PC (read-only)' ($r.Code -in 0, 1) "$($r.Code) $($r.Err)"

# 5. Your own scripts: save, versions, remove, export and import; parameters; safety check.
$mine = New-LibScript @{ Name = 'Restart the print spooler'; Category = 'My scripts'; Fix = "param(`r`n    # Service to restart`r`n    [Parameter(Mandatory = `$true)][string]`$Name = 'Spooler'`r`n)`r`n'restarted'`r`nexit 0"; Source = 'Yours' }
$e1 = Save-UserScript $mine
$e2 = Save-UserScript (New-LibScript @{ Id = $e1.Id; Name = $e1.Name; Category = 'My scripts'; Fix = $mine.Fix + "`r`n# v2"; Version = $e1.Version; Source = 'Yours' })
Check 'save: your script gets an Id and version 2 after a change' ($e1.Id -and $e2.Version -eq 2 -and @(Get-UserScriptVersions $e1.Id).Count -ge 1)
Check 'save: your script is in the library' (@(Get-ScriptLibrary | Where-Object { $_.Id -eq $e1.Id -and $_.Source -like 'Yours*' }).Count -eq 1)
$b2 = Save-UserScript (New-LibScript @{ Id = 'cis-no-lm-hash'; Name = 'My LM hash version'; Category = 'CIS hardening'; Detect = 'exit 0'; Fix = "'x'`r`nexit 0"; Rollback = "'x'`r`nexit 0"; Source = 'Yours' })
Check 'save: changing a built-in script makes your own copy that replaces it' (@(Get-ScriptLibrary | Where-Object Id -eq 'cis-no-lm-hash').Count -eq 1 -and @(Get-ScriptLibrary | Where-Object Id -eq 'cis-no-lm-hash')[0].Name -eq 'My LM hash version' -and $b2.Version -eq 2)
Remove-UserScript 'cis-no-lm-hash'
Check 'remove your copy: the built-in script is back' (@(Get-ScriptLibrary | Where-Object Id -eq 'cis-no-lm-hash')[0].Source -eq 'Built-in')
$back = Restore-UserScriptVersion $e1.Id 1
Check 'versions: an old version comes back as a new version' ($back.Version -eq 3 -and $back.Fix -notmatch '# v2')
$pack = Join-Path $tmp 'pack.json'
$n = Export-ScriptLibrary $pack @($e1.Id)
Remove-UserScript $e1.Id
Check 'remove: gone from the library, kept under versions' (-not @(Get-ScriptLibrary | Where-Object Id -eq $e1.Id).Count -and @(Get-ChildItem (Get-ScriptVersionDir $e1.Id) -Filter 'removed-*').Count -ge 1)
$im = @(Import-ScriptLibrary $pack)
Check 'export and import a script pack' ($n -eq 1 -and @($im | Where-Object { $_ -like 'Imported*' }).Count -eq 1 -and @(Get-ScriptLibrary | Where-Object Id -eq $e1.Id).Count -eq 1) ($im -join ' | ')
$ps1 = Join-Path $tmp 'Clear-Something.ps1'; Set-Content -LiteralPath $ps1 -Value "'cleared'`r`nexit 0" -Encoding ASCII
$im2 = @(Import-ScriptLibrary $ps1)
Check 'import a plain .ps1 file as your script' (@($im2 | Where-Object { $_ -like 'Imported*' }).Count -eq 1) ($im2 -join ' | ')
$pp = @(Get-ScriptParams $mine.Fix)
Check 'parameters read from the script (name, mandatory, help)' ($pp.Count -eq 1 -and $pp[0].Name -eq 'Name' -and $pp[0].Mandatory -and $pp[0].Help -eq 'Service to restart' -and $pp[0].Default -eq 'Spooler')
$tw = Test-RunScript "Write-Host 'x'`r`nRead-Host 'y'"
Check 'safety check warns about Write-Host and Read-Host' (@($tw | Where-Object Level -eq 'Warning').Count -ge 2) (($tw | ForEach-Object Text) -join ' | ')

# 6. SCCM simulated: publish (create + approve) and run, then the results.
$script:Calls = New-Object System.Collections.Generic.List[object]
function Invoke-Sccm($Conn, [scriptblock]$Block, [object[]]$ArgumentList = @()) {
    $a = $ArgumentList[0]; $script:Calls.Add([pscustomobject]@{ Block = $Block; Args = $a })
    if ($Block -eq $script:SccmRunScriptPublishRemote) { return [pscustomobject]@{ Guid = 'G-1'; Name = $a.Name; Approved = [bool]$a.Approve; Messages = @("Script '$($a.Name)' created", 'Approved') } }
    if ($Block -eq $script:SccmRunScriptRunRemote) { return [pscustomobject]@{ OperationId = 16777301; Targets = @($a.Devices).Count; Missing = @() } }
    if ($Block -eq $script:SccmRunScriptStatusRemote) { return @([pscustomobject]@{ Device = 'SRV-01'; ExitCode = 0; Output = 'Not needed'; State = 'Succeeded' }) }
}
$script:Sync = New-PatchSync; $script:LogFile = Join-Path $tmp 'run.log'
$res = Invoke-RunScriptJob $null ([pscustomobject]@{ Name = 'CPT - test'; Text = "'x'"; Approve = $true; Comment = 'test v1'; Run = $true; Collection = ''; Devices = @('SRV-01'); Params = @{ Name = 'Spooler' } })
Check 'SCCM: script created, approved and run on the device' ($res.Publish.Approved -and $res.Run.OperationId -eq 16777301 -and $script:Calls.Count -eq 2 -and $script:Calls[1].Args.Params.Name -eq 'Spooler')
$script:Calls.Clear()
$res2 = $null; try { $res2 = Invoke-RunScriptJob $null ([pscustomobject]@{ Name = 'CPT - test'; Text = "'x'"; Approve = $false; Comment = ''; Run = $true; Collection = ''; Devices = @('SRV-01'); Params = @{} }) } catch { $res2 = $_.Exception.Message }
Check 'SCCM: a script that is not approved does not run' ($res2 -match 'not approved' -and $script:Calls.Count -eq 1)
Add-ScriptRun ([pscustomobject]@{ Started = '2026-12-04 10:00'; Script = 'CPT - test'; Part = 'Fix'; Target = 'SRV-01'; Devices = @('SRV-01'); LibId = 'x'; OperationId = 16777301; Count = 1 })
Check 'run history saved' (@(Read-ScriptRuns).Count -eq 1 -and @(Read-ScriptRuns)[0].OperationId -eq 16777301)

# 7. AI: explain a script / why it failed (free AI first, then the API), simulated; host names and IPs removed.
$ep = New-ExplainPrompt "Get-Service -ComputerName SRV-SQL-01" '1' 'Cannot reach 10.1.2.3 (SRV-SQL-01.corp.local)'
Check 'explain prompt: exit code and output, without IP addresses' ($ep -match 'exit code 1' -and $ep -notmatch '10\.1\.2\.3' -and $ep -match '```fix')
$origAi = (Get-Item function:Invoke-AiVulnFix).ScriptBlock
$script:AiAsked = New-Object System.Collections.Generic.List[string]
Set-Item function:Invoke-AiVulnFix {
    param($Vuln, $Settings, [string]$ApiKey, $Intel = $null)
    $script:AiAsked.Add($Settings.Provider)
    if ($Settings.Provider -eq 'Groq') { throw 'rate limited' }
    ConvertTo-AiFix $Vuln "It fails because the service name is wrong.`n``````fix`nRestart-Service Spooler`nexit 0`n``````" @() 'Gemini' ''
}
$aiS = Get-AiSettings; $aiS.FreeAi = @('Groq', 'Gemini'); $aiS.PaidApi = ''
$help = Invoke-AiScriptHelp $ep $aiS @{ Groq = 'k1'; Gemini = 'k2' }
Check 'AI help: free AI in order (first fails, second answers), text and corrected script' (($script:AiAsked -join ',') -eq 'Groq,Gemini' -and $help.Text -match 'service name is wrong' -and $help.Fix -match 'Restart-Service' -and $help.Source -match 'free AI') "$($script:AiAsked -join ',') / $($help.Source) / $($help.Text)"
Set-Item function:Invoke-AiVulnFix { param($Vuln, $Settings, [string]$ApiKey, $Intel = $null); ConvertTo-AiFix $Vuln "It restarts the spooler. Nothing risky." @() 'Gemini' '' }
$help2 = Invoke-AiScriptHelp (New-ExplainPrompt 'Restart-Service Spooler') $aiS @{ Groq = 'k1'; Gemini = 'k2' }
Check 'AI help: an answer with no code block is still shown (explain)' ($help2.Text -match 'restarts the spooler' -and -not $help2.Fix)
Set-Item function:Invoke-AiVulnFix $origAi

# 8. The window.
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
try { [System.Windows.Forms.Application]::SetUnhandledExceptionMode([System.Windows.Forms.UnhandledExceptionMode]::CatchException) } catch { }
[System.Windows.Forms.Application]::add_ThreadException({ param($s, $e) Check "no error in the window ($($e.Exception.Message))" $false ($e.Exception.ToString()) })
. (Join-Path $root 'PatchingCore.ps1'); . (Join-Path $root 'SccmCore.ps1')
$host1 = New-Object Windows.Forms.Form -Property @{ Size = New-Object Drawing.Size(1100, 900); StartPosition = 'Manual'; Location = New-Object Drawing.Point(-3000, 0); ShowInTaskbar = $false }
$tabs = New-Object Windows.Forms.TabControl -Property @{ Dock = 'Fill' }
$page = New-Object Windows.Forms.TabPage -Property @{ Text = 'SCCM' }
$tabs.TabPages.Add($page); $host1.Controls.Add($tabs)
function Save-Shot($ctl, [string]$name) {
    $bmp = New-Object Drawing.Bitmap($ctl.Width, $ctl.Height)
    $ctl.DrawToBitmap($bmp, (New-Object Drawing.Rectangle(0, 0, $ctl.Width, $ctl.Height)))
    $p = Join-Path $out $name; $bmp.Save($p, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
    Say "screenshot $p"
}
try {
    . (Join-Path $root 'SccmPublisher-GUI.ps1') -HostPage $page
    $script:ScriptLibPath = Join-Path $tmp 'script-library'; $script:ScriptRunsPath = Join-Path $tmp 'script-runs.json'
    $script:AiSettingsPath = Join-Path $tmp 'ai-settings.json'; $script:ClaudeKeyPath = Join-Path $tmp 'claude-api.key'; $script:ClaudeSettingsPath = Join-Path $tmp 'claude-api.json'
    $script:Lists = [pscustomobject]@{ Collections = @('All Systems', 'All Servers'); Apps = @(); DPGroups = @() }
    $script:VulnNoConfirm = $true
    $script:DialogProbe = {
        param($dlg, $name)
        if ($name -ne 'runscripts') { $dlg.Close(); $dlg.Dispose(); return }
        $R = $script:RsDlg
        $dlg.StartPosition = 'Manual'; $dlg.Location = New-Object Drawing.Point(-3000, 0)
        $dlg.Show(); [Windows.Forms.Application]::DoEvents()
        if ($script:RsProbeStage -eq 'prefill') {
            Check 'window opened from a vulnerability: the fix is in the editor' ($R.Name.Text -eq 'From Tenable' -and $R.Box.Detect.Text -eq 'exit 1' -and [string]$R.ECat.SelectedItem -eq 'Vulnerability fix' -and $R.Status.Text -match 'Vulnerabilities window')
            $dlg.Close(); $dlg.Dispose(); return
        }
        if ($script:RsProbeStage -eq 'tab') {
            Check 'window opened on the pick-list tab' ($R.Tabs.SelectedIndex -eq 3)
            $dlg.Close(); $dlg.Dispose(); return
        }
        Check 'window: the library is listed' ($R.Lv.Items.Count -ge 350 -and $R.Count.Text -match 'scripts') "$($R.Lv.Items.Count) $($R.Count.Text)"
        $R.Search.Text = 'Terrapin'; [Windows.Forms.Application]::DoEvents()
        Check 'window: search finds the Tenable name' ($R.Lv.Items.Count -eq 1 -and $R.Lv.Items[0].SubItems[2].Text -eq '187315')
        $R.Lv.Items[0].Selected = $true; [Windows.Forms.Application]::DoEvents()
        Check 'window: the editor shows fix, detection and rollback' ($R.Name.Text -like 'SSH Terrapin*' -and $R.Box.Fix.Text -match 'sshd_config' -and $R.Box.Detect.Text -and $R.Box.Rollback.Text)
        Save-Shot $dlg 'scripts-library.png'
        $R.Search.Text = ''; $R.Cat.SelectedItem = 'Maintenance'; [Windows.Forms.Application]::DoEvents()
        $it = @($R.Lv.Items | Where-Object { $_.Tag.Id -eq 'maint-restart-service' })[0]; $it.Selected = $true; [Windows.Forms.Application]::DoEvents()
        Check 'window: parameters of the script in the grid' ($R.Params.Rows.Count -eq 1 -and [string]$R.Params.Rows[0].Cells['Name'].Value -eq 'Name')
        $R.New.PerformClick(); [Windows.Forms.Application]::DoEvents()
        $R.Name.Text = 'My check'; $R.Box.Fix.Text = "'hello'`r`nexit 0"; $R.ReadOnly.Checked = $true
        $R.Save.PerformClick(); [Windows.Forms.Application]::DoEvents()
        Check 'window: New script + Save to my library' (@(Get-UserScripts | Where-Object Name -eq 'My check').Count -eq 1 -and $R.Status.Text -match 'Saved') $R.Status.Text
        $R.TestHere.PerformClick(); [Windows.Forms.Application]::DoEvents()
        Check 'window: a read-only script runs on this PC' ($R.Status.Text -match 'exit 0' -and $R.Status.Text -match 'hello') $R.Status.Text
        $cut = @(@($R.Check, $R.TestHere, $R.Save, $R.Versions, $R.Remove, $R.Explain, $R.Publish, $R.Run) | Where-Object { $_.PreferredSize.Width -gt $_.Width + 2 } | ForEach-Object Text)
        Check 'window: buttons show their whole text' (-not $cut) ($cut -join ', ')
        # tab 4: hardening pick-list
        $R.Tabs.SelectedIndex = 3; [Windows.Forms.Application]::DoEvents()
        Check 'pick-list tab: CIS settings listed' ($R.HLv.Items.Count -ge 200) "$($R.HLv.Items.Count)"
        $R.HLevel.SelectedIndex = 2; [Windows.Forms.Application]::DoEvents()
        Check 'pick-list tab: filter Level 2' ($R.HLv.Items.Count -ge 10 -and @($R.HLv.Items | Where-Object { $_.SubItems[1].Text -ne '2' }).Count -eq 0)
        $R.HLevel.SelectedIndex = 0; $R.HSearch.Text = 'LAN Manager'; [Windows.Forms.Application]::DoEvents()
        foreach ($i in $R.HLv.Items) { $i.Checked = $true }
        $R.HSearch.Text = 'Audit Logon'; [Windows.Forms.Application]::DoEvents()
        foreach ($i in $R.HLv.Items) { $i.Checked = $true }
        $R.HSearch.Text = ''; [Windows.Forms.Application]::DoEvents()
        $nt = $R.HChecked.Count
        Check 'pick-list tab: ticks are kept when the filter changes' ($nt -ge 3 -and @($R.HLv.Items | Where-Object Checked).Count -eq $nt) "$nt"
        $R.HCheck.PerformClick(); [Windows.Forms.Application]::DoEvents()
        Check 'pick-list tab: Check on this PC marks each ticked setting' (@($R.HLv.Items | Where-Object { $_.Checked -and $_.SubItems[5].Text -in 'OK', 'Not set' }).Count -eq $nt) $R.HStatus.Text
        Save-Shot $dlg 'scripts-hardening.png'
        $R.HBuild.PerformClick(); [Windows.Forms.Application]::DoEvents()
        Check 'pick-list tab: one script opened in tab 1' ($R.Tabs.SelectedIndex -eq 0 -and $R.Name.Text -like "Hardening: $nt CIS*" -and $R.Box.Fix.Text -match 'Hardening pick-list - Fix' -and $R.Box.Rollback.Text -match 'Rollback')
        # tab 3: results with SCCM simulated
        $R.Tabs.SelectedIndex = 2; [Windows.Forms.Application]::DoEvents()
        Check 'results tab: the run history is listed' ($R.Runs.Items.Count -ge 1)
        Save-Shot $dlg 'scripts-results.png'
        $dlg.Close(); $dlg.Dispose()
    }
    $script:RsProbeStage = 'full'; Show-RunScriptsDialog
    $script:RsProbeStage = 'prefill'; Show-RunScriptsDialog @{ Name = 'From Tenable'; Category = 'Vulnerability fix'; Fix = "'fixed'`r`nexit 0"; Detect = "exit 1"; Rollback = "exit 0" }
    $script:RsProbeStage = 'tab'; Show-RunScriptsDialog @{ Tab = 3 }
} catch {
    $script:fail++; Say "FAIL  GUI: $($_.Exception.Message) at $($_.InvocationInfo.ScriptName):$($_.InvocationInfo.ScriptLineNumber)"
} finally { try { $host1.Close() } catch { } }

} catch {
    $script:fail++; Say "FAIL  stopped: $($_.Exception.Message) at $($_.InvocationInfo.ScriptName):$($_.InvocationInfo.ScriptLineNumber)"
} finally {
    Remove-Item -LiteralPath 'HKCU:\SOFTWARE\CPT-Test' -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
Say ''
Say $(if ($fail) { "RESULT: $fail check(s) failed" } else { 'RESULT: all checks passed' })
$log | Set-Content -LiteralPath (Join-Path $out 'scripts-results.txt') -Encoding UTF8
exit [int]($fail -gt 0)
