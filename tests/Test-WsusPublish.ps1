# Test-WsusPublish.ps1 - publishes real installers into a real WSUS on this machine with the tool's own code, then lets
# Windows Update find and install them. For a throw-away Windows Server only (the GitHub runner): it installs the WSUS
# role, points Windows Update at it and trusts a test certificate.
param([switch]$Yes)
$ErrorActionPreference = 'Stop'
if (-not $Yes -and $env:GITHUB_ACTIONS -ne 'true') { Write-Host 'This changes Windows Update on this machine. Run it only on a test server, with -Yes.'; exit 2 }
$env:CPT_DATA = Join-Path $env:TEMP "cpt-data-wsus-$PID"
$root = Split-Path -Parent $PSScriptRoot
$fail = 0
function Check([string]$Name, [bool]$Ok, [string]$Detail = '') { if ($Ok) { Write-Host "PASS  $Name" } else { $script:fail++; Write-Host "FAIL  $Name  $Detail" } }
$work = Join-Path $env:TEMP 'cpt-wsus'; New-Item -ItemType Directory -Force -Path $work | Out-Null

Write-Host "$([Environment]::OSVersion.VersionString), PowerShell $($PSVersionTable.PSVersion)"
$f = Install-WindowsFeature UpdateServices -IncludeManagementTools
Write-Host "WSUS role: $($f.ExitCode), success $($f.Success)"
& "$env:ProgramFiles\Update Services\Tools\WsusUtil.exe" postinstall CONTENT_DIR=C:\WSUS | Select-Object -Last 3 | Out-Host
[void][Reflection.Assembly]::LoadWithPartialName('Microsoft.UpdateServices.Administration')
$w = [Microsoft.UpdateServices.Administration.AdminProxy]::GetUpdateServer()
$conf = $w.GetConfiguration(); $conf.AllUpdateLanguagesEnabled = $false; $conf.SetEnabledUpdateLanguages('en'); $conf.TargetingMode = 'Server'; $conf.Save()

. (Join-Path $root 'PatchingCore.ps1'); . (Join-Path $root 'SccmCore.ps1')
$script:Sync = New-PatchSync
$local = [pscustomobject]@{ Mode = 'Local'; Session = $null; Own = $false; Server = $env:COMPUTERNAME }
$i = Invoke-Wsus $local $script:WsusInfoRemote
Check 'info: WSUS answers, no signing certificate yet' ($i.Version -and -not $i.Cert) "$($i | Out-String)"

# A signing certificate, as SCCM makes one.
$c = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=CPT WSUS test' -CertStoreLocation Cert:\LocalMachine\My -KeyExportPolicy Exportable -KeyLength 2048 -HashAlgorithm SHA256
$pfx = Join-Path $work 'sign.pfx'; $cer = Join-Path $work 'sign.cer'
Export-PfxCertificate -Cert $c -FilePath $pfx -Password (ConvertTo-SecureString 'x' -AsPlainText -Force) | Out-Null; Export-Certificate -Cert $c -FilePath $cer | Out-Null
$conf.SetSigningCertificate($pfx, 'x'); for ($n = 1; ; $n++) { try { $conf.Save(); break } catch { if ($n -ge 24) { throw }; Start-Sleep 5 } }
Write-Host "      Cert:\LocalMachine\WSUS: $((Get-ChildItem Cert:\LocalMachine\WSUS -ErrorAction SilentlyContinue | ForEach-Object Subject) -join ', ')"
foreach ($s in 'Root', 'TrustedPublisher') { Import-Certificate -FilePath $cer -CertStoreLocation "Cert:\LocalMachine\$s" | Out-Null }
$i = Invoke-Wsus $local $script:WsusInfoRemote
Check 'info: signing certificate found and trusted' ($i.Cert -eq 'CN=CPT WSUS test' -and $i.CertTrusted) "$($i | Out-String)"

# An EXE installer that writes its Programs and Features entry, and 7-Zip's real MSI.
$csc = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
Set-Content (Join-Path $work 's.cs') 'class P { static int Main(string[] a) { if (a.Length == 0 || a[0] != "/S") return 5; using (var k = Microsoft.Win32.Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CptSample")) { k.SetValue("DisplayName", "CPT Sample App 2.0"); k.SetValue("DisplayVersion", "2.0.0"); } return 3010; } }'
& $csc /nologo /platform:x64 "/out:$work\sample.exe" "$work\s.cs"
$dl = Join-Path $work 'downloads'
function New-Sample([string]$Ver) { [pscustomobject]@{ Key = 'cat:CPT.Sample'; Name = 'CPT Sample App'; Publisher = 'Test & Co'; Version = $Ver; File = "$work\sample.exe"; FileName = 'sample.exe'; Type = 'Exe'; Arguments = '/S'; X64 = $true
    Rule = @{ Kind = 'Arp'; Name = 'CPT Sample App'; Match = 'BeginsWith'; Version = (ConvertTo-UpdateVersion $Ver) } } }
New-Item -ItemType Directory -Force -Path "$dl\7Zip" | Out-Null
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
Invoke-WebRequest 'https://github.com/ip7z/7zip/releases/download/24.08/7z2408-x64.msi' -OutFile "$work\7z2408-x64.msi" -UseBasicParsing
Invoke-WebRequest 'https://github.com/ip7z/7zip/releases/download/24.09/7z2409-x64.msi' -OutFile "$dl\7Zip\7z2409-x64.msi" -UseBasicParsing
[pscustomobject]@{ '7Zip' = [pscustomobject]@{ Version = '24.09' } } | ConvertTo-Json | Set-Content "$dl\versions.json"
$ids = @{}
foreach ($t in @{ N = 'EXE 1.9'; P = (New-Sample '1.9') }, @{ N = 'EXE 2.0'; P = (New-Sample '2.0') }, @{ N = '7-Zip MSI'; P = (Get-UpdatePackage $dl '7Zip') }) {
    try { $r = Publish-WsusPackage $local $t.P 'Security Updates' 'Important'; $ids[$t.N] = $r.Id; Check "publish $($t.N)" ($r.Status -eq 'Published into WSUS') $r.Status; Write-Host "      $($r.Id) $($r.Note)" }
    catch { Check "publish $($t.N)" $false "$_ at $($_.InvocationInfo.PositionMessage) $($_.ScriptStackTrace)" }
}
# A control: rules that are true on every 64-bit computer. If this one is not offered, the scan itself does not work here.
function New-UpdateRulesControl { [pscustomobject]@{ Installed = '<lar:Not><bar:Processor Architecture="9"/></lar:Not>'; Installable = '<bar:Processor Architecture="9"/>' } }
$real = ${function:New-UpdateRules}; ${function:New-UpdateRules} = ${function:New-UpdateRulesControl}
$ctl = New-Sample '9.0'; $ctl.Key = 'control'; $ctl.Name = 'CPT Control'
$ids['Control'] = (Publish-WsusPackage $local $ctl 'Updates' 'Important').Id; ${function:New-UpdateRules} = $real
# PROBE: which rule form does Windows Update understand?
$un = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; $T = 'Key="HKEY_LOOP_TARGET" Subkey="\"'; $H = "Key=`"HKEY_LOCAL_MACHINE`" Subkey=`"$un\CptSample`""
$loop = { param($in, $x = '') "<bar:RegKeyLoop Key=`"HKEY_LOCAL_MACHINE`" Subkey=`"$un`"$x TrueIf=`"Any`">$in</bar:RegKeyLoop>" }
$nm = { param($k, $c = 'BeginsWith', $d = 'CPT Sample App') "<bar:RegSz $k Value=`"DisplayName`" Comparison=`"$c`" Data=`"$d`"/>" }
$vr = { param($k) "<bar:RegSzToVersion $k Value=`"DisplayVersion`" Comparison=`"LessThan`" Data=`"2.0.0.0`"/>" }
$tru = '<bar:Processor Architecture="9"/>'; $fal = "<lar:Not>$tru</lar:Not>"; $full = & $real (New-Sample '2.0'); $un32 = 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
$T32 = "$T RegType32=`"true`""; $x32 = ' RegType32="true"'
$ge = { param($k) "<bar:RegSzToVersion $k Value=`"DisplayVersion`" Comparison=`"GreaterThanOrEqualTo`" Data=`"2.0.0.0`"/>" }
$script:Probe = [ordered]@{
    Q01fullInstallable = @($fal, $full.Installable); Q02fullInstalled = @($full.Installed, $tru); Q03security = @($fal, $tru, 'Security Updates')
    Q04loop32child32 = @($fal, (& $loop (& $nm $T32) $x32)); Q05wowPath = @($fal, ((& $loop (& $nm $T)).Replace($un, $un32))); Q06direct32 = @($fal, (& $nm "$H$x32"))
    Q07directWow = @($fal, (& $nm "Key=`"HKEY_LOCAL_MACHINE`" Subkey=`"$un32\CptSample`"")); Q08loop32 = @($fal, (& $loop (& $nm $T) $x32))
    Q09installed64 = @((& $loop "<lar:And>$(& $nm $T)$(& $ge $T)</lar:And>"), $tru); Q10installedVersionOnly = @((& $ge $H), $tru); Q11installedOr = @("<lar:Or>$(& $loop "<lar:And>$(& $nm $T)$(& $ge $T)</lar:And>")</lar:Or>", $tru)
    Q12both64 = @((& $loop "<lar:And>$(& $nm $T)$(& $ge $T)</lar:And>"), (& $loop "<lar:And>$(& $nm $T)$(& $vr $T)</lar:And>"))
}
foreach ($k in @($Probe.Keys)) {
    $script:ProbeRule = $Probe[$k]; ${function:New-UpdateRules} = { [pscustomobject]@{ Installed = $script:ProbeRule[0]; Installable = $script:ProbeRule[1] } }
    $q = New-Sample '9.0'; $q.Key = $k; $q.Name = $k; try { $ids[$k] = (Publish-WsusPackage $local $q $(if ($Probe[$k][2]) { $Probe[$k][2] } else { 'Updates' }) 'Important').Id } catch { Write-Host "      $($k): $_" }
}
${function:New-UpdateRules} = $real
if ($ids['EXE 2.0']) { Check 'publish again: found, not published twice' ((Publish-WsusPackage $local (New-Sample '2.0') 'Security Updates' 'Important').Status -eq 'Already in WSUS') }
$get = { param($id) $w.GetUpdate((New-Object Microsoft.UpdateServices.Administration.UpdateRevisionId ([guid]$id))) }
if ($ids.Count -lt 4) { Write-Host 'Not all packages were published: the rest cannot be checked.'; exit 1 }
$u = & $get $ids['EXE 2.0']
$u | Select-Object Title, UpdateSource, UpdateClassificationTitle, MsrcSeverity, State, IsSuperseded, HasSupersededUpdates | Format-List | Out-String | Write-Host
Check 'WSUS: title, vendor, product and classification' ($u.Title -eq 'CPT Sample App 2.0 (x64)' -and @($u.CompanyTitles)[0] -eq $script:SwUpdVendor -and @($u.ProductTitles)[0] -eq $script:SwUpdProduct -and $u.UpdateClassificationTitle -eq 'Security Updates')
Check 'WSUS: 2.0 supersedes 1.9' ((& $get $ids['EXE 1.9']).IsSuperseded)
Check 'working folder removed' (-not @(Get-ChildItem "$env:ProgramData\CustomizedPatchingTool-WSUS" -ErrorAction SilentlyContinue).Count)

# Windows Update on this machine: older versions installed -> the updates are offered and install.
$pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
New-Item "$pol\AU" -Force | Out-Null
$url = "http://$($env:COMPUTERNAME):8530"
Set-ItemProperty $pol WUServer $url; Set-ItemProperty $pol WUStatusServer $url; Set-ItemProperty $pol UpdateServiceUrlAlternate ''
Set-ItemProperty $pol AcceptTrustedPublisherCerts 1 -Type DWord; Set-ItemProperty $pol DoNotConnectToWindowsUpdateInternetLocations 1 -Type DWord
Set-ItemProperty "$pol\AU" UseWUServer 1 -Type DWord; Set-ItemProperty "$pol\AU" NoAutoUpdate 1 -Type DWord
Set-Service wuauserv -StartupType Manual; Restart-Service wuauserv -Force
$all = $w.GetComputerTargetGroups() | Where-Object Name -eq 'All Computers'
foreach ($id in $ids.Values) { [void](& $get $id).Approve('Install', $all) }
$session = New-Object -ComObject Microsoft.Update.Session; $searcher = $session.CreateUpdateSearcher(); $searcher.ServerSelection = 1
$scan = { param($q) for ($n = 1; $n -le 6; $n++) { try { return , @($searcher.Search($q).Updates | ForEach-Object { $_ }) } catch { Write-Host "      scan $($n): $($_.Exception.Message)"; Start-Sleep 20 } }; , @() }
function Show-ScanState {
    foreach ($q in 'IsInstalled=0', 'IsInstalled=1', 'IsInstalled=0 and IsHidden=1') { try { $x = $searcher.Search($q); Write-Host "      search '$q': result $($x.ResultCode), $($x.Updates.Count) update(s), warnings $($x.Warnings.Count)" } catch { Write-Host "      search '$q': $($_.Exception.Message)" } }
    foreach ($c in @($w.GetComputerTargets())) { Write-Host "      WSUS client $($c.FullDomainName): sync $($c.LastSyncTime) $($c.LastSyncResult), reported $($c.LastReportedStatusTime)" }
    foreach ($k in @($ids.Keys)) { $x = & $get $ids[$k]; Write-Host "      $k approved $($x.IsApproved), state $($x.State), publication $($x.PublicationState), approvals $(@($x.GetUpdateApprovals() | ForEach-Object { "$($_.Action)/$($_.State)" }) -join ',')" }
    try { Get-WindowsUpdateLog -LogPath "$work\wu.log" -ErrorAction Stop | Out-Null; Get-Content "$work\wu.log" | Where-Object { $_ -match 'Agent|ProtocolTalker|EEHandler|DetectionHandler|rror|0x8' } | Select-Object -Last 150 | ForEach-Object { Write-Host "      WU $_" } } catch { Write-Host "      WU log: $_" }
}
$arp = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CptSample'
# The runner comes with a newer 7-Zip: remove it, or 24.09 would (rightly) count as installed.
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -like '7-Zip*' | ForEach-Object {
    if ($_.PSChildName -like '{*') { Start-Process msiexec.exe "/x $($_.PSChildName) /qn" -Wait } else { Start-Process ($_.UninstallString -replace '"', '') '/S' -Wait; Start-Sleep 5 }
}
$z0 = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -like '7-Zip*'); Write-Host "      7-Zip before: $(($z0 | ForEach-Object { "$($_.DisplayName) $($_.DisplayVersion)" }) -join '; ')"
$r = & $scan 'IsInstalled=0'
Write-Host "      offered: $(($r | ForEach-Object Title) -join ' | ')"
$control = [bool]@($r | Where-Object Title -like 'CPT Control*').Count
Check 'control: Windows Update offers updates from this WSUS' $control
if (-not $control) { Show-ScanState }
Check 'not offered: the sample application is not on the device' (-not @($r | Where-Object { $_.Title -like 'CPT Sample*' }).Count)
foreach ($hive in 'SOFTWARE', 'SOFTWARE\WOW6432Node') {
    $k = "HKLM:\$hive\Microsoft\Windows\CurrentVersion\Uninstall\CptSample"
    New-Item $k -Force | Out-Null; Set-ItemProperty $k DisplayName 'CPT Sample App 1.5'; Set-ItemProperty $k DisplayVersion '1.5.0'
    $r = & $scan 'IsInstalled=0'
    Write-Host "      PROBE $($hive): $(($r | ForEach-Object Title | Sort-Object) -join ' | ')"
    Check "offered: version 1.5 in $hive" (@($r | Where-Object Title -eq 'CPT Sample App 2.0 (x64)').Count -eq 1) (($r | ForEach-Object Title) -join ' | ')
    if ($hive -notlike '*WOW*') { Show-ScanState }
    if ($hive -like '*WOW*') { Remove-Item $k -Force } elseif (Test-Path $k) { Remove-Item $k -Force }
}
Start-Process msiexec.exe "/i `"$work\7z2408-x64.msi`" /qn" -Wait
New-Item $arp -Force | Out-Null; Set-ItemProperty $arp DisplayName 'CPT Sample App 1.5'; Set-ItemProperty $arp DisplayVersion '1.5.0'
$r = & $scan 'IsInstalled=0'
Write-Host "      offered: $(($r | ForEach-Object Title) -join ' | ')"
Check 'offered: 7-Zip 24.08 gets 24.09' (@($r | Where-Object { $_.Title -like '7-Zip 24.09*' }).Count -eq 1)
$coll = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($x in $r) { if ($x.Title -like 'CPT Sample*' -or $x.Title -like '7-Zip*') { [void]$coll.Add($x) } }
if ($coll.Count) {
    $d = $session.CreateUpdateDownloader(); $d.Updates = $coll; $dr = $d.Download(); Write-Host "      download result $($dr.ResultCode) 0x$('{0:X8}' -f $dr.HResult)"
    $n = $session.CreateUpdateInstaller(); $n.Updates = $coll; $ir = $n.Install(); Write-Host "      install result $($ir.ResultCode) 0x$('{0:X8}' -f $ir.HResult), reboot $($ir.RebootRequired)"
    for ($q = 0; $q -lt $coll.Count; $q++) { Write-Host "      $($coll.Item($q).Title): $($ir.GetUpdateResult($q).ResultCode) 0x$('{0:X8}' -f $ir.GetUpdateResult($q).HResult)" }
}
Check 'installed: the sample is 2.0.0 (silent switch passed, 3010 counts as success)' ((Get-ItemProperty $arp -ErrorAction SilentlyContinue).DisplayVersion -eq '2.0.0')
$z = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object DisplayName -like '7-Zip*')
Check 'installed: 7-Zip is 24.09' (@($z | Where-Object { $_.DisplayVersion -like '24.09*' }).Count -ge 1) (($z | ForEach-Object DisplayVersion) -join ', ')
$r = & $scan 'IsInstalled=0'
Check 'not offered any more after the install' (-not @($r | Where-Object { $_.Title -like 'CPT Sample*' -or $_.Title -like '7-Zip*' }).Count) (($r | ForEach-Object Title) -join ' | ')

# Microsoft Update Catalog import: a small Microsoft update by its catalog ID.
try {
    $m = Find-CatalogUpdate 'Windows Malicious Software Removal Tool x64' @('Malicious Software Removal Tool x64 - v') @()
    Write-Host "      catalog: $($m.Id) $($m.Title)"
    $im = @(Invoke-Wsus $local $script:WsusImportRemote @(,@{ Ids = @($m.Id) }))[0]
    Check 'import: a Microsoft update by its catalog ID' ($im.Ok -and $im.Products.Count -and $im.Classification) "$($im | Out-String)"
    Write-Host "      $($im.Status): $($im.Title) / $($im.Products -join ', ') / $($im.Classification)"
} catch { Check 'import: a Microsoft update by its catalog ID' $false "$_" }
Write-Host "$fail failed"
exit $(if ($fail) { 1 } else { 0 })
