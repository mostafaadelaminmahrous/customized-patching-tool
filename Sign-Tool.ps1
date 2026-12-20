<#
.SYNOPSIS
    Signs the Customized Patching Tool's scripts and programs with your company's code-signing
    certificate, or shows whether they are signed.

.DESCRIPTION
    Signed files let IT run the tool with the execution policy AllSigned or RemoteSigned instead of
    Bypass, and prove the files were not changed after signing. Run it once after each new version
    of the tool is copied in (any change to a file breaks its signature).

    The certificate must be a code-signing certificate with its private key, in your personal store
    (Cert:\CurrentUser\My) or the computer store (Cert:\LocalMachine\My), usually issued by your
    company's certificate authority. It must also be trusted on the machines that run the tool
    (Trusted Publishers, normally pushed by group policy).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File Sign-Tool.ps1
    Signs every .ps1 and .exe in this folder with the only code-signing certificate found
    (or lists them when there are several, so you can pick one with -Thumbprint).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File Sign-Tool.ps1 -Thumbprint 1A2B3C... -TimestampServer http://timestamp.digicert.com

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File Sign-Tool.ps1 -Verify
    Shows the signature status of every file, signs nothing.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File Sign-Tool.ps1 -Msi E:\Build\CustomizedPatchingTool.msi -Thumbprint 1A2B3C...
    Signs the MSI (after it was built from the signed files) with signtool.exe of the Windows SDK.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File Sign-Tool.ps1 -LaunchMode Bypass
    How the tool starts PowerShell on this PC: Auto (default: no -ExecutionPolicy Bypass when the tool is
    signed and the execution policy runs signed scripts), Signed (never Bypass) or Bypass (always).
    Saved in %ProgramData%\CustomizedPatchingTool\launch-mode.txt (needs write access there).
#>
param(
    [string]$Thumbprint,
    [string]$TimestampServer = 'http://timestamp.digicert.com',   # keeps signatures valid after the certificate expires; '' = none
    [switch]$Verify,
    [string]$Folder = $PSScriptRoot,
    [string]$Msi,
    [ValidateSet('', 'Auto', 'Signed', 'Bypass')][string]$LaunchMode = ''
)
$ErrorActionPreference = 'Stop'
if ($LaunchMode) {
    . (Join-Path $PSScriptRoot 'ToolHost.ps1')
    Set-CptLaunchMode $LaunchMode
    Write-Host "Launch mode on this PC: $LaunchMode  ($(Join-Path (Get-CptDataFolder) 'launch-mode.txt'))" -ForegroundColor Green
    return
}
# The scripts, the launchers (.exe) and the native helper (CptNative.dll). The .cmd files cannot be signed.
$files = @(Get-ChildItem -LiteralPath $Folder -File | Where-Object { $_.Extension -in '.ps1', '.psm1', '.psd1', '.exe', '.dll' } | Sort-Object Name)

function Show-Status {
    $files | ForEach-Object {
        $s = Get-AuthenticodeSignature -FilePath $_.FullName
        [pscustomobject]@{ File = $_.Name; Status = $s.Status; SignedBy = $(if ($s.SignerCertificate) { ($s.SignerCertificate.Subject -split ',')[0] } else { '' })
            Timestamped = [bool]$s.TimeStamperCertificate }
    } | Format-Table -AutoSize | Out-String | Write-Host
}

if ($Verify) {
    Show-Status
    if ($Msi) { $s = Get-AuthenticodeSignature -FilePath $Msi; Write-Host ("{0}: {1} {2}" -f (Split-Path $Msi -Leaf), $s.Status, $(if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { '' })) }
    return
}

$certs = @(Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert -ErrorAction SilentlyContinue |
    Where-Object { $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) })
if ($Thumbprint) { $certs = @($certs | Where-Object { $_.Thumbprint -eq ($Thumbprint -replace '\s', '').ToUpper() }) }
if (-not $certs) { throw 'No valid code-signing certificate with a private key was found (Cert:\CurrentUser\My or Cert:\LocalMachine\My). Ask your PKI team for one, or pass -Thumbprint.' }
if ($certs.Count -gt 1) {
    Write-Host 'Several code-signing certificates were found. Run again with -Thumbprint <one of these>:' -ForegroundColor Yellow
    $certs | Select-Object Thumbprint, Subject, NotAfter | Format-Table -AutoSize | Out-String | Write-Host
    return
}
$cert = $certs[0]
if ($Msi) {
    # The MSI is signed last, with signtool.exe (Windows SDK, "Signing Tools for Desktop Apps").
    $st = @(Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName)
    if (-not $st) { $c = Get-Command signtool.exe -ErrorAction SilentlyContinue; if ($c) { $st = @($c.Source) } }
    if (-not $st) { throw 'signtool.exe was not found. Install the Windows SDK (only "Signing Tools for Desktop Apps" is needed).' }
    $a = @('sign', '/fd', 'SHA256', '/sha1', $cert.Thumbprint, '/d', 'Customized Patching Tool')
    if ($TimestampServer) { $a += '/tr', $TimestampServer, '/td', 'SHA256' }
    & $st[0] @($a + $Msi)
    if ($LASTEXITCODE) { throw "signtool could not sign $Msi (exit $LASTEXITCODE)." }
    & $st[0] verify /pa $Msi
    return
}
Write-Host "Signing $($files.Count) file(s) with: $($cert.Subject) (valid until $($cert.NotAfter.ToString('yyyy-MM-dd')))"
$failed = 0
foreach ($f in $files) {
    $p = @{ FilePath = $f.FullName; Certificate = $cert; HashAlgorithm = 'SHA256' }
    if ($TimestampServer) { $p.TimestampServer = $TimestampServer }
    $r = Set-AuthenticodeSignature @p
    $ok = $r.Status -eq 'Valid'
    if (-not $ok) { $failed++ }
    Write-Host ('{0,-34} {1}' -f $f.Name, $r.Status) -ForegroundColor $(if ($ok) { 'Green' } else { 'Red' })
}
Write-Host ''
if ($failed) { Write-Host "$failed file(s) could not be signed (see above). A status of UnknownError usually means the certificate's chain is not trusted on this PC." -ForegroundColor Red; exit 1 }
Write-Host 'Done. The .cmd launchers cannot be signed (Windows does not support it); they only start the signed scripts.' -ForegroundColor Green
Write-Host 'Next: build the MSI from these signed files, then sign it: Sign-Tool.ps1 -Msi <path to the .msi>.'
Write-Host 'With the execution policy AllSigned or RemoteSigned (group policy), the signed tool starts without -ExecutionPolicy Bypass (launch mode Auto).'
