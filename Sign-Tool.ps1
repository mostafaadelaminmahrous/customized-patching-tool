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
#>
param(
    [string]$Thumbprint,
    [string]$TimestampServer = 'http://timestamp.digicert.com',   # keeps signatures valid after the certificate expires; '' = none
    [switch]$Verify,
    [string]$Folder = $PSScriptRoot
)
$ErrorActionPreference = 'Stop'
$files = @(Get-ChildItem -LiteralPath $Folder -File | Where-Object { $_.Extension -in '.ps1', '.psm1', '.psd1', '.exe' } | Sort-Object Name)

function Show-Status {
    $files | ForEach-Object {
        $s = Get-AuthenticodeSignature -FilePath $_.FullName
        [pscustomobject]@{ File = $_.Name; Status = $s.Status; SignedBy = $(if ($s.SignerCertificate) { ($s.SignerCertificate.Subject -split ',')[0] } else { '' })
            Timestamped = [bool]$s.TimeStamperCertificate }
    } | Format-Table -AutoSize | Out-String | Write-Host
}

if ($Verify) { Show-Status; return }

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
Write-Host 'After signing, IT can set the execution policy to AllSigned for this tool (and remove -ExecutionPolicy Bypass from the .cmd files).'
