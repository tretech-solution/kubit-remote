# KuBIT VPN (Phase 24): fetches the Wintun driver DLL that ships next to KuBIT-Remote.exe.
# The DLL is used only if its Authenticode signature is valid and from WireGuard LLC, so KuBIT
# never ships or loads a driver it did not get from WireGuard. Prints the DLL's path last.
param(
    [Parameter(Mandatory = $true)] [string] $OutDir
)
$ErrorActionPreference = 'Stop'
$version = '0.14.1'
$work = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$zip = Join-Path $work "wintun-$version.zip"
Invoke-WebRequest -Uri "https://www.wintun.net/builds/wintun-$version.zip" -OutFile $zip
Write-Output ("wintun-{0}.zip sha256 {1}" -f $version, (Get-FileHash $zip -Algorithm SHA256).Hash)
$extracted = Join-Path $work "wintun-$version"
Expand-Archive -Path $zip -DestinationPath $extracted -Force
$dll = Join-Path $extracted 'wintun\bin\amd64\wintun.dll'
$sig = Get-AuthenticodeSignature $dll
$signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' }
if ($sig.Status -ne 'Valid' -or $signer -notmatch 'WireGuard LLC') {
    throw "wintun.dll is not validly signed by WireGuard LLC: $($sig.Status) '$signer'"
}
Write-Output "wintun.dll signed by: $signer"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Copy-Item $dll $OutDir -Force
$license = Join-Path $extracted 'wintun\LICENSE.txt'
if (Test-Path $license) {
    Copy-Item $license (Join-Path $OutDir 'wintun-LICENSE.txt') -Force
}
(Resolve-Path (Join-Path $OutDir 'wintun.dll')).Path
