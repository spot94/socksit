<#
.SYNOPSIS
  Downloads the pinned sing-box engine into assets/bin so it does not have to be
  committed to git. Run once after cloning (and whenever assets/bin/VERSION bumps).

.DESCRIPTION
  Reads the pinned version from assets/bin/VERSION (SINGBOX_VERSION=x.y.z),
  fetches the official windows-amd64 release from GitHub, verifies it, and
  extracts sing-box.exe + its LICENSE into assets/bin/.

  SocksIt's generated config uses only the socks outbound + TUN + fake-ip, so it
  does NOT need libcronet.dll (that ships only with special cronet/uTLS builds).
  If your engine build requires it, place libcronet.dll in assets/bin/ manually.

.EXAMPLE
  pwsh -File build/fetch-engine.ps1
#>
[CmdletBinding()]
param(
    [string]$Version, # override the pinned version if set
    [string]$ExpectedSHA256 # required when overriding the pinned version
)
$ErrorActionPreference = 'Stop'

$root    = Split-Path -Parent $PSScriptRoot
$binDir  = Join-Path $root 'assets/bin'
$verFile = Join-Path $binDir 'VERSION'

if (-not $Version) {
    if (-not (Test-Path $verFile)) { throw "VERSION file not found at $verFile" }
    $line = (Get-Content $verFile | Where-Object { $_ -match 'SINGBOX_VERSION=' } | Select-Object -First 1)
    if (-not $line) { throw "SINGBOX_VERSION not found in $verFile" }
    $Version = ($line -split '=', 2)[1].Trim()
}
if (-not $Version) { throw "could not determine sing-box version" }

# The runtime downloader pins this exact upstream executable. Keep the build
# input on the same trust anchor before copying it into a release artifact.
$pinSource = Join-Path $root 'internal/enginedl/enginedl.go'
$pinnedVersion = (Get-Content $verFile | Where-Object { $_ -match '^SINGBOX_VERSION=' } | Select-Object -First 1) -replace '^SINGBOX_VERSION=', ''
if (-not $ExpectedSHA256) {
    if ($Version -ne $pinnedVersion.Trim()) {
        throw 'An overridden -Version requires -ExpectedSHA256 for that executable.'
    }
    $pin = Select-String -Path $pinSource -Pattern '^\s*SHA256\s*=\s*"([a-fA-F0-9]{64})"' | Select-Object -First 1
    if (-not $pin) { throw "Pinned engine SHA256 was not found in $pinSource" }
    $ExpectedSHA256 = $pin.Matches[0].Groups[1].Value
}
if ($ExpectedSHA256 -notmatch '^[a-fA-F0-9]{64}$') { throw 'ExpectedSHA256 must be a 64-character hex digest' }

$asset = "sing-box-$Version-windows-amd64"
$url   = "https://github.com/SagerNet/sing-box/releases/download/v$Version/$asset.zip"
Write-Host "Fetching sing-box $Version"
Write-Host "  $url"

New-Item -ItemType Directory -Force -Path $binDir | Out-Null
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) "socksit-engine-$Version"
if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$zip = Join-Path $tmp "$asset.zip"

Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
Expand-Archive -Path $zip -DestinationPath $tmp -Force

$exe = Get-ChildItem -Path $tmp -Recurse -Filter 'sing-box.exe' | Select-Object -First 1
if (-not $exe) { throw "sing-box.exe not found in the downloaded archive" }
$actualSHA256 = (Get-FileHash -LiteralPath $exe.FullName -Algorithm SHA256).Hash
if ($actualSHA256 -ne $ExpectedSHA256) {
    throw "sing-box.exe SHA256 mismatch: expected $ExpectedSHA256, got $actualSHA256"
}
Copy-Item $exe.FullName (Join-Path $binDir 'sing-box.exe') -Force

$lic = Get-ChildItem -Path $tmp -Recurse -Include 'LICENSE','LICENSE.*' | Select-Object -First 1
if ($lic) { Copy-Item $lic.FullName (Join-Path $binDir 'sing-box.LICENSE') -Force }

Remove-Item -Recurse -Force $tmp
$size = [math]::Round((Get-Item (Join-Path $binDir 'sing-box.exe')).Length / 1MB, 1)
Write-Host "OK -> $binDir\sing-box.exe ($size MB)"
