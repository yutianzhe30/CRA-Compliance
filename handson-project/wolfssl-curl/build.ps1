<#
.SYNOPSIS
  Build wolfSSL + libcurl together on Windows using CMake.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File handson-project/wolfssl-curl/build.ps1
  powershell -ExecutionPolicy Bypass -File handson-project/wolfssl-curl/build.ps1 -Tls13Only
#>
[CmdletBinding()]
param(
    [string]$WolfsslTag = "v5.9.6-stable",
    [string]$CurlVersion = "8.24.0",
    [string]$WorkRoot = "",
    [switch]$Tls13Only
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
if ([string]::IsNullOrWhiteSpace($WorkRoot)) {
    $WorkRoot = Join-Path $RepoRoot "build\wolfssl-curl"
}

$SrcDir = Join-Path $WorkRoot "src"
$InstallDir = Join-Path $WorkRoot "install"
$WolfsslSrc = Join-Path $SrcDir "wolfssl-src"
$WolfsslBuild = Join-Path $WorkRoot "wolfssl-build"
$CurlSrc = Join-Path $SrcDir "curl-src"
$CurlBuild = Join-Path $WorkRoot "curl-build"

New-Item -ItemType Directory -Force -Path $SrcDir, $InstallDir | Out-Null

$WolfsslUrl = "https://github.com/wolfSSL/wolfssl/archive/refs/tags/$WolfsslTag.tar.gz"
$CurlUrl = "https://curl.se/download/curl-$CurlVersion.tar.gz"
$WolfsslArchive = Join-Path $SrcDir "wolfssl-$WolfsslTag.tar.gz"
$CurlArchive = Join-Path $SrcDir "curl-$CurlVersion.tar.gz"

Write-Host "==> Fetching wolfSSL $WolfsslTag"
Invoke-WebRequest -Uri $WolfsslUrl -OutFile $WolfsslArchive
if (Test-Path $WolfsslSrc) { Remove-Item -Recurse -Force $WolfsslSrc }
New-Item -ItemType Directory -Force -Path $WolfsslSrc | Out-Null
tar -xzf $WolfsslArchive -C $WolfsslSrc --strip-components=1

$WolfsslCmakeArgs = @(
    "-S", $WolfsslSrc,
    "-B", $WolfsslBuild,
    "-DCMAKE_INSTALL_PREFIX=$InstallDir",
    "-DWOLFSSL_CURL=yes",
    "-DWOLFSSL_TLS13=yes",
    "-DWOLFSSL_OLDTLS=no",
    "-DWOLFSSL_ARC4=no",
    "-DWOLFSSL_DES3=no",
    "-DWOLFSSL_EXAMPLES=no",
    "-DWOLFSSL_CRYPT_TESTS=no"
)
if ($Tls13Only) {
    $WolfsslCmakeArgs += "-DWOLFSSL_TLSV12=no"
}

Write-Host "==> Configuring and building wolfSSL"
cmake @WolfsslCmakeArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cmake --build $WolfsslBuild --config Release
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cmake --install $WolfsslBuild --config Release
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> Fetching curl $CurlVersion"
Invoke-WebRequest -Uri $CurlUrl -OutFile $CurlArchive
if (Test-Path $CurlSrc) { Remove-Item -Recurse -Force $CurlSrc }
New-Item -ItemType Directory -Force -Path $CurlSrc | Out-Null
tar -xzf $CurlArchive -C $CurlSrc --strip-components=1

# Note: In libcurl, disabling HTTP also disables HTTPS because they share a handler.
# Disable legacy/unused protocols and enforce HTTPS-only at runtime via --proto =https
# or CURLOPT_PROTOCOLS_STR="https".
$CurlCmakeArgs = @(
    "-S", $CurlSrc,
    "-B", $CurlBuild,
    "-DCMAKE_INSTALL_PREFIX=$InstallDir",
    "-DCMAKE_PREFIX_PATH=$InstallDir",
    "-DCURL_USE_WOLFSSL=ON",
    "-DCURL_USE_OPENSSL=OFF",
    "-DCURL_USE_SCHANNEL=OFF",
    "-DCURL_DISABLE_FTP=ON",
    "-DCURL_DISABLE_TELNET=ON",
    "-DCURL_DISABLE_DICT=ON",
    "-DCURL_DISABLE_GOPHER=ON",
    "-DCURL_DISABLE_LDAP=ON",
    "-DCURL_DISABLE_LDAPS=ON",
    "-DCURL_DISABLE_IMAP=ON",
    "-DCURL_DISABLE_POP3=ON",
    "-DCURL_DISABLE_SMTP=ON",
    "-DCURL_DISABLE_TFTP=ON",
    "-DCURL_DISABLE_RTSP=ON",
    "-DCURL_DISABLE_SMB=ON",
    "-DBUILD_TESTING=OFF"
)

Write-Host "==> Configuring and building curl with wolfSSL"
cmake @CurlCmakeArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cmake --build $CurlBuild --config Release
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cmake --install $CurlBuild --config Release
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$CurlBin = Join-Path $InstallDir "bin\curl.exe"
if (-not (Test-Path $CurlBin)) {
    $CurlBin = Join-Path $InstallDir "bin\curl"
}

Write-Host "==> Verifying linked TLS backend"
& $CurlBin --version

$Manifest = @{
    generated_at_utc = (Get-Date).ToUniversalTime().ToString("o")
    profile = @{
        tls13_only = [bool]$Tls13Only
    }
    components = @(
        @{
            name = "wolfssl"
            version = $WolfsslTag
            source_url = $WolfsslUrl
            source_sha256 = (Get-FileHash -Algorithm SHA256 $WolfsslArchive).Hash.ToLower()
            cmake_args = $WolfsslCmakeArgs
        },
        @{
            name = "curl"
            version = $CurlVersion
            source_url = $CurlUrl
            source_sha256 = (Get-FileHash -Algorithm SHA256 $CurlArchive).Hash.ToLower()
            cmake_args = $CurlCmakeArgs
        }
    )
    artifact = @{
        curl_binary = $CurlBin
        curl_sha256 = (Get-FileHash -Algorithm SHA256 $CurlBin).Hash.ToLower()
    }
}

$ManifestPath = Join-Path $WorkRoot "build-manifest.json"
$Manifest | ConvertTo-Json -Depth 6 | Set-Content -Path $ManifestPath -Encoding UTF8
Write-Host "==> Build complete: $CurlBin"
Write-Host "==> Manifest written: $ManifestPath"
