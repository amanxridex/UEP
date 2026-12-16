<#
.SYNOPSIS
    Reproducible unprivileged Phase 6B live test infrastructure bootstrap for Windows.
.DESCRIPTION
    Provisions user-space portable binaries (no admin/Docker/OS service installation required):
      1. Official PostgreSQL 16.4 (Windows x64) via Maven Central io.zonky.test embedded-postgres-binaries
      2. Open-source RustFS S3-compatible server v1.0.7 (Windows x64) via GitHub Releases
    Target root defaults to "$env:LOCALAPPDATA\Temp\uep_infra" (never committed to Git).
#>
param(
    [string]$InfraRoot = "$env:LOCALAPPDATA\Temp\uep_infra",
    [switch]$Force
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $InfraRoot | Out-Null

$pgDir = Join-Path $InfraRoot "pg16"
$pgExe = Join-Path $pgDir "bin\postgres.exe"
$pgJarUrl = "https://repo1.maven.org/maven2/io/zonky/test/postgres/embedded-postgres-binaries-windows-amd64/16.4.0/embedded-postgres-binaries-windows-amd64-16.4.0.jar"

if ($Force -or -not (Test-Path $pgExe)) {
    Write-Host "[setup_live_infra] Provisioning portable PostgreSQL 16.4 into $pgDir ..."
    $jarPath = Join-Path $InfraRoot "pg16.jar"
    $txzPath = Join-Path $InfraRoot "pg16.txz"
    Invoke-WebRequest -Uri $pgJarUrl -OutFile $jarPath -UseBasicParsing
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($jarPath)
    $txzEntry = $zip.Entries | Where-Object { $_.Name -like "*.txz" } | Select-Object -First 1
    [System.IO.Compression.ZipFileExtensions]::ExtractToFile($txzEntry, $txzPath, $true)
    $zip.Dispose()
    New-Item -ItemType Directory -Force -Path $pgDir | Out-Null
    tar -xf $txzPath -C $pgDir
    Remove-Item -Force $jarPath, $txzPath -ErrorAction SilentlyContinue
}
Write-Host "[OK] PostgreSQL binary: $((& $pgExe --version) -join ' ')"

$rustfsDir = Join-Path $InfraRoot "rustfs"
$rustfsExe = Join-Path $rustfsDir "rustfs.exe"
$rustfsUrl = "https://github.com/rustfs/rustfs/releases/download/1.0.7/rustfs-windows-x86_64-v1.0.7.zip"

if ($Force -or -not (Test-Path $rustfsExe)) {
    Write-Host "[setup_live_infra] Provisioning portable RustFS S3 v1.0.7 into $rustfsDir ..."
    $zipPath = Join-Path $InfraRoot "rustfs.zip"
    Invoke-WebRequest -Uri $rustfsUrl -OutFile $zipPath -UseBasicParsing
    Expand-Archive -Path $zipPath -DestinationPath $rustfsDir -Force
    Remove-Item -Force $zipPath -ErrorAction SilentlyContinue
}
Write-Host "[OK] RustFS S3 binary: $((& $rustfsExe --version | Select-Object -First 1))"

Write-Host ""
Write-Host "Host blockers recorded in LIVE_PROVIDER_VALIDATION.md:"
Write-Host "  - Docker / Podman / WSL2 distro: absent -> Full local Supabase Docker stack remains BLOCKED"
Write-Host "  - Authorized non-production Google Drive OAuth credentials: absent -> Live Google Drive remains BLOCKED"
Write-Host ""
Write-Host "Run live PostgreSQL 16.4 & RustFS S3 tests:"
Write-Host '  $env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"'
Write-Host '  cargo test -p uep-providers --test phase6b_live_infra_tests -- --nocapture'
