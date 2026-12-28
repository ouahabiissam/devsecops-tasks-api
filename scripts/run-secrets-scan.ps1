param(
    [string]$Source = ".",
    [string]$OutputDir = "reports/before",
    [string]$Prefix = "gitleaks",
    [switch]$NoGit
)

$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$jsonOut = "$OutputDir/$Prefix.json"
$gitleaksVersion = "8.30.1"
$localDefault = Join-Path $env:LOCALAPPDATA "Programs\gitleaks\gitleaks.exe"

$argsList = @(
    "detect",
    "--source", $Source,
    "--config", ".gitleaks.toml",
    "--report-format", "json",
    "--report-path", $jsonOut,
    "--redact=100",
    "--verbose"
)
if ($NoGit) {
    $argsList += "--no-git"
}

$gitleaksCmd = Get-Command gitleaks -ErrorAction SilentlyContinue
if ($gitleaksCmd) {
    Write-Host "Running local Gitleaks ($($gitleaksCmd.Source))..."
    & $gitleaksCmd.Source @argsList
    $exitCode = $LASTEXITCODE
} elseif (Test-Path $localDefault) {
    Write-Host "Running local Gitleaks ($localDefault)..."
    & $localDefault @argsList
    $exitCode = $LASTEXITCODE
} else {
    Write-Host "Local Gitleaks not found; running via Docker (ghcr.io/gitleaks/gitleaks:v$gitleaksVersion)..."
    $pwdPath = (Get-Location).Path
    & docker run --rm -v "${pwdPath}:/repo" -w /repo "ghcr.io/gitleaks/gitleaks:v$gitleaksVersion" @argsList
    $exitCode = $LASTEXITCODE
}

Write-Host "Saved REDACTED JSON report: $jsonOut"
exit $exitCode
