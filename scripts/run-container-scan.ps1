param(
    [string]$DockerfilePath = "Dockerfile",
    [string]$ImageTag = "tasks-api:hardened",
    [string]$OutputDir = "reports/after",
    [string]$Prefix = "hardened",
    [switch]$FailOnHighCritical,
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$trivyImgJson = "$OutputDir/trivy-image-$Prefix.json"
$trivyImgTxt  = "$OutputDir/trivy-image-$Prefix.txt"
$trivyCfgJson = "$OutputDir/trivy-dockerfile-$Prefix.json"
$trivyCfgTxt  = "$OutputDir/trivy-dockerfile-$Prefix.txt"
$sbomImgJson  = "$OutputDir/sbom-image.cdx.json"
$trivySbomOut = "$OutputDir/trivy-sbom-image.json"

$trivyLocal = Join-Path $env:LOCALAPPDATA "Programs\trivy\trivy.exe"
$syftLocal  = Join-Path $env:LOCALAPPDATA "Programs\syft\syft.exe"

$trivyCmd = Get-Command trivy -ErrorAction SilentlyContinue
$trivyExe = if ($trivyCmd) { $trivyCmd.Source } elseif (Test-Path $trivyLocal) { $trivyLocal } else { $null }
if (-not $trivyExe) { throw "Trivy not found. Install Trivy v0.77.0 or place it at $trivyLocal" }

$syftCmd = Get-Command syft -ErrorAction SilentlyContinue
$syftExe = if ($syftCmd) { $syftCmd.Source } elseif (Test-Path $syftLocal) { $syftLocal } else { $null }

if (-not $SkipBuild) {
    Write-Host "Building $ImageTag from $DockerfilePath..."
    docker build -f $DockerfilePath -t $ImageTag .
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host "Running Trivy config scan on $DockerfilePath..."
& $trivyExe config --format json -o $trivyCfgJson $DockerfilePath
& $trivyExe config --format table $DockerfilePath 2>&1 | Tee-Object -FilePath $trivyCfgTxt

$cfgGateExit = 0
if ($FailOnHighCritical) {
    & $trivyExe config --severity HIGH,CRITICAL --exit-code 1 $DockerfilePath
    $cfgGateExit = $LASTEXITCODE
}

Write-Host "Running Trivy image scan on $ImageTag..."
& $trivyExe image --format json -o $trivyImgJson $ImageTag
& $trivyExe image --format table $ImageTag 2>&1 | Tee-Object -FilePath $trivyImgTxt

$imgGateExit = 0
if ($FailOnHighCritical) {
    & $trivyExe image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 $ImageTag
    $imgGateExit = $LASTEXITCODE
}

if ($syftExe) {
    Write-Host "Generating CycloneDX container image SBOM with Syft..."
    & $syftExe $ImageTag -o "cyclonedx-json=$sbomImgJson"
    Write-Host "Scanning container image SBOM with Trivy..."
    & $trivyExe sbom --format json -o $trivySbomOut $sbomImgJson
} else {
    Write-Warning "Syft not found; skipping $sbomImgJson generation."
}

Write-Host "Container image size:"
docker images $ImageTag

if ($FailOnHighCritical -and ($cfgGateExit -ne 0 -or $imgGateExit -ne 0)) {
    Write-Error "Container security gate failed (configExit=$cfgGateExit, imageExit=$imgGateExit)."
    exit 1
}

exit 0
