param(
    [string]$OutputDir = "reports/after",
    [switch]$SkipBuild,
    [string]$ImageTag = ""
)

$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$sbomAppOut   = "$OutputDir/sbom-app.cdx.json"
$trivySbomOut = "$OutputDir/trivy-sbom.json"
$trivySbomTxt = "$OutputDir/trivy-sbom.txt"
$syftLocal    = Join-Path $env:LOCALAPPDATA "Programs\syft\syft.exe"
$trivyLocal   = Join-Path $env:LOCALAPPDATA "Programs\trivy\trivy.exe"
$syftVersion  = "1.58.0"
$trivyVersion = "0.77.0"

if (-not $SkipBuild) {
    Write-Host "Building latest JAR (mvn -B clean package -DskipTests)..."
    mvn -B clean package -DskipTests
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$syftCmd = Get-Command syft -ErrorAction SilentlyContinue
$syftExe = if ($syftCmd) { $syftCmd.Source } elseif (Test-Path $syftLocal) { $syftLocal } else { $null }

if ($syftExe) {
    Write-Host "Generating CycloneDX app SBOM with Syft ($syftExe)..."
    & $syftExe . -o "cyclonedx-json=$sbomAppOut"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    Write-Host "Local Syft not found; using Docker (anchore/syft:v$syftVersion)..."
    $pwdPath = (Get-Location).Path
    & docker run --rm -v "${pwdPath}:/src" -w /src "anchore/syft:v$syftVersion" . -o "cyclonedx-json=$sbomAppOut"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$trivyCmd = Get-Command trivy -ErrorAction SilentlyContinue
$trivyExe = if ($trivyCmd) { $trivyCmd.Source } elseif (Test-Path $trivyLocal) { $trivyLocal } else { $null }

if ($trivyExe) {
    Write-Host "Scanning SBOM with Trivy ($trivyExe)..."
    & $trivyExe sbom --format json -o $trivySbomOut $sbomAppOut
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $trivyExe sbom --format table -o $trivySbomTxt $sbomAppOut
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    if (Test-Path $trivySbomTxt) { Get-Content -Encoding UTF8 $trivySbomTxt }
} else {
    Write-Host "Local Trivy not found; using Docker (aquasec/trivy:$trivyVersion)..."
    $pwdPath = (Get-Location).Path
    & docker run --rm -v "${pwdPath}:/src" -w /src "aquasec/trivy:$trivyVersion" sbom --format json -o $trivySbomOut $sbomAppOut
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & docker run --rm -v "${pwdPath}:/src" -w /src "aquasec/trivy:$trivyVersion" sbom --format table -o $trivySbomTxt $sbomAppOut
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    if (Test-Path $trivySbomTxt) { Get-Content -Encoding UTF8 $trivySbomTxt }
}

if ($ImageTag -ne "") {
    $sbomImgOut = "$OutputDir/sbom-image.cdx.json"
    Write-Host "Generating CycloneDX container image SBOM for $ImageTag..."
    if ($syftExe) {
        & $syftExe $ImageTag -o "cyclonedx-json=$sbomImgOut"
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } else {
        Write-Error "Local Syft required to scan local Docker daemon image $ImageTag without socket mount."
        exit 1
    }
    Write-Host "Saved image SBOM: $sbomImgOut"
}

Write-Host "Saved SBOM: $sbomAppOut"
Write-Host "Saved Trivy SBOM reports: $trivySbomOut, $trivySbomTxt"
