param(
    [string]$OutputDir = "reports/before",
    [switch]$FailOnHighCritical
)

$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$treeOut     = "$OutputDir/maven-dependency-tree.txt"
$jsonOut     = "$OutputDir/trivy-fs.json"
$txtOut      = "$OutputDir/trivy-fs.txt"
$fixableOut  = "$OutputDir/trivy-fs-high-critical-fixable.txt"
$trivyLocal  = Join-Path $env:LOCALAPPDATA "Programs\trivy\trivy.exe"
$trivyVersion = "0.77.0"

Write-Host "Generating Maven dependency tree -> $treeOut"
mvn -B -q dependency:tree "-DoutputFile=$treeOut"

$trivyCmd = Get-Command trivy -ErrorAction SilentlyContinue
if ($trivyCmd) {
    $trivyExe = $trivyCmd.Source
} elseif (Test-Path $trivyLocal) {
    $trivyExe = $trivyLocal
} else {
    Write-Host "Local Trivy not found; using Docker (aquasec/trivy:$trivyVersion)..."
    $pwdPath = (Get-Location).Path
    & docker run --rm -v "${pwdPath}:/src" -w /src "aquasec/trivy:$trivyVersion" fs --scanners vuln --format json -o $jsonOut .
    & docker run --rm -v "${pwdPath}:/src" -w /src "aquasec/trivy:$trivyVersion" fs --scanners vuln --format table . 2>&1 | Tee-Object -FilePath $txtOut
    $exitArgs = @("fs", "--scanners", "vuln", "--severity", "HIGH,CRITICAL", "--ignore-unfixed", "--format", "table")
    if ($FailOnHighCritical) { $exitArgs += @("--exit-code", "1") }
    $exitArgs += "."
    & docker run --rm -v "${pwdPath}:/src" -w /src "aquasec/trivy:$trivyVersion" @exitArgs 2>&1 | Tee-Object -FilePath $fixableOut
    exit $LASTEXITCODE
}

Write-Host "Running Trivy ($trivyExe)..."
& $trivyExe fs --scanners vuln --format json -o $jsonOut .
& $trivyExe fs --scanners vuln --format table . 2>&1 | Tee-Object -FilePath $txtOut

$gateArgs = @("fs", "--scanners", "vuln", "--severity", "HIGH,CRITICAL", "--ignore-unfixed", "--format", "table")
if ($FailOnHighCritical) { $gateArgs += @("--exit-code", "1") }
$gateArgs += "."
& $trivyExe @gateArgs 2>&1 | Tee-Object -FilePath $fixableOut
$gateExit = $LASTEXITCODE

Write-Host "Saved reports: $treeOut, $jsonOut, $txtOut, $fixableOut"
exit $gateExit
