param(
    [string]$Target = "src/",
    [string]$OutputDir = "reports/before",
    [string]$Prefix = "semgrep",
    [switch]$FailOnError
)

$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$jsonOut = "$OutputDir/$Prefix.json"
$txtOut  = "$OutputDir/$Prefix.txt"

# Note: `p/spring` returns HTTP 404 on the Semgrep Registry; `p/java`, `p/owasp-top-ten`, and `p/security-audit` cover Java/Spring rules.
$rules = @("--config", "p/java", "--config", "p/owasp-top-ten", "--config", "p/security-audit")
$semgrepImage = "semgrep/semgrep@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40" # 1.189.0

$extraArgs = @("--metrics=off")
if ($FailOnError) {
    $extraArgs += "--error"
}

$localSemgrep = Get-Command semgrep -ErrorAction SilentlyContinue
if ($localSemgrep) {
    Write-Host "Running local Semgrep on $Target..."
    & semgrep scan @extraArgs @rules --json -o $jsonOut $Target
    $jsonExit = $LASTEXITCODE
    $prevEAP = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $txtResult = & semgrep scan @extraArgs @rules --text $Target 2>&1 | ForEach-Object { "$_" }
    $txtExit = $LASTEXITCODE
    $ErrorActionPreference = $prevEAP
    $txtResult | Out-File -FilePath $txtOut -Encoding utf8
} else {
    Write-Host "Local Semgrep not found; running via Docker ($semgrepImage) on $Target..."
    $pwdPath = (Get-Location).Path
    & docker run --rm -v "${pwdPath}:/src" -w /src $semgrepImage `
        semgrep scan @extraArgs @rules --json -o $jsonOut $Target
    $jsonExit = $LASTEXITCODE
    $prevEAP = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $txtResult = & docker run --rm -v "${pwdPath}:/src" -w /src $semgrepImage `
        semgrep scan @extraArgs @rules --text $Target 2>&1 | ForEach-Object { "$_" }
    $txtExit = $LASTEXITCODE
    $ErrorActionPreference = $prevEAP
    $txtResult | Out-File -FilePath $txtOut -Encoding utf8
}

Write-Host "Saved JSON report: $jsonOut"
Write-Host "Saved text report: $txtOut"

if ($FailOnError -and ($jsonExit -ne 0 -or $txtExit -ne 0)) {
    Write-Error "Semgrep detected blocking findings (exit code JSON=$jsonExit, TXT=$txtExit)."
    exit 1
}

exit 0
