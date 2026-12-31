param(
    [Parameter(Mandatory = $true)]
    [string]$ArtifactPath,
    [string]$Repo = "ouahabiissam/devsecops-tasks-api",
    [string]$OutputDir = "reports/after",
    [switch]$TestTamper
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $ArtifactPath)) {
    throw "Artifact file not found: $ArtifactPath"
}

if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
    throw "GitHub CLI (gh) is not installed or not on PATH."
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$validJsonOut = "$OutputDir/attestation-verified.json"
$tamperTxtOut = "$OutputDir/attestation-tampered-fail.txt"

Write-Host "=== 1. Genuine Artifact SHA-256 ==="
$origHash = (Get-FileHash -Path $ArtifactPath -Algorithm SHA256).Hash
Write-Host "File:   $ArtifactPath"
Write-Host "SHA256: $origHash"

Write-Host "`n=== 2. Verifying Genuine Artifact Provenance ($Repo) ==="
$prevEAP = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$verifyOut = & gh attestation verify $ArtifactPath --repo $Repo --format json
$verifyExit = $LASTEXITCODE
$ErrorActionPreference = $prevEAP
if ($verifyOut) {
    $verifyOut | Out-File -FilePath $validJsonOut -Encoding utf8
}

if ($verifyExit -ne 0) {
    if ($verifyOut) { Write-Host ($verifyOut -join "`n") }
    Write-Error "Genuine artifact attestation verification FAILED (exit code $verifyExit)."
    exit $verifyExit
}

Write-Host "PASS: Genuine artifact verified!"
Write-Host "Saved JSON verification output: $validJsonOut"

# Print key provenance identity fields
try {
    $parsed = ($verifyOut -join "`n") | ConvertFrom-Json
    if ($parsed -and $parsed.Count -gt 0) {
        $cert = $parsed[0].verificationResult.signature.certificate
        Write-Host "  Signer SAN:   $($cert.subjectAlternativeName)"
        Write-Host "  Issuer:       $($cert.issuer)"
        Write-Host "  Source Repo:  $($cert.sourceRepositoryURI)"
        Write-Host "  Source Ref:   $($cert.sourceRepositoryRef)"
        Write-Host "  Build Signer: $($cert.buildSignerURI)"
    }
} catch {
    Write-Host "  (Inspect $validJsonOut for full certificate and predicate details.)"
}

if ($TestTamper) {
    Write-Host "`n=== 3. Tampered Artifact Negative Test ==="
    $tamperedPath = Join-Path ([System.IO.Path]::GetTempPath()) ("tampered-" + [System.IO.Path]::GetFileName($ArtifactPath))
    try {
        Copy-Item -Path $ArtifactPath -Destination $tamperedPath -Force
        Add-Content -Path $tamperedPath -Value "TAMPERED_LAB_BYTE"
        $tamperedHash = (Get-FileHash -Path $tamperedPath -Algorithm SHA256).Hash
        Write-Host "Tampered file:   $tamperedPath"
        Write-Host "Tampered SHA256: $tamperedHash"

        $prevEAP = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $tamperOut = & gh attestation verify $tamperedPath --repo $Repo 2>&1 | ForEach-Object { $_.ToString() }
        $tamperExit = $LASTEXITCODE
        $ErrorActionPreference = $prevEAP
        @(
            "Original SHA256: $origHash"
            "Tampered SHA256: $tamperedHash"
            "Exit code:       $tamperExit"
            "--- Output ---"
            ($tamperOut -join "`n")
        ) | Out-File -FilePath $tamperTxtOut -Encoding utf8

        if ($tamperExit -eq 0) {
            Write-Error "UNEXPECTED: Tampered artifact passed verification!"
            exit 1
        }
        Write-Host "PASS (expected rejection): Tampered copy FAILED verification (exit code $tamperExit)."
        Write-Host "Saved failure evidence: $tamperTxtOut"
    } finally {
        Remove-Item -Path $tamperedPath -Force -ErrorAction SilentlyContinue
    }
}

exit 0
