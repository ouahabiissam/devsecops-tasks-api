# Artifact Integrity & Build Provenance (`Partie 9`)

This document describes how `tasks-api` generates and verifies cryptographic build provenance for `tasks-api.jar` using **GitHub Artifact Attestations** (Option A) and explains the roles of **Sigstore**, **Cosign**, and **SLSA**.

---

## 1. Essential Concepts

| Concept | Definition | Concrete Role in `tasks-api` |
|---|---|---|
| **Integrity** | Assurance that an artifact has **not been altered** compared to a trusted reference (detected via cryptographic hashes such as SHA-256). | A single appended byte changes the SHA-256 digest of `tasks-api.jar`, causing verification to fail immediately. |
| **Digital Signature** | Cryptographic proof binding a digest to a **trusted identity or key**, ensuring authenticity and non-repudiation. | GitHub Actions mints a short-lived OIDC identity token, and Sigstore Fulcio issues an ephemeral signing certificate tied to the exact workflow run. |
| **Provenance** | Verifiable metadata describing **how, where, and by whom** an artifact was built (source repo, commit SHA, workflow path, runner). | `gh attestation verify` displays `ouahabiissam/devsecops-tasks-api`, `.github/workflows/ci-security.yml`, `refs/heads/main`, and the signer identity. |
| **SLSA** *(Supply-chain Levels for Software Artifacts)* | Security framework defining progressive requirements (Build Levels 1–3) to harden artifact production against source/build/CI tampering. | GitHub Artifact Attestations emit **in-toto SLSA v1.0 Provenance** predicates generated on isolated GitHub-hosted runners (`Build Level 2+` style hosted provenance). |

---

## 2. Roles of Sigstore, Cosign, and SLSA

- **Sigstore:** Open-source cryptographic signing infrastructure providing **keyless signing** for software supply chains:
  - **Fulcio** — short-lived Certificate Authority that issues ephemeral X.509 certificates based on OIDC identity (no long-lived private keys to steal or rotate!).
  - **Rekor** — immutable transparency log recording signed statements for public auditability.
  - *(GitHub Artifact Attestations use Sigstore under the hood for public repositories.)*
- **Cosign:** Sigstore's CLI signing and verification tool for container images, binaries, and blobs (supports both keyless OIDC signing and traditional key pairs). If a repository is private on GitHub Free without Artifact Attestations access, **Cosign** provides the equivalent sign/verify workflow.
- **SLSA:** The governance and threat-mitigation framework specifying *what* guarantees a build system should meet (version-controlled source, scripted isolated build, tamper-resistant signed provenance, non-falsifiable build service). Sigstore/GitHub Attestations are the *mechanisms* that satisfy SLSA provenance requirements.

---

## 3. Why a Valid Attestation ≠ Zero Vulnerabilities

> **Critical distinction (`Projet2_CCN_SDIA.pdf`, p. 12):** A valid provenance attestation proves **where and how** the artifact was produced and that it has **not been modified since build time**. It does **NOT** guarantee the software is bug-free or vulnerability-free!

If a developer commits vulnerable code or an outdated dependency, GitHub Actions will faithfully build and **validly attest** that vulnerable JAR. That is why provenance works **together with**:
- **SAST** (Semgrep) — inspects source code quality/security
- **Secrets scanning** (Gitleaks) — blocks credential leaks
- **SCA / Container scanning** (Trivy) — checks known CVEs
- **SBOM** (Syft CycloneDX) — inventories every component inside the artifact
- **Security Gates** (Phase 10) — ensures `attest-artifact` runs **only** after all checks pass!

---

## 4. CI/CD Implementation (`attest-artifact` Job)

Added the dedicated `attest-artifact` job to [ci-security.yml](../.github/workflows/ci-security.yml):

### Why `id-token: write` & `attestations: write` Are Scoped Strictly to `attest-artifact`
- Workflow-wide permissions remain **`permissions: {}`** (deny by default).
- All build and scan jobs (`build-and-test`, `semgrep`, `gitleaks`, `trivy-sca`, `sbom`, `docker-security`) keep **`contents: read` only**.
- **Only** `attest-artifact` receives:
  ```yaml
  permissions:
    contents: read
    id-token: write       # Mint short-lived OIDC token for keyless Sigstore signing
    attestations: write   # Publish provenance attestation bundle to GitHub
  ```
- **Why?** If a third-party Maven dependency, test suite, or scanner tool were compromised inside `build-and-test` or a scan job, it **cannot** mint signing identities or forge attestations for malicious artifacts.
- **Trusted event guard:** `if: github.event_name == 'push' && github.ref == 'refs/heads/main'` guarantees attestations are **never** generated on untrusted Pull Requests.
- *(In Phase 10, `attest-artifact` will depend on `security-gate` so only gated `main` builds are attested.)*

### Verified Pinned Action SHAs (Fetched Live `2026-12-29`)
| Action | Repository | Tag | Full 40-Character Commit SHA |
|---|---|---|---|
| `actions/download-artifact` | `https://github.com/actions/download-artifact` | `v8.0.2` | `9000827ccba6bdab643e8b6fd33ac0654aef8333` |
| `actions/attest-build-provenance` | `https://github.com/actions/attest-build-provenance` | `v4.2.2` | `4d101475d8b20a2381f78447822ac1eab6504dd8` |

*Artifacts emitted:* Attestation stored on GitHub + `provenance-summary` artifact (`reports/provenance-summary.txt`, `retention-days: 30`) containing repository, ref, commit SHA, workflow ref, attestation ID/URL, and `sha256sum dist/*.jar`.

---

## 5. Verification Commands (Valid & Tampered Tests)

After merging to `main` and letting `Attest Build Provenance (SLSA)` succeed:

1. Download the `tasks-api-jar` artifact from the passing **`main`** workflow run and unzip it into `tmp-verify/`.
2. **Verify the genuine JAR** (expects `Verification succeeded!`):
   ```powershell
   gh attestation verify tmp-verify\tasks-api.jar `
     --repo ouahabiissam/devsecops-tasks-api `
     --format json | Tee-Object reports\after\attestation-verified.json
   ```
   Or run the automated script (includes both genuine & tampered-copy tests):
   ```powershell
   .\scripts\verify-provenance.ps1 -ArtifactPath tmp-verify\tasks-api.jar -TestTamper
   ```
   *(If PowerShell execution policy blocks `.ps1`, run: `powershell -ExecutionPolicy Bypass -File .\scripts\verify-provenance.ps1 -ArtifactPath tmp-verify\tasks-api.jar -TestTamper`)*
3. **Manual tampered-copy rejection test** (expects **non-zero exit code / digest mismatch**):
   ```powershell
   Copy-Item tmp-verify\tasks-api.jar tmp-verify\tampered.jar
   Add-Content -Path tmp-verify\tampered.jar -Value "TAMPERED"
   Get-FileHash tmp-verify\tasks-api.jar, tmp-verify\tampered.jar -Algorithm SHA256
   gh attestation verify tmp-verify\tampered.jar --repo ouahabiissam/devsecops-tasks-api 2>&1 | Tee-Object reports\after\attestation-tampered-fail.txt
   ```
4. **Inspect identity fields** in `reports/after/attestation-verified.json`:
   - Source repository (`repository` / `invocation.environment.github_repository`)
   - Source workflow (`workflow` / `buildType` / `sourceRef`)
   - Signer identity (`certificate.subjectAlternativeName` & `issuer`)
5. Delete `tmp-verify/` afterward (do not commit binary JARs).

### Verification Evidence (Update After `main` Run)
> **[TODO — Complete in Manual Step 9.2]**
> - Valid verification output: `reports/after/attestation-verified.json` & `docs/evidence/07-attestation-valid.png` (or next available number)
> - Tampered rejection output: `reports/after/attestation-tampered-fail.txt` & `docs/evidence/08-attestation-tampered.png` (or next available number)
> - *(Fallback: If GitHub plan blocks Artifact Attestations, switch to Sigstore Cosign and document the exact error message here as technical justification.)*
