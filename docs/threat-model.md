# Software Supply Chain Threat Model (`tasks-api`)

> **Scope:** Software Supply Chain Security for `tasks-api` (Java 21, Spring Boot `3.4.5`, Maven, H2, Docker, GitHub Actions)  
> **Primary Standard:** OWASP A03:2025 – Software Supply Chain Failures  
> **Methodology:** STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege)

---

## 1. End-to-End Development-to-Delivery Process & Trust Boundaries

```mermaid
flowchart TB
    subgraph TB1["TB-1: Developer Workstation (Untrusted / Endpoint Zone)"]
        DEV["Developer"] -->|"Writes code & pom.xml changes"| LOCAL["Local Git Repo & Maven Build"]
        LOCAL -->|"Local tests / Docker build"| DFILE["Dockerfile & tasks-api.jar"]
    end

    subgraph TB2["TB-2: External Third-Party Upstream Zone"]
        MC["Maven Central (Direct & Transitive JARs)"]
        GHA_EXT["Third-Party GitHub Actions"]
        DHUB["Docker Hub (eclipse-temurin Base Images)"]
    end

    subgraph TB3["TB-3: GitHub Repository & Governance Zone"]
        BRANCH["Feature / Lab Branch"] -->|"Opens Pull Request"| PR["Pull Request Review"]
        PR -->|"Branch Protection + Required Checks"| MAIN["Protected main Branch"]
        WF_DEF[".github/workflows/ci-security.yml"]
        SEC_STORE["GitHub Secrets / OIDC Issuer"]
    end

    subgraph TB4["TB-4: Ephemeral CI/CD Build Runner (ubuntu-latest)"]
        CHECKOUT["Checkout Code & Workflow"]
        MVN["Maven Build & JUnit Tests"]
        SAST["Semgrep (SAST)"]
        SECRETS["Gitleaks (Secrets Scan, --redact)"]
        SCA["Trivy FS (SCA)"]
        DBUILD["Docker Build & Trivy Image/Config Scan"]
        SBOM["Syft (CycloneDX SBOM)"]
        GATE["Security Gate (Blocking Policy)"]
        ATTEST["Provenance Attestation (GitHub / Cosign)"]
    end

    subgraph TB5["TB-5: Artifact Output & Consumer Verification Zone"]
        ART["Artifact: tasks-api.jar & Hardened Image"]
        REPORTS["Archived Reports & CycloneDX SBOM"]
        VERIFY["Consumer / Verifier (gh attestation verify / cosign verify)"]
    end

    LOCAL -->|"git push (HTTPS / SSH)"| BRANCH
    MAIN -->|"push event"| CHECKOUT
    PR -->|"pull_request event (no privileged secrets)"| CHECKOUT
    WF_DEF -->|"Defines jobs & permissions"| CHECKOUT
    MC -->|"HTTPS JAR downloads"| MVN
    GHA_EXT -->|"SHA-pinned action execution"| CHECKOUT
    DHUB -->|"Base image pull"| DBUILD
    SEC_STORE -.->|"Scoped OIDC id-token / attestations (main only)"| ATTEST

    CHECKOUT --> MVN
    CHECKOUT --> SAST
    CHECKOUT --> SECRETS
    CHECKOUT --> SCA
    MVN --> DBUILD
    DBUILD --> SBOM
    MVN --> GATE
    SAST --> GATE
    SECRETS --> GATE
    SCA --> GATE
    DBUILD --> GATE
    SBOM --> GATE
    GATE -->|"Pass only"| ATTEST
    ATTEST --> ART
    GATE --> REPORTS
    ART -->|"Digest & signature check"| VERIFY
```

---

## 2. Trust Boundaries

| Boundary ID | Name | Crosses From → To | Key Security Concerns |
|---|---|---|---|
| **TB-1** | Workstation → GitHub | Developer endpoint → `TB-3` GitHub repo | Leaked secrets, unreviewed code, compromised developer credentials, unsigned/spoofed commits |
| **TB-2** | External Ecosystems → CI Runner / Workstation | Maven Central / Docker Hub / 3rd-party GitHub Actions → `TB-4` / `TB-1` | Malicious or vulnerable packages, typosquatting, compromised floating action tags, poisoned base images |
| **TB-3** | Untrusted PR → Protected `main` & Workflows | Contributor branch / fork PR → `main` & `.github/workflows/` | Malicious code/workflow tampering, `pull_request_target` pwn requests, bypassing reviews or status checks |
| **TB-4** | CI Runner Execution → Release / Attestation | Ephemeral GitHub runner → OIDC identity & signed outputs | Excessive `GITHUB_TOKEN` permissions, secret exfiltration in logs/artifacts, compromised build steps |
| **TB-5** | Artifact Storage → Consumer / Runtime | Built JAR / container image & reports → Local / runtime consumer | Artifact substitution/tampering in transit or storage, missing provenance verification, running unverified images |

---

## 3. Sensitive Assets Inventory (8 Core Components)

| # | Component | Concrete Assets in `tasks-api` | CIA Priority |
|---|---|---|---|
| 1 | **Git repository** | Repository history, `main` branch, Pull Requests, branch protection rules / rulesets, collaborator permissions | Integrity, Availability |
| 2 | **Source code** | `src/main/java/com/example/tasksapi/**`, `src/main/resources/application.properties`, `src/test/**` | Integrity, Confidentiality |
| 3 | **Software dependencies** | Direct deps in `pom.xml` (Spring Boot `3.4.5` Web, Data JPA, Validation, H2, Test) and all transitive JARs from Maven Central | Integrity, Availability |
| 4 | **CI/CD pipeline** | `.github/workflows/ci-security.yml`, tool configs (`.gitleaks.toml`, Semgrep rules), `scripts/*`, `GITHUB_TOKEN` permissions | Integrity, Confidentiality |
| 5 | **Secrets and credentials** | GitHub PATs/SSH keys, `GITHUB_TOKEN`, OIDC `id-token`, future DB/API credentials, `.env`/`.pem`/`.key` files (excluded via `.gitignore`) | Confidentiality, Integrity |
| 6 | **Build environment** | GitHub Actions `ubuntu-latest` runner, JDK 21 Temurin toolchain, Maven `3.9.9` / local `.m2` cache, Docker daemon | Integrity |
| 7 | **Docker image** | `Dockerfile.initial` (baseline: `eclipse-temurin:21-jdk`, root user, `827MB`), hardened `Dockerfile`, `.dockerignore`, base image digests | Integrity, Confidentiality |
| 8 | **Final artifact** | `target/tasks-api.jar`, container image (`tasks-api:initial` / `tasks-api:hardened`), CycloneDX SBOM, provenance attestation bundle | Integrity, Authenticity |

---

## 4. Attack Surfaces

1. **Git repository:** Unprotected `main` branch, direct pushes, force-pushes, weak collaborator access, unreviewed merges, and sensitive data committed to historical commits.
2. **Source code:** Controller input handling (`TaskRequest`, path/body params in `TaskController`), database query construction (risk if raw SQL/JDBC replaces Spring Data JPA), error handling (`GlobalExceptionHandler` information disclosure), and misconfigured `application.properties` (e.g., enabling `spring.h2.console.enabled=true`).
3. **Software dependencies:** Direct and deeply nested transitive libraries in `pom.xml` pulled from Maven Central (known CVEs, abandoned packages, malicious releases, typosquatted `groupId`/`artifactId`).
4. **CI/CD pipeline:** Workflow triggers (`pull_request` vs. `pull_request_target`), default over-privileged `GITHUB_TOKEN`, unpinned third-party GitHub Actions (`@main` or mutable `@v4` tags), script injection via untrusted `${{ github.event.* }}` expressions, and workflow file modifications in PRs.
5. **Secrets and credentials:** Hardcoded credentials in code/properties/Dockerfiles, unredacted scanner reports uploaded as artifacts, verbose debug logging, and secrets exposed to untrusted PR runs.
6. **Build environment:** Poisoned Maven/Docker cache, untrusted build plugins in `pom.xml`, compromised runner images, or long-lived persistent credentials left by `actions/checkout`.
7. **Docker image:** Floating base image tags (`eclipse-temurin:21-jdk`), full JDK/OS packages expanding CVE attack surface, running container process as `uid=0(root)` (observed in `tasks-api:initial`), missing `.dockerignore` leaking `.git` or local files into build context, and secrets baked into image layers.
8. **Final artifact:** Unverified download/transfer of `tasks-api.jar` or container image, absence of SHA-256 digest verification or cryptographic provenance, and confusion between a vulnerability scan report and build authenticity.

---

## 5. STRIDE Threat Matrix

Risk scale: **Impact** / **Likelihood** = Low / Medium / High / Critical.

| ID | Component | Threat Description | STRIDE | Impact | Likelihood | Risk Level | Concrete Mitigation / Tool |
|---|---|---|---|---|---|---|---|
| **T-01** | Git repository | **Unauthorized modification of source code** via direct push, force push, or bypassed PR review on `main` | **T**ampering / **S**poofing | High | Medium | **High** | GitHub Branch Protection / Rulesets on `main` (require PR, review, status checks, block force-push/deletion) |
| **T-02** | Git repository | Committing unverified identity / denying authorship of malicious changes | **R**epudiation | Medium | Low | **Low** | GitHub PR audit logs, branch rules, optional GPG/SSH signed commits |
| **T-03** | Source code | Injection flaws (e.g., SQLi), unsafe configs, or poor input validation introduced in `src/` | **T**ampering / **E**levation of Privilege | High | Medium | **High** | Bean Validation (`@Valid`), Spring Data JPA parameterized queries, `GlobalExceptionHandler`, **Semgrep** SAST gate (`--error`) |
| **T-04** | Source code | Sensitive stack traces, H2 console, or internal details exposed via HTTP responses | **I**nformation Disclosure | Medium | Medium | **Medium** | `server.error.include-stacktrace=never`, `spring.h2.console.enabled=false`, Semgrep checks |
| **T-05** | Software dependencies | **Introduction of malicious or vulnerable dependencies** (direct or transitive CVEs, e.g., in Spring/Jackson/Tomcat) | **T**ampering / **E**levation of Privilege | Critical | High | **Critical** | **Trivy FS** SCA scan (`--scanners vuln`), CVSS + exposure + CISA KEV/EPSS prioritization matrix, **Syft** CycloneDX SBOM, timely Maven upgrades |
| **T-06** | Software dependencies | Compromised or uninventoried transitive library prevents rapid incident response | **I**nformation Disclosure / **T**ampering | High | Medium | **High** | Generate & archive CycloneDX SBOM (`sbom-app.cdx.json`, `sbom-image.cdx.json`) via **Syft** + scan with `trivy sbom` |
| **T-07** | CI/CD pipeline | **Unauthorized modification of the CI/CD pipeline** (`.github/workflows/ci-security.yml`) in a PR to disable gates or steal tokens | **T**ampering / **E**levation of Privilege | Critical | Medium | **Critical** | Branch protection requiring review + `CODEOWNERS` recommendation, explicit minimal `permissions`, keep `security-gate` required |
| **T-08** | CI/CD pipeline | **Use of untrusted third-party GitHub Actions** or hijacked mutable tags (`@v4` / `@main`) executing arbitrary code on the runner | **S**poofing / **T**ampering | Critical | Medium | **Critical** | Verify official action repos, **pin all actions by full 40-char commit SHA**, minimize action count |
| **T-09** | CI/CD pipeline | Excessive default `GITHUB_TOKEN` permissions allowing lateral repo modification | **E**levation of Privilege | High | Medium | **High** | Workflow-level `permissions: {}` (or `read-all`), per-job least privilege (`contents: read`; `id-token: write` & `attestations: write` strictly on `attest-artifact` on `main`) |
| **T-10** | CI/CD pipeline | Untrusted `pull_request_target` execution running attacker code with write tokens/secrets | **E**levation of Privilege / **I**nformation Disclosure | Critical | Medium | **Critical** | Use `pull_request` (never `pull_request_target` with PR checkout), `persist-credentials: false`, gate attestation on `push` to `main` |
| **T-11** | CI/CD pipeline | Pipeline exhaustion / hung jobs consuming runner minutes | **D**enial of Service | Low | Medium | **Low** | Set `timeout-minutes` on every job and `concurrency` cancel-in-progress |
| **T-12** | Secrets & credentials | **CI/CD secret leakage** in commits, Git history, container layers, build logs, or uploaded scanner reports | **I**nformation Disclosure | Critical | High | **Critical** | **Gitleaks** (`fetch-depth: 0`, **always `--redact`**) as blocking gate, `.gitignore` rules for `*.env`/`*.key`/`*.pem`, GitHub Encrypted Secrets / OIDC, secret rotation playbook |
| **T-13** | Build environment | Tampered build context, persistent credentials on runner, or malicious Maven plugin execution | **T**ampering / **E**levation of Privilege | High | Low | **Medium** | Ephemeral `ubuntu-latest` runners, `persist-credentials: false`, clean Maven repo usage, `.dockerignore` |
| **T-14** | Docker image | Vulnerable OS packages & bloated JDK runtime (`tasks-api:initial` = `827MB` on `eclipse-temurin:21-jdk`) | **E**levation of Privilege / **I**nformation Disclosure | High | High | **High** | **Trivy image** & `trivy config` scans, multi-stage `Dockerfile` using minimal pinned JRE/distroless base image |
| **T-15** | Docker image | Container breakout / post-exploit blast radius amplified by running as `uid=0(root)` | **E**levation of Privilege | High | Medium | **High** | Explicit non-root `USER` in hardened `Dockerfile`, least-privilege file ownership/permissions, no secrets in layers |
| **T-16** | Final artifact | **Artifact substitution / tampering** between build and consumption (`tasks-api.jar` or container image replaced) | **T**ampering / **S**poofing | Critical | Medium | **Critical** | SHA-256 checksums + **GitHub Artifact Attestations** (`actions/attest-build-provenance`) or **Sigstore Cosign** signing; verify with `gh attestation verify` |
| **T-17** | Final artifact | **Absence of provenance verification** allowing deployment of an untrusted/unverified build | **S**poofing / **R**epudiation | High | High | **High** | Mandatory verification workflow (`scripts/verify-provenance.ps1`), SLSA provenance validation tying artifact digest to repo + workflow identity, negative test with tampered JAR |

---

## 6. Prioritized Security Controls (Mapped to Project Phases)

| Priority | Control | Addresses Threats | Project Phase |
|---|---|---|---|
| **P1 (Critical)** | **Secrets Detection Gate & Safe Secrets Management** — Gitleaks (`fetch-depth: 0`, `--redact`) + blocking merge + env vars/GitHub Secrets/OIDC | T-12 | Phase 5 & Phase 10 |
| **P1 (Critical)** | **CI/CD Hardening & Branch Protection** — least-privilege `permissions`, full 40-char SHA pinning, `persist-credentials: false`, PR-only merge + required checks on `main` | T-01, T-07, T-08, T-09, T-10, T-11, T-13 | Phase 3 |
| **P1 (Critical)** | **SCA Dependency Scanning & Prioritization** — Trivy FS scan on `pom.xml`/Maven deps + CVSS/exposure/KEV/EPSS matrix + upgrades | T-05 | Phase 6 & Phase 10 |
| **P1 (Critical)** | **Artifact Provenance & Integrity Verification** — GitHub Artifact Attestations (or Cosign fallback), `gh attestation verify`, tampered-artifact rejection test | T-16, T-17 | Phase 9 |
| **P2 (High)** | **Container Security & Dockerfile Hardening** — multi-stage build, pinned minimal JRE/distroless base, non-root `USER`, `.dockerignore`, Trivy image & config gates | T-14, T-15 | Phase 8 & Phase 10 |
| **P2 (High)** | **SAST Code Analysis Gate** — Semgrep scan on Java/Spring rulesets (`--error`), false-positive triage, flaw-and-fix verification | T-03, T-04 | Phase 4 & Phase 10 |
| **P2 (High)** | **CycloneDX SBOM Generation & Archival** — Syft SBOM generation + `trivy sbom` analysis + artifact retention | T-06 | Phase 7 |
| **P3 (Governance)** | **Security Gate Policy & Exception Process** — explicit blocking criteria, documented/justified/time-bound exceptions, audit-ready reports | All (`T-01`–`T-17`) | Phase 10 |
