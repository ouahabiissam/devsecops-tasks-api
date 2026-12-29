# tasks-api — DevSecOps & Software Supply Chain Security

Minimal **Java 21 + Spring Boot `4.2.1`** REST API for Task Management, built as the support application for a **DevSecOps and Software Supply Chain Security** project (**OWASP A03:2025 – Software Supply Chain Failures**).

---

## Security Highlights (Before → After)

| Security Control | Tool | Before (Baseline) | After (Hardened) |
|---|---|---|---|
| **SAST** *(lab test)* | Semgrep `1.189.0` | `1` `ERROR` (`CWE-89` SQLi on `lab/sast-test`) | **`0` findings** (`PreparedStatement` / JPA) |
| **Secrets Detection** *(lab test)* | Gitleaks `v8.30.1` (`--redact=100`, `fetch-depth: 0`) | `1` leak (`generic-api-key`, redacted) | **`0` leaks** (`${APP_API_KEY:}` + `.env.example`) |
| **SCA (Maven Dependencies)** | Trivy `v0.77.0` (`trivy fs`) | **`86` CVEs** (`12` CRITICAL, `30` HIGH, Boot `3.4.5`) | **`0` CVEs** (Spring Boot `4.2.1`) |
| **SBOM Generation & Scan** | Syft `v1.58.0` + Trivy `sbom` | — | CycloneDX `1.7` (`84` app / `1,369` image components, **`0` CVEs**) |
| **Container Image** | Trivy `v0.77.0` (`trivy image`) | **`328` CVEs**, `828 MB`, `root` (`eclipse-temurin:21-jdk`) | **`0` CVEs**, **`416 MB`**, `appuser` (`10001:10001`, Alpine JRE `21`) |
| **Dockerfile Misconfigs** | Trivy `v0.77.0` (`trivy config`) | `2` failures (`DS-0002 HIGH`, `DS-0026 LOW`) | **`0` failures** (`27/27` passed) |
| **Provenance Attestation** | GitHub Artifact Attestations (SLSA v1.0 / Sigstore) | Unverified JAR | Signed & verified; tampered copy rejected (`exit 1`) |
| **Security Gates** | GitHub Actions `security-gate` + Branch Protection | Informational only | Blocking (`--error` / `--exit-code 1`) + PR merge protection |

---

## Prerequisites

- **Java 21 (JDK)** — e.g., Eclipse Temurin 21
- **Apache Maven 3.9+**
- **Docker** (for hardened/baseline container builds and containerized Semgrep)
- **GitHub CLI (`gh`)** (for PR checks and `gh attestation verify`)
- **Security CLIs** (for local reproduction): **Gitleaks `v8.30.1`**, **Trivy `v0.77.0`**, **Syft `v1.58.0`** (Semgrep runs locally or via digest-pinned Docker image)

---

## Project Structure

```text
.
├── .github/workflows/
│   └── ci-security.yml             # Hardened CI/CD: Build, SAST, Secrets, SCA, SBOM, Docker, Gates, SLSA Attestation
├── src/
│   ├── main/
│   │   ├── java/com/example/tasksapi/
│   │   │   ├── TasksApiApplication.java
│   │   │   ├── controller/TaskController.java
│   │   │   ├── dto/{ErrorResponse,TaskRequest,TaskResponse}.java
│   │   │   ├── exception/{GlobalExceptionHandler,TaskNotFoundException}.java
│   │   │   ├── model/Task.java
│   │   │   ├── repository/TaskRepository.java
│   │   │   └── service/TaskService.java
│   │   └── resources/application.properties
│   └── test/java/com/example/tasksapi/
│       ├── controller/TaskControllerIntegrationTest.java
│       └── service/TaskServiceTest.java
├── scripts/                        # Local reproduction scripts (.ps1 & .sh)
│   ├── run-sast.{ps1,sh}
│   ├── run-secrets-scan.{ps1,sh}
│   ├── run-sca.{ps1,sh}
│   ├── run-sbom.{ps1,sh}
│   ├── run-container-scan.{ps1,sh}
│   └── verify-provenance.{ps1,sh}
├── reports/
│   ├── before/                     # Baseline scan reports (SAST, redacted Secrets, SCA, Docker)
│   └── after/                      # Post-hardening reports, CycloneDX SBOMs & provenance proof
├── docs/                           # Threat model, analysis, policy, 6 scenarios & evidence/
│   ├── threat-model.md
│   ├── pipeline-hardening.md
│   ├── sast-analysis.md
│   ├── secrets-management.md
│   ├── sca-prioritization.md
│   ├── sbom-vs-report-vs-provenance.md
│   ├── container-security.md
│   ├── provenance.md
│   ├── security-policy.md
│   ├── scenarios.md
│   └── evidence/                   # 13 screenshots from GitHub UI & verification tests
├── Dockerfile                      # Hardened multi-stage non-root Alpine JRE 21 Dockerfile
├── Dockerfile.initial              # Preserved single-stage baseline for before/after comparison
├── .dockerignore
├── .env.example                    # Empty local env var placeholders (never commit .env)
├── .gitleaks.toml
└── pom.xml                         # Maven config (Spring Boot 4.2.1, Java 21)
```

---

## Build, Test, and Run Locally

Compile, run all **9 JUnit tests** (`TaskControllerIntegrationTest`: `4`, `TaskServiceTest`: `5`), and package `target/tasks-api.jar`:

```bash
mvn -B clean verify
```

Run the application locally:

```bash
mvn spring-boot:run
# or:
java -jar target/tasks-api.jar
```

The API listens on `http://localhost:8080`. It uses an in-memory H2 database with the H2 web console disabled (`spring.h2.console.enabled=false`) and stack traces suppressed in HTTP error responses.

---

## REST API Endpoints

| Method   | Endpoint          | Description             | Status Codes     |
|----------|-------------------|-------------------------|------------------|
| `GET`    | `/api/tasks`      | List all tasks          | `200`            |
| `GET`    | `/api/tasks/{id}` | Get a task by ID        | `200`, `404`     |
| `POST`   | `/api/tasks`      | Create a new task       | `201`, `400`     |
| `PUT`    | `/api/tasks/{id}` | Update an existing task | `200`, `400`, `404` |
| `DELETE` | `/api/tasks/{id}` | Delete a task           | `204`, `404`     |

### `curl` Examples

```bash
# Create
curl -i -X POST http://localhost:8080/api/tasks \
  -H "Content-Type: application/json" \
  -d '{"title":"Setup CI pipeline","description":"Add GitHub Actions workflow","completed":false}'

# List
curl -i http://localhost:8080/api/tasks

# Get by ID
curl -i http://localhost:8080/api/tasks/1

# Update
curl -i -X PUT http://localhost:8080/api/tasks/1 \
  -H "Content-Type: application/json" \
  -d '{"title":"Setup CI pipeline","description":"Hardened workflow","completed":true}'

# Delete
curl -i -X DELETE http://localhost:8080/api/tasks/1
```

---

## Build and Run with Docker

### Hardened Multi-Stage Image (`Dockerfile` — recommended)

No pre-built host JAR is required; the build stage compiles the JAR inside a digest-pinned Maven + Temurin 21 image and copies only `/app/app.jar` into a digest-pinned Alpine JRE 21 image running as non-root `appuser` (`10001:10001`):

```bash
docker build -f Dockerfile -t tasks-api:hardened .
docker run --rm -p 8080:8080 --name tasks-api tasks-api:hardened
```

### Baseline Image (`Dockerfile.initial` — comparison only)

```bash
mvn -B clean package -DskipTests
docker build -f Dockerfile.initial -t tasks-api:initial .
docker run --rm -p 8080:8080 --name tasks-api-initial tasks-api:initial
```

Stop a running container with `docker stop tasks-api` (or `docker stop tasks-api-initial`).

---

## Reproducing Security Scans Locally

### Windows (PowerShell)

```powershell
# SAST (Semgrep)
powershell -ExecutionPolicy Bypass -File .\scripts\run-sast.ps1

# Secrets detection (Gitleaks — always redacted)
powershell -ExecutionPolicy Bypass -File .\scripts\run-secrets-scan.ps1

# SCA (Maven dependency tree + Trivy fs)
powershell -ExecutionPolicy Bypass -File .\scripts\run-sca.ps1

# SBOM generation (Syft CycloneDX) + Trivy SBOM scan
powershell -ExecutionPolicy Bypass -File .\scripts\run-sbom.ps1

# Container scan (Trivy config + image + Syft image SBOM)
powershell -ExecutionPolicy Bypass -File .\scripts\run-container-scan.ps1

# Provenance verification + tampered-copy rejection test (download JAR from main run first)
powershell -ExecutionPolicy Bypass -File .\scripts\verify-provenance.ps1 -ArtifactPath tmp-verify\tasks-api.jar -TestTamper
```

### Linux / macOS (Bash)

```bash
./scripts/run-sast.sh
./scripts/run-secrets-scan.sh
./scripts/run-sca.sh
./scripts/run-sbom.sh
./scripts/run-container-scan.sh
./scripts/verify-provenance.sh tmp-verify/tasks-api.jar ouahabiissam/devsecops-tasks-api reports/after --test-tamper
```

---

## Security Documentation

- [docs/threat-model.md](docs/threat-model.md) — STRIDE threat model, trust boundaries & Mermaid flow diagram
- [docs/pipeline-hardening.md](docs/pipeline-hardening.md) — Least-privilege permissions, 40-char SHA pinning & PR security
- [docs/sast-analysis.md](docs/sast-analysis.md) — Semgrep rulesets, false-positive analysis & SQLi lab remediation
- [docs/secrets-management.md](docs/secrets-management.md) — Gitleaks baseline/lab, secrets architecture & incident response playbook
- [docs/sca-prioritization.md](docs/sca-prioritization.md) — 86-CVE prioritization matrix (live CISA KEV / EPSS) & `86 → 0` upgrade log
- [docs/sbom-vs-report-vs-provenance.md](docs/sbom-vs-report-vs-provenance.md) — CycloneDX SBOM breakdown & 3-concept comparison
- [docs/container-security.md](docs/container-security.md) — Baseline vs. hardened Docker comparison (`328 → 0` CVEs, `828 MB → 416 MB`)
- [docs/provenance.md](docs/provenance.md) — SLSA v1.0, Sigstore/Cosign & GitHub Artifact Attestations verification
- [docs/security-policy.md](docs/security-policy.md) — Blocking Security Gates policy, triage & exception/waiver process
- [docs/scenarios.md](docs/scenarios.md) — 6 experimental security scenarios (all 7 required subsections each)
- [docs/report.md](docs/report.md) — Rapport technique final (17 sections)
