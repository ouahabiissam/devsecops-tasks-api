# SBOM Generation & Comparison: Vulnerability Report vs. SBOM vs. Provenance (`Partie 7`)

This document summarizes the **CycloneDX SBOM** generated for `tasks-api` (Spring Boot `4.2.1`) and clearly contrasts three complementary software supply chain artifacts that are often confused.

---

## 1. CycloneDX SBOM Summary (`reports/after/sbom-app.cdx.json`)

- **Generator:** Syft `v1.58.0` (SHA-256 verified release binary)
  - Windows zip SHA-256: `DED1DC54FFA38B527EC49D075AE3725ED1B772582C0388A848CFDAEBBAE73D5F`
  - Linux amd64 tar.gz SHA-256 (used in CI): `8BF6B1B9F1CD0B9EACA595F8F4B45F5D2815850A5B0F78D31FAC0023772D24E8`
- **Format:** `CycloneDX` JSON, spec version **`1.7`**
- **Source scanned:** `.` (after `mvn -B clean package -DskipTests`, packaging `target/tasks-api.jar`, `54.7 MB`)
- **Saved artifacts:**
  - Application SBOM: [reports/after/sbom-app.cdx.json](../reports/after/sbom-app.cdx.json)
  - Trivy SBOM scan: [reports/after/trivy-sbom.json](../reports/after/trivy-sbom.json) & [reports/after/trivy-sbom.txt](../reports/after/trivy-sbom.txt)
  - Container image SBOM (`reports/after/sbom-image.cdx.json`): *will be generated/refreshed after hardening `Dockerfile` in Phase 8.*
- **Reproduction scripts:** [scripts/run-sbom.ps1](../scripts/run-sbom.ps1) and [scripts/run-sbom.sh](../scripts/run-sbom.sh)

### Component Breakdown
| Metric | Value |
|---|---:|
| **Total components** | **`84`** |
| **Type: `library`** | **`81`** (Java JARs, Maven deps, and 3 pinned GitHub Actions) |
| **Type: `file`** | **`3`** (`/.github/workflows/ci-security.yml`, `/pom.xml`, `/target/tasks-api.jar`) |
| **Components with license metadata** | **`70 / 84`** |
| **Trivy SBOM vulnerabilities (`trivy sbom`)** | **`0`** (`Java | jar | 0`) |

### Top Licenses Detected
- `Apache-2.0` (`50` occurrences)
- `BSD-3-Clause` (`26`)
- `MIT` (`20`)
- `EPL-2.0` (`3`)
- `LGPL-2.1-or-later` (`2`)
- `EPL-2.0 OR GPL-2.0-only WITH Classpath-exception-2.0` (`2`)

*(A single library can declare multiple license expressions, so license counts sum above 70.)*

### Key Direct vs. Transitive Dependencies
| Category | Examples (from `sbom-app.cdx.json` & [maven-dependency-tree.txt](../reports/after/maven-dependency-tree.txt)) |
|---|---|
| **Direct Maven dependencies (`6`, `pom.xml`)** | `spring-boot-starter-web:4.2.1`, `spring-boot-starter-data-jpa:4.2.1`, `spring-boot-starter-validation:4.2.1`, `com.h2database:h2:2.5.252` *(runtime)*, `spring-boot-starter-test:4.2.1` *(test)*, `spring-boot-starter-webmvc-test:4.2.1` *(test)* |
| **Key Transitive runtime libraries** | `spring-boot:4.2.1`, `spring-boot-autoconfigure:4.2.1`, `spring-core / spring-context / spring-beans / spring-aop / spring-jdbc / spring-orm / spring-tx:7.1.1`, `spring-data-jpa / spring-data-commons:4.2.1`, `hibernate-core:7.4.18.Final`, `hibernate-validator:9.1.6.Final`, `jackson-core / jackson-databind:3.1.9`, `HikariCP:7.1.0`, `logback-core:1.6.8`, `log4j-api / log4j-to-slf4j:2.26.1`, `slf4j-api / jul-to-slf4j:2.0.20`, `snakeyaml:2.7`, `byte-buddy:1.18.17` |
| **CI/CD workflow components** | `pkg:github/actions/checkout@v7.0.1`, `pkg:github/actions/setup-java@v6.3.0`, `pkg:github/actions/upload-artifact@v7.0.2` |

> **Note on Syft & Trivy interoperability:** `syft .` records `pom.xml` BOM-managed direct entries with version `UNKNOWN` while capturing exact resolved versions from the repackaged JAR (`target/tasks-api.jar`). `trivy sbom` also emits a standard warning that scanning third-party SBOMs can differ slightly from native Trivy SBOMs; here, **both** `trivy fs` (`pom.xml`) and `trivy sbom` (`sbom-app.cdx.json`) confirm **`0` vulnerabilities**.

---

## 2. Vulnerability Report vs. SBOM vs. Provenance Attestation

These three artifacts solve **different** security questions and cannot replace one another:

| Dimension | Vulnerability Report | SBOM (Software Bill of Materials) | Provenance Attestation |
|---|---|---|---|
| **Core Question** | *"What known flaws exist **right now**?"* | *"What **ingredients** are inside this software?"* | *"Can I **cryptographically prove** where and how this artifact was built?"* |
| **Nature** | Point-in-time risk assessment (becomes stale as new CVEs are disclosed) | Structured machine-readable inventory of components, versions, PURLs, and licenses | Signed, tamper-evident metadata linking an artifact's SHA-256 digest to source repo, commit, and workflow identity |
| **Standard Formats** | Trivy JSON / SARIF | **CycloneDX**, SPDX | **SLSA Provenance** (in-toto), Sigstore Cosign bundles |
| **Tools in `tasks-api`** | **Trivy** (`trivy fs`, `trivy image`, `trivy sbom`) | **Syft** (generates CycloneDX JSON) | **GitHub Artifact Attestations** (`actions/attest-build-provenance`, `gh attestation verify`) / **Sigstore Cosign** |
| **Concrete File Example** | [reports/before/trivy-fs.json](../reports/before/trivy-fs.json) (`86` CVEs on Boot `3.4.5`), [reports/after/trivy-fs.json](../reports/after/trivy-fs.json) (`0` CVEs on Boot `4.2.1`) | [reports/after/sbom-app.cdx.json](../reports/after/sbom-app.cdx.json) (`84` components incl. `hibernate-core 7.4.18.Final`, `jackson-databind 3.1.9`) | Provenance bundle generated in **Phase 9** for `target/tasks-api.jar` |
| **What It Guarantees** | Lists CVEs known in the Trivy DB on the scan date | Enables fast impact checks when a **new zero-day CVE** drops tomorrow (without rebuilding!) | Detects **artifact tampering/substitution** and unauthorized builds |
| **What It Does NOT Guarantee** | Does NOT list all safe components or prove who built the JAR | Does NOT tell you if a component is vulnerable or untampered | Does NOT prove the software is free of vulnerabilities or bugs |

### How They Work Together in Practice (Example)
1. **Day 0 (CI Build):** Syft generates `sbom-app.cdx.json` (`84` components), Trivy verifies `0` known CVEs (`trivy-fs.json` & `trivy-sbom.json`), and GitHub Artifact Attestations signs `tasks-api.jar` (Phase 9).
2. **Day 30 (New Zero-Day Announced):** Suppose a critical CVE is disclosed in `jackson-databind:3.1.9`. Instead of re-building every old release, security teams search archived `sbom-app.cdx.json` files (retained 30+ days) to instantly know `tasks-api` is affected — and re-run `trivy sbom` against the updated DB.
3. **Deployment / Consumption:** The consumer verifies the **provenance attestation** (`gh attestation verify`) to confirm the JAR genuinely came from `ouahabiissam/devsecops-tasks-api` and was not swapped in transit.
