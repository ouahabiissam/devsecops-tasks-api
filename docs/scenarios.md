# Experimental Security Scenarios (`Partie 10.1`)

> **Course Requirement (`Projet2_CCN_SDIA.pdf`, pp. 13–14):** Document at least **5 experimental security scenarios** across multiple security domains. Every scenario below includes all **7 required subsections**:
> 1. Description du risque *(Risk description)*
> 2. Outil et configuration utilisés *(Tool and exact configuration used)*
> 3. Procédure expérimentale *(Step-by-step reproducible procedure)*
> 4. Résultat observé *(Observed result — real outputs only)*
> 5. Analyse de l'impact *(Impact analysis)*
> 6. Correction ou mesure préventive *(Fix or preventive measure)*
> 7. Résultat du nouveau test *(Re-test result after fix — real outputs only)*

---

## Scenario 1 — SAST: SQL Injection Detection & Remediation

- **Domain:** Static Application Security Testing (SAST)
- **Status:** Completed (`lab/sast-test`, never merged into `main`)
- **Evidence:**
  - Local detection report: [reports/before/semgrep-lab-detected.json](../reports/before/semgrep-lab-detected.json) & [.txt](../reports/before/semgrep-lab-detected.txt)
  - Local fixed report: [reports/after/semgrep-lab-fixed.json](../reports/after/semgrep-lab-fixed.json) & [.txt](../reports/after/semgrep-lab-fixed.txt)
  - Screenshots: [docs/evidence/03-semgrep-detected.png](evidence/03-semgrep-detected.png), [docs/evidence/04-semgrep-fixed.png](evidence/04-semgrep-fixed.png)
  - Detailed analysis: [docs/sast-analysis.md](sast-analysis.md)

### 1. Description du risque *(Risk description)*
Building SQL queries by concatenating untrusted user input directly into a JDBC `Statement.executeQuery(...)` string introduces a **SQL Injection vulnerability (`CWE-89`, OWASP `A05:2025 - Injection`)**. An attacker could alter query syntax to bypass filters, exfiltrate database rows, or modify/delete data depending on database privileges.

### 2. Outil et configuration utilisés *(Tool and configuration used)*
- **Tool:** Semgrep `1.189.0` (OSS engine)
- **Pinned container image:** `semgrep/semgrep@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40`
- **Rulesets:** `p/java`, `p/owasp-top-ten`, `p/security-audit` (`690` community code rules loaded; `94` applicable rules run: `86` `java`, `8` `<multilang>`) *(Note: `p/spring` returned `HTTP 404` on the Semgrep Registry during testing.)*
- **Flags:** `--metrics=off --json -o reports/semgrep.json src/` (Phase 10 adds `--error` for blocking gate enforcement)
- **CI/CD job:** `semgrep` (`SAST (Semgrep)`) in [ci-security.yml](../.github/workflows/ci-security.yml) (`permissions: { contents: read }`, `timeout-minutes: 15`, `if: always()` upload of `semgrep-report`).
- **Reproduction scripts:** [scripts/run-sast.ps1](../scripts/run-sast.ps1) and [scripts/run-sast.sh](../scripts/run-sast.sh).

### 3. Procédure expérimentale *(Experimental procedure)*
1. Confirmed clean baseline scan on `main` (`11` Git-tracked files in `src/` → `0` findings).
2. Created isolated lab branch `lab/sast-test` from `main` (never merged or deployed).
3. Added unreferenced demo class `src/main/java/com/example/tasksapi/lab/UnsafeQueryDemo.java` with string concatenation into `Statement.executeQuery(query)`.
4. Ran Semgrep locally via Docker and saved output to `reports/before/semgrep-lab-detected.json` and `.txt`.
5. Pushed `lab/sast-test` and opened a temporary PR against `main` to confirm CI (`SAST (Semgrep)`) detected the same flaw, downloaded `semgrep-report`, and captured `docs/evidence/03-semgrep-detected.png`.
6. Replaced `Statement` concatenation with a parameterized `PreparedStatement`.
7. Re-ran Semgrep locally (`reports/after/semgrep-lab-fixed.json` and `.txt`), verified compilation (`mvn -B -q test-compile`), pushed to `lab/sast-test`, and captured `docs/evidence/04-semgrep-fixed.png`.
8. Copied only safe docs/reports/screenshots onto clean branch `docs/sast-lab-results` to merge into `main`, leaving `UnsafeQueryDemo.java` isolated on `lab/sast-test`.

### 4. Résultat observé *(Observed result)*
Both the local scan and the GitHub Actions CI artifact (`semgrep-report`) flagged **1 blocking finding** across **12** scanned files (`errors: []`, `skipped_rules: []`):
- **Rule ID:** `java.lang.security.audit.formatted-sql-string.formatted-sql-string`
- **Severity:** `ERROR` (`likelihood: HIGH`, `impact: MEDIUM`, `confidence: MEDIUM`)
- **Location:** `src/main/java/com/example/tasksapi/lab/UnsafeQueryDemo.java:22` (cols 29–58)
- **Classifications:** `CWE-89`, `OWASP A05:2025 - Injection` (`A03:2021`, `A01:2017`)
- **Quoted message:** *"Detected a formatted string in a SQL statement. This could lead to SQL injection if variables in the SQL statement are not properly sanitized. Use a prepared statements (java.sql.PreparedStatement) instead. You can obtain a PreparedStatement using 'connection.prepareStatement'."*

*(Note: In Phase 4, `--error` was not yet enabled in CI, so the job logged the finding and uploaded the artifact while exiting `0`. Blocking enforcement is enabled in Phase 10 / Scenario 5.)*

### 5. Analyse de l'impact *(Impact analysis)*
- **In this lab:** `UnsafeQueryDemo` was never wired to any REST endpoint or external database and never merged into `main`, so actual exposure was zero.
- **In production:** Crafted input (e.g., `' OR '1'='1`) passed into raw concatenated SQL enables unauthorized data extraction (confidentiality loss) or query manipulation/deletion (integrity and availability loss).

### 6. Correction ou mesure préventive *(Fix or preventive measure)*
- **Fix (on `lab/sast-test`):** Switched to parameterized `PreparedStatement` with positional `?` binding:
  ```java
  // Before (vulnerable)
  String query = "SELECT title FROM tasks WHERE title = '" + userInput + "'";
  try (Statement statement = connection.createStatement();
       ResultSet rs = statement.executeQuery(query)) { ... }

  // After (remediated)
  String query = "SELECT title FROM tasks WHERE title = ?";
  try (PreparedStatement statement = connection.prepareStatement(query)) {
      statement.setString(1, userInput);
      try (ResultSet rs = statement.executeQuery()) { ... }
  }
  ```
- **Preventive controls:** Production code uses Spring Data JPA (`JpaRepository`) parameterized queries exclusively; Semgrep runs on every `push`/`pull_request` to `main` with `--error` enforced in Phase 10.

### 7. Résultat du nouveau test *(Re-test result)*
- Re-running Semgrep `1.189.0` (`p/java`, `p/owasp-top-ten`, `p/security-audit`) on all **12** Git-tracked files returned:
  - **Findings:** **`0` (`0` blocking)**
  - **Errors:** `0` (`errors: []`, `skipped_rules: []`)
  - **Compilation:** `mvn -B -q test-compile` exited `0`
- Confirmed in [reports/after/semgrep-lab-fixed.json](../reports/after/semgrep-lab-fixed.json), [reports/after/semgrep-lab-fixed.txt](../reports/after/semgrep-lab-fixed.txt), and [docs/evidence/04-semgrep-fixed.png](evidence/04-semgrep-fixed.png).

---

## Scenario 2 — Secrets Detection: Synthetic Credential Leak & History Risk

- **Domain:** Secrets Detection & Git History Hygiene
- **Status:** Completed (`lab/secrets-test`, closed without merging and deleted)
- **Evidence:**
  - Baseline clean report: [reports/before/gitleaks.json](../reports/before/gitleaks.json)
  - Redacted lab detection report: [reports/before/gitleaks-lab-detected.json](../reports/before/gitleaks-lab-detected.json)
  - Clean branch report: [reports/after/gitleaks-clean.json](../reports/after/gitleaks-clean.json)
  - Screenshot: [docs/evidence/05-gitleaks-detected.png](evidence/05-gitleaks-detected.png)
  - Detailed analysis & playbook: [docs/secrets-management.md](secrets-management.md)

### 1. Description du risque *(Risk description)*
Hardcoding API keys, passwords, or access tokens in source code or configuration files exposes them to anyone with read access to the repository, clones, forks, CI logs, or artifacts. Critically, **deleting a leaked secret in a later commit does not remove it from Git history**.

### 2. Outil et configuration utilisés *(Tool and configuration used)*
- **Tool:** Gitleaks `v8.30.1` (SHA-256 verified official binary; Linux CI hash `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`, Windows hash `D29144DEFF3A68AA93CED33DDDF84B7FDC26070ADD4AA0F4513094C8332AFC4E`)
- **Configuration:** [.gitleaks.toml](../.gitleaks.toml) (`useDefault = true`, zero broad allowlists)
- **Flags:** `gitleaks detect --source . --config .gitleaks.toml --report-format json --report-path reports/gitleaks.json --redact=100 --exit-code 1 --verbose`
- **CI/CD job:** `gitleaks` (`Secrets Scan (Gitleaks)`) in [ci-security.yml](../.github/workflows/ci-security.yml) using **`fetch-depth: 0`** (full Git history) and `persist-credentials: false`, uploading `gitleaks-report-redacted` with `if: always()`.
- **Reproduction scripts:** [scripts/run-secrets-scan.ps1](../scripts/run-secrets-scan.ps1) and [scripts/run-secrets-scan.sh](../scripts/run-secrets-scan.sh).

### 3. Procédure expérimentale *(Experimental procedure)*
1. Verified clean baseline on `main`: `7` commits scanned (`106.13 KB` in `390ms`) → `no leaks found` (exit `0`).
2. Created isolated branch `lab/secrets-test` from `main`.
3. Added a purely **synthetic, non-functional** test credential in `src/main/resources/application-lab.properties` marked `# FAKE TEST VALUE - NOT REAL` (commit `f093545d5429c7fb759bfc24b499270f584c5df7`). *(Note: an initial `sk-fake-...` test string was skipped by Gitleaks' built-in `fake` stopword list; switching to a synthetic `sk-test-...` string triggered rule detection.)*
4. Ran Gitleaks locally with `--redact=100` and saved [reports/before/gitleaks-lab-detected.json](../reports/before/gitleaks-lab-detected.json).
5. Pushed `lab/secrets-test` and opened a temporary PR to confirm CI failed with exit `1`, capturing `docs/evidence/05-gitleaks-detected.png`.
6. Replaced the hardcoded value with `${APP_API_KEY:}` (commit `653286d`) and added `.env.example` (empty placeholder only).
7. Compared `--no-git` (working tree only) vs. full-history scanning (`fetch-depth: 0`) to prove a replacement commit does **not** erase Git history.
8. Copied only safe docs, `.env.example`, and redacted reports onto clean branch `docs/secrets-remediation` (no secret commit in ancestry), closed the lab PR without merging, and deleted `lab/secrets-test` locally and remotely.

### 4. Résultat observé *(Observed result)*
From [reports/before/gitleaks-lab-detected.json](../reports/before/gitleaks-lab-detected.json) (`GITLEAKS_EXIT=1`, `9` commits scanned, `117.31 KB` in `1.07s`, `leaks found: 1`):
- **Rule ID:** `generic-api-key`
- **File / Line:** `src/main/resources/application-lab.properties:3`
- **Commit:** `f093545d5429c7fb759bfc24b499270f584c5df7`
- **Entropy:** `4.2715983`
- **Redaction verified:** `"Match": "app.lab.api-key=REDACTED"`, `"Secret": "REDACTED"`
- **History persistence proof (after replacement commit `653286d`):**
  - `--no-git` (working tree only): `no leaks found` (`exit 0`)
  - Full-history scan (`11` commits): **still flagged `f093545d5429c7fb759bfc24b499270f584c5df7` (`leaks found: 1`, `exit 1`)**!
- **Bonus observation:** Before deleting remote `origin/lab/secrets-test`, even the clean PR `docs/secrets-remediation` failed Gitleaks CI because `fetch-depth: 0` fetched all remote refs — proving full-repo scanning catches leaks on any existing branch.

### 5. Analyse de l'impact *(Impact analysis)*
- **In this lab:** Only a synthetic non-functional string was used, and all saved reports were verified to contain `0` unredacted occurrences.
- **If a real secret leaked:** Attackers scraping public Git history could steal cloud keys, database credentials, or PATs within minutes, leading to unauthorized access, billing abuse, or supply chain compromise (e.g., pushing malicious commits or images).

### 6. Correction ou mesure préventive *(Fix or preventive measure)*
- **Code fix:** Replaced hardcoded credential with Spring environment variable placeholder `app.api-key=${APP_API_KEY:}` and documented safe local setup in [.env.example](../.env.example) (`.gitignore` excludes `*.env`, `.env.*`, `*.pem`, `*.key`).
- **Incident response rule (real secrets):** Immediately **revoke/rotate** the exposed credential at the provider *first*, audit access logs, and purge Git history with `git filter-repo` when required.
- **Architecture & shift-left controls:** Documented in [docs/secrets-management.md](secrets-management.md) (GitHub Encrypted Secrets/Environments, short-lived OIDC tokens, Vault / AWS Secrets Manager / Azure Key Vault, optional `gitleaks protect --staged` pre-commit hook).

### 7. Résultat du nouveau test *(Re-test result)*
- On clean branch `docs/secrets-remediation` (without secret commit `f093545` in ancestry):
  - `gitleaks detect --source . --config .gitleaks.toml --log-opts=HEAD --report-format json --report-path reports/after/gitleaks-clean.json --redact=100`
  - **Output:** `6 commits scanned. scanned ~101694 bytes (101.69 KB) in 441ms` → **`no leaks found` (`CLEAN_HEAD_EXIT=0`)**.
- Saved clean redacted report: [reports/after/gitleaks-clean.json](../reports/after/gitleaks-clean.json) (`[]`).
- Redaction audit across `reports/`: **`0` unredacted occurrences** of the synthetic test value.

---

## Scenario 3 — SCA: Vulnerable Maven Dependencies (86 → 0 CVEs)

- **Domain:** Software Composition Analysis (SCA) & Supply Chain Dependencies
- **Status:** Completed (upgraded on `main` via Spring Boot `4.2.1`)
- **Evidence:**
  - Before reports: [reports/before/trivy-fs.json](../reports/before/trivy-fs.json), [.txt](../reports/before/trivy-fs.txt), [trivy-fs-high-critical-fixable.txt](../reports/before/trivy-fs-high-critical-fixable.txt), [maven-dependency-tree.txt](../reports/before/maven-dependency-tree.txt)
  - After reports: [reports/after/trivy-fs.json](../reports/after/trivy-fs.json), [.txt](../reports/after/trivy-fs.txt), [maven-dependency-tree.txt](../reports/after/maven-dependency-tree.txt)
  - Screenshot: [docs/evidence/06-Trivy-SCA-check.png](evidence/06-Trivy-SCA-check.png)
  - Prioritization matrix (CVSS, reachability, live CISA KEV & EPSS): [docs/sca-prioritization.md](sca-prioritization.md)

### 1. Description du risque *(Risk description)*
Even with clean application code, declaring an older framework parent (`spring-boot-starter-parent:3.4.5`) pulls in dozens of **transitive third-party libraries** (`tomcat-embed-core`, `spring-webmvc`, `jackson-databind`, `jackson-core`, `logback-core`, `log4j-api`, etc.) containing known publicly disclosed vulnerabilities (CVEs), including potential RCE, auth bypass, DoS, and deserialization flaws.

### 2. Outil et configuration utilisés *(Tool and configuration used)*
- **Tool:** Trivy `v0.77.0` (SHA-256 verified official binary; Linux CI hash `c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6`) + Maven `dependency:tree`
- **Threat intel enrichment (`2026-12-29`):** Live CISA KEV feed (`1,870` entries) and FIRST EPSS API (`api.first.org`)
- **Flags:** `trivy fs --scanners vuln --format json -o reports/trivy-fs.json .` and gate check `--severity HIGH,CRITICAL --ignore-unfixed --exit-code 1`
- **CI/CD job:** `trivy-sca` (`SCA Dependency Scan (Trivy)`) in [ci-security.yml](../.github/workflows/ci-security.yml) (`permissions: { contents: read }`, `timeout-minutes: 15`, `if: always()` upload of `trivy-sca-report`).
- **Reproduction scripts:** [scripts/run-sca.ps1](../scripts/run-sca.ps1) and [scripts/run-sca.sh](../scripts/run-sca.sh).

### 3. Procédure expérimentale *(Experimental procedure)*
1. Exported the full baseline Maven dependency tree (`reports/before/maven-dependency-tree.txt`).
2. Ran baseline Trivy FS scan on `pom.xml` (`Spring Boot 3.4.5`) saving full JSON/table outputs and comparing total vs. fixable `HIGH`/`CRITICAL` CVEs.
3. Enriched all `86` findings with live **CISA KEV** (`0 / 86` hits) and **FIRST EPSS** (`85 / 86` scored; `GHSA-mhm7-754m-9p8w` has no CVE ID), and mapped reachability in [docs/sca-prioritization.md](sca-prioritization.md).
4. Remediated iteratively:
   - Step 1: Bumped `spring-boot-starter-parent` `3.4.5` → `3.5.16` (`86 → 27` CVEs).
   - Step 2: Added managed overrides `tomcat.version=10.1.63`, `jackson-bom.version=2.21.10`, `log4j2.version=2.25.6` (`27 → 7` CVEs; `0` fixable in Boot `3.x`).
   - Step 3: Migrated `spring-boot-starter-parent` → **`4.2.1`** (Spring Framework `7.1.1`, Jackson 3 `tools.jackson.databind`, added `spring-boot-starter-webmvc-test`, removed `3.x` overrides; updated 3 test imports in `TaskControllerIntegrationTest.java`, zero changes in `src/main`).
5. Verified all `9/9` JUnit tests (`mvn -B verify`) and re-ran Trivy FS scan (`reports/after/trivy-fs.json` & `.txt`).

### 4. Résultat observé *(Observed result)*
Baseline scan on `pom.xml` (`Spring Boot 3.4.5`, [reports/before/trivy-fs.json](../reports/before/trivy-fs.json)):
- **Total vulnerabilities:** **`86`** (`12` `CRITICAL`, `30` `HIGH`, `32` `MEDIUM`, `12` `LOW`)
- **Fixable vs. unfixed:** `85` fixable, `1` unfixed (`CVE-2026-59414`, `spring-boot-autoconfigure:3.4.5`, `CRITICAL`)
- **`HIGH + CRITICAL`:** `42` total (`41` fixable)
- **Top affected transitive packages:** `tomcat-embed-core:10.1.40` (`31` CVEs), `spring-webmvc:6.2.6` (`15`), `jackson-databind:2.18.3` (`13`).
- **EPSS spotlight (showing why EPSS complements CVSS):** `CVE-2025-55752` (`HIGH`, `7.5`) had **`47.17%` EPSS** (98.9th pct), `CVE-2025-48988` (`HIGH`, `7.5`) had **`31.71%` EPSS** (98.4th pct), and `CVE-2025-55754` (labeled `LOW` in Trivy, `9.7` GHSA) had **`10.78%` EPSS** (96.1st pct).

### 5. Analyse de l'impact *(Impact analysis)*
- Most `CRITICAL` CVEs targeted **unused features** in `tasks-api` (Tomcat `DIGEST`/`FORM` auth, `RewriteValve`, HTTP/2 TLS, multipart uploads, Spring `SSE`, `XsltView`, WebFlux/Jetty cookies, Jackson polymorphic typing).
- However, relying on unpatched libraries still expands attack surface if new endpoints or features are later enabled, and creates noisy scan failures blocking CI/CD velocity. Prioritization by **Presence + Exposure + Reachability + KEV + EPSS** separated urgent updates (`P1`: `13`) from lower-risk items.

### 6. Correction ou mesure préventive *(Fix or preventive measure)*
- **Upgrade applied ([pom.xml](../pom.xml)):** Upgraded `spring-boot-starter-parent` to **`4.2.1`** (managing Spring Framework `7.1.1`, Tomcat `11.0.30`, Jackson `3.1.9`, Log4j API `2.26.1`, Hibernate `7.4.18.Final`) and added `spring-boot-starter-webmvc-test` (`test` scope).
- **Preventive controls:** Automated `trivy-sca` CI gate blocks merges on any fixable `HIGH`/`CRITICAL` CVE; archived CycloneDX SBOM ([reports/after/sbom-app.cdx.json](../reports/after/sbom-app.cdx.json), `84` components) enables zero-rebuild impact lookups when new zero-days emerge.

### 7. Résultat du nouveau test *(Re-test result)*
- From [reports/after/trivy-fs.txt](../reports/after/trivy-fs.txt) (`Spring Boot 4.2.1`):
  ```text
  │ Target  │ Type │ Vulnerabilities │
  ├─────────┼──────┼─────────────────┤
  │ pom.xml │ pom  │        0        │
  ```
- **Regression tests:** `mvn -B verify` → `BUILD SUCCESS` (`Tests run: 9, Failures: 0, Errors: 0, Skipped: 0`; `TaskControllerIntegrationTest`: `4/4`, `TaskServiceTest`: `5/5`).
- **Overall reduction:** **`86 → 27 → 7 → 0` CVEs (`-100.0%`)**, confirmed by both `trivy fs` and `trivy sbom` (`Java | jar | 0`).

---

## Scenario 4 — Container Security: Insecure Dockerfile & Image Hardening

- **Domain:** Container & Dockerfile Security
- **Status:** Completed (`Dockerfile.initial` preserved for comparison; `Dockerfile` hardened on `main`)
- **Evidence:**
  - Before reports: [reports/before/trivy-image-initial.json](../reports/before/trivy-image-initial.json), [.txt](../reports/before/trivy-image-initial.txt), [trivy-dockerfile-initial.json](../reports/before/trivy-dockerfile-initial.json), [.txt](../reports/before/trivy-dockerfile-initial.txt)
  - After reports: [reports/after/trivy-image-hardened.json](../reports/after/trivy-image-hardened.json), [.txt](../reports/after/trivy-image-hardened.txt), [trivy-dockerfile-hardened.json](../reports/after/trivy-dockerfile-hardened.json), [.txt](../reports/after/trivy-dockerfile-hardened.txt), [sbom-image.cdx.json](../reports/after/sbom-image.cdx.json), [trivy-sbom-image.json](../reports/after/trivy-sbom-image.json)
  - Screenshot: [docs/evidence/08-docker-hardened.png](evidence/08-docker-hardened.png)
  - Detailed analysis: [docs/container-security.md](container-security.md)

### 1. Description du risque *(Risk description)*
Shipping a single-stage container built on a floating full-JDK base image (`eclipse-temurin:21-jdk`, Ubuntu `26.04`) running as `root` with no `.dockerignore` and no `HEALTHCHECK` enlarges the OS vulnerability surface, risks container-escape privilege escalation (`DS-0002`), leaks unnecessary build context, and allows silent upstream tag drift.

### 2. Outil et configuration utilisés *(Tool and configuration used)*
- **Tools:** Trivy `v0.77.0` (`trivy config` + `trivy image` + `trivy sbom`) and Syft `v1.58.0`
- **Targets:** Baseline [Dockerfile.initial](../Dockerfile.initial) (`tasks-api:initial`) vs. hardened [Dockerfile](../Dockerfile) (`tasks-api:hardened`) + [.dockerignore](../.dockerignore)
- **CI/CD job:** `docker-security` (`Container Security (Trivy & Syft)`) in [ci-security.yml](../.github/workflows/ci-security.yml) (`permissions: { contents: read }`, `timeout-minutes: 20`, `if: always()` upload of `docker-security-reports`, Phase 10 `--severity HIGH,CRITICAL --exit-code 1` gates on both Dockerfile and image).
- **Reproduction scripts:** [scripts/run-container-scan.ps1](../scripts/run-container-scan.ps1) and [scripts/run-container-scan.sh](../scripts/run-container-scan.sh).

### 3. Procédure expérimentale *(Experimental procedure)*
1. Built `tasks-api:initial` from `Dockerfile.initial`, recorded image size (`docker images`) and runtime user (`docker exec ... id`), and scanned with `trivy image` and `trivy config`.
2. Created `.dockerignore` excluding `.git`, `docs`, `reports`, `scripts`, `target`, `*.env`/`.env*`, `*.pem`, `*.key`, and IDE files.
3. Hardened `Dockerfile`: multi-stage build, full `@sha256:...` digest pinning, `apk upgrade --no-cache`, dedicated non-root `appuser` (`10001:10001`), `--chown=root:appgroup --chmod=0440` read-only JAR, `JAVA_TOOL_OPTIONS` container flags, and `HEALTHCHECK`.
4. Built `tasks-api:hardened`, smoke-tested all CRUD endpoints (`POST`, `GET`, `PUT`, `DELETE /api/tasks`), verified non-root `id` and JAR permissions, and re-ran `trivy config`, `trivy image`, `syft`, and `trivy sbom`.

### 4. Résultat observé *(Observed result)*
Baseline **`tasks-api:initial`** (`b49c5094d13a`, Ubuntu `26.04`):
- **Image size:** `828 MB` disk usage / `274 MB` content size (build context `54.74 MB`)
- **Runtime user:** `uid=0(root) gid=0(root)`
- **Total vulnerabilities:** **`328`** (`171` fixable; `0` secrets):
  - OS (`ubuntu 26.04`): **`321`** (`6` `HIGH`, `303` `MEDIUM`, `12` `LOW`; `164/321` fixable) — incl. `CVE-2026-136270` (`libc6` family) and `CVE-2026-150246` (`login.defs`/`passwd`)
  - Bundled Go binary (`/usr/bin/pebble`, `stdlib v1.27.3`): **`7`** (`5` `HIGH`, `2` `MEDIUM`; `7/7` fixable)
  - App JAR (`tasks-api.jar`, Boot `4.2.1`): `0`
- **Dockerfile misconfigurations (`trivy config Dockerfile.initial`):**
  ```text
  Tests: 27 (SUCCESSES: 25, FAILURES: 2)
  Failures: 2 (UNKNOWN: 0, LOW: 1, MEDIUM: 0, HIGH: 1, CRITICAL: 0)
  DS-0002 (HIGH): Specify at least 1 USER command in Dockerfile with non-root user as argument
  DS-0026 (LOW): Add HEALTHCHECK instruction in your Dockerfile
  ```

### 5. Analyse de l'impact *(Impact analysis)*
- Running as `root` inside a container dramatically raises the blast radius of any RCE or container runtime bug.
- Carrying a full Ubuntu JDK + `perl` + `binutils` + `curl` + `pebble` binary adds hundreds of attackable packages (`328` CVEs) unrelated to executing `tasks-api.jar`, doubling image size and download/attack surface.

### 6. Correction ou mesure préventive *(Fix or preventive measure)*
- Multi-stage build: `maven:3.9-eclipse-temurin-21-alpine@sha256:308cba8b638ed7e4658cea3f8399066219466211c805f6d5728c3c9c7614661b` (removes `/root/.m2` after build) → `eclipse-temurin:21-jre-alpine@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70`.
- `apk upgrade --no-cache`, `USER 10001:10001` (`appuser`), `--chown=root:appgroup --chmod=0440 /app/app.jar`, `.dockerignore`, safe JVM container flags, and `HEALTHCHECK` calling `http://127.0.0.1:8080/api/tasks`.

### 7. Résultat du nouveau test *(Re-test result)*
Hardened **`tasks-api:hardened`** (`6311c1478eb3`, Alpine `3.24.4`):
- **Build context:** `54.74 MB` → **`26.42 kB`** (`-99.95%`)
- **Image size:** `828 MB` → **`416 MB`** disk usage (`-49.8%`); `274 MB` → **`131 MB`** content size (`-52.2%`)
- **Runtime user & JAR perms:** `uid=10001(appuser) gid=10001(appgroup)` and `-r--r----- 1 root appgroup /app/app.jar`
- **Functional smoke tests:** `POST` `201`, `GET` `200`, `PUT` `200`, `DELETE` `204` (all passed)
- **Trivy results ([reports/after/trivy-dockerfile-hardened.txt](../reports/after/trivy-dockerfile-hardened.txt) & [trivy-image-hardened.txt](../reports/after/trivy-image-hardened.txt)):**
  - `Dockerfile`: **`0` misconfigurations** (`27/27` passed)
  - `tasks-api:hardened (alpine 3.24.4)`: **`0` vulnerabilities** (`73` packages)
  - `app/app.jar`: **`0` vulnerabilities**
- **Image SBOM ([reports/after/sbom-image.cdx.json](../reports/after/sbom-image.cdx.json)):** `1,369` components; `trivy sbom` → **`0` vulnerabilities** ([reports/after/trivy-sbom-image.json](../reports/after/trivy-sbom-image.json)).

---

## Scenario 5 — Security Gate Blocking: Policy Enforcement in Pull Request

- **Domain:** Automated CI/CD Security Gates & Branch Protection
- **Status:** Completed (`lab/gate-block-test`, PR `#17`, closed without merging)
- **Evidence:**
  - Workflow configuration: [ci-security.yml](../.github/workflows/ci-security.yml)
  - Security Policy: [docs/security-policy.md](security-policy.md)
  - Branch protection / gate config screenshot: [docs/evidence/11-security-gates-config.png](evidence/11-security-gates-config.png)
  - Blocked PR screenshot: [docs/evidence/12-gate-blocked-pr.png](evidence/12-gate-blocked-pr.png)
  - Passed PR screenshot: [docs/evidence/13-gate-passed-pr.png](evidence/13-gate-passed-pr.png)
  - Pull Request: https://github.com/ouahabiissam/devsecops-tasks-api/pull/17 (state: `CLOSED`)
  - Blocked run (`failure`): https://github.com/ouahabiissam/devsecops-tasks-api/actions/runs/52610866253
  - Fixed run (`success`): https://github.com/ouahabiissam/devsecops-tasks-api/actions/runs/52612405485

### 1. Description du risque *(Risk description)*
Informational security scans that exit `0` when vulnerabilities or misconfigurations are detected fail to stop bad code from reaching `main`. Without **blocking Security Gates** coupled to **Branch Protection**, developers can accidentally or maliciously merge failing builds, secrets, `ERROR`-level SAST flaws, or insecure containers and even generate provenance attestations for compromised artifacts.

### 2. Outil et configuration utilisés *(Tool and configuration used)*
- **Blocking gates configured in [ci-security.yml](../.github/workflows/ci-security.yml):**
  - **Gate 1 (`build-and-test`):** `mvn -B clean verify` (fails on compile or JUnit failure)
  - **Gate 2 (`gitleaks`):** `--exit-code 1 --redact=100` (fails on any secret in full Git history)
  - **Gate 3 (`semgrep`):** `--error` (fails on any `ERROR`-severity finding)
  - **Gate 4a (`trivy-sca`):** `trivy fs --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1`
  - **Gate 4b (`docker-security`):** `trivy config --severity HIGH,CRITICAL --exit-code 1 Dockerfile` and `trivy image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 tasks-api:hardened`
  - **Summary Gate (`security-gate`):** `if: always()`, `permissions: {}`, verifies `result == "success"` for all 6 jobs (`build-and-test`, `semgrep`, `gitleaks`, `trivy-sca`, `sbom`, `docker-security`), publishes Markdown table to `$GITHUB_STEP_SUMMARY`, and exits `1` on any non-success.
  - **Attestation dependency:** `attest-artifact` declares `needs: [ build-and-test, security-gate ]`.
- **Report preservation:** Every scan/report upload step uses `if: always()` so audit evidence survives gate failures.
- **GitHub Branch Protection:** Required status checks configured on `main` (see [docs/evidence/11-security-gates-config.png](evidence/11-security-gates-config.png)).

### 3. Procédure expérimentale *(Experimental procedure)*
1. Merged the Phase 10 blocking gates workflow (`ci/add-security-gates`, PR `#15` & `#16`) into `main` and verified `security-gate` passed green on `main` (run `52609957292`).
2. Created an isolated branch `lab/gate-block-test` from `main`.
3. Temporarily changed `USER 10001:10001` to `USER root` on line `35` of `Dockerfile` (commit `1bd074d7709924a5279450e5d65c08da3bcb49c4`).
4. Pushed `lab/gate-block-test` and opened PR [`#17`](https://github.com/ouahabiissam/devsecops-tasks-api/pull/17) (`test gate block`) against `main`.
5. Observed `Container Security (Trivy & Syft)` fail with `DS-0002 (HIGH)`, **`Security Gate (Policy Enforcement)` fail**, `Attest Build Provenance (SLSA)` stay `skipped`, and GitHub block the Merge button. Captured [docs/evidence/12-gate-blocked-pr.png](evidence/12-gate-blocked-pr.png).
6. Restored `USER 10001:10001` (commit `2dfe1af79ffcb1ce145afb355203cfbbdae85622`), pushed to `lab/gate-block-test`, confirmed all 6 scan/build jobs and `security-gate` passed green, captured [docs/evidence/13-gate-passed-pr.png](evidence/13-gate-passed-pr.png), and closed PR `#17` without merging.

### 4. Résultat observé *(Observed result)*
- **Local workflow static audit:** Verified `19 / 19` `uses:` references pinned by full 40-char commit SHA (`UNPINNED_COUNT=0`), top-level `permissions: {}`, `security-gate` `permissions: {}`, and `if: always()` on every report upload.
- **Blocked PR run** ([`52610866253`](https://github.com/ouahabiissam/devsecops-tasks-api/actions/runs/52610866253), commit `1bd074d7709924a5279450e5d65c08da3bcb49c4`, conclusion: **`failure`**):

| Job | Result |
|---|---|
| `Build, Test & Package` | `success` |
| `SAST (Semgrep)` | `success` |
| `Secrets Scan (Gitleaks)` | `success` |
| `SCA Dependency Scan (Trivy)` | `success` |
| `SBOM Generation & Scan (Syft / CycloneDX)` | `success` |
| `Container Security (Trivy & Syft)` | **`failure`** |
| `Security Gate (Policy Enforcement)` | **`failure`** |
| `Attest Build Provenance (SLSA)` | `skipped` |

  **Quoted failing step output (`Enforce Container Security Gate`):**
  ```text
  Dockerfile (dockerfile)
  =======================
  Tests: 20 (SUCCESSES: 19, FAILURES: 1)
  Failures: 1 (HIGH: 1, CRITICAL: 0)

  DS-0002 (HIGH): Last USER command in Dockerfile should not be 'root'
  Dockerfile:35
    35 [ USER root
  ```
  Captured in [docs/evidence/12-gate-blocked-pr.png](evidence/12-gate-blocked-pr.png).

### 5. Analyse de l'impact *(Impact analysis)*
- Enforcing non-zero exits plus a unified `security-gate` check eliminates the risk of "scan-and-ignore" drift, blocks merges containing `HIGH`/`CRITICAL` policy violations, and guarantees `attest-artifact` cannot sign unverified or failing builds.
- Report uploads still ran (`if: always()`), preserving forensic artifacts for triage.
- False positives and unfixed CVEs remain manageable through the documented 5-condition, time-bound exception process in [docs/security-policy.md](security-policy.md).

### 6. Correction ou mesure préventive *(Fix or preventive measure)*
- Restored `USER 10001:10001` (`appuser`) in `Dockerfile` (commit `2dfe1af79ffcb1ce145afb355203cfbbdae85622`), removing the `DS-0002 (HIGH)` violation.
- Long-term governance: maintain required status checks on `main` and review any `.trivyignore` / `# nosemgrep:` / `.gitleaks.toml` exceptions before expiry (`30d` max for `HIGH`/`CRITICAL`).

### 7. Résultat du nouveau test *(Re-test result)*
- **Passed PR re-run** ([`52612405485`](https://github.com/ouahabiissam/devsecops-tasks-api/actions/runs/52612405485), commit `2dfe1af79ffcb1ce145afb355203cfbbdae85622`, conclusion: **`success`**):

| Job | Result |
|---|---|
| `Build, Test & Package` | **`success`** |
| `SAST (Semgrep)` | **`success`** |
| `Secrets Scan (Gitleaks)` | **`success`** |
| `SCA Dependency Scan (Trivy)` | **`success`** |
| `SBOM Generation & Scan (Syft / CycloneDX)` | **`success`** |
| `Container Security (Trivy & Syft)` | **`success`** |
| `Security Gate (Policy Enforcement)` | **`success`** |
| `Attest Build Provenance (SLSA)` | `skipped` *(expected on PR — runs only on `push` to `main`)* |

- Captured in [docs/evidence/13-gate-passed-pr.png](evidence/13-gate-passed-pr.png). PR `#17` was closed without merging to keep `main` clean.

---

## Scenario 6 — Integrity & Provenance: Tampered Artifact Rejection

- **Domain:** Software Supply Chain Integrity & Build Provenance (SLSA / Sigstore)
- **Status:** Completed (verified live against `main` run `52568760632`)
- **Evidence:**
  - Valid verification JSON: [reports/after/attestation-verified.json](../reports/after/attestation-verified.json)
  - Tampered rejection output: [reports/after/attestation-tampered-fail.txt](../reports/after/attestation-tampered-fail.txt)
  - Screenshots: [docs/evidence/09-attestation-valid.png](evidence/09-attestation-valid.png), [docs/evidence/10-attestation-tampered.png](evidence/10-attestation-tampered.png)
  - Detailed analysis: [docs/provenance.md](provenance.md)

### 1. Description du risque *(Risk description)*
Without cryptographic provenance verification, consumers downloading `tasks-api.jar` cannot prove it came from the official repository/workflow or detect **artifact substitution or tampering** (e.g., compromised storage, MITM, or malicious replacement of a built binary with a backdoored copy).

### 2. Outil et configuration utilisés *(Tool and configuration used)*
- **Generation (CI):** `actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8` (`v4.2.2`) + `actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333` (`v8.0.2`) inside dedicated job `attest-artifact` in [ci-security.yml](../.github/workflows/ci-security.yml)
  - Scoped permissions (ONLY on this job): `contents: read`, `id-token: write`, `attestations: write`
  - Guard: `if: github.event_name == 'push' && github.ref == 'refs/heads/main'` (never on PRs) and `needs: [ build-and-test, security-gate ]`
- **Verification (local):** GitHub CLI (`gh attestation verify`) via [scripts/verify-provenance.ps1](../scripts/verify-provenance.ps1) (and [scripts/verify-provenance.sh](../scripts/verify-provenance.sh)) with `-TestTamper`.
- **Underlying stack:** **Sigstore** (Fulcio ephemeral OIDC CA + Rekor transparency log) emitting **SLSA v1.0 Provenance** (`https://slsa.dev/provenance/v1`).

### 3. Procédure expérimentale *(Experimental procedure)*
1. Merged the provenance workflow into `main` so `Attest Build Provenance (SLSA)` executed on trusted `push` commit `467e9afd7c6c35c18f7f1146cfbbf1c0a0efaf90` (run `52568760632`).
2. Downloaded the `tasks-api-jar` workflow artifact from that `main` run into `tmp-verify\tasks-api.jar` (`54,730,132` bytes).
3. Ran `powershell -ExecutionPolicy Bypass -File .\scripts\verify-provenance.ps1 -ArtifactPath tmp-verify\tasks-api.jar -TestTamper`, which:
   - Computes the genuine JAR SHA-256 and verifies it via `gh attestation verify --repo ouahabiissam/devsecops-tasks-api --format json`.
   - Copies the JAR to a temporary path, appends `"TAMPERED_LAB_BYTE"`, recomputes SHA-256, and re-runs `gh attestation verify` against the modified copy.
4. Captured screenshots `docs/evidence/09-attestation-valid.png` and `docs/evidence/10-attestation-tampered.png`, and removed temporary binaries afterward.

### 4. Résultat observé *(Observed result)*
**A. Genuine artifact verification — `PASS` ([reports/after/attestation-verified.json](../reports/after/attestation-verified.json)):**
- **Artifact:** `tasks-api.jar`
- **Original SHA-256:** `5560596D147737031AFAAC85112D67A43A187CC5AFA397E486362947331923F4`
- **Predicate type:** `https://slsa.dev/provenance/v1`
- **Source Repo:** `https://github.com/ouahabiissam/devsecops-tasks-api` (`refs/heads/main`, commit `467e9afd7c6c35c18f7f1146cfbbf1c0a0efaf90`, trigger `push`)
- **Build Signer / SAN:** `https://github.com/ouahabiissam/devsecops-tasks-api/.github/workflows/ci-security.yml@refs/heads/main`
- **OIDC Issuer:** `https://token.actions.githubusercontent.com`
- **Sigstore CA / Rekor log:** `CN=sigstore-intermediate,O=sigstore.dev` / Rekor log index `4631909130` (`2026-12-29T16:55:28Z`)

**B. Tampered copy verification — `REJECTED` ([reports/after/attestation-tampered-fail.txt](../reports/after/attestation-tampered-fail.txt)):**
```text
Original SHA256: 5560596D147737031AFAAC85112D67A43A187CC5AFA397E486362947331923F4
Tampered SHA256: A9EFD213A95414A2DCD12AAB48CC63F3B6B09DFDB1EB8BE97F3D166BEFE6D232
Exit code:       1
--- Output ---
Error: HTTP 404: Not Found (https://api.github.com/repos/ouahabiissam/devsecops-tasks-api/attestations/sha256:a9efd213a95414a2dcd12aab48cc63f3b6b09dfdb1eb8be97f3d166befe6d232?per_page=30&predicate_type=https%3A%2F%2Fslsa.dev%2Fprovenance%2Fv1)
```

### 5. Analyse de l'impact *(Impact analysis)*
- Appending even a single short string completely altered the SHA-256 digest (`5560596D...` → `A9EFD213...`), immediately breaking attestation verification.
- Any attacker attempting to swap `tasks-api.jar` outside the trusted `main` workflow cannot forge a matching Sigstore certificate or Rekor transparency-log entry tied to `ouahabiissam/devsecops-tasks-api/.github/workflows/ci-security.yml@refs/heads/main`.

### 6. Correction ou mesure préventive *(Fix or preventive measure)*
- **Preventive controls:**
  - Always verify downloaded artifacts against expected repository and workflow signer identity before deployment/use (`scripts/verify-provenance.ps1` / `.sh`).
  - Keep `id-token: write` and `attestations: write` strictly isolated to `attest-artifact` on `push` to `main` after `security-gate` passes.
  - Remember: a valid attestation proves **origin and integrity**, not zero vulnerabilities — combine it with SAST, Gitleaks, Trivy, and SBOM checks.
- **Note on PowerShell bug fixed during testing:** Updated `scripts/verify-provenance.ps1` to temporarily set `$ErrorActionPreference = "Continue"` around `gh ... 2>&1` so expected `stderr` failure output is captured in `attestation-tampered-fail.txt` instead of aborting early.

### 7. Résultat du nouveau test *(Re-test result)*
- Re-running `powershell -ExecutionPolicy Bypass -File .\scripts\verify-provenance.ps1 -ArtifactPath tmp-verify\tasks-api.jar -TestTamper` exited cleanly (`0`) with:
  - **Genuine copy:** `PASS: Genuine artifact verified!` (printed exact `Signer SAN`, `Issuer`, `Source Repo`, `Source Ref`, and `Build Signer`).
  - **Tampered copy:** `PASS (expected rejection): Tampered copy FAILED verification (exit code 1).` Saved verbatim in [reports/after/attestation-tampered-fail.txt](../reports/after/attestation-tampered-fail.txt).
