# Experimental Security Scenarios (`Partie 10.1`)

> **Course Requirement (`Projet2_CCN_SDIA.pdf`, pp. 13–14):** Document at least **5 experimental security scenarios** across multiple security domains. Every scenario must include all **7 required subsections**:
> 1. Description du risque *(Risk description)*
> 2. Outil et configuration utilisés *(Tool and configuration used)*
> 3. Procédure expérimentale *(Experimental procedure)*
> 4. Résultat observé *(Observed result)*
> 5. Analyse de l'impact *(Impact analysis)*
> 6. Correction ou mesure préventive *(Fix or preventive measure)*
> 7. Résultat du nouveau test *(Re-test result)*

---

## Scenario 1 — SAST: SQL Injection Detection & Remediation

- **Domain:** Static Application Security Testing (SAST)
- **Status:** Completed (`lab/sast-test`, never merged into `main`)
- **Evidence:**
  - Local detection report: [reports/before/semgrep-lab-detected.json](../reports/before/semgrep-lab-detected.json) & [.txt](../reports/before/semgrep-lab-detected.txt)
  - Local fixed report: [reports/after/semgrep-lab-fixed.json](../reports/after/semgrep-lab-fixed.json) & [.txt](../reports/after/semgrep-lab-fixed.txt)
  - GitHub Actions detection screenshot: [docs/evidence/03-semgrep-detected.png](evidence/03-semgrep-detected.png)
  - GitHub Actions clean re-scan screenshot: [docs/evidence/04-semgrep-fixed.png](evidence/04-semgrep-fixed.png)
  - Detailed analysis: [docs/sast-analysis.md](sast-analysis.md)

### 1. Description du risque *(Risk description)*
Building SQL queries by concatenating untrusted user input directly into a JDBC `Statement.executeQuery(...)` string introduces a **SQL Injection vulnerability (`CWE-89`, OWASP `A05:2025 - Injection`)**. An attacker could manipulate the query syntax to bypass filtering logic, read unauthorized database rows, or alter/delete data depending on database privileges.

### 2. Outil et configuration utilisés *(Tool and configuration used)*
- **Tool:** Semgrep `1.189.0` (OSS engine)
- **Container Image (pinned by digest):** `semgrep/semgrep@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40`
- **Rulesets:** `p/java`, `p/owasp-top-ten`, `p/security-audit` (`690` community code rules loaded; `94` applicable rules run: `86` `java`, `8` `<multilang>`) *(Note: `p/spring` returned `HTTP 404` on the Semgrep Registry during testing.)*
- **Flags:** `--metrics=off --json -o reports/semgrep.json src/`
- **CI/CD job:** `semgrep` (`SAST (Semgrep)`) in [ci-security.yml](../.github/workflows/ci-security.yml) with `permissions: { contents: read }`, `timeout-minutes: 15`, and `if: always()` artifact upload (`semgrep-report`).
- **Reproduction scripts:** [scripts/run-sast.ps1](../scripts/run-sast.ps1) and [scripts/run-sast.sh](../scripts/run-sast.sh).

### 3. Procédure expérimentale *(Experimental procedure)*
1. Confirmed clean baseline scan on `main` (`11` Git-tracked files in `src/` → `0` findings).
2. Created an isolated lab branch `lab/sast-test` from `main` (never deployed and never merged into `main`).
3. Added an unreferenced demo class `src/main/java/com/example/tasksapi/lab/UnsafeQueryDemo.java` containing a concatenated SQL query passed to `Statement.executeQuery(query)`.
4. Ran Semgrep locally via Docker and saved output to `reports/before/semgrep-lab-detected.json` and `.txt`.
5. Pushed `lab/sast-test` and opened a temporary Pull Request against `main` to verify GitHub Actions (`SAST (Semgrep)`) detected the same flaw, downloaded the `semgrep-report` artifact, and captured `docs/evidence/03-semgrep-detected.png`.
6. Remediated `UnsafeQueryDemo.java` by replacing `Statement` string concatenation with a parameterized `PreparedStatement`.
7. Re-ran Semgrep locally (`reports/after/semgrep-lab-fixed.json` and `.txt`), verified compilation (`mvn -B -q test-compile`), pushed the fix to `lab/sast-test`, and captured `docs/evidence/04-semgrep-fixed.png`.
8. Copied only `docs/sast-analysis.md`, `reports/`, and screenshots onto a clean branch (`docs/sast-lab-results`) to merge into `main`, leaving `UnsafeQueryDemo.java` isolated on `lab/sast-test`.

### 4. Résultat observé *(Observed result)*
Both the local scan and the GitHub Actions CI artifact (`semgrep-report`) flagged **1 blocking finding** across **12** scanned files (`errors: []`, `skipped_rules: []`):
- **Rule ID:** `java.lang.security.audit.formatted-sql-string.formatted-sql-string`
- **Severity:** `ERROR` (`likelihood: HIGH`, `impact: MEDIUM`, `confidence: MEDIUM`)
- **Location:** `src/main/java/com/example/tasksapi/lab/UnsafeQueryDemo.java:22` (cols 29–58)
- **Classifications:** `CWE-89` (SQL Injection), `OWASP A05:2025 - Injection` (`A03:2021`, `A01:2017`)
- **Message:** *"Detected a formatted string in a SQL statement. This could lead to SQL injection if variables in the SQL statement are not properly sanitized. Use a prepared statements (java.sql.PreparedStatement) instead. You can obtain a PreparedStatement using 'connection.prepareStatement'."*

*(Note: During Phase 4, `--error` was not yet enforced on the `semgrep` CI job, so the job logged the finding and uploaded the artifact while exiting `0`. Blocking Security Gate enforcement is configured in Phase 10 / Scenario 5.)*

### 5. Analyse de l'impact *(Impact analysis)*
- **In this lab:** `UnsafeQueryDemo` was never wired to any REST controller or external database and was never merged into `main`, so actual exposure was zero.
- **If introduced into production code:** An attacker supplying crafted input (e.g., `' OR '1'='1`) to an endpoint backed by raw concatenated SQL could dump arbitrary rows from the `tasks` table (confidentiality loss) or execute injected SQL statements depending on the JDBC driver/database configuration (integrity/availability loss). This also undermines application trust even when other supply chain layers are clean.

### 6. Correction ou mesure préventive *(Fix or preventive measure)*
- **Immediate fix (on `lab/sast-test`):** Replaced string concatenation and `Statement` with a parameterized `PreparedStatement` using a positional `?` placeholder and `statement.setString(1, userInput)`:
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
- **Preventive controls:**
  - Production code in `tasks-api` exclusively uses Spring Data JPA (`JpaRepository`), which parameterizes queries by default.
  - Automated Semgrep SAST scanning runs on every `push` and `pull_request` to `main`.
  - Phase 10 adds `--error` / `security-gate` enforcement so `ERROR`-level SAST findings automatically block PR merges.

### 7. Résultat du nouveau test *(Re-test result)*
- Re-running Semgrep `1.189.0` (`p/java`, `p/owasp-top-ten`, `p/security-audit`) on all **12** Git-tracked files after the `PreparedStatement` fix produced:
  - **Findings:** **`0` (`0` blocking)**
  - **Errors:** `0` (`errors: []`, `skipped_rules: []`)
  - **Compilation:** `mvn -B -q test-compile` exited `0`
- Confirmed via [reports/after/semgrep-lab-fixed.json](../reports/after/semgrep-lab-fixed.json), [reports/after/semgrep-lab-fixed.txt](../reports/after/semgrep-lab-fixed.txt), and [docs/evidence/04-semgrep-fixed.png](evidence/04-semgrep-fixed.png).

---

## Scenarios 2–6 *(Placeholders for Phases 5–10)*

- **Scenario 2 (Secrets — Gitleaks):** `[TODO — Phase 5]`
- **Scenario 3 (SCA / Dependencies — Trivy):** `[TODO — Phase 6]`
- **Scenario 4 (Container / Dockerfile — Trivy):** `[TODO — Phase 8]`
- **Scenario 5 (Security Gate Blocking):** `[TODO — Phase 10]`
- **Scenario 6 (Integrity & Provenance — Tampered Artifact Verification):** `[TODO — Phase 9]`
