# SAST Analysis with Semgrep (`Partie 4`)

Static Application Security Testing (SAST) analyzes source code without executing it to detect dangerous APIs, missing input validation, injection risks, improper sensitive data handling, and insecure coding patterns.

---

## 1. Scan Scope, Tool & Rulesets

- **Tool:** Semgrep `1.189.0` (OSS engine)
- **Container Image (pinned by digest):** `semgrep/semgrep@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40`
- **Target:** `src/` (11 Git-tracked files scanned; 2 files in `src/test/` skipped by default `.semgrepignore` patterns)
- **Rulesets used:**
  - `p/java` — Java language security rules (includes Spring / JDBC / servlet / deserialization / crypto checks)
  - `p/owasp-top-ten` — OWASP Top 10 categories (injection, broken access control, security misconfiguration, sensitive data exposure, etc.)
  - `p/security-audit` — Security auditing rules for risky APIs and bad coding practices
  - *(Note: `p/spring` returned `HTTP 404` on the Semgrep Registry during testing on `2026-12-28`, so it was excluded; Spring/Java checks are covered under `p/java`, `p/owasp-top-ten`, and `p/security-audit`.)*
- **Rules loaded / executed:** `690` community code rules loaded; `94` applicable rules run (`86` `java` + `8` `<multilang>`).
- **Privacy flag:** `--metrics=off`
- **Artifacts produced:**
  - [reports/before/semgrep.json](../reports/before/semgrep.json)
  - [reports/before/semgrep.txt](../reports/before/semgrep.txt)
- **Reproduction scripts:** [scripts/run-sast.ps1](../scripts/run-sast.ps1) and [scripts/run-sast.sh](../scripts/run-sast.sh)

### Files Scanned (11)
1. `src/main/java/com/example/tasksapi/TasksApiApplication.java`
2. `src/main/java/com/example/tasksapi/controller/TaskController.java`
3. `src/main/java/com/example/tasksapi/dto/ErrorResponse.java`
4. `src/main/java/com/example/tasksapi/dto/TaskRequest.java`
5. `src/main/java/com/example/tasksapi/dto/TaskResponse.java`
6. `src/main/java/com/example/tasksapi/exception/GlobalExceptionHandler.java`
7. `src/main/java/com/example/tasksapi/exception/TaskNotFoundException.java`
8. `src/main/java/com/example/tasksapi/model/Task.java`
9. `src/main/java/com/example/tasksapi/repository/TaskRepository.java`
10. `src/main/java/com/example/tasksapi/service/TaskService.java`
11. `src/main/resources/application.properties`

### Security Categories Covered
| Category | Coverage in `tasks-api` Baseline |
|---|---|
| **Dangerous functions / configurations** | No reflection, `Runtime.exec`, unsafe deserialization, or `spring.h2.console.enabled=true` |
| **Input validation** | `@Valid` on `TaskController`, `@NotBlank` and `@Size` constraints on `TaskRequest` and `Task` |
| **Injection risks (SQLi, command, etc.)** | Spring Data JPA (`JpaRepository`) parameterized queries only; no raw SQL concatenation |
| **Sensitive data handling** | No hardcoded credentials; `GlobalExceptionHandler` and `application.properties` suppress stack traces and internal exception details |
| **Bad security practices** | Constructor injection, Java records for DTOs, read-only transactions where appropriate |

---

## 2. Baseline Scan Summary

| Severity | Findings Count | Blocking? |
|---|---|---|
| **ERROR** (High / Critical) | `0` | No |
| **WARNING** (Medium) | `0` | No |
| **INFO** (Low) | `0` | No |
| **Scan / Parse Errors** | `0` | — |
| **Total** | **`0`** | — |

Parsed lines: `~100.0%` (`0` errors, `0` skipped rules).

---

## 3. False Positive vs. True Positive Analysis

Because our minimal baseline application was built with secure defaults (Spring Data JPA, Bean Validation, DTO records, no raw SQL, no secrets, disabled H2 console, suppressed stack traces), the baseline scan reported **0 findings (0 true positives, 0 false positives)**.

### Realistic Java/Spring Boot False Positive Example (Triage Methodology)
In real-world Java projects, Semgrep OSS can emit **false positives** when taint analysis lacks full cross-file context. Example:

```java
// Often flagged by generic string-concatenation SQL rules:
String orderClause = allowedColumns.getOrDefault(sortParam, "created_at"); // strict allowlist
String sql = "SELECT id, title FROM tasks ORDER BY " + orderClause;
jdbcTemplate.query(sql, rowMapper);
```

- **Why a rule may flag it:** Dynamic string concatenation passed to `jdbcTemplate.query(...)` matches a SQL injection sink pattern.
- **Why it is a false positive (if verified):** `orderClause` can only ever hold hardcoded constant column names from a strict allowlist map — attacker input never reaches the SQL string.
- **Safe triage & exception handling:**
  1. Confirm the data flow manually (verify no untrusted input bypasses validation/allowlist).
  2. Prefer refactoring to safe APIs (Spring Data `Sort` / `PreparedStatement`) whenever practical.
  3. Only suppress with `# nosemgrep: <rule-id>` **plus** a written justification comment and review date if refactoring is impractical.
  4. Never suppress an entire directory or disable whole rulesets (`p/owasp-top-ten`) globally.

---

## 4. CI/CD Integration

Added the `semgrep` job to [ci-security.yml](../.github/workflows/ci-security.yml):
- **Permissions:** Explicit `contents: read` (least privilege).
- **Pinned dependencies:** Uses the already-verified 40-char SHA-pinned `actions/checkout` (`v7.0.1`) and `actions/upload-artifact` (`v7.0.2`), plus `semgrep/semgrep` pinned by immutable digest `sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40`.
- **Artifact retention:** Uploads `reports/semgrep.json` as `semgrep-report` (`if: always()`, `retention-days: 14`).
- **Timeout:** `timeout-minutes: 15`.

*(Note: Blocking mode `--error` will be formalized as a mandatory Security Gate in Phase 10 / `security-gate`.)*

---

## 5. Lab Verification (Before / After Fix)

On temporary branch `lab/sast-test`, we introduced an isolated SQL injection flaw in `src/main/java/com/example/tasksapi/lab/UnsafeQueryDemo.java` (never merged into `main` or deployed), verified detection both locally and in GitHub Actions, then remediated it using a parameterized `PreparedStatement`.

| Field | Before (Vulnerable) | After (Fixed) |
|---|---|---|
| **Branch** | `lab/sast-test` | `lab/sast-test` |
| **Files Scanned** | `12` (`94` rules run) | `12` (`94` rules run) |
| **Findings Count** | **`1` (`1` blocking)** | **`0` (`0` blocking)** |
| **Rule ID** | `java.lang.security.audit.formatted-sql-string.formatted-sql-string` | — |
| **Severity** | `ERROR` | — |
| **Classification** | `CWE-89` (SQL Injection), `OWASP A05:2025 - Injection` (`A03:2021`) | — |
| **Location** | `UnsafeQueryDemo.java:22` | — |
| **Saved Local Evidence** | `reports/before/semgrep-lab-detected.json` & `.txt` | `reports/after/semgrep-lab-fixed.json` & `.txt` |
| **CI Artifact Verified** | GitHub Actions `semgrep-report` confirmed exact same `1` finding (`ERROR`, line `22`) | Confirmed clean in [04-semgrep-fixed.png](evidence/04-semgrep-fixed.png) |
| **Screenshot** | [03-semgrep-detected.png](evidence/03-semgrep-detected.png) | [04-semgrep-fixed.png](evidence/04-semgrep-fixed.png) |

### Vulnerable Snippet (Before)
```java
String query = "SELECT title FROM tasks WHERE title = '" + userInput + "'";
try (Statement statement = connection.createStatement();
     ResultSet rs = statement.executeQuery(query)) {
    while (rs.next()) {
        titles.add(rs.getString("title"));
    }
}
```

### Remediated Snippet (After)
```java
String query = "SELECT title FROM tasks WHERE title = ?";
try (PreparedStatement statement = connection.prepareStatement(query)) {
    statement.setString(1, userInput);
    try (ResultSet rs = statement.executeQuery()) {
        while (rs.next()) {
            titles.add(rs.getString("title"));
        }
    }
}
```

**Verification result:** Re-running Semgrep `1.189.0` (`p/java`, `p/owasp-top-ten`, `p/security-audit`) on all `12` Git-tracked files returned **`0` findings (`0` blocking)** and `mvn -B -q test-compile` exited `0`. (In production code, `tasks-api` uses Spring Data JPA `JpaRepository`, which parameterizes queries by default.)

