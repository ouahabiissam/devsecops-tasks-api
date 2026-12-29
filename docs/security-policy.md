# Pipeline Security Policy & Security Gates (`Partie 10`)

This document formalizes the automated **Security Gates** enforced in [ci-security.yml](../.github/workflows/ci-security.yml), along with our false-positive triage rules and time-bound exception/waiver process.

---

## 1. Security Policy & Blocking Criteria

Every Pull Request targeting `main` and every `push` to `main` runs all verification jobs below. Reports and artifacts are **always uploaded (`if: always()`)** even when a gate fails, so reviewers can audit and debug blocked runs immediately.

| Gate | CI Job | Tool & Version | Blocking Threshold | Exit Behavior | Blocks PR Merge? | Blocks Release / Attestation? | Artifact Produced (Retention) |
|---|---|---|---|---|---|---|---|
| **Gate 1 — Build & Tests** | `build-and-test` | Maven + JUnit 5 (`mvn -B clean verify`) | Any compile error or failed unit/integration test | Non-zero exit fails job | **Yes** | **Yes** | `tasks-api-jar` *(on success, 14d)*, `junit-surefire-reports` *(always, 14d)* |
| **Gate 2 — Secrets** | `gitleaks` | Gitleaks `v8.30.1` (`fetch-depth: 0`, `--redact=100`) | **Any** secret detected in working tree or Git history | `--exit-code 1` fails job immediately | **Yes** | **Yes** | `gitleaks-report-redacted` *(always, 14d)* |
| **Gate 3 — SAST** | `semgrep` | Semgrep `1.189.0` (`p/java`, `p/owasp-top-ten`, `p/security-audit`) | Any **`ERROR`**-severity finding (`--error`) | Non-zero exit fails job | **Yes** | **Yes** | `semgrep-report` *(always, 14d)* |
| **Gate 4a — SCA Dependencies** | `trivy-sca` | Trivy `v0.77.0` (`trivy fs --scanners vuln`) | Any **`HIGH` or `CRITICAL`** fixable CVE (`--ignore-unfixed`) | `--exit-code 1` fails job | **Yes** | **Yes** | `trivy-sca-report` *(always, 14d)* |
| **Inventory — SBOM** | `sbom` | Syft `v1.58.0` + Trivy `v0.77.0` (`trivy sbom`) | Scan/generation error (visibility + archival gate) | Non-zero exit fails job | **Yes** | **Yes** | `sbom-cyclonedx` *(always, 30d)* |
| **Gate 4b — Container Security** | `docker-security` | Trivy `v0.77.0` (`trivy config` + `trivy image`) + Syft `v1.58.0` | Any **`HIGH`/`CRITICAL`** Dockerfile misconfiguration **or** fixable **`HIGH`/`CRITICAL`** image CVE | `--exit-code 1` fails job | **Yes** | **Yes** | `docker-security-reports` *(always, 30d)* |
| **Summary Gate** | `security-gate` | GitHub Actions status check (`if: always()`) | **Any** upstream job result `!= "success"` (`failure`, `cancelled`, `skipped`) | Prints Markdown summary table & exits `1` | **Yes** *(required status check on `main`)* | **Yes** (`attest-artifact` has `needs: [build-and-test, security-gate]`) | GitHub Step Summary table |

> **Provenance Gate Note:** `attest-artifact` runs **only** on `push` to `refs/heads/main` **after** `security-gate` returns `success`. Untrusted PRs and failing builds **never** receive a SLSA build provenance attestation.

---

## 2. False Positive Triage Procedure

Before requesting any suppression or waiver, reviewers must verify whether a finding is a **false positive** or a **true positive**:

1. **Inspect the raw evidence artifact** (`semgrep-report`, `gitleaks-report-redacted`, `trivy-sca-report`, or `docker-security-reports`) — never rely solely on a pass/fail icon.
2. **Confirm reachability & data flow:**
   - **SAST (Semgrep):** Trace source-to-sink. Confirm whether untrusted input can reach the flagged API (e.g., constant allowlist vs. string concatenation).
   - **Secrets (Gitleaks):** Confirm whether the flagged value is a real credential or a non-functional placeholder/test string. *(If real → **never** suppress; execute the [Incident Response Playbook](secrets-management.md#4-incident-response-playbook-if-a-real-secret-leaks) immediately!)*
   - **SCA / Container (Trivy):** Check **Presence vs. Exposure vs. Reachability**, plus **CISA KEV** and **EPSS** (see [sca-prioritization.md](sca-prioritization.md)).
3. **Prefer remediation over suppression:** If a clean code fix, env-var refactor, or safe version bump exists, fix it rather than ignoring it.
4. **Never silence broad scopes:** Disabling whole rulesets, entire directories (`src/`, `reports/`), or removing `--error` / `--exit-code 1` from CI is strictly forbidden.

---

## 3. Exception / Waiver Process

When a finding **cannot** be fixed immediately (e.g., `UNFIXED` upstream vulnerability or confirmed false positive where refactoring is impractical), an exception is allowed **only if all 5 conditions are met**:

1. **Documented:** Recorded directly in version control (tool ignore file or inline directive) *and* summarized in PR description.
2. **Technically justified:** Explains *why* remediation is unavailable right now and *why* risk is acceptable (reachability, compensating controls, KEV/EPSS evidence).
3. **Approved by a reviewer:** Merged via Pull Request under `main` branch protection — never self-approved silently.
4. **Narrowly scoped:** Targets a single exact rule ID / CVE ID / line / fingerprint (never wildcard ignores).
5. **Time-bound (expiry date):** Includes an explicit expiration/review date (maximum **30 days** for `CRITICAL`/`HIGH`, **90 days** for `MEDIUM`/`LOW` or confirmed false positives).

---

## 4. How Exceptions Are Tracked per Tool

| Tool | Tracking Mechanism | Mandatory Format Example |
|---|---|---|
| **Trivy** (`trivy-sca`, `docker-security`) | `.trivyignore` (or `.trivyignore.yaml` with `expired_at:`) at repo root | `# CVE-2026-XXXXX — justification: unreachable feature X, KEV=No, owner: <name>, expires: YYYY-MM-DD`<br>`CVE-2026-XXXXX` |
| **Semgrep** (`semgrep`) | Inline `# nosemgrep:` / `// nosemgrep:` on the **exact** line | `// nosemgrep: <rule-id> — FP: column comes from strict allowlist map; reviewer: <name>; expires: 2027-03-31` |
| **Gitleaks** (`gitleaks`) | Narrow fingerprint allowlist in [.gitleaks.toml](../.gitleaks.toml) *(never real secrets!)* | `[allowlist]` with exact `commits` or fingerprint + comment explaining why it is non-secret and review date |

### Governance Review
- Expired exceptions must be re-triaged, upgraded, or renewed with updated justification in a new PR.
- Keep `main` Branch Protection configured to require: `build-and-test`, `semgrep`, `gitleaks`, `trivy-sca`, `sbom`, `docker-security`, and `security-gate`.
