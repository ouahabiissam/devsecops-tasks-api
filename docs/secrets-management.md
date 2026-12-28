# Secrets Detection & Management Architecture (`Partie 5`)

This document covers baseline secrets detection with **Gitleaks**, CI/CD integration, and a proposed secrets management architecture for `tasks-api`.

> **Safety Rule (`Projet2_CCN_SDIA.pdf`, pp. 8 & 17):** Use **exclusively fake/synthetic test values** in lab experiments. Never commit real credentials. Always run Gitleaks with `--redact=100` so raw secret values are never written to saved reports or uploaded artifacts.

---

## 1. Baseline Gitleaks Scan Results

- **Tool:** Gitleaks `v8.30.1` (official GitHub release, SHA-256 verified)
  - Windows zip SHA-256: `D29144DEFF3A68AA93CED33DDDF84B7FDC26070ADD4AA0F4513094C8332AFC4E`
  - Linux x64 tar.gz SHA-256 (used in CI): `551F6FC83EA457D62A0D98237CBAD105AF8D557003051F41F3E7CA7B3F2470EB`
- **Config:** [.gitleaks.toml](../.gitleaks.toml) (`useDefault = true` — inherits all built-in Gitleaks rules with zero broad directory allowlists)
- **Command:** `gitleaks detect --source . --report-format json --report-path reports/before/gitleaks.json --redact --verbose`
- **Result on clean `main` repository:**
  - **Commits scanned:** `7`
  - **Bytes scanned:** `106,126` (`106.13 KB` in `390ms`)
  - **Leaks found:** **`0` (`no leaks found`, exit code `0`)**
  - **Saved redacted report:** [reports/before/gitleaks.json](../reports/before/gitleaks.json) (`[]`)
- **Reproduction scripts:** [scripts/run-secrets-scan.ps1](../scripts/run-secrets-scan.ps1) and [scripts/run-secrets-scan.sh](../scripts/run-secrets-scan.sh)

*(Note: Default rules verification is documented in Section 5 below.)*

---

## 2. CI/CD Integration

Added the `gitleaks` job to [ci-security.yml](../.github/workflows/ci-security.yml):
- **Permissions:** Explicit `contents: read` (least privilege).
- **Full Git history:** Uses `fetch-depth: 0` on `actions/checkout` (pinned to SHA `3d3c42e5aac5ba805825da76410c181273ba90b1`, `v7.0.1`) with `persist-credentials: false`, ensuring secrets committed in earlier PR commits are also caught.
- **No extra unverified third-party actions:** Downloads the official `gitleaks_8.30.1_linux_x64.tar.gz` release binary and verifies its exact SHA-256 checksum (`sha256sum -c -`) before executing.
- **Redaction guaranteed:** Passes `--redact=100` so uploaded artifacts never expose secret values.
- **Report archival:** Uploads `reports/gitleaks.json` as `gitleaks-report-redacted` (`if: always()`, `retention-days: 14`).
- **Timeout:** `timeout-minutes: 10`.
- **Blocking behavior:** Gitleaks exits with status code `1` on any detected leak, failing the job immediately.

---

## 3. Proposed Secrets Management Architecture

| Environment | Recommended Mechanism | Why / Controls |
|---|---|---|
| **Local development** | Environment variables loaded from an untracked `.env` file + committed `.env.example` (empty placeholders only) | `.gitignore` already blocks `*.env`, `.env.*` (except `.env.example`), `*.pem`, `*.key`, `*.p12`, `*.jks`, and `*.keystore`. Spring Boot reads `${ENV_VAR:}` placeholders in `application.properties`. |
| **Pre-commit (shift-left)** | Local `pre-commit` hook running `gitleaks protect --staged --redact=100` (optional developer safeguard) | Catches accidental credentials *before* they even enter Git history. |
| **CI/CD (GitHub Actions)** | **GitHub Actions Encrypted Secrets & Environments** with least-privilege scoping + **GitHub Push Protection** | Never accessible to untrusted fork `pull_request` runs; scoped per environment (e.g., staging vs. prod) with optional manual reviewers. |
| **Cloud / Registry / Signing Auth** | **Short-lived OIDC federation tokens** (`id-token: write` scoped strictly to one trusted job on `main`) | Eliminates long-lived static cloud/signing keys entirely (used in Phase 9 for provenance attestations / Sigstore). |
| **Production runtime** | Dedicated secret manager: **HashiCorp Vault**, **AWS Secrets Manager**, or **Azure Key Vault** | Centralized encryption at rest, fine-grained RBAC/IAM, full audit logging, dynamic/short-lived DB credentials, and automated secret rotation. |

### Spring Boot Configuration Pattern (Safe Example)
```properties
# application.properties — never hardcode real values
app.api-key=${APP_API_KEY:}
spring.datasource.username=${DB_USERNAME:sa}
spring.datasource.password=${DB_PASSWORD:}
```

### Optional Pre-Commit Hook Setup
Developers can install [pre-commit](https://pre-commit.com/) and add a `.pre-commit-config.yaml` hook executing `gitleaks protect --staged --redact=100 --config .gitleaks.toml` (or add a local `.git/hooks/pre-commit` script) to catch secrets prior to committing.

---

## 4. Incident Response Playbook (If a Real Secret Leaks)

> **Critical principle:** Deleting or replacing a secret in a follow-up commit does **NOT** remove it from Git history, forks, CI caches, or clones. Any exposed real credential must be treated as **compromised immediately**.

**Why a simple follow-up fix is NOT enough (proven in our lab):**
- Commit `f093545d5429c7fb759bfc24b499270f584c5df7` added a synthetic test key in `src/main/resources/application-lab.properties`.
- Commit `653286d` replaced it with `app.api-key=${APP_API_KEY:}` (so the working tree at `HEAD` was clean).
- Running `gitleaks detect --no-git` reported **`0` leaks** (`exit 0`) — proving why shallow checks (`fetch-depth: 1`) miss leaked history.
- Running full-history `gitleaks detect --source .` **still detected 1 leak** (`exit 1`) in the earlier commit `f093545d5429c7fb759bfc24b499270f584c5df7`!
- Even after switching back to clean branch `docs/secrets-remediation`, scanning **all** local refs flagged the commit while `lab/secrets-test` existed locally; scanning `--log-opts=HEAD` confirmed `docs/secrets-remediation` itself has **`0` leaks** (`6` commits scanned).

1. **Contain — Revoke / Rotate immediately:** Disable or rotate the key/token/password at the provider (GitHub, AWS, DB, API vendor) first — before rewriting Git history.
2. **Assess scope & audit logs:** Check provider audit logs, GitHub Actions logs, and downloaded artifacts for unauthorized usage during the exposure window.
3. **Remediate application code:** Replace the hardcoded value with an environment variable / secret manager lookup (as shown in `.env.example` and `app.api-key=${APP_API_KEY:}`).
4. **Purge Git history (if required):** Coordinate with the team to remove the file/string from history using `git filter-repo` (never uncoordinated force-pushes on shared branches) and have all collaborators re-clone.
5. **Delete temporary/compromised refs & re-scan:** Delete any local/remote branch holding the leaked commit (and run `git gc --prune=now` locally if needed), then verify `gitleaks detect --source . --redact=100` and CI `gitleaks` (`fetch-depth: 0`) pass cleanly.
6. **Post-mortem:** Document root cause, rotate any adjacent credentials, and tighten controls (e.g., pre-commit hook or OIDC federation).

---

## 5. Default Rules Sanity Check & Lab Test

- **Default rule check (`--no-git` synthetic test outside repo, deleted immediately):**
  - `github-pat` — **Detected** (`Secret: "REDACTED"`)
  - `generic-api-key` — **Detected** (`Secret: "REDACTED"`)
  - `aws-access-token` — Gitleaks intentionally allowlists AWS's official documentation example key (`AKIAIOSFODNN7EXAMPLE`); non-allowlisted `AKIA...` test keys or `ghp_...` / generic high-entropy keys are flagged.
  - Exit code: `1` (blocking), raw values fully redacted (`--redact=100`).
- **Lab branch experiment (`lab/secrets-test`, never merged into `main`):**

| Check | Scope | Leaks Found | Exit Code | Evidence |
|---|---|---|---|---|
| **Baseline (`main`)** | `7` commits | `0` | `0` | [reports/before/gitleaks.json](../reports/before/gitleaks.json) |
| **Synthetic secret added (`lab/secrets-test`)** | `9` commits (incl. `f093545`) | **`1` (`generic-api-key`, redacted)** | **`1`** | [reports/before/gitleaks-lab-detected.json](../reports/before/gitleaks-lab-detected.json), [05-gitleaks-detected.png](evidence/05-gitleaks-detected.png) |
| **After replacement commit (`653286d`), `--no-git`** | Working tree only | `0` | `0` | *(proves shallow scan misses history)* |
| **After replacement commit (`653286d`), full history** | `11` commits | **`1` (still flags `f093545`)** | **`1`** | *(proves deletion commit does NOT erase history)* |
| **Clean branch (`docs/secrets-remediation`, `--log-opts=HEAD`)** | `6` commits (no secret commit) | **`0`** | **`0`** | [reports/after/gitleaks-clean.json](../reports/after/gitleaks-clean.json) |

*(Note: `sk-fake-...` was skipped by Gitleaks' built-in `fake` stopword list; amending the lab commit to a synthetic `sk-test-...` key triggered `generic-api-key` at `src/main/resources/application-lab.properties:3` with entropy `4.2715983`. Audit confirmed `0` unredacted occurrences across all files in `reports/`.)*
