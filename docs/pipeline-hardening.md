# CI/CD Pipeline Hardening (`Partie 3.2`)

This document details the supply chain hardening applied to [ci-security.yml](../.github/workflows/ci-security.yml) to mitigate CI/CD risks identified in [threat-model.md](threat-model.md) (`T-01`, `T-07`, `T-08`, `T-09`, `T-10`, `T-11`, `T-13`).

---

## 1. Permissions: Before vs. After (Least Privilege)

| Aspect | Before (Initial Pipeline — Partie 3.1) | After (Hardened Pipeline — Partie 3.2) | Security Impact |
|---|---|---|---|
| **Top-level `permissions:`** | Omitted (relies on repository default `GITHUB_TOKEN` scope, which can be read/write depending on org/repo settings) | `permissions: {}` (deny-by-default for every job) | Prevents accidental over-privileged tokens on newly added jobs |
| **Job `build-and-test`** | Inherits default repo token | Explicit `contents: read` only | Eliminates write access to repo contents, packages, PRs, issues, actions, and attestations |
| **Git credentials persistence** | `persist-credentials: true` (default in `actions/checkout`) — writes auth token into `.git/config` on runner | `persist-credentials: false` | Prevents compromised build scripts or Maven plugins from reading/reusing the `GITHUB_TOKEN` from `.git/config` |
| **Concurrency** | None (duplicate runs queue and waste runner quota) | `concurrency` keyed by workflow + ref; `cancel-in-progress` only for `pull_request` | Prevents redundant PR runs (DoS / quota exhaustion) while protecting `main` runs from premature cancellation |
| **Job timeout** | GitHub default (`360` minutes / 6 hours) | Explicit `timeout-minutes: 15` | Limits blast radius and runner exhaustion from hung builds |
| **Artifact retention** | Repository default (up to 90 days) | Explicit `retention-days: 14` | Reduces stale artifact exposure and storage bloat |

> **Note for Phase 9 (Provenance):** When adding GitHub Artifact Attestations (`actions/attest-build-provenance`), `id-token: write` and `attestations: write` will be granted **exclusively** to the dedicated `attest-artifact` job and gated with `if: github.event_name == 'push' && github.ref == 'refs/heads/main'` — never workflow-wide and never on PRs.

---

## 2. Third-Party GitHub Action Verification & SHA Pinning

Mutable Git tags (such as `@v4` or `@main`) can be moved or hijacked if an upstream action repository is compromised. Every action used in `ci-security.yml` was verified against the official GitHub `actions/*` organization via the GitHub API on **2026-12-28** and pinned to its immutable **full 40-character commit SHA**.

| Action | Official Repository | Pinned Tag | Verified 40-Character Commit SHA | Rationale |
|---|---|---|---|---|
| `actions/checkout` | `https://github.com/actions/checkout` | `v7.0.1` | `3d3c42e5aac5ba805825da76410c181273ba90b1` | Current official non-deprecated release; verified commit `prep v7.0.1 release (#2531)` (`2026-07-17`) |
| `actions/setup-java` | `https://github.com/actions/setup-java` | `v6.3.0` | `d1374f8ac74474200d16ef8ecee22c7ae7a51880` | Current official release (`v4` is deprecated upstream as of `2026-08-04`); verified commit `Make Java problem matcher opt-in (#1326)` (`2026-11-14`) |
| `actions/upload-artifact` | `https://github.com/actions/upload-artifact` | `v7.0.2` | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | Current official release; verified commit `Merge pull request #822` (`2026-10-07`) |

All three pinned actions run on `node24` and support every input used in `ci-security.yml`. To re-verify any SHA locally:

```powershell
gh api repos/actions/checkout/commits/v7.0.1 --jq .sha
gh api repos/actions/setup-java/commits/v6.3.0 --jq .sha
gh api repos/actions/upload-artifact/commits/v7.0.2 --jq .sha
```

> **Note:** When upgrading pinned actions later, verify the release notes and commit SHA from the official repository (or automate PRs with Dependabot for `github-actions`).

---

## 3. Pull Request Security: `pull_request` vs. `pull_request_target`

| Property | `pull_request` (Used Here) | `pull_request_target` (NOT Used) |
|---|---|---|
| **Workflow definition source** | Merge commit / PR head | Base branch (`main`) |
| **Token permissions for forks** | Read-only `GITHUB_TOKEN` | Write-capable token (if not restricted) |
| **Access to repository secrets** | **No** secrets passed for untrusted fork PRs | **Yes** — secrets are exposed even to fork PRs |
| **Risk if checking out PR code** | Low / isolated | **Critical ("pwn request")** — untrusted code/Maven plugins execute with write tokens and secrets |

**Policy enforced in `ci-security.yml`:**
- Only `push` (on `main`) and `pull_request` (targeting `main`) triggers are configured.
- `pull_request_target` is strictly forbidden in combination with checking out or building PR head code.
- Untrusted `pull_request` jobs never reference privileged repository secrets.
- Shell commands do not interpolate untrusted event context fields (such as `${{ github.event.pull_request.title }}`) directly into `run:` scripts, preventing script injection.

---

## 4. Secrets Management Principles

1. **Zero secrets in code or workflow YAML:** No hardcoded passwords, tokens, or API keys in `src/`, `pom.xml`, `application.properties`, or `.github/workflows/`.
2. **Least-privilege & scoping:** Prefer short-lived OIDC tokens (`id-token: write` scoped to a single job) over long-lived static secrets. Use GitHub Encrypted Secrets / Environments only when strictly necessary.
3. **Never expose secrets to untrusted events:** Keep privileged secrets off `pull_request` jobs.
4. **No secret leakage in logs or artifacts:** All future Gitleaks runs will pass `--redact`, and uploaded reports must never contain raw secret values.
5. **Local protection:** `.gitignore` blocks `*.env`, `.env.*` (except `.env.example`), `*.pem`, `*.key`, `*.p12`, `*.jks`, and `*.keystore`.

---

## 5. Branch Protection Rules (`main`) — Manual GitHub Configuration

> **[TODO — Configure manually in GitHub UI & attach screenshot `docs/evidence/02-branch-protection.png`]**

Navigate to **Repository → Settings → Branches → Add branch protection rule** (or **Settings → Rules → Rulesets → New branch ruleset**) for branch `main`, and enable:

- [ ] **Require a pull request before merging** (with at least 1 approving review when working in a group).
- [ ] **Require status checks to pass before merging**:
  - [ ] `build-and-test` *(available now)*
  - [ ] `semgrep` *(add in Phase 4 / 10)*
  - [ ] `gitleaks` *(add in Phase 5 / 10)*
  - [ ] `trivy-sca` *(add in Phase 6 / 10)*
  - [ ] `docker-security` *(add in Phase 8 / 10)*
  - [ ] `security-gate` *(add in Phase 10)*
- [ ] **Require branches to be up to date before merging**.
- [ ] **Do not allow bypassing the above settings** *(if supported by GitHub plan)*.
- [ ] **Block force pushes** and **Block deletions**.

*Note on GitHub Free plan:* If the repository is **private** on a GitHub Free personal account, GitHub disables branch protection rules. If that happens, document the limitation here and specify the exact rules that would be enforced on GitHub Team/Enterprise or on a public repository.
