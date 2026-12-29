# Container Security & Dockerfile Hardening (`Partie 8`)

This document compares our baseline single-stage Docker image ([Dockerfile.initial](../Dockerfile.initial), **`tasks-api:initial`**) against our hardened multi-stage image ([Dockerfile](../Dockerfile), **`tasks-api:hardened`**) using **Trivy `v0.77.0`** and **Syft `v1.58.0`**.

---

## 1. Before vs. After Comparison

| Metric | Before (`tasks-api:initial` / `Dockerfile.initial`) | After (`tasks-api:hardened` / `Dockerfile`) | Improvement |
|---|---|---|---|
| **Base image (runtime)** | `eclipse-temurin:21-jdk` *(floating tag, Ubuntu `26.04`)* | `eclipse-temurin:21-jre-alpine@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70` *(Alpine `3.24.4`, JRE-only, immutable digest)* | Minimal JRE + pinned digest |
| **Build stages** | Single-stage (requires host JAR) | Multi-stage (`maven:3.9-eclipse-temurin-21-alpine@sha256:308cba8b638ed7e4658cea3f8399066219466211c805f6d5728c3c9c7614661b` → Alpine JRE) | No JDK, Maven, source, or `.m2` cache in runtime |
| **Docker build context** | `54.74 MB` (no `.dockerignore`) | **`26.42 kB`** (`.dockerignore` added) | **-99.95%** |
| **Image Disk Usage** | `828 MB` | **`416 MB`** | **-49.8%** |
| **Image Content Size** | `274 MB` | **`131 MB`** | **-52.2%** |
| **Runtime user** | `uid=0(root) gid=0(root)` | **`uid=10001(appuser) gid=10001(appgroup)`** (`USER 10001:10001`) | Non-root enforced |
| **JAR file permissions** | Default copy (root-owned writable) | `-r--r----- 1 root appgroup` (`--chown=root:appgroup --chmod=0440`) | Read-only for app user |
| **JVM container flags** | None | `-XX:+UseContainerSupport -XX:MaxRAMPercentage=75.0 -XX:+ExitOnOutOfMemoryError` | Safe container memory behavior |
| **`HEALTHCHECK`** | Missing (`DS-0026`) | `wget -q -O /dev/null http://127.0.0.1:8080/api/tasks \|\| exit 1` | Configured & passing |
| **OS CVEs (`CRITICAL`)** | `0` | **`0`** | — |
| **OS CVEs (`HIGH`)** | `6` *(Ubuntu `26.04`: `libc6`, `passwd`, etc.)* | **`0`** | **-100.0%** |
| **OS CVEs (`MEDIUM`)** | `303` | **`0`** | **-100.0%** |
| **OS CVEs (`LOW`)** | `12` | **`0`** | **-100.0%** |
| **Bundled Go binary (`/usr/bin/pebble`) CVEs** | `7` (`5 HIGH`, `2 MEDIUM` in `stdlib v1.27.3`) | **`0`** *(not present in Alpine JRE)* | **-100.0%** |
| **App JAR CVEs (`tasks-api.jar`, Boot `4.2.1`)** | `0` | **`0`** | Clean |
| **Total image CVEs** | **`328`** (`171` fixable) | **`0`** | **`-100.0%`** |
| **Secrets in image** | `0` | **`0`** | Clean |
| **Dockerfile misconfigs (`trivy config`)** | **`2`** (`DS-0002` `HIGH`, `DS-0026` `LOW` — `25/27` passed) | **`0`** (`27/27` passed) | **-100.0%** |

---

## 2. Hardening Measures Applied

1. **Multi-stage build (`Dockerfile`):** Compiles in `maven:3.9-eclipse-temurin-21-alpine` (deleting `/root/.m2` afterward) and copies **only** `tasks-api.jar` into the runtime stage.
2. **Immutable digest pinning:** Both build and runtime base images are pinned by full `@sha256:...` digest, preventing tag-mutation supply chain attacks.
3. **OS patching & minimal footprint:** Runs `apk upgrade --no-cache` on `eclipse-temurin:21-jre-alpine` (`73` Alpine packages vs. full Ubuntu JDK toolchain + `perl` + `curl` + `binutils` + Go `pebble` binary).
4. **Non-root execution:** Creates dedicated system group `appgroup` (`10001`) and user `appuser` (`10001`, `-s /sbin/nologin`, no home dir), then switches via `USER 10001:10001`.
5. **Least-privilege file permissions:** Copies JAR with `--chown=root:appgroup --chmod=0440` so the running `appuser` can read/execute the JAR but **cannot modify it**.
6. **Build context hygiene (`.dockerignore`):** Excludes `.git`, `.github`, `docs`, `reports`, `scripts`, `Files`, `target`, `*.env`/`.env*`, `*.pem`/`*.key`, and IDE files.
7. **Container health & memory limits:** Adds `EXPOSE 8080`, `JAVA_TOOL_OPTIONS` container-aware JVM flags, and a `HEALTHCHECK` calling `http://127.0.0.1:8080/api/tasks`.

*(Alternative note: Google Distroless `gcr.io/distroless/java21-debian12:nonroot` removes the shell completely and is also strong in production, but lacks `wget`/`curl` for native Dockerfile `HEALTHCHECK` (`DS-0026`) and `id` inspection. Choosing Alpine JRE `21` achieved **`0` CVEs**, **`0` Trivy misconfigurations**, and straightforward demo verification.)*

---

## 3. Runtime & Functional Verification (`tasks-api:hardened`)

- `POST /api/tasks` → **`201 Created`** (`id: 1`)
- `GET /api/tasks` → **`200 OK`** (task returned)
- `PUT /api/tasks/1` → **`200 OK`** (`completed: true`)
- `DELETE /api/tasks/1` → **`204 No Content`**
- `docker exec <container> id` → `uid=10001(appuser) gid=10001(appgroup) groups=10001(appgroup)`
- `docker exec <container> ls -la /app/app.jar` → `-r--r----- 1 root appgroup 54730139 ... /app/app.jar`
- `docker image inspect tasks-api:hardened --format "{{.Config.User}}"` → `10001:10001`

---

## 4. Container Image SBOM (`reports/after/sbom-image.cdx.json`)

- **Tool:** Syft `v1.58.0` scanning `tasks-api:hardened`
- **Format:** `CycloneDX` JSON (`specVersion: 1.7`)
- **Total components:** **`1,369`** (`146` `library`, `1` `operating-system`, `1` `application`, `1,221` `file`)
- **Trivy SBOM scan ([reports/after/trivy-sbom-image.json](../reports/after/trivy-sbom-image.json)):** **`0` vulnerabilities** (Alpine `3.24.4` `73` pkgs: `0`; `app/app.jar`: `0`).

---

## 5. Saved Reports, CI Job & Scripts

- **Before (Baseline):**
  - [reports/before/trivy-image-initial.json](../reports/before/trivy-image-initial.json) & [.txt](../reports/before/trivy-image-initial.txt)
  - [reports/before/trivy-dockerfile-initial.json](../reports/before/trivy-dockerfile-initial.json) & [.txt](../reports/before/trivy-dockerfile-initial.txt)
- **After (Hardened):**
  - [reports/after/trivy-image-hardened.json](../reports/after/trivy-image-hardened.json) & [.txt](../reports/after/trivy-image-hardened.txt)
  - [reports/after/trivy-dockerfile-hardened.json](../reports/after/trivy-dockerfile-hardened.json) & [.txt](../reports/after/trivy-dockerfile-hardened.txt)
  - [reports/after/sbom-image.cdx.json](../reports/after/sbom-image.cdx.json)
  - [reports/after/trivy-sbom-image.json](../reports/after/trivy-sbom-image.json)
- **CI/CD Job:** `docker-security` in [ci-security.yml](../.github/workflows/ci-security.yml) (`permissions: { contents: read }`, `timeout-minutes: 20`, SHA-pinned actions, SHA-256 verified Trivy/Syft, archives all 4 reports with `retention-days: 30` and `if: always()`).
- **Reproduction Scripts:** [scripts/run-container-scan.ps1](../scripts/run-container-scan.ps1) and [scripts/run-container-scan.sh](../scripts/run-container-scan.sh).
