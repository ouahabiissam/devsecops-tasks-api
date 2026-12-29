# SCA Risk Prioritization Matrix (`Partie 6.2`)

This document prioritizes all **86 vulnerabilities** detected by **Trivy `v0.77.0`** in [reports/before/trivy-fs.json](../reports/before/trivy-fs.json) (`pom.xml`, Spring Boot `3.4.5`).

> **Live Threat Intelligence Lookup (`2026-12-29`):**
> - **CISA KEV:** Queried live (`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, **`1,870`** catalog entries) -> **`0 / 86`** matches.
> - **FIRST EPSS:** Queried live (`https://api.first.org/data/v1/epss`) -> **`85 / 86`** CVEs scored. The single entry without an EPSS score is `GHSA-mhm7-754m-9p8w` (no CVE ID assigned; marked `[Lookup needed]`).

---

## 1. Why "CVE Detected != Directly Exploitable"

A vulnerability scanner matches **declared library versions** against advisory databases. It does **not** prove the vulnerable code path executes in your app. Three distinct conditions must hold for real-world exploitation:

| Condition | Meaning | Example in `tasks-api` |
|---|---|---|
| **1. Presence** | The vulnerable package version exists in `pom.xml` / fat JAR | `tomcat-embed-core:10.1.40` and `spring-webmvc:6.2.6` are pulled transitively via `spring-boot-starter-web:3.4.5`. |
| **2. Exposure** | The package runs in production (`compile`/`runtime`) and sits behind an active interface | All `14` affected packages are `compile`/`runtime` transitive dependencies (none are `test`-only). HTTP port `8080` is exposed. |
| **3. Exploitability (Reachability)** | The **specific vulnerable feature/API** is enabled and accepts attacker-controlled input | `CVE-2026-43512` (Tomcat `DIGEST` auth bypass, CVSS `9.8`) and `CVE-2026-47890` (Spring `SSE` stream corruption, CVSS `9.8`) are **unreachable** because `tasks-api` configures no DIGEST/FORM authentication, no `RewriteValve`, no HTTP/2 TLS, no multipart uploads, no SSE, no view templates, and no Jackson polymorphic typing. |

**Why prioritize beyond raw CVSS?** `CVE-2025-55752` (`HIGH`, CVSS `7.5`) has a **`47.17%` EPSS** (98.9th percentile), and `CVE-2025-55754` (labeled `LOW` by Trivy despite GHSA CVSS `9.7`) has a **`10.78%` EPSS** (96.1st percentile), whereas many `CRITICAL 9.8` CVEs on unused features have `< 0.5%` EPSS. Combining **CVSS + Exposure + Reachability + KEV + EPSS + Fix Availability** prevents wasted effort and surfaces truly urgent updates first.

---

## 2. Prioritization Scoring Criteria & Action Policy

| Factor | How It Is Evaluated in `tasks-api` |
|---|---|
| **CVSS / Severity** | Trivy severity (`CRITICAL` / `HIGH` / `MEDIUM` / `LOW`) + V3 score (`NVD`, `GHSA`, or `RH`) |
| **Exposure / Scope** | `compile`/`runtime` (higher risk) vs. `test`/`build` (lower risk) - all 14 affected libs are `compile` transitive |
| **Reachability** | `Unreachable (feature unused)`, `Low`, `Low-Partial`, or `Partial` based on actual `src/main/` code |
| **Known Exploitation** | **CISA KEV** (`YES` = emergency override) and **EPSS** (`>= 1.0%` elevates priority) |
| **Fix Availability** | Patched version in same major line (`3.5.x` / `10.1.x` / `2.18.x`) vs. major jump (`7.0.9`) vs. `UNFIXED` |
| **Impact** | Potential confidentiality, integrity, or availability impact *if* reachable |

| Priority Tier | Criteria | Action Policy |
|---|---|---|
| **P1 (Immediate)** | KEV=YES, **or** `CRITICAL`/`HIGH` with `EPSS >= 1.0%`, **or** reachable `CRITICAL` with fix | Immediate **Upgrade** in current sprint |
| **P2 (High)** | Other `CRITICAL`/`HIGH` with fix, **or** `UNFIXED CRITICAL` needing verification/mitigation | **Upgrade** (or plan Boot 4 migration / **Mitigate & Monitor** with 30-day review) |
| **P3 (Medium)** | `MEDIUM` (or `LOW` with `EPSS >= 1.0%`) | **Upgrade** with parent bump (or time-bound **Accept** with justification) |
| **P4 (Low)** | `LOW` with `EPSS < 1.0%` | **Upgrade** opportunistically / **Monitor** |

---

## 3. High-EPSS & Spotlight Risk Summary

| CVE | Package | Severity / CVSS | EPSS | KEV | Key Insight |
|---|---|---|---|---|---|
| `CVE-2025-55752` | `tomcat-embed-core:10.1.40` | `HIGH` / `7.5` | **`47.17%`** (pct `98.9`) | No | Highest exploitation probability in scan - fixed in `10.1.45+` |
| `CVE-2025-48988` | `tomcat-embed-core:10.1.40` | `HIGH` / `7.5` | **`31.71%`** (pct `98.4`) | No | Tomcat multipart DoS - unreachable today (no upload endpoint), still fix via upgrade |
| `CVE-2025-55754` | `tomcat-embed-core:10.1.40` | `LOW` / `9.7` | **`10.78%`** (pct `96.1`) | No | Labeled `LOW` by Trivy but high EPSS/GHSA - proves EPSS complements severity labels |
| `CVE-2025-48989` | `tomcat-embed-core:10.1.40` | `HIGH` / `7.5` | **`3.81%`** (pct `90.7`) | No | HTTP/2 MadeYouReset DoS - unreachable on HTTP/1.1 default, fixed in `10.1.44+` |
| `CVE-2026-59414` | `spring-boot-autoconfigure:3.4.5` | `CRITICAL` / `9.1` | See matrix | No | **Only `UNFIXED` CVE** in scan - path normalization auth bypass; no Spring Security configured |
| `CVE-2026-54512` / `54513` | `jackson-databind:2.18.3` | `HIGH` / `8.1` | `1.07%` / `1.12%` | No | `PolymorphicTypeValidator` ACE - unreachable on flat `TaskRequest` record, fixed in `2.18.8+` |
| `CVE-2026-47884` / `47890` / `59313` | `spring-webmvc:6.2.6` | `CRITICAL` / `9.8` | See matrix | No | Trivy lists fix only in `7.0.9` (Spring Boot 4.x major line) - track for major upgrade |

---

## 4. Complete Prioritization Matrix (All 86 CVEs)

*(All 14 packages below are **compile/runtime transitive** dependencies of the 5 direct dependencies in `pom.xml`. Exact Trivy source: [reports/before/trivy-fs.json](../reports/before/trivy-fs.json).)*

| CVE / ID | Package | Installed | Exposure | Reachability | Severity / CVSS | KEV | EPSS | Fixed Version | Impact | Priority | Recommended Action |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `CVE-2026-118028` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Unreachable (feature unused) | CRITICAL / 9.1 (GHSA) | No | 0.52% (pct 45.7) | `11.0.29, 10.1.62, 9.0.124` | High-Critical (RCE/Bypass) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2026-41293` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Unreachable (feature unused) | CRITICAL / 9.8 (GHSA) | No | 1.74% (pct 79) | `9.0.118, 10.1.55, 11.0.22` | High-Critical (RCE/Bypass) | **P1 (Immediate)** | Upgrade via Spring Boot / Tomcat / Jackson bump |
| `CVE-2026-43512` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Unreachable (feature unused) | CRITICAL / 9.8 (GHSA) | No | 1.35% (pct 73.1) | `9.0.118, 10.1.55, 11.0.22` | High-Critical (RCE/Bypass) | **P1 (Immediate)** | Upgrade via Spring Boot / Tomcat / Jackson bump |
| `CVE-2026-43515` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Low (not directly invoked) | CRITICAL / 9.1 (GHSA) | No | 1.24% (pct 71) | `9.0.118, 10.1.55, 11.0.22` | High-Critical (RCE/Bypass) | **P1 (Immediate)** | Upgrade via Spring Boot / Tomcat / Jackson bump |
| `CVE-2026-55276` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Low (not directly invoked) | CRITICAL / 9.1 (GHSA) | No | 0.61% (pct 50.4) | `11.0.23, 10.1.56, 9.0.119` | High-Critical (RCE/Bypass) | **P1 (Immediate)** | Upgrade (or plan Boot 4.x migration if 7.0.9-only) |
| `CVE-2026-65182` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Low (not directly invoked) | CRITICAL / 9.1 (GHSA) | No | 0.67% (pct 53.6) | `11.0.25, 10.1.58, 9.0.121` | High-Critical (RCE/Bypass) | **P1 (Immediate)** | Upgrade (or plan Boot 4.x migration if 7.0.9-only) |
| `CVE-2026-65905` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Unreachable (feature unused) | CRITICAL / 9.8 (GHSA) | No | 0.76% (pct 56.9) | `11.0.25, 10.1.58, 9.0.121` | High-Critical (RCE/Bypass) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2026-68525` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Unreachable (feature unused) | CRITICAL / 9.1 (GHSA) | No | 0.66% (pct 53.1) | `11.0.25, 10.1.58, 9.0.121` | High-Critical (RCE/Bypass) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2026-59414` | `spring-boot-autoconfigure` | `3.4.5` | Runtime (transitive) | Low (not directly invoked) | CRITICAL / 9.1 (GHSA) | No | 0.76% (pct 57.2) | `UNFIXED` | High-Critical (RCE/Bypass) | **P2 (Watch)** | Mitigate & Monitor — no patch for 3.4.5; no Spring Security auth path active today; review in 30d |
| `CVE-2026-47884` | `spring-webmvc` | `6.2.6` | Runtime (transitive) | Low (not directly invoked) | CRITICAL / 9.8 (GHSA) | No | 0.55% (pct 47.5) | `7.0.9` | High-Critical (RCE/Bypass) | **P1 (Immediate)** | Upgrade (or plan Boot 4.x migration if 7.0.9-only) |
| `CVE-2026-47890` | `spring-webmvc` | `6.2.6` | Runtime (transitive) | Unreachable (feature unused) | CRITICAL / 9.8 (GHSA) | No | 0.5% (pct 44.3) | `7.0.9` | High-Critical (RCE/Bypass) | **P2 (High)** | Plan Spring Framework 7 / Boot 4 migration; Mitigate unused features |
| `CVE-2026-59313` | `spring-webmvc` | `6.2.6` | Runtime (transitive) | Unreachable (feature unused) | CRITICAL / 9.8 (GHSA) | No | 0.43% (pct 39.1) | `7.0.9` | High-Critical (RCE/Bypass) | **P2 (High)** | Plan Spring Framework 7 / Boot 4 migration; Mitigate unused features |
| `CVE-2026-68494` | `jackson-core` | `2.18.3` | Runtime (transitive) | Partial (flat JSON DTO only) | HIGH / 7.5 (RH) | No | 0.46% (pct 41.5) | `2.18.8, 2.21.4` | High (DoS/ACE/Info leak) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2026-89407` | `jackson-core` | `2.18.3` | Runtime (transitive) | Partial (flat JSON DTO only) | HIGH / 7.5 (GHSA) | No | 0.84% (pct 59.6) | `2.18.11, 2.21.7, 2.22.3` | High (DoS/ACE/Info leak) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2026-89425` | `jackson-core` | `2.18.3` | Runtime (transitive) | Partial (flat JSON DTO only) | HIGH / 7.5 (GHSA) | No | 0.62% (pct 50.9) | `2.21.7, 2.22.3, 2.18.11` | High (DoS/ACE/Info leak) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2026-54512` | `jackson-databind` | `2.18.3` | Runtime (transitive) | Unreachable (feature unused) | HIGH / 8.1 (GHSA) | No | 1.07% (pct 66.6) | `2.18.8, 3.1.4, 2.21.4` | High (DoS/ACE/Info leak) | **P1 (Immediate)** | Upgrade via Spring Boot / Tomcat / Jackson bump |
| `CVE-2026-54513` | `jackson-databind` | `2.18.3` | Runtime (transitive) | Partial (flat JSON DTO only) | HIGH / 8.1 (GHSA) | No | 1.12% (pct 67.9) | `2.18.8, 2.21.4, 3.1.4` | High (DoS/ACE/Info leak) | **P1 (Immediate)** | Upgrade via Spring Boot / Tomcat / Jackson bump |
| `CVE-2026-68497` | `jackson-databind` | `2.18.3` | Runtime (transitive) | Partial (flat JSON DTO only) | HIGH / 7.5 (GHSA) | No | 0.64% (pct 52.2) | `2.18.10, 2.21.6, 2.22.2` | High (DoS/ACE/Info leak) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2026-91776` | `jackson-databind` | `2.18.3` | Runtime (transitive) | Partial (flat JSON DTO only) | HIGH / 7.5 (GHSA) | No | 0.56% (pct 48.1) | `2.18.11, 2.21.7, 2.22.3` | High (DoS/ACE/Info leak) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2026-91777` | `jackson-databind` | `2.18.3` | Runtime (transitive) | Partial (flat JSON DTO only) | HIGH / 7.5 (GHSA) | No | 0.56% (pct 48.1) | `2.21.7, 2.18.11, 2.22.3` | High (DoS/ACE/Info leak) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2025-48988` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Unreachable (feature unused) | HIGH / 7.5 (GHSA) | No | 31.71% (pct 98.4) | `11.0.8, 10.1.42, 9.0.106` | High (DoS/ACE/Info leak) | **P1 (Immediate)** | Upgrade via Spring Boot / Tomcat / Jackson bump |
| `CVE-2025-48989` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Unreachable (feature unused) | HIGH / 7.5 (GHSA) | No | 3.81% (pct 90.7) | `11.0.10, 10.1.44, 9.0.108` | High (DoS/ACE/Info leak) | **P1 (Immediate)** | Upgrade via Spring Boot / Tomcat / Jackson bump |
| `CVE-2025-52520` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Partial (HTTP/1.1 active) | HIGH / 7.5 (GHSA) | No | 2.36% (pct 84.8) | `11.0.9, 10.1.43, 9.0.107` | High (DoS/ACE/Info leak) | **P1 (Immediate)** | Upgrade via Spring Boot / Tomcat / Jackson bump |
| `CVE-2025-53506` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Partial (HTTP/1.1 active) | HIGH / 7.5 (GHSA) | No | 2.29% (pct 84.2) | `9.0.107, 10.1.43, 11.0.9` | High (DoS/ACE/Info leak) | **P1 (Immediate)** | Upgrade via Spring Boot / Tomcat / Jackson bump |
| `CVE-2025-55752` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Partial (HTTP/1.1 active) | HIGH / 7.5 (GHSA) | No | 47.17% (pct 98.9) | `11.0.11, 10.1.45, 9.0.109` | High (DoS/ACE/Info leak) | **P1 (Immediate)** | Upgrade via Spring Boot / Tomcat / Jackson bump |
| `CVE-2026-24734` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Unreachable (feature unused) | HIGH / 7.5 (NVD) | No | 0.59% (pct 49.4) | `11.0.18, 10.1.52, 9.0.115` | High (DoS/ACE/Info leak) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2026-24880` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Partial (HTTP/1.1 active) | HIGH / 7.5 (GHSA) | No | 0.79% (pct 58.2) | `9.0.116, 10.1.52, 11.0.20` | High (DoS/ACE/Info leak) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2026-34483` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Low (not directly invoked) | HIGH / 7.5 (GHSA) | No | 0.53% (pct 46.1) | `9.0.116, 10.1.54, 11.0.21` | High (DoS/ACE/Info leak) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2026-34487` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Partial (HTTP/1.1 active) | HIGH / 7.5 (GHSA) | No | 0.51% (pct 45.1) | `9.0.117, 10.1.54, 11.0.21` | High (DoS/ACE/Info leak) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2026-41284` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Partial (HTTP/1.1 active) | HIGH / 7.5 (GHSA) | No | 0.87% (pct 60.7) | `9.0.118, 10.1.55, 11.0.22` | High (DoS/ACE/Info leak) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2026-42498` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Unreachable (feature unused) | HIGH / 7.3 (GHSA) | No | 0.67% (pct 53.6) | `9.0.118, 10.1.55, 11.0.22` | High (DoS/ACE/Info leak) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2026-43513` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Unreachable (feature unused) | HIGH / 7.5 (GHSA) | No | 0.51% (pct 44.9) | `9.0.118, 10.1.55, 11.0.22` | High (DoS/ACE/Info leak) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2026-53404` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Low (not directly invoked) | HIGH / 7.3 (GHSA) | No | 0.67% (pct 53.6) | `11.0.23, 10.1.56, 9.0.119` | High (DoS/ACE/Info leak) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2026-40973` | `spring-boot` | `3.4.5` | Runtime (transitive) | Unreachable (feature unused) | HIGH / 7 (GHSA) | No | 0.15% (pct 4.4) | `4.0.6, 3.5.14` | High (DoS/ACE/Info leak) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2026-41695` | `spring-data-commons` | `3.4.5` | Runtime (transitive) | Low-Partial (CRUD surface) | HIGH / 7.5 (GHSA) | No | 0.36% (pct 31.7) | `4.0.6, 3.5.12` | High (DoS/ACE/Info leak) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2026-41716` | `spring-data-commons` | `3.4.5` | Runtime (transitive) | Low-Partial (CRUD surface) | HIGH / 7.5 (GHSA) | No | 0.36% (pct 31.7) | `4.0.6, 3.5.12` | High (DoS/ACE/Info leak) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2026-59282` | `spring-beans` | `6.2.6` | Runtime (transitive) | Low (not directly invoked) | HIGH / 7.5 (GHSA) | No | 0.32% (pct 26.8) | `7.0.9` | High (DoS/ACE/Info leak) | **P2 (High)** | Plan Spring Framework 7 / Boot 4 migration; Mitigate unused features |
| `CVE-2025-41249` | `spring-core` | `6.2.6` | Runtime (transitive) | Low-Partial (CRUD surface) | HIGH / 7.5 (GHSA) | No | 0.51% (pct 44.7) | `6.2.11` | High (DoS/ACE/Info leak) | **P2 (High)** | Upgrade via Spring Boot / managed dep bump |
| `CVE-2026-41850` | `spring-expression` | `6.2.6` | Runtime (transitive) | Low (indirect transitive) | HIGH / 7.5 (GHSA) | No | 0.68% (pct 54) | `7.0.8, 6.2.19` | High (DoS/ACE/Info leak) | **P2 (High)** | Plan Spring Framework 7 / Boot 4 migration; Mitigate unused features |
| `CVE-2026-47889` | `spring-web` | `6.2.6` | Runtime (transitive) | Unreachable (feature unused) | HIGH / 7.5 (GHSA) | No | 0.25% (pct 17.2) | `7.0.9` | High (DoS/ACE/Info leak) | **P2 (High)** | Plan Spring Framework 7 / Boot 4 migration; Mitigate unused features |
| `CVE-2026-41842` | `spring-webmvc` | `6.2.6` | Runtime (transitive) | Low-Partial (CRUD surface) | HIGH / 7.5 (GHSA) | No | 0.4% (pct 35.7) | `7.0.8, 6.2.19` | High (DoS/ACE/Info leak) | **P2 (High)** | Plan Spring Framework 7 / Boot 4 migration; Mitigate unused features |
| `CVE-2026-41845` | `spring-webmvc` | `6.2.6` | Runtime (transitive) | Unreachable (feature unused) | HIGH / 6.1 (NVD) | No | 0.16% (pct 5.1) | `7.0.8, 6.2.19` | High (DoS/ACE/Info leak) | **P2 (High)** | Plan Spring Framework 7 / Boot 4 migration; Mitigate unused features |
| `CVE-2025-11226` | `logback-core` | `1.5.18` | Runtime (transitive) | Low (indirect transitive) | MEDIUM / 6.4 (RH) | No | 0.21% (pct 11.8) | `1.5.19, 1.3.16` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-18401` | `jackson-core` | `2.18.3` | Runtime (transitive) | Partial (flat JSON DTO only) | MEDIUM / 5.3 (RH) | No | 0.72% (pct 55.5) | `2.21.1, 2.18.6` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-19032` | `jackson-databind` | `2.18.3` | Runtime (transitive) | Partial (flat JSON DTO only) | MEDIUM / 5.3 (GHSA) | No | 0.58% (pct 49.2) | `2.18.10, 2.21.6, 2.22.2` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-54514` | `jackson-databind` | `2.18.3` | Runtime (transitive) | Partial (flat JSON DTO only) | MEDIUM / 5.3 (GHSA) | No | 0.29% (pct 22.3) | `2.18.8, 2.21.4` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-54515` | `jackson-databind` | `2.18.3` | Runtime (transitive) | Partial (flat JSON DTO only) | MEDIUM / 5.3 (GHSA) | No | 0.38% (pct 33.6) | `3.1.4, 2.18.9, 2.21.5, 2.22.1` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-59888` | `jackson-databind` | `2.18.3` | Runtime (transitive) | Partial (flat JSON DTO only) | MEDIUM / 6.5 (GHSA) | No | 0.31% (pct 24.9) | `2.18.8, 2.21.4` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-59889` | `jackson-databind` | `2.18.3` | Runtime (transitive) | Partial (flat JSON DTO only) | MEDIUM / 6.5 (GHSA) | No | 0.35% (pct 29.5) | `2.21.5, 2.18.9, 2.22.1` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-77310` | `jackson-databind` | `2.18.3` | Runtime (transitive) | Partial (flat JSON DTO only) | MEDIUM / 5.3 (GHSA) | No | 0.27% (pct 19.8) | `2.18.9, 2.21.5, 2.22.1` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-83557` | `jackson-databind` | `2.18.3` | Runtime (transitive) | Partial (flat JSON DTO only) | MEDIUM / 5.6 (GHSA) | No | 0.72% (pct 55.5) | `2.18.10, 2.21.6, 2.22.2` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `GHSA-mhm7-754m-9p8w` | `jackson-databind` | `2.18.3` | Runtime (transitive) | Partial (flat JSON DTO only) | MEDIUM / 6.5 (GHSA) | No | [Lookup needed] | `2.18.9, 2.21.5` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-49844` | `log4j-api` | `2.24.3` | Runtime (transitive) | Low (indirect transitive) | MEDIUM / 5.9 (NVD) | No | 0.57% (pct 48.7) | `2.25.5, 2.26.1` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2025-49124` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Low (not directly invoked) | MEDIUM / N/A | No | 0.38% (pct 33) | `11.0.8, 10.1.42, 9.0.106` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2025-49125` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Low (not directly invoked) | MEDIUM / 3.7 (RH) | No | 2.68% (pct 86.7) | `11.0.8, 10.1.42, 9.0.106` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2025-55668` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Low (not directly invoked) | MEDIUM / 6.5 (GHSA) | No | 0.97% (pct 63.6) | `11.0.8, 10.1.42, 9.0.106` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2025-66614` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Low (not directly invoked) | MEDIUM / 9.1 (NVD) | No | 0.39% (pct 34.4) | `11.0.15, 10.1.50, 9.0.113` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-25854` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Low (not directly invoked) | MEDIUM / 6.1 (GHSA) | No | 0.65% (pct 52.6) | `9.0.116, 10.1.53, 11.0.20` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-55956` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Low (not directly invoked) | MEDIUM / 6.5 (GHSA) | No | 1.53% (pct 76.2) | `11.0.23, 10.1.56, 9.0.119` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-41001` | `spring-boot-autoconfigure` | `3.4.5` | Runtime (transitive) | Low (not directly invoked) | MEDIUM / 5.3 (GHSA) | No | 0.09% (pct 0.6) | `4.0.7, 3.5.15` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-41711` | `spring-data-commons` | `3.4.5` | Runtime (transitive) | Low (not directly invoked) | MEDIUM / 5.9 (GHSA) | No | 0.3% (pct 24.1) | `4.0.6, 3.5.12` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-41721` | `spring-data-commons` | `3.4.5` | Runtime (transitive) | Low (not directly invoked) | MEDIUM / 5.9 (GHSA) | No | 0.33% (pct 27.7) | `4.0.6, 3.5.12` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-41851` | `spring-expression` | `6.2.6` | Runtime (transitive) | Low (indirect transitive) | MEDIUM / 7.5 (NVD) | No | 0.39% (pct 34.4) | `7.0.8, 6.2.19` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2025-41234` | `spring-web` | `6.2.6` | Runtime (transitive) | Low (not directly invoked) | MEDIUM / 6.5 (GHSA) | No | 0.62% (pct 51.4) | `6.2.8, 6.1.21` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-41854` | `spring-web` | `6.2.6` | Runtime (transitive) | Low (not directly invoked) | MEDIUM / 6.5 (NVD) | No | 0.12% (pct 2) | `7.0.8, 6.2.19` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-59281` | `spring-web` | `6.2.6` | Runtime (transitive) | Unreachable (feature unused) | MEDIUM / 6.1 (GHSA) | No | 0.18% (pct 7.9) | `7.0.9` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2025-41242` | `spring-webmvc` | `6.2.6` | Runtime (transitive) | Low (not directly invoked) | MEDIUM / 5.9 (GHSA) | No | 2.39% (pct 84.9) | `6.2.10` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-22737` | `spring-webmvc` | `6.2.6` | Runtime (transitive) | Low (not directly invoked) | MEDIUM / 5.9 (GHSA) | No | 0.46% (pct 41.3) | `7.0.6, 6.2.17` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-22745` | `spring-webmvc` | `6.2.6` | Runtime (transitive) | Unreachable (feature unused) | MEDIUM / 5.3 (GHSA) | No | 0.39% (pct 34.8) | `7.0.7, 6.2.18` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-41841` | `spring-webmvc` | `6.2.6` | Runtime (transitive) | Unreachable (feature unused) | MEDIUM / 5.9 (GHSA) | No | 0.34% (pct 28.6) | `7.0.8, 6.2.19` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-41843` | `spring-webmvc` | `6.2.6` | Runtime (transitive) | Unreachable (feature unused) | MEDIUM / 5.9 (GHSA) | No | 0.37% (pct 32.2) | `7.0.8, 6.2.19` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-41844` | `spring-webmvc` | `6.2.6` | Runtime (transitive) | Low (not directly invoked) | MEDIUM / 6.1 (NVD) | No | 0.14% (pct 3.6) | `7.0.8, 6.2.19` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-41846` | `spring-webmvc` | `6.2.6` | Runtime (transitive) | Unreachable (feature unused) | MEDIUM / 6.1 (NVD) | No | 0.15% (pct 4.2) | `7.0.8, 6.2.19` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-41853` | `spring-webmvc` | `6.2.6` | Runtime (transitive) | Unreachable (feature unused) | MEDIUM / 5.3 (GHSA) | No | 0.19% (pct 8) | `7.0.8, 6.2.19` | Medium (Availability/Leak) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-10532` | `logback-core` | `1.5.18` | Runtime (transitive) | Low (indirect transitive) | LOW / N/A | No | 0.37% (pct 32.4) | `1.5.34` | Low (Minor/edge-case) | **P4 (Low)** | Upgrade opportunistically / Monitor |
| `CVE-2026-1225` | `logback-core` | `1.5.18` | Runtime (transitive) | Unreachable (feature unused) | LOW / 5 (RH) | No | 0.17% (pct 6.6) | `1.5.25` | Low (Minor/edge-case) | **P4 (Low)** | Upgrade opportunistically / Monitor |
| `CVE-2026-9828` | `logback-core` | `1.5.18` | Runtime (transitive) | Low (indirect transitive) | LOW / N/A | No | 0.38% (pct 34) | `1.5.33` | Low (Minor/edge-case) | **P4 (Low)** | Upgrade opportunistically / Monitor |
| `CVE-2025-46701` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Low (not directly invoked) | LOW / 6.5 (RH) | No | 3.26% (pct 89.1) | `9.0.105, 10.1.41, 11.0.7` | Low (Minor/edge-case) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2025-55754` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Low (not directly invoked) | LOW / 9.7 (GHSA) | No | 10.78% (pct 96.1) | `11.0.11, 10.1.45, 9.0.109` | Low (Minor/edge-case) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2025-61795` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Partial (HTTP/1.1 active) | LOW / 5.3 (GHSA) | No | 1.34% (pct 73) | `11.0.12, 10.1.47, 9.0.110` | Low (Minor/edge-case) | **P3 (Medium)** | Upgrade with parent bump (or Accept time-bound if unreachable) |
| `CVE-2026-43514` | `tomcat-embed-core` | `10.1.40` | Runtime (transitive) | Low (not directly invoked) | LOW / 3.7 (GHSA) | No | 0.36% (pct 31.8) | `9.0.118, 10.1.55, 11.0.22` | Low (Minor/edge-case) | **P4 (Low)** | Upgrade opportunistically / Monitor |
| `CVE-2025-22233` | `spring-context` | `6.2.6` | Runtime (transitive) | Low (indirect transitive) | LOW / 3.1 (GHSA) | No | 0.45% (pct 40.5) | `6.2.7, 6.1.20` | Low (Minor/edge-case) | **P4 (Low)** | Upgrade opportunistically / Monitor |
| `CVE-2026-41848` | `spring-core` | `6.2.6` | Runtime (transitive) | Low-Partial (CRUD surface) | LOW / 7.5 (NVD) | No | 0.34% (pct 29) | `7.0.8, 6.2.19` | Low (Minor/edge-case) | **P4 (Low)** | Upgrade opportunistically / Monitor |
| `CVE-2026-41852` | `spring-expression` | `6.2.6` | Runtime (transitive) | Low (indirect transitive) | LOW / 5.3 (NVD) | No | 0.17% (pct 6.2) | `7.0.8, 6.2.19` | Low (Minor/edge-case) | **P4 (Low)** | Upgrade opportunistically / Monitor |
| `CVE-2026-22735` | `spring-webmvc` | `6.2.6` | Runtime (transitive) | Unreachable (feature unused) | LOW / 2.6 (GHSA) | No | 0.14% (pct 2.9) | `7.0.6, 6.2.17` | Low (Minor/edge-case) | **P4 (Low)** | Upgrade opportunistically / Monitor |
| `CVE-2026-22741` | `spring-webmvc` | `6.2.6` | Runtime (transitive) | Unreachable (feature unused) | LOW / 3.1 (GHSA) | No | 0.28% (pct 21.6) | `7.0.7, 6.2.18` | Low (Minor/edge-case) | **P4 (Low)** | Upgrade opportunistically / Monitor |

---

## 5. Priority Breakdown & Consolidated Remediation Plan

| Priority Tier | Count | Strategy |
|---|---:|---|
| **P1 (Immediate)** | 13 | Resolved via Spring Boot / Tomcat / Jackson upgrade wave |
| **P2 (High)** | 28 | Fixed by same upgrade wave; 7.0.9-only Spring Framework CVEs tracked for Boot 4.x migration with unused-feature mitigation |
| **P2 (Watch)** | 1 | CVE-2026-59414 (UNFIXED) - documented **Mitigate & Monitor** exception (no auth layer today; review in 30 days) |
| **P3 (Medium)** | 35 | Fixed automatically by parent/BOM upgrade; unreachable residuals accepted time-bound |
| **P4 (Low)** | 9 | Fixed opportunistically by parent/BOM upgrade or monitored |
| **Total** | **86** | - |

### Planned Upgrade Path (Prompt 6.4)
1. Upgrade `spring-boot-starter-parent` from `3.4.5` to the latest compatible Spring Boot **`3.5.x`** release (or evaluate Spring Boot **`4.x`** if compatible with Java 21 / tests).
2. Override managed versions (`tomcat.version`, `jackson-bom.version`, `logback.version`) in `pom.xml` if needed to pull patched `10.1.62+` / `2.18.11+` releases.
3. Run `mvn clean verify` to confirm all **9 JUnit tests** still pass.
4. Re-run Trivy SCA into `reports/after/trivy-fs.json` and document remaining residuals honestly.

---

## 6. Before vs. After Remediation Comparison

### Dependency Upgrades Applied in [pom.xml](../pom.xml)
| Dependency / Property | Before | After | Reason |
|---|---|---|---|
| `spring-boot-starter-parent` | `3.4.5` | **`3.5.16`** | Latest compatible Spring Boot `3.5.x` (fixes `59` CVEs alone; `86 → 27`) |
| `tomcat.version` (override) | `10.1.40` *(→ `10.1.55` in Boot `3.5.16`)* | **`10.1.63`** | Eliminates all `8` remaining Tomcat CVEs (`31 → 0`) |
| `jackson-bom.version` (override) | `2.18.3` *(→ `2.21.4` in Boot `3.5.16`)* | **`2.21.10`** | Eliminates all `11` remaining Jackson CVEs (`17 → 0`) |
| `log4j2.version` (override) | `2.24.3` | **`2.25.6`** | Eliminates `CVE-2026-49844` in `log4j-api` (`1 → 0`) |

**Regression verification:** `mvn -B clean verify` → **`BUILD SUCCESS`** (`Tests run: 9, Failures: 0, Errors: 0, Skipped: 0`; `TaskControllerIntegrationTest`: `4/4`, `TaskServiceTest`: `5/5`).

### Vulnerability Count: Before vs. After
| Metric | Before (`Spring Boot 3.4.5`) | Intermediate (`Boot 3.5.16` only) | After (`Boot 3.5.16` + overrides) | Reduction |
|---|---:|---:|---:|---:|
| **CRITICAL** | `12` | `10` | **`4`** | **-66.7%** |
| **HIGH** | `30` | `8` | **`2`** | **-93.3%** |
| **MEDIUM** | `32` | `9` | **`1`** | **-96.9%** |
| **LOW** | `12` | `0` | **`0`** | **-100.0%** |
| **Total CVEs** | **`86`** | **`27`** | **`7`** | **`-91.9%` (`79` fixed!)** |
| **Fixable in Boot `3.x` line** | `85` | `20` | **`0`** | **-100.0%** |
| **Evidence** | [reports/before/trivy-fs.json](../reports/before/trivy-fs.json) | — | [reports/after/trivy-fs.json](../reports/after/trivy-fs.json) | [maven-dependency-tree.txt](../reports/after/maven-dependency-tree.txt) |

### Residual Risk Justification (All 7 Remaining CVEs)
Zero CVEs remain fixable within the Spring Boot `3.x` / Spring Framework `6.2.x` line. Every remaining entry is either `UNFIXED` or requires a major **Spring Boot `4.x` / Spring Framework `7.0.9+`** migration, and all 7 target unused features in `tasks-api`:

| CVE | Package | Severity | Fixed In | Reachability / Justification | Action (Time-Bound) |
|---|---|---|---|---|---|
| `CVE-2026-59414` | `spring-boot-autoconfigure:3.5.16` | `CRITICAL` | `UNFIXED` | Auth bypass via path normalization; `tasks-api` has no Spring Security auth layer today | **Monitor** (review in 30d / next Boot release) |
| `CVE-2026-47884` | `spring-webmvc:6.2.19` | `CRITICAL` | `7.0.9` | RCE in `XsltView` — **unreachable** (`tasks-api` returns JSON only, no `XsltView`) | **Accept time-bound**; migrate to Boot `4.x` |
| `CVE-2026-47890` | `spring-webmvc:6.2.19` | `CRITICAL` | `7.0.9` | SSE stream corruption with view fragments — **unreachable** (no SSE or views) | **Accept time-bound**; migrate to Boot `4.x` |
| `CVE-2026-59313` | `spring-webmvc:6.2.19` | `CRITICAL` | `7.0.9` | SSE stream corruption — **unreachable** (no SSE endpoints) | **Accept time-bound**; migrate to Boot `4.x` |
| `CVE-2026-59282` | `spring-beans:6.2.19` | `HIGH` | `7.0.9` | DoS via unbounded `List` growth in data binding — **unreachable** (`TaskRequest` is a flat 3-field record) | **Accept time-bound**; migrate to Boot `4.x` |
| `CVE-2026-47889` | `spring-web:6.2.19` | `HIGH` | `7.0.9` | Missing `SameSite` in **WebFlux cookies on Jetty 12** — **unreachable** (MVC + Tomcat, no cookies) | **Accept time-bound**; migrate to Boot `4.x` |
| `CVE-2026-59281` | `spring-web:6.2.19` | `MEDIUM` | `7.0.9` | XSS in MVC/WebFlux view rendering — **unreachable** (`application/json` REST API only) | **Accept time-bound**; migrate to Boot `4.x` |
