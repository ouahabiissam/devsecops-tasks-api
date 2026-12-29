# Rapport Technique — Projet de Module N° 2

## DevSecOps et sécurisation de la chaîne d'approvisionnement logicielle

| Champ | Information |
|---|---|
| **Établissement** | Université Hassan II de Casablanca — ENSET Mohammedia |
| **Module** | Sécurité des applications |
| **Filière** | `[TODO : Cycle d'ingénieurs CCN / Master SDIA]` |
| **Membres du groupe** | `[TODO : Noms et prénoms des membres du groupe]` |
| **Encadrant** | `[TODO : Nom du professeur encadrant]` |
| **Dépôt GitHub** | https://github.com/ouahabiissam/devsecops-tasks-api |
| **Référentiel principal** | OWASP A03:2025 – *Software Supply Chain Failures* |
| **Date** | Décembre 2026 |

---

## Table des matières

1. [Présentation du projet](#1-présentation-du-projet)
2. [Architecture de l'application](#2-architecture-de-lapplication)
3. [Architecture du pipeline CI/CD](#3-architecture-du-pipeline-cicd)
4. [Modélisation des menaces](#4-modélisation-des-menaces)
5. [Méthodologie de sécurité](#5-méthodologie-de-sécurité)
6. [Analyse statique du code](#6-analyse-statique-du-code)
7. [Analyse des secrets](#7-analyse-des-secrets)
8. [Analyse des dépendances](#8-analyse-des-dépendances)
9. [Analyse des images Docker](#9-analyse-des-images-docker)
10. [Génération et analyse du SBOM](#10-génération-et-analyse-du-sbom)
11. [Vérification de provenance](#11-vérification-de-provenance)
12. [Politique de sécurité du pipeline](#12-politique-de-sécurité-du-pipeline)
13. [Scénarios expérimentaux](#13-scénarios-expérimentaux)
14. [Corrections appliquées](#14-corrections-appliquées)
15. [Résultats avant et après](#15-résultats-avant-et-après)
16. [Limites et risques résiduels](#16-limites-et-risques-résiduels)
17. [Conclusion](#17-conclusion)

---

## 1. Présentation du projet

La sécurité d'une application moderne ne repose plus uniquement sur l'absence de bogues dans son code métier. Elle peut être compromise à n'importe quelle étape de sa chaîne de développement et de livraison logicielle (*Software Supply Chain*) : dépendances vulnérables ou malveillantes, fuite de secrets dans Git, mauvaise configuration du pipeline CI/CD, images Docker non fiables ou encore substitution d'artefacts lors de la livraison. Ce risque est couvert par la catégorie **OWASP A03:2025 – *Software Supply Chain Failures***.

Ce projet met en œuvre une démarche **DevSecOps** complète autour d'une API REST volontairement minimale (**`tasks-api`**) afin de concentrer l'effort sur :

- l'automatisation des contrôles de sécurité dans **GitHub Actions** (SAST, détection de secrets, SCA, analyse de conteneurs, SBOM) ;
- le durcissement du pipeline CI/CD (moindre privilège, épinglage par SHA complet, protection de branche) ;
- la génération et la vérification cryptographique de provenance d'artefact (**SLSA v1.0** via **GitHub Artifact Attestations** et **Sigstore**) ;
- la mise en place de **Security Gates** bloquants et la validation de **6 scénarios expérimentaux** avec comparaison avant/après.

Conformément aux consignes du sujet (`Projet2_CCN_SDIA.pdf`, p. 3), aucun microservice, Kubernetes ni interface React n'a été développé. Toutes les expérimentations de sécurité ont été menées sur des branches isolées (`lab/*`) avec des valeurs fictives uniquement.

---

## 2. Architecture de l'application

### 2.1 Pile technologique

| Composant | Technologie / Version |
|---|---|
| Langage | Java `21` (JDK Oracle `21.0.6` en local ; Eclipse Temurin `21` en CI et Docker) |
| Framework | Spring Boot **`4.2.1`** *(initialement `3.4.5`, migré après audit SCA)* |
| Outil de build | Apache Maven `3.9.9` (`pom.xml`, artefact `target/tasks-api.jar`) |
| Base de données | H2 en mémoire (`2.5.252`, console web désactivée : `spring.h2.console.enabled=false`) |
| Validation & erreurs | Jakarta Bean Validation (`@Valid`, `@NotBlank`, `@Size`) + `GlobalExceptionHandler` (`@RestControllerAdvice`) |
| Tests automatisés | JUnit 5 / Mockito / Spring MockMvc (`9` tests : `4` intégration + `5` unitaires) |
| Conteneurisation | Docker multi-étapes (Alpine JRE `21`, utilisateur non-root `10001:10001`) |

### 2.2 Organisation du code et endpoints REST

```text
src/
├── main/java/com/example/tasksapi/
│   ├── TasksApiApplication.java
│   ├── controller/TaskController.java        # Endpoints REST /api/tasks
│   ├── dto/{ErrorResponse,TaskRequest,TaskResponse}.java
│   ├── exception/{GlobalExceptionHandler,TaskNotFoundException}.java
│   ├── model/Task.java                       # Entité JPA (id, title, description, completed, createdAt)
│   ├── repository/TaskRepository.java        # Spring Data JpaRepository (requêtes paramétrées)
│   └── service/TaskService.java              # Logique métier transactionnelle
├── main/resources/application.properties     # H2 désactivée en console, stacktraces masquées
└── test/java/com/example/tasksapi/
    ├── controller/TaskControllerIntegrationTest.java  # 4 tests MockMvc
    └── service/TaskServiceTest.java                   # 5 tests unitaires Mockito
```

| Méthode | Endpoint | Description | Codes HTTP |
|---|---|---|---|
| `GET` | `/api/tasks` | Liste toutes les tâches | `200` |
| `GET` | `/api/tasks/{id}` | Récupère une tâche par ID | `200`, `404` |
| `POST` | `/api/tasks` | Crée une tâche (validation `@Valid`) | `201`, `400` |
| `PUT` | `/api/tasks/{id}` | Met à jour une tâche existante | `200`, `400`, `404` |
| `DELETE` | `/api/tasks/{id}` | Supprime une tâche | `204`, `404` |

### 2.3 Mesures de sécurité natives dans le code

- **Aucune trace d'exception exposée :** `server.error.include-stacktrace=never`, `server.error.include-message=never`, `server.error.include-exception=false`, `server.error.include-binding-errors=never`.
- **Console H2 désactivée :** `spring.h2.console.enabled=false`.
- **Requêtes SQL paramétrées par défaut :** utilisation exclusive de `JpaRepository`.
- **Validation stricte des entrées :** `title` obligatoire (`@NotBlank`, max `100` caractères), `description` max `500` caractères, DTOs immuables (`record`).

---

## 3. Architecture du pipeline CI/CD

Le pipeline automatisé est défini dans [`.github/workflows/ci-security.yml`](../.github/workflows/ci-security.yml) et s'exécute sur **GitHub Actions** (`ubuntu-latest`) lors des `push` vers `main` et des `pull_request` ciblant `main`.

### 3.1 Vue d'ensemble des jobs

```mermaid
flowchart LR
    TRIG["push main / pull_request main"] --> J1["build-and-test (Maven + JUnit)"]
    TRIG --> J2["semgrep (SAST --error)"]
    TRIG --> J3["gitleaks (Secrets, fetch-depth: 0)"]
    TRIG --> J4["trivy-sca (SCA pom.xml)"]
    TRIG --> J5["sbom (Syft CycloneDX + trivy sbom)"]
    TRIG --> J6["docker-security (Trivy config/image + Syft)"]

    J1 --> GATE["security-gate (if: always())"]
    J2 --> GATE
    J3 --> GATE
    J4 --> GATE
    J5 --> GATE
    J6 --> GATE

    J1 --> ATT["attest-artifact (SLSA v1.0, push main uniquement)"]
    GATE --> ATT
```

![Exécution initiale du pipeline CI GitHub Actions](evidence/01-initial-ci.png)
*Figure 1 — Première exécution du pipeline CI initial (`build-and-test`) et génération de l'artefact `tasks-api.jar` (`docs/evidence/01-initial-ci.png`).*

### 3.2 Durcissement appliqué au pipeline (`Partie 3.2`)

Conformément à [`docs/pipeline-hardening.md`](pipeline-hardening.md), les mesures de durcissement suivantes sont actives :

- **Moindre privilège par défaut :** `permissions: {}` au niveau workflow. Chaque job de build/scan ne reçoit que `contents: read`. Seul le job `attest-artifact` reçoit `id-token: write` et `attestations: write`, et uniquement sur `push` vers `refs/heads/main`.
- **Aucune persistance des identifiants Git :** `persist-credentials: false` sur tous les `actions/checkout`.
- **Épinglage intégral par SHA de commit (40 caractères) :** **`19 / 19`** directives `uses:` sont épinglées à un commit immuable (`UNPINNED_COUNT=0`) :

| Action | Dépôt officiel | Tag | SHA complet vérifié (40 caractères) |
|---|---|---|---|
| `actions/checkout` | `actions/checkout` | `v7.0.1` | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| `actions/setup-java` | `actions/setup-java` | `v6.3.0` | `d1374f8ac74474200d16ef8ecee22c7ae7a51880` |
| `actions/upload-artifact` | `actions/upload-artifact` | `v7.0.2` | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |
| `actions/download-artifact` | `actions/download-artifact` | `v8.0.2` | `9000827ccba6bdab643e8b6fd33ac0654aef8333` |
| `actions/attest-build-provenance` | `actions/attest-build-provenance` | `v4.2.2` | `4d101475d8b20a2381f78447822ac1eab6504dd8` |

- **Vérification d'intégrité des binaires tiers :** Gitleaks `v8.30.1`, Trivy `v0.77.0` et Syft `v1.58.0` sont téléchargés depuis leurs releases GitHub officielles et vérifiés par `sha256sum -c -` avant exécution. Semgrep `1.189.0` est exécuté via l'image épinglée par digest `sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40`.
- **Sécurité des Pull Requests :** utilisation stricte de `pull_request` (jamais `pull_request_target` avec checkout du code de PR) et absence de secrets privilégiés.
- **Limites opérationnelles :** `concurrency` (annulation uniquement sur PR) et `timeout-minutes` explicite sur chaque job (`5` à `20` minutes).

![Configuration des règles de protection de branche sur main](evidence/02-branch-protection.png)
*Figure 2 — Protection de la branche `main` configurée dans GitHub (`docs/evidence/02-branch-protection.png`).*

---

## 4. Modélisation des menaces

La modélisation complète est disponible dans [`docs/threat-model.md`](threat-model.md). Elle suit la méthode **STRIDE** (*Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege*) alignée sur **OWASP A03:2025**.

### 4.1 Frontières de confiance et processus

```mermaid
flowchart TB
    subgraph TB1["TB-1 : Poste développeur"]
        DEV["Développeur"] --> LOCAL["Code local & Maven"]
    end
    subgraph TB2["TB-2 : Écosystèmes tiers"]
        MC["Maven Central"]
        DH["Docker Hub"]
        GA["GitHub Actions tierces"]
    end
    subgraph TB3["TB-3 : Dépôt GitHub & gouvernance"]
        PR["Pull Request"] -->|"Protection de branche"| MAIN["Branche main"]
    end
    subgraph TB4["TB-4 : Runner CI/CD éphémère"]
        RUN["Build + Scans + Gate + Attestation"]
    end
    subgraph TB5["TB-5 : Artefacts & vérification"]
        ART["tasks-api.jar / Image / SBOM"] --> VER["gh attestation verify"]
    end
    LOCAL -->|"git push"| PR
    MC --> RUN
    DH --> RUN
    GA --> RUN
    MAIN --> RUN
    PR -->|"sans secrets privilégiés"| RUN
    RUN --> ART
```

### 4.2 Actifs sensibles (8 composants couverts)

1. **Dépôt Git** (historique, branche `main`, PR, règles de protection, collaborateurs).
2. **Code source** (`src/main/**`, `application.properties`, `src/test/**`).
3. **Dépendances logicielles** (directes dans `pom.xml` et transitives Maven Central).
4. **Pipeline CI/CD** (`.github/workflows/ci-security.yml`, `.gitleaks.toml`, `scripts/*`).
5. **Secrets et identifiants** (PAT, `GITHUB_TOKEN`, jeton OIDC, futurs secrets `.env`/`.key`).
6. **Environnement de construction** (runner `ubuntu-latest`, JDK 21, cache Maven, daemon Docker).
7. **Image Docker** (`Dockerfile.initial`, `Dockerfile`, `.dockerignore`, digests des images de base).
8. **Artefact final** (`tasks-api.jar`, image conteneurisée, SBOM CycloneDX, attestation SLSA).

### 4.3 Synthèse de la matrice des menaces STRIDE (`T-01` à `T-17`)

| ID | Composant | Menace principale | STRIDE | Risque | Contrôle / Outil |
|---|---|---|---|---|---|
| `T-01` | Dépôt Git | Modification non autorisée du code sur `main` | T / S | **Élevé** | Protection de branche, PR obligatoire |
| `T-03` | Code source | Injection (ex. SQLi), mauvaise validation | T / E | **Élevé** | Bean Validation, JPA, **Semgrep** `--error` |
| `T-05` | Dépendances | Dépendances malveillantes ou vulnérables | T / E | **Critique** | **Trivy FS**, matrice KEV/EPSS, **Syft**, mises à jour |
| `T-06` | Dépendances | Composant transitif non inventorié | I / T | **Élevé** | SBOM **CycloneDX** (`Syft`) + `trivy sbom` |
| `T-07` | Pipeline CI/CD | Modification non autorisée du workflow | T / E | **Critique** | Protection de branche, `security-gate` requis |
| `T-08` | Pipeline CI/CD | Action tierce compromise / tag mutable | S / T | **Critique** | Épinglage **SHA 40 caractères** vérifié |
| `T-09` | Pipeline CI/CD | Token `GITHUB_TOKEN` sur-privilégié | E | **Élevé** | `permissions: {}` + moindre privilège par job |
| `T-10` | Pipeline CI/CD | Risque `pull_request_target` (*pwn request*) | E / I | **Critique** | `pull_request` uniquement, pas de secrets PR |
| `T-12` | Secrets | Fuite de secrets dans Git / logs / rapports | I | **Critique** | **Gitleaks** (`fetch-depth: 0`, `--redact=100`) |
| `T-14` | Image Docker | OS obèse / paquets système vulnérables | E / I | **Élevé** | **Trivy image**, Alpine JRE multi-étapes |
| `T-15` | Image Docker | Exécution en tant que `root` (`uid=0`) | E | **Élevé** | `USER 10001:10001`, `--chmod=0440` |
| `T-16` | Artefact final | Substitution ou altération de l'artefact | T / S | **Critique** | SHA-256 + **GitHub Artifact Attestations** |
| `T-17` | Artefact final | Absence de vérification de provenance | S / R | **Élevé** | `gh attestation verify` + test négatif |

*(Les menaces complémentaires `T-02`, `T-04`, `T-11` et `T-13` sont détaillées dans [`docs/threat-model.md`](threat-model.md).)*

---

## 5. Méthodologie de sécurité

La démarche adopte le principe **Shift-Left** et la **défense en profondeur** :

1. **Analyse de référence (*baseline*)** avant chaque correction afin de disposer de preuves mesurables dans `reports/before/`.
2. **Automatisation reproductible** : chaque contrôle existe à la fois dans GitHub Actions et sous forme de script local (`scripts/*.ps1` et `scripts/*.sh`).
3. **Priorisation fondée sur le risque réel** (présence vs. exposition vs. atteignabilité + CVSS + **CISA KEV** + **FIRST EPSS**).
4. **Expérimentation isolée en laboratoire** : branches temporaires (`lab/sast-test`, `lab/secrets-test`, `lab/gate-block-test`), secrets exclusivement fictifs, fermeture sans fusion dans `main`.
5. **Preuves post-correction** archivées dans `reports/after/` et `docs/evidence/`, avec interdiction formelle de stocker des secrets non masqués.
6. **Gouvernance par Security Gates** : aucun contournement silencieux ; toute exception doit être documentée, justifiée, approuvée, ciblée et limitée dans le temps.

---

## 6. Analyse statique du code

L'analyse **SAST** est documentée dans [`docs/sast-analysis.md`](sast-analysis.md) et reproductible via [`scripts/run-sast.ps1`](../scripts/run-sast.ps1).

- **Outil :** Semgrep `1.189.0` (moteur OSS), image épinglée `semgrep/semgrep@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40`.
- **Règles chargées :** `p/java`, `p/owasp-top-ten`, `p/security-audit` (`690` règles chargées, `94` applicables exécutées : `86` `java` + `8` `<multilang>` ; `p/spring` retournait `HTTP 404` sur le registre Semgrep lors du test).
- **Résultat de référence sur `main`** ([`reports/before/semgrep.json`](../reports/before/semgrep.json)) : `11` fichiers Git suivis dans `src/` (`~100.0%` parsés, `0` erreur) → **`0` alerte** (`0` `ERROR`, `0` `WARNING`, `0` `INFO`).
- **Analyse des faux positifs :** aucun faux positif sur la base saine (Spring Data JPA, DTOs `record`, `@Valid`, H2 désactivée). Un exemple réaliste Java/Spring (concaténation de colonne `ORDER BY` issue d'une *allowlist* stricte) est documenté avec la procédure de triage avant toute directive `// nosemgrep:`.
- **Validation expérimentale (`lab/sast-test`) :** ajout isolé de `UnsafeQueryDemo.java` (concaténation SQL dans `Statement.executeQuery`) → **détection `ERROR` (`CWE-89`, `java.lang.security.audit.formatted-sql-string.formatted-sql-string`, ligne `22`)** confirmée localement et en CI ; puis correction par `PreparedStatement` paramétré → **`0` alerte**.

![Détection SQLi par Semgrep en CI](evidence/03-semgrep-detected.png)
*Figure 3 — Détection de la faille SQLi (`CWE-89`) par Semgrep dans la PR de laboratoire (`docs/evidence/03-semgrep-detected.png`).*

![Re-scan Semgrep propre après correction PreparedStatement](evidence/04-semgrep-fixed.png)
*Figure 4 — Re-scan Semgrep propre (`0` alerte) après remplacement par `PreparedStatement` (`docs/evidence/04-semgrep-fixed.png`).*

---

## 7. Analyse des secrets

L'analyse des secrets est documentée dans [`docs/secrets-management.md`](secrets-management.md) et reproductible via [`scripts/run-secrets-scan.ps1`](../scripts/run-secrets-scan.ps1).

- **Outil :** Gitleaks `v8.30.1` (SHA-256 vérifié : Windows `D29144DEFF3A68AA93CED33DDDF84B7FDC26070ADD4AA0F4513094C8332AFC4E` ; Linux CI `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`).
- **Configuration :** [`.gitleaks.toml`](../.gitleaks.toml) (`useDefault = true`, aucune exclusion large de répertoire).
- **Confidentialité garantie :** exécution systématique avec **`--redact=100`** — aucune valeur secrète brute n'apparaît dans `reports/`.
- **Résultat de référence sur `main`** ([`reports/before/gitleaks.json`](../reports/before/gitleaks.json)) : `7` commits scannés (`106.13 KB` en `390ms`) → **`0` fuite**.
- **Preuve sur branche de laboratoire (`lab/secrets-test`) :** commit `f093545d5429c7fb759bfc24b499270f584c5df7` ajoutant une clé **synthétique fictive** (`sk-test-...`) dans `application-lab.properties` → détectée en **`generic-api-key`** (ligne `3`, entropie `4.2715983`, `Secret: "REDACTED"`, `exit 1`). *(À noter : un premier essai `sk-fake-...` a été ignoré par la liste de stopwords interne de Gitleaks.)*
- **Preuve de persistance dans l'historique Git :** après le commit de remplacement `653286d` (`app.api-key=${APP_API_KEY:}`), un scan `--no-git` retourne `0` fuite alors qu'un scan **historique complet** (`fetch-depth: 0`) continue de signaler `f093545` (`exit 1`). Un vrai secret doit donc être **révoqué/tourné immédiatement**, puis purgé de l'historique via `git filter-repo` si nécessaire.
- **Audit de rédaction :** **`0` occurrence non masquée** de la clé de test dans l'ensemble des fichiers de `reports/`.
- **Architecture cible proposée :** fichier `.env` local ignoré par `.gitignore` + [`.env.example`](../.env.example), hook `pre-commit` (`gitleaks protect --staged`), GitHub Actions Encrypted Secrets / Environments + Push Protection, jetons **OIDC** éphémères, et gestionnaire dédié en production (**HashiCorp Vault**, **AWS Secrets Manager** ou **Azure Key Vault**).

![Détection du secret fictif par Gitleaks en CI](evidence/05-gitleaks-detected.png)
*Figure 5 — Échec bloquant du job `Secrets Scan (Gitleaks)` avec rapport masqué (`docs/evidence/05-gitleaks-detected.png`).*

---

## 8. Analyse des dépendances

L'analyse **SCA** complète et la matrice de priorisation des **86 CVE** sont détaillées dans [`docs/sca-prioritization.md`](sca-prioritization.md).

- **Outil :** Trivy `v0.77.0` (SHA-256 vérifié : Linux CI `c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6`, Windows `A9EDB7F1FA8CC1617368DC9012A949448F37E0649F3995028BF15D0915115CEB`) + `mvn dependency:tree`.
- **Résultat de référence (`Spring Boot 3.4.5`, [`reports/before/trivy-fs.json`](../reports/before/trivy-fs.json)) :** **`86` vulnérabilités** (`12` `CRITICAL`, `30` `HIGH`, `32` `MEDIUM`, `12` `LOW`) réparties sur `14` bibliothèques **transitives** (`85` corrigeables, `1` non corrigée : `CVE-2026-59414`). Les 3 plus touchées : `tomcat-embed-core:10.1.40` (`31`), `spring-webmvc:6.2.6` (`15`), `jackson-databind:2.18.3` (`13`).
- **Enrichissement live (`2026-12-29`) :**
  - **CISA KEV** (`1 870` entrées) : **`0 / 86`** correspondance.
  - **FIRST EPSS** : **`85 / 86`** CVE scorées (`GHSA-mhm7-754m-9p8w` sans identifiant CVE). Exemple illustrant l'intérêt d'EPSS : `CVE-2025-55752` (`HIGH`, `7.5`) atteint **`47.17%` EPSS** (percentile `98.9`), `CVE-2025-48988` (`HIGH`, `7.5`) atteint **`31.71%`**, et `CVE-2025-55754` (classée `LOW` par Trivy malgré un score GHSA `9.7`) atteint **`10.78%`**.
- **Répartition de priorité :** `P1 (Immediate)` = **`13`**, `P2 (High)` = **`28`**, `P2 (Watch)` = **`1`** (`CVE-2026-59414`), `P3 (Medium)` = **`35`**, `P4 (Low)` = **`9`**.
- **Principe clé :** *CVE détectée ≠ directement exploitable.* La majorité des CVE critiques visaient des fonctionnalités inutilisées (auth `DIGEST`/`FORM`, `RewriteValve`, HTTP/2 TLS, upload multipart, `SSE`, `XsltView`, cookies WebFlux/Jetty, typage polymorphique Jackson).
- **Remédiation itérative dans [`pom.xml`](../pom.xml) :**
  1. `3.4.5` → `3.5.16` : `86 → 27` CVE (`-59`).
  2. Surcharges `tomcat.version=10.1.63`, `jackson-bom.version=2.21.10`, `log4j2.version=2.25.6` : `27 → 7` CVE (`0` corrigeable en `3.x`).
  3. Migration majeure vers **Spring Boot `4.2.1`** (Spring Framework `7.1.1`, Jackson `3.1.9`, `spring-boot-starter-webmvc-test`, `0` changement dans `src/main`, `3` imports adaptés dans `TaskControllerIntegrationTest.java`) : **`7 → 0` CVE (`-100.0%`)**, **`9 / 9` tests JUnit réussis**.

![Scan SCA Trivy propre après migration Spring Boot 4.2.1](evidence/06-Trivy-SCA-check.png)
*Figure 6 — Vérification `SCA Dependency Scan (Trivy)` propre après migration vers Spring Boot `4.2.1` (`docs/evidence/06-Trivy-SCA-check.png`).*

---

## 9. Analyse des images Docker

L'analyse détaillée figure dans [`docs/container-security.md`](container-security.md). Le fichier [`Dockerfile.initial`](../Dockerfile.initial) a été conservé intact pour la comparaison.

### 9.1 Constats sur l'image initiale (`tasks-api:initial`)

- **Base :** `eclipse-temurin:21-jdk` (tag flottant, Ubuntu `26.04`), build mono-étape, pas de `.dockerignore` (contexte `54.74 MB`).
- **Taille :** **`828 MB`** (disque) / `274 MB` (contenu) ; exécutée en tant que **`uid=0(root)`**.
- **Vulnérabilités (`trivy image`, [`reports/before/trivy-image-initial.json`](../reports/before/trivy-image-initial.json)) :** **`328` CVE** (`171` corrigeables, `0` secret) :
  - paquets OS Ubuntu `26.04` : **`321`** (`6` `HIGH`, `303` `MEDIUM`, `12` `LOW`) — ex. `CVE-2026-136270` (`libc6`), `CVE-2026-150246` (`passwd`/`login.defs`) ;
  - binaire Go embarqué `/usr/bin/pebble` (`stdlib v1.27.3`) : **`7`** (`5` `HIGH`, `2` `MEDIUM`) ;
  - JAR applicatif (`Spring Boot 4.2.1`) : **`0`**.
- **Mauvaises configurations (`trivy config Dockerfile.initial`) :** `2` échecs sur `27` contrôles : **`DS-0002` (`HIGH`)** (absence d'utilisateur non-root) et **`DS-0026` (`LOW`)** (absence de `HEALTHCHECK`).

### 9.2 Durcissement appliqué (`Dockerfile` + `.dockerignore`)

- **Build multi-étapes épinglé par digest SHA-256 :**
  - *Builder :* `maven:3.9-eclipse-temurin-21-alpine@sha256:308cba8b638ed7e4658cea3f8399066219466211c805f6d5728c3c9c7614661b` (purge de `/root/.m2` après build).
  - *Runtime :* `eclipse-temurin:21-jre-alpine@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70` (Alpine `3.24.4`, `73` paquets, `apk upgrade --no-cache`).
- **Exécution non privilégiée :** utilisateur système `appuser` / groupe `appgroup` (`USER 10001:10001`, shell `/sbin/nologin`).
- **Permissions restrictives :** `COPY --from=builder --chown=root:appgroup --chmod=0440` (`-r--r----- 1 root appgroup /app/app.jar`).
- **Hygiène & exploitation :** [`.dockerignore`](../.dockerignore) (contexte réduit à **`26.42 kB`**, **`-99.95%`**), `JAVA_TOOL_OPTIONS` adaptés au conteneur (`-XX:+UseContainerSupport -XX:MaxRAMPercentage=75.0 -XX:+ExitOnOutOfMemoryError`), `EXPOSE 8080`, et `HEALTHCHECK` (`http://127.0.0.1:8080/api/tasks`).
- **Résultat final (`tasks-api:hardened`) :** **`416 MB`** (`-49.8%`), **`131 MB`** contenu (`-52.2%`), **`0` CVE**, **`0` mauvaise configuration (`27/27`)**, et tests CRUD fonctionnels validés (`POST 201`, `GET 200`, `PUT 200`, `DELETE 204`).

![Résultat du job Container Security durci](evidence/08-docker-hardened.png)
*Figure 7 — Image `tasks-api:hardened` et `Dockerfile` durci validés sans vulnérabilité ni mauvaise configuration (`docs/evidence/08-docker-hardened.png`).*

---

## 10. Génération et analyse du SBOM

La documentation complète figure dans [`docs/sbom-vs-report-vs-provenance.md`](sbom-vs-report-vs-provenance.md).

- **Outil :** Syft `v1.58.0` (SHA-256 vérifié : Linux CI `8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8`, Windows `DED1DC54FFA38B527EC49D075AE3725ED1B772582C0388A848CFDAEBBAE73D5F`), format **CycloneDX JSON `1.7`**.
- **SBOM applicatif ([`reports/after/sbom-app.cdx.json`](../reports/after/sbom-app.cdx.json)) :** **`84` composants** (`81` `library` + `3` `file`), métadonnées de licence sur `70 / 84` (majoritairement `Apache-2.0` : `50`, `BSD-3-Clause` : `26`, `MIT` : `20`). Inclut les `6` dépendances directes de `pom.xml`, les bibliothèques transitives résolues dans `target/tasks-api.jar` et les `3` actions GitHub du workflow. Scan `trivy sbom` → **`0` vulnérabilité** ([`reports/after/trivy-sbom.json`](../reports/after/trivy-sbom.json)).
- **SBOM de l'image Docker ([`reports/after/sbom-image.cdx.json`](../reports/after/sbom-image.cdx.json)) :** **`1 369` composants** (`146` `library`, `1` `operating-system`, `1` `application`, `1 221` `file`). Scan `trivy sbom` → **`0` vulnérabilité** ([`reports/after/trivy-sbom-image.json`](../reports/after/trivy-sbom-image.json)).
- **Archivage CI :** artefacts `sbom-cyclonedx` et `docker-security-reports` conservés **`30` jours** (`if: always()`).

### Différences : Rapport de vulnérabilités vs. SBOM vs. Attestation de provenance

| Critère | Rapport de vulnérabilités | SBOM | Attestation de provenance |
|---|---|---|---|
| Question clé | *Quelles failles connues existent maintenant ?* | *Quels composants sont embarqués ?* | *Où, comment et par qui cet artefact a-t-il été produit ?* |
| Format | Trivy JSON / SARIF | CycloneDX, SPDX | SLSA Provenance (in-toto), Sigstore |
| Garantie | Photographie datée des CVE | Inventaire durable pour réagir aux zero-days | Preuve cryptographique d'origine et d'intégrité |
| Limite | Ne liste pas les composants sains | N'indique pas la vulnérabilité seul | **Ne garantit pas zéro vulnérabilité** |

![Artefact SBOM CycloneDX archivé dans GitHub Actions](evidence/07-sbom-artifact.png)
*Figure 8 — Génération et archivage du SBOM CycloneDX dans GitHub Actions (`docs/evidence/07-sbom-artifact.png`).*

---

## 11. Vérification de provenance

Détaillée dans [`docs/provenance.md`](provenance.md) et automatisée par [`scripts/verify-provenance.ps1`](../scripts/verify-provenance.ps1) / [`.sh`](../scripts/verify-provenance.sh).

### 11.1 Notions et rôles de Sigstore, Cosign et SLSA

- **Intégrité :** garantit qu'un artefact n'a pas été modifié par rapport à son empreinte SHA-256 de référence.
- **Signature numérique :** lie cryptographiquement cette empreinte à une identité ou clé de confiance.
- **Provenance :** décrit les conditions de build vérifiables (dépôt source, commit, workflow, runner).
- **SLSA :** référentiel structurant la sécurisation de la chaîne de production (niveaux Build 1–3).
- **Sigstore (Fulcio + Rekor) :** infrastructure de signature *keyless* (certificats X.509 éphémères liés à OIDC + journal de transparence immuable Rekor).
- **Cosign :** outil CLI Sigstore permettant de signer/vérifier images et blobs (alternative équivalente si GitHub Artifact Attestations n'est pas disponible sur un dépôt privé gratuit).

### 11.2 Implémentation CI et preuve réelle (`run 52568760632`)

Le job `attest-artifact` s'exécute **exclusivement** sur `push` vers `refs/heads/main`, après validation de `security-gate`, avec les permissions minimales isolées `contents: read`, `id-token: write`, `attestations: write`.

- **Vérification de l'artefact authentique** ([`reports/after/attestation-verified.json`](../reports/after/attestation-verified.json)) :
  - **Artefact :** `tasks-api.jar` (`SHA-256` : `5560596D147737031AFAAC85112D67A43A187CC5AFA397E486362947331923F4`)
  - **Prédicat :** `https://slsa.dev/provenance/v1`
  - **Dépôt / commit :** `https://github.com/ouahabiissam/devsecops-tasks-api` (`refs/heads/main`, commit `467e9afd7c6c35c18f7f1146cfbbf1c0a0efaf90`, `push`)
  - **Identité signataire (`SAN`) :** `https://github.com/ouahabiissam/devsecops-tasks-api/.github/workflows/ci-security.yml@refs/heads/main`
  - **Émetteur OIDC / CA / Rekor :** `https://token.actions.githubusercontent.com` / `CN=sigstore-intermediate,O=sigstore.dev` / index Rekor `4631909130` (`2026-12-29T16:55:28Z`)
- **Rejet de la copie altérée** ([`reports/after/attestation-tampered-fail.txt`](../reports/after/attestation-tampered-fail.txt)) :
  - `Tampered SHA256` : `A9EFD213A95414A2DCD12AAB48CC63F3B6B09DFDB1EB8BE97F3D166BEFE6D232` → **`exit code 1`** (`HTTP 404: Not Found`).

![Vérification valide de l'attestation SLSA](evidence/09-attestation-valid.png)
*Figure 9 — Vérification réussie de l'artefact authentique `tasks-api.jar` (`docs/evidence/09-attestation-valid.png`).*

![Rejet de l'artefact altéré par gh attestation verify](evidence/10-attestation-tampered.png)
*Figure 10 — Rejet immédiat d'une copie modifiée de `tasks-api.jar` (`docs/evidence/10-attestation-tampered.png`).*

---

## 12. Politique de sécurité du pipeline

La politique formelle est définie dans [`docs/security-policy.md`](security-policy.md).

### 12.1 Critères de blocage (Security Gates)

| Gate | Job CI | Seuil bloquant | Comportement | Bloque PR / Attestation |
|---|---|---|---|---|
| **Gate 1 — Build & Tests** | `build-and-test` | Erreur de compilation ou test JUnit en échec | Exit non nul | **Oui / Oui** |
| **Gate 2 — Secrets** | `gitleaks` | **Tout** secret détecté (`fetch-depth: 0`, `--redact=100`) | `--exit-code 1` | **Oui / Oui** |
| **Gate 3 — SAST** | `semgrep` | Toute alerte de sévérité **`ERROR`** | `--error` | **Oui / Oui** |
| **Gate 4a — SCA** | `trivy-sca` | Toute CVE **`HIGH`/`CRITICAL`** corrigeable (`--ignore-unfixed`) | `--exit-code 1` | **Oui / Oui** |
| **Inventaire — SBOM** | `sbom` | Échec de génération Syft ou scan `trivy sbom` | Exit non nul | **Oui / Oui** |
| **Gate 4b — Conteneur** | `docker-security` | Misconfig Dockerfile ou CVE image **`HIGH`/`CRITICAL`** corrigeable | `--exit-code 1` | **Oui / Oui** |
| **Summary Gate** | `security-gate` | **Tout** job amont `!= success` (`if: always()`, `permissions: {}`) | Exit `1` + résumé Markdown | **Oui / Oui** |

Tous les uploads de rapports conservent `if: always()` afin de préserver les preuves même lorsqu'un gate bloque le pipeline.

### 12.2 Faux positifs et processus d'exception

- **Triage :** inspection de l'artefact brut, vérification d'atteignabilité / flux de données, correction privilégiée sur suppression.
- **5 conditions obligatoires pour une exception :** (1) documentée dans Git, (2) techniquement justifiée, (3) approuvée par un relecteur en PR, (4) périmètre strictement limité (jamais de wildcard ni désactivation globale), (5) **limitée dans le temps** (`30` jours max pour `HIGH`/`CRITICAL`, `90` jours max pour `MEDIUM`/`LOW` ou faux positifs).
- **Mécanismes :** `.trivyignore` (avec commentaire + date d'expiration), `// nosemgrep: <rule-id>` sur la ligne exacte, ou allowlist ciblée par empreinte dans `.gitleaks.toml` (jamais pour un vrai secret).

![Configuration des status checks obligatoires dans GitHub](evidence/11-security-gates-config.png)
*Figure 11 — Règles de protection et status checks obligatoires des Security Gates (`docs/evidence/11-security-gates-config.png`).*

---

## 13. Scénarios expérimentaux

Les versions complètes et les liens vers tous les rapports bruts sont regroupés dans [`docs/scenarios.md`](scenarios.md).

### Scénario 1 — SAST : Détection et correction d'une injection SQL

1. **Description du risque :** concaténation d'entrée utilisateur dans `Statement.executeQuery(...)` créant une faille d'injection SQL (`CWE-89`, OWASP `A05:2025 - Injection`).
2. **Outil et configuration utilisés :** Semgrep `1.189.0` (`semgrep/semgrep@sha256:2408c330...`), règles `p/java`, `p/owasp-top-ten`, `p/security-audit`, `--metrics=off --json -o reports/semgrep.json src/`.
3. **Procédure expérimentale :** branche isolée `lab/sast-test`, ajout de `UnsafeQueryDemo.java` (non relié à l'API), scan local et PR GitHub, correction par `PreparedStatement`, re-scan et rapatriement des seuls rapports/docs sur `docs/sast-lab-results`.
4. **Résultat observé :** `1` alerte bloquante sur `12` fichiers (`java.lang.security.audit.formatted-sql-string.formatted-sql-string`, sévérité **`ERROR`**, `UnsafeQueryDemo.java:22`, `CWE-89`) — cf. [`semgrep-lab-detected.json`](../reports/before/semgrep-lab-detected.json) et Figure 3.
5. **Analyse de l'impact :** exposition nulle en laboratoire (classe non exposée, jamais fusionnée) ; en production, lecture ou manipulation arbitraire de la table `tasks`.
6. **Correction ou mesure préventive :** requête paramétrée `PreparedStatement` (`?` + `setString(1, userInput)`), usage exclusif de `JpaRepository` en production, activation de `--error` en CI (Phase 10).
7. **Résultat du nouveau test :** `0` alerte sur `12` fichiers, `mvn -B -q test-compile` → exit `0` — cf. [`semgrep-lab-fixed.json`](../reports/after/semgrep-lab-fixed.json) et Figure 4.

### Scénario 2 — Secrets : Fuite d'identifiant fictif et persistance dans Git

1. **Description du risque :** secret codé en dur dans un fichier de configuration exposé dans Git, ses clones et ses logs ; un commit de suppression ne l'efface pas de l'historique.
2. **Outil et configuration utilisés :** Gitleaks `v8.30.1`, [`.gitleaks.toml`](../.gitleaks.toml) (`useDefault = true`), `--redact=100 --exit-code 1`, `fetch-depth: 0` en CI.
3. **Procédure expérimentale :** branche `lab/secrets-test`, ajout d'une clé synthétique fictive `sk-test-...` (`f093545`) dans `application-lab.properties`, scan local/PR, remplacement par `${APP_API_KEY:}` (`653286d`) + ajout de `.env.example`, comparaison `--no-git` vs. historique complet, puis suppression de `lab/secrets-test` et validation sur `docs/secrets-remediation`.
4. **Résultat observé :** `1` fuite détectée (`generic-api-key`, ligne `3`, entropie `4.2715983`, `Secret: "REDACTED"`, `exit 1`) — cf. [`gitleaks-lab-detected.json`](../reports/before/gitleaks-lab-detected.json) et Figure 5. Après le commit de fix `653286d`, `--no-git` retourne `0` mais l'analyse historique complète (`11` commits) **continue de détecter `f093545` (`exit 1`)**.
5. **Analyse de l'impact :** aucun risque réel ici (valeur synthétique, `0` fuite non masquée dans `reports/`) ; sur une vraie clé, compromission immédiate du service.
6. **Correction ou mesure préventive :** variable d'environnement `${APP_API_KEY:}`, `.env.example`, `.gitignore`, révocation/rotation + `git filter-repo` en cas de vraie fuite, coffre-fort de secrets / OIDC.
7. **Résultat du nouveau test :** sur la branche propre `docs/secrets-remediation` (`--log-opts=HEAD`), `6` commits scannés → **`0` fuite (`exit 0`)** — cf. [`gitleaks-clean.json`](../reports/after/gitleaks-clean.json).

### Scénario 3 — SCA : Dépendances Maven vulnérables (`86 → 0` CVE)

1. **Description du risque :** l'héritage de `spring-boot-starter-parent:3.4.5` introduit des bibliothèques transitives vulnérables (`tomcat-embed-core`, `spring-webmvc`, `jackson-databind`, etc.).
2. **Outil et configuration utilisés :** Trivy `v0.77.0` (`trivy fs --scanners vuln`), `mvn dependency:tree`, flux live CISA KEV (`1 870` entrées) et API FIRST EPSS.
3. **Procédure expérimentale :** export de l'arbre Maven, scan initial (`3.4.5`), enrichissement KEV/EPSS, montée en `3.5.16` puis surcharges Tomcat/Jackson/Log4j2, puis migration vers **Spring Boot `4.2.1`**, vérification des `9` tests JUnit et re-scan Trivy.
4. **Résultat observé :** base `3.4.5` → **`86` CVE** (`12` `CRITICAL`, `30` `HIGH`, `32` `MEDIUM`, `12` `LOW`, `85` corrigeables, `1` non corrigée `CVE-2026-59414`) ; `0` hit KEV, pic EPSS à `47.17%` (`CVE-2025-55752`) — cf. [`reports/before/trivy-fs.json`](../reports/before/trivy-fs.json).
5. **Analyse de l'impact :** la plupart des CVE critiques visaient des modules inutilisés, mais maintenaient une surface d'attaque inutilement large et des alertes CI bloquantes.
6. **Correction ou mesure préventive :** migration vers `spring-boot-starter-parent:4.2.1` + `spring-boot-starter-webmvc-test`, gate `trivy-sca` bloquant sur `HIGH`/`CRITICAL` corrigeables et SBOM archivé `30` jours.
7. **Résultat du nouveau test :** **`0` vulnérabilité** dans `pom.xml` (`trivy fs` et `trivy sbom`), `mvn -B verify` → `BUILD SUCCESS` (`9 / 9` tests) — cf. [`reports/after/trivy-fs.json`](../reports/after/trivy-fs.json) et Figure 6.

### Scénario 4 — Sécurité des conteneurs : Image JDK `root` → Alpine JRE non-root

1. **Description du risque :** image mono-étape basée sur un tag flottant Ubuntu `26.04` JDK (`828 MB`), exécutée en `root`, sans `.dockerignore` ni `HEALTHCHECK`.
2. **Outil et configuration utilisés :** Trivy `v0.77.0` (`trivy config`, `trivy image`, `trivy sbom`) et Syft `v1.58.0`.
3. **Procédure expérimentale :** build et scan de `tasks-api:initial` (`Dockerfile.initial`), ajout de `.dockerignore`, réécriture multi-étapes de `Dockerfile` épinglé par digest SHA-256 avec `USER 10001:10001`, `--chmod=0440` et `HEALTHCHECK`, smoke-test CRUD complet puis re-scans.
4. **Résultat observé :** `tasks-api:initial` → **`328` CVE** (`321` OS + `7` `/usr/bin/pebble`, dont `11` `HIGH`), **`2` misconfigurations** (`DS-0002 HIGH`, `DS-0026 LOW`), `uid=0(root)`, `828 MB` — cf. [`reports/before/trivy-image-initial.json`](../reports/before/trivy-image-initial.json) et [`trivy-dockerfile-initial.txt`](../reports/before/trivy-dockerfile-initial.txt).
5. **Analyse de l'impact :** élévation du rayon d'explosion en cas d'évasion de conteneur (`root`) et centaines de paquets système inutiles à l'exécution d'un JAR.
6. **Correction ou mesure préventive :** multi-étapes Maven → Alpine JRE `21` épinglé par digest, `apk upgrade --no-cache`, `appuser` (`10001:10001`), JAR en lecture seule (`0440`), `JAVA_TOOL_OPTIONS`, `HEALTHCHECK`, `.dockerignore`.
7. **Résultat du nouveau test :** `tasks-api:hardened` → **`0` CVE**, **`0` misconfiguration (`27/27`)**, **`416 MB`** (`-49.8%`), contexte `26.42 kB` (`-99.95%`), `uid=10001(appuser)`, CRUD `201/200/200/204` OK, SBOM image `1 369` composants (`0` CVE) — cf. [`reports/after/trivy-image-hardened.txt`](../reports/after/trivy-image-hardened.txt) et Figure 7.

### Scénario 5 — Security Gate bloquant en Pull Request (`PR #17`)

1. **Description du risque :** sans gates bloquants liés à la protection de branche, des vulnérabilités ou mauvaises configurations critiques peuvent être fusionnées sur `main` et attestées.
2. **Outil et configuration utilisés :** gates dans [`.github/workflows/ci-security.yml`](../.github/workflows/ci-security.yml) (`--error`, `--exit-code 1`), job de synthèse `security-gate` (`if: always()`, `permissions: {}`), dépendance `attest-artifact` → `security-gate`, checks requis sur `main`.
3. **Procédure expérimentale :** branche `lab/gate-block-test` ouverte via [PR `#17`](https://github.com/ouahabiissam/devsecops-tasks-api/pull/17) (`CLOSED`), changement temporaire de `USER 10001:10001` en `USER root` ligne `35` de `Dockerfile` (`1bd074d7`), observation du blocage, puis restauration de `USER 10001:10001` (`2dfe1af7`).
4. **Résultat observé :** run [`52610866253`](https://github.com/ouahabiissam/devsecops-tasks-api/actions/runs/52610866253) en **`failure`** : `Container Security (Trivy & Syft)` → `failure` (`DS-0002 (HIGH): Last USER command in Dockerfile should not be 'root'`, `Dockerfile:35`, `19/20` tests passés), `Security Gate (Policy Enforcement)` → **`failure`**, `Attest Build Provenance (SLSA)` → `skipped`, bouton de fusion bloqué.
5. **Analyse de l'impact :** empêche effectivement l'intégration d'une configuration conteneur dangereuse et la signature d'un artefact non conforme, tout en conservant les artefacts (`if: always()`).
6. **Correction ou mesure préventive :** restauration de `USER 10001:10001` ; maintien des status checks requis et du processus d'exception borné dans le temps.
7. **Résultat du nouveau test :** run [`52612405485`](https://github.com/ouahabiissam/devsecops-tasks-api/actions/runs/52612405485) en **`success`** : les `6` jobs de build/scan et `Security Gate (Policy Enforcement)` sont au vert (`Attest Build Provenance` `skipped` comme attendu sur PR). PR `#17` fermée sans fusion.

![Pull Request bloquée par Security Gate](evidence/12-gate-blocked-pr.png)
*Figure 12 — PR `#17` bloquée par `Container Security` et `Security Gate (Policy Enforcement)` (`docs/evidence/12-gate-blocked-pr.png`).*

![Pull Request validée après correction du Dockerfile](evidence/13-gate-passed-pr.png)
*Figure 13 — Tous les gates et `Security Gate (Policy Enforcement)` passent au vert après restauration de `USER 10001:10001` (`docs/evidence/13-gate-passed-pr.png`).*

### Scénario 6 — Intégrité et provenance : Rejet d'un artefact modifié

1. **Description du risque :** substitution ou altération malveillante de `tasks-api.jar` entre le build CI et sa consommation en l'absence de contrôle de provenance.
2. **Outil et configuration utilisés :** `actions/attest-build-provenance@4d101475...` (`v4.2.2`, SLSA v1.0, Sigstore Fulcio + Rekor) et `gh attestation verify` via [`scripts/verify-provenance.ps1`](../scripts/verify-provenance.ps1) (`-TestTamper`).
3. **Procédure expérimentale :** téléchargement de `tasks-api.jar` issu du run `main` [`52568760632`](https://github.com/ouahabiissam/devsecops-tasks-api/actions/runs/52568760632), vérification de l'original, création d'une copie temporaire avec ajout de `"TAMPERED_LAB_BYTE"`, re-calcul SHA-256 et nouvelle vérification.
4. **Résultat observé :** original (`5560596D...1923F4`) → **`PASS`** (index Rekor `4631909130`, dépôt/workflow confirmés) ; copie altérée (`A9EFD213...FE6D232`) → **`exit code 1`** (`HTTP 404: Not Found`) — cf. Figures 9 et 10.
5. **Analyse de l'impact :** la moindre altération modifie le condensat SHA-256 et rend impossible la correspondance avec le certificat Sigstore et l'entrée Rekor émis par le workflow officiel.
6. **Correction ou mesure préventive :** vérification systématique avant déploiement via `scripts/verify-provenance.{ps1,sh}`, isolation de `id-token: write` / `attestations: write` au seul job `attest-artifact` sur `main` après `security-gate`. *(Correction apportée aussi à `verify-provenance.ps1` pour gérer `stderr` sous PowerShell 5.1.)*
7. **Résultat du nouveau test :** exécution complète de `verify-provenance.ps1 -TestTamper` réussie (`exit 0`) confirmant à la fois le `PASS` sur l'original et le rejet attendu (`exit 1`) sur la copie modifiée.

---

## 14. Corrections appliquées

| Domaine | Correction concrète | Fichiers modifiés / créés |
|---|---|---|
| **CI/CD Hardening** | `permissions: {}`, `contents: read`, `persist-credentials: false`, `concurrency`, `timeout-minutes`, SHA-pinning 40 caractères (`19/19`), vérification SHA-256 des CLIs | `.github/workflows/ci-security.yml` |
| **Gouvernance Git** | Protection de branche `main` (PR requise, status checks obligatoires) | Paramètres GitHub (`02`, `11`) |
| **SAST** | Correction `Statement` → `PreparedStatement` en labo ; gate `--error` en CI | `lab/sast-test`, `ci-security.yml`, `scripts/run-sast.*` |
| **Secrets** | Remplacement clé fictive → `${APP_API_KEY:}`, `.env.example`, `.gitignore`, Gitleaks `--redact=100` `fetch-depth: 0` | `.gitleaks.toml`, `.env.example`, `.gitignore`, `scripts/run-secrets-scan.*` |
| **SCA** | Migration `spring-boot-starter-parent` `3.4.5` → `3.5.16` (+ overrides) → **`4.2.1`** + `spring-boot-starter-webmvc-test` | `pom.xml`, `TaskControllerIntegrationTest.java` |
| **Conteneurs** | Multi-étapes Alpine JRE `21` épinglé par digest, `apk upgrade`, `USER 10001:10001`, `--chmod=0440`, `JAVA_TOOL_OPTIONS`, `HEALTHCHECK`, `.dockerignore` | `Dockerfile`, `.dockerignore`, `scripts/run-container-scan.*` |
| **SBOM** | Génération CycloneDX `1.7` applicatif et image + scan `trivy sbom` + rétention `30` jours | `ci-security.yml`, `scripts/run-sbom.*` |
| **Provenance** | Job `attest-artifact` isolé sur `push` `main` (SLSA v1.0 / Sigstore) + scripts de vérification & test négatif | `ci-security.yml`, `scripts/verify-provenance.*` |
| **Security Gates** | Gates bloquants (`--error`, `--exit-code 1`) + `security-gate` bloquant PR et attestation + politique d'exceptions | `ci-security.yml`, `docs/security-policy.md` |

---

## 15. Résultats avant et après

| Domaine / Indicateur | Avant (Baseline) | Après (Durci) | Évolution |
|---|---|---|---|
| **SAST — Semgrep** *(scénario lab)* | `1` alerte `ERROR` (`CWE-89`) | **`0` alerte** | **-100%** |
| **Secrets — Gitleaks** *(scénario lab, rédigé)* | `1` fuite (`generic-api-key`, `REDACTED`) | **`0` fuite** (branche propre) | **-100%** |
| **SCA — Trivy (`pom.xml`)** | **`86` CVE** (`12` C / `30` H / `32` M / `12` L) | **`0` CVE** (Boot `4.2.1`) | **-100%** |
| **SBOM — Applicatif (`sbom-app.cdx.json`)** | Absent | `84` composants (**`0` CVE**) | Inventaire complet |
| **SBOM — Image (`sbom-image.cdx.json`)** | Absent | `1 369` composants (**`0` CVE**) | Inventaire complet |
| **Docker — Vulnérabilités image** | **`328` CVE** (`321` OS + `7` `pebble`, `11` H) | **`0` CVE** (Alpine `3.24.4`) | **-100%** |
| **Docker — Misconfigurations (`trivy config`)** | `2` (`DS-0002 H`, `DS-0026 L` — `25/27`) | **`0`** (`27/27` réussis) | **-100%** |
| **Docker — Taille disque / contenu** | `828 MB` / `274 MB` | **`416 MB`** / **`131 MB`** | **-49.8% / -52.2%** |
| **Docker — Contexte de build** | `54.74 MB` | **`26.42 kB`** | **-99.95%** |
| **Docker — Utilisateur runtime** | `uid=0(root)` | **`uid=10001(appuser)`** (`0440` JAR) | Non-root |
| **Provenance — `tasks-api.jar`** | Aucune vérification | **SLSA v1.0 vérifié** ; altéré rejeté (`exit 1`) | Intégrité prouvée |
| **Security Gates CI/CD** | Absents / informatifs | **Bloquants + `security-gate` requis** (prouvé PR `#17`) | Enforcement actif |
| **Tests fonctionnels (JUnit)** | `9 / 9` réussis (`Boot 3.4.5`) | **`9 / 9` réussis (`Boot 4.2.1`)** | `0` régression |

---

## 16. Limites et risques résiduels

1. **Absence d'authentification / autorisation sur l'API :** `tasks-api` est une application support volontairement minimale (pas de Spring Security ni de RBAC), inadaptée telle quelle à une exposition Internet.
2. **Dépôt public et visibilité :** les GitHub Artifact Attestations et la protection de branche complète sur GitHub Free nécessitent un dépôt **public** (ou un plan Team/Enterprise en privé). Aucun secret réel ni image vulnérable n'est publié.
3. **Limites inhérentes aux scans statiques :**
   - `trivy fs` / `trivy image` / `trivy sbom` dépendent des bases de CVE **à la date du scan** (`0` CVE aujourd'hui ne garantit pas `0` CVE demain).
   - Semgrep OSS n'effectue pas une analyse inter-fichiers avancée équivalente aux moteurs commerciaux et `p/spring` était indisponible (`HTTP 404`) lors de nos essais.
   - `syft .` signale quelques dépendances gérées par BOM avec `version: UNKNOWN` à côté des versions exactes résolues dans le JAR, et `trivy sbom` émet un avertissement standard sur les SBOM tiers.
4. **Absence de signature de l'image Docker dans un registre :** l'attestation SLSA couvre `tasks-api.jar` ; l'image Docker n'est pas poussée ni signée par **Cosign** dans un registre distant (hors périmètre du projet).
5. **Tests dynamiques non couverts :** pas de **DAST** (ex. OWASP ZAP), pas de monitoring runtime (ex. Falco) ni de scan de licences bloquant.
6. **Choix Alpine vs. Distroless :** Alpine JRE `21` conserve un shell `/bin/sh` et `wget` (nécessaires au `HEALTHCHECK` `DS-0026` et à la démonstration `id`). En production stricte, une image Distroless sans shell complétée par des sondes orchestrateur réduit encore la surface post-exploitation.
7. **Couverture des commits locaux :** l'email d'auteur Git apparaît historiquement dans `gitleaks-lab-detected.json` (PII non secrète) ; l'usage d'une adresse `users.noreply.github.com` est recommandé pour les prochains dépôts.
8. **Outil `pre-commit` optionnel :** recommandé pour bloquer les secrets avant même le commit local, mais non forcé côté poste développeur (la barrière bloquante est assurée en CI par Gitleaks).

---

## 17. Conclusion

Ce projet a permis de transformer une API REST Spring Boot simple en une **chaîne de livraison logicielle durcie, vérifiable et reproductible**, couvrant l'ensemble des menaces majeures de la catégorie **OWASP A03:2025**.

Les gains mesurés démontrent concrètement la valeur de l'approche DevSecOps :

- **Code & Secrets :** détection prouvée d'une injection SQL (`CWE-89`) et d'une clé fictive masquée (`REDACTED`), avec démonstration de la persistance dans l'historique Git.
- **Dépendances & Conteneurs :** élimination complète des **`86` CVE Maven** (migration Spring Boot `4.2.1`) et des **`328` CVE / `2` misconfigurations Docker** (image Alpine JRE `21` non-root divisée par deux : `828 MB → 416 MB`).
- **Traçabilité & Intégrité :** inventaires **CycloneDX** (`84` composants applicatifs, `1 369` composants image) conservés `30` jours, attestation **SLSA v1.0 / Sigstore** vérifiée avec rejet d'une copie modifiée (`exit 1`), et **Security Gates** bloquants validés en conditions réelles sur la Pull Request `#17`.

Au-delà de l'outillage, la valeur essentielle du projet réside dans la compréhension des mécanismes, l'interprétation critique des résultats (faux positifs, atteignabilité, EPSS/KEV) et la gouvernance d'exceptions bornées dans le temps.
