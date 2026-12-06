# Platform B / RAMAT Vision Security Threat Model

**Baseline date:** 2026-12-06  
**Scope:** Platform B web application, Assurance OS services, Azure MCP gateway, Azure storage/evidence paths, CI/CD, RAMAT Vision edge interfaces, and recovery evidence.

## 1. Protected assets

- assurance evidence and manifests;
- source code and release provenance;
- authority and No-Bind decisions;
- identity/delegation records;
- Azure resources and deployment identity;
- storage content and metadata;
- audit/replay evidence;
- device/edge observations;
- credentials, tokens, keys, and signing material.

## 2. Primary trust boundaries

1. Human -> web application
2. GitHub -> Azure deployment
3. Application -> Azure Storage / Key Vault / other services
4. Assurance evaluator -> execution/binding layer
5. RAMAT Vision / edge witness -> assurance evaluator
6. External source -> evidence ingestion
7. Backup source -> recovery target
8. Internal review -> independent external reproduction

## 3. Threat classes and required controls

### T1 — Credential fallback or secret exposure

Threat:
A missing configuration silently activates a known/default credential, or a credential is committed/logged.

Controls:
- no hard-coded production fallback secrets;
- fail closed when required secret material is absent;
- GitHub OIDC for Azure CI/CD;
- managed identity for Azure service access;
- secret scanning and dependency/security gates;
- rotate before cleanup when exposure is suspected.

### T2 — Unauthorized human access

Threat:
A shared password is guessed, reused, leaked, or cannot provide individual accountability.

Controls:
- transitional password gate must use strong external secret/hash;
- secure cookies, CSRF protection, HTTPS, HSTS;
- target state is Microsoft Entra/App Service Authentication;
- authenticated user identity should be available for audit records.

### T3 — CI/CD supply-chain compromise

Threat:
A moving GitHub Action tag or compromised dependency changes what executes in CI/CD.

Controls:
- pin GitHub Actions to immutable commit SHAs;
- Dependabot review for action/dependency updates;
- least-privilege workflow permissions;
- manual production deployment;
- security checks before release;
- immutable artifact/version references where practical.

### T4 — Excessive Azure privilege

Threat:
Deployment identity can mutate RBAC, identities, providers, or unrelated resources.

Controls:
- OIDC identity;
- least-privilege Azure RBAC;
- separate deployment and bootstrap privileges;
- workflows must not create role assignments unless explicitly governed;
- inventory privileged operations and periodically review them.

### T5 — Storage compromise

Threat:
Public blob access, shared keys, leaked connection strings, path traversal, or untrusted uploads compromise evidence.

Controls:
- public blob access disabled;
- managed identity preferred;
- disable shared-key access after migration;
- bounded containers and object names;
- malware scanning when storage accepts untrusted external files;
- Defender for Storage considered based on actual ingestion risk;
- immutable/versioned evidence where required by the use case.

### T6 — Evidence tampering / provenance loss

Threat:
Evidence, manifests, or review records are modified without detection.

Controls:
- cryptographic hashing/manifests;
- versioned/frozen proof packages;
- append-only or immutability controls where warranted;
- separate source and derived evidence;
- preserve failed/not-established runs;
- restore/replay verification.

### T7 — Authentication bypass by direct origin access

Threat:
A reverse proxy, Easy Auth, or WAF is configured but attackers can reach the origin directly.

Controls:
- require App Service Authentication at the platform boundary;
- verify unauthenticated origin behavior;
- access restrictions/private endpoints where architecture permits;
- do not trust identity headers unless platform authentication is enforced.

### T8 — Stale authority / delegated authority escape

Threat:
A previously valid permission survives revocation, context change, new route, new tool, or delegation.

Controls:
- current authority evaluation;
- execution-time revalidation;
- delegation scope cannot expand;
- No-Bind on missing/expired/out-of-scope authority;
- preserve authority provenance across handoffs.

### T9 — Execution-path mutation

Threat:
An agent establishes a new route/tool/environment and inherits authority from the old route.

Controls:
- bind authority to actor + purpose + target + route + tool + environment + consequence;
- fresh evaluation for materially new execution paths;
- deny silent authority migration.

### T10 — Witness spoofing / false independence

Threat:
Multiple observations appear independent but share the same dependency or source.

Controls:
- observer/dependency lineage;
- device/source identity;
- source diversity checks;
- do not infer independent corroboration from observer count alone.

### T11 — Denial, overload, or control exhaustion

Threat:
Security/assurance controls exist but become unavailable under load or attack.

Controls:
- rate limiting/edge protection where needed;
- health monitoring and alerts;
- bounded retries/timeouts;
- fail closed for required evidence/authority;
- control-capacity monitoring for consequential paths.

### T12 — Backup without recoverability

Threat:
Backups exist but cannot be restored or do not preserve required history.

Controls:
- periodic restore drills;
- checksum verification;
- recovery time/recovery point evidence;
- separate backup permissions;
- preserve Git history and evidence manifests;
- record restore status as NOT_ESTABLISHED until tested.

## 4. Security maturity

A control may be described only at the strongest supported state:

`DESIGNED -> CONFIGURED -> TESTED -> ADVERSARIALLY_TESTED -> INDEPENDENTLY_REVIEWED -> OPERATIONALLY_MONITORED`

Configuration alone is not proof of effectiveness.

## 5. Highest-priority target state

1. Remove automatic production deployment.
2. Remove production fallback credentials.
3. Enforce Entra authentication for human access.
4. Enable managed identity for application-to-Azure access.
5. Eliminate storage shared-key dependency.
6. Enable continuous code/dependency/secret scanning.
7. Apply branch/ruleset protections to main.
8. Verify Azure logging/alerting.
9. Perform backup restore drills.
10. Produce an external security reproduction/challenge package.
