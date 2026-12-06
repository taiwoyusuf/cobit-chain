# Security Hardening Status — 2026-12-06

**Scope:** Platform B / Assurance Engineering, VSA implementation estate, Azure application boundary, Azure MCP gateway, CI/CD, and RAMAT Vision security controls.

**Evidence rule:** configured controls are not described as effective beyond the tests actually executed.

## 1. Platform repository controls

Current enforced checks on the main branch workflow:

- root Python dependency audit: PASS
- Azure MCP gateway dependency audit: PASS
- Azure Functions dependency audit: PASS
- high-severity Bandit analysis: PASS
- current-tree high-signal secret detection: PASS
- CodeQL analysis workflow execution: PASS

GitHub Actions used by the reviewed workflow set are pinned to immutable commit SHAs.

Production App Service deployment is manual/governed rather than automatic on every push to main.

### Repository-admin boundary

Repository ruleset / branch protection is not established by the connected automation identity.

Required GitHub-admin target state:

- require pull request before merge;
- require Platform Security Gate and applicable assurance checks;
- block force pushes and branch deletion;
- require conversation resolution;
- restrict direct writes to main.

Do not mark this boundary as established until GitHub settings evidence confirms it.

## 2. Secret scanning

### Current tree

Two expired Azure Blob SAS URLs were discovered in current source and removed from the main branch. The affected scripts now require a runtime evidence URL and use request timeout/status checking.

The exposed SAS validity windows ended on 2026-03-28. Removal from the current branch does not remove historical Git objects.

### History

- RAMAT Vision bounded full-history scan: PASS / 0 findings across 2,277 reachable objects and 1,151 scanned blobs.
- Platform B fast differential history audit: PASS as an audit execution / 20 historical-only pattern hits / 0 current-tree hits.
- Platform B exhaustive blob history audit: PENDING at this status-record cutoff.

Platform B fast-audit finding interpretation:

- Azure SAS-signature hits: historical copies of the already identified signed Blob URLs; their validity windows ended on 2026-03-28 and they are absent from HEAD.
- AWS/OpenAI-like token-pattern hits: old vendored Python environment/library files, not established active credentials.
- private-key-header hits: old vendored `cryptography` / `msal` library source containing key-format signatures, not established private-key material.

No destructive history rewrite is authorized solely because an expired historical token or library-signature false positive exists. Any rewrite decision requires the completed exhaustive inventory and assessment of whether active/reusable credentials are present.

## 3. RAMAT Vision

Current RAMAT Vision security gate:

- test suite: 56 PASS
- Python compilation: PASS
- high-severity Bandit: PASS
- declared runtime dependency audit: PASS / no runtime dependencies declared
- current-tree secret detection: PASS
- bounded full-history high-signal scan: 0 findings across 2,277 reachable objects / 1,151 scanned blobs

The CI exercise also corrected two portability defects:

- test package import behavior;
- Windows/Linux firmware path casing.

## 4. Azure App Service — applied Phase 1

Observed/applied:

- HTTPS only: TRUE
- minimum TLS: 1.2
- FTPS: DISABLED
- remote debugging: FALSE
- system-assigned managed identity: ENABLED
- repository deployment identity uses GitHub OIDC

Held/not yet established:

- App Service Authentication / Microsoft Entra Easy Auth: NOT ESTABLISHED
- private/restricted public network boundary: NOT ESTABLISHED
- secure runtime wrapper live deployment: NOT ESTABLISHED
- one-way site-password hash migration: NOT ESTABLISHED
- Storage managed-identity authorization: NOT ESTABLISHED

The secure runtime deployment was intentionally held because the current shared site password did not meet the Phase 1 migration rule. The system was not allowed to silently deploy a new access boundary that could lock out the owner.

## 5. Current Azure secret custody

Active application settings still include secret-bearing configuration for:

- Microsoft Graph client credential;
- ServiceNow credential;
- Azure Storage connection string;
- transitional site password.

The Graph and ServiceNow credentials are actively referenced by application code and must not be deleted blindly.

A governed Azure Key Vault migration workflow is installed with:

- Standard Key Vault target;
- purge protection;
- App Service managed-identity read boundary;
- masked secret handling;
- Key Vault reference-resolution verification;
- application health verification;
- rollback to prior settings on failed verification.

The secret-migration workflow was executed. Its current result is:

`PHASE2_STATUS = HELD_INSUFFICIENT_AZURE_PERMISSION`

The GitHub OIDC deployment identity can authenticate to Azure but is not authorized to perform `Microsoft.KeyVault/vaults/write` in `Cobitchain-RG`. The workflow therefore stopped before Key Vault creation or secret migration.

At this cutoff:

- no Key Vault was created by the workflow;
- no Graph, ServiceNow, Storage, or site-password secret was moved;
- no application secret setting was altered by Phase 2;
- no Azure credit was consumed for Key Vault by this workflow.

This is a fail-closed permission boundary, not a successful migration.

## 6. Azure MCP gateway

Observed:

- external ingress: enabled
- managed identity: not established
- one replica minimum / maximum in observed posture
- image registry boundary requires further hardening

Target state:

- managed identity;
- private Azure Container Registry image custody;
- least-privilege registry pull;
- narrower ingress according to intended consumers;
- image vulnerability scanning before promotion.

## 7. Paid Azure controls

No paid Defender/Sentinel service has been enabled merely because Azure credit is available.

Candidate spend must follow demonstrated need:

1. Azure Key Vault secret operations / custody;
2. Azure Container Registry for private gateway image custody;
3. Defender for Storage if untrusted external evidence uploads are accepted;
4. Defender for App Service if the internet-facing App Service remains a material attack surface;
5. Sentinel only after telemetry volume and incident-response needs justify ingestion cost.

## 8. Current security standing

### Established

- current-tree automated dependency/security/secret checks;
- pinned CI action dependencies;
- OIDC Azure CI identity;
- HTTPS/TLS baseline;
- FTPS disabled;
- App Service system-assigned managed identity;
- RAMAT current-tree and bounded-history high-signal scans;
- Platform B fast differential Git-history scan with zero current-tree findings;
- manual production deployment boundary;
- threat model and Azure security target state.

### Not established

- Entra human authentication;
- strong individual user authentication replacing shared password;
- Storage RBAC / managed-identity data access;
- Key Vault migration completion (current state: HELD_INSUFFICIENT_AZURE_PERMISSION);
- private gateway/container image custody;
- reduced public ingress;
- GitHub branch ruleset enforcement;
- independently executed penetration/adversarial security review;
- production security validation.

## 9. Governing principle

**Security configuration does not manufacture security standing.**

Use:

`DESIGNED -> CONFIGURED -> TESTED -> ADVERSARIALLY_TESTED -> INDEPENDENTLY_REVIEWED -> OPERATIONALLY_MONITORED`

and preserve evidence for every transition.
