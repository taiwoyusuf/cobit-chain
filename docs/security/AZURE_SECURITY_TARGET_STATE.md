# Azure Security Target State

**Baseline date:** 2026-12-06

This is the desired Azure configuration for Platform B. The read-only posture audit determines which controls are already present.

## App Service

- HTTPS only: enabled
- minimum TLS: 1.2 or later
- FTPS: disabled
- remote debugging: disabled
- production startup: `gunicorn ... app_secure:app`
- Microsoft Entra / App Service Authentication: enabled
- unauthenticated access: blocked for private application surfaces
- system-assigned managed identity: enabled
- deployment: manual/governed, not every push to main
- app settings: no known default secrets
- diagnostic/application logs: enabled with retention appropriate to the project
- alerts: repeated 5xx, authentication anomalies, deployment failure, resource-health events

## Storage

- HTTPS only
- TLS 1.2 or later
- blob public access disabled
- public network access minimized
- shared-key access disabled after managed-identity migration
- application uses Storage Blob Data Contributor/Reader only as required
- versioning/soft delete where evidence-recovery requirements justify them
- Defender for Storage considered when untrusted uploads are accepted
- malware scanning cap set if enabled to control cost

## Key Vault

If used:

- RBAC authorization preferred
- soft delete enabled
- purge protection enabled
- public access minimized
- application accesses via managed identity
- no secrets copied into source code or workflow output

## CI/CD

- GitHub OIDC
- no long-lived Azure service-principal client secret
- actions pinned by SHA
- least-privilege GitHub permissions
- security gate before manual deployment
- production settings checked by name without printing values
- deployment evidence retained

## Azure MCP Gateway / Container Apps

- immutable image reference per commit
- target state: private registry or ACR with managed-identity pull
- no registry password
- narrow ingress exposure
- OAuth/PKCE state preserved
- gateway tool allow-list remains frozen/read-only unless separately governed
- runtime logs enabled
- container image scanned before deployment

## Defender / paid controls

Do not enable paid plans merely because credit exists.

Enable only where the posture audit shows a material risk reduction, with first preference for:

1. Defender for Storage if the evidence container receives untrusted external files;
2. Defender for App Service if the live App Service remains internet-facing and the plan/cost is justified;
3. Defender CSPM only if resource count and posture needs justify ongoing cost;
4. Microsoft Sentinel only after there is enough telemetry to make SIEM ingestion useful.

All paid controls require a cost cap/budget alert where the service supports one.
