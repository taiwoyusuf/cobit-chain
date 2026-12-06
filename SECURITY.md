# Security Policy

Platform B / Assurance Engineering is a research and engineering platform. Security controls must preserve the same evidence-boundary discipline used by the assurance architecture.

## Current deployment boundary

The public repository is not a production-data repository.

Do not commit or upload:

- passwords, API keys, connection strings, SAS tokens, private keys, certificates, or bearer tokens;
- employer or company-confidential information;
- production system exports;
- PHI, patient data, client data, regulated records, or real GMP batch data;
- live device credentials or production endpoints.

## Production authentication

The current shared-password gate is transitional only.

Target state:

1. Microsoft Entra / App Service Authentication for human access.
2. Managed identity for Azure service-to-service access.
3. No hard-coded or fallback credentials.
4. No anonymous production administrative surface.

Production startup must use `app_secure:app`.

The secure wrapper fails closed if required secrets or Azure storage authentication are absent.

## Secret management

Preferred order:

1. managed identity;
2. Azure Key Vault references / Entra-authenticated service access;
3. repository OIDC for CI/CD;
4. temporary application secrets only where no identity-based option exists.

Never add a new long-lived client secret when OIDC or managed identity can be used.

## CI/CD

Security-sensitive workflows must:

- use least-privilege GitHub token permissions;
- pin external GitHub Actions to immutable commit SHAs;
- use OIDC rather than Azure client secrets;
- avoid printing app-setting values or secret material;
- separate build/test from deployment;
- require manual production deployment;
- fail before deployment when required security settings are absent.

## Required automated checks

The security gate includes:

- Python dependency vulnerability audit;
- high-severity Bandit analysis;
- CodeQL;
- high-signal committed-secret detection;
- Python compilation of security-critical runtime surfaces.

## Azure target state

- HTTPS only.
- Minimum supported TLS >= 1.2.
- FTPS disabled.
- Remote debugging disabled.
- App Service Authentication enabled for human users.
- Managed identity enabled.
- Blob/Storage public access disabled.
- Shared-key access disabled after managed-identity migration.
- Key Vault soft delete + purge protection enabled where Key Vault is used.
- Central logging and alerting enabled.
- Backups have restore tests, not only upload tests.
- Network exposure is minimized according to the intended access model.

## Security incident handling

If a secret may have been exposed:

1. revoke/rotate the credential first;
2. identify the affected service and privilege scope;
3. preserve evidence;
4. review repository history and workflow logs;
5. invalidate cached/delegated credentials where applicable;
6. re-establish the trust boundary;
7. document the incident and corrective actions.

Deleting a secret from the current branch is not sufficient if it existed in Git history.

## Vulnerability reporting

Report suspected vulnerabilities privately to the repository owner. Do not include credentials, live exploit tokens, regulated data, or confidential system information in public GitHub issues.

## Claim boundary

A security control being configured does not prove that it is effective under all threat conditions.

Use:

`CONTROL_CONFIGURED -> TESTED -> ADVERSARIALLY_TESTED -> INDEPENDENTLY_REVIEWED -> OPERATIONALLY_MONITORED`

and preserve the exact evidence supporting each transition.
