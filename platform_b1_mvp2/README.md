# Platform B1 — Advanced Assurance Preview MVP

Status: STRUCTURE CREATED  
Mode: Mock-data-first / simulator-first  
Boundary: Platform B v1 frozen baseline remains unchanged.

## Purpose

Platform B1 / MVP2 is a separate advanced-assurance preview layer.

It evaluates represented assurance states for:

- evidence integrity
- AI-GMP content review
- human oversight
- Living SOP assurance
- action-to-SOP admissibility
- workflow dependency assurance
- regulatory inspection readiness
- claim-to-proof logic
- source-of-truth control
- enterprise Azure assurance signals

## Core doctrine

Platform B1 evaluates.

Thread D2 displays.

Platform B v1 frozen baseline remains unchanged.

Thread D v1 frozen baseline remains unchanged.

MVP3 features remain parked until explicitly opened.

No statement in this document establishes independent external validation, production validation, regulatory acceptance, or generalized effectiveness.

## Build boundary

Do not modify Platform B v1.

Do not modify Thread D v1.

Do not deploy Azure resources in this step.

Do not commit secrets.

Do not use real PHI, real GMP production data, real company production records, real ServiceNow, real LIS, real middleware, or real eQMS data.

Use mock records first.

## Maturity language

Use:

- `IMPLEMENTED`
- `LOCALLY_TESTED`
- `INTERNAL_CONTROL_REVIEWED`
- `REPRODUCIBLE_PACKAGE_FROZEN`

only when supporting artifacts exist.

Do not use bare `VALIDATED`.

Controlling policy: `../docs/governance/CLAIM_AND_REPRODUCTION_BOUNDARY.md`

## Main planning files

- `AZURE_ENTERPRISE_CAPABILITY_REGISTRY.md`
- `MVP2_FEATURE_REGISTRY.md`
- `MVP2_BUILD_BOUNDARY.md`
- `MVP2_MOCK_DATA_STRATEGY.md`
- `THREAD_D2_DISPLAY_CONTRACT.md`

## Folder purpose

| Folder | Purpose |
|---|---|
| `api_contracts/` | Local/API contract drafts for MVP2 features. |
| `schemas/` | Mock JSON schemas and evidence object structures. |
| `mock_data/` | Simulated assurance records and sample cases. |
| `evaluators/` | Local evaluator logic for deep MVP2 features. |
| `ui_contracts/` | D2/RAMAT Vision display expectations. |
| `tests/` | Verification, challenge, and smoke-test planning. |
