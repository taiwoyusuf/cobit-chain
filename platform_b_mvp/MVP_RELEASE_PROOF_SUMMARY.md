# Platform B MVP Release Evidence Summary

## Status

`REPRODUCIBLE_PACKAGE_FROZEN / LOCALLY_TESTED`

This document summarizes a bounded Platform B MVP evidence package for funding, PhD positioning, IP provenance, technical review, and future demonstration.

It does not establish independent external reproduction, production validation, regulatory acceptance, or generalized effectiveness.

Platform B v1 architecture remains frozen. This MVP is an implementation layer only.

## Platform B v1 guardrail

Platform B v1 is an assurance-engineering research and implementation platform for AI-enabled regulated, cyber-physical, agentic, evidence-sensitive, and human-critical environments.

It does not replace governance, compliance, quality systems, cybersecurity platforms, authoritative source systems, accountable human decision-makers, or enterprise workflow systems.

The MVP evaluates and preserves bounded evidence concerning defined assurance conditions. It does not universally establish that a system or action is trustworthy.

## Locked lifecycle

Discovery -> Visibility -> Governance -> Operationalization -> Manufacturing Monitoring -> Evidence -> Continuous Assurance -> Operational Trust

No new lifecycle stages were added.

## MVP scope

The MVP is limited to six capabilities:

1. AI Use Case Registry
2. Assurance Check API
3. Evidence Upload
4. Operational Trust Score
5. Action Admissibility Record
6. Wearable Endpoint Simulator

## Azure deployment evidence

The MVP was deployed to Azure Functions.

### Azure resources

Resource Group: rg-cobitchain-platformb-mvp-dev
Function App: func-cobitchain-pbmvp-61806
Storage Account: stpbmvp61806
Blob Container: evidence-files
Key Vault: kv-pbmvp-61806
Application Insights: appi-cobitchain-pbmvp-61806
Log Analytics Workspace: law-cobitchain-pbmvp-61806

These resource names are historical technical identifiers and do not constitute current product branding or external authority.

## Evidence point 1: Azure Functions scaffold

Commit:

8ee16d1 Add Platform B MVP Azure Functions scaffold

This commit added the Azure Functions MVP implementation scaffold, including:

- platform_b_mvp folder
- API contract
- storage model
- deployment plan
- function_app.py
- host.json
- requirements.txt
- local.settings.example.json

## Evidence point 2: Azure endpoint local/deployment test pass

Commit:

d519d76 Add Platform B MVP Azure endpoint test pass

The deployed MVP endpoints returned the expected bounded test results.

### Tested endpoints

- GET /api/health
- POST /api/usecases
- POST /api/action-admissibility
- POST /api/evidence/upload
- POST /api/assurance/check
- POST /api/wearable/simulate
- GET /api/trust-score/{use_case_id}

### Endpoint test evidence

Use Case ID: UC-ded9c5f62207
Evidence ID: EV-632cc1636544
Action Record ID: AAR-7402be32027e
Assurance Check ID: CHK-77008bfd6bac
Wearable Signal ID: WRS-9705ef980361
Trust Score ID: TS-7c17bf0709ee

### Observed test result

- Health endpoint returned status ok
- AI use case was registered
- Action-admissibility record was created before the represented execution step
- Evidence was uploaded
- Assurance check returned readiness_points 100 for the supplied test input
- Wearable simulator returned context_assured true for the supplied fixture
- Operational trust score returned 60
- Trust state returned partial_trust_evidence

These outputs are test-fixture results, not production or regulatory determinations.

## Evidence point 3: Direct Azure Storage verification

Commit:

37e1c67 Add Platform B MVP direct storage verification

Azure Storage was inspected directly using Azure CLI.

The storage key was retrieved for verification but was not printed.

### Observed Table Storage records

UseCaseRegistry:

- PartitionKey: USECASE
- RowKey: UC-ded9c5f62207

ActionAdmissibilityRecords:

- PartitionKey: UC-ded9c5f62207
- RowKey: AAR-7402be32027e

EvidenceMetadata:

- PartitionKey: UC-ded9c5f62207
- RowKey: EV-632cc1636544

AssuranceChecks:

- PartitionKey: UC-ded9c5f62207
- RowKey: CHK-77008bfd6bac

WearableSignals:

- PartitionKey: UC-ded9c5f62207
- RowKey: WRS-9705ef980361

TrustScores:

- PartitionKey: UC-ded9c5f62207
- RowKey: TS-7c17bf0709ee

### Observed Blob Storage evidence

Container: evidence-files
Blob: UC-ded9c5f62207/EV-632cc1636544/qa_review_note.txt

Observed blob properties:

- contentType: text/plain
- size: 96
- lastModified: 2026-07-04T01:34:20+00:00

## Bounded assurance interpretation

The MVP evidence establishes only that the tested implementation can:

1. Register an AI use case with supplied context of use and lifecycle state.
2. Create a pre-execution action-admissibility record.
3. Upload evidence to Blob Storage.
4. Store evidence metadata in Table Storage.
5. Record assurance-check results.
6. Simulate context-assurance wearable signals.
7. Calculate the implemented operational-trust score.
8. Preserve a test evidence trail across API output and direct storage inspection.

## Research value

This MVP provides implementation evidence relevant to the Assurance Engineering research proposition that operational reliance should be supported by current, reconstructable evidence rather than policy statements or retrospective logs alone.

The MVP does not, by itself, establish the general correctness of that proposition.

## Current maturity

- `IMPLEMENTED`
- `LOCALLY_TESTED`
- `REPRODUCIBLE_PACKAGE_FROZEN`

Unless separately documented:

- `EXTERNALLY_REPRODUCED = NOT_ESTABLISHED`
- `INDEPENDENT_DOMAIN_REVIEWED = NOT_ESTABLISHED`
- `PILOT_EVALUATED = NOT_ESTABLISHED`
- `PRODUCTION_VALIDATED = NOT_ESTABLISHED`
- `REGULATORY_ACCEPTANCE = NOT_ESTABLISHED`

## Current evidence-point commits

8ee16d1 Add Platform B MVP Azure Functions scaffold
d519d76 Add Platform B MVP Azure endpoint test pass
37e1c67 Add Platform B MVP direct storage verification

## Guardrail

This evidence summary does not add lifecycle stages, modules, pillars, dashboards, or new foundational architecture.

Controlling claim policy: `docs/governance/CLAIM_AND_REPRODUCTION_BOUNDARY.md`
