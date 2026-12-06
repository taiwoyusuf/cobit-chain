# Platform B1 MVP2 Priority Scope Lock

Status: LOCKED MVP2 PRIORITY DIRECTION

This document prevents MVP2 scope creep by locking the first-tier commercialization tracks, core foundation, build boundaries, and future-extension handling.

## First-tier tracks

Platform B1 / MVP2 first-tier tracks are:

1. Compound Pharmacy
2. IRLT / Radiopharma Operations
3. DSCSA Evidence Integrity & Exception Assurance

These are priority demonstration and future-commercialization tracks. They are not production-validated offerings and must not be represented as such.

## Track 1 — Compound Pharmacy

Compound Pharmacy is an early target domain for bounded demonstration and future commercialization.

The compounding-pharmacy module is implemented as a research/demonstration capability and should be packaged, positioned, and connected to Platform B's evidence-integrity foundation without implying production suitability.

Primary assurance focus:

- formula and preparation evidence
- material and lot traceability
- operator accountability
- beyond-use-date evidence
- quality review
- audit readiness
- AI-generated content governance
- hashing and rehashing of evidence

## Track 2 — IRLT / Radiopharma Operations

IRLT / radiopharma operations is a first-tier demonstration and future-commercialization track.

Primary assurance focus:

- radiopharma manufacturing readiness
- equipment and CI readiness
- controlled operational handoffs
- quality and release dependency checks
- ServiceNow operational assurance
- RAMAT Vision display
- AI governance around operational recommendations
- hashing and rehashing of evidence

## Track 3 — DSCSA Evidence Integrity & Exception Assurance

DSCSA Evidence Integrity & Exception Assurance is a priority supply-chain and evidence-integrity research extension.

Primary assurance focus:

- serialized product identity
- EPCIS evidence integrity
- VRS response assurance
- authorized trading partner trust
- exception classification
- quarantine and release-readiness support
- AI-governed exception triage
- hashing and rehashing of supply-chain evidence

## Platform B foundation

Every MVP2 extension must preserve:

- hashing
- rehashing
- evidence integrity
- chain-of-custody truth
- workflow dependency assurance
- action admissibility
- digital twin state awareness
- governed AI in regulated workflows
- human and Quality Unit accountability
- RAMAT Vision / Thread D2 display

## Current MVP2 chain status

Feature:

Workflow Dependency Assurance Lens

Status:

`LOCALLY_TESTED`

Tested local chain:

`mock data -> schema -> evaluator -> registry -> Thread D2 display fixture -> orchestration smoke runner`

Primary case:

Middleware Verified / LIS Held

Primary output:

WORKFLOW APPEARS COMPLETE BUT BLOCKED

Reason:

LIS HOLD DETECTED

Required action:

SECONDARY REVIEW REQUIRED

Evidence state:

AUDIT EVIDENCE NOT READY

This local test status does not establish independent external reproduction, production validation, regulatory acceptance, or generalized effectiveness.

## Manufacturing and supply-chain extension candidates

The following remain candidates for controlled extension, not immediate uncontrolled build:

- MES Execution Dependency Assurance
- Batch Release Dependency Assurance
- Material Genealogy / ERP / Weigh-and-Dispense Assurance
- Equipment Readiness / Calibration / PM Assurance
- Automation / PLC / SCADA / Historian Truth Assurance
- Cleaning / Line Clearance / Changeover Assurance
- Utilities / Environmental Monitoring Assurance
- Recipe / Master Data / MBR / BOM Assurance
- Tech Transfer / PPQ / Continued Process Verification Assurance
- Packaging / Labeling / Serialization Assurance
- Aseptic / Sterility Assurance
- Manufacturing Deviation Impact Assurance
- CMO / External Manufacturing Assurance

## Build rules

Do not modify Platform B v1.

Do not reopen Thread D v1.

Do not activate MVP3.

Do not build full commercial integrations now.

Use mock-data-first, simulator-first, local-test-first implementation.

Do not use real ServiceNow production data.

Do not use real LIS, MES, ERP, eQMS, VRS, EPCIS, or GMP production data.

Do not use PHI.

Do not use company production data.

Every extension must preserve hashing, rehashing, evidence integrity, chain-of-custody truth, and governed AI boundaries.

## Doctrine

Platform B does not replace source systems.

Platform B does not release product.

Platform B does not approve GMP work.

Platform B does not replace Quality Unit review.

Platform B does not become MES, LIMS, ERP, eQMS, VRS, EPCIS, or ServiceNow.

Platform B evaluates whether defined evidence-chain, workflow-state, identity, authority, AI-output, and dependency conditions remain supportable under the represented current conditions.

Platform B1 evaluates.

Thread D2 displays.

Official records remain in source systems.

Humans remain accountable.

Quality Unit remains authoritative.

## Maturity boundary

Unless a specific evidence package establishes otherwise:

- external independent reproduction: `NOT_ESTABLISHED`
- independent domain review: `NOT_ESTABLISHED`
- controlled pilot evaluation: `NOT_ESTABLISHED`
- production validation: `NOT_ESTABLISHED`
- regulatory acceptance: `NOT_ESTABLISHED`

Controlling claim policy: `../docs/governance/CLAIM_AND_REPRODUCTION_BOUNDARY.md`

## Next order of work

1. Create First-Tier Track Registry.
2. Create Manufacturing and Supply Chain Extension Catalogue.
3. Create DSCSA Evidence Integrity & Exception Assurance addendum.
4. Create Compound Pharmacy commercialization addendum.
5. Create IRLT / Radiopharma Operations first-tier addendum.
6. Create shared Regulated Operations Digital Twin object model.
7. Build first DSCSA mock scenario only after scope documents are locked.
