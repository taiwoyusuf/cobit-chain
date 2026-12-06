# Public Claim Status Register

**Effective date:** 2026-12-06  
**Purpose:** keep public claims aligned to the strongest evidence currently established.

This register is controlling for public-facing descriptions unless a later, versioned evidence package establishes a stronger status.

| Claim / proposition | Current public status | Evidence boundary / note |
|---|---|---|
| Platform B implementation exists | ESTABLISHED | Executable implementation and versioned repository artifacts exist. |
| Platform B MVP development deployment occurred | ESTABLISHED_BOUNDED | Development Azure deployment and recorded endpoint/storage tests. |
| Tested MVP endpoints produced recorded outputs | ESTABLISHED_BOUNDED | Limited to stated test inputs, version, environment, and recorded outputs. |
| Platform B can preserve stated evidence records in the tested implementation | ESTABLISHED_BOUNDED | Limited to tested storage/API path. |
| VSA is conceptually defined | ESTABLISHED | Public baseline and rule/evidence architecture exist. |
| VSA changed-condition behavior is specified | ESTABLISHED | Falsifier and positive control are documented. |
| VSA / Platform B local deterministic test results | ESTABLISHED_BOUNDED where package says LOCALLY_TESTED | Does not imply external reproduction. |
| Internal independent-control review occurred where recorded | ESTABLISHED_INTERNAL | Internal separation-of-duties only; not external validation. |
| External independent reproduction | NOT_ESTABLISHED unless a named package says otherwise | Requires an external party to reproduce the bounded result. |
| Independent domain validation | NOT_ESTABLISHED unless a named package says otherwise | Requires qualified external domain review. |
| Production effectiveness | NOT_ESTABLISHED | No general production-effectiveness claim. |
| GMP validation | NOT_ESTABLISHED | No GMP-validated product/control claim. |
| Clinical validation | NOT_ESTABLISHED | No clinical-validation claim. |
| Regulatory acceptance / endorsement | NOT_ESTABLISHED | No regulator-acceptance claim. |
| Generalized effectiveness across organizations/domains | NOT_ESTABLISHED | Bounded tests cannot be generalized without new evidence. |
| Machine-generated assurance creates authority | REJECTED CLAIM | Evidence does not manufacture authority. |
| Historical validation automatically establishes current standing | REJECTED CLAIM | VSA explicitly separates historical validation from current standing. |
| Endpoint validity automatically refreshes relationship standing | REJECTED CLAIM / RESEARCH HYPOTHESIS UNDER TEST | Relationship standing must be separately supported where relied upon. |
| Later success retroactively repairs earlier failed/not-established evidence | REJECTED CLAIM | Non-retroactivity applies. |

## Required mapping

For any material public claim, maintain:

`CLAIM -> EVIDENCE -> VERSION -> TEST -> RESULT -> REVIEW_CLASS -> LIMITATION -> CURRENT_STANDING`

## Status upgrades

A status may be upgraded only when a new artifact establishes the transition. A new label, press statement, registration, repository size, commit count, trademark, publication, or organizational association does not by itself upgrade technical standing.

## Controlling policy

See `CLAIM_AND_REPRODUCTION_BOUNDARY.md`.
