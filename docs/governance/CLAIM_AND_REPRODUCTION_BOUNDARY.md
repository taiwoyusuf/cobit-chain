# Platform B / Assurance Engineering — Claim and Reproduction Boundary

**Effective date:** 2026-12-06  
**Status:** CONTROLLING PUBLIC-CLAIM AND EVIDENCE-BOUNDARY POLICY

## 1. Purpose

This document controls how maturity, validation, independence, trust, authority, and reproducibility are described across Platform B, Platform B1 / Assurance OS, VSA, RAMAT Vision interfaces, public evidence packages, demonstrations, and outreach material.

The goal is to keep every external claim no stronger than the evidence that supports it.

## 2. Research and engineering status

Platform B and related assurance components are research and engineering systems.

Unless a specific artifact explicitly establishes a higher maturity class, the work must not be described as:

- regulator approved or regulator endorsed;
- GMP validated;
- production validated;
- clinically validated;
- independently validated;
- independently reproduced;
- generally proven effective;
- a replacement for accountable human authority, quality systems, source systems, or regulated validation.

## 3. Controlled maturity vocabulary

Use the narrowest status supported by evidence.

- `CONCEPTUALLY_DEFINED` — architecture or rule is documented.
- `FORMALLY_SPECIFIED` — inputs, outputs, rules, and falsifiers are specified.
- `IMPLEMENTED` — executable code or configured implementation exists.
- `LOCALLY_TESTED` — the implementation has passed stated local tests.
- `INTERNAL_CONTROL_REVIEWED` — a separate internal read-only/control role reviewed the evidence.
- `REPRODUCIBLE_PACKAGE_FROZEN` — a bounded package, inputs, expected outputs, hashes, and replay instructions are frozen.
- `EXTERNALLY_REPRODUCED` — an independent external party reproduced the stated bounded result using the supplied package.
- `INDEPENDENT_DOMAIN_REVIEWED` — a qualified external domain reviewer assessed the bounded claim and evidence.
- `PILOT_EVALUATED` — the system has been evaluated in a defined controlled pilot.
- `PRODUCTION_VALIDATED` — production validation has been completed under an applicable approved validation process.

Do not use bare `VALIDATED` where one of these narrower terms is intended.

## 4. Independence vocabulary

"Independent Control" inside the project means an internal separation-of-duties/control function. It does not, by itself, mean independent external validation or independent external reproduction.

Public material should prefer:

- "internal independent-control function";
- "separate read-only internal review";
- "internal control disposition".

Use "independently reproduced", "independently validated", or "independent external review" only when the reviewing party is organizationally external to the project and the supporting record identifies the scope and result.

## 5. Trust and assurance language

Platform B does not universally establish that a system is "trustworthy".

Preferred formulation:

> Platform B evaluates and preserves evidence concerning whether defined assurance conditions remain supportable under the current conditions represented to the platform.

A PASS, ALLOW, SUPPORTABLE, or similar result is bounded to:

- the stated claim;
- the supplied evidence;
- the evaluator/version;
- the represented conditions;
- the time of evaluation;
- the authority and dependency assumptions explicitly tested.

It must not be generalized beyond that boundary.

## 6. Authority boundary

Evidence does not manufacture authority.

A machine-generated assurance result does not itself create:

- regulatory authority;
- Quality Unit authority;
- release authority;
- professional authority;
- approval authority;
- delegated authority outside an established grant.

Accountable humans and authoritative source systems retain their applicable roles.

## 7. Reproduction standard

For public technical claims, the preferred evidence unit is a bounded proof capsule containing:

1. one claim;
2. one frozen version;
3. stated assumptions and nonclaims;
4. input evidence/fixtures;
5. evaluator or executable implementation;
6. positive control;
7. adverse/negative control;
8. changed-condition or failure test where applicable;
9. expected output;
10. observed output;
11. hashes/manifests;
12. replay instructions;
13. known limitations;
14. reviewer/reproduction status.

Large repository size or commit count is provenance, not proof of a specific claim.

## 8. Claim-status rule

Every material external claim should be capable of being mapped to:

`CLAIM -> EVIDENCE -> VERSION -> TEST -> RESULT -> REVIEW_CLASS -> LIMITATION -> CURRENT_STANDING`

If one of those elements is absent, the claim must be narrowed accordingly.

## 9. Legacy identifiers

The repository slug and historical source/schema identifiers may contain the legacy term `cobit-chain`.

Those identifiers are retained where changing them would damage provenance, hashes, reproducibility, historical links, deployed resource references, or code compatibility.

They are historical/technical identifiers only and must not be interpreted as current product branding, certification, endorsement, or authority.

Current outward-facing language should use Platform B, Assurance Engineering, VSA, RAMAT Vision, or another separately authorized current name as applicable.

## 10. External review status

Unless a specific evidence package states otherwise:

- external independent reproduction: `NOT_ESTABLISHED`;
- production validation: `NOT_ESTABLISHED`;
- regulatory acceptance: `NOT_ESTABLISHED`;
- generalized effectiveness: `NOT_ESTABLISHED`.

These statuses are not failures. They are evidence-boundary statements and must remain explicit until supporting evidence changes them.

## 11. Non-retroactivity

A later successful result must not silently repair, overwrite, or upgrade the status of an earlier failed, held, not-established, or bounded result.

Historical evidence remains historical evidence.

## 12. Governing principle

**No claim should acquire more standing than its evidence.**
