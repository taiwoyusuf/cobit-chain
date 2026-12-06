# Bounded Proof Capsule Template

Use this template for externally challengeable Platform B / VSA / RAMAT Vision technical claims.

## 1. Claim

State one narrow claim only.

## 2. Version

- component:
- code/version/commit:
- evaluator version:
- schema version:
- package date:

## 3. Maturity status

Select only supported statuses:

- CONCEPTUALLY_DEFINED
- FORMALLY_SPECIFIED
- IMPLEMENTED
- LOCALLY_TESTED
- INTERNAL_CONTROL_REVIEWED
- REPRODUCIBLE_PACKAGE_FROZEN
- EXTERNALLY_REPRODUCED
- INDEPENDENT_DOMAIN_REVIEWED
- PILOT_EVALUATED
- PRODUCTION_VALIDATED

## 4. Assumptions and represented conditions

List every condition the result depends on.

## 5. Explicit nonclaims

State what this capsule does not establish.

## 6. Inputs / fixtures

List exact files, hashes, and expected semantics.

## 7. Evaluator / executable

Provide the minimum executable path necessary to evaluate the claim.

## 8. Positive control

Describe a case that should remain supportable/allowed.

## 9. Adverse control

Describe a case that must not silently pass.

## 10. Changed-condition / failure challenge

Where relevant, change one material condition after the initial evaluation and state the expected transition.

## 11. Expected output

State the expected machine-readable and human-readable result before running.

## 12. Observed output

Preserve the actual result without rewriting it to match expectations.

## 13. Integrity

Record:

- SHA-256 manifest
- package hash
- source commit
- timestamps
- environment description

## 14. Replay

Provide the smallest reproducible command sequence.

## 15. Reviewer class

Choose one:

- author/self-test
- internal technical review
- internal independent-control review
- external reproduction
- external domain review

Name the scope, not merely the reviewer title.

## 16. Limitations

Record known limitations, unresolved questions, and conditions not tested.

## 17. Current standing

Use a bounded state such as:

- SUPPORTED_BOUNDED
- SUPPORTABLE
- CONDITIONALLY_SUPPORTABLE
- REASSESSMENT_REQUIRED
- NOT_ESTABLISHED
- HOLD
- NO_BIND
- FAIL_CLOSED

## 18. Non-retroactivity

Later successful runs do not erase or repair earlier failed, held, or not-established runs. Preserve each run independently.
