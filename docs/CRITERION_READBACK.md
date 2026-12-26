# Reading one TODO criterion

The [PE-01 reference consumer](../standard/criterion_readback.py) compares independent observations in memory. An operator can ask whether a specific test passed, a specific artifact was built or a service ran that artifact. Each question needs its own criterion and evidence. This optional example adds no storage, authority, publication operation or ticket transition.

## Choose a criterion

A protected owner resolves the canonical project and native ticket with its current revision. Stop on aliases without a trusted binding, changed proposals, stale inventories or multiple possible tickets. Resolve the criterion from the owner's pinned catalog. Match its full text digest, required stage, test profile, policy, expected artifact and exact target. Derive none of those fields from a PR description or an incoming event.

This example covers GitHub projects, Planfile ticket keys and one service in the same project. A criterion ID includes the repository, task, stable criterion name and a 16-character prefix of the SHA-256 of the UTF-8 criterion text. Supply the entire lowercase digest in `criterion_sha256`. The current ticket revision, policy and profile are separate pins. Supply the owner's maximum observation age as a positive Python timedelta in `max_age`. Changing any pin requires another read.

The owner also supplies the exact PR number, candidate, base, merged revision and actual merge time. Supply canonical principals of all producers and allowed readers from protected policy. Include implementers, the publisher and deployment operators as producers. The reader must be independently controlled. A string comparison alone cannot establish independence.

## Use the native verifiers

Call from a protected Python process with the two reference module directories on its trusted import path. Pick and verify those revisions outside the candidate repository.

```python
from criterion_readback import readback
from check_runs import evaluate

result = readback(expected, reader=protected_reader, evaluate=evaluate, now=clock_utc)
```

`expected` is a `Criterion` supplied by the policy owner. `clock_utc` and all observation times are aware Python datetimes in `timezone.utc`. The reader uses its own authenticated sources and returns typed in-process observations. Never instantiate observations from candidate files, caller JSON or tool output. On incomplete, ambiguous or revoked evidence, return `None`. Verify every field against the original evidence before binding the criterion to the observation. Copying expected values onto an unrelated receipt defeats the check.

| Required stage | Read in addition to earlier stages | Evidence that the owner must verify |
| --- | --- | --- |
| `test` | `publication(expected)` | Signed [validation attestation](https://github.com/wellmanifest/validation-attestation), exact subject, issuer, verifier, validity at publication, nonce consumption, separate merge receipt, and evidence for this test profile. Collect the required inventory from the protected base and the complete native check snapshot independently. |
| `artifact` | `release(expected)` | Authenticated build provenance for the observed merge and artifact digest, including the actual build time. |
| `runtime` | `runtime(expected)` | A validated [Deployment](https://github.com/wellmanifest/deployment) activation journal, service and rollback binding, plus an independent measurement of the currently running source, artifact and profile outcome on that exact target. |

Use the published `validation-attestation/src/check_runs.py` evaluator. It selects the deciding run for each required name, app and workflow before the actual merge cutoff. A status name or a count of successful jobs cannot replace this inventory. The consumer checks the selected run IDs, check identities and revisions against that snapshot. Each observation's time and expiry apply to the authenticated audit of the evidence. Reopening an old file cannot refresh it. The earliest of each reader's expiry and its observation time plus the policy limit determines freshness. Give each stage its own evidence digest. For a combined envelope, bind each independently verified stage to its own authenticated part. The issuer and verifier checks, signature verification, complete collection, deployment schema validation and revocation checks remain with their native owners.

For this pilot, the deployment journal uses `wellmanifest.activation-journal/v1`, UTC `updatedAt` with a trailing Z, distinct previous and active releases and a release digest that identifies the expected artifact. Use this adapter only for deployments where these meanings agree. A healthy journal without an independent runtime measurement leaves the result unknown.

## Interpret the result

- `VERIFIED` applies only to the requested criterion and stage. Revalidate on any changed binding or at the earliest expiry, whichever comes first.
- `FAILED` records a bound negative runtime measurement. Ask the owner for a new read before considering another effect.
- `UNKNOWN` covers missing data, conflicts, failed prerequisites, unavailable readers, unqualified checks and expiry. It carries no evidence references.

The result exposes only the state, reason, opaque evidence digests and earliest expiry. Retain the original criterion binding alongside the result in the existing protected evidence flow. Recheck that binding and the clock before consuming it. Never promote this return value to a signed receipt or an execution grant.

## Exercise the pilot

Run `python -m unittest discover -s tests -p test_criterion_readback.py` through the repository's approved development environment. The two examples use Taskinity and OQLOS project names with synthetic criteria, roles and receipts. They share a ticket number to exercise project isolation. They do not measure either public service. Real deployment requires owner-approved profiles and independent observations for the exact native revision.
