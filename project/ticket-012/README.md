# Ticket 012: Compose criterion readbacks from protected checks and deployment evidence (pe-01)

- **ID**: ticket-012
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION
- **Created**: 2026-12-26

## Goal and scope

SESSION_EXECUTION_AUTHORIZATION covers implementation, tests and a protected publication request for the PE-01 reference consumer. Independent review, merge, runtime admission and issuance of evidence remain with their respective owners.

Compare independently collected publication and deployment evidence for one exact project criterion. Preserve uncertainty when the evidence is absent or contradictory. The original task and its native history remain unchanged.

## Acceptance criteria

- [x] AC-01: Bind the canonical task and criterion revision to one project, native ticket, protected policy, test profile and precise publication subject.
- [x] AC-02: Use independently collected required checks on the exact candidate and base before merge. Reject missing, stale, mixed or self-reported observations.
- [x] AC-03: Keep a release and a deployed target distinct from check success. Require exact artifact provenance, service, activation and fresh independent runtime readback.
- [x] AC-04: Demonstrate the two-project pilot and negative cases without storing evidence, executing work, closing tickets or awarding authority.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 64/100 |
| Complexity | L |
| Estimated effort | 66 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
