# Ticket 005: Separate scope selection from grants and export visibility (SC-02)

- **ID**: ticket-005
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-24

## Goal and scope

Scope task SC-02 (P0) from the package `Scope-Ecosystem-2026-12-24-r5.2`: separate the
selection of a scope from the grant of access and from the visibility of exported fields.

A scope URI selects, a grant allows and a visibility profile filters. The standard now
defines the profile and the export document, and the reference code refuses an export
without a matching grant or with an unclassified field.

Verification that a grant is genuine and not revoked stays with its issuer.

## Acceptance criteria

- [x] AC-01: A client export holds no private contractor field at any depth and does not name the fields that were left out.
- [x] AC-02: A scope URI without a current grant for the same scope, audience and operation gives no export.
- [x] AC-03: A field that the visibility profile does not classify stops the export.
- [x] AC-04: Every document that was valid in `0.4.0` stays valid.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 72/100 |
| Complexity | L |
| Estimated effort | 84 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
