# Ticket 016: feat(scope): add owner audience to visibility profiles, exports, and return receipts (Gap007)

- **ID**: ticket-016
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Address Atlas r6.48 `GAP-REG-BUNDLE-007` in `wellmanifest/scope` by adding the `"owner"` audience alongside `"client"` and `"contractor"` in:
- `standard/reference.py` (`AUDIENCES`)
- `schemas/scope-export.schema.json` (`$defs.Audience.enum`)
- `docs/SPEC.md`
- `dsl-manifest.json` (refresh artifact digests for `schemas/scope-export.schema.json`, `docs/SPEC.md`, `standard/reference.py`)
- Regression tests in `tests/test_export.py` and `tests/test_return_receipt.py`.

## Acceptance criteria

- [x] AC-01: `"owner"` is accepted in visibility profiles, export grants, exports, and return receipts.
- [x] AC-02: `"client"` and `"contractor"` grants cannot access `"owner"`-only fields or verify `"owner"` receipts.
- [x] AC-03: Full test suite and governance check pass with no secrets or elevation of authority.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 56/100 |
| Complexity | M |
| Estimated effort | 58 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
