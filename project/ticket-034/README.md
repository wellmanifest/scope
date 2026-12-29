# Ticket 034: Add `render_independent_criterion_acceptance_markdown` and register in `operations/dockuri.json`

- **ID**: ticket-034
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

- Added pure, deterministic, fail-closed `_md_cell()` and `render_independent_criterion_acceptance_markdown()` to `standard/independent_acceptance_qualifier.py`, reusing `_scan_payload()` and preserving all `HOLD` / `acceptance_granted=false` / `fabricates_acceptance=false` invariants.
- Registered `render_independent_criterion_acceptance_markdown` as the 12th catalog-only operation in `operations/dockuri.json` (`proc://wellmanifest-scope/render-independent-criterion-acceptance-markdown/v1`, `effects: ["pure"]`, `outputSchema: {"type": "string"}`).
- Added unit tests in `tests/test_independent_acceptance_qualifier.py` (deterministic rendering + escaping, empty HOLD report, fail-closed schema/secret/host-path rejection) and updated `tests/test_dockuri_manifest.py` (12 ops + manifest smoke test).

## Acceptance criteria

- [x] AC-01: `ruff` and `python3 -B -m unittest discover -s tests -q` pass locally without modifying qualifier semantics.
