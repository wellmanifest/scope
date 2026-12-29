# Ticket 032: Add `render_local_session_metadata_markdown` and register in `operations/dockuri.json`

- **ID**: ticket-032
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

- Added pure, deterministic, fail-closed `_md_cell()` and `render_local_session_metadata_markdown()` to `standard/local_session_metadata.py`, reusing `_scan_payload()` and preserving all HOLD / `auto_takeover=false` / `auto_lease_release=false` invariants.
- Registered `render_local_session_metadata_markdown` as the 11th catalog-only operation in `operations/dockuri.json` (`proc://wellmanifest-scope/render-local-session-metadata-markdown/v1`, `effects: ["pure"]`, `outputSchema: {"type": "string"}`).
- Added unit tests in `tests/test_local_session_metadata.py` (deterministic rendering + escaping, empty HOLD report, fail-closed schema/secret/host-path rejection) and updated `tests/test_dockuri_manifest.py` (11 ops + manifest smoke test).

## Acceptance criteria

- [x] AC-01: `ruff` and `python3 -B -m unittest discover -s tests -q` pass locally without modifying collection semantics.
