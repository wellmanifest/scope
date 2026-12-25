# Ticket 010: Align dsl-manifest.json with wellmanifest/dsl c9b44856 (issue #11)

- **ID**: ticket-010
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: PUBLICATION

## Goal and scope

Align `dsl-manifest.json` with `wellmanifest/dsl@c9b44856168e80a0738342d0551c0f2ff64012c2` (`wellmanifest.dsl/manifest/v1`), resolving the 65 schema/digest errors tracked in native issue `#11` (`wellmanifest/scope/manifest-migration-01`).

`SESSION_EXECUTION_AUTHORIZATION`: Authorized continuation (`"kontynuuuj"`) executing unblocked `Scope-Ecosystem-Atlas-r6.2` work while `digitaltwin-run/twin` awaits owner promotion of `subactor/validator-agent@46150d2f`. Protected publication only.

## Acceptance criteria

- [x] AC-01: `dsl-manifest.json` uses `$schema` pinned to `c9b44856168e80a0738342d0551c0f2ff64012c2`, `standardsLock` (`sha256:e64b59c27c6ae20b7a889b03a33eddaab80c29d93492ac838bd6e06e6a74cf15`), `version: "0.8.0"`, and valid `{path, role, digest}` entries for all 13 artifacts.
- [x] AC-02: `dsl_check.py validate dsl-manifest.json --root .` reports `DSL-PASS: passed (0 errors)`.
- [x] AC-03: `python3 -m unittest discover -s tests -v` and `./project/governance-check.sh --no-cache` pass.

## Evidence

- Base SHA: `e937dd3` (`wellmanifest/scope#13`, release `0.8.0`).
- Prior validation: `65 errors` against `wellmanifest/dsl@c9b44856` (`b7d0595c` legacy `{id, mediaType, purpose}` artifact shape).
- Addresses #11.
