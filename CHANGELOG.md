# Changelog

## 0.8.0 (2026-12-25)
- The document check accepts root documents that are maps to canonical documents, for example
  `todo.md` to `docs/tasks.md`, next to root documents that hold their content.
- It refuses an empty document, a map that leads to no content, and a paragraph that a root
  document repeats from `docs/`. Such packages passed before.
- No document format changed.

## 0.7.0 (2026-12-24)
- `standard/conformance.py --documents` checks that each project of a package has its eight
  required documents and that relative links and anchors work (`SCOPE-DOC-001`).
- `--exclude` skips unchanged historical files and reports their number.
- No document format changed.

## 0.6.0 (2026-12-24)
- Add shared vectors in `standard/fixtures/parity.json`. `standard/conformance.py --parity`
  compares Python and ESM with the expected result of each case and fails without Node.js.
- Add `validateProjectTree` to `standard/reference.mjs`.
- Fix the ESM `parent` of a workspace scope that was reached from a user scope. It was `null`.
- Python and ESM now ignore only ASCII whitespace around an address. Before, each runtime
  accepted other characters, for example a byte order mark. The JSON Schemas never allowed them.
- Python reports `SCOPE-SCHEMA-001` instead of an internal error for malformed `credential_refs`.

## 0.5.0 (2026-12-24)
- Separate scope selection, export grants and field visibility. An export needs a grant
  for its exact scope and audience (`SCOPE-GRANT-001`); a scope URI gives no access.
- Add `wellmanifest.scope/visibility/v1` and `wellmanifest.scope/export/v1`. A field that
  the profile does not classify stops the export (`SCOPE-VISIBILITY-001`).
- `standard/conformance.py --visibility` checks a finished export.
- Backward compatible for documents.

## 0.4.0 (2026-12-23)
- Project nodes accept `availability` (`available` or `reference`) and the `revision`
  that was read (`SCOPE-AVAIL-001`).
- `standard/conformance.py --root` checks that a project tree and the directories of its
  package map one to one.
- Backward compatible for documents. Update a `0.3.0` schema validator before you emit the new fields.

## 0.3.0 (2026-12-22)
- Add `device://<PersonAuth sub>/<device>` for a person's computer. It is an axis
  beside the scope hierarchy, not a sixth tier.
- `runtime` of a binding accepts `device_ref`. It requires `vm_id`, `device_ref` or
  both, and the device must belong to `identity.sub` (`SCOPE-DEVICE-001`).
- Add the seven fixtures that 0.2.0 listed but did not contain, so the conformance
  suite passes again.
- Backward compatible for documents. A reader of bindings must accept a missing `vm_id`.

## 0.2.0 (2026-12-12)
- Extend the hierarchy from `[domain]/[org]/[project]` to
  `[domain]/[org]/[project]/[workspace]/[user]`.
- `scope://` now accepts 3 (project), 4 (workspace) or 5 (user) segments;
  `service://` is exactly the scope URI plus one `<service>` segment (4-6).
- Project trees gain nested `workspaces[].users[]` with per-tier services.
- Cross-layer bindings may deliver a service from the binding scope or an
  ancestor within the same project.
- Backward compatible: every 0.1.0 project path, scope and service remains valid.

## 0.1.0 (2026-12-06)
- Initial normative standard pack for `[domain]/[org]/[project]` project structure,
  `scope://<domain>/<org>/<project>` authority scopes, `service://<domain>/<org>/<project>/<service>`
  derived service addressing, secret-free descriptors, and cross-layer scope bindings.
- Added Draft 2020-12 JSON Schemas (`scope-uri`, `project-tree`, `service-catalog`, `scope-binding`),
  dependency-free Python/ESM reference parsers, conformance suite (`standard/conformance.py`),
  and cross-runtime test suite.
