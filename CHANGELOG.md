# Changelog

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
