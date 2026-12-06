# Adoption Guide (`wellmanifest/scope`)

## Current Ecosystem Alignment

| Repository | Current State | Alignment Action |
| --- | --- | --- |
| `twinerd/prepanel` | Already enforces identical `_SCOPE_RE` and `_SERVICE_RE` in `src/prepanel/service_ref.py` + `prepanel.service-catalog/v1` | Add `Scope.org`, `Scope.project_path`, `parse_project_path()`, and `wellmanifest.scope/project-tree/v1` store |
| `lockerless/credential-vault` | JS `VaultLeaseClient.lease()` enforces identical `SCOPE_RE` in `src/client.mjs` | Extend PHP `Lease::grant()` and Python `VaultLeaseClient` to accept and validate `scope` |
| `twinerd/twinerd-architectures` | `twin_session.py` enforces identical `_SCOPE` regex on `TwinSelection` and `SessionReceipt` | Keep aligned; optionally reference `wellmanifest/scope` |
| `wellmanifest/taskand` | `proc/browser/grant` and `connector/agy/token` enforce identical `SCOPE` and `SERVICE` regexes | Keep aligned (`service://<domain>/<org>/<project>/<service>`) |
| `wellmanifest/account-runtime` | Uses legacy 2-segment `^service://[a-z0-9.-]+/[a-z][a-z0-9._:-]*$` | Plan migration to 4-segment `service://<domain>/<org>/<project>/<service>` |
| `tellmesh/tellmesh-com` & `oqllm` | Use `tenant` / `org` / `project` IDs without unified `scope://` binding | Adopt `wellmanifest.scope/binding/v1` for derived VM/LLM services |

## Naming Compatibility (`org` vs `organization`)

- Canonical path syntax is `[domain]/[org]/[project]`.
- Existing Python/JSON projections in `prepanel` serialize `Scope.to_dict()` as `{"domain": ..., "organization": ..., "project": ...}`.
- Consumers SHOULD read `org` first and accept `organization` as a compatibility alias when ingesting legacy descriptors.
