# Adoption Guide (`wellmanifest/scope`)

## Extended Structure (`0.2.0`)

Consumers MUST accept the 3-5 segment scope and 4-6 segment service grammar:

| Form | Segments | Meaning |
| --- | --- | --- |
| `<domain>/<org>/<project>` | 3 | project path |
| `<domain>/<org>/<project>/<workspace>` | 4 | workspace path |
| `<domain>/<org>/<project>/<workspace>/<user>` | 5 | user path |
| `scope://` + any above | 3-5 | authority scope |
| `service://` + any above + `/<service>` | 4-6 | scoped running unit |

Existing 3-segment project scopes and 4-segment project services stay valid. A
parser that rejects a fourth scope segment is out of date.

## Availability (`0.4.0`)

A generator of project packages marks each entry `available` with the commit that it read,
or `reference` when it could not read the repository. Run
`python3 standard/conformance.py --file project-tree.json --root .` in the CI of the package.

## Devices (`0.3.0`)

| Repository | Current State | Alignment Action |
| --- | --- | --- |
| `heyasa/app-heyasa-com` | Computers of an account have a display name and send only their state | Store a device label beside the display name and expose `device://` |
| `tellmesh/tellmesh-com` | Nodes have IDs such as `linux-8d01` and grants per call | Map each node to one `device://` and name it in the grant |

## Current Ecosystem Alignment

| Repository | Current State | Alignment Action |
| --- | --- | --- |
| `twinerd/prepanel` | Already enforces `_SCOPE_RE` and `_SERVICE_RE` in `src/prepanel/service_ref.py` + `prepanel.service-catalog/v1` | Accept 4-5 segment scopes and 5-6 segment services; expose workspace/user tier fields and workspace/user catalog entries |
| `lockerless/credential-vault` | JS `VaultLeaseClient.lease()` enforces `SCOPE_RE` in `src/client.mjs` | Accept 3-5 segment scopes in JS, PHP and Python lease validation |
| `twinerd/twinerd-architectures` | `twin_session.py` enforces `_SCOPE` on `TwinSelection` and `SessionReceipt` | Accept the workspace/user tiers in the shared scope regex |
| `wellmanifest/taskand` | `proc/browser/grant` and `connector/agy/token` enforce identical `SCOPE` and `SERVICE` regexes | Accept project, workspace and user service tiers |
| `wellmanifest/account-runtime` | Uses legacy 2-segment `service://` refs | Migrate the schema/fixtures to canonical scoped `service://` refs (4-6 segments) |
| `tellmesh/tellmesh-com` & `oqllm` | Use `tenant` / `org` / `project` IDs without unified `scope://` binding | Adopt `wellmanifest.scope/binding/v1`; accept workspace/user scopes for per-user derived services |
| `cotermin/cotermin-com` | Own `Scope` parser, filesystem workspace layout and project-tree emitter | Accept 4-5 segment scopes and 5-6 segment services; emit nested workspace/user tree nodes |
| `paxlet-com/heyasa` | `heyasa/scope.py` and `heyasa/credential_lease.py` pin the 3-segment grammar | Accept workspace/user scopes in addressing and lease validation |
| `taskinity/python` | `ssh_ca_signer.py` validates deploy-broker scope and service refs | Accept workspace/user tiers for per-user deploy brokers |
| `twinerd/www-twinerd-com` | PHP `Scope` mirrors the TypeScript-free portal grammar | Accept workspace/user scopes and services in the portal |
| `personauth/docs` & `twinerd/docs` | Prose documents the 3/4-segment grammar | Document the 3-5 scope and 4-6 service tiers |

## Naming Compatibility (`org` vs `organization`)

- Canonical path syntax is `[domain]/[org]/[project]`.
- Existing Python/JSON projections in `prepanel` serialize `Scope.to_dict()` as `{"domain": ..., "organization": ..., "project": ...}`.
- Consumers SHOULD read `org` first and accept `organization` as a compatibility alias when ingesting legacy descriptors.
