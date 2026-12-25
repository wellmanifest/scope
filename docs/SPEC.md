# Wellmanifest Scope Specification (`wellmanifest/scope`)

Version: `0.7.0`  
Domain: `project-scope-addressing`  
Status: Normative Specification

---

## 1. Purpose

`wellmanifest/scope` defines the single addressing and project-structuring standard
for `[domain]/[org]/[project]` and its narrower `[workspace]` and `[user]` tiers
across identity (PersonAuth), secret custody (Lockerless), VM/noVNC runtimes
(Twinerd), service delivery & grants (TellMesh), and LLM consumption (OQLLM).

## 2. Addressing Grammar

### 2.1 Segment Rules (`SCOPE-URI-001`, `SCOPE-URI-002`)
- **`<domain>`**: `^[a-z0-9][a-z0-9.-]{0,62}$` — MUST NOT contain `..` and MUST NOT end with `.` or `-`. May be a bare brand/service label (`personauth`, `lockerless`, `twinerd`) or DNS domain (`twinerd.com`, `oqllm.com`).
- **`<org>`** (synonymous with `organization` in JSON projections): `^[a-z0-9][a-z0-9-]{0,62}$`, MUST NOT end with `-`.
- **`<project>`**: `^[a-z0-9][a-z0-9-]{0,62}$`, MUST NOT end with `-`.
- **`<workspace>`**: `^[a-z0-9][a-z0-9-]{0,62}$`, MUST NOT end with `-`.
- **`<user>`**: `^[a-z0-9][a-z0-9-]{0,62}$`, MUST NOT end with `-`. This is a
  human/workload handle, not the PersonAuth `sub` (`pa_...`); the authenticated
  subject stays in the binding `identity.sub` field.
- **`<service>`**: `^[a-z0-9][a-z0-9-]{0,62}$`, MUST NOT end with `-`.

### 2.2 Hierarchy

```text
[domain]/[org]/[project]                              project tier
[domain]/[org]/[project]/[workspace]                  workspace tier
[domain]/[org]/[project]/[workspace]/[user]           user tier
```

A workspace always narrows exactly one project. A user always narrows exactly one
workspace. A segment MUST NOT be skipped: a user address without a workspace is
not a valid user scope.

### 2.3 Canonical Forms
- **Project path**: `<domain>/<org>/<project>` (3 slash-separated segments).
- **Workspace path**: `<domain>/<org>/<project>/<workspace>` (4 segments).
- **User path**: `<domain>/<org>/<project>/<workspace>/<user>` (5 segments).
- **Authority scope URI (`SCOPE-URI-001`)**: `scope://<scope path>` (3, 4 or 5 segments). Answers **where** authority and custody apply.
- **Service reference URI (`SCOPE-URI-002`)**: `service://<scope path>/<service>` (4, 5 or 6 segments). Answers **which running unit** inside that project, workspace or user is addressed.

The service invariant is exact: a service URI is always a valid scope URI with
one extra `<service>` segment appended.

### 2.4 Devices (`SCOPE-URI-003`)
- **Device reference URI**: `device://<account>/<device>`. Answers **on which computer** something runs.
- **`<account>`**: the opaque PersonAuth subject, `^pa_[0-9a-f]{24}$`. A handle or e-mail MUST NOT be used.
- **`<device>`**: `^[a-z0-9][a-z0-9-]{0,62}$`, MUST NOT end with `-`, and unique within the account.

A device is not a scope tier. One computer often serves several projects. As a sixth
segment it would have one address per project, and revoking a lost computer would
need one change per address. A `scope://` or `service://` URI MUST NOT contain a device segment for this purpose.

### 2.5 Path Bijection (`SCOPE-PATH-001`)
Inside `wellmanifest.scope/project-tree/v1`:
- A project node MUST satisfy `path == f"{domain}/{org}/{project}"` and `scope == f"scope://{path}"`.
- A workspace node MUST satisfy `path == f"{project.path}/{workspace}"` and `scope == f"scope://{path}"`.
- A user node MUST satisfy `path == f"{workspace.path}/{user}"` and `scope == f"scope://{path}"`.
- Every `services[].reference` MUST name the exact scope of the node that declares it; a service of a workspace MUST NOT be declared under the project node and vice versa.

### 2.6 Availability (`SCOPE-AVAIL-001`)
A project node MAY declare `availability`:

| `availability` | `revision` | Meaning |
| --- | --- | --- |
| `available` | required, `^[0-9a-f]{40}$` | The repository was read at this commit |
| `reference` | forbidden | Only the address is known; the repository was not confirmed |
| absent | forbidden | The tree says nothing about availability |

- A failed lookup (for example HTTP 404) means `reference`. It does not prove that the repository does not exist.
- `available` records an observation. It is not a grant and does not say that the commit is still current.

### 2.7 Project Tree Packages
A package is a directory that holds a project tree and one directory per project. In a package:
- Every project entry MUST have a real directory (not a symbolic link) at `<path>`, with a `scope.json` whose `domain`, `org`, `project`, `path` and `scope` equal the entry.
- Every project directory MUST have exactly one entry.
- Every entry MUST declare `availability`.

`standard/conformance.py --file <tree> --root <package>` checks these rules. It reads only the package, so it does not verify that a declared revision exists.

## 3. Security & Isolation Invariants

### 3.1 Secret-Free Descriptors (`SCOPE-SECRET-001`)
Project trees, service catalogs, and cross-layer bindings MUST NEVER carry secret values:
- Forbidden keys (case-insensitive, `-` normalized to `_`): `cookie`, `cookies`, `credential`, `credentials`, `password`, `privatekey`, `private_key`, `secret`, `session_key`, `token`, `access_token`, `refresh_token`, `api_key`, or any key ending in `_token`, `_secret`, `_password`, `_api_key`.
- Note: `credential_refs`, `derived_from_credential_ref`, and `derived_credential_ref` are permitted structural pointer fields containing only `{entry, field, origin}` (never raw values).
- Forbidden value prefixes: `pa_at_`, `pa_sess_`, `lk_svc_`, `lk_sess_`, `lk_exec_`, `tmrcpt1.`, `sk-`, `sk-ant-`.

### 3.2 Cross-Layer Scope Equality (`SCOPE-BIND-001`)
In `wellmanifest.scope/binding/v1`:
- `custody.scope`, `runtime.scope`, `delivery.scope`, and optional `consumer.scope` MUST equal the top-level `scope`.
- `delivery.service_ref` MUST parse as a `service://` URI whose scope equals the top-level scope or is an ancestor of it (a user binding may deliver a workspace-level or project-level service, but never a service from a different project).

### 3.3 Derived Service Isolation (`SCOPE-DERIVED-001`)
When a running service (such as an OpenAI/OpenAPI LLM endpoint or noVNC gateway) is derived from one or more source Lockerless credentials:
- `derived_credential_ref` MUST NOT reference the same `(entry, origin)` pair as `derived_from_credential_ref`.
- Downstream consumers (such as `oqllm.com`) receive TellMesh grants/permits bound to the derived service, never leases to the underlying source credentials.

### 3.4 Device Binding (`SCOPE-DEVICE-001`)
- `runtime` MUST contain `vm_id`, `device_ref` or both. Both together name a VM and the computer that hosts it.
- The account of `runtime.device_ref` MUST equal `identity.sub`.
- A device reference is an identifier, never a credential or a grant. Connecting a computer MUST NOT by itself allow any action on it.
- An action on a device requires a grant that names the device, the scope, the operation and the expiry. TellMesh issues such grants; their format is outside this specification.
- Revoking a device MUST end its grants in every scope.

### 3.5 Tier Monotonicity
Authority at a scope MUST NOT silently widen or narrow when projected to another layer:
- A workspace scope inherits from exactly one project scope; a user scope inherits from exactly one workspace scope.
- A document declaring a scope at one tier MUST NOT claim resources of a sibling tier (for example, two users of the same workspace cannot share a user-tier service reference).
- Credential entries MAY be shared at project tier, but any service exposed to a workspace or user MUST carry its own derived credential reference as required by `SCOPE-DERIVED-001`.

### 3.6 Selection, Grants and Visibility (`SCOPE-GRANT-001`, `SCOPE-VISIBILITY-001`)
An export of a record needs three separate inputs. None of them replaces another:

| Input | Question | Source |
| --- | --- | --- |
| `scope://` URI | Which project, workspace or user? | Anyone may know it |
| Grant | May this audience receive an export now? | The grant issuer, for example TellMesh |
| Visibility profile | Which fields may this audience read? | The owner of the record |

- A scope URI only selects. An exporter MUST refuse a request that has a URI and no grant.
- The grant MUST name the same scope, the same audience, the operation `export` and a UTC expiry in the future. A grant for a parent or a child scope does not apply.
- The exporter MUST verify with the issuer that the grant is genuine and not revoked. The reference implementation compares only the claims.
- `wellmanifest.scope/visibility/v1` lists the audiences (`client`, `contractor`) of each field name. The name counts at every depth of the record. An empty list means that nobody receives the field. The profile covers its scope and the narrower ones.
- A field without an entry in the profile MUST stop the export. The exporter MUST NOT guess that it is public.
- `wellmanifest.scope/export/v1` holds only visible fields and the `grant_id`. It MUST NOT name the fields that were left out, and the profile MUST NOT be sent with a client export.

`standard/conformance.py --file <export> --visibility <profile>` checks a finished export. It finds a field by its name, so it cannot detect a private value under a public name.

### 3.7 Runtime Parity
`standard/fixtures/parity.json` holds one expected result for each case: the parsed address with its tier and parents, or a diagnostic code. The Python and ESM references MUST both return it.

- The vectors cover `scope://`, `service://`, `device://`, project paths, ancestor checks and project trees. Bindings, catalogs, visibility profiles, exports and the directories of a package are checked only by the authoritative Python validator.
- A parser MAY ignore ASCII whitespace around an address. It MUST reject any other surrounding character.
- A runtime that did not run is reported as `NOT_RUN`, never as a pass.

### 3.8 Documents of a Package (`SCOPE-DOC-001`)
Each project directory of a package MUST hold `README.md`, `todo.md`, `research.md`, `oss.md`, `dependencies.md`, `examples.md`, `bench.md` and `evidence.md`.

- A required document MUST hold its content or be a map: a short document that links to it, for example `todo.md` to `docs/tasks.md`. Both layouts are valid, also side by side while a package moves from one to the other.
- A map MUST lead, directly or through other maps, to a document with content. A document with headings only is empty.
- A required document MUST NOT repeat a paragraph of the project's own `docs/`. Keep the text in one place and link to it.
- Each relative link MUST lead to an existing file inside the package, and its anchor MUST exist in the Markdown target.
- A package MAY exclude unchanged historical files from the link check. The report MUST state how many files were excluded.
- External URLs are counted and not opened.
- The canonical documents themselves (metadata, sections, evidence) are checked in their repository with the checker of `wellmanifest/docs`. This check does not repeat its rules.
- This check does not prove that a statement is true. The policies in the documents are checked with `wellmanifest/policy-dsl` (`validate-markdown`).

## 4. Diagnostic Codes

| Code | Meaning |
| --- | --- |
| `SCOPE-URI-001` | Invalid `scope://` URI: wrong scheme, wrong segment count (not 3-5), or invalid segment |
| `SCOPE-URI-002` | Invalid `service://` URI: wrong segment count (not 4-6) or missing/extra segments |
| `SCOPE-URI-003` | Invalid `device://` URI: owner is not a PersonAuth subject, or wrong device label |
| `SCOPE-PATH-001` | Invalid path, path/URI mismatch, or workspace/user placed under the wrong parent |
| `SCOPE-AVAIL-001` | Unknown or missing availability status, or a revision that does not match it |
| `SCOPE-SECRET-001` | Secret key or secret token prefix detected in a metadata document |
| `SCOPE-BIND-001` | Cross-layer binding mixes scopes or `service_ref` belongs to another project |
| `SCOPE-DEVICE-001` | Device in a binding belongs to another account |
| `SCOPE-DERIVED-001` | Derived service reuses source credential entry instead of isolated derived entry |
| `SCOPE-GRANT-001` | Export without a grant, or the grant names another scope, audience or operation, or has expired |
| `SCOPE-VISIBILITY-001` | Field is not classified or not visible to the audience, or the visibility profile is invalid |
| `SCOPE-DOC-001` | Package lacks a required document, a required document is empty or repeats `docs/`, or a relative link is broken |
| `SCOPE-SCHEMA-001` | Missing required schema identifier or malformed document structure |

## 5. Compatibility

The next release changes no document format. The document check is stricter: a package with empty or repeated documents passed `0.7.0` and fails now.

`0.7.0` changes no document format. The document check is a separate option.

`0.6.0` keeps every document that is valid under the JSON Schemas valid. Parsers no longer accept non-ASCII whitespace or control characters around an address.

`0.5.0` adds the visibility and export documents. Every valid `0.4.0` document remains valid.

`0.4.0` adds `availability` and `revision` to project nodes:
- Every valid `0.3.0` document remains valid.
- A `0.3.0` JSON Schema validator rejects the new fields; update it before you emit them.

`0.3.0` adds the device axis:
- Every valid `0.2.0` URI and document remains valid.
- A binding may now omit `runtime.vm_id` when it has `runtime.device_ref`. Readers of bindings MUST accept this.

`0.2.0` is an additive tier extension:
- Every valid `0.1.0` project path, `scope://` URI, `service://` reference and
  document remains valid.
- Values that `0.1.0` rejected because they carried a fourth scope segment are
  now workspace scopes; consumers MUST update their parsers to accept them.
- The `organization` JSON alias for `org` remains supported.
