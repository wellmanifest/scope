# Wellmanifest Scope Specification (`wellmanifest/scope`)

Version: `0.1.0`  
Domain: `project-scope-addressing`  
Status: Normative Specification

---

## 1. Purpose

`wellmanifest/scope` defines the single addressing and project-structuring standard
for `[domain]/[org]/[project]` across identity (PersonAuth), secret custody
(Lockerless), VM/noVNC runtimes (Twinerd), service delivery & grants (TellMesh),
and LLM consumption (OQLLM).

## 2. Addressing Grammar

### 2.1 Segment Rules (`SCOPE-URI-001`, `SCOPE-URI-002`)
- **`<domain>`**: `^[a-z0-9][a-z0-9.-]{0,62}$` — MUST NOT contain `..` and MUST NOT end with `.` or `-`. May be a bare brand/service label (`personauth`, `lockerless`, `twinerd`) or DNS domain (`twinerd.com`, `oqllm.com`).
- **`<org>`** (synonymous with `organization` in JSON projections): `^[a-z0-9][a-z0-9-]{0,62}$`, MUST NOT end with `-`.
- **`<project>`**: `^[a-z0-9][a-z0-9-]{0,62}$`, MUST NOT end with `-`.
- **`<service>`**: `^[a-z0-9][a-z0-9-]{0,62}$`, MUST NOT end with `-`.

### 2.2 Canonical Forms
- **Project path**: `<domain>/<org>/<project>` (3 slash-separated segments, no scheme, no leading/trailing `/`, no `.` or `..` segments).
- **Authority scope URI (`SCOPE-URI-001`)**: `scope://<domain>/<org>/<project>` (3 segments). Answers **where** authority and custody apply.
- **Service reference URI (`SCOPE-URI-002`)**: `service://<domain>/<org>/<project>/<service>` (4 segments). Answers **which running unit** inside that project is addressed.

### 2.3 Path Bijection (`SCOPE-PATH-001`)
Inside `wellmanifest.scope/project-tree/v1`, every project node MUST satisfy:
- `path == f"{domain}/{org}/{project}"`
- `scope == f"scope://{domain}/{org}/{project}"`
- Every `services[].reference` inside that project MUST belong to that exact `scope`.

## 3. Security & Isolation Invariants

### 3.1 Secret-Free Descriptors (`SCOPE-SECRET-001`)
Project trees, service catalogs, and cross-layer bindings MUST NEVER carry secret values:
- Forbidden keys (case-insensitive, `-` normalized to `_`): `cookie`, `cookies`, `credential`, `credentials`, `password`, `privatekey`, `private_key`, `secret`, `session_key`, `token`, `access_token`, `refresh_token`, `api_key`, or any key ending in `_token`, `_secret`, `_password`, `_api_key`.
- Note: `credential_refs`, `derived_from_credential_ref`, and `derived_credential_ref` are permitted structural pointer fields containing only `{entry, field, origin}` (never raw values).
- Forbidden value prefixes: `pa_at_`, `pa_sess_`, `lk_svc_`, `lk_sess_`, `lk_exec_`, `tmrcpt1.`, `sk-`, `sk-ant-`.

### 3.2 Cross-Layer Scope Equality (`SCOPE-BIND-001`)
In `wellmanifest.scope/binding/v1`:
- `custody.scope`, `runtime.scope`, `delivery.scope`, and optional `consumer.scope` MUST equal the top-level `scope`.
- `delivery.service_ref` MUST parse as a `service://` URI whose `scope` equals top-level `scope`.

### 3.3 Derived Service Isolation (`SCOPE-DERIVED-001`)
When a running service (such as an OpenAI/OpenAPI LLM endpoint or noVNC gateway) is derived from one or more source Lockerless credentials:
- `derived_credential_ref` MUST NOT reference the same `(entry, origin)` pair as `derived_from_credential_ref`.
- Downstream consumers (such as `oqllm.com`) receive TellMesh grants/permits bound to the derived service, never leases to the underlying source credentials.

## 4. Diagnostic Codes

| Code | Meaning |
| --- | --- |
| `SCOPE-URI-001` | Invalid `scope://<domain>/<org>/<project>` URI or wrong segment count |
| `SCOPE-URI-002` | Invalid `service://<domain>/<org>/<project>/<service>` URI or missing/extra segments |
| `SCOPE-PATH-001` | Invalid `[domain]/[org]/[project]` path or path/URI mismatch |
| `SCOPE-SECRET-001` | Secret key or secret token prefix detected in a metadata document |
| `SCOPE-BIND-001` | Cross-layer binding mixes scopes or `service_ref` belongs to another project |
| `SCOPE-DERIVED-001` | Derived service reuses source credential entry instead of isolated derived entry |
| `SCOPE-SCHEMA-001` | Missing required schema identifier or malformed document structure |
