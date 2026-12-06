# wellmanifest/scope

Normative Wellmanifest domain pack for **`[domain]/[org]/[project]`** project structure,
**`scope://<domain>/<org>/<project>`** authority scopes, **`service://<domain>/<org>/<project>/<service>`**
derived service addressing, and cross-layer project custody/identity/delivery bindings.

Status: `0.1.0` — normative vocabulary, Draft 2020-12 JSON Schemas, Python & ESM reference parsers, and conformance test suite.

## HOME vs ADOPT (boundary matrix)

- `HOME`: `wellmanifest` · `shape`: `domain_pack`
- Cross-refs (ADOPT, do not duplicate):
  - `wellmanifest/secrets` — AES-256-GCM envelopes, origin validation, bounded secret leases (`credential-lease.v1`)
  - `wellmanifest/taskand` — URI process capsules (`proc://`, `session://`, `grant://`, `artifact:`)
  - `wellmanifest/project-ssot` — single-repo SSOT DSL (`DOCUMENT PROJECT`)
  - `wellmanifest/authority-lifecycle` — machine authority grants & revocations

### Boundary Matrix

| Concern | HOME | Notes |
| --- | --- | --- |
| **`[domain]/[org]/[project]` path & `scope://` / `service://` grammar** | **this pack** | Exact 3-segment scope and 4-segment service addressing |
| **Project tree (`wellmanifest.scope/project-tree/v1`)** | **this pack** | Domain → Org → Project hierarchy with secret-free service descriptors |
| **Cross-layer scope binding (`wellmanifest.scope/binding/v1`)** | **this pack** | Proves PersonAuth, Lockerless, Twinerd, TellMesh, and OQLLM name the same project |
| **Derived-service credential separation** | **this pack** | Source Lockerless credential ref ≠ derived service credential ref (`SCOPE-DERIVED-001`) |
| Secret encryption & bounded leasing | `wellmanifest/secrets` | Implemented by `lockerless/credential-vault` and `lockerless/lockerless-com` |
| Identity provider (OIDC/PKCE + OTP) | `personauth` | `personauth.com` (`sub = pa_...`) |
| Grants, pairing & permits | `tellmesh` | `tellmesh.com` (`permissions-api.php`, `services/model.php`) |
| Portal control plane & noVNC / LLM VM bridge | `twinerd/prepanel` | Adopts `scope://` and `service://` (`service_ref.py`) |
| Downstream LLM gateway | `oqllm` | Consumes derived OpenAI/OpenAPI services (`oqllm-proxy` / `llm.oqllm.com`) |

---

## Core Principles

1. **Exact Segment Grammar (`SCOPE-URI-001`, `SCOPE-URI-002`)**:
   - `scope://<domain>/<org>/<project>` has **3 segments** (where authority applies).
   - `service://<domain>/<org>/<project>/<service>` has **4 segments** (which running unit inside that project).
   - `<domain>`: `^[a-z0-9][a-z0-9.-]{0,62}$` (no `..`, no trailing `.` or `-`).
   - `<org>`, `<project>`, `<service>`: `^[a-z0-9][a-z0-9-]{0,62}$` (no trailing `-`).
2. **Path Bijection (`SCOPE-PATH-001`)**:
   - `[domain]/[org]/[project]` (`<domain>/<org>/<project>`) maps 1:1 with `scope://<domain>/<org>/<project>`.
3. **Zero Secrets in Scope & Service Documents (`SCOPE-SECRET-001`)**:
   - Project trees, catalogs, and bindings carry opaque `credential_ref` pointers (`{entry, field, origin}`), never secret keys or bearer tokens.
4. **Cross-Layer Scope Equality (`SCOPE-BIND-001`)**:
   - Identity, custody (Lockerless), runtime (Twinerd VM/noVNC), delivery (TellMesh), and consumer (OQLLM) bindings for one project MUST declare the exact same `scope://`.
5. **Derived Service Isolation (`SCOPE-DERIVED-001`)**:
   - When a VM/service is provisioned using source Lockerless credentials (e.g., to launch noVNC or wrap `claude`/`codex` behind OpenAI/OpenAPI), the exposed service MUST use a distinct `derived_credential_ref` rather than re-exposing the source `credential_ref` entry.

---

## Artifacts

- **Specification**: [`docs/SPEC.md`](docs/SPEC.md)
- **Architecture**: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- **Adoption Guide**: [`docs/ADOPTION_GUIDE.md`](docs/ADOPTION_GUIDE.md)
- **Schemas**:
  - [`schemas/scope-uri.schema.json`](schemas/scope-uri.schema.json)
  - [`schemas/project-tree.schema.json`](schemas/project-tree.schema.json)
  - [`schemas/service-catalog.schema.json`](schemas/service-catalog.schema.json)
  - [`schemas/scope-binding.schema.json`](schemas/scope-binding.schema.json)
- **Reference Parsers**: [`standard/reference.py`](standard/reference.py), [`standard/reference.mjs`](standard/reference.mjs)
- **Conformance Suite**: [`standard/conformance.py`](standard/conformance.py)

---

## Conformance Verification

```bash
python3 standard/conformance.py --all
python3 -m unittest discover -s tests -v
```

Licensed under Apache-2.0.
