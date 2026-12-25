# wellmanifest/scope

Normative Wellmanifest domain pack for **`[domain]/[org]/[project]`** project structure
with **`[workspace]`** and **`[user]`** tiers, **`scope://`** authority scopes,
**`service://`** derived service addressing, and cross-layer project custody/identity/delivery bindings.

Status: `0.8.0` — normative vocabulary, Draft 2020-12 JSON Schemas, Python & ESM reference parsers, and conformance test suite.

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
| **`[domain]/[org]/[project]/[workspace]/[user]` hierarchy & `scope://` / `service://` grammar** | **this pack** | 3-5 segment scopes and 4-6 segment services; workspace/user always narrow a single parent |
| **Project tree (`wellmanifest.scope/project-tree/v1`)** | **this pack** | Domain → Org → Project → Workspace → User hierarchy with secret-free service descriptors |
| **Cross-layer scope binding (`wellmanifest.scope/binding/v1`)** | **this pack** | Proves PersonAuth, Lockerless, Twinerd, TellMesh, and OQLLM name the same project |
| **Derived-service credential separation** | **this pack** | Source Lockerless credential ref ≠ derived service credential ref (`SCOPE-DERIVED-001`) |
| Secret encryption & bounded leasing | `wellmanifest/secrets` | Implemented by `lockerless/credential-vault` and `lockerless/lockerless-com` |
| Identity provider (OIDC/PKCE + OTP) | `personauth` | `personauth.com` (`sub = pa_...`) |
| Grants, pairing & permits | `tellmesh` | `tellmesh.com` (`permissions-api.php`, `services/model.php`) |
| Portal control plane & noVNC / LLM VM bridge | `twinerd/prepanel` | Adopts `scope://` and `service://` (`service_ref.py`) |
| Downstream LLM gateway | `oqllm` | Consumes derived OpenAI/OpenAPI services (`oqllm-proxy` / `llm.oqllm.com`) |

---

## Core Principles

1. **Tiered Segment Grammar (`SCOPE-URI-001`, `SCOPE-URI-002`)**:
   - `scope://<domain>/<org>/<project>` has **3 segments** (project tier).
   - `scope://<domain>/<org>/<project>/<workspace>` has **4 segments** (workspace tier).
   - `scope://<domain>/<org>/<project>/<workspace>/<user>` has **5 segments** (user tier).
   - `service://` is always a scope URI plus exactly one trailing `<service>` segment (**4-6 segments**).
   - `<domain>`: `^[a-z0-9][a-z0-9.-]{0,62}$` (no `..`, no trailing `.` or `-`).
   - `<org>`, `<project>`, `<workspace>`, `<user>`, `<service>`: `^[a-z0-9][a-z0-9-]{0,62}$` (no trailing `-`).
   - `device://<PersonAuth sub>/<device>` names a person's computer (`SCOPE-URI-003`). It is a separate axis, not a sixth scope tier.
2. **Path Bijection (`SCOPE-PATH-001`)**:
   - `[domain]/[org]/[project]` maps 1:1 with `scope://<domain>/<org>/<project>`.
   - A package that ships a project tree has one directory with a matching `scope.json` per entry, and no other project directory.
   - Each workspace narrows exactly one project; each user narrows exactly one workspace. Segments are never skipped.
3. **Zero Secrets in Scope & Service Documents (`SCOPE-SECRET-001`)**:
   - Project trees, catalogs, and bindings carry opaque `credential_ref` pointers (`{entry, field, origin}`), never secret keys or bearer tokens.
4. **Cross-Layer Scope Equality (`SCOPE-BIND-001`)**:
   - Identity, custody (Lockerless), runtime (Twinerd VM/noVNC), delivery (TellMesh), and consumer (OQLLM) bindings for one project MUST declare the exact same `scope://`.
5. **Derived Service Isolation (`SCOPE-DERIVED-001`)**:
   - When a VM/service is provisioned using source Lockerless credentials (e.g., to launch noVNC or wrap `claude`/`codex` behind OpenAI/OpenAPI), the exposed service MUST use a distinct `derived_credential_ref` rather than re-exposing the source `credential_ref` entry.

6. **Device Axis (`SCOPE-DEVICE-001`)**:
   - `scope://` says where authority applies and `device://` says on which computer work runs. One computer can serve many projects without a second address.
   - A device reference grants nothing. An action on a computer needs a separate grant that names the device, the scope, the operation and the expiry.

7. **Explicit Availability (`SCOPE-AVAIL-001`)**:
   - A project entry is `available` at one exact commit, or it is only a `reference`. A valid address never proves that the repository exists or that you may read it.

8. **Selection Is Not Access (`SCOPE-GRANT-001`, `SCOPE-VISIBILITY-001`)**:
   - Knowing a `scope://` URI gives no access. An export needs a current grant for that scope and audience, and the owner's visibility profile decides which fields it holds.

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
  - [`schemas/scope-export.schema.json`](schemas/scope-export.schema.json)
- **Reference Parsers**: [`standard/reference.py`](standard/reference.py), [`standard/reference.mjs`](standard/reference.mjs)
- **Conformance Suite**: [`standard/conformance.py`](standard/conformance.py), shared Python and ESM vectors in [`standard/fixtures/parity.json`](standard/fixtures/parity.json)

---

## Conformance Verification

```bash
python3 standard/conformance.py --all
python3 -m unittest discover -s tests -v
# Python and ESM give the same result for the shared vectors (needs Node.js)
python3 standard/conformance.py --parity
# A package: its tree and its directories map one to one
python3 standard/conformance.py --file PACKAGE/project-tree.json --root PACKAGE
# Required documents exist and relative links work
python3 standard/conformance.py --file PACKAGE/project-tree.json --documents PACKAGE
# An export holds only the fields that its audience may read
python3 standard/conformance.py --file EXPORT.json --visibility VISIBILITY.json
```

Licensed under Apache-2.0.
