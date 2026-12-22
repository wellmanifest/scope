# Cross-Ecosystem Architecture (`wellmanifest/scope`)

## Scope Tiers

```text
[domain]/[org]/[project]                              project authority & credentials
        └── [workspace]                               team, VM pool or environment
                  └── [user]                          human/workload handle

scope://<domain>/<org>/<project>                      project scope (3 segments)
scope://<domain>/<org>/<project>/<workspace>          workspace scope (4 segments)
scope://<domain>/<org>/<project>/<workspace>/<user>   user scope (5 segments)
service://<scope path>/<service>                      service of that exact scope (4-6)
```

A workspace narrows exactly one project and a user narrows exactly one workspace.
The project owns credential references; workspaces and users own services that
may be derived from those credentials, with separate derived credential refs.


## Devices Beside the Hierarchy

```text
PersonAuth account (pa_...)
   ├── device://pa_.../lenovo ──┐
   └── device://pa_.../biuro    │  grant = device + scope + operation + expiry (TellMesh)
                                ▼
        scope://<domain>/<org>/<project>[/<workspace>[/<user>]]
```

The account owns the computer, and the scope limits what a grant may do there.
TellMesh keeps its own node ID and maps it to the device reference.

## Role Separation Across Scope Tiers

```text
[PersonAuth: personauth.com]
   Identity (sub=pa_..., email) ──(OAuth 2.1 + PKCE)──▶ [Portal: twinerd.com / prepanel]
                                                             │
      scope://<domain>/<org>/<project>                       │
      ┌──────────────────────────────┬───────────────────────┴──────────────────────┐
      ▼                              ▼                                              ▼
[Lockerless: lockerless.com]  [Twinerd VM + noVNC]                        [TellMesh: tellmesh.com]
 • Source credentials          • Isolated container/VM                     • Device/VM registration
   (api_key/username/pass)     • noVNC desktop (`...-novnc`)               • Manifest & grants (`tmrcpt1.`)
 • Bounded leases (15-300s)    • `claude`/`codex` + OpenAI/OpenAPI bridge  • Derived service `service://...`
 • Separate derived token        (`/v1/chat/completions`, `/openapi.json`) • Permit issuance (`model.php`)
                                                                                    │
                                                                                    ▼
                                                                          [OQLLM: oqllm.com]
                                                                           • Consumes derived LLM endpoint
                                                                           • Respects owner-only vs tenant-grant
```

## Why Derived Credentials Must Stay Separate (`SCOPE-DERIVED-001`)

1. A user holds source credentials in **Lockerless** (e.g., `anthropic-api`, `openai-api`, or `claude-web` login).
2. The **Twinerd** portal leases those source credentials **only into the VM runtime** (via short-lived Lockerless lease / `lockerless exec` / CDP memory injection).
3. The VM exposes derived services:
   - `service://<domain>/<org>/<project>/<vm>-novnc` (human desktop access)
   - `service://<domain>/<org>/<project>/<vm>-llm` (OpenAI-compatible + OpenAPI 3.1.0 LLM endpoint wrapping `claude` / `codex`)
4. Access to the derived LLM endpoint is protected by a **new derived Bearer token** stored under a separate Lockerless entry (`derived_credential_ref`).
5. **TellMesh** and **OQLLM** point only to `derived_credential_ref` and `service://...` — compromising or revoking downstream consumer access never leaks the source credentials.
