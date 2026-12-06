# Subactor & AI agent instructions (wellmanifest/scope)

HOME vs ADOPT: this pack is `HOME wellmanifest`, `shape domain_pack`
(normative `[domain]/[org]/[project]` project addressing, `scope://`, `service://`,
and cross-layer project-binding standard).
It does **not** HOME runtime services, credential vaults, or VM orchestrators.

Closed vocabulary:
- `HOME` wellmanifest|subactor|semcod
- `SHAPE` domain_pack|runtime_service|both
- `ADOPT` wellmanifest/new-project, wellmanifest/secrets, wellmanifest/taskand, wellmanifest/project-ssot

Fail-closed rules:
1. Never store plaintext secrets, bearer tokens, passwords, or cookies in project trees or service descriptors (`SCOPE-SECRET-001`).
2. Keep segment grammar exact across Python and JS (`<domain>` allows `[a-z0-9.-]`, `<org>/<project>/<service>` allow `[a-z0-9-]`, max 63 chars).
3. Enforce derived-service isolation: a derived service credential pointer must never reuse the source credential entry (`SCOPE-DERIVED-001`).
4. Run `python3 standard/conformance.py --all` and `python3 -m unittest discover -s tests` before claiming conformance.
