# Ticket 002: Adopt native ticket tooling from new-project v0.20.183

- **ID**: ticket-002
- **Origin**: Planfile `NP-098` (https://github.com/wellmanifest/new-project/issues/824)
- **Owner**: agent:antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-22

## Goal and scope

Migrate `wellmanifest/scope` from the minimal legacy Wellman baseline scaffold (`profile:baseline` `0.23.5`) to the published `wellmanifest/new-project` `v0.20.183` (`4aa1e46cde7cfbb7bbb76f6a48717d3164cee8c5`) native governance contract, installing `./project/new-ticket.sh`, `./project/governance-check.sh`, `.github/workflows/new-project-governance.yml`, `.github/workflows/new-project-branch-hygiene.yml`, `.governance/manifest.lock.json`, and `project/TICKETS.md`, while preserving both historical merged worktrees without mutating them.

## Acceptance criteria

- [x] AC-01: `create_adoption_lock.py --check` reports `up-to-date wellmanifest/new-project 0.20.183 at 4aa1e46cde7cfbb7bbb76f6a48717d3164cee8c5`.
- [x] AC-02: `./project/new-ticket.sh` allocated this canonical worktree (`ticket-002`) with preserved historical worktrees untouched (`ticket-001` and `registry-dsl--verify-registry-compat`).
- [x] AC-03: `./project/governance-check.sh` passes cleanly on the delivery branch (`GOV-PASS`).
- [x] AC-04: `wellman check` no longer reports `GOV-LOCK-MISSING`, `GOV-PLANFILE-SYNC-001`, or `GOV-WORKTREE-001` issues caused by missing native governance files.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.
