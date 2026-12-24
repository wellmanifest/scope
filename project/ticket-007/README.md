# Ticket 007: Check the documents and links of a project package (PE-01)

- **ID**: ticket-007
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-24

## Goal and scope

Task PE-01 (P0) from the package `Scope-Ecosystem-2026-12-24-r5.2`: normalise the projects
of a package and their portable evidence.

The proposed repository `wellmanifest/project-evidence` does not exist. The package asks to
reuse a component first, and this repository already checks a package against its tree, so
the check of documents and links is added here. Policies stay with `wellmanifest/policy-dsl`.

## Acceptance criteria

- [x] AC-01: A package in which a project lacks one of the eight documents is rejected.
- [x] AC-02: A relative link to a missing file, a missing anchor or a place outside the package is reported.
- [x] AC-03: Every problem is listed in one run, and excluded files and unchecked external links are counted.
- [x] AC-04: The check runs on the r5.2 package; its broken links are reported and are not corrected here.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 72/100 |
| Complexity | L |
| Estimated effort | 78 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
