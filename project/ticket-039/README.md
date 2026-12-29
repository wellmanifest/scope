# Ticket 039: Render the qualified domain group count in Markdown (PLF-26116)

- **ID**: ticket-039
- **Owner**: agent:codex (implementation)
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-29

## Goal and scope

PLF-26116, SESSION_EXECUTION_AUTHORIZATION, 2026-12-29. A qualified report
with one group rendered a missing count in InterSystem's catalogue review.
Use the qualifier's domain_groups count, including zero, and retain the
previous groups key as a fallback for older inputs. The qualification
decision, input report, digests and operation contract stay unchanged.

On 2026-12-29 the owner authorized this change for protected review and
merge into `main`. The independent Validator must approve the exact head.
The request excludes releases and deployment.

## Acceptance criteria

- [x] AC-01: Show native and fallback counts, preserve zero and missing values.
- [x] AC-02: Keep native qualification unchanged and pass regression and governance checks.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 52/100 |
| Complexity | M |
| Estimated effort | 51 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
