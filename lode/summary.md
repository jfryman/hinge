---
owns: hinge, hinge policy file, risk score, risk and proof of any action, merge risk tiers, one-way door rules, identity ceilings, hinge eval, hinge backtest, hinge audit log
not-owns: a deployment's own policy file and identities -> the repo that deploys hinge; code review itself -> the review tool whose output hinge reads as evidence
---
# hinge: summary

hinge is a merge gate for repositories where agents write changes. For each
merge request or pull request it fetches the facts itself (changed paths, CI
on the head commit, infrastructure plan, approvals, review evidence), computes
a risk tier T0-T3 from a reviewed YAML policy, applies a ceiling for the
author's identity, and answers with a tier, the reasons, and a checklist of
the proof that is missing. The design goal is guardrails that hold for small
or old models: nothing depends on the author's judgement or on what the
author says about the change. It works with GitLab and GitHub and has no
other service dependency.

A door turns on a hinge: the name is a nod to one-way and two-way doors.

## Current state (2026-12, pre-release, dry run only)

| Area | State |
|---|---|
| Design | [architecture.md](architecture.md), [facts.md](facts.md), [policy.md](policy.md), [threat-model.md](threat-model.md), [decisions.md](decisions.md) |
| Policy file | strict YAML load and validation; `hinge policy check`; starter in `examples/starter/` |
| Evaluator | `internal/evaluate`: pure functions, tested (floors, weights, ceilings, counterfactual checklist, monotonic property) |
| Forge adapters | GitLab and GitHub, GET only: change, diff, CI statuses, approvals, plan comments |
| Evidence parsers | Terraform plan JSON and plan-comment text; structured review JSON |
| `hinge eval <url>` | works: dry run, text or `--json`, optional audit line |
| `hinge backtest <repo-url>` | works: evaluates merged changes, links later fixes and reverts |
| `hinge score` | works, used by nothing yet: risk 0-100 and proof F-S for any action, from a signed rule book; [score.md](score.md) |
| `hinge lookup` | works: files and checks of a merge, as facts for `hinge score` (GET only) |
| `swap-record` | tried in a lab, runs nowhere: measures a replacement itself and signs it for `hinge score --replacement`; [recorder.md](recorder.md) |
| Audit log | hash-chained JSON lines; `hinge audit verify` |
| Merging, webhooks, status posting | not built. This build cannot write to a forge |
| Releases | none yet |

## What it is not

- Not a reviewer. It never judges whether code is correct; a review tool's
  output is one kind of evidence.
- Not a deploy guard. It guards the merge (and, by approval, a plan tool's
  apply). An agent with other routes to production needs other controls.
