# hinge

A merge gate for repositories where agents write changes.

For each merge request or pull request, hinge fetches the facts itself
(changed paths, CI on the head commit, the infrastructure plan, approvals,
review evidence), computes a risk tier from a reviewed policy file, applies a
ceiling for the author's identity, and answers with the tier, the reasons,
and a checklist of the proof that is missing.

It is built for the case where you cannot rely on the author's judgement: a
small or old model that calls a migration "docs only", says the tests pass,
or retries until something gives. Nothing in the decision comes from what
the author says about the change.

**Status: pre-release, dry run only.** This build reads from GitLab and
GitHub and prints. It cannot merge, comment or approve.

## Tiers

| Tier | Meaning |
|---|---|
| T0 | the gate may merge now |
| T1 | the gate may merge after an objection window |
| T2 | a human approves |
| T3 | a human reviews the plan, rehearses rollback and merges |

One-way doors (migrations, data deletes, backup and retention changes,
credentials, a plan that destroys or replaces, releases) set a floor that no
amount of proof lowers. Everything else is weighed: kind of file, blast
radius, size, module boundaries, new dependencies, stale guidance, minus the
proof present. Each identity has a ceiling; `propose` means the gate never
merges for it.

## Try it

```
go install github.com/jfryman/hinge/cmd/hinge@latest
export GITLAB_TOKEN=...   # or GITHUB_TOKEN; read access is enough
hinge policy check examples/starter/policy.yaml
hinge eval --policy examples/starter/policy.yaml https://gitlab.example/group/app/-/merge_requests/42
```

```
hinge eval (dry run: nothing is merged)
change:    gitlab group/app!42  "Add invoice export"
author:    agent-mid -> identity agent-mid, ceiling T0
head:      3f9c2ab81d07  CI failed (5 checks)  guardrails solid  files 3
tier:      T3  (risk T3, score 15)
action:    human_only
reasons:
  +15              kind                   heaviest kind of file changed is code (kinds: code)
  info             score                  score 15 gives T1 (T0 up to 10, T1 up to 30)
  floor T3         door:schema-migration  one-way door (schema): internal/billing/migrations/0007.sql
  floor T2         ci                     CI is failed for head 3f9c2ab8
checklist:
  [agent] ci: CI is failed for head 3f9c2ab8. Get a passing pipeline on this exact commit; a claim that tests pass is not read.
          run:   make fmt && make lint && make test
  [agent] split:schema-migration: These files match the one-way door "schema-migration" and need a human whatever else is in the change. Move these files to their own change so the rest can be judged without them.  (risk would be T2)
          files: internal/billing/migrations/0007.sql
  [human] door:schema-migration: One-way door "schema-migration": A migration that has run cannot be un-run by reverting the commit. Before approving, check: a tested down-migration or restore, and a backup taken after the last write.
  [human] t3: T3: a human reviews the plan, records a rollback rehearsal and merges. The gate never merges T3.
```

Before trusting a policy, run it over what already merged:

```
hinge backtest --policy policy.yaml --since 720h --out result.jsonl https://gitlab.example/group/app
```

## Any action, not only merges

`hinge score` gives a checker two numbers for a delete, an apply, a restart
or a message: risk (0 to 100) and proof (F to S). The points, and which risk
needs which proof, are lines of a rule book that a person signs. A no always
says what would open the way. Design: [score](lode/score.md); try it with
[examples/score](examples/score).

## Design

The design lives in [`lode/`](lode/lode-map.md):
[architecture](lode/architecture.md) (who holds which credential),
[fact model](lode/facts.md), [policy file](lode/policy.md),
[threat model for small and old models](lode/threat-model.md),
[back-testing](lode/backtest.md), [decisions](lode/decisions.md).

## License

MIT
