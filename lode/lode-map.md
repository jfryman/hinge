# hinge: lode map

| File | What |
|---|---|
| [summary.md](summary.md) | what hinge is, current state (`owns:` frontmatter) |
| [terminology.md](terminology.md) | terms |
| [architecture.md](architecture.md) | enforcement: who holds which credential, entry points, the two doors (merge and apply), kill switch, audit, diagram |
| [facts.md](facts.md) | the fact model: what is fetched, from where, and what is never trusted |
| [policy.md](policy.md) | policy file format, scoring, floors, tiers, ceilings, decision output, checklist |
| [score.md](score.md) | `hinge score`: risk and proof for any action, from a signed rule book; facts, ladders, ways through, checker interface |
| [recorder.md](recorder.md) | `swap-record`: the witness of a one-for-one replacement: what it reads, why that is hard to fake, what it can't see |
| [threat-model.md](threat-model.md) | how small or old models fail, and the control for each |
| [backtest.md](backtest.md) | how to back-test a policy and read the result |
| [decisions.md](decisions.md) | decisions, references, open questions for the maintainer |
| [practices.md](practices.md) | change, test, merge, release, public-repo rules, canon |
| [plans/README.md](plans/README.md) | roadmap |
| `tmp/` | scratch, never committed |

Outside the lode: [README.md](../README.md), [CHANGELOG.md](../CHANGELOG.md),
[SECURITY.md](../SECURITY.md), [examples/starter/policy.yaml](../examples/starter/policy.yaml),
`canon/` (the maintainer's), workflows in `.github/workflows/` (`ci`, `gitleaks`, `canon-guard`).
