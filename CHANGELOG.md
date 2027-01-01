# Changelog

## Unreleased

- `hinge score --replacement`: a record may name its one merge (`Merge`, `Planned`); the answer repeats it.
- `swap-record`: the independent recorder that `hinge score --replacement` asks
  for. `lock`, `look`, `record` take a host's name and nothing else; it reads the
  host, the forge, the bells and the second reader itself. See `lode/recorder.md`.
- `hinge score --replacement`: the scorecard has a signature of its own, from
  before the build; the areas name the rows each kind must have (`swaps`) and
  all names of a model (`models`); every observation says what it was seen on;
  a no names only what is missing; five minutes parked no longer count as the
  week of `parked`. `--to-sign card|snapshot` prints what a recorder signs.
- `hinge score`: reads `proof <part>.<evidence> gives A` in place of
  `weight left...`; a book has to name its areas file by hash; `states` in the
  areas says who alone may state a fact; `day` from a lookup; `--explain`; green
  checks go stale after seven days. `hinge lookup`: long diffs are fetched in
  full, a binary file is unread (GitLab).
- `hinge score`: answers name the hash of the areas file; lookups are bound to their `sources`; `checkers` and
  `settles` in the areas. `hinge lookup`: a change that takes tests away or
  edits what the checks run doesn't count as green; links are not plain files
  (GitLab).
- Design in `lode/`: architecture, fact model, policy file, threat model for
  small and old models, back-testing, decisions.
- Policy file: strict YAML, validation, `hinge policy check`.
- Evaluator: floors (doors, blast, missing proof), weights, identity
  ceilings, guardrail levels, counterfactual checklist.
- GitLab and GitHub read adapters; Terraform plan JSON and plan-comment
  parsers; structured review JSON.
- `hinge eval` (dry run), `hinge backtest`, hash-chained audit log.
- `novelty` policy key: weight for a new component (several new files under
  one root).
- Back-test: stricter `fix_ref` link (fix word near the reference, or in the
  title; docs-only changes are not fixes).
- `hinge score`: risk (0 to 100) and proof (F to S) of any action, not only
  merges. All weights and needs come from a signed rule book; every no names
  what would open the way.
- `hinge lookup`: what the forge knows about a merge, as facts for a score.
- Fixed: an added line that begins with `++` was taken for a diff header, so
  content rules did not see it.
