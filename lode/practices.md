# hinge: practices

## Changing code

- Go, module `github.com/jfryman/hinge`. Standard library first; each new
  dependency needs a line in [decisions.md](decisions.md).
- Layout: `cmd/hinge` (main), `internal/cli`, `internal/policy` (file format),
  `internal/facts` (data), `internal/evaluate` (pure decision), `internal/forge`
  (GitLab and GitHub, GET only), `internal/tfplan`, `internal/review`,
  `internal/record` (the witness of replacements, with `cmd/swap-record`: a program of its own, it never runs inside
  hinge), `internal/audit`, `internal/telemetry` (off unless `OTEL_*` is set).
- `internal/evaluate` stays pure: no I/O, no clock, no globals. Everything it
  needs arrives in `facts.Change` and `policy.Policy`.
- `internal/forge` only sends GET. Its tests fail on any other method. Code
  that writes to a forge (merge, status, comment) goes in a separate package
  with its own credential.
- Unknown means worst case: an unknown path is code, an unknown author is
  propose-only, an unknown plan action is a destroy, a truncated diff is T2,
  an error is no decision.
- A new policy key needs: the struct field, validation, a line in the starter
  policy, a test, and [policy.md](policy.md), in one commit.
- Update the lode in the same commit as the change.

## Testing

- `gofmt -l .` prints nothing; `go vet ./...`; `go test -race ./...`.
- Evaluator changes keep these tests passing, and add a case to them when
  the rule is new: docs-only is T0; a migration is T2 or higher with every
  proof present; a plan with a destroy is T2 or higher; missing CI caps;
  propose-only is never merge-eligible; the refusal checklist content;
  `TestMonotonic` (adding a file never lowers the risk tier unless the file
  is itself proof; removing CI never lowers it).
- A policy change is tested by a back-test before it is enforced
  ([backtest.md](backtest.md)).

## Public repo rules

- No environment-specific hostnames, IPs, paths, account ids or organisation
  names in code, defaults, tests, docs or commit messages. Examples use
  made-up names (`gitlab.example`, `agent-mid`, `alice`).
- A deployment's policy file, identities and back-test results live in the
  deploying repo, not here.
- Check before pushing:
  `grep -rniE "<your org and host patterns>" --exclude-dir=.git .`

## Merging

- PRs to `main` on GitHub; CI green; the maintainer reviews `canon/` changes
  (CODEOWNERS).

## Releasing (not yet: no tags until shadow mode works end to end)

1. A PR bumps `CHANGELOG.md` (`## [X.Y.Z] - date`). Merge it.
2. Annotated, signed tag on the merge commit: `git tag -s vX.Y.Z -m "hinge X.Y.Z"`, push it.
3. A release workflow (to add) builds static binaries and a multi-arch image
   `ghcr.io/jfryman/hinge:vX.Y.Z` with SBOM and provenance.
4. `gh release create vX.Y.Z --notes-file <changelog section>`.

## Canon
- `canon/` holds the maintainer's design docs, requirements and decisions; code + lode derive from it.
  Agents read and cite it, never edit it. enforced-by: CI `canon-guard` + CODEOWNERS `/canon/ @jfryman`.
  Conflict with canon: quote it in an issue/PR comment, the maintainer edits.
