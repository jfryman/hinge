# hinge: roadmap

Order matters: nothing writes to a forge until shadow mode has run next to
human decisions for a while.

## Next

1. **Maintainer answers** to the open questions in [decisions.md](../decisions.md).
2. **Shadow mode:** `hinge sweep` posts a commit status and one sticky comment
   (tier, reasons, checklist) on open changes. No merging. Needs a writer
   package separate from `internal/forge`, with its own token.
3. **Plan freshness:** pair the plan comment with the plan tool's commit
   status on the head commit; read plan JSON from a CI artifact.
4. **Review evidence from the forge:** read review JSON from a trusted
   account's comment or artifact, not only from `--review-json`.
5. **Track record from the audit log:** `hinge record` computes merged and
   reverted per identity and area, using the back-test's follow-up links.

## `hinge score`

- Lookups for each class of action, first the ones with the most cases: who
  made it, is there a copy, what lives only on that machine.
- A program that runs the old checks on a change that edits its checks.
- Counting since the last second check, not only for 24 hours (slow harm).
- One policy for both: `eval` reads the book too, then its tiers go.

## Then

6. **Merger:** T0 merges, T1 after the window with hold handling, approved
   T2; merge pinned to the head commit; per-identity daily budget; lock after
   N refusals.
7. **Gate approval** for apply-before-merge plan tools.
8. `hinge serve` (webhooks) and the protected-CI entry point.
9. Tighten-only per-repository overlays on a central policy.
10. Novelty from history (first change to a path); ownership from CODEOWNERS
    as a blast input; module boundaries from an architecture-check config.
11. Releases: binaries and an image, signed, with SBOM.

## Not planned

- Reading code to judge correctness. That is a reviewer's job; hinge reads
  the reviewer's result.
- Promoting an identity's ceiling automatically.
