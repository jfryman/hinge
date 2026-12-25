# hinge: decisions

## Decided

| # | Decision | Why |
|---|---|---|
| D1 | **Floors plus additive weights**, not one multiplied score | A single score lets enough proof buy off a migration. Floors cannot be traded; weights stay small integers that read as sentences ("+25 manifests, -6 tests"). `TestMonotonic` checks that adding a file never lowers the tier unless the file is itself proof |
| D2 | **Facts are fetched by the gate.** The title, description, labels and author comments are not evidence | The goal is guardrails for models that misjudge their own work. One named claim is read (`confirm_trailer`); it is worth a few points and is shown as a claim |
| D3 | **Unknown means worst case** | Unknown path = code; unknown author = propose-only; unknown plan action = destroy; truncated diff = T2; error = no decision |
| D4 | **Two numbers:** the risk tier is about the change, the ceiling is about the author | A propose-only model's docs fix is still a T0 change: the reviewer sees that it is low risk and the gate still does not merge it. Mixing the two would hide both |
| D5 | **Only humans approve, and only humans hold T2.** T3 is nobody's ceiling | Enforced in the policy loader, so a policy cannot be written that lets agents approve each other |
| D6 | **Humans are the top tier, not a risk** | Grammel's article (below) advises avoiding manual changes so agents see a consistent repository. hinge keeps humans as the final authority: they approve T2, merge T3, keep break-glass merge rights, and own the policy. A human change is still evaluated and logged, so the record stays whole |
| D7 | **Repo guardrail strength is an input** (`guardrails`, `needs_guardrails`) | From Grammel's frame: a repository steers agents through its codebase, its guidance and its guardrails. A model may self-merge only where the repo's own checks can catch its mistakes. The CI run on the head commit is the evidence that checks ran; what ran on the author's machine is not asked |
| D8 | **Guidance co-evolves** (`guidance.rules`) | Stale agent instructions and docs mislead the next model. Touching an area without its guidance is a missing-proof item |
| D9 | **Module boundaries and contracts feed blast radius** (`modules`) | Staying in one module is cheap to reason about; crossing boundaries or changing a public contract is not |
| D10 | **A new dependency is an explicit risk bump**, and can require advisory and licence checks | Outside code enters without anyone here having read it |
| D11 | **The checklist is counterfactual and runnable** | Each item is re-evaluated as if fixed, and carries the repo's own command. A small model needs "run this, fix that file", not a principle |
| D12 | **Decisions are pinned** to the head commit and the policy hash | Closes the push-after-verdict gap, and makes every decision reproducible |
| D13 | **The reader cannot write.** `internal/forge` sends only GET and refuses URLs outside its API base; the merger will be a separate package and credential | The component that reads untrusted change content never holds the dangerous token |
| D14 | **Plain docs are inert; guidance is not** | A note about backups is not a backup change. A file that steers agents changes what agents do, so it is weighed |
| D15 | **No dependency on any tracker or dashboard.** Consumers read the JSON and the audit log | Usable anywhere a forge is |
| D16 | **Not a reviewer** | hinge does not judge correctness. Review tools are evidence with a small credit and a hard floor on blockers |
| D17 | **Back-test, then shadow, then enforce** | A gate people have not seen agree with them will be bypassed or resented |
| D18 | Dependencies: standard library, `gopkg.in/yaml.v3`, OpenTelemetry (off unless `OTEL_*` is set) | Same shape as the maintainer's other tools |
| D19 | Glob matching is a small local function (`*`, `?`, `**`; a pattern without a slash matches the base name anywhere) | Avoids a dependency; behaviour is in `TestMatch` |
| D20 | **Novelty is counted from new files in the change** (`novelty`) | A first back-test over about 970 merged changes in one environment showed where a low tier was wrong most often: brand-new components, which needed a fix within hours far more than edits to existing ones. Counting new files under a component root needs no history and is monotonic |
| D21 | **The back-test links a fix only when the fix word and the reference share a line, or the title says fix** | The first run linked changelogs and "step 2 of !N" notes as fixes. Loose links make every tier look bad and hide the real misses |
| D22 | **`hinge score`: two scales instead of one tier, for any action.** Risk from facts, proof from evidence; proof never lowers risk | The maintainer asked for a scale with room, and for deletes and applies as well as merges. One number that proof can lower hides how bad a thing could get |
| D23 | **Proof is a ladder for each part of the risk; the weakest part decides** | Otherwise cheap proofs add up to a pass for a dangerous action |
| D24 | **Every floor has a way through except the one about who decides** | "There should be ways that a PR can always get past an approval bar without me." A way is found by scoring again, so it is known to work |
| D25 | **Weights and needs live in a rule book that a person signs; what paths and commands mean lives in the areas file** | The numbers are policy and his. The areas are knowledge about places and change often; they need protection, not a signature for each line |
| D26 | **The answer names the hash of the areas, and a book can pin it; lookups speak for their own sources; a second check comes from a named login** | An independent check of the score got through at each of these places: one edited line in the areas made a delete free under the same signed book, a lookup could speak as any source, and "helper" counted as somebody else than "agent:helper" |
| D27 | **A book has to name its areas, and the areas say who alone may state a fact (`states`)** | With the line left out, D26 was a choice of whoever wrote the book. And a word search in a log took a secret that a person had typed for one the agent had made, because the agent had quoted the command: its delete needed no second check. Who made a thing comes from a record or stays unknown |
| D28 | **The recorder of a replacement is a program of its own that takes a host's name and nothing else** | A recorder that signs what it is handed is no recorder: with a valid signature seven tricks got a yes. It records and refuses to sign what doesn't fit; the judging stays in `hinge score`, so nobody both sees and decides |
| D29 | **The recorder leaves empty what nobody could see, also when the gate then says no to an honest swap** | Its first version signed "the new one writes" and "restored" as constants. A signature under a sentence that nobody saw makes all others worth less. If the gate asks for too much, the rule is changed in the open, by the owner |

## Open questions for the maintainer

Each has a recommendation; hinge is built so either answer fits.

1. **How does the gate know which model wrote a change?**
   A. One forge account per ceiling class (`agent-frontier`, `agent-mid`,
   `agent-small`); the runtime for each class only ever holds its own token.
   B. One agent account; the harness signs an attestation naming the model.
   *Recommended: A.* It needs nothing new and the forge enforces it.
2. **Where does the policy live?**
   A. One central policy repository that hinge reads; repositories cannot
   loosen it. B. A `.hinge.yaml` in each repository, read from the default
   branch. *Recommended: A*, with tighten-only per-repo overlays later.
3. **Who merges T3?**
   A. Humans, with their own rights; hinge never merges T3.
   B. hinge, after two approvals and a recorded rollback rehearsal.
   *Recommended: A.*
4. **Repositories whose plan tool applies before the merge:**
   A. Keep that flow; hinge's approval becomes the approval the tool
   requires (gate approves T0/T1, a human T2 and up).
   B. Change those repositories to apply after merge.
   *Recommended: A.*
5. **First live step:**
   A. Shadow mode everywhere (status and comment only), compare for two
   weeks, then enforce. B. Enforce at once, for docs-only T0 only.
   *Recommended: A.*

## References

- Lars Grammel, "Optimizing Repositories for Coding Agents" (X article,
  <https://x.com/lgrammel/status/2130963806859796921>). Its frame of
  codebase, guidance and guardrails is the source of D7-D11. This design
  works from the maintainer's summary of the article, not a full reading.
  Where hinge differs is D6.
- One-way and two-way doors: the common name for irreversible and reversible
  decisions; hinge's `doors` are the irreversible kind.
- Structured review flows with "rank-up moves" (review tools that return a
  recommendation, findings by severity and what would improve the rating)
  are the model for the checklist and the shape `internal/review` reads.
