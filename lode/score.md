# hinge: risk and proof for any action

`hinge eval` judges merges with four tiers and its own policy file.
`hinge score` judges **any** action (merge, apply, delete, restart, message)
with two numbers, for a checker that decides:

- **risk**, 0 to 100: how bad could it get. Points for facts, added up.
- **proof**, F D C B A S: what has been shown, as far as code can check it.

Which risk needs which proof, and every point, is read from a **rule book**
that a person signs. The program has no numbers of its own. Status: built and
tested, used by nothing yet.

## The rule, in five lines

1. Every fact has values from harmless to worst (`internal/score/facts.go`).
   Risk is the sum of their weights, 100 at most. Nothing is averaged and
   nothing is subtracted.
2. A fact that no trusted source has stated counts as its worst value. Two
   sources that differ: the worse one counts.
3. A few values are **hazards** (no way back, the last copy, new rights ...).
   Each has its own line in the book, however small the sum is.
4. Proof is counted for each part of the risk on its own: does it work, way
   back, copy, rights, someone else's thing, people, safety. Each part is a
   **ladder**: a rung holds only if every rung below it holds. The part that
   is furthest behind decides.
5. Proof never lowers risk. Only a smaller action has a smaller risk.

So ten proofs of the cheap kind are one rung, and none of them helps a delete
without a copy.

## Facts

| Fact | Values, harmless first | |
|---|---|---|
| `undo` | tried, known, slow, none | of a delete it is never stated: it follows from `loses` |
| `loses` | nothing, remade, copy, last | `remade`: code makes it again |
| `made` | new, task, agent, person, unknown | whose thing is replaced or deleted |
| `reach` | self, app, house, all | who notices a mistake; `house`: more than one app |
| `access` | none, less, names, more, judge | `names`: points to an existing key; `judge`: changes who decides |
| `leaves` | no, owner, public, people, as-person | |
| `money` | none, within, over | the limit is in the book beforehand |
| `safety` | none, comfort, guard | locks, water, heat, alarms |
| `seen` | often, seldom, first | |
| `size` | few, many, flood | from the ledger: 24 hours, all agents of one person together |
| `busy` | no, yes | somebody else is changing the same thing now |
| `unread` | no, yes | something in it could not be read |

## Where facts come from

- **Areas file** (`areas.go`, [example](../examples/score/areas.yaml)): what
  commands and paths mean. For a merge, all matching areas count, the worst
  value wins; a path in no area is `unread`. A `suspect` value is a guess
  from the text; it counts until a trusted lookup (a render, a plan) has
  settled that fact.
- **Lookups**: programs named in the areas file. They get the command and the
  asker on stdin and answer with files, facts and evidence. One that fails,
  is late or says nonsense has found nothing. `hinge lookup` is one for
  merges (files, checks on the commit).
- **Ledger** (`ledger.go`): counts what ran. In `--batch` it counts by itself;
  live, a lookup that speaks for `ledger` gives the number (`day`: how many went
  before it there in 24 hours), and the limits are those of the areas. All deletes count together,
  except of things a trusted record says were made in the same task.
- `states` names, for a fact, the only sources that are heard about it. Who
  made a thing (`made`) belongs to records: an author, a trailer, a ledger of
  runs. A search in a log finds a name also where somebody quoted it, and then
  a person's secret counts as made in the task. What no record shows stays
  unknown.
- `sources` lists who may state anything. Each lookup program names the ones it
  speaks for; what it says in the name of another is dropped. `settles` says
  whose word ends a suspicion about a fact: a log line can't stand for a render.
- `sources` is not a proof of truth: a program that is wrong is believed. See
  "What it can't do".
- Everything else is not read, least of all what the asking agent writes.

The areas file and the lookup programs belong on the machine that scores.
Whoever can write them can lower a score. So every answer names the hash of
the areas (`areas`), and a book names the areas it was signed with, in a line
of its own: `areas sha256:<hex>`, over the bytes of the file. Other areas, or a
book without that line, are an error and no score, in `--batch` too. A comment
more in the areas needs a new line in the book.

For live scoring, repeat `lookup sha256:<hex> /absolute/path` in the book
for each executable and each additional file to pin. Use the exact clean
absolute path written in `run[0]`. When any lookup matches, hinge checks
that every matching executable is listed and verifies every listed file
before starting any lookup. A mismatch, missing entry or unreadable file is
an error, with no score or lookup facts. A legacy book still runs lookups,
with one unsigned warning per live scoring request that uses them.
Batch and replacement scoring do not start lookup programs.

The digest covers the file bytes, following symlinks, not file metadata,
and is not a sandbox or an automatic dependency scan. Trust boundaries:

| Change | Result |
| --- | --- |
| Changed bytes at the executable path | Refused |
| Missing executable or different-byte symlink target | Refused |
| Executable name resolved by the process search path | Refused for pinned books: entry paths must be absolute |
| Changed named local import or interpreter | Refused if pinned; the operator must name the actual file used |
| Unlisted imports, import resolution, bytecode caches, native libraries and helper tools | Not checked; keep the runtime and its search roots trusted and read-only |
| Replacing a file or redirecting a path between verification and use | Not prevented; deploy the full installation read-only to untrusted parties |
| Changed inputs, lookup cache data, external services or working directory | Not checked; the operator owns these inputs and the invocation |
| Substituting a legacy book | Still allowed for compatibility; the caller must enforce the authenticated book it intends to use |

`score --lookup-cache /absolute/directory` supplies only
`HINGE_LOOKUP_CACHE` to each lookup in addition to the usual fixed `PATH`.
Lookup programs must honor that contract themselves. Without the flag, the
child environment is unchanged. Hinge does not create or validate cache contents.

## Evidence

Each piece names the digest of the one action it is for, its source and its
time, and most of them go stale. A second check counts only from a login
that the areas name under `checkers`, and never from the one who asks or who
wrote the change, however the name is spelled. The list, with what an agent has to do and
a rough guess of the time, is `evidence` in `facts.go`; which rung it is, is
in the book: `proof <part>.<evidence> gives A`. (A book that says it in the old
form, `weight left.<part>.<evidence> N`, is refused.) A merge whose files could
all be read has `other.exact` by that: it names each thing of others that it
touches. It says nothing about whether they work.

## There is a way through

A no names up to three things that would open the way. They are found by
scoring again with those things done, cheapest first, so they are never a
guess. Two sorts: evidence, and **turns** that make a smaller action out of a
big one: copy it first, switch it off now and delete it later, do it in one
place first, render it. If it takes more than three, the next answer names
the rest.

What `hinge eval` calls floors that "cannot be bought off", one by one:

| Floor in `eval` | Way in `score` |
|---|---|
| door: migration, destructive SQL, data delete | copy it, restore the copy and compare, a second check |
| door: backups and retention | the same; switch off first, delete later |
| door: secrets | keep the old one valid until the new one was used, then it is a delete with a way back |
| door: plan destroys or replaces | what code makes again is no loss; for data: copy and restore |
| door: release | scan the text for secrets and private names, second check |
| blast: auth | list the new rights by code, tests that what must stay forbidden is refused, second check |
| blast: the gate itself | **none**: this decides who decides |
| incomplete facts, unknown path, no plan | make it readable: split it, render it, describe the area |
| CI missing, red, or for another commit | get it green on this commit |
| edits its own CI definition | its own green doesn't count; run the checks as they were before on it |
| review with a blocker | fix it and have it checked again |
| dependency without checks | run them |
| draft, other branch | make it ready |

No program runs the old checks on such a change yet. Until somebody writes
one, that case waits for the owner.

## Interface to the checker

`hinge score --areas FILE`, one JSON object in, one out:

- in: `command` (`class`, `target`, `argv`, `preconditions`, `digest`),
  `asker` (`subject`, `owner`, ... from a verified ticket), `book` (hash),
  `text` (the book). Other fields are not read.
- out: `for`, `book`, `areas`, `at`, `risk`, `proof`, `kinds`, `opens`.

`proof` is one grade although the parts have different needs: the most that is
needed if every part has what it needs, else what the weakest part that falls
short has. A checker that compares it with the most that is wanted comes to
the same answer. An error is exit 1 and no answer: treat it as no score.

`--explain` adds the facts, the points and each part with what it needs and has,
for a log that people read. `runs` in it says whether the change touches anything
but inert files: only then has a second check something to find.

`hinge score --batch --book FILE --areas FILE` scores recorded actions, one a
line, oldest first, and fills the ledger as it goes: that is the back-test.

## What it can't do

- See what a program does inside. A command that is described as harmless and
  writes somewhere else is not caught.
- Judge whether an ordinary change is right. That is what `works` and its
  second check are for, and most changes don't need one.
- Tell whether a lookup is right. A wrong `made: task` turns the last copy of
  something into a thing that code makes again. Test lookups on recorded cases
  that were read by hand before their word counts.
- See a link or a submodule on GitHub: the file list has no modes there. On
  GitLab it is `unread`.
- Know that the target branch has moved since the checks ran. Their age it
  knows: green checks count for seven days after they ended.
- Count over a day by itself outside `--batch`: without a lookup that gives
  `day` every action counts as a flood.
- Notice slow harm below the ledger's limits: eight deletes a day, each fine.
- Know a fact that no lookup states. Then everything is the worst, and it
  asks more often than it has to. New lookups lower that, nothing else.

## How it learns

- **A yes that was wrong:** the case goes into the back-test. First choice is
  a missing fact or lookup, then a dearer weight. Any agent may propose it.
- **A needless question:** first choice is a lookup that settles the fact.
  Cheaper weights and lower floors are proposals; only the owner's signature
  on a new book makes them count.
- Every score names its book, so old scores can be compared with new ones.
- Never by itself: no weight moves because something went well a few times.
  A good record is evidence (`steady`), and it is one rung.

## Replacement (shadow only)

Run `hinge score --replacement --book book.txt --areas areas.yaml < action.json`
with trusted files and the real clock. See TestReplacement for a passing
Action. Class replacement, count one, target the service, digest the exact
plan (lowercase SHA256 hex). Use a matching command in areas, no argv,
files or free evidence. Use ordinary trusted lookups for all facts, including
ledger size. `replacement_key` is a hex Ed25519 public key. No key or
checker means no pass.

**What the areas must say first** (their hash is in the signed book, so the
builder can't change it): `replacement_key`, `checkers`, `swaps` (for each kind
of target the rows that no scorecard may lack, each `min` or `max`) and
`models` (all names of each model). A target without required rows or a model without a known name is a no.
All matching swap entries apply, and conflicting directions for a shared
row are a configuration gap. Additional rows are allowed if also measured.
Model aliases compare without case; equivalent aliases cannot name
different families.

```yaml
swaps:
  - {target: "shop/**", rows: {orders: min, errors: max}}
models: {one: [vendor/one, one-20260101], two: [vendor/two]}
```

**The recorder signs twice**, with Ed25519, base64 in JSON. `hinge score
--replacement --to-sign card|snapshot` prints the exact bytes, so it needs no Go.

1. `CardSignature`, before the new one is there: target, old, new, time and
   the card. The values are what the recorder itself measured on the old one,
   with its own clock. Lowered, dated back or taken from another service, the
   card no longer fits its signature if changed after signing. The signature
   does not independently timestamp the lock or attest the build time.
2. `Signature`, last: the whole action.

Every observation names what it was seen on (`Of`): the restore the target, the
way back the old one, the alarm the new one, the review the digest of the plan.
Old and new are lowercase names without redundant path separators or dot
segments. The recorder must still resolve real-world aliases independently.

For a local dry run, copy the example book and areas, add a replacement
command and the recorder public key, and refresh the book dates and the
`areas sha256:<hex>` line. Use RFC 3339 timestamps. In the action, put
`class`, `count`, `target`, `digest`, `at`, `asker`, and `authors` at
the top and the recorder fields under `replacement`. A `Card` entry is
an object with `Direction` and `Value`; a `Results` entry is an integer.
Use the same book and areas flags for both signing calls. Add
`CardSignature` before requesting the snapshot payload; add `Signature`
only after signing that payload. With OpenSSL, use
`pkeyutl -sign -rawin -inkey key.pem -in payload` and base64-encode its
output, not the payload. Input is one UTF-8 JSON object, at most 1 MiB;
do not repeat keys, including case variants.

The recorder fetches itself, and never takes from the builder: the build's
authors and models, the plan, the ledger, the results and the checker's
decision, each from the system that made it. Integers in fixed units.
Record is a distinct SHA256 hex of each archived observation.

A record may name the one merge it is for: `Merge` (project, request, commit, base) with `Planned`, an observation of the
new way's own plan `Of` that commit. Then both have to be whole, and the answer repeats `merge`: it is about that merge
and no other. Whoever merges pins commit and base ([recorder.md](recorder.md), "One merge").

**What the gate can't see** (`TestReplacementBelievesTheRecorder`): a bar that
was low from the start, a false build time, one machine under two names, an
author left out, a delete in the plan that nobody mentioned. There it believes
the signature. A recorder that signs what it is handed is no recorder.
One that looks for itself: [recorder.md](recorder.md).

A no names the missing proof and nothing else. Proof counts toward the book as
`exact`, `restored`, `second`, `rehearsed` (the way back) and `read-back` (the
comparison), not as `parked`: that is a week, this is five minutes. So a
thing that guards people (`safety: guard`) can't pass by this road, since the
book wants a test twin too, and the answer says "not by this road".

On a sealed rehearsal, verify exclusive fencing throughout and observe
the old instance off but startable and only the successor writing. Never
start a second production writer to supply evidence. Observe the alarm at
the receiver. Review after comparison, rollback, restore and alarm.
Restore within 30 days; other trials and review within one day, parking
and snapshot within five minutes. All after build. Inspect outcome, not
grade alone: prove/ask stop. Ordinary book requirements still apply.
This is not permission: book validity, ceilings, replay prevention, live
fencing, preconditions and post-switch readback remain executor duties.
