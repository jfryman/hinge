# hinge: the recorder of replacements

`hinge score --replacement` believes one signature ([score.md](score.md)). `swap-record` is a program that may hold
that key: it looks for itself and signs what it saw. Built for one kind of swap so far: a host leaves one
configuration manager for another. Status: tried in a lab, runs nowhere.

**It takes one word: a host's name.** No file, no number, no flag of the builder's. It changes nothing and decides
nothing: what it never saw stays empty and the gate names it; what doesn't fit together gets no signature.

| Command | When | What |
|---|---|---|
| `lock HOST` | the old way works, no request for the switch is open | measures, signs the scorecard, writes it into its book |
| `look HOST` | after each step of the way back | measures again, writes it down |
| `record HOST` | right before the switch, old way off | reads everything again, compares with its book, prints the signed action |
| `serve` | | the same three as `POST /lock/HOST` ..., and `/alarm` for Alertmanager's webhook |

Exit 0: signed. 1: no, with the reason. 2: something is broken. One at a time; the second one is told so.
The order: lock, open the request on a new branch, runner's plan, off, look, on with one run, look, off, look, alarm,
second reader, record, gate within five minutes, the merge.

## What counts, and why it is hard to fake

- **Host:** SSH with a key made for this one look and a certificate that lasts minutes, for a login that can start one
  program, the *eye*. The answer has our nonce at both ends, no unknown field, nothing behind it, the right host name
  and a clock within 30 seconds; else there is no answer. So a cut answer, an old one, or a log line that looks like a
  result is nothing. The host's own certificate is checked against a CA.
- **Scorecard:** the old way is on, its last run was real, whole, fresh and had nothing to do, no unit failed, every
  unit it wants to run runs, no row is worse than on the last card, and the machine is not one it knows by another name.
- **Same host, same thing:** machine id, a hash over everything the old way wants, and a short hash of each file,
  package, account and key have to be as they were on the card, folders that are looked after as a whole with all that
  is in them. A file that not everybody may read has no hash; its last change is noticed by time.
- **Nothing forgotten:** a second host, built without the old way within 30 days, is asked about every single thing the
  old way looks after on the first. Different, missing, one more inside such a folder, or not comparable (a command that
  ran) counts as `unowned`. An SSH key without its `from=` or `command=` is another key, an account with number 0
  another account. A file that differs only in the host's own name is the same; a package may have another version
  unless the old way pins one. The settings name exceptions, each with a reason: what may differ (`may_differ`), or
  which files or lines show what a command did (`compare`).
- **Way back:** three own looks after the request was opened: off, then on with a real run newer than the first look
  and with 0 changes, then off, and no run after that. Off means: its lock is there, service stopped, nothing running,
  and neither cron, a unit, a script one step behind them, a waiting process nor its own settings could start it.
- **Plan:** exactly one open request, from the same project, on top of the target's head. Its whole difference is one
  line, this one name, compared as text (comments aside) and as parsed YAML: two YAML readers need not agree about `no`
  or `1:30`. And the runner's own "no changes" on that commit. The status counts by the number of the account that set
  it. Comments don't count.
- **Who built it:** who opened it, everybody who pushed to the branch since it was made (a branch older than three days
  is refused), every author and committer. Models from the `Agent:` lines of the commits; a commit without one has no
  known model, and the gate stops.
- **Bell:** Alertmanager delivers it to the recorder, which then asks Prometheus and Alertmanager whether it rings. It
  has to have begun after the request was opened. It is signed as `HOST/bell`: the path works. A row with a `rule`
  shows the rest: that alert is loaded and healthy and has this host to look at.
- **Second reader:** a signed verdict on this commit, found in the comments, younger than all of the above. A signed
  stop outweighs a pass, and too many stops for one host over all requests of the last days need a person. Looks and
  alarms after the verdict don't count: the reader could not have known them.
- **Clocks:** wall clock against time passed, the book, and the `Date` of every server it asks.
- **Book:** one signed line each, every line names the one before. The last line's number and hash are a metric;
  before each command it asks Prometheus what it remembers, and a book that has lost lines is refused.
- **One merge:** the record names project, request, commit and the target's head (`Merge`), and the runner's plan of that
  commit (`Planned`). hinge repeats it in its answer. **Whoever merges pins both:** the forge refuses another commit
  (GitLab: `sha`, 409), but it merges on top of a target that has moved. So look right before, and read the merge's
  parents back right after.

## Why it is a no today

It signs only what it has seen. For a host that changes its configuration manager three sentences of the gate ask for
what nobody can see before the merge, so an honest swap gets exactly these three and no other:

| hinge asks | What can be seen, and is signed |
|---|---|
| new alone writing | the old way is off, refuses and could start. **Nobody** writes until the merge: `Writer` stays empty |
| a delivered test alarm of the new one | the bell path of this host rang (`HOST/bell`) |
| restore exactly this and compare | a twin built from code alone has everything (`HOST/rebuilt`). Nothing was restored |

**Proposal, not built in:** a line in the areas, whose hash is in the signed book, so only the owner can switch it on:

```yaml
swaps:
  - {target: "hosts/**", handover: true, rows: {...}}
```

> *For this kind the new way takes over with the merge itself. Instead of "new alone writing": the old way is off,
> refuses and could start, nobody writes, and the record names the one merge that hands over. Instead of "a test alarm
> of the new one": the bell path of the place rang within a day. Instead of "restore": a twin built from code alone
> within 30 days has everything the old way named. It proves `exact`, `seen` (the new way's own plan for that commit
> changes nothing), `second` and `rehearsed` (the way back), not `restored` and not `read-back`: that comes after the
> merge.*

With that an honest swap of risk 35 has proof B, which the example book wants. It is less proof than the words above it
ask for, which is why it is the owner's to say.

## What it can't see (each one tried, each got a yes with the proposed rule)

- Root on the host who lies: another eye, or files copied by hand onto the host that was "built" anew.
- An `Agent:` line that names the wrong model. A login for each model would show it.
- Whoever has the recorder's own login signs what he likes: card, record and book line. Watch the signer's log.
- What was put on the old host by hand and the old way never named: a cron job, a script, an account.
- A stop of the second reader that nobody put into a comment.
- Whether the rows are the right ones, whether the second reader read the proofs or only the change, and whether the new
  way will ever act: all rows are the old machine with the old way off.
- A line cut off the book before Prometheus came by for it.

A user of the host without root can't make the eye lie, but he can stop it: his own files are read as himself, and if he
freezes that, the look ends after 75 seconds without an answer.

## Settings and the eye

[Example settings](../examples/recorder/settings.yaml). They say what counts, so they belong, like the areas and the
key, to the person who signs the book. Rights it needs: sign with one key, one SSH role with one forced command, a forge
login that reads one project. On GitLab that is an **external user**, member of that project: the bot of a project access
token reads every internal project (tried on 18.6.2). Ask it from one place only: whoever may call can make it look.
[Dockerfile](../deploy/swap-record/Dockerfile): the program and an SSH client.

The eye is yours to write for your configuration manager. It reads one JSON object (`Ask` in `internal/record/host.go`)
and answers with `Seen`. It runs as root among files of others, so: read a user's file as that user, only regular files,
never through a link, up to a limit, and end by itself. It must never send a file's content, nor a hash of what not
everybody on that host may read (the settings then need a reason, or the file a place in a list on the host).
