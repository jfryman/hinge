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
The order: lock, open the request, runner's plan, off, look, on with one run, look, off, look, alarm, second reader,
record, gate within five minutes, switch.

## What counts, and why it is hard to fake

- **Host:** SSH with a key made for this one look and a certificate that lasts minutes, for a login that can start one
  program, the *eye*. The answer has our nonce at both ends, no unknown field, nothing behind it, the right host name
  and a clock within 30 seconds; else there is no answer. So a cut answer, an old one, or a log line that looks like a
  result is nothing. The host's own certificate is checked against a CA.
- **Scorecard:** the old way is on, its last run was real, whole, fresh and had nothing to do, no unit failed, every
  unit it wants to run runs, and no row is worse than on the last card. Else the bar would be low from the start.
- **Same host, same thing:** machine id, a hash over everything the old way wants, and a short hash of each file,
  package, account and key have to be as they were on the card.
- **Nothing forgotten:** a second host, built without the old way within 30 days, is asked about every single thing
  the old way looks after on the first. Different, missing, or not comparable (a command that ran) counts as
  `unowned`, unless the settings name it with a reason. A file that differs only in the host's own name is the same.
- **Way back:** three own looks after the request was opened: off, then on with a real run newer than the first look
  and with 0 changes, then off. Off means: its lock is there, service stopped, nothing running, and neither cron, a
  unit nor its own settings could start it around the lock.
- **Plan:** exactly one open request, from the same project, on top of the target's head, whose whole difference is this
  one name taken out of one list (compared as parsed YAML), and the runner's own "no changes" on that commit. The
  status counts by the number of the account that set it. Comments don't count.
- **Who built it:** who opened it, everybody who pushed to the branch, every author and committer. Models from the
  `Agent:` lines of the commits; a commit without one has no known model, and the gate stops.
- **Alarm:** Alertmanager delivers it to the recorder, which then asks Prometheus and Alertmanager whether it rings.
- **Second reader:** a signed verdict on this commit, found in the comments, younger than all of the above. A signed
  stop outweighs a pass. Looks and alarms after the verdict don't count: the reader could not have known them.
- **Clocks:** wall clock against time passed, the book, and the `Date` of every server it asks.
- **Book:** one signed line each, every line names the one before.

## What it can't see (each one tried, each got a yes)

- Root on the host who lies: another eye, or files copied by hand onto the host that was "built" anew.
- An `Agent:` line that names the wrong model. A login for each model would show it.
- Whoever has the recorder's own login signs what he likes. Watch the signer's log: each signature has a line in the book.
- A signed record can be used twice within its five minutes. Using it once is the executor's duty.
- Whether the rows are the right ones, and whether the second reader read the proofs or only the change.

## Settings and the eye

[Example settings](../examples/recorder/settings.yaml). They say what counts, so they belong, like the areas and the
key, to the person who signs the book. Rights it needs: sign with one key, one SSH role with one forced command, a forge
token that only reads one project. [Dockerfile](../deploy/swap-record/Dockerfile): the program and an SSH client.

The eye is yours to write for your configuration manager. It reads one JSON object (`v`, `nonce`, and lists of names:
`files`, `packages`, `units`, `users`, `groups`, `keys`) and answers with `Seen` in `internal/record/host.go`. It must
never send a file's content, nor a hash of what not everybody on that host may read (the settings then need a reason, or
the file a place in a list on the host).
