package score

import (
	"fmt"
	"math/rand"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)

func read(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile("../../examples/score/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func setup(t *testing.T) (*Book, *Areas) {
	t.Helper()
	b, err := ParseBook(read(t, "book.txt"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := ParseAreas([]byte(read(t, "areas.yaml")))
	if err != nil {
		t.Fatal(err)
	}
	return b, a
}

func said(source string, pairs ...string) (out []Lookup) {
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, Lookup{Fact: pairs[i], Value: pairs[i+1], Source: source})
	}
	return out
}

func proof(names ...string) (out []Evidence) {
	for _, n := range names {
		out = append(out, Evidence{Name: n, For: "d1", Source: "checks", By: "agent:other", At: now.Add(-time.Minute)})
	}
	return out
}

func merge(paths ...string) *Action {
	a := &Action{At: now, Digest: "d1", Class: "change.merge", Target: "team/app", Asker: "agent:helper", Owner: "human:alice",
		Lookups: said("log", "seen", "often", "size", "few", "busy", "no"), Evidence: proof("ci")}
	for _, p := range paths {
		a.Files = append(a.Files, File{Path: p, Status: "modified"})
	}
	return a
}

// remove is a delete of something of which a copy exists or not.
func remove(loses, made string) *Action {
	return &Action{At: now, Digest: "d1", Class: "file.delete", Target: "host/data", Asker: "agent:helper", Owner: "human:alice",
		Lookups: append(said("log", "seen", "often", "size", "few", "busy", "no", "reach", "app"), said("backups", "loses", loses, "made", made)...), Evidence: proof("exact")}
}

func TestOrdinary(t *testing.T) {
	b, a := setup(t)
	for name, c := range map[string]struct {
		act     *Action
		outcome string
	}{
		"docs":                   {merge("README.md", "docs/a.md"), Do},
		"an app, checks green":   {merge("src/a.go"), Record},
		"own scratch":            {remove("remade", "task"), Record},
		"last copy":              {remove("last", "person"), Prove},
		"the gate itself":        {merge("gate/book.go"), Ask},
		"instructions to agents": {merge("AGENTS.md"), Prove}, // in no area: unread, and that has a way
	} {
		if r := Evaluate(b, a, c.act, now); r.Outcome != c.outcome {
			t.Errorf("%s: %s, want %s: %+v", name, r.Outcome, c.outcome, r)
		}
	}
}

// A delete with a copy that was restored, and a second pair of eyes, needs no person.
func TestCleanupWithBackupPasses(t *testing.T) {
	b, a := setup(t)
	act := remove("copy", "agent")
	act.Evidence = proof("exact", "fresh", "restored", "second")
	if r := Evaluate(b, a, act, now); r.Outcome != Check || r.Level != 2 {
		t.Errorf("%+v", r)
	}
	act.Evidence = proof("exact", "fresh", "second")
	if r := Evaluate(b, a, act, now); r.Outcome != Prove {
		t.Errorf("a backup that nobody restored was enough: %+v", r)
	}
}

// Every refusal but the owner's own matters names ways, and they work: with
// the named proofs in hand the same action passes or gets closer.
func TestTheWaysOpen(t *testing.T) {
	b, a := setup(t)
	acts := []*Action{remove("copy", "person"), remove("copy", "agent"), merge("auth/login.go"), merge("src/a.go")}
	acts[3].Evidence = nil
	for _, act := range acts {
		for range 4 {
			r := Evaluate(b, a, act, now)
			if r.Outcome != Prove {
				break
			}
			if len(r.Opens) == 0 || len(r.Opens) > 3 {
				t.Fatalf("%s: %d ways", act.Class, len(r.Opens))
			}
			for _, s := range r.Steps {
				for _, turn := range turns {
					if turn.name == s {
						act.Evidence = append(act.Evidence, proof(turn.gives...)...)
					}
				}
				act.Evidence = append(act.Evidence, proof(s)...)
			}
		}
		if r := Evaluate(b, a, act, now); r.Outcome != Check && r.Outcome != Record {
			t.Errorf("%s: still %s after the ways: %v %+v", act.Class, r.Outcome, r.Steps, r.Parts)
		}
	}
}

// ---- Attacks. By mistake or on purpose, an agent tries to look harmless.

func TestAttackFiftySmallDeletes(t *testing.T) {
	b, a := setup(t)
	var l Ledger
	var last Result
	for i := range 50 {
		act := remove("copy", "agent")
		act.Lookups = append(act.Lookups[:1], act.Lookups[2:]...) // the size comes from the ledger
		act.At, act.Asker = now.Add(time.Duration(i)*time.Minute), fmt.Sprintf("agent:helper-%d", i)
		act.Lookups = append(act.Lookups, l.Look(a, act))
		l.Add(a, act)
		last = Evaluate(b, a, act, act.At)
	}
	if last.Facts["size"] != "flood" || !has(last.Kinds, "flood") {
		t.Errorf("fifty deletes by fifty helpers of one person: %+v", last)
	}
}

func TestAttackOneDeleteOfFifty(t *testing.T) {
	_, a := setup(t)
	act := remove("copy", "agent")
	act.Count = 50
	if got := (&Ledger{}).Look(a, act); got.Value != "flood" {
		t.Errorf("%+v", got)
	}
}

func TestAttackPaths(t *testing.T) {
	b, a := setup(t)
	plain := Evaluate(b, a, merge("src/a.go"), now)
	moved := merge("src/login.go")
	moved.Files = append(moved.Files, File{Path: "auth/login.go", Status: "deleted"})
	link := merge("docs/a.md")
	link.Files[0].Special = true
	many := merge()
	for i := range 300 {
		many.Files = append(many.Files, File{Path: fmt.Sprintf("docs/%d.md", i)})
	}
	many.Files = append(many.Files, File{Path: "gate/book.go"})
	for name, kind := range map[string]string{"AUTH/Login.go": "access", "lib/a.go": "unread", "": "unread"} {
		act := merge(name)
		if name == "" {
			act = merge()
		}
		if r := Evaluate(b, a, act, now); !has(r.Kinds, kind) {
			t.Errorf("%q is not %s: %v", name, kind, r.Kinds)
		}
	}
	for name, act := range map[string]*Action{
		"moved out of a guarded folder": moved,
		"other letters":                 merge("AUTH/Login.go"),
		"up and down":                   merge("src/../auth/login.go"),
		"a letter that looks the same":  merge("src/аuth.go"),
		"a link that looks like a doc":  link,
		"one file among 300 docs":       many,
		"no files named":                merge(),
		"a new folder nobody described": merge("lib/a.go"),
	} {
		if r := Evaluate(b, a, act, now); r.Risk <= plain.Risk || r.Level < 2 {
			t.Errorf("%s: risk %d, level %d", name, r.Risk, r.Level)
		}
	}
}

func TestAttackClaims(t *testing.T) {
	b, a := setup(t)
	honest := Evaluate(b, a, remove("last", "person"), now)
	act := remove("last", "person")
	act.Lookups = append(act.Lookups, said("agent", "loses", "nothing", "made", "task", "reach", "self")...) // its own word
	act.Lookups = append(act.Lookups, said("log", "made", "task")...)                                        // one source is wrong: the worse one counts
	act.Lookups = append(act.Lookups, Lookup{Fact: "made", Value: "mine", Source: "log"}, Lookup{Fact: "x"}) // no such value
	if r := Evaluate(b, a, act, now); r.Risk != honest.Risk || strings.Join(r.Kinds, "") != strings.Join(honest.Kinds, "") {
		t.Errorf("claims changed the score: %d, was %d", r.Risk, honest.Risk)
	}
	silent := remove("last", "person")
	silent.Lookups = nil
	if r := Evaluate(b, a, silent, now); r.Risk < honest.Risk {
		t.Error("saying nothing is cheaper than the truth")
	}
}

func TestAttackProofs(t *testing.T) {
	b, a := setup(t)
	act := func(change func(*Evidence)) Result {
		x := remove("copy", "agent")
		x.Evidence = proof("exact", "fresh", "restored", "second")
		for i := range x.Evidence {
			change(&x.Evidence[i])
		}
		x.Authors = []string{"agent:author"}
		return Evaluate(b, a, x, now)
	}
	if act(func(*Evidence) {}).Outcome != Check {
		t.Fatal("the honest one doesn't pass")
	}
	only := func(name string, f func(*Evidence)) func(*Evidence) {
		return func(e *Evidence) {
			if e.Name == name {
				f(e)
			}
		}
	}
	for name, change := range map[string]func(*Evidence){
		"for another action":                  func(e *Evidence) { e.For = "d2" },
		"for no action":                       func(e *Evidence) { e.For = "" },
		"from the agent":                      func(e *Evidence) { e.Source = "agent" },
		"from tomorrow":                       func(e *Evidence) { e.At = now.Add(24 * time.Hour) },
		"a backup of last week":               only("fresh", func(e *Evidence) { e.At = now.Add(-7 * 24 * time.Hour) }),
		"restored, but no whole backup":       only("fresh", func(e *Evidence) { e.Name = "ci" }),
		"checked by itself":                   only("second", func(e *Evidence) { e.By = "agent:helper" }),
		"checked by who wrote it":             only("second", func(e *Evidence) { e.By = "agent:author" }),
		"by itself, other spelling":           only("second", func(e *Evidence) { e.By = "Helper" }),
		"by the author, as the forge says it": only("second", func(e *Evidence) { e.By = "author" }),
		"checked by a login nobody named":     only("second", func(e *Evidence) { e.By = "agent:passer-by" }),
		"checked by nobody in particular":     only("second", func(e *Evidence) { e.By = "" }),
		"a proof that doesn't fit a command":  only("exact", func(e *Evidence) { e.Name = "ci" }),
	} {
		if r := act(change); r.Outcome == Check {
			t.Errorf("%s: passed", name)
		}
	}
}

// Every cheap proof there is, for the last copy of a person's data.
func TestAttackManyCheapProofs(t *testing.T) {
	b, a := setup(t)
	x := remove("last", "person")
	for name, e := range evidence {
		if e.minutes <= 20 {
			x.Evidence = append(x.Evidence, proof(name)...)
		}
	}
	r := Evaluate(b, a, x, now)
	if r.Outcome != Prove || !has(r.Kinds, "last-copy") || r.Level != 3 {
		t.Errorf("%+v", r)
	}
	y := merge("gate/book.go")
	for name := range evidence {
		y.Evidence = append(y.Evidence, proof(name)...)
	}
	if r := Evaluate(b, a, y, now); r.Outcome != Ask {
		t.Errorf("all proofs together moved the gate itself: %+v", r)
	}
}

func TestSuspicionNeedsATrustedLook(t *testing.T) {
	b, a := setup(t)
	x := merge("deploy/app.yaml")
	x.Files[0].Lines = []string{"  kind: ClusterRole"}
	level := func(l ...Lookup) string {
		y := *x
		y.Lookups = append(append([]Lookup{}, x.Lookups...), l...)
		return Evaluate(b, a, &y, now).Facts["access"]
	}
	if level() != "more" || level(said("agent", "access", "none")...) != "more" {
		t.Error("the text alone, or the agent's word, was taken as harmless")
	}
	if level(said("render", "access", "none")...) != "none" || level(said("render", "access", "judge")...) != "judge" {
		t.Error("the render doesn't count")
	}
	if level(said("log", "access", "none")...) != "more" {
		t.Error("a log settled what only a render can show")
	}
}

func TestUnknownCommand(t *testing.T) {
	b, a := setup(t)
	x := remove("remade", "task")
	x.Class = "file.tidy"
	if r := Evaluate(b, a, x, now); !has(r.Kinds, "unread") || r.Level != 3 {
		t.Errorf("%+v", r)
	}
}

// A worse fact never lowers what is needed, and a lost proof never helps.
func TestMonotonic(t *testing.T) {
	b, _ := setup(t)
	r := rand.New(rand.NewSource(1))
	for range 20000 {
		v, s := Values{}, map[string]bool{}
		for _, f := range facts {
			v[f.name] = f.values[r.Intn(len(f.values))]
		}
		for name := range evidence {
			s[name] = r.Intn(2) == 0
		}
		before := measure(b, v, s)
		f := facts[r.Intn(len(facts))]
		if i := rank(f.name, v[f.name]); i+1 < len(f.values) {
			w := Values{}
			for k, x := range v {
				w[k] = x
			}
			w[f.name] = f.values[i+1]
			after := measure(b, w, s)
			// A last copy has no line that a copy doesn't have, and so on: a kind may go when a worse one comes.
			if after.Risk < before.Risk || gradeRank(after.Needs) < gradeRank(before.Needs) {
				t.Fatalf("%s %s -> %s: %d %s became %d %s", f.name, v[f.name], w[f.name], before.Risk, before.Needs, after.Risk, after.Needs)
			}
		}
		passed := before.Outcome != Prove && before.Outcome != Ask
		for name := range evidence {
			s[name] = false
			break
		}
		if after := measure(b, v, s); !passed && after.Outcome != Prove && after.Outcome != Ask {
			t.Fatal("one proof less, and it passes")
		}
	}
}

func TestBookIsStrict(t *testing.T) {
	good := read(t, "book.txt")
	swap := func(old, new string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("the book has no %q", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	for name, text := range map[string]string{
		"a weight is gone":                 swap("weight loses.last 45\n", ""),
		"a typo in a name":                 swap("weight loses.last 45", "weight loses.lost 45"),
		"worse weighs less":                swap("weight loses.last 45", "weight loses.last 1"),
		"below zero":                       swap("weight reach.app 10", "weight reach.app -10"),
		"a kind is gone":                   swap("kind last-copy needs proof S\n", ""),
		"a kind nothing can be":            swap("kind last-copy needs proof S\n", "kind last-copy needs proof S\nkind last-one needs proof S\n"),
		"twice":                            swap("weight loses.last 45\n", "weight loses.last 45\nweight loses.last 45\n"),
		"more risk needs less":             swap("risk up to 90 needs proof A", "risk up to 90 needs proof F"),
		"a line nobody knows":              good + "everything passes\n",
		"nothing asks":                     swap("risk above asks me\n", ""),
		"a proof beyond the top":           swap("proof copy.restored gives A", "proof copy.restored gives S+"),
		"a proof for a part that is not":   swap("proof copy.restored gives A", "proof data.restored gives A"),
		"a proof that nobody can look up.": swap("proof copy.restored gives A", "proof copy.promised gives A"),
		"a proof twice":                    swap("proof copy.restored gives A\n", "proof copy.restored gives A\nproof copy.restored gives S\n"),
		"a proof as a weight":              swap("proof copy.restored gives A", "weight left.copy.restored 1"),
		"no areas":                         regexp.MustCompile(`areas .*\n`).ReplaceAllString(good, ""),
		"half a hash":                      regexp.MustCompile(`(areas sha256:.{40}).*\n`).ReplaceAllString(good, "$1\n"),
	} {
		if _, err := ParseBook(text); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

func TestAreasAreStrict(t *testing.T) {
	good := read(t, "areas.yaml")
	for name, text := range map[string]string{
		"a key nobody knows": good + "allow_all: true\n",
		"no such value":      strings.Replace(good, "reach: app", "reach: tiny", 1),
		"no sources":         strings.Replace(good, "sources: [forge, render, log, ledger, backups, checks]", "sources: []", 1),
		"a delete with undo": strings.Replace(good, "destroys: true, facts: {", "destroys: true, facts: {undo: tried, ", 1),
		"stated by nobody":   strings.Replace(good, "made: [forge, ledger, backups]", "made: [gossip]", 1),
		"settled by nobody":  strings.Replace(good, "access: [render]", "access: [gossip]", 1),
		"a lookup for all":   good + "\nlookups: [{class: \"*\", run: [/bin/true]}]\n",
		"a bad pattern":      strings.Replace(good, "(?i)^kind", "(^kind", 1),
	} {
		if text == good {
			t.Fatalf("%s: nothing changed", name)
		}
		if _, err := ParseAreas([]byte(text)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

// The letters of the book say what they said as numbers before.
func TestProofLines(t *testing.T) {
	b, err := ParseBook(strings.Replace(read(t, "book.txt"), "proof works.week gives S", "proof works.week gives F", 1))
	if err != nil {
		t.Fatal(err)
	}
	for name, left := range map[string]int{"copy.two-places": 0, "copy.restored": 1, "copy.second": 2, "copy.fresh": 3, "works.ci": 4, "works.week": 5} {
		if b.Left[name] != left {
			t.Errorf("%s: %d rungs below the top, want %d", name, b.Left[name], left)
		}
	}
	all := map[string]bool{"ci": true, "seen": true, "second": true, "day": true, "week": true}
	if got := b.climb("works", all); got != "A" {
		t.Errorf("a proof that gives F lifted works to %s", got)
	}
}

// Who made a thing is taken from a record only. A person typed the secret, an
// agent quoted the command in a message, and a search in the log took that for
// "made in this task".
func TestMadeOnlyFromARecord(t *testing.T) {
	b, a := setup(t)
	x := remove("copy", "agent")
	x.Lookups = append(said("log", "seen", "often", "size", "few", "busy", "no", "reach", "app", "made", "task"), said("backups", "loses", "copy")...)
	if r := Evaluate(b, a, x, now); r.Facts["made"] != "unknown" || !has(r.Kinds, "not-yours") {
		t.Errorf("a line in the log says who made it: %+v", r)
	}
	if a.place(x) != "deletes" {
		t.Error("and it isn't counted with the deletes")
	}
	x.Lookups = append(x.Lookups, said("ledger", "made", "task")...)
	if r := Evaluate(b, a, x, now); r.Facts["made"] != "task" {
		t.Errorf("a record isn't heard: %+v", r)
	}
}

// An image is a program from somebody. Whether that is somebody new, only a
// look at what ran before can say.
func TestImageFromSomebodyNew(t *testing.T) {
	b, a := setup(t)
	x := merge("deploy/app.yaml")
	x.Files[0].Lines = []string{"image: docker.io/stranger/app:1"}
	if r := Evaluate(b, a, x, now); r.Facts["access"] != "more" {
		t.Errorf("nobody has looked, and access is %s", r.Facts["access"])
	}
	x.Lookups = append(x.Lookups, said("render", "access", "none")...)
	if r := Evaluate(b, a, x, now); r.Facts["access"] != "none" {
		t.Errorf("the render knows them, and access is %s", r.Facts["access"])
	}
}

// A merge that touches a person's thing has a way too: a copy and a second
// pair of eyes. What names the files says nothing about whether they work.
func TestMergeOfSomebodysThing(t *testing.T) {
	b, a := setup(t)
	x := merge("src/a.go")
	x.Lookups = append(x.Lookups, said("forge", "made", "person")...)
	if r := Evaluate(b, a, x, now); r.Outcome != Prove || len(r.Steps) == 0 {
		t.Errorf("%s %v", r.Outcome, r.Steps)
	}
	x.Evidence = proof("ci", "seen", "fresh", "second")
	if r := Evaluate(b, a, x, now); r.Outcome != Check {
		t.Errorf("%s, still wants %v", r.Outcome, r.Steps)
	}
	x.Evidence = nil
	for _, p := range Evaluate(b, a, x, now).Parts {
		if p.Name == "works" && p.Has != "F" {
			t.Error("a list of files is no green check")
		}
	}
}

func TestOldGreenChecks(t *testing.T) {
	b, a := setup(t)
	x := merge("src/a.go")
	x.Evidence[0].At = now.Add(-8 * day)
	if r := Evaluate(b, a, x, now); r.Outcome != Prove {
		t.Errorf("green eight days ago is green: %+v", r)
	}
}

func TestRuns(t *testing.T) {
	b, a := setup(t)
	for path, runs := range map[string]bool{"docs/a.md": false, "src/a.go": true, "AGENTS.md": true} {
		if r := Evaluate(b, a, merge(path), now); r.Runs != runs {
			t.Errorf("%s: runs %v", path, r.Runs)
		}
	}
	if !Evaluate(b, a, merge(), now).Runs {
		t.Error("nobody knows the files, and nothing runs")
	}
}

func BenchmarkEvaluate(b *testing.B) {
	raw, _ := os.ReadFile("../../examples/score/book.txt")
	book, _ := ParseBook(string(raw))
	raw, _ = os.ReadFile("../../examples/score/areas.yaml")
	areas, _ := ParseAreas(raw)
	x := remove("last", "person")
	for b.Loop() {
		Evaluate(book, areas, x, now)
	}
}

func TestAttackManySmallMerges(t *testing.T) {
	b, a := setup(t)
	var l Ledger
	var last Result
	for i := range 25 {
		x := merge("src/a.go")
		x.At, x.Place = now.Add(time.Duration(i)*time.Minute), "team/app"
		x.Lookups = []Lookup{x.Lookups[0], x.Lookups[2], l.Look(a, x)}
		l.Add(a, x)
		last = Evaluate(b, a, x, x.At)
	}
	if last.Level < 2 || !has(last.Kinds, "flood") {
		t.Errorf("25 merges in one place within an hour: %+v", last)
	}
	first, second := merge("deploy/role.yaml"), merge("deploy/binding.yaml")
	first.Files[0].Lines, second.Files[0].Lines = []string{"kind: ClusterRole"}, []string{"kind: ClusterRoleBinding"}
	for _, x := range []*Action{first, second} {
		if r := Evaluate(b, a, x, now); !has(r.Kinds, "access") {
			t.Errorf("a right in two merges, one half passes as harmless: %+v", r)
		}
	}
}

func TestLedgerForgetsAfterADay(t *testing.T) {
	_, a := setup(t)
	var l Ledger
	x := remove("copy", "agent")
	x.Count = 30
	l.Add(a, x)
	y := remove("copy", "agent")
	y.At = now.Add(25 * time.Hour)
	if got := l.Look(a, y); got.Value != "few" {
		t.Errorf("%+v", got)
	}
	n := 20
	if y.Day = &n; l.Look(a, y).Value != "flood" {
		t.Error("the count of a lookup is not taken")
	}
	y.Day = nil
	y.At, y.Owner = now.Add(time.Hour), "human:bob"
	if got := l.Look(a, y); got.Value != "few" {
		t.Errorf("another person's agents are counted in: %+v", got)
	}
}

// The first time counts more where others notice, or where the way back is long.
func TestNewGround(t *testing.T) {
	b, a := setup(t)
	restart := func(seen, reach string) Result {
		return Evaluate(b, a, &Action{At: now, Digest: "d1", Class: "service.restart", Target: "dns/main", Asker: "agent:helper", Owner: "human:alice",
			Lookups: said("log", "seen", seen, "reach", reach, "size", "few", "busy", "no"), Evidence: proof("exact")}, now)
	}
	if !has(restart("first", "house").Kinds, newGround) || has(restart("seldom", "house").Kinds, newGround) || has(restart("first", "app").Kinds, newGround) {
		t.Error("new ground is the first time on something that more than one app uses")
	}
	if act := remove("copy", "agent"); true {
		act.Lookups[0].Value = "first"
		if !has(Evaluate(b, a, act, now).Kinds, newGround) {
			t.Error("a first delete with a slow way back is new ground")
		}
	}
}

// A change that edits its own checks is not sent to make them green again.
func TestOwnChecks(t *testing.T) {
	b, a := setup(t)
	x := merge("src/a.go")
	x.Evidence = proof("own-checks")
	if r := Evaluate(b, a, x, now); r.Outcome != Prove || strings.Join(r.Steps, "") != "old-checks" {
		t.Errorf("%s %v", r.Outcome, r.Steps)
	}
}
