package score

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// swapLab is a map, a recorder's key made for this test, and one honest
// replacement that has every proof.
func swapLab(t *testing.T) (b *Book, a *Areas, fixture func() *Action, sign func(*Action), key ed25519.PrivateKey) {
	t.Helper()
	b, a = setup(t)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	a.Swaps = []Swap{{Target: "service", Rows: map[string]string{"rate": "min", "lag": "max"}}}
	a.Models = map[string][]string{"one": {"one", "vendor-a/one", "one-20260101"}, "two": {"two", "vendor-b/two"}}
	a.ReplacementKey = hex.EncodeToString(pub)
	v := Values{"undo": "tried", "loses": "nothing", "made": "agent", "reach": "house", "access": "none", "leaves": "no", "money": "none", "safety": "none", "seen": "first", "size": "few", "busy": "no", "unread": "no"}
	a.Commands = []Command{{Class: "replacement", Target: "**", Facts: v}}
	obs := func(s, of string) Observation {
		return Observation{now.Add(-time.Hour), strings.Repeat(s, 64), true, of}
	}
	digest := strings.Repeat("f", 64)
	fixture = func() *Action {
		n, m := int64(100), int64(100)
		return &Action{Class: "replacement", Count: 1, At: now, Target: "service", Digest: digest, Authors: []string{"maker"}, Asker: "requester", Swap: &Replacement{
			Old: "blue", New: "green", Mode: "park", Locked: now.Add(-60 * day), Built: now.Add(-40 * day),
			Card: map[string]Baseline{"rate": {"min", &n}, "lag": {"max", &n}}, Results: map[string]*int64{"rate": &m, "lag": &m}, Compared: now.Add(-time.Hour),
			Restore: obs("a", "service"), Rollback: obs("b", "blue"), Alarm: obs("c", "green"), Review: obs("d", digest), Parked: now, Off: true, Startable: true, Fenced: true, Writer: "green", BuilderModels: []string{"one"}, Checker: "agent:other", CheckerModel: "two"}}
	}
	// The scorecard is signed first and by itself: a test that changes it later
	// calls lock again only if the recorder would.
	sign = func(act *Action) {
		if act.Swap.CardSignature == nil {
			lock(t, act, key)
		}
		data, err := SwapPayload(*act)
		if err != nil {
			t.Fatal(err)
		}
		act.Swap.Signature = ed25519.Sign(key, data)
	}
	return b, a, fixture, sign, key
}

func lock(t *testing.T, act *Action, key ed25519.PrivateKey) {
	t.Helper()
	data, err := CardPayload(*act)
	if err != nil {
		t.Fatal(err)
	}
	act.Swap.CardSignature = ed25519.Sign(key, data)
}

func TestReplacement(t *testing.T) {
	b, a, fixture, sign, _ := swapLab(t)
	refuse := func(t *testing.T, act *Action) {
		t.Helper()
		if got := Evaluate(b, a, act, now); got.Outcome != Prove || len(got.Opens) == 0 {
			t.Fatalf("not stopped: %+v", got)
		}
	}
	act := fixture()
	sign(act)
	if got := Evaluate(b, a, act, now); got.Outcome != Check {
		t.Fatalf("valid: %+v", got)
	}
	act.Target = "elsewhere"
	refuse(t, act)
	for name, change := range map[string]func(*Replacement){
		"delete":         func(r *Replacement) { r.Mode = "delete" },
		"late card":      func(r *Replacement) { r.Locked = r.Built },
		"regression":     func(r *Replacement) { x := int64(101); r.Results["lag"] = &x },
		"missing row":    func(r *Replacement) { delete(r.Results, "rate") },
		"failed restore": func(r *Replacement) { r.Restore.Pass = false },
		"old restore":    func(r *Replacement) { r.Restore.At = now.Add(-31 * day) },
		"future":         func(r *Replacement) { r.Alarm.At = now.Add(time.Hour) },
		"silent alarm":   func(r *Replacement) { r.Alarm.Pass = false },
		"copied":         func(r *Replacement) { r.Alarm = r.Restore },
		"no rollback":    func(r *Replacement) { r.Rollback = Observation{} },
		"old check":      func(r *Replacement) { r.Parked = now.Add(-6 * time.Minute) },
		"old on":         func(r *Replacement) { r.Off = false },
		"two writers":    func(r *Replacement) { r.Fenced = false },
		"gone":           func(r *Replacement) { r.Startable = false },
		"self":           func(r *Replacement) { r.Checker = "maker" },
		"same model":     func(r *Replacement) { r.CheckerModel = " Vendor-A/ONE " },
		"failed review":  func(r *Replacement) { r.Review.Pass = false },
	} {
		t.Run(name, func(t *testing.T) { act := fixture(); change(act.Swap); sign(act); refuse(t, act) })
	}
	for fact, value := range map[string]string{"access": "more", "leaves": "public", "money": "within", "loses": "last"} {
		t.Run(fact, func(t *testing.T) {
			act := fixture()
			act.Lookups = said("render", fact, value)
			sign(act)
			refuse(t, act)
		})
	}
	act = fixture()
	refuse(t, act)
	act.Authors = []string{"user:OTHER"}
	sign(act)
	refuse(t, act)
}

// Each proof taken away alone: a no that names this one and nothing else.
func TestReplacementNamesTheGap(t *testing.T) {
	b, a, fixture, sign, _ := swapLab(t)
	none := Observation{}
	for name, c := range map[string]struct {
		take func(*Action)
		want string
	}{
		"plan":           {func(x *Action) { x.Digest = "" }, "one exact replacement"},
		"card signature": {func(x *Action) { x.Swap.CardSignature = []byte{} }, "signature on the scorecard"},
		"lock time":      {func(x *Action) { x.Swap.Locked = time.Time{} }, "freeze scorecard"},
		"comparison":     {func(x *Action) { x.Swap.Compared = time.Time{} }, "freeze scorecard"},
		"one result":     {func(x *Action) { delete(x.Swap.Results, "lag") }, "match or beat"},
		"restore":        {func(x *Action) { x.Swap.Restore = none }, "restore exactly this"},
		"way back":       {func(x *Action) { x.Swap.Rollback = none }, "way back"},
		"alarm":          {func(x *Action) { x.Swap.Alarm = none }, "test alarm"},
		"parking":        {func(x *Action) { x.Swap.Parked = time.Time{} }, "old off but startable"},
		"off":            {func(x *Action) { x.Swap.Off = false }, "old off but startable"},
		"startable":      {func(x *Action) { x.Swap.Startable = false }, "old off but startable"},
		"fence":          {func(x *Action) { x.Swap.Fenced = false }, "old off but startable"},
		"review":         {func(x *Action) { x.Swap.Review = none }, "fresh review"},
		"authors":        {func(x *Action) { x.Authors = nil }, "fresh review"},
		"builder model":  {func(x *Action) { x.Swap.BuilderModels = nil }, "fresh review"},
		"access":         {func(x *Action) { x.Lookups = said("render", "access", "more") }, "exclude access"},
		"spending":       {func(x *Action) { x.Lookups = said("render", "money", "within") }, "exclude spending"},
		"publishing":     {func(x *Action) { x.Lookups = said("render", "leaves", "public") }, "exclude publication"},
		"last copy":      {func(x *Action) { x.Lookups = said("render", "loses", "last") }, "retain all data"},
		"idle":           {func(x *Action) { x.Lookups = said("render", "busy", "yes") }, "idle target"},
	} {
		t.Run(name, func(t *testing.T) {
			act := fixture()
			c.take(act)
			sign(act)
			got := Evaluate(b, a, act, now)
			if got.Outcome != Prove || len(got.Opens) != 1 || !strings.Contains(got.Opens[0], c.want) {
				t.Fatalf("want only %q: %s %q", c.want, got.Outcome, got.Opens)
			}
		})
	}
	act := fixture()
	sign(act)
	act.Swap.Signature = nil
	if got := Evaluate(b, a, act, now); len(got.Opens) != 1 || !strings.Contains(got.Opens[0], "recorder signature") {
		t.Fatalf("snapshot unsigned: %q", got.Opens)
	}
	// A thing that guards people needs more than this road proves, and says so.
	act = fixture()
	act.Lookups = said("render", "safety", "guard")
	sign(act)
	if got := Evaluate(b, a, act, now); got.Outcome != Prove || len(got.Opens) != 1 || !strings.Contains(got.Opens[0], "not by this road: safety") {
		t.Fatalf("guard: %s %q", got.Outcome, got.Opens)
	}
}

// Tries to get a yes with everything signed by the right recorder, who was
// handed something false and could have seen it.
func TestReplacementFooled(t *testing.T) {
	b, a, fixture, sign, key := swapLab(t)
	low := int64(1)
	for name, trick := range map[string]func(*Action){
		"row left out":           func(x *Action) { delete(x.Swap.Card, "lag"); delete(x.Swap.Results, "lag") },
		"row under another name": func(x *Action) { x.Swap.Card["Lag"] = x.Swap.Card["lag"]; delete(x.Swap.Card, "lag") },
		"better turned round":    func(x *Action) { x.Swap.Card["lag"] = Baseline{"min", &low} },
		"bar lowered after the build": func(x *Action) {
			lock(t, x, key)
			x.Swap.Card["rate"] = Baseline{"min", &low}
			x.Swap.Results["rate"] = &low
		},
		"card dated back": func(x *Action) {
			x.Swap.Locked = now.Add(-time.Hour)
			lock(t, x, key)
			x.Swap.Locked = now.Add(-60 * day)
		},
		"card of another service":        func(x *Action) { x.Target = "other"; lock(t, x, key); x.Target = "service" },
		"snapshot signature on the card": func(x *Action) { d, _ := SwapPayload(*x); x.Swap.CardSignature = ed25519.Sign(key, d) },
		"same model, short name":         func(x *Action) { x.Swap.BuilderModels = []string{"vendor-a/one"}; x.Swap.CheckerModel = "one" },
		"same model, dated name":         func(x *Action) { x.Swap.CheckerModel = "one-20260101" },
		"model nobody knows":             func(x *Action) { x.Swap.CheckerModel = "three" },
		"second builder on that model":   func(x *Action) { x.Swap.BuilderModels = []string{"one", "two"} },
		"restore of something else":      func(x *Action) { x.Swap.Restore.Of = "other" },
		"alarm of another place":         func(x *Action) { x.Swap.Alarm.Of = "elsewhere" },
		"alarm of the old one":           func(x *Action) { x.Swap.Alarm.Of = "blue" },
		"way back to another":            func(x *Action) { x.Swap.Rollback.Of = "green" },
		"review of another plan":         func(x *Action) { x.Swap.Review.Of = strings.Repeat("e", 64) },
		"alarm of another day":           func(x *Action) { x.Swap.Alarm.At = now.Add(-25 * time.Hour) },
		"restore older than the build":   func(x *Action) { x.Swap.Restore.At = x.Swap.Built.Add(-time.Hour) },
		"one record for two proofs":      func(x *Action) { x.Swap.Alarm.Record = x.Swap.Restore.Record },
		"itself, spelled differently":    func(x *Action) { x.Swap.New, x.Swap.Writer, x.Swap.Alarm.Of = "Blue ", "Blue ", "Blue " },
		"a kind the areas don't have":    func(x *Action) { x.Target, x.Swap.Restore.Of = "database", "database" },
		"delete as a class":              func(x *Action) { x.Class = "file.delete" },
		"delete in the words":            func(x *Action) { x.Words = "rm -rf /old" },
		"delete in the files":            func(x *Action) { x.Files = []File{{Path: "old", Status: "deleted"}} },
		"free proof on top":              func(x *Action) { x.Evidence = proof("exact") },
	} {
		t.Run(name, func(t *testing.T) {
			act := fixture()
			trick(act)
			sign(act)
			if got := Evaluate(b, a, act, now); got.Outcome != Prove || len(got.Opens) == 0 {
				t.Fatalf("fooled: %+v", got)
			} else {
				t.Logf("%q", got.Opens)
			}
		})
	}
	t.Run("the command deletes", func(t *testing.T) {
		act := fixture()
		sign(act)
		c := a.Commands
		defer func() { a.Commands = c }()
		a.Commands = []Command{{Class: "replacement", Target: "**", Facts: c[0].Facts, Destroys: true}}
		if got := Evaluate(b, a, act, now); got.Outcome != Prove {
			t.Fatalf("fooled: %+v", got)
		}
	})
}

// What the gate can't see. It believes the recorder: these get a yes, and only
// a recorder that measures for itself stops them. If one of them ever fails
// here, the gate has learned something: move it up.
func TestReplacementBelievesTheRecorder(t *testing.T) {
	b, a, fixture, sign, _ := swapLab(t)
	for name, lie := range map[string]func(*Action){
		"bar low from the start":        func(x *Action) { n := int64(0); x.Swap.Card["rate"] = Baseline{"min", &n} },
		"build dated later than it was": func(x *Action) { x.Swap.Built = now.Add(-2 * time.Hour) },
		"old one by its second name": func(x *Action) {
			x.Swap.New, x.Swap.Writer, x.Swap.Alarm.Of = "blue.example", "blue.example", "blue.example"
		},
		"plan that deletes, not said": func(x *Action) { x.Digest = strings.Repeat("d", 64); x.Swap.Review.Of = x.Digest },
		"author left out":             func(x *Action) { x.Authors = []string{"somebody"} },
	} {
		t.Run(name, func(t *testing.T) {
			act := fixture()
			lie(act)
			sign(act)
			if got := Evaluate(b, a, act, now); got.Outcome != Check {
				t.Fatalf("now stopped: %q", got.Opens)
			}
		})
	}
}

func TestReplacementNamesOneMerge(t *testing.T) {
	b, a, fixture, sign, _ := swapLab(t)
	good := func() *Action {
		act := fixture()
		act.Swap.Merge = &Merge{Project: "group/hosts", Request: 7, Commit: strings.Repeat("1", 40), Base: strings.Repeat("2", 40)}
		act.Swap.Planned = &Observation{now.Add(-time.Hour), strings.Repeat("e", 64), true, act.Swap.Merge.Commit}
		return act
	}
	act := good()
	sign(act)
	if got := Evaluate(b, a, act, now); got.Outcome != Check || got.Merge == nil || got.Merge.Commit != act.Swap.Merge.Commit {
		t.Fatalf("%+v", got)
	}
	for name, bend := range map[string]func(*Action){
		"no plan":                   func(x *Action) { x.Swap.Planned = nil },
		"the plan changes a thing":  func(x *Action) { x.Swap.Planned.Pass = false },
		"a plan of another commit":  func(x *Action) { x.Swap.Planned.Of = strings.Repeat("3", 40) },
		"an old plan":               func(x *Action) { x.Swap.Planned.At = now.Add(-2 * day) },
		"the plan is the alarm too": func(x *Action) { x.Swap.Planned.Record = x.Swap.Alarm.Record },
		"half a commit":             func(x *Action) { x.Swap.Merge.Commit = "1111" },
		"no base":                   func(x *Action) { x.Swap.Merge.Base = "" },
		"no request":                func(x *Action) { x.Swap.Merge.Request = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			act := good()
			bend(act)
			sign(act)
			if got := Evaluate(b, a, act, now); got.Outcome != Prove || !strings.Contains(strings.Join(got.Opens, " "), "name the one merge exactly") {
				t.Fatalf("%s %q", got.Outcome, got.Opens)
			}
		})
	}
	act = good()
	sign(act)
	act.Swap.Merge.Commit = strings.Repeat("4", 40)
	if got := Evaluate(b, a, act, now); got.Outcome != Prove {
		t.Fatal("another commit under the same signature")
	}
}

func TestMatchingSwapRequirements(t *testing.T) {
	b, a, fixture, sign, _ := swapLab(t)
	a.Swaps = append(a.Swaps, Swap{"**", map[string]string{"extra": "min"}})
	act := fixture()
	sign(act)
	if got := Evaluate(b, a, act, now); got.Outcome != Prove || !strings.Contains(strings.Join(got.Opens, " "), "extra") {
		t.Fatalf("overlapping row missing: %+v", got)
	}
	a.Swaps[1].Rows = map[string]string{"rate": "max"}
	if got := Evaluate(b, a, act, now); got.Outcome != Prove || !strings.Contains(strings.Join(got.Opens, " "), "conflicting") {
		t.Fatalf("conflicting rows: %+v", got)
	}
}

func TestFoldedModelAliases(t *testing.T) {
	raw := read(t, "areas.yaml") + "\nmodels: {one: ['Σ'], two: ['ς']}\n"
	if _, err := ParseAreas([]byte(raw)); err == nil {
		t.Fatal("accepted equivalent aliases in two families")
	}
}

func TestReplacementEvidenceEdges(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Action)
		want string
	}{
		{"empty scorecard", func(a *Action) { a.Swap.Card = nil; a.Swap.Results = nil }, Prove},
		{"exact boundaries", func(a *Action) {
			a.At = now.Add(-5 * time.Minute)
			a.Swap.Parked = a.At
			a.Swap.Restore.At = now.Add(-30 * day)
			a.Swap.Compared = now.Add(-day)
		}, Check},
		{"beyond boundary", func(a *Action) { a.Swap.Restore.At = now.Add(-30*day - time.Nanosecond) }, Prove},
		{"future snapshot", func(a *Action) { a.At = now.Add(time.Nanosecond) }, Prove},
		{"same record", func(a *Action) { a.Swap.Alarm.Record = a.Swap.Rollback.Record }, Prove},
		{"canonical place", func(a *Action) { a.Swap.Old = "a/../green"; a.Swap.Rollback.Of = a.Swap.Old }, Prove},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, a, fixture, sign, _ := swapLab(t)
			act := fixture()
			tc.edit(act)
			sign(act)
			if got := Evaluate(b, a, act, now); got.Outcome != tc.want {
				t.Fatalf("got %s: %v; want %s", got.Outcome, got.Opens, tc.want)
			}
		})
	}
}
