package score

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestReplacement(t *testing.T) {
	b, a := setup(t)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	a.ReplacementKey = hex.EncodeToString(pub)
	v := Values{"undo": "tried", "loses": "nothing", "made": "agent", "reach": "house", "access": "none", "leaves": "no", "money": "none", "safety": "none", "seen": "first", "size": "few", "busy": "no", "unread": "no"}
	a.Commands = []Command{{Class: "replacement", Target: "**", Facts: v}}
	obs := func(s string) Observation { return Observation{now.Add(-time.Hour), strings.Repeat(s, 64), true} }
	n := int64(1)
	fixture := func() *Action {
		return &Action{Class: "replacement", Count: 1, At: now, Target: "service", Digest: strings.Repeat("f", 64), Authors: []string{"maker"}, Asker: "requester", Swap: &Replacement{
			Old: "blue", New: "green", Mode: "park", Locked: now.Add(-60 * day), Built: now.Add(-40 * day),
			Card: map[string]Baseline{"rate": {"min", &n}, "lag": {"max", &n}}, Results: map[string]*int64{"rate": &n, "lag": &n}, Compared: now.Add(-time.Hour),
			Restore: obs("a"), Rollback: obs("b"), Alarm: obs("c"), Review: obs("d"), Parked: now, Off: true, Startable: true, Fenced: true, Writer: "green", BuilderModel: "one", Checker: "agent:other", CheckerModel: "two"}}
	}
	sign := func(act *Action) {
		data, err := payload(*act)
		if err != nil {
			t.Fatal(err)
		}
		act.Swap.Signature = ed25519.Sign(key, data)
	}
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
		"regression":     func(r *Replacement) { x := int64(2); r.Results["lag"] = &x },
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
		"same model":     func(r *Replacement) { r.CheckerModel = " ONE " },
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
