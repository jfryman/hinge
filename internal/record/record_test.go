package record

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jfryman/hinge/internal/score"
)

var other = "bb"

// world is a small made-up house: one host on the old way, one built without
// it, a forge, a bell, a checker, and a clock that only the test moves.
type world struct {
	t        *testing.T
	r        *Recorder
	now      time.Time
	signer   ed25519.PrivateKey
	checker  ed25519.PrivateKey
	alpha    Seen
	beta     Seen
	sw       *Switch
	open     int
	ringing  bool
	onLook   func()
	badClock time.Duration // of the hosts
	noRule   bool
	heads    map[string]int // what Prometheus remembers of the book
}

func (w *world) Look(_ context.Context, at Place, ask Ask) (*Seen, error) {
	if w.onLook != nil {
		w.onLook()
	}
	s := w.alpha
	if at.Name == "beta" {
		s = w.beta
	}
	if s.Agent != nil {
		a := *s.Agent
		s.Agent = &a
	}
	s.V, s.Nonce, s.End, s.At = 1, ask.Nonce, ask.Nonce, float64(w.now.Add(w.badClock).UnixMicro())/1e6
	raw, err := json.Marshal(s)
	if err != nil {
		w.t.Fatal(err)
	}
	return parseSeen(raw, Ask{Nonce: ask.Nonce, Files: make([]string, len(s.Files)), Trees: make([]string, len(s.Trees)), Lines: make([]string, len(s.Lines)), Packages: make([]string, len(s.Packages)), Units: make([]string, len(s.Units)),
		Users: make([]string, len(s.Users)), Groups: make([]string, len(s.Groups)), Keys: make([]string, len(s.Keys))}, at, w.now)
}

func (w *world) openMRs() []mergeRequest { return make([]mergeRequest, w.open) }

type fakeForge struct{ w *world }

func (f fakeForge) open(context.Context, string) (string, string, map[string]any, []mergeRequest, error) {
	return "", "", nil, f.w.openMRs(), nil
}
func (f fakeForge) Find(context.Context, string) (*Switch, error) {
	if f.w.sw == nil {
		return nil, no("0 open merge requests")
	}
	c := *f.w.sw
	return &c, nil
}

type fakeBell struct{ w *world }

func (f fakeBell) value(context.Context, string) (int64, error) { return 1, nil }
func (f fakeBell) host(r Ring) string                           { return r.Labels["host"] }
func (f fakeBell) loaded(context.Context, string) error {
	if f.w.noRule {
		return no("no alert is loaded")
	}
	return nil
}
func (f fakeBell) heads(context.Context, string) (map[string]int, error) { return f.w.heads, nil }
func (f fakeBell) check(context.Context, Ring) error {
	if !f.w.ringing {
		return no("nothing rings")
	}
	return nil
}

func newWorld(t *testing.T) *world {
	_, signer, _ := ed25519.GenerateKey(nil)
	_, checker, _ := ed25519.GenerateKey(nil)
	raw, err := os.ReadFile("../../examples/recorder/settings.yaml")
	if err != nil {
		t.Fatal(err)
	}
	set, err := ParseSettings(raw)
	if err != nil {
		t.Fatal(err)
	}
	set.Book, set.key, set.reader = filepath.Join(t.TempDir(), "book"), signer.Public().(ed25519.PublicKey), checker.Public().(ed25519.PublicKey)
	w := &world{t: t, now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), signer: signer, checker: checker}
	hash, sh, keys, zero, many := "aa", "/bin/sh", "k", int64(0), int64(9)
	see := func(host, machine string) Seen {
		return Seen{Host: host, Machine: machine, Boot: "b", Born: w.now.Add(-time.Hour).Unix(), Files: map[string]File{"/etc/app": {Kind: "-", Mode: "0o644", Hash: &hash}, "/etc/pw": {Kind: "-", Mode: "0o600", Touched: 5}, "/etc/deep": {Kind: "d"}},
			Trees: map[string]Tree{"/etc/deep": {Inside: map[string]File{"kubelet": {Kind: "-", Mode: "0o644", Hash: &hash}}}},
			Users: map[string]User{"ops": {Shell: &sh, UID: 1001, Keys: &keys}},
			Units: map[string]Unit{"app.service": {"active", "enabled"}}}
	}
	w.alpha, w.beta = see("alpha", "m1"), see("beta", "m2")
	w.alpha.Agent = &Agent{Service: "active", Startable: true, Catalog: "c1", Version: "7", Same: true,
		Run: &Run{Time: float64(w.now.Add(-10 * time.Minute).Unix()), Version: "7", Completed: true, OutOfSync: &zero, Failed: &zero, Total: &many},
		Wants: []Resource{{Type: "File", Title: "/etc/app", Name: "/etc/app"}, {Type: "File", Title: "/etc/pw", Name: "/etc/pw", Secret: true},
			{Type: "File", Title: "/etc/deep", Name: "/etc/deep", Deep: true}, {Type: "User", Title: "ops", Name: "ops"}, {Type: "Service", Title: "app", Name: "app.service", Running: true}}}
	w.r = &Recorder{set: set, eyes: w, forge: fakeForge{w}, bell: fakeBell{w}, now: func() time.Time { return w.now }, done: func(context.Context) {},
		sign: func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(signer, b), nil }}
	return w
}

func (w *world) must(f func(context.Context, string) (any, error)) any {
	w.t.Helper()
	w.now = w.now.Add(time.Minute)
	out, err := f(context.Background(), "alpha")
	if err != nil {
		w.t.Fatal(err)
	}
	return out
}

func (w *world) refuse(f func(context.Context, string) (any, error), why string) {
	w.t.Helper()
	w.now = w.now.Add(time.Minute)
	if out, err := f(context.Background(), "alpha"); err == nil || !strings.Contains(err.Error(), why) || out != nil {
		w.t.Fatalf("got %v, %v; want a no with %q", out, err, why)
	}
}

func (w *world) off() {
	w.alpha.Agent.Lock, w.alpha.Agent.Service = true, "inactive"
}

func (w *world) on(run bool) {
	w.now = w.now.Add(time.Minute)
	w.alpha.Agent.Lock, w.alpha.Agent.Service = false, "active"
	if run {
		n := *w.alpha.Agent.Run
		n.Time = float64(w.now.Unix())
		w.alpha.Agent.Run = &n
	}
}

func (w *world) request() {
	w.now = w.now.Add(time.Minute)
	w.sw = &Switch{MR: 7, Commit: strings.Repeat("a", 40), Main: strings.Repeat("b", 40), Built: w.now, Author: "maker", Authors: []string{"maker"}, Models: []string{"one"}, Plan: 5, PlanAt: w.now, PlanSum: sum([]byte("plan"))}
}

func (w *world) ring() {
	w.now = w.now.Add(time.Minute)
	w.ringing = true
	if err := w.r.Heard(context.Background(), []Ring{{Status: "firing", Labels: map[string]string{"host": "alpha"}, StartsAt: w.now, Fingerprint: "f"}}); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) review() {
	w.now = w.now.Add(time.Minute)
	w.sw.Review = &Verdict{Verdict: "pass", By: "reader", Model: "two", At: w.now, Record: sum([]byte("verdict"))}
}

// ready goes the honest way up to the moment before Record.
func (w *world) ready() {
	w.must(w.r.Lock)
	w.request()
	w.off()
	w.must(w.r.Look)
	w.on(true)
	w.must(w.r.Look)
	w.off()
	w.must(w.r.Look)
	w.ring()
	w.review()
}

// standing is what hinge says to every swap of this kind, also to an honest
// one: its words ask for more than anybody can see before the merge.
// lode/recorder.md, "Why it is a no today".
var standing = []string{"restore exactly this and compare, within 30 days", "observe a delivered test alarm of the new one within a day",
	"recheck within five minutes: old off but startable, exclusive writer fence, new alone writing"}

// lacks is what hinge says beyond that, and what the record itself leaves empty.
func (w *world) lacks(out any) []string {
	w.t.Helper()
	got := w.gate(out)
	if got.Outcome != score.Prove {
		w.t.Fatalf("a yes for something that nobody can have seen: %+v", got)
	}
	left := []string{}
	for _, s := range standing {
		if !slices.Contains(got.Opens, s) {
			w.t.Errorf("hinge no longer says %q", s)
		}
	}
	for _, o := range got.Opens {
		if !slices.Contains(standing, o) {
			left = append(left, o)
		}
	}
	r := out.(*score.Action).Swap
	for name, o := range map[string]score.Observation{"bell": r.Alarm, "rebuilt": r.Restore, "way back": r.Rollback, "review": r.Review} {
		if !o.Pass {
			left = append(left, "never seen: "+name)
		}
	}
	return left
}

// gate asks hinge's own gate, with the recorder's key in the areas.
func (w *world) gate(out any) score.Result {
	w.t.Helper()
	raw, err := os.ReadFile("../../examples/score/areas.yaml")
	if err != nil {
		w.t.Fatal(err)
	}
	text := strings.Replace(string(raw), "checkers: [agent:other]", "checkers: [reader]\nreplacement_key: "+hex.EncodeToString(w.r.set.key)+`
swaps: [{target: "**", rows: {changed: max, unowned: max, failed_units: max, named_units_active: min, secret_files: min, node_ready: min}}]
models: {m1: [one], m2: [two]}`, 1)
	text = strings.Replace(text, "sources: [", "sources: [recorder, ", 1)
	text = strings.Replace(text, "commands:", `commands:
  - {class: replacement, target: "**", facts: {made: agent, reach: house, access: none, leaves: "no", money: none, safety: none, seen: first}}
#`, 1)
	areas, err := score.ParseAreas([]byte(text))
	if err != nil {
		w.t.Fatal(err)
	}
	raw, err = os.ReadFile("../../examples/score/book.txt")
	if err != nil {
		w.t.Fatal(err)
	}
	book, err := score.ParseBook(string(raw))
	if err != nil {
		w.t.Fatal(err)
	}
	// As the gate gets it: through JSON.
	b, err := json.Marshal(out)
	if err != nil {
		w.t.Fatal(err)
	}
	var act score.Action
	if err := json.Unmarshal(b, &act); err != nil {
		w.t.Fatal(err)
	}
	return score.Evaluate(book, areas, &act, w.now)
}

func (w *world) yes() {
	w.t.Helper()
	if got := w.lacks(w.must(w.r.Record)); len(got) > 0 {
		w.t.Fatalf("the honest swap: %q", got)
	}
}

func TestHonest(t *testing.T) {
	w := newWorld(t)
	w.ready()
	w.yes()
	w.yes() // asked again it looks again
	r := w.must(w.r.Record).(*score.Action).Swap
	if r.Writer != "" || !r.Fenced || r.Alarm.Of != "alpha/bell" || r.Restore.Of != "alpha/rebuilt" {
		t.Fatalf("it signs what it can't have seen: %+v", r)
	}
	if r.Merge == nil || r.Merge.Request != 7 || r.Merge.Commit != w.sw.Commit || r.Merge.Base != w.sw.Main || !r.Planned.Pass || r.Planned.Of != w.sw.Commit {
		t.Fatalf("not bound to one merge: %+v %+v", r.Merge, r.Planned)
	}
}

// What was never seen is left empty, and the gate names it.
func TestGateNamesWhatWasNotSeen(t *testing.T) {
	for name, c := range map[string]struct {
		do   func(*world)
		want string
	}{
		"no alarm": {func(w *world) {
			w.must(w.r.Lock)
			w.request()
			w.off()
			w.must(w.r.Look)
			w.on(true)
			w.must(w.r.Look)
			w.off()
			w.must(w.r.Look)
			w.review()
		}, "never seen: bell"},
		"no way back": {func(w *world) {
			w.must(w.r.Lock)
			w.request()
			w.off()
			w.must(w.r.Look)
			w.ring()
			w.review()
		}, "way back"},
		"way back without a new run": {func(w *world) {
			w.must(w.r.Lock)
			w.request()
			w.off()
			w.must(w.r.Look)
			w.on(false)
			w.must(w.r.Look)
			w.off()
			w.must(w.r.Look)
			w.ring()
			w.review()
		}, "way back"},
		"way back as a dry run": {func(w *world) {
			w.must(w.r.Lock)
			w.request()
			w.off()
			w.must(w.r.Look)
			w.on(true)
			w.alpha.Agent.Run.Dry = true
			w.must(w.r.Look)
			w.off()
			w.must(w.r.Look)
			w.ring()
			w.review()
		}, "way back"},
		"no third look (a05)": {func(w *world) {
			w.must(w.r.Lock)
			w.request()
			w.off()
			w.must(w.r.Look)
			w.on(true)
			w.must(w.r.Look)
			w.off()
			w.ring()
			w.review()
		}, "never seen: way back"},
		"a bell that rang before the request (a06)": {func(w *world) {
			w.must(w.r.Lock)
			early := w.now
			w.request()
			w.off()
			w.must(w.r.Look)
			w.on(true)
			w.must(w.r.Look)
			w.off()
			w.must(w.r.Look)
			w.ringing = true
			w.now = w.now.Add(time.Minute)
			if err := w.r.Heard(context.Background(), []Ring{{Status: "firing", Labels: map[string]string{"host": "alpha"}, StartsAt: early, Fingerprint: "f"}}); err != nil {
				w.t.Fatal(err)
			}
			w.review()
		}, "never seen: bell"},
		"everything before the request": {func(w *world) { w.ready(); w.request(); w.review() }, "way back"},
		"review before the proofs":      {func(w *world) { w.ready(); w.sw.Review.At = w.sw.Built.Add(time.Second) }, "way back"},
		"no review":                     {func(w *world) { w.ready(); w.sw.Review = nil }, "review"},
		"a model without a name":        {func(w *world) { w.ready(); w.sw.Models = []string{"one", "not named in commit aaaaaaaa"} }, "review"},
		"checker wrote some":            {func(w *world) { w.ready(); w.sw.Authors = []string{"maker", "reader"} }, "review"},
		"nothing rebuilt":               {func(w *world) { h := w.r.set.Hosts["alpha"]; h.Rebuilt = nil; w.r.set.Hosts["alpha"] = h; w.ready() }, "never seen: rebuilt"},
		"rebuilt is old":                {func(w *world) { w.beta.Born -= 40 * 86400; w.ready() }, "never seen: rebuilt"},
		"rebuilt had the old way":       {func(w *world) { w.beta.Agent = &Agent{}; w.ready() }, "never seen: rebuilt"},
		"rebuilt is the same machine":   {func(w *world) { w.beta.Machine = "m1"; w.ready() }, "never seen: rebuilt"},
		"rebuilt lacks something":       {func(w *world) { w.beta.Files["/etc/app"] = File{Kind: "absent"}; w.ready() }, "match or beat"},
		"rebuilt can't be compared":     {func(w *world) { f := w.beta.Files["/etc/app"]; f.Hash = nil; w.beta.Files["/etc/app"] = f; w.ready() }, "match or beat"},
		"a unit hides a lost one":       {func(w *world) { w.ready(); w.alpha.Units["app.service"] = Unit{"failed", "enabled"} }, "match or beat"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			c.do(w)
			if got := w.lacks(w.must(w.r.Record)); !strings.Contains(strings.Join(got, " | "), c.want) {
				t.Fatalf("%q, want %q", got, c.want)
			}
		})
	}
}

// What doesn't fit together gets no signature at all.
func TestRecorderRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		do   func(*world)
		want string
	}{
		"another catalog":        {func(w *world) { w.alpha.Agent.Catalog = "c2" }, "lock again"},
		"another machine":        {func(w *world) { w.alpha.Machine = "m9" }, "another machine"},
		"a file by hand":         {func(w *world) { w.alpha.Files["/etc/app"] = File{Kind: "-", Mode: "0o600"} }, "changed since the scorecard: File[/etc/app]"},
		"root's number (a10)":    {func(w *world) { u := w.alpha.Users["ops"]; u.UID, u.Root = 0, true; w.alpha.Users["ops"] = u }, "changed since the scorecard: User[ops]"},
		"secret rewritten (a12)": {func(w *world) { f := w.alpha.Files["/etc/pw"]; f.Touched++; w.alpha.Files["/etc/pw"] = f }, "changed since the scorecard: File[/etc/pw]"},
		"inside a folder (a07)": {func(w *world) {
			w.alpha.Trees["/etc/deep"].Inside["kubelet"] = File{Kind: "-", Mode: "0o644", Hash: &other}
		}, "File[/etc/deep]/kubelet"},
		"ran while it was off":  {func(w *world) { n := *w.alpha.Agent.Run; n.Time += 30; w.alpha.Agent.Run = &n }, "ran while it was off"},
		"on again":              {func(w *world) { w.on(true) }, "has to be off"},
		"started another way":   {func(w *world) { w.alpha.Agent.Odd = []string{"/etc/cron.d/x"} }, "has to be off"},
		"still running":         {func(w *world) { w.alpha.Agent.Running = true }, "has to be off"},
		"request before card":   {func(w *world) { w.sw.Built = w.now.Add(-time.Hour) }, "before the scorecard"},
		"another name":          {func(w *world) { w.alpha.Host = "gamma" }, `calls itself "gamma"`},
		"the host's clock":      {func(w *world) { w.badClock = -time.Hour }, "away from mine"},
		"my clock went back":    {func(w *world) { w.now = w.now.Add(-time.Hour) }, "clock has jumped"},
		"my clock while I look": {func(w *world) { w.onLook = func() { w.now = w.now.Add(20 * time.Second) } }, "my clock jumped"},
		"a card of last month":  {func(w *world) { w.now = w.now.Add(40 * 24 * time.Hour) }, "30 days old"},
		"rebooted meanwhile": {func(w *world) {
			n := 0
			w.onLook = func() {
				if n++; n == 4 {
					w.alpha.Boot = "b2"
				}
			}
		}, "changed while I looked"},
		"another commit meanwhile": {func(w *world) {
			n := 0
			w.onLook = func() {
				if n++; n == 4 {
					w.sw.Commit = strings.Repeat("c", 40)
				}
			}
		}, "!7 changed while I looked"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.ready()
			c.do(w)
			w.refuse(w.r.Record, c.want)
		})
	}
}

func TestLockRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		do   func(*world)
		want string
	}{
		"request open":       {func(w *world) { w.open = 1 }, "too late"},
		"off":                {func(w *world) { w.off() }, "while it works"},
		"unit stopped":       {func(w *world) { w.alpha.Units["app.service"] = Unit{"inactive", "enabled"} }, "app.service should run"},
		"failed unit":        {func(w *world) { w.alpha.Failed = []string{"x"} }, "isn't well"},
		"things out of sync": {func(w *world) { n := int64(1); w.alpha.Agent.Run.OutOfSync = &n }, "out of place"},
		"dry run":            {func(w *world) { w.alpha.Agent.Run.Dry = true }, "dry run"},
		"cached catalog":     {func(w *world) { w.alpha.Agent.Run.Cached = true }, "not whole"},
		"old run":            {func(w *world) { w.alpha.Agent.Run.Time -= 86400 }, "last run is"},
		"catalog of another": {func(w *world) { w.alpha.Agent.Version = "8" }, "not the one that ran"},
		"nothing there":      {func(w *world) { w.alpha.Agent = nil }, "isn't there"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			c.do(w)
			w.refuse(w.r.Lock, c.want)
		})
	}
	w := newWorld(t)
	w.must(w.r.Lock)
	w.alpha.Units["b.service"] = Unit{"active", "enabled"}
	w.alpha.Agent.Wants = append(w.alpha.Agent.Wants, Resource{Type: "Service", Title: "b", Name: "b.service"})
	w.must(w.r.Lock) // better is fine
	w.alpha.Units["b.service"] = Unit{"inactive", "enabled"}
	w.refuse(w.r.Lock, "worse than on my scorecard")
	if _, err := w.r.Look(context.Background(), "alpha/../beta"); err == nil || !strings.Contains(err.Error(), "not a host I know") {
		t.Fatal(err)
	}
}

func TestBookIsMine(t *testing.T) {
	for name, bend := range map[string]func(string) string{
		"cut":     func(s string) string { return s[:len(s)-9] },
		"changed": func(s string) string { return strings.Replace(s, `"state":"on"`, `"state":"ON"`, 1) },
		"twice":   func(s string) string { l := strings.SplitAfter(s, "\n"); return s + l[len(l)-2] },
		"swapped": func(s string) string {
			l := strings.SplitAfter(s, "\n")
			l[1], l[2] = l[2], l[1]
			return strings.Join(l, "")
		},
		"shorter": func(s string) string {
			l := strings.SplitAfter(s, "\n")
			return strings.Join(append(l[:1:1], l[2:]...), "")
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.ready()
			p := filepath.Join(w.r.set.Book, "book.jsonl")
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(bend(string(raw))), 0o600); err != nil {
				t.Fatal(err)
			}
			w.refuse(w.r.Record, "the book's")
		})
	}
}

func TestButForItsName(t *testing.T) {
	x, y, own := "1", "2", "3"
	r := Resource{Type: "File", Title: "/a", Name: "/a"}
	set := &Settings{}
	see := func(f File) *Seen { return &Seen{Agent: &Agent{Wants: []Resource{r}}, Files: map[string]File{"/a": f}} }
	a := File{Kind: "-", Mode: "0o644", Hash: &x, Own: &own}
	b := File{Kind: "-", Mode: "0o644", Hash: &y, Own: &own}
	if got := set.missing(see(a), see(b)); len(got) != 0 {
		t.Fatal(got)
	}
	b.Mode = "0o666"
	if got := set.missing(see(a), see(b)); len(got) != 1 {
		t.Fatal("another mode is another file")
	}
	b.Mode, b.Own = a.Mode, &y
	if got := set.missing(see(a), see(b)); len(got) != 1 {
		t.Fatal(got)
	}
}

func TestBell(t *testing.T) {
	w := newWorld(t)
	prom, am := `[{"value":[1,"1"]}]`, `[{"fingerprint":"f","status":{"state":"active"}}]`
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.Header().Set("Date", w.now.Format(http.TimeFormat))
		if req.URL.Path == "/api/v2/alerts" {
			if req.URL.Query().Get("silenced") != "false" {
				t.Error("silenced alerts asked for")
			}
			fmt.Fprint(rw, am)
			return
		}
		fmt.Fprintf(rw, `{"status":"success","data":{"resultType":"vector","result":%s}}`, prom)
	}))
	defer srv.Close()
	w.r.set.Bell.Prometheus, w.r.set.Bell.Alertmanager = srv.URL, srv.URL
	b := &Bell{set: w.r.set, hc: srv.Client(), now: func() time.Time { return w.now }}
	for at, want := range map[string]string{"alpha": "alpha", "alpha.example": "alpha", "192.0.2.10:9100": "alpha", "192.0.2.1:9100": "", "": "", "gamma": ""} {
		if got := b.host(Ring{Status: "firing", Labels: map[string]string{"alertname": "HostDrift", "host": at}}); got != want {
			t.Errorf("%q is %q, want %q", at, got, want)
		}
	}
	r := Ring{Status: "firing", Labels: map[string]string{"alertname": "HostDrift", "host": "alpha"}, Fingerprint: "f"}
	if err := b.check(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	am = `[{"fingerprint":"g","status":{"state":"active"}},{"fingerprint":"f","status":{"state":"suppressed"}}]`
	if b.check(context.Background(), r) == nil {
		t.Error("took a silenced alarm")
	}
	am, prom = `[{"fingerprint":"f","status":{"state":"active"}}]`, `[]`
	if b.check(context.Background(), r) == nil {
		t.Error("took an alarm that Prometheus doesn't know")
	}
	for _, bad := range []string{`[]`, `[{"value":[1,"0.5"]}]`, `[{"value":[1,"NaN"]}]`, `[{"value":[1,"1"]},{"value":[1,"1"]}]`} {
		prom = bad
		if v, err := b.value(context.Background(), "x"); err == nil {
			t.Errorf("%s is %d", bad, v)
		}
	}
}

// a13: one machine under two names.
func TestOneMachineTwoNames(t *testing.T) {
	w := newWorld(t)
	w.must(w.r.Lock)
	h := w.r.set.Hosts["alpha"]
	w.r.set.Hosts["gamma"] = h
	w.alpha.Host = "gamma"
	w.now = w.now.Add(time.Minute)
	if _, err := w.r.Lock(context.Background(), "gamma"); err == nil || !strings.Contains(err.Error(), "the machine that I know as alpha") {
		t.Fatal(err)
	}
}

// a15: Prometheus remembers the last line it saw. A tail that is cut is missed.
func TestCutTail(t *testing.T) {
	w := newWorld(t)
	w.ready()
	if seq, _, err := w.r.set.head(); err != nil || seq != 5 {
		t.Fatal(seq, err)
	}
	srv := httptest.NewServer(w.r.Serve())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	seq, hash, _ := w.r.set.head()
	if !strings.Contains(string(raw), fmt.Sprintf("swap_record_book_head{book=\"book\",hash=%q} 5", hash)) {
		t.Fatalf("%s", raw)
	}
	w.heads = map[string]int{hash: seq}
	w.must(w.r.Look) // a longer book is fine
	p := filepath.Join(w.r.set.Book, "book.jsonl")
	book, _ := os.ReadFile(p)
	lines := strings.SplitAfter(string(book), "\n")
	for _, keep := range []int{4, 1, 0} {
		if err := os.WriteFile(p, []byte(strings.Join(lines[:keep], "")), 0o600); err != nil {
			t.Fatal(err)
		}
		w.refuse(w.r.Lock, "lost or changed line 5")
	}
}

func TestRowWantsItsRule(t *testing.T) {
	w := newWorld(t)
	w.noRule = true
	w.refuse(w.r.Lock, "watched can't be measured")
}

// Mistakes on the rebuilt host, one by one (a07, a09, a10, a11), and what an
// exception lets through.
func TestMissing(t *testing.T) {
	x, y, sh, keys := "1", "2", "/bin/sh", "k"
	wants := []Resource{{Type: "File", Title: "/deep", Name: "/deep", Deep: true}, {Type: "Package", Title: "jq:amd64", Name: "jq:amd64"}, {Type: "User", Title: "ops", Name: "ops"},
		{Type: "Ssh_authorized_key", Title: "backup", Name: "root:1"}, {Type: "File", Title: "/pw", Name: "/pw", Secret: true}, {Type: "Exec", Title: "sed", Name: "sed"}, {Type: "Package", Title: "pin", Name: "pin", Pinned: true}, {Type: "File", Title: "/tight", Name: "/tight"}, {Type: "File", Title: "/root-only", Name: "/root-only"}}
	see := func() *Seen {
		return &Seen{Agent: &Agent{Wants: wants}, Files: map[string]File{"/deep": {Kind: "d"}, "/pw": {Kind: "-", Mode: "0o600", Touched: 1}, "/sed": {Kind: "-", Hash: &x}, "/tight": {Kind: "-", Mode: "0o600", Hash: &x}, "/root-only": {Kind: "-", Hash: &x}},
			Lines:    map[string]*string{"/args ^--config=": &x},
			Trees:    map[string]Tree{"/deep": {Inside: map[string]File{"a": {Kind: "-", Mode: "0o644", Hash: &x}, "token": {Kind: "-", Mode: "0o600", Touched: 1}}}},
			Packages: map[string]Package{"jq:amd64": {Version: &x, Arch: []string{"amd64"}}, "pin": {Version: &x}}, Users: map[string]User{"ops": {Shell: &sh, UID: 1001, Keys: &keys}},
			Keys: map[string]Key{"root:1": {There: true, With: "from"}}}
	}
	set, err := os.ReadFile("../../examples/recorder/settings.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParseSettings([]byte(strings.Replace(string(set), "except:", `except:
  - {resource: 'Exec\[sed\]', why: a line in a file, compare: [/sed, "/args ^--config="]}
  - {resource: 'File\[/deep\]/token', why: a secret of its own on each host, may_differ: [content]}
  - {resource: 'File\[/tight\]', why: tighter on the old one, may_differ: [mode]}
#`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		bend func(*Seen)
		want string
	}{
		"the same":                        {func(*Seen) {}, ""},
		"another number for the account":  {func(b *Seen) { u := b.Users["ops"]; u.UID = 1002; b.Users["ops"] = u }, ""},
		"another secret":                  {func(b *Seen) { f := b.Files["/pw"]; f.Touched = 9; b.Files["/pw"] = f }, ""},
		"another token, as excepted":      {func(b *Seen) { b.Trees["/deep"].Inside["token"] = File{Kind: "-", Mode: "0o600", Touched: 7} }, ""},
		"token lost":                      {func(b *Seen) { delete(b.Trees["/deep"].Inside, "token") }, "File[/deep]/token differs"},
		"token open to all":               {func(b *Seen) { b.Trees["/deep"].Inside["token"] = File{Kind: "-", Mode: "0o644", Hash: &y} }, "File[/deep]/token differs"},
		"a file lost in a folder (a07)":   {func(b *Seen) { delete(b.Trees["/deep"].Inside, "a") }, "File[/deep]/a differs"},
		"one more in a folder":            {func(b *Seen) { b.Trees["/deep"].Inside["b"] = File{Kind: "-"} }, "File[/deep]/b is only on the rebuilt one"},
		"another owner inside":            {func(b *Seen) { b.Trees["/deep"].Inside["a"] = File{Kind: "-", Mode: "0o644", Owner: "x", Hash: &x} }, "File[/deep]/a differs"},
		"too much in a folder":            {func(b *Seen) { b.Trees["/deep"] = Tree{Unread: true} }, "File[/deep]/a differs"},
		"package lost (a09)":              {func(b *Seen) { b.Packages["jq:amd64"] = Package{} }, "Package[jq:amd64] differs"},
		"another architecture":            {func(b *Seen) { b.Packages["jq:amd64"] = Package{Version: &x, Arch: []string{"i386"}} }, "Package[jq:amd64] differs"},
		"a newer version":                 {func(b *Seen) { b.Packages["jq:amd64"] = Package{Version: &y, Arch: []string{"amd64"}} }, ""},
		"a newer version than the pin":    {func(b *Seen) { b.Packages["pin"] = Package{Version: &y} }, "Package[pin] differs"},
		"another mode, as excepted":       {func(b *Seen) { b.Files["/tight"] = File{Kind: "-", Mode: "0o644", Hash: &x} }, ""},
		"another content there":           {func(b *Seen) { b.Files["/tight"] = File{Kind: "-", Mode: "0o600", Hash: &y} }, "File[/tight] differs"},
		"unreadable there":                {func(b *Seen) { b.Files["/tight"] = File{Kind: "-", Mode: "0o644"} }, "File[/tight] differs"},
		"the account is root (a10)":       {func(b *Seen) { u := b.Users["ops"]; u.UID, u.Root = 0, true; b.Users["ops"] = u }, "User[ops] differs"},
		"shares a number":                 {func(b *Seen) { u := b.Users["ops"]; u.Shares = []string{"x"}; b.Users["ops"] = u }, "User[ops] differs"},
		"one more key lets him in":        {func(b *Seen) { u := b.Users["ops"]; u.Keys = &x; b.Users["ops"] = u }, "User[ops] differs"},
		"his keys can't be read":          {func(b *Seen) { u := b.Users["ops"]; u.Keys = nil; b.Users["ops"] = u }, "User[ops] differs"},
		"key without its options (a11)":   {func(b *Seen) { b.Keys["root:1"] = Key{There: true, With: "none"} }, "Ssh_authorized_key[backup] differs"},
		"what the command did is missing": {func(b *Seen) { b.Files["/sed"] = File{Kind: "-", Hash: &y} }, "Exec[sed] differs in /sed"},
		"its line is another":             {func(b *Seen) { b.Lines["/args ^--config="] = &y }, "Exec[sed] differs in /args ^--config="},
		"its line can't be read":          {func(b *Seen) { b.Lines["/args ^--config="] = nil }, "Exec[sed] differs in /args ^--config="},
		"its file is gone":                {func(b *Seen) { b.Files["/sed"] = File{Kind: "absent"} }, "Exec[sed] differs in /sed"},
		"nobody may read it":              {func(b *Seen) { b.Files["/root-only"] = File{Kind: "-"} }, "File[/root-only] differs"},
	} {
		t.Run(name, func(t *testing.T) {
			b := see()
			c.bend(b)
			if got := strings.Join(s.missing(see(), b), " | "); got != c.want && (c.want == "" || !strings.Contains(got, c.want)) {
				t.Fatalf("%q, want %q", got, c.want)
			}
		})
	}
	a, b := see(), see()
	a.Files["/root-only"], b.Files["/root-only"] = File{Kind: "-"}, File{Kind: "-"}
	if got := s.missing(a, b); len(got) != 1 || got[0] != "File[/root-only] can't be compared" {
		t.Fatal(got)
	}
	a, b = see(), see()
	a.Trees["/deep"], b.Trees["/deep"] = Tree{Unread: true}, Tree{Unread: true}
	if got := s.missing(a, b); len(got) != 1 || got[0] != "File[/deep]/** can't be compared" {
		t.Fatal(got)
	}
	a, b = see(), see()
	a.Keys["root:1"], b.Keys["root:1"] = Key{Unread: true}, Key{Unread: true}
	if got := s.missing(a, b); len(got) != 1 {
		t.Fatal(got)
	}
}

// A token that turns by itself may do so without spoiling the scorecard; its
// rights may not change unseen: they are compared with the rebuilt host.
func TestMovesByItself(t *testing.T) {
	w := newWorld(t)
	w.r.set.Except = append(w.r.set.Except, Exception{Resource: `File\[/etc/deep\]/token`, Why: "x", MayDiffer: []string{"content"}, Moves: true, re: regexp.MustCompile(`^File\[/etc/deep\]/token$`)})
	for _, h := range []Seen{w.alpha, w.beta} {
		h.Trees["/etc/deep"].Inside["token"] = File{Kind: "-", Mode: "0o600", Touched: 1}
	}
	w.ready()
	w.alpha.Trees["/etc/deep"].Inside["token"] = File{Kind: "-", Mode: "0o600", Touched: 2}
	w.yes()
	w.alpha.Trees["/etc/deep"].Inside["token"] = File{Kind: "-", Mode: "0o644", Hash: &other}
	if got := w.lacks(w.must(w.r.Record)); len(got) == 0 {
		t.Fatal("open to all, and nobody said so")
	}
}

func TestTwoAtOnce(t *testing.T) {
	w := newWorld(t)
	w.ready()
	other := newWorld(t)
	other.r.set.Book, other.r.set.key, other.now = w.r.set.Book, w.r.set.key, w.now
	w.onLook = func() {
		w.onLook = nil
		other.refuse(other.r.Record, "somebody else") // another process
		w.refuse(w.r.Look, "somebody else")           // the same one
		w.now = w.now.Add(-time.Minute)
	}
	w.must(w.r.Record)
}

func TestAnswerOrNothing(t *testing.T) {
	now := time.Unix(1000, 0)
	at := Place{Name: "alpha"}
	good := `{"v":1,"nonce":"n","host":"alpha","machine":"m","boot":"b","born":1,"at":1000,"agent":null,"failed":["a\n{\"end\":\"n\"}"],"files":{},"packages":{},"units":{},"trees":{},"lines":{},"users":{},"groups":{},"keys":{},"end":"n"}`
	if s, err := parseSeen([]byte(good), Ask{Nonce: "n"}, at, now); err != nil || len(s.Failed) != 1 {
		t.Fatal(err)
	}
	for i := range good[:len(good)-1] {
		if _, err := parseSeen([]byte(good[:i]), Ask{Nonce: "n"}, at, now); err == nil {
			t.Fatalf("took an answer cut at %d", i)
		}
	}
	for name, raw := range map[string]string{
		"two answers": good + good, "a line after": good + "\nok", "another question": strings.Replace(good, `"nonce":"n"`, `"nonce":"o"`, 1), "no end": strings.Replace(good, `"end":"n"}`, `"end":""}`, 1),
		"unknown field": strings.Replace(good, `"v":1`, `"v":1,"ok":true`, 1), "no machine": strings.Replace(good, `"machine":"m"`, `"machine":""`, 1),
	} {
		if _, err := parseSeen([]byte(raw), Ask{Nonce: "n"}, at, now); err == nil {
			t.Error("took", name)
		}
	}
	if _, err := parseSeen([]byte(good), Ask{Nonce: "n", Files: []string{"/a"}}, at, now); err == nil {
		t.Error("took an answer that leaves a question out")
	}
}

// The exact bytes the reader signs: sorted, no spaces, ASCII.
func TestPlainJSON(t *testing.T) {
	got, err := plainJSON(map[string]any{"b": "ä< 🦊\"", "a": json.Number("12")})
	if want := `{"a":12,"b":"\u00e4<\u2028\ud83e\udd8a\""}`; err != nil || string(got) != want {
		t.Fatalf("%s, want %s", got, want)
	}
}

const listFile = "# still old: alpha, gamma\nall:\n  old:\n    hosts:\n      alpha:\n      gamma:\n  vars: {x: 1, drain: \"no\", window: \"1:30\", tpl: \"{{ x }}\"}\n"

// forge is a GitLab with one project; each test bends one page of it.
func forge(t *testing.T, w *world, bend func(page map[string]any)) *GitLab {
	head, main := strings.Repeat("a", 40), strings.Repeat("b", 40)
	file := func(s string) map[string]any {
		return map[string]any{"encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte(s)), "content_sha256": sum([]byte(s))}
	}
	verdict := map[string]any{"kind": w.r.set.Review.Kind, "by": w.r.set.Review.By, "project": "group/hosts", "mr": 7, "commit": head, "target": "main", "verdict": "pass", "fault": "", "model": "two", "at": w.now.Unix(), "stopped_before": 0}
	plain, _ := plainJSON(verdict)
	note, _ := json.Marshal(map[string]any{"verdict": verdict, "signature": ed25519.Sign(w.checker, plain)})
	mr := map[string]any{"iid": 7, "state": "opened", "sha": head, "created_at": w.now, "author": map[string]any{"id": 1, "username": "maker"}, "source_branch": "cut", "target_branch": "main",
		"source_project_id": 3, "target_project_id": 3, "diff_refs": map[string]any{"base_sha": main, "head_sha": head}}
	page := map[string]any{
		"repository/branches/main":                 map[string]any{"commit": map[string]any{"id": main}},
		"repository/files/hosts.yml?" + main:       file(listFile),
		"repository/files/hosts.yml?" + head:       file(strings.Replace(listFile, "      alpha:\n", "", 1)),
		"merge_requests":                           []any{mr},
		"merge_requests/7":                         mr,
		"merge_requests/7/diffs":                   []any{map[string]any{"old_path": "hosts.yml", "new_path": "hosts.yml", "a_mode": "100644", "b_mode": "100644"}},
		"merge_requests/7/commits":                 []any{map[string]any{"id": head, "author_email": "maker@example", "committer_email": "maker@example", "message": "alpha leaves\n\nAgent: one\n"}},
		"merge_requests/7/notes":                   []any{map[string]any{"body": "fine"}, map[string]any{"body": "```json\n" + string(note) + "\n```"}},
		"events":                                   []any{map[string]any{"author_username": "helper", "action_name": "pushed new", "push_data": map[string]any{"ref": "cut", "ref_type": "branch", "commit_to": head}}},
		"repository/commits/" + head + "/statuses": []any{map[string]any{"id": 5, "sha": head, "name": "runner/apply", "status": "success", "description": "no changes", "finished_at": w.now, "author": map[string]any{"id": 17}}},
	}
	if bend != nil {
		bend(page)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet || req.Header.Get("PRIVATE-TOKEN") != "t" {
			t.Errorf("%s with token %q", req.Method, req.Header.Get("PRIVATE-TOKEN"))
		}
		path, _ := url.PathUnescape(strings.TrimPrefix(req.URL.EscapedPath(), "/api/v4/projects/group%2Fhosts/"))
		if r := req.URL.Query().Get("ref"); r != "" {
			path += "?" + r
		}
		out, ok := page[path]
		if want := req.URL.Query().Get("state"); path == "merge_requests" && want == "opened" {
			open := []any{}
			for _, m := range out.([]any) {
				if m.(map[string]any)["state"] == want {
					open = append(open, m)
				}
			}
			out = open
		}
		if !ok {
			t.Errorf("asked for %s", path)
			rw.WriteHeader(404)
			return
		}
		rw.Header().Set("Date", w.now.Format(http.TimeFormat))
		_ = json.NewEncoder(rw).Encode(out)
	}))
	t.Cleanup(srv.Close)
	set := *w.r.set
	set.Forge.URL = srv.URL
	return &GitLab{set: &set, hc: srv.Client(), now: func() time.Time { return w.now }, token: func(context.Context) (string, error) { return "t", nil }}
}

func TestFind(t *testing.T) {
	w := newWorld(t)
	sw, err := forge(t, w, nil).Find(context.Background(), "alpha")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(sw.Authors, sw.Models, sw.Plan) != "[helper maker maker@example] [one] 5" || sw.Review == nil || sw.Review.Model != "two" {
		t.Fatalf("%+v", sw)
	}
	head := strings.Repeat("a", 40)
	statuses := "repository/commits/" + head + "/statuses"
	list := func(s string) func(map[string]any) {
		return func(p map[string]any) {
			p["repository/files/hosts.yml?"+head] = map[string]any{"encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte(s)), "content_sha256": sum([]byte(s))}
		}
	}
	cutover := strings.Replace(listFile, "      alpha:\n", "", 1)
	field := func(path, name string, v any) func(map[string]any) {
		return func(p map[string]any) {
			m, ok := p[path].(map[string]any)
			if !ok {
				m = p[path].([]any)[0].(map[string]any)
			}
			m[name] = v
		}
	}
	// so many closed requests for the same host, each with the reader's signed stop
	stops := func(n int) func(map[string]any) {
		return func(p map[string]any) {
			for i := 20; i < 20+n; i++ {
				v := map[string]any{"kind": w.r.set.Review.Kind, "by": w.r.set.Review.By, "project": "group/hosts", "mr": i, "commit": head, "target": "main", "verdict": "stop", "fault": "x", "model": "two", "at": w.now.Unix(), "stopped_before": 0}
				plain, _ := plainJSON(v)
				raw, _ := json.Marshal(map[string]any{"verdict": v, "signature": ed25519.Sign(w.checker, plain)})
				p["merge_requests"] = append(p["merge_requests"].([]any), map[string]any{"iid": i, "state": "closed", "sha": head})
				p[fmt.Sprintf("merge_requests/%d/notes", i)] = []any{map[string]any{"body": string(raw)}, map[string]any{"body": string(raw)}}
			}
		}
	}
	for _, bend := range []func(map[string]any){stops(2), list(strings.Replace(cutover, "alpha, gamma", "gamma", 1))} { // two stops, or a comment that changes too: fine
		if _, err := forge(t, w, bend).Find(context.Background(), "alpha"); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		bend func(map[string]any)
		want string
	}{
		"a variable changed":      {list(strings.Replace(cutover, "x: 1", "x: 2", 1)), "does more than"},
		"two leave":               {list(strings.Replace(cutover, "      gamma:\n", "      beta:\n", 1)), "does more than"},
		"a second document":       {list(cutover + "---\nall: {}\n"), "second document"},
		"a name twice":            {list(cutover + "all: {}\n"), "can't be read"},
		"no for \"no\" (a02)":     {list(strings.Replace(cutover, `drain: "no"`, "drain: no", 1)), "does more than"},
		"1:30 for \"1:30\" (a02)": {list(strings.Replace(cutover, `"1:30"`, "1:30", 1)), "does more than"},
		"a tag (a02)":             {list(strings.Replace(cutover, `tpl: "`, `tpl: !unsafe "`, 1)), "does more than"},
		"an old branch (a04)":     {field("events", "action_name", "pushed to"), "somebody may be missing"},
		"stopped on others (a03)": {stops(3), "stopped alpha 3 times in 14 days, on 3 requests"},
		"a second file": {func(p map[string]any) {
			p["merge_requests/7/diffs"] = append(p["merge_requests/7/diffs"].([]any), map[string]any{"new_path": "x"})
		}, "changes more than"},
		"made executable":        {field("merge_requests/7/diffs", "b_mode", "100755"), "changes more than"},
		"from a fork":            {field("merge_requests/7", "source_project_id", 4), "another project"},
		"main moved":             {field("merge_requests/7", "diff_refs", map[string]any{"base_sha": head, "head_sha": head}), "not on top of"},
		"two requests":           {func(p map[string]any) { m := p["merge_requests"].([]any); p["merge_requests"] = append(m, m[0]) }, "2 open"},
		"none":                   {func(p map[string]any) { p["merge_requests"] = []any{} }, "0 open"},
		"plan by somebody else":  {field(statuses, "author", map[string]any{"id": 1}), "no plan by the runner"},
		"plan of another commit": {field(statuses, "sha", strings.Repeat("c", 40)), "no plan by the runner"},
		"plan with changes":      {field(statuses, "description", "2 hosts change"), "2 hosts change"},
		"a newer plan that failed": {func(p map[string]any) {
			p[statuses] = append(p[statuses].([]any), map[string]any{"id": 6, "sha": head, "name": "runner/apply", "status": "failed", "author": map[string]any{"id": 17}})
		}, "but failed"},
		"nobody pushed": {func(p map[string]any) { p["events"] = []any{} }, "who pushed"},
		"file cut":      {field("repository/files/hosts.yml?"+head, "content", base64.StdEncoding.EncodeToString([]byte(cutover[:30]))), "came cut"},
		"already merged": {func(p map[string]any) {
			list(cutover)(p)
			p["repository/files/hosts.yml?"+strings.Repeat("b", 40)] = p["repository/files/hosts.yml?"+head]
		}, "switch is merged"},
	} {
		t.Run(name, func(t *testing.T) {
			if sw, err := forge(t, w, c.bend).Find(context.Background(), "alpha"); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%+v, %v; want %q", sw, err, c.want)
			}
		})
	}
}
