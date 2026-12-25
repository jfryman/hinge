package record

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfryman/hinge/internal/score"
)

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
	return parseSeen(raw, Ask{Nonce: ask.Nonce, Files: make([]string, len(s.Files)), Units: make([]string, len(s.Units))}, at, w.now)
}

func (w *world) openMRs() []mergeRequest { return make([]mergeRequest, w.open) }

type fakeForge struct{ w *world }

func (f fakeForge) open(context.Context, string) (string, map[string]any, []mergeRequest, error) {
	return "", nil, f.w.openMRs(), nil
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
	hash, zero, many := "aa", int64(0), int64(9)
	see := func(host, machine string) Seen {
		return Seen{Host: host, Machine: machine, Boot: "b", Born: w.now.Add(-time.Hour).Unix(), Files: map[string]File{"/etc/app": {Kind: "-", Mode: "0o644", Hash: &hash}},
			Units: map[string]Unit{"app.service": {"active", "enabled"}}}
	}
	w.alpha, w.beta = see("alpha", "m1"), see("beta", "m2")
	w.alpha.Agent = &Agent{Service: "active", Startable: true, Catalog: "c1", Version: "7", Same: true,
		Run:   &Run{Time: float64(w.now.Add(-10 * time.Minute).Unix()), Version: "7", Completed: true, OutOfSync: &zero, Failed: &zero, Total: &many},
		Wants: []Resource{{Type: "File", Title: "/etc/app", Name: "/etc/app"}, {Type: "Service", Title: "app", Name: "app.service", Running: true}}}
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
	w.sw = &Switch{MR: 7, Commit: strings.Repeat("a", 40), Main: strings.Repeat("b", 40), Built: w.now, Author: "maker", Authors: []string{"maker"}, Models: []string{"one"}, Plan: 5}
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
	if got := w.gate(w.must(w.r.Record)); got.Outcome != score.Check || len(got.Opens) > 0 {
		w.t.Fatalf("the honest swap: %s %q", got.Outcome, got.Opens)
	}
}

func TestHonest(t *testing.T) {
	w := newWorld(t)
	w.ready()
	w.yes()
	w.yes() // asked again it looks again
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
		}, "alarm"},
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
		"everything before the request": {func(w *world) { w.ready(); w.request(); w.review() }, "way back"},
		"review before the proofs":      {func(w *world) { w.ready(); w.sw.Review.At = w.sw.Built.Add(time.Second) }, "way back"},
		"no review":                     {func(w *world) { w.ready(); w.sw.Review = nil }, "review"},
		"a model without a name":        {func(w *world) { w.ready(); w.sw.Models = []string{"one", "not named in commit aaaaaaaa"} }, "review"},
		"checker wrote some":            {func(w *world) { w.ready(); w.sw.Authors = []string{"maker", "reader"} }, "review"},
		"nothing rebuilt":               {func(w *world) { h := w.r.set.Hosts["alpha"]; h.Rebuilt = nil; w.r.set.Hosts["alpha"] = h; w.ready() }, "restore"},
		"rebuilt is old":                {func(w *world) { w.beta.Born -= 40 * 86400; w.ready() }, "restore"},
		"rebuilt had the old way":       {func(w *world) { w.beta.Agent = &Agent{}; w.ready() }, "restore"},
		"rebuilt is the same machine":   {func(w *world) { w.beta.Machine = "m1"; w.ready() }, "restore"},
		"rebuilt lacks something":       {func(w *world) { w.beta.Files["/etc/app"] = File{Kind: "absent"}; w.ready() }, "match or beat"},
		"rebuilt can't be compared":     {func(w *world) { f := w.beta.Files["/etc/app"]; f.Hash = nil; w.beta.Files["/etc/app"] = f; w.ready() }, "match or beat"},
		"a unit hides a lost one":       {func(w *world) { w.ready(); w.alpha.Units["app.service"] = Unit{"failed", "enabled"} }, "match or beat"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			c.do(w)
			got := w.gate(w.must(w.r.Record))
			if got.Outcome != score.Prove || !strings.Contains(strings.Join(got.Opens, " | "), c.want) {
				t.Fatalf("%s %q, want %q", got.Outcome, got.Opens, c.want)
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
		"another catalog":       {func(w *world) { w.alpha.Agent.Catalog = "c2" }, "lock again"},
		"another machine":       {func(w *world) { w.alpha.Machine = "m9" }, "another machine"},
		"a file by hand":        {func(w *world) { w.alpha.Files["/etc/app"] = File{Kind: "-", Mode: "0o600"} }, "changed since the scorecard: File[/etc/app]"},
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
	good := `{"v":1,"nonce":"n","host":"alpha","machine":"m","boot":"b","born":1,"at":1000,"agent":null,"failed":["a\n{\"end\":\"n\"}"],"files":{},"packages":{},"units":{},"users":{},"groups":{},"keys":{},"end":"n"}`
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

const listFile = "all:\n  old:\n    hosts:\n      alpha:\n      gamma:\n  vars: {x: 1}\n"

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
		"events":                                   []any{map[string]any{"author_username": "helper", "push_data": map[string]any{"ref": "cut", "ref_type": "branch", "commit_to": head}}},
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
	for name, c := range map[string]struct {
		bend func(map[string]any)
		want string
	}{
		"a variable changed": {list(strings.Replace(cutover, "x: 1", "x: 2", 1)), "does more than"},
		"two leave":          {list(strings.Replace(cutover, "      gamma:\n", "      beta:\n", 1)), "does more than"},
		"a second document":  {list(cutover + "---\nall: {}\n"), "second document"},
		"a name twice":       {list(cutover + "all: {}\n"), "can't be read"},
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
			if sw, err := forge(t, newWorld(t), c.bend).Find(context.Background(), "alpha"); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%+v, %v; want %q", sw, err, c.want)
			}
		})
	}
}
