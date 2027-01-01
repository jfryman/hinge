package record

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jfryman/hinge/internal/score"
)

// Recorder is the witness.
type Recorder struct {
	set   *Settings
	eyes  Eyes
	forge interface {
		Find(ctx context.Context, host string) (*Switch, error)
		open(ctx context.Context, host string) (string, string, map[string]any, []mergeRequest, error)
	}
	bell interface {
		value(ctx context.Context, query string) (int64, error)
		loaded(ctx context.Context, rule string) error
		heads(ctx context.Context, book string) (map[string]int, error)
		host(Ring) string
		check(context.Context, Ring) error
	}
	sign func(context.Context, []byte) ([]byte, error)
	now  func() time.Time
	done func(context.Context)
	mu   sync.Mutex
}

// No is a refusal: nothing is signed, and this is why.
type No struct{ Why string }

func (n *No) Error() string { return n.Why }

func no(f string, a ...any) error { return &No{fmt.Sprintf(f, a...)} }

// Card is the old one's scorecard with what is needed to compare fairly later.
type Card struct {
	Rows    map[string]score.Baseline `json:"rows"`
	Sign    []byte                    `json:"sign"`
	Machine string                    `json:"machine"`
	Catalog string                    `json:"catalog"`
	Units   []string                  `json:"units"`   // the units that were active, by name
	Secrets []string                  `json:"secrets"` // the secret files that were there
	States  map[string]string         `json:"states"`  // what each thing looked like, as a short hash
}

// Look is one whole look at a host.
type Look struct {
	State   string           `json:"state"` // on, off, or between
	Odd     []string         `json:"odd,omitempty"`
	Machine string           `json:"machine"`
	Boot    string           `json:"boot"`
	Catalog string           `json:"catalog"`
	HostAt  float64          `json:"host_at"`
	Start   bool             `json:"startable"`
	Run     *Run             `json:"run"`
	Units   []string         `json:"units"`
	Secrets []string         `json:"secrets"`
	Rows    map[string]int64 `json:"rows"`
	Rebuilt *Rebuilt         `json:"rebuilt,omitempty"`
	Gaps    []string         `json:"gaps,omitempty"` // what could not be measured, and why

	states map[string]string
}

// where says in which state the old way is, and why it is neither.
func (l *Look) where() string {
	if len(l.Odd) > 0 {
		return l.State + " (" + cut(strings.Join(l.Odd, "; ")) + ")"
	}
	return l.State
}

// Rebuilt is what was seen on the host that never had the old way.
type Rebuilt struct {
	Name    string   `json:"name"`
	Machine string   `json:"machine"`
	Born    int64    `json:"born"`
	Missing []string `json:"missing"`
}

const (
	cardAge    = 30 * 24 * time.Hour
	rebuiltAge = 30 * 24 * time.Hour
	runAge     = 2 * time.Hour // an agent that runs every 30 to 60 minutes
)

// New makes the witness from its settings, with the real world behind it.
func New(set *Settings) *Recorder {
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext, TLSHandshakeTimeout: 10 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	bao := &Bao{set: set, hc: hc, now: time.Now}
	return &Recorder{set: set, now: time.Now, sign: bao.Sign, done: bao.Logout,
		eyes:  &sshEyes{set: set, bao: bao, now: time.Now},
		forge: &GitLab{set: set, hc: hc, now: time.Now, token: bao.forgeToken},
		bell:  &Bell{set: set, hc: hc, now: time.Now}}
}

// run holds the book for one command. A second one at the same time is told
// so, and a clock that jumps meanwhile spoils everything that was seen.
func (r *Recorder) run(ctx context.Context, host string, f func(*Book, Host) error) error {
	h, ok := r.set.Hosts[host]
	if !ok {
		return no("%q is not a host I know", cut(host))
	}
	if !r.mu.TryLock() {
		return errBusy
	}
	defer r.mu.Unlock()
	defer r.done(context.WithoutCancel(ctx))
	b, err := openBook(r.set, r.sign, r.now().UTC())
	if err != nil {
		return err
	}
	defer b.close()
	heads, err := r.bell.heads(ctx, filepath.Base(r.set.Book))
	if err != nil {
		return err
	}
	if err := b.whole(heads); err != nil {
		return err
	}
	return f(b, h)
}

// steady runs f and refuses its result if the wall clock did not move with
// the time that passed.
func (r *Recorder) steady(f func() error) error {
	wall, mono := r.now().Round(0), time.Now()
	if err := f(); err != nil {
		return err
	}
	if d := r.now().Round(0).Sub(wall) - time.Since(mono); d > 2*time.Second || d < -2*time.Second {
		return no("my clock jumped by %s while I looked", d.Round(time.Second))
	}
	return nil
}

// see looks at one host twice: first what the old way looks after, then the
// state of each of those things. Both answers must be about the same thing.
func (r *Recorder) see(ctx context.Context, name string, h Host) (*Seen, error) {
	at := Place{Name: name, Address: h.Address, Alias: h.Alias}
	first, err := r.eyes.Look(ctx, at, r.set.askFor(nil))
	if err != nil {
		return nil, err
	}
	if first.Agent == nil {
		return nil, no("%s: the old way isn't there at all", name)
	}
	s, err := r.eyes.Look(ctx, at, r.set.askFor(first.Agent.Wants))
	if err != nil {
		return nil, err
	}
	if !same(first, s) {
		return nil, no("%s changed while I looked", name)
	}
	return s, nil
}

func same(a, b *Seen) bool {
	return a.Agent != nil && b.Agent != nil && a.Machine == b.Machine && a.Boot == b.Boot && a.Agent.Catalog == b.Agent.Catalog && of(a.Agent) == of(b.Agent)
}

func of(a *Agent) string {
	switch {
	case a.Lock && a.Service != "active" && !a.Running && len(a.Odd) == 0:
		return "off"
	case !a.Lock && a.Service == "active":
		return "on"
	}
	return "between"
}

// clean says what is wrong with the last run of the old way, "" if nothing:
// a real one, whole, with a fresh catalog, that had nothing to do.
func clean(a *Agent) string {
	n := a.Run
	switch {
	case n == nil || n.OutOfSync == nil || n.Failed == nil || n.Total == nil || *n.Total == 0:
		return "its last run can't be read"
	case n.Dry:
		return "its last run was only a dry run"
	case !n.Completed || n.Cached:
		return "its last run was not whole"
	case !a.Same || n.Version != a.Version:
		return "the catalog there is not the one that ran"
	case *n.OutOfSync+*n.Failed != 0:
		return fmt.Sprintf("its last run had %d things out of place and %d failed", *n.OutOfSync, *n.Failed)
	}
	return ""
}

// idle: with the old way off somebody may have asked it once more what it
// would do. Nothing, is a fine answer; for the way back only a real run counts.
func idle(n *Run) bool {
	return n != nil && n.Dry && n.Completed && !n.Cached && n.OutOfSync != nil && n.Failed != nil && n.Total != nil && *n.Total > 0 && *n.OutOfSync+*n.Failed == 0
}

// look measures everything that can be measured now.
func (r *Recorder) look(ctx context.Context, name string, h Host) (*Look, *Seen, error) {
	s, err := r.see(ctx, name, h)
	if err != nil {
		return nil, nil, err
	}
	a := s.Agent
	l := &Look{State: of(a), Machine: s.Machine, Boot: s.Boot, Catalog: a.Catalog, HostAt: s.At, Start: a.Startable, Run: a.Run, Rows: map[string]int64{}, Odd: a.Odd, states: r.set.states(s)}
	for _, w := range a.Wants {
		switch {
		case w.Type == "Service" && s.Units[w.Name].Active == "active":
			l.Units = append(l.Units, w.Name)
		case w.Type == "File" && w.Secret && s.Files[w.Name].Kind == "-" && !s.Files[w.Name].Empty:
			l.Secrets = append(l.Secrets, w.Name)
		}
	}
	slices.Sort(l.Units)
	slices.Sort(l.Secrets)
	l.Units, l.Secrets = slices.Compact(l.Units), slices.Compact(l.Secrets)
	l.Rows["failed_units"] = int64(len(s.Failed))
	if why := clean(a); why != "" && !(l.State == "off" && idle(a.Run)) {
		l.Gaps = append(l.Gaps, "changed: "+why)
	} else {
		l.Rows["changed"] = 0
	}
	for _, row := range r.set.Rows {
		var err error
		if row.Rule != "" {
			err = r.bell.loaded(ctx, row.Rule)
		}
		var v int64
		if err == nil {
			v, err = r.bell.value(ctx, strings.NewReplacer("{host}", name, "{address}", bare(h.Address)).Replace(row.Query))
		}
		if err != nil {
			l.Gaps = append(l.Gaps, row.Name+": "+err.Error())
			continue
		}
		l.Rows[row.Name] = v
	}
	if h.Rebuilt == nil {
		l.Gaps = append(l.Gaps, "unowned: no host was built without the old way to compare with")
		return l, s, nil
	}
	if gap := r.compare(ctx, l, s, *h.Rebuilt); gap != "" {
		l.Gaps = append(l.Gaps, "unowned: "+gap)
	}
	return l, s, nil
}

func (r *Recorder) compare(ctx context.Context, l *Look, old *Seen, at Place) string {
	b, err := r.eyes.Look(ctx, at, r.set.askFor(old.Agent.Wants))
	switch {
	case err != nil:
		return err.Error()
	case b.Agent != nil:
		return at.Name + " has or had the old way too"
	case b.Machine == old.Machine:
		return at.Name + " is the same machine"
	case r.now().Sub(time.Unix(b.Born, 0)) > rebuiltAge:
		return at.Name + " was not built in the last 30 days"
	}
	l.Rebuilt = &Rebuilt{Name: at.Name, Machine: b.Machine, Born: b.Born, Missing: r.set.missing(old, b)}
	l.Rows["unowned"] = int64(len(l.Rebuilt.Missing))
	return ""
}

// Lock measures the old one and signs its scorecard, before the switch exists.
func (r *Recorder) Lock(ctx context.Context, host string) (any, error) {
	var out *Entry
	err := r.run(ctx, host, func(b *Book, h Host) error {
		_, _, _, found, err := r.forge.open(ctx, host)
		if err != nil {
			return err
		}
		if len(found) > 0 {
			return no("!%d is open already: too late for a scorecard. Close it, lock, open a new one", found[0].IID)
		}
		var l *Look
		var s *Seen
		if err := r.steady(func() (err error) { l, s, err = r.look(ctx, host, h); return }); err != nil {
			return err
		}
		if l.State != "on" {
			return no("%s: the old way is %s, a scorecard is measured while it works", host, l.where())
		}
		if _, ok := l.Rows["changed"]; !ok {
			return no("%s: %s", host, l.Gaps[0])
		}
		if age := l.HostAt - l.Run.Time; age < 0 || age > runAge.Seconds() {
			return no("%s: the old way's last run is %s ago", host, time.Duration(age*float64(time.Second)).Round(time.Minute))
		}
		for _, w := range s.Agent.Wants { // stopped by hand since the last run, it would be a low bar
			if w.Running && !slices.Contains(l.Units, w.Name) {
				return no("%s isn't well: %s should run and doesn't", host, w.Name)
			}
		}
		if l.Rows["failed_units"] > 0 || len(l.Units) == 0 {
			return no("%s isn't well: %d failed units, %d of its own active", host, l.Rows["failed_units"], len(l.Units))
		}
		c := &Card{Machine: l.Machine, Catalog: l.Catalog, Units: l.Units, Secrets: l.Secrets, States: l.states, Rows: map[string]score.Baseline{
			"changed": {Direction: "max", Value: new(int64)}, "unowned": {Direction: "max", Value: new(int64)}, "failed_units": {Direction: "max", Value: new(int64)}}}
		put := func(name, direction string, v int64) { c.Rows[name] = score.Baseline{Direction: direction, Value: &v} }
		put("named_units_active", "min", int64(len(l.Units)))
		put("secret_files", "min", int64(len(l.Secrets)))
		for _, row := range r.set.Rows {
			v, ok := l.Rows[row.Name]
			if !ok {
				return no("%s: %s can't be measured", host, row.Name)
			}
			if worse(row.Direction, v, row.Bar) {
				return no("%s isn't well: %s is %d", host, row.Name, v)
			}
			put(row.Name, row.Direction, v)
		}
		for _, e := range b.all {
			if e.Card != nil && e.Host != host && e.Card.Machine == c.Machine && r.now().Sub(e.At) < cardAge {
				return no("%s is the machine that I know as %s", host, e.Host)
			}
		}
		if last := b.card(host); last != nil && r.now().Sub(last.At) < cardAge {
			for name, base := range last.Card.Rows {
				if now, ok := c.Rows[name]; !ok || now.Direction != base.Direction || worse(base.Direction, *now.Value, *base.Value) {
					return no("%s: %s is worse than on my scorecard of %s", host, name, last.At.Format(time.RFC3339))
				}
			}
		}
		at := r.now().UTC()
		act := r.action(host, at, c)
		payload, err := score.CardPayload(*act)
		if err != nil {
			return err
		}
		if c.Sign, err = r.sign(ctx, payload); err != nil {
			return err
		}
		out, err = b.add(ctx, Entry{At: at, Host: host, Card: c})
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func worse(direction string, v, bar int64) bool {
	return direction == "min" && v < bar || direction == "max" && v > bar || direction != "min" && direction != "max"
}

func (r *Recorder) action(host string, locked time.Time, c *Card) *score.Action {
	return &score.Action{Class: "replacement", Target: host, Place: "swaps", Count: 1, Swap: &score.Replacement{
		Old: host + "/" + r.set.Old, New: host + "/" + r.set.New, Mode: "park", Locked: locked, Card: c.Rows, CardSignature: c.Sign}}
}

// Look writes down what is there now. The way back is proven by three of them:
// off, on again with a clean run in between, off.
func (r *Recorder) Look(ctx context.Context, host string) (any, error) {
	var out *Entry
	err := r.run(ctx, host, func(b *Book, h Host) error {
		if b.card(host) == nil {
			return no("%s has no scorecard, lock it first", host)
		}
		var l *Look
		if err := r.steady(func() (err error) { l, _, err = r.look(ctx, host, h); return }); err != nil {
			return err
		}
		var err error
		out, err = b.add(ctx, Entry{At: r.now().UTC(), Host: host, Look: l})
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Heard writes down the bells that ring for hosts with a scorecard, after
// asking whether they really do.
func (r *Recorder) Heard(ctx context.Context, rings []Ring) error {
	var errs []error
	for _, ring := range rings {
		host := r.bell.host(ring)
		if host == "" {
			continue
		}
		errs = append(errs, r.run(ctx, host, func(b *Book, _ Host) error {
			if b.card(host) == nil {
				return nil
			}
			for _, e := range b.all { // Alertmanager repeats itself
				if e.Ring != nil && e.Ring.Fingerprint == ring.Fingerprint && e.Ring.StartsAt.Equal(ring.StartsAt) {
					return nil
				}
			}
			if err := r.bell.check(ctx, ring); err != nil {
				return no("%s: %v", ring.Labels["alertname"], err)
			}
			_, err := b.add(ctx, Entry{At: r.now().UTC(), Host: host, Ring: &ring})
			return err
		}))
	}
	return errors.Join(errs...)
}

// Record reads everything again right before the switch and signs what it
// saw. What was never seen stays empty, and the gate says so by name. What
// doesn't fit together is refused here, since the gate could not see it.
func (r *Recorder) Record(ctx context.Context, host string) (any, error) {
	var act *score.Action
	err := r.run(ctx, host, func(b *Book, h Host) error {
		return r.steady(func() (err error) { act, err = r.record(ctx, b, host, h); return })
	})
	if err != nil {
		return nil, err
	}
	return act, nil
}

func (r *Recorder) record(ctx context.Context, b *Book, host string, h Host) (*score.Action, error) {
	card := b.card(host)
	if card == nil {
		return nil, no("%s has no scorecard, lock it first", host)
	}
	c := card.Card
	if r.now().Sub(card.At) > cardAge {
		return nil, no("%s: the scorecard is more than 30 days old, lock again", host)
	}
	sw, err := r.forge.Find(ctx, host)
	if err != nil {
		return nil, err
	}
	if !sw.Built.After(card.At) {
		return nil, no("!%d was opened before the scorecard: close it and open a new one", sw.MR)
	}
	now, _, err := r.look(ctx, host, h)
	if err != nil {
		return nil, err
	}
	if now.Machine != c.Machine {
		return nil, no("%s is another machine than the one with the scorecard", host)
	}
	if now.Catalog != c.Catalog {
		return nil, no("%s: the old way wants something else than on the scorecard: lock again", host)
	}
	if moved := differs(c.States, now.states); len(moved) > 0 {
		return nil, no("%s was changed since the scorecard: %s", host, cut(strings.Join(moved, ", ")))
	}
	if now.State != "off" {
		return nil, no("%s: the old way is %s, it has to be off when I sign", host, now.where())
	}

	at := r.now().UTC()
	act := r.action(host, card.At, c)
	w, digest := act.Swap, sw.Digest(r.set.Forge.Project, host)
	act.ID, act.Digest = fmt.Sprintf("swap-%s-%d-%d", host, sw.MR, len(b.all)+1), digest
	act.Asker, act.Authors = sw.Author, sw.Authors
	w.Built, w.BuilderModels = sw.Built, sw.Models

	// The way back, and the comparison that the second reader could know of.
	var off, back, compared *Entry
	for i := card.Seq; i < len(b.all); i++ {
		e := &b.all[i]
		if v := sw.Review; v != nil && e.At.After(v.At) {
			break // later than the review: the second reader could not have known it
		}
		switch {
		case e.Host != host || e.At.Before(sw.Built):
		case e.Ring != nil && e.Ring.StartsAt.Before(sw.Built): // one that somebody forgot: it rang for something else
		case e.Ring != nil:
			w.Alarm = score.Observation{At: e.At, Record: e.hash, Pass: true, Of: host + "/bell"}
		case e.Look == nil:
		case e.Look.Machine != c.Machine || e.Look.Catalog != c.Catalog:
			off, back, compared = nil, nil, nil // something else ran in between
		case e.Look.State == "off":
			compared = e
			if back == nil {
				off = e
			}
		case e.Look.State == "on" && off != nil && has(e.Look.Rows, "changed") && !e.Look.Run.Dry && e.Look.Run.Time > off.Look.HostAt:
			back = e
		}
	}
	tried := back != nil && compared != nil && compared.Seq > back.Seq // off, on, and off again
	if tried {
		w.Rollback = score.Observation{At: back.At, Record: back.hash, Pass: true, Of: w.Old}
	}
	w.Results = map[string]*int64{}
	if tried && compared.Look.Run != nil && now.Run != nil && !now.Run.Dry && now.Run.Time != compared.Look.Run.Time {
		return nil, no("%s: the old way ran while it was off", host)
	}
	if compared != nil {
		w.Compared = compared.At
		for name, base := range w.Card { // the worse of then and now
			v, ok := result(name, compared.Look, c)
			n, ok2 := result(name, now, c)
			if !ok || !ok2 {
				continue
			}
			if worse(base.Direction, n, v) {
				v = n
			}
			w.Results[name] = &v
		}
		if then := compared.Look.Rebuilt; then != nil && now.Rebuilt != nil {
			w.Restore = score.Observation{At: compared.At, Record: compared.hash, Pass: now.Rebuilt.Machine == then.Machine, Of: host + "/rebuilt"}
		}
	}
	if v := sw.Review; v != nil {
		w.Review = score.Observation{At: v.At, Record: v.Record, Pass: true, Of: digest}
		w.Checker, w.CheckerModel = v.By, v.Model
	}

	// Last look: nothing may have moved while I read.
	s, err := r.eyes.Look(ctx, Place{Name: host, Address: h.Address, Alias: h.Alias}, r.set.askFor(nil))
	if err != nil {
		return nil, err
	}
	if s.Agent == nil || s.Machine != now.Machine || s.Boot != now.Boot || s.Agent.Catalog != now.Catalog || of(s.Agent) != "off" {
		return nil, no("%s changed while I looked", host)
	}
	again, err := r.forge.Find(ctx, host)
	if err != nil {
		return nil, err
	}
	if again.Digest(r.set.Forge.Project, host) != digest {
		return nil, no("!%d changed while I looked", sw.MR)
	}
	// Only what was seen: the old way is off, could start, and refuses. Who writes
	// from now on nobody can see before the merge, so Writer stays empty.
	w.Parked, w.Off, w.Startable, w.Fenced = r.now().UTC(), of(s.Agent) == "off", s.Agent.Startable, s.Agent.Lock
	w.Merge = &score.Merge{Project: r.set.Forge.Project, Request: sw.MR, Commit: sw.Commit, Base: sw.Main}
	w.Planned = &score.Observation{At: sw.PlanAt, Record: sw.PlanSum, Pass: true, Of: sw.Commit}
	act.Lookups = r.lookups(b, host, tried, at)

	act.At = r.now().UTC()
	payload, err := score.SwapPayload(*act)
	if err != nil {
		return nil, err
	}
	if w.Signature, err = r.sign(ctx, payload); err != nil {
		return nil, err
	}
	if _, err := b.add(ctx, Entry{At: r.now().UTC(), Host: host, Swap: &Done{Digest: digest, MR: sw.MR, Card: card.Seq}}); err != nil {
		return nil, err
	}
	return act, nil
}

func differs(a, b map[string]string) (out []string) {
	for name, v := range a {
		if b[name] != v {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func has(rows map[string]int64, name string) bool { _, ok := rows[name]; return ok }

// result is one row of the new way. Counts alone lie: a new unit can hide a
// lost one, so the names on the scorecard count.
func result(name string, l *Look, c *Card) (int64, bool) {
	among := func(want, got []string) (n int64) {
		for _, w := range want {
			if slices.Contains(got, w) {
				n++
			}
		}
		return n
	}
	switch name {
	case "named_units_active":
		return among(c.Units, l.Units), true
	case "secret_files":
		return among(c.Secrets, l.Secrets), true
	}
	v, ok := l.Rows[name]
	return v, ok
}

// lookups are the facts it can vouch for. The rest (money, reach, safety ...)
// is for the areas to say, or stays at its worst.
func (r *Recorder) lookups(b *Book, host string, tried bool, now time.Time) []score.Lookup {
	undo := "known"
	if tried {
		undo = "tried"
	}
	others := map[string]bool{host: true}
	for _, e := range b.all {
		if e.Swap != nil && now.Sub(e.At) < 24*time.Hour {
			others[e.Host] = true
		}
	}
	size := "few"
	if len(others) > r.set.Day.Flood {
		size = "flood"
	} else if len(others) > r.set.Day.Many {
		size = "many"
	}
	var out []score.Lookup
	for _, f := range [][3]string{{"undo", undo, "seen off, on with a clean run, off"}, {"loses", "nothing", "the change is one name out of a list"},
		{"busy", "no", "one open request for this host"}, {"unread", "no", "the whole change was read"}, {"size", size, fmt.Sprintf("%d in 24 hours", len(others))}} {
		out = append(out, score.Lookup{Fact: f[0], Value: f[1], Source: "recorder", Detail: f[2]})
	}
	return out
}

// Serve answers three verbs with a host's name and nothing else, and hears
// Alertmanager. Whoever may call it can make it look, not what it sees.
func (r *Recorder) Serve() http.Handler {
	mux := http.NewServeMux()
	// The last line's number and hash go to Prometheus: outside the book, so that a
	// tail that is cut off is missed.
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		if seq, hash, err := r.set.head(); err == nil && seq > 0 {
			fmt.Fprintf(w, "# TYPE %s gauge\n%s{book=%q,hash=%q} %d\n", headMetric, headMetric, filepath.Base(r.set.Book), hash, seq)
		}
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	for verb, f := range map[string]func(context.Context, string) (any, error){"lock": r.Lock, "look": r.Look, "record": r.Record} {
		mux.HandleFunc("POST /"+verb+"/{host}", func(w http.ResponseWriter, req *http.Request) {
			if req.ContentLength != 0 || req.URL.RawQuery != "" {
				answer(w, nil, no("a host's name is all I take"))
				return
			}
			ctx, stop := context.WithTimeout(req.Context(), 5*time.Minute)
			defer stop()
			out, err := f(ctx, req.PathValue("host"))
			answer(w, out, err)
		})
	}
	mux.HandleFunc("POST /alarm", func(w http.ResponseWriter, req *http.Request) {
		var raw json.RawMessage
		err := json.NewDecoder(http.MaxBytesReader(w, req.Body, 1<<20)).Decode(&raw)
		var rings []Ring
		if err == nil {
			rings, err = parseRings(raw)
		}
		if err == nil {
			err = r.Heard(req.Context(), rings)
		}
		if errors.Is(err, errBusy) { // Alertmanager tries again after a 5xx, not after a 4xx
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		answer(w, map[string]int{"heard": len(rings)}, err)
	})
	return mux
}

func answer(w http.ResponseWriter, out any, err error) {
	w.Header().Set("Content-Type", "application/json")
	var n *No
	switch {
	case errors.Is(err, errBusy):
		w.WriteHeader(http.StatusConflict)
		out = map[string]string{"no": err.Error()}
	case errors.As(err, &n):
		w.WriteHeader(http.StatusUnprocessableEntity)
		out = map[string]string{"no": err.Error()}
	case err != nil:
		w.WriteHeader(http.StatusBadGateway)
		out = map[string]string{"error": err.Error()}
	}
	_ = json.NewEncoder(w).Encode(out)
}
