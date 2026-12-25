package score

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Outcomes of a score, from the most free to the least.
const (
	Do     = "do"     // enough proof, and none was needed
	Record = "record" // enough proof, D or C
	Check  = "check"  // enough proof, B or better: a second check is among it
	Prove  = "prove"  // not enough proof; Opens says what would be
	Ask    = "ask"    // the owner decides
)

// Part is one part of the risk with the proof it needs and has.
type Part struct {
	Name  string `json:"name"`
	Needs string `json:"needs"`
	Has   string `json:"has"`
	why   string
}

// Result is the score of one action under one book.
type Result struct {
	RestoreAgeSeconds *int64   `json:"restore_age_seconds,omitempty"`
	Merge             *Merge   `json:"merge,omitempty"` // of a replacement: the answer is about this merge and no other
	ID                string   `json:"id,omitempty"`
	Risk              int      `json:"risk"`
	Proof             string   `json:"proof"`
	Kinds             []string `json:"kinds"`
	Opens             []string `json:"opens"`
	Needs             string   `json:"needs"` // the most that any part needs
	Level             int      `json:"level"` // 0 nothing, 1 D or C, 2 B or A, 3 S or the owner
	Outcome           string   `json:"outcome"`
	Parts             []Part   `json:"parts"`
	Facts             Values   `json:"facts"`
	Why               []string `json:"why"`     // the points, largest first
	Steps             []string `json:"steps"`   // names of the steps in Opens
	Minutes           int      `json:"minutes"` // work for all of Opens, a rough guess
	Days              int      `json:"days"`    // time that has to pass
	Book              string   `json:"book"`
	Runs              bool     `json:"runs"` // it changes something that runs, so a second check has something to look at
}

// Evaluate scores one action. now is used for the age of evidence only.
func Evaluate(b *Book, a *Areas, act *Action, now time.Time) Result {
	c := a.command(act)
	if c == nil {
		c = &Command{}
	}
	v, why := a.settle(act)
	shown := shown(a, act, now)
	var gaps []string
	swap := act.Class == "replacement" || act.Swap != nil
	if swap {
		shown, gaps = a.replacement(act, v, now)
	}
	// A merge says by its files which things of others it touches. That it works
	// is another matter, so it counts for this one part only.
	if !swap && c.Files && len(act.Files) > 0 && v["unread"] == "no" {
		shown["other.exact"] = true
	}
	r := measure(b, v, shown)
	r.ID, r.Book, r.Facts, r.Runs = act.ID, b.Hash, v, a.runs(act)
	for _, f := range facts {
		if n := b.Points[f.name+"."+v[f.name]]; n > 0 {
			r.Why = append(r.Why, fmt.Sprintf("+%d %s %s (%s)", n, f.name, v[f.name], why[f.name]))
		}
	}
	sort.SliceStable(r.Why, func(i, j int) bool { return points(r.Why[i]) > points(r.Why[j]) })
	if !swap && (r.Outcome == Prove || r.Outcome == Ask) {
		ways(b, v, shown, c, &r)
	}
	if act.Swap != nil {
		r.Merge = act.Swap.Merge
	}
	if act.Swap != nil && !act.Swap.Restore.At.IsZero() {
		age := int64(now.Sub(act.Swap.Restore.At) / time.Second)
		r.RestoreAgeSeconds = &age
	}
	if len(gaps) > 0 {
		r.Outcome = Prove
		r.Proof = "F"
		r.Opens = gaps // these and no others: free evidence is refused here, so to ask for it would be an errand
	} else if swap && (r.Outcome == Ask || r.Outcome == Prove) {
		for _, p := range r.Parts {
			if gradeRank(p.Has) < gradeRank(p.Needs) {
				r.Opens = append(r.Opens, fmt.Sprintf("not by this road: %s needs %s, a replacement proves %s", p.Name, p.Needs, p.Has))
			}
		}
	}
	return r
}

func points(s string) (n int) {
	fmt.Sscanf(s, "+%d", &n)
	return n
}

// shown is the evidence that counts: from a trusted source, for exactly this
// action, not too old, and a second check only by somebody else.
func shown(a *Areas, act *Action, now time.Time) map[string]bool {
	out := map[string]bool{}
	for _, e := range act.Evidence {
		k, known := evidence[e.Name]
		c := a.command(act)
		if !known || !fits(k.only, c != nil && c.Files) || !has(a.Sources, e.Source) || act.Digest == "" || e.For != act.Digest {
			continue
		}
		if e.At.After(now.Add(5*time.Second)) || k.fresh > 0 && now.Sub(e.At) > k.fresh {
			continue
		}
		if e.Name == "second" && !a.second(act, e.By) {
			continue
		}
		out[e.Name] = true
	}
	return out
}

// second says whether this one's check counts: a login that the areas name as a
// checker, and neither the asker nor an author under any spelling. A forge
// says "helper" where the executor says "agent:helper".
func (a *Areas) second(act *Action, by string) bool {
	bare := func(s string) string { return strings.ToLower(strings.TrimSpace(s[strings.LastIndex(s, ":")+1:])) }
	if !has(a.Checkers, by) || bare(by) == "" || bare(by) == bare(act.Asker) {
		return false
	}
	for _, author := range act.Authors {
		if bare(author) == bare(by) {
			return false
		}
	}
	return true
}

// measure is the whole rule: points add up, each part needs what the sum
// needs and what its own kinds need, and has what its ladder reaches.
func measure(b *Book, v Values, shown map[string]bool) Result {
	r := Result{Kinds: []string{}, Opens: []string{}, Steps: []string{}, Why: []string{}}
	for _, f := range facts {
		r.Risk += b.Points[f.name+"."+v[f.name]]
	}
	r.Risk = min(r.Risk, 100)
	needs := map[string]string{"works": b.need(r.Risk)}
	for _, h := range hazards {
		if !v.hit(h.fact, h.value, h.kind) {
			continue
		}
		if !has(r.Kinds, h.kind) {
			r.Kinds = append(r.Kinds, h.kind)
		}
		for _, n := range []string{b.need(r.Risk), b.Kinds[h.kind]} {
			if gradeRank(n) > gradeRank(needs[h.part]) || needs[h.part] == "" {
				needs[h.part] = n
			}
		}
	}
	r.Needs = "F"
	short := ""
	for _, p := range parts {
		n, ok := needs[p]
		if !ok {
			continue
		}
		part := Part{Name: p, Needs: n, Has: b.climb(p, shown)}
		r.Parts = append(r.Parts, part)
		if gradeRank(n) > gradeRank(r.Needs) {
			r.Needs = n
		}
		if gradeRank(part.Has) < gradeRank(n) && (short == "" || gradeRank(part.Has) < gradeRank(short)) {
			short = part.Has
		}
	}
	switch {
	case gradeRank(r.Needs) == 0:
		r.Level = 0
	case gradeRank(r.Needs) <= 2:
		r.Level = 1
	case gradeRank(r.Needs) <= 4:
		r.Level = 2
	default:
		r.Level = 3
	}
	// One grade for the checker, which compares it with the most that is
	// needed: that grade if every part has what it needs, else what the
	// weakest part that falls short has.
	switch {
	case r.Needs == AsksMe:
		r.Outcome, r.Proof = Ask, "F"
		if short != "" {
			r.Proof = short
		}
	case short != "":
		r.Outcome, r.Proof = Prove, short
	default:
		r.Outcome, r.Proof = []string{Do, Record, Check, Check}[r.Level], r.Needs
	}
	return r
}

// climb is the grade of one part: a ladder where a rung holds only if every
// rung below it that the book has holds too. So many proofs of one rung are
// one rung, and a good one without its ground is none.
func (b *Book) climb(part string, shown map[string]bool) string {
	got := "F"
	for left := len(Grades) - 2; left >= 0; left-- {
		there, held := false, false
		for name, n := range b.Left {
			p, what, _ := strings.Cut(name, ".")
			if p == part && n == left {
				there, held = true, held || shown[what] || shown[name]
			}
		}
		if there && !held {
			return got
		}
		if there {
			got = string(Grades[len(Grades)-1-left])
		}
	}
	return got
}

// step is one thing that would help: a proof, or a turn that makes the
// action smaller.
type step struct {
	name, do string
	gives    []string
	fact, to string
	minutes  int
	wait     time.Duration
}

// ways finds the cheapest set of at most three steps that opens the way, by
// scoring again with them done. If it takes more than three, it names the three
// that help most, and the next answer the rest. If all of them together don't
// do it, only the owner can.
func ways(b *Book, v Values, have map[string]bool, c *Command, r *Result) {
	var can []step
	for _, t := range turns {
		if v[t.fact] == t.from && fits(t.only, c.Files) {
			can = append(can, step{t.name, t.do, t.gives, t.fact, t.to, t.minutes, t.wait})
		}
	}
	names := make([]string, 0, len(evidence))
	for name := range evidence {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if name == "steady" || name == "own-checks" || name == "ci" && have["own-checks"] || have[name] || !fits(evidence[name].only, c.Files) { // nobody can do "steady"
			continue
		}
		if own := tied[name]; own != "" && !inPlay(own, r.Parts) && !b.usedAfterTurn(name, v) && !b.helps(name, r.Parts) {
			continue
		}
		for _, p := range r.Parts {
			if _, ok := b.Left[p.Name+"."+name]; ok && gradeRank(p.Has) < gradeRank(p.Needs) || b.usedAfterTurn(name, v) {
				e := evidence[name]
				can = append(can, step{name, e.do, []string{name}, "", "", e.minutes, e.wait})
				break
			}
		}
	}
	type set struct {
		steps []step
		cost  int
		res   Result
	}
	var best *set
	try := func(steps []step) Result {
		w, s, cost, out := Values{}, map[string]bool{}, 0, 0
		for k, x := range v {
			w[k] = x
		}
		for k := range have {
			s[k] = true
		}
		var wait time.Duration
		for _, x := range steps {
			if x.fact != "" {
				w[x.fact] = x.to
			}
			for _, g := range x.gives {
				s[g] = true
			}
			cost += x.minutes
			wait = max(wait, x.wait)
		}
		if c.Destroys && w["loses"] != v["loses"] {
			w.undone()
		}
		cost += int(wait.Hours()) * 4 // a day of waiting weighs as much as an hour and a half of work
		res := measure(b, w, s)
		if res.Outcome == Prove || res.Outcome == Ask {
			for _, p := range res.Parts { // how far it still is
				out += max(0, gradeRank(p.Needs)-gradeRank(p.Has))
			}
			cost += 100000 * (out + 1)
		}
		if best == nil || cost < best.cost {
			best = &set{append([]step{}, steps...), cost, res}
		}
		return res
	}
	for i := range can {
		try(can[i : i+1])
		for j := i + 1; j < len(can); j++ {
			try([]step{can[i], can[j]})
			for k := j + 1; k < len(can); k++ {
				try([]step{can[i], can[j], can[k]})
			}
		}
	}
	if best == nil {
		return
	}
	opens := best.res.Outcome != Prove && best.res.Outcome != Ask
	if !opens {
		three := *best
		if all := try(can); all.Outcome == Prove || all.Outcome == Ask {
			r.Outcome = Ask
			return // no way at all: say nothing instead of sending somebody on an errand
		}
		best = &three // these first, then the answer will name the rest
	}
	var wait time.Duration
	sort.SliceStable(best.steps, func(i, j int) bool { return best.steps[i].fact != "" && best.steps[j].fact == "" })
	for _, x := range best.steps {
		r.Opens = append(r.Opens, x.do)
		r.Steps = append(r.Steps, x.name)
		r.Minutes += x.minutes
		wait = max(wait, x.wait)
	}
	r.Days = int(wait / day)
	if !opens {
		r.Steps = append(r.Steps, "and-more")
	}
	r.Outcome = Prove
}

// tied are proofs that help with "does it work" too, but make sense only when
// the action has that other part.
var tied = map[string]string{"named": "rights", "restored": "copy", "fresh": "copy", "twin": "safety"}

// helps: the proof counts for a part in play that is not "does it work".
func (b *Book) helps(name string, parts []Part) bool {
	for _, p := range parts {
		if _, ok := b.Left[p.Name+"."+name]; ok && p.Name != "works" {
			return true
		}
	}
	return false
}

func inPlay(part string, parts []Part) bool {
	for _, p := range parts {
		if p.Name == part {
			return true
		}
	}
	return false
}

// usedAfterTurn: a turn can bring up a part that isn't in the first result.
func (b *Book) usedAfterTurn(name string, v Values) bool {
	for _, t := range turns {
		if v[t.fact] != t.from {
			continue
		}
		if _, ok := b.Left["works."+name]; ok && t.to != t.from && tied[name] == "" {
			return true
		}
		for _, h := range hazards {
			if _, ok := b.Left[h.part+"."+name]; ok && h.fact == t.fact && h.value == t.to {
				return true
			}
		}
	}
	return false
}
