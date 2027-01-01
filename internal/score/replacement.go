package score

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jfryman/hinge/internal/policy"
)

// Replacement is an independent recorder's snapshot, not an applicant's claims.
// Its signature covers the whole Action including all lookups and authors.
type Replacement struct {
	Old, New, Mode           string
	Locked, Built            time.Time
	Card                     map[string]Baseline
	CardSignature            []byte // by the recorder when it measured the old one, before the build
	Compared                 time.Time
	Results                  map[string]*int64
	Restore, Rollback, Alarm Observation
	Parked                   time.Time
	Off, Startable, Fenced   bool
	Writer                   string
	BuilderModels            []string // of everybody who wrote any of it
	Checker, CheckerModel    string
	Review                   Observation
	// Merge is the one merge this record is for. Whoever merges pins it: with
	// another commit or on another base the record is worth nothing.
	Merge *Merge `json:",omitempty"`
	// Planned: the new way's own plan for that commit had nothing to change.
	Planned   *Observation `json:",omitempty"`
	Signature []byte
}

// Merge names one merge exactly.
type Merge struct {
	Project string `json:"project"`
	Request int    `json:"request"`
	Commit  string `json:"commit"`
	Base    string `json:"base"` // the head of the target branch that the plan was made on
}

func (m *Merge) exact() bool {
	return m.Project != "" && m.Request > 0 && commitPattern.MatchString(m.Commit) && commitPattern.MatchString(m.Base) && m.Commit != m.Base
}

// Baseline is what the old one was measured at, and which way is better.
type Baseline struct {
	Direction string
	Value     *int64
}

// Observation is one thing the recorder saw. Of says what it saw it on: a good
// restore of another thing, or an alarm of another place, proves nothing here.
type Observation struct {
	At     time.Time
	Record string
	Pass   bool
	Of     string
}

// SwapPayload is what the recorder signs last: the whole action. The first line
// keeps one kind of signature from standing for the other.
func SwapPayload(act Action) ([]byte, error) {
	if act.Swap == nil {
		return nil, errors.New("no replacement in the action")
	}
	r := *act.Swap
	r.Signature = nil
	act.Swap = &r
	raw, err := json.Marshal(act)
	return append([]byte("hinge replacement v1\n"), raw...), err
}

// CardPayload is what the recorder signs first, before the new one is there.
func CardPayload(act Action) ([]byte, error) {
	if act.Swap == nil {
		return nil, errors.New("no replacement in the action")
	}
	r := act.Swap
	raw, err := json.Marshal(struct {
		Target, Old, New string
		Locked           time.Time
		Card             map[string]Baseline
	}{act.Target, r.Old, r.New, r.Locked, r.Card})
	return append([]byte("hinge scorecard v1\n"), raw...), err
}

// Swap is one kind of replacement in the areas: the rows that no scorecard of
// this kind may lack, each with the way that is better, "min" or "max".
type Swap struct {
	Target string            `yaml:"target"`
	Rows   map[string]string `yaml:"rows"`
}

func (a *Areas) rows(target string) (map[string]string, bool) {
	rows := map[string]string{}
	for _, s := range a.Swaps {
		if !policy.Match(s.Target, target) {
			continue
		}
		for name, direction := range s.Rows {
			if prior, ok := rows[name]; ok && prior != direction {
				return nil, false
			}
			rows[name] = direction
		}
	}
	return rows, true
}

func validPlace(s string) bool {
	return placePattern.MatchString(s) && path.Clean(s) == s
}

// family is the model behind a name, "" if the areas don't have the name. Names
// alone can't be compared: one model has several.
func (a *Areas) family(name string) string {
	for family, names := range a.Models {
		for _, n := range names {
			if strings.EqualFold(n, strings.TrimSpace(name)) {
				return family
			}
		}
	}
	return ""
}

func (a *Areas) otherModel(builders []string, checker string) bool {
	mine := a.family(checker)
	for _, b := range builders {
		if f := a.family(b); f == "" || f == mine {
			return false
		}
	}
	return mine != "" && len(builders) > 0
}

var (
	commitPattern = regexp.MustCompile("^[0-9a-f]{40}([0-9a-f]{24})?$")
	digestPattern = regexp.MustCompile("^[0-9a-f]{64}$")
	placePattern  = regexp.MustCompile("^[a-z0-9]([a-z0-9._/-]*[a-z0-9])?$") // one spelling for one place
)

func (a *Areas) replacement(act *Action, v Values, now time.Time) (map[string]bool, []string) {
	var gaps []string
	require := func(ok bool, msg string) {
		if !ok {
			gaps = append(gaps, msg)
		}
	}
	c := a.command(act)
	require(act.Class == "replacement" && c != nil && !c.Destroys && !c.Files && act.Count == 1 && act.Target != "" && digestPattern.MatchString(act.Digest) && len(act.Files) == 0 && act.Words == "" && len(act.Evidence) == 0, "identify one exact replacement; no other actions or supplied proof")
	for _, l := range act.Lookups {
		require(rank(l.Fact, l.Value) >= 0 && a.may(l), "use a permitted fact source and known value")
	}
	require(v["access"] == "none", "exclude access changes")
	require(v["leaves"] == "no", "exclude publication and outbound messages")
	require(v["money"] == "none", "exclude spending")
	require(v["loses"] == "nothing", "retain all data and copies")
	require(v["undo"] == "tried" && v["busy"] == "no" && v["unread"] == "no", "verify undo, idle target and complete plan")
	r := act.Swap
	if r == nil {
		r = &Replacement{}
	}
	key, err := hex.DecodeString(a.ReplacementKey)
	snap := *act
	snap.Swap = r
	data, e := SwapPayload(snap)
	require(err == nil && len(key) == ed25519.PublicKeySize && e == nil && ed25519.Verify(key, data, r.Signature), "get independent recorder signature on this exact snapshot")
	require(r.Mode == "park" && validPlace(r.Old) && validPlace(r.New) && r.Old != r.New, "park, never delete, the distinct predecessor")
	fresh := func(t time.Time, age time.Duration) bool {
		return !t.IsZero() && !t.Before(r.Built) && !t.After(now) && now.Sub(t) <= age
	}
	require(fresh(act.At, 5*time.Minute) && !act.At.Before(r.Parked) && !act.At.Before(r.Review.At), "refresh the snapshot after review and writer check")
	require(!r.Locked.IsZero() && r.Locked.Before(r.Built) && fresh(r.Compared, day), "freeze scorecard before build and compare within a day")
	card, e := CardPayload(snap)
	require(len(key) == ed25519.PublicKeySize && e == nil && ed25519.Verify(key, card, r.CardSignature), "get the recorder's signature on the scorecard, given before the build")
	rows, consistent := a.rows(act.Target)
	lacks := []string{}
	for name, direction := range rows {
		if r.Card[name].Direction != direction {
			lacks = append(lacks, name)
		}
	}
	sort.Strings(lacks)
	if !consistent {
		require(false, "resolve conflicting scorecard directions in the matching areas")
	} else {
		require(len(rows) > 0, "name in the areas the rows that this kind of replacement must have")
	}
	require(len(lacks) == 0, "measure the rows that the areas want too: "+strings.Join(lacks, ", "))
	good := len(r.Card) > 0 && len(r.Results) == len(r.Card)
	for name, base := range r.Card {
		x := r.Results[name]
		good = good && strings.TrimSpace(name) != "" && x != nil && base.Value != nil && (base.Direction == "min" && *x >= *base.Value || base.Direction == "max" && *x <= *base.Value)
	}
	require(good, "match or beat every frozen minimum and maximum")
	records := map[string]bool{}
	observed := func(o Observation, of string, age time.Duration) bool {
		ok := o.Pass && of != "" && o.Of == of && digestPattern.MatchString(o.Record) && !records[o.Record] && fresh(o.At, age)
		if ok {
			records[o.Record] = true
		}
		return ok
	}
	require(observed(r.Restore, act.Target, 30*day), "restore exactly this and compare, within 30 days")
	require(observed(r.Rollback, r.Old, day), "exercise the way back to the old one within a day")
	require(observed(r.Alarm, r.New, day), "observe a delivered test alarm of the new one within a day")
	require(fresh(r.Parked, 5*time.Minute) && r.Off && r.Startable && r.Fenced && r.Writer == r.New, "recheck within five minutes: old off but startable, exclusive writer fence, new alone writing")
	reviewed := act.Digest
	if !digestPattern.MatchString(reviewed) {
		reviewed = r.Review.Of // no plan, no pass: one gap is enough to say so
	}
	authorsKnown := len(act.Authors) > 0
	for _, name := range act.Authors {
		authorsKnown = authorsKnown && strings.TrimSpace(name) != ""
	}
	require(observed(r.Review, reviewed, day) && !r.Review.At.Before(r.Compared) && !r.Review.At.Before(r.Restore.At) && !r.Review.At.Before(r.Rollback.At) && !r.Review.At.Before(r.Alarm.At) && authorsKnown && act.Asker != "" && a.second(act, r.Checker) && a.otherModel(r.BuilderModels, r.CheckerModel), "get fresh review of results from an allowed non-author using a different model")
	if r.Merge != nil {
		require(r.Merge.exact() && r.Planned != nil && observed(*r.Planned, r.Merge.Commit, day), "name the one merge exactly, with a plan of that commit that changes nothing, within a day")
	}
	if len(gaps) > 0 {
		return nil, gaps
	}
	// Parked for minutes is not the week that "parked" stands for in the book.
	return map[string]bool{"exact": true, "restored": true, "second": true, "rehearsed": true, "read-back": true}, nil
}
