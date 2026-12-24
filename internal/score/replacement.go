package score

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

// Replacement is an independent recorder's snapshot, not an applicant's claims.
// Its signature covers the whole Action including all lookups and authors.
type Replacement struct {
	Old, New, Mode                      string
	Locked, Built                       time.Time
	Card                                map[string]Baseline
	Compared                            time.Time
	Results                             map[string]*int64
	Restore, Rollback, Alarm            Observation
	Parked                              time.Time
	Off, Startable, Fenced              bool
	Writer                              string
	BuilderModel, Checker, CheckerModel string
	Review                              Observation
	Signature                           []byte
}

type Baseline struct {
	Direction string
	Value     *int64
}

type Observation struct {
	At     time.Time
	Record string
	Pass   bool
}

func payload(act Action) ([]byte, error) {
	r := *act.Swap
	r.Signature = nil
	act.Swap = &r
	return json.Marshal(act)
}

var digestPattern = regexp.MustCompile("^[0-9a-f]{64}$")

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
	data, e := payload(snap)
	require(err == nil && len(key) == ed25519.PublicKeySize && e == nil && ed25519.Verify(key, data, r.Signature), "get independent recorder signature on this exact snapshot")
	require(r.Mode == "park" && r.Old != "" && r.New != "" && r.Old != r.New, "park, never delete, the distinct predecessor")
	fresh := func(t time.Time, age time.Duration) bool {
		return !t.IsZero() && !t.Before(r.Built) && !t.After(now) && now.Sub(t) <= age
	}
	require(fresh(act.At, 5*time.Minute) && !act.At.Before(r.Parked) && !act.At.Before(r.Review.At), "refresh the snapshot after review and writer check")
	require(!r.Locked.IsZero() && r.Locked.Before(r.Built) && fresh(r.Compared, day), "freeze scorecard before build and compare within a day")
	good := len(r.Card) > 0 && len(r.Results) == len(r.Card)
	for name, base := range r.Card {
		x := r.Results[name]
		good = good && strings.TrimSpace(name) != "" && x != nil && base.Value != nil && (base.Direction == "min" && *x >= *base.Value || base.Direction == "max" && *x <= *base.Value)
	}
	require(good, "match or beat every frozen minimum and maximum")
	records := map[string]bool{}
	observed := func(o Observation, age time.Duration) bool {
		ok := o.Pass && digestPattern.MatchString(o.Record) && !records[o.Record] && fresh(o.At, age)
		records[o.Record] = true
		return ok
	}
	require(observed(r.Restore, 30*day), "restore and compare within 30 days")
	require(observed(r.Rollback, day), "exercise the way back within a day")
	require(observed(r.Alarm, day), "observe a delivered test alarm within a day")
	require(fresh(r.Parked, 5*time.Minute) && r.Off && r.Startable && r.Fenced && r.Writer == r.New, "recheck within five minutes: old off but startable, exclusive writer fence, new alone writing")
	authorsKnown := len(act.Authors) > 0
	for _, name := range act.Authors {
		authorsKnown = authorsKnown && strings.TrimSpace(name) != ""
	}
	require(observed(r.Review, day) && !r.Review.At.Before(r.Compared) && !r.Review.At.Before(r.Restore.At) && !r.Review.At.Before(r.Rollback.At) && !r.Review.At.Before(r.Alarm.At) && authorsKnown && act.Asker != "" && a.second(act, r.Checker) && strings.TrimSpace(r.BuilderModel) != "" && strings.TrimSpace(r.CheckerModel) != "" && !strings.EqualFold(strings.TrimSpace(r.BuilderModel), strings.TrimSpace(r.CheckerModel)), "get fresh review of results from an allowed non-author using a different model")
	if len(gaps) > 0 {
		return nil, gaps
	}
	return map[string]bool{"exact": true, "restored": true, "second": true, "parked": true}, nil
}
