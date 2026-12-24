// Package score turns looked-up facts about any action (a merge, an apply, a
// delete, a restart, a message) into two numbers: risk, 0 to 100, and proof, F
// to S. Which risk needs which proof is not decided here: it is read from the
// rule book that a person signs (book.go). Evaluate is pure: no I/O, no clock.
package score

import (
	"fmt"
	"time"
)

// A fact is one question about an action. Its values are ordered from
// harmless to worst; what nobody could look up counts as the worst.
type fact struct {
	name   string
	values []string
}

var facts = []fact{
	{"undo", []string{"tried", "known", "slow", "none"}},                 // can it be taken back?
	{"loses", []string{"nothing", "remade", "copy", "last"}},             // which data goes: code makes it again, a copy exists, or this is the last copy
	{"made", []string{"new", "task", "agent", "person", "unknown"}},      // whose thing is replaced or deleted
	{"reach", []string{"self", "app", "house", "all"}},                   // who notices a mistake
	{"access", []string{"none", "less", "names", "more", "judge"}},       // "names": points to an existing key. "judge": changes who decides
	{"leaves", []string{"no", "owner", "public", "people", "as-person"}}, // who hears of it
	{"money", []string{"none", "within", "over"}},                        //
	{"safety", []string{"none", "comfort", "guard"}},                     // "guard": locks, water, heat, alarms
	{"seen", []string{"often", "seldom", "first"}},                       // how often it went well before
	{"size", []string{"few", "many", "flood"}},                           // how many like it in a day (ledger.go)
	{"busy", []string{"no", "yes"}},                                      // somebody else is changing the same thing right now
	{"unread", []string{"no", "yes"}},                                    // something in it could not be read
}

// A hazard is a value that points can't average away: the book has a line of
// its own for it, and proof for another part of the risk doesn't help it.
var hazards = []struct{ fact, value, kind, part string }{
	{"undo", "none", "no-way-back", "back"},
	{"loses", "copy", "copy", "copy"},
	{"loses", "last", "last-copy", "copy"},
	{"made", "person", "not-yours", "other"},
	{"made", "unknown", "not-yours", "other"},
	{"reach", "all", "everything", "works"},
	{"access", "more", "access", "rights"},
	{"access", "judge", "judge", "rights"},
	{"leaves", "public", "public", "people"},
	{"leaves", "people", "people", "people"},
	{"leaves", "as-person", "as-person", "people"},
	{"money", "within", "money", "works"},
	{"money", "over", "over-limit", "works"},
	{"safety", "guard", "safety", "safety"},
	{"size", "flood", "flood", "works"},
	{"busy", "yes", "busy", "works"},
	{"unread", "yes", "unread", "works"},
	{"", "", newGround, "works"},
}

// newGround is the one hazard that takes two facts: never done before, and
// either more than one app would notice or it can't be taken back quickly.
const newGround = "new-ground"

func (v Values) hit(fact, value, kind string) bool {
	if kind == newGround {
		return v["seen"] == "first" && (rank("reach", v["reach"]) >= rank("reach", "house") || rank("undo", v["undo"]) >= rank("undo", "slow"))
	}
	return v[fact] == value
}

// The parts of a risk that are proved each on their own.
var parts = []string{"works", "back", "copy", "rights", "other", "people", "safety"}

// evidence is what code can check. fresh is how long it counts, 0: as long as
// it is for this exact action.
var evidence = map[string]struct {
	do      string        // what an agent can do to have it
	minutes int           // work, a rough guess
	wait    time.Duration // time that has to pass
	fresh   time.Duration
	only    string // "files": for merges only, "words": for commands only
}{
	"ci":         {"get the checks green on this exact commit", 10, 0, 7 * day, "files"},
	"old-checks": {"run the checks as they were before this change on it, since it edits its own", 15, 0, 7 * day, "files"},
	"own-checks": {"", 0, 0, 0, "files"}, // green, but the change edits them: no rung, only so that a no doesn't ask for them again
	"exact":      {"run the preview, so that it names each thing it will touch", 2, 0, day, "words"},
	"seen":       {"have code compare the result before and after (a render, a plan)", 5, 0, 0, ""},
	"tests":      {"add a test that fails without the change and passes with it", 20, 0, 0, "files"},
	"steady":     {"nothing to do: 20 of these in 30 days without a repair", 0, 0, day, ""},
	"second":     {"have another agent check exactly this, with its own login", 10, 0, 7 * day, ""},
	"day":        {"run it in one place for a day, without an alarm", 15, day, 30 * day, ""},
	"week":       {"run it in one place for a week, without an alarm", 15, 7 * day, 30 * day, ""},
	"rehearsed":  {"do the same step on a copy first, and compare", 60, 0, 30 * day, "words"},
	"parked":     {"switch it off or move it aside for a week, and see that nobody misses it", 10, 7 * day, 30 * day, "words"},
	"fresh":      {"make a backup now and check that it is whole", 10, 0, day, ""},
	"restored":   {"restore the backup in a test place and compare", 45, 0, 30 * day, ""},
	"two-places": {"restore it from a second place too", 45, 0, 30 * day, ""},
	"named":      {"have code list the new rights, with no wildcard among them", 5, 0, 0, ""},
	"refused":    {"show with tests that what must stay forbidden is refused", 30, 0, 0, ""},
	"expires":    {"give the right an end within a day", 10, 0, 0, ""},
	"unused":     {"measure that nobody used it for 30 days", 10, 0, day, "words"},
	"template":   {"use a text from the approved list", 5, 0, 0, "words"},
	"scanned":    {"have code look for secrets and private names in the text", 5, 0, 0, ""},
	"twin":       {"try it on the test twin", 20, 0, 7 * day, ""},
	"read-back":  {"ask the thing itself after a trial run, and compare", 10, 0, day, ""},
}

const day = 24 * time.Hour

// A turn is a way to make a smaller action out of a big one: it changes a
// fact, where evidence only proves something about it.
var turns = []struct {
	name, fact, from, to string
	gives                []string
	do                   string
	minutes              int
	wait                 time.Duration
	only                 string
}{
	{"save", "loses", "last", "copy", []string{"fresh", "restored"}, "copy it to a second place, restore it there and compare: then it is not the last copy", 60, 0, ""},
	{"prove-copy", "loses", "copy", "copy", []string{"fresh", "restored"}, "make a backup now, restore it in a test place and compare", 45, 0, ""},
	{"park", "undo", "none", "known", []string{"parked"}, "make it two steps: switch it off or move it aside now, delete it after a week", 15, 7 * day, "words"},
	{"part", "reach", "all", "app", nil, "do it in one place first, as an action of its own", 15, day, ""},
	{"read", "unread", "yes", "no", nil, "make it readable: render it, or split off what can't be read", 20, 0, ""},
	{"wait", "busy", "yes", "no", nil, "wait until the other one is done, or ask them", 5, 0, ""},
	{"slower", "size", "flood", "many", nil, "do a few now, and the rest after a day without trouble", 5, day, ""},
	{"own-name", "leaves", "as-person", "people", nil, "send it in the agent's own name", 5, 0, ""},
}

// fits says whether a proof or a turn is one for this kind of action.
func fits(only string, files bool) bool {
	return only == "" || (only == "files") == files
}

// undone: a delete can be taken back exactly as far as there is something to
// take it back from. So it is worked out, never stated.
func (v Values) undone() {
	v["undo"] = map[string]string{"nothing": "known", "remade": "known", "copy": "slow", "last": "none"}[v["loses"]]
}

func values(name string) []string {
	for _, f := range facts {
		if f.name == name {
			return f.values
		}
	}
	return nil
}

func rank(name, value string) int {
	for i, v := range values(name) {
		if v == value {
			return i
		}
	}
	return -1
}

func worst(name string) string {
	v := values(name)
	return v[len(v)-1]
}

// Values is one value for each fact.
type Values map[string]string

func (v Values) check() error {
	for name, value := range v {
		if rank(name, value) < 0 {
			return fmt.Errorf("no such fact or value: %s: %s", name, value)
		}
	}
	return nil
}

// raise keeps the worse of what is there and value.
func (v Values) raise(name, value string) {
	if old, ok := v[name]; !ok || rank(name, value) > rank(name, old) {
		v[name] = value
	}
}

// Lookup is what one trusted source found out about one fact.
type Lookup struct {
	Fact   string `json:"fact"`
	Value  string `json:"value"`
	Source string `json:"source"`
	Detail string `json:"detail,omitempty"`
}

// Evidence is one thing that was shown. It counts only for the exact action
// whose digest it names.
type Evidence struct {
	Name   string    `json:"name"`
	For    string    `json:"for"`
	Source string    `json:"source"`
	By     string    `json:"by,omitempty"` // who checked, for "second"
	At     time.Time `json:"at"`
}

// File is one path of a merge, with the lines that only one side has.
type File struct {
	Path    string   `json:"path"`
	Status  string   `json:"status"` // added | modified | deleted
	Lines   []string `json:"lines,omitempty"`
	Unread  bool     `json:"unread,omitempty"`  // binary, too large, a link
	Special bool     `json:"special,omitempty"` // a mode that is no plain file
}

// Action is one thing an agent wants to do, with all that was looked up.
type Action struct {
	Swap     *Replacement `json:"replacement,omitempty"`
	ID       string       `json:"id,omitempty"`
	At       time.Time    `json:"at"`
	Digest   string       `json:"digest"`
	Class    string       `json:"class"`
	Target   string       `json:"target"`
	Words    string       `json:"words,omitempty"` // the command line
	Asker    string       `json:"asker"`
	Owner    string       `json:"owner"` // the person who answers for the asker
	Authors  []string     `json:"authors,omitempty"`
	Place    string       `json:"place,omitempty"` // what is counted together in a day
	Count    int          `json:"count,omitempty"` // things this one action touches
	Day      *int         `json:"day,omitempty"`   // how many went before it there in 24 hours, if a lookup counted
	Files    []File       `json:"files,omitempty"`
	Lookups  []Lookup     `json:"lookups,omitempty"`
	Evidence []Evidence   `json:"evidence,omitempty"`
}
