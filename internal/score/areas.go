package score

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/jfryman/hinge/internal/policy"
)

// Areas says what places and commands mean: which paths are the login system,
// which command deletes. It holds no weights. It belongs to the machine that
// scores, next to the program: whoever can edit it can lower a score, so an
// agent must not be able to.
type Areas struct {
	ReplacementKey string `yaml:"replacement_key"`
	// Swaps: which rows the scorecard of a replacement must have. None: no pass.
	Swaps []Swap `yaml:"swaps"`
	// Models: all names of each model. A name that isn't here is no model.
	Models  map[string][]string `yaml:"models"`
	Version int                 `yaml:"version"`
	Sources []string            `yaml:"sources"` // who may state a fact or evidence
	// Settles: for a fact, the sources whose word ends a suspicion. A fact that
	// isn't here is settled by any source.
	Settles map[string][]string `yaml:"settles"`
	// States: for a fact, the only sources that may say anything about it. What
	// another one says is not heard, so the fact stays at its worst. A log of
	// what was typed and quoted is no record of who made a thing.
	States map[string][]string `yaml:"states"`
	// Checkers: the logins whose second check counts. None: nobody's does.
	Checkers []string `yaml:"checkers"`
	// Commands: the first one that matches says what is known about a command
	// before anybody looks closer.
	Commands []Command `yaml:"commands"`
	// Files: every one that matches counts, the worst value of each fact wins.
	Files []Area `yaml:"files"`
	// Inert files change nothing that runs and steer nobody.
	Inert struct {
		Paths []string `yaml:"paths"`
		Not   []string `yaml:"not"`
	} `yaml:"inert"`
	Day Limits `yaml:"day"`
	// Lookups are programs that find out the rest (cli).
	Lookups []Program `yaml:"lookups"`

	Hash string `yaml:"-"` // of the text; a book can name it
}

// Command matches one kind of command.
type Command struct {
	Class   string `yaml:"class"`
	Target  string `yaml:"target"` // glob, "**" for any
	Words   string `yaml:"words"`  // regexp over the command line
	Facts   Values `yaml:"facts"`
	Suspect Values `yaml:"suspect"`
	// Destroys: the ledger counts these together, whatever the place.
	Destroys bool `yaml:"destroys"`
	// Files: the facts of its files come from the areas.
	Files bool `yaml:"files"`

	words *regexp.Regexp
}

// Area matches files of a merge.
type Area struct {
	Name  string   `yaml:"name"`
	Repos []string `yaml:"repos"` // globs; none: all
	Paths []string `yaml:"paths"`
	Not   []string `yaml:"not"`
	Lines string   `yaml:"lines"` // regexp: only if a line that differs matches
	Gone  bool     `yaml:"gone"`  // only if the file is deleted
	Facts Values   `yaml:"facts"`
	// Suspect values count until a lookup has settled that fact, and then the
	// lookup's value counts instead: text that may mean something, against
	// somebody who has rendered it.
	Suspect Values `yaml:"suspect"`

	lines *regexp.Regexp
}

// Limits for the ledger: how many in 24 hours are many, and a flood.
type Limits struct {
	Many  int `yaml:"many"`
	Flood int `yaml:"flood"`
}

// Program is run with the command as JSON on stdin. It speaks for its own
// sources only: what it says in the name of another one is dropped.
type Program struct {
	Class   string   `yaml:"class"`
	Run     []string `yaml:"run"`
	Sources []string `yaml:"sources"`
}

// ParseAreas reads the file strictly.
func ParseAreas(raw []byte) (*Areas, error) {
	sum := sha256.Sum256(raw)
	a := Areas{Hash: hex.EncodeToString(sum[:])}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("areas: %w", err)
	}
	var errs []error
	compile := func(where, text string) *regexp.Regexp {
		if text == "" {
			return nil
		}
		re, err := regexp.Compile(text)
		if err != nil {
			errs = append(errs, fmt.Errorf("areas: %s: %w", where, err))
		}
		return re
	}
	if a.Version != 1 || len(a.Sources) == 0 || a.Day.Many < 1 || a.Day.Flood <= a.Day.Many {
		errs = append(errs, errors.New("areas: needs version 1, sources, and day: many below flood"))
	}
	known := func(where string, sources []string) {
		for _, s := range sources {
			if !has(a.Sources, s) {
				errs = append(errs, fmt.Errorf("areas: %s: %q is none of the sources", where, s))
			}
		}
	}
	for key, list := range map[string]map[string][]string{"settles": a.Settles, "states": a.States} {
		for name, sources := range list {
			if values(name) == nil || len(sources) == 0 {
				errs = append(errs, fmt.Errorf("areas: %s: no such fact, or no source: %s", key, name))
			}
			known(key+" "+name, sources)
		}
	}
	for i, p := range a.Lookups {
		if p.Class == "" || len(p.Run) == 0 || len(p.Sources) == 0 {
			errs = append(errs, fmt.Errorf("areas: lookup %d needs a class, a program and the sources it speaks for", i+1))
		}
		known("lookup "+p.Class, p.Sources)
	}
	for i, s := range a.Swaps {
		if s.Target == "" || len(s.Rows) == 0 {
			errs = append(errs, fmt.Errorf("areas: swap %d needs a target and rows", i+1))
		}
		for name, direction := range s.Rows {
			if strings.TrimSpace(name) == "" || direction != "min" && direction != "max" {
				errs = append(errs, fmt.Errorf("areas: swap %s: row %q is min or max", s.Target, name))
			}
		}
	}
	models := map[string]string{}
	for family, names := range a.Models {
		if strings.TrimSpace(family) == "" || len(names) == 0 {
			errs = append(errs, fmt.Errorf("areas: models: family %q needs a name and aliases", family))
		}
		for _, n := range names {
			if n == "" || n != strings.TrimSpace(n) {
				errs = append(errs, fmt.Errorf("areas: models: %q is empty or has surrounding whitespace", n))
			}
			for other, owner := range models {
				if strings.EqualFold(n, other) && family != owner {
					errs = append(errs, fmt.Errorf("areas: models: %q is in two families", n))
					break
				}
			}
			models[n] = family
		}
	}
	// Some machines that read these files don't tell a from A, so paths are
	// compared in small letters, on both sides.
	small := func(lists ...[]string) {
		for _, l := range lists {
			for i := range l {
				l[i] = strings.ToLower(l[i])
			}
		}
	}
	small(a.Inert.Paths, a.Inert.Not)
	for i := range a.Commands {
		c := &a.Commands[i]
		c.words = compile("command "+c.Class, c.Words)
		errs = append(errs, c.Facts.check(), c.Suspect.check())
		if c.Destroys && (c.Facts["undo"] != "" || c.Suspect["undo"] != "") {
			errs = append(errs, fmt.Errorf("areas: %s: the undo of a delete is worked out from what it loses", c.Class))
		}
		if c.Class == "" || c.Target == "" {
			errs = append(errs, fmt.Errorf("areas: command %d needs a class and a target", i+1))
		}
	}
	for i := range a.Files {
		f := &a.Files[i]
		small(f.Paths, f.Not)
		f.lines = compile("area "+f.Name, f.Lines)
		errs = append(errs, f.Facts.check(), f.Suspect.check())
		if f.Name == "" || len(f.Paths) == 0 {
			errs = append(errs, fmt.Errorf("areas: area %d needs a name and paths", i+1))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return &a, nil
}

func (a *Areas) command(act *Action) *Command {
	for i := range a.Commands {
		c := &a.Commands[i]
		if ok, _ := path.Match(c.Class, act.Class); ok && policy.Match(c.Target, act.Target) && (c.words == nil || c.words.MatchString(act.Words)) {
			return c
		}
	}
	return nil
}

// may says whether this source is heard about this fact.
func (a *Areas) may(l Lookup) bool {
	return has(a.Sources, l.Source) && (a.States[l.Fact] == nil || has(a.States[l.Fact], l.Source))
}

// inert is a file that changes nothing that runs and steers nobody.
func (a *Areas) inert(f *File) bool {
	name := strings.ToLower(f.Path)
	return policy.MatchAny(a.Inert.Paths, name) && !policy.MatchAny(a.Inert.Not, name) && !f.Special && !oddPath(f.Path)
}

// runs says whether anything that runs is changed: only then is there
// something for a second check to find.
func (a *Areas) runs(act *Action) bool {
	if c := a.command(act); c == nil || !c.Files || len(act.Files) == 0 {
		return true
	}
	for i := range act.Files {
		if !a.inert(&act.Files[i]) {
			return true
		}
	}
	return false
}

// settle works out one value for each fact, and why.
func (a *Areas) settle(act *Action) (Values, map[string]string) {
	v, why := Values{}, map[string]string{}
	suspect, whySuspect := Values{}, map[string]string{}
	worse := func(into Values, reasons map[string]string, from Values, because string) {
		for name, value := range from {
			if old, ok := into[name]; !ok || rank(name, value) > rank(name, old) {
				into[name], reasons[name] = value, because
			}
		}
	}
	take := func(from Values, because string) { worse(v, why, from, because) }
	c := a.command(act)
	if c != nil { // of a command that nobody has described nothing is known, so all counts as the worst
		take(c.Facts, "this kind of command")
		worse(suspect, whySuspect, c.Suspect, "this kind of command")
	}
	if c != nil && c.Files {
		if len(act.Files) == 0 {
			take(Values{"unread": "yes"}, "nobody said which files change")
		}
		for i := range act.Files {
			f := &act.Files[i]
			if a.inert(f) {
				take(Values{"reach": "self"}, "changes nothing that runs")
				continue
			}
			if f.Unread || f.Special || oddPath(f.Path) {
				take(Values{"unread": "yes"}, f.Path+" can't be read as plain text")
			}
			known := false
			for j := range a.Files {
				if a.Files[j].matches(act.Target, f) {
					_, base := a.Files[j].Facts["reach"]
					known = known || base
					take(a.Files[j].Facts, a.Files[j].Name+": "+f.Path)
					worse(suspect, whySuspect, a.Files[j].Suspect, a.Files[j].Name+": "+f.Path)
				}
			}
			if !known {
				take(Values{"unread": "yes"}, f.Path+" is in no area")
			}
		}
	}
	settled := map[string]bool{}
	for _, l := range act.Lookups {
		if rank(l.Fact, l.Value) >= 0 && a.may(l) {
			take(Values{l.Fact: l.Value}, l.Source+": "+l.Detail)
			settled[l.Fact] = settled[l.Fact] || a.Settles[l.Fact] == nil || has(a.Settles[l.Fact], l.Source)
		}
	}
	for name, value := range suspect {
		if !settled[name] {
			take(Values{name: value}, whySuspect[name])
		}
	}
	for _, f := range facts {
		if _, ok := v[f.name]; !ok {
			v[f.name] = worst(f.name)
			why[f.name] = "nobody could look it up"
		}
	}
	if c != nil && c.Destroys {
		v.undone()
		why["undo"] = "as far as there is a copy"
	}
	return v, why
}

func (f *Area) matches(repo string, file *File) bool {
	name := strings.ToLower(file.Path)
	if f.Gone && file.Status != "deleted" || !policy.MatchAny(f.Paths, name) || policy.MatchAny(f.Not, name) {
		return false
	}
	if len(f.Repos) > 0 {
		ok := false
		for _, r := range f.Repos {
			m, _ := path.Match(r, repo)
			ok = ok || m
		}
		if !ok {
			return false
		}
	}
	if f.lines == nil {
		return true
	}
	for _, line := range file.Lines {
		if f.lines.MatchString(strings.TrimSpace(line)) {
			return true
		}
	}
	return false
}

// oddPath is a path that not everybody reads in the same way.
func oddPath(p string) bool {
	for _, r := range p {
		if r < 32 || r > 126 || r == '\\' {
			return true
		}
	}
	return p == "" || path.Clean("/"+p) != "/"+p
}
