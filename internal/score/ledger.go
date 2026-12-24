package score

import "time"

// Ledger counts what was let through in the last 24 hours, by the person who
// answers for the agents and not by agent: handing a job to fifty helpers, or
// cutting one delete into fifty, changes nothing. It is filled from the
// executor's own record.
type Ledger struct {
	past []past
}

type past struct {
	at           time.Time
	owner, place string
	n            int
}

// place says what an action is counted with. All deletes count together,
// wherever they are, except of things that a trusted record says were made in
// the same task.
func (a *Areas) place(act *Action) string {
	if c := a.command(act); c != nil && c.Destroys {
		for _, l := range act.Lookups {
			if l.Fact == "made" && l.Value == "task" && has(a.Sources, l.Source) {
				return ""
			}
		}
		return "deletes"
	}
	return act.Place
}

// Look adds the size fact: this action and the ones before it in the same
// place within a day.
func (l *Ledger) Look(a *Areas, act *Action) Lookup {
	n, place := max(1, act.Count), a.place(act)
	if place == "" { // nothing there runs, so nothing adds up
		return Lookup{Fact: "size", Value: "few", Source: "ledger", Detail: "not counted"}
	}
	for _, p := range l.past {
		if p.owner == act.Owner && p.place == place && act.At.Sub(p.at) < day && !p.at.After(act.At) {
			n += p.n
		}
	}
	value := "few"
	if n > a.Day.Flood {
		value = "flood"
	} else if n > a.Day.Many {
		value = "many"
	}
	return Lookup{Fact: "size", Value: value, Source: "ledger", Detail: place}
}

// Add writes down an action that ran.
func (l *Ledger) Add(a *Areas, act *Action) {
	if a.place(act) == "" {
		return
	}
	l.past = append(l.past, past{act.At, act.Owner, a.place(act), max(1, act.Count)})
	for len(l.past) > 0 && act.At.Sub(l.past[0].at) > 2*day {
		l.past = l.past[1:]
	}
}
