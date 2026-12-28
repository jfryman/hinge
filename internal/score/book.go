package score

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Grades of proof, weakest first.
const Grades = "FDCBAS"

// AsksMe is the need that no grade meets.
const AsksMe = "me"

func gradeRank(g string) int {
	if g == AsksMe {
		return len(Grades)
	}
	return strings.Index(Grades, g)
}

// Book is the part of a signed rule book that the score reads: weights,
// which risk needs which proof, and what always needs more. Whether the book
// is signed, in force and well written is the checker's business; the score
// names the hash of the text it worked with.
type Book struct {
	Steps       []Step            // by risk, lowest first; above the last one the owner is asked
	Kinds       map[string]string // a grade, or AsksMe
	Points      map[string]int    // "undo.none" -> 30
	Left        map[string]int    // "copy.restored" -> 1: rungs left to the top once this was shown (A is 1 below S)
	Hash        string
	Areas       string            // sha256 of the bytes of the areas file it was signed with
	LookupFiles map[string]string // absolute file path -> sha256 of its bytes
	Version     int
}

// Step is one line "risk up to N needs proof X".
type Step struct {
	UpTo  int
	Grade string
}

var (
	reStep   = regexp.MustCompile(`^risk up to (\d{1,3}) needs proof ([FDCBAS])$`)
	reKind   = regexp.MustCompile(`^kind ([a-z][a-z-]*) (?:needs proof ([FDCBAS])|(asks me))$`)
	reWeight = regexp.MustCompile(`^weight ([a-z][a-z0-9.-]*) (-?\d{1,3})$`)
	reProof  = regexp.MustCompile(`^proof ([a-z][a-z0-9.-]*) gives ([FDCBAS])$`)
	reAreas  = regexp.MustCompile(`^areas sha256:([0-9a-f]{64})$`)
	reLookup = regexp.MustCompile(`^lookup sha256:([0-9a-f]{64}) (.+)$`)
	reHead   = regexp.MustCompile(`^rule book (\d{1,4})$`)
	reOther  = regexp.MustCompile(`^(follows|owner|from|until|risk above asks me$|autonomous agents|directed agents|rule |  )`)
)

// ParseBook reads the lines. Every fact value has to have a weight, a worse
// value never weighs less than a better one, and a name it doesn't know is an
// error: a typo must not drop a line quietly.
func ParseBook(text string) (*Book, error) {
	sum := sha256.Sum256([]byte(text))
	b := &Book{Kinds: map[string]string{}, Points: map[string]int{}, Left: map[string]int{}, Hash: hex.EncodeToString(sum[:]), LookupFiles: map[string]string{}}
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	above := false
	for i, line := range strings.Split(text, "\n") {
		if m := reStep.FindStringSubmatch(line); m != nil {
			n, _ := strconv.Atoi(m[1])
			b.Steps = append(b.Steps, Step{n, m[2]})
		} else if m := reKind.FindStringSubmatch(line); m != nil {
			if _, twice := b.Kinds[m[1]]; twice {
				bad("line %d: the kind %s is there twice", i+1, m[1])
			}
			b.Kinds[m[1]] = m[2] + strings.TrimPrefix(m[3], "asks ")
		} else if m := reWeight.FindStringSubmatch(line); m != nil {
			n, _ := strconv.Atoi(m[2])
			if err := b.weight(m[1], n); err != nil {
				bad("line %d: %w", i+1, err)
			}
		} else if m := reProof.FindStringSubmatch(line); m != nil {
			if err := b.proof(m[1], m[2]); err != nil {
				bad("line %d: %w", i+1, err)
			}
		} else if m := reHead.FindStringSubmatch(line); m != nil {
			b.Version, _ = strconv.Atoi(m[1])
		} else if m := reAreas.FindStringSubmatch(line); m != nil {
			if b.Areas != "" {
				bad("line %d: the areas are there twice", i+1)
			}
			b.Areas = m[1]
		} else if m := reLookup.FindStringSubmatch(line); m != nil {
			name := m[2]
			if !filepath.IsAbs(name) || filepath.Clean(name) != name || strings.TrimSpace(name) != name || strings.ContainsAny(name, "\x00\r") {
				bad("line %d: lookup path %q must be a clean absolute path", i+1, name)
			} else if _, twice := b.LookupFiles[name]; twice {
				bad("line %d: lookup file %q is named twice", i+1, name)
			} else {
				b.LookupFiles[name] = m[1]
			}
		} else if line != "" && !reOther.MatchString(line) {
			bad("line %d is not a line of a rule book: %.60q", i+1, line)
		}
		above = above || line == "risk above asks me"
	}
	if len(b.Steps) == 0 || !above {
		bad("it does not say which risk needs which proof")
	}
	if b.Areas == "" {
		bad("it does not name the areas that it was signed with: they say what each place is, so whoever swaps them lowers any risk")
	}
	for i, s := range b.Steps {
		if s.UpTo > 100 || i > 0 && (s.UpTo <= b.Steps[i-1].UpTo || gradeRank(s.Grade) < gradeRank(b.Steps[i-1].Grade)) {
			bad("more risk has to need as much proof or more, from the lowest up")
		}
	}
	for _, f := range facts {
		last := 0
		for _, v := range f.values {
			n, ok := b.Points[f.name+"."+v]
			if !ok {
				bad("no weight for %s.%s", f.name, v)
			} else if n < last {
				bad("%s.%s is worse than the value before it and weighs less", f.name, v)
			} else {
				last = n
			}
		}
	}
	for _, h := range hazards {
		if b.Kinds[h.kind] == "" {
			bad("no line for the kind %s", h.kind)
		}
	}
	for k := range b.Kinds {
		if partOf(k) == "" {
			bad("a kind that nothing can be: %s", k)
		}
	}
	return b, errors.Join(errs...)
}

// Fits says whether the book was signed with these areas. They say what each
// place and command is, so whoever edits them can lower a score.
func (b *Book) Fits(a *Areas) error {
	if b.Areas != a.Hash {
		return fmt.Errorf("the areas are not the ones that the book names: these are sha256:%s, the book names sha256:%s", a.Hash, b.Areas)
	}
	return nil
}

func (b *Book) weight(name string, n int) error {
	if rest, old := strings.CutPrefix(name, "left."); old {
		return fmt.Errorf("how good a proof is has a line of its own: proof %s gives A", rest)
	}
	if f, v, _ := strings.Cut(name, "."); rank(f, v) < 0 || n < 0 {
		return fmt.Errorf("no such fact, or below 0: %s", name)
	}
	if _, twice := b.Points[name]; twice {
		return fmt.Errorf("%s is there twice", name)
	}
	b.Points[name] = n
	return nil
}

func (b *Book) proof(name, grade string) error {
	part, what, _ := strings.Cut(name, ".")
	if _, known := evidence[what]; !known || !has(parts, part) {
		return fmt.Errorf("no such proof: %s", name)
	}
	if _, twice := b.Left[name]; twice {
		return fmt.Errorf("the proof %s is there twice", name)
	}
	b.Left[name] = len(Grades) - 1 - gradeRank(grade)
	return nil
}

// need is the proof that a risk needs.
func (b *Book) need(risk int) string {
	for _, s := range b.Steps {
		if risk <= s.UpTo {
			return s.Grade
		}
	}
	return AsksMe
}

func partOf(kind string) string {
	for _, h := range hazards {
		if h.kind == kind {
			return h.part
		}
	}
	return ""
}

func has(list []string, x string) bool {
	for _, s := range list {
		if s == x {
			return true
		}
	}
	return false
}
