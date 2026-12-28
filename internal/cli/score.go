package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jfryman/hinge/internal/score"
)

// question is what a checker asks about one action. Everything else that may
// be in the request is not read: words of the asking agent are no facts.
type question struct {
	Command struct {
		Class         string          `json:"class"`
		Target        string          `json:"target"`
		Argv          []string        `json:"argv"`
		Preconditions json.RawMessage `json:"preconditions"`
		Digest        string          `json:"digest"`
	} `json:"command"`
	Asker struct {
		Subject string `json:"subject"`
		Owner   string `json:"owner"`
	} `json:"asker"`
	Book string `json:"book"`
	Text string `json:"text"`
}

// found is what a lookup program answers.
type found struct {
	Place    string           `json:"place"`
	Day      *int             `json:"day"` // others there in the last 24 hours; only from a program that speaks for the ledger
	Count    int              `json:"count"`
	Authors  []string         `json:"authors"`
	Files    []score.File     `json:"files"`
	Lookups  []score.Lookup   `json:"lookups"`
	Evidence []score.Evidence `json:"evidence"`
}

// answer is what the checker reads.
type answer struct {
	For   string   `json:"for"`
	Book  string   `json:"book"`
	Areas string   `json:"areas"` // hash of what said what places and commands mean
	At    int64    `json:"at"`
	Risk  int      `json:"risk"`
	Proof string   `json:"proof"`
	Kinds []string `json:"kinds"`
	Opens []string `json:"opens"`
	// Explain is there with --explain only, for a log that people read.
	Explain *score.Result `json:"explain,omitempty"`
}

const lookupTime = 45 * time.Second

func runScore(ctx context.Context, args []string, env Env) error {
	fs := flag.NewFlagSet("hinge score", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	bookPath := fs.String("book", "", "rule book, for --batch; else the text comes with the question")
	areasPath := fs.String("areas", "", "what places and commands mean")
	explain := fs.Bool("explain", false, "add the facts, the points and what each part of the risk has and needs")
	swap := fs.Bool("replacement", false, "read one replacement action with --book; shadow only")
	toSign := fs.String("to-sign", "", "with --replacement: print the bytes a recorder signs, card or snapshot, and no score")
	lookupCache := fs.String("lookup-cache", "", "absolute cache directory passed to each live lookup")
	batch := fs.Bool("batch", false, "score recorded actions, one JSON object a line, oldest first")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *areasPath == "" || (*batch || *swap) != (*bookPath != "") || (*swap && *batch) || (*toSign != "" && (!*swap || *toSign != "card" && *toSign != "snapshot")) {
		return usageError("--areas <file> is required, and --book <file> with --batch or --replacement")
	}
	if *lookupCache != "" && (*batch || *swap || !filepath.IsAbs(*lookupCache)) {
		return usageError("--lookup-cache needs an absolute path and live scoring")
	}
	raw, err := os.ReadFile(*areasPath)
	if err != nil {
		return err
	}
	areas, err := score.ParseAreas(raw)
	if err != nil {
		return err
	}
	if env.Stdin == nil {
		return errors.New("nothing on stdin")
	}
	if *batch || *swap {
		text, err := os.ReadFile(*bookPath)
		if err != nil {
			return err
		}
		if *swap {
			book, err := score.ParseBook(string(text))
			if err != nil {
				return err
			}
			if err = book.Fits(areas); err != nil {
				return err
			}
			var act score.Action
			raw, err := replacementJSON(env.Stdin)
			if err != nil {
				return err
			}
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if err = dec.Decode(&act); err != nil {
				return err
			}
			if act.Class != "replacement" || dec.Decode(new(any)) != io.EOF {
				return errors.New("expected one replacement")
			}
			if *toSign != "" {
				payload := score.SwapPayload
				if *toSign == "card" {
					payload = score.CardPayload
				}
				raw, err := payload(act)
				if err == nil {
					_, err = env.Stdout.Write(raw)
				}
				return err
			}
			return json.NewEncoder(env.Stdout).Encode(score.Evaluate(book, areas, &act, env.Now()))
		}
		return scoreBatch(string(text), areas, env)
	}
	var q question
	dec := json.NewDecoder(io.LimitReader(env.Stdin, 4<<20))
	if err := dec.Decode(&q); err != nil {
		return fmt.Errorf("the question can't be read: %w", err)
	}
	book, err := score.ParseBook(q.Text)
	if err != nil {
		return err
	}
	if q.Book != "" && strings.TrimPrefix(q.Book, "sha256:") != book.Hash {
		return errors.New("the text is not the book that the question names")
	}
	if err := book.Fits(areas); err != nil {
		return err
	}
	if q.Command.Digest == "" {
		return errors.New("a command without a digest")
	}
	act := &score.Action{At: env.Now(), Digest: q.Command.Digest, Class: q.Command.Class, Target: q.Command.Target,
		Words: strings.Join(q.Command.Argv, " "), Asker: q.Asker.Subject, Owner: q.Asker.Owner}
	var programs []score.Program
	for _, p := range areas.Lookups {
		if ok, _ := path.Match(p.Class, act.Class); ok {
			programs = append(programs, p)
		}
	}
	if len(programs) > 0 {
		if len(book.LookupFiles) == 0 {
			fmt.Fprintln(env.Stderr, "hinge: lookup programs are unsigned")
		} else if err := checkLookups(programs, book.LookupFiles); err != nil {
			return err
		}
	}
	lookup(ctx, programs, q, act, *lookupCache, env)
	if act.Day != nil {
		act.Lookups = append(act.Lookups, new(score.Ledger).Look(areas, act))
	}
	r := score.Evaluate(book, areas, act, env.Now())
	a := answer{For: act.Digest, Book: book.Hash, Areas: areas.Hash, At: env.Now().Unix(), Risk: r.Risk, Proof: r.Proof, Kinds: r.Kinds, Opens: r.Opens}
	if *explain {
		a.Explain = &r
	}
	return json.NewEncoder(env.Stdout).Encode(a)
}

// Check the entire named set before starting any lookup. The installation
// must be read-only to parties that are not trusted to supply facts.
func checkLookups(programs []score.Program, files map[string]string) error {
	for _, p := range programs {
		name := p.Run[0]
		if _, ok := files[name]; !ok {
			return fmt.Errorf("lookup executable %q is not named by the book", name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		info, err := os.Stat(name)
		if err != nil {
			return fmt.Errorf("lookup file %q: %w", name, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("lookup file %q is not a regular file", name)
		}
		f, err := os.Open(name)
		if err != nil {
			return fmt.Errorf("lookup file %q: %w", name, err)
		}
		hash := sha256.New()
		_, err = io.Copy(hash, f)
		f.Close()
		if err != nil {
			return fmt.Errorf("lookup file %q: %w", name, err)
		}
		if fmt.Sprintf("%x", hash.Sum(nil)) != files[name] {
			return fmt.Errorf("lookup file %q does not match the hash named by the book", name)
		}
	}
	return nil
}

// lookup runs the programs for this class. One that fails, is late or answers
// nonsense has found nothing, and nothing counts as the worst.
func lookup(ctx context.Context, programs []score.Program, q question, act *score.Action, cache string, env Env) {
	in, _ := json.Marshal(map[string]any{"command": q.Command, "asker": q.Asker})
	ctx, stop := context.WithTimeout(ctx, lookupTime)
	defer stop()
	childEnv := []string{"PATH=/usr/bin:/bin"}
	if cache != "" {
		childEnv = append(childEnv, "HINGE_LOOKUP_CACHE="+cache)
	}
	for _, p := range programs {
		cmd := exec.CommandContext(ctx, p.Run[0], p.Run[1:]...)
		cmd.Stdin, cmd.Env, cmd.WaitDelay = bytes.NewReader(in), childEnv, time.Second
		out, err := cmd.Output()
		var f found
		if err == nil {
			err = json.Unmarshal(out, &f)
		}
		if err != nil {
			fmt.Fprintf(env.Stderr, "hinge: lookup %s: %v\n", path.Base(p.Run[0]), err)
			continue
		}
		if f.Place != "" {
			act.Place = f.Place
		}
		act.Count += f.Count
		if f.Day != nil && slices.Contains(p.Sources, "ledger") && (act.Day == nil || *f.Day > *act.Day) {
			act.Day = f.Day
		}
		act.Authors = append(act.Authors, f.Authors...)
		act.Files = append(act.Files, f.Files...)
		for _, l := range f.Lookups {
			if slices.Contains(p.Sources, l.Source) {
				act.Lookups = append(act.Lookups, l)
			}
		}
		for _, e := range f.Evidence {
			if slices.Contains(p.Sources, e.Source) {
				act.Evidence = append(act.Evidence, e)
			}
		}
	}
}

// scoreBatch scores the past again, with the ledger filled as it goes.
func scoreBatch(text string, areas *score.Areas, env Env) error {
	book, err := score.ParseBook(text)
	if err != nil {
		return err
	}
	if err := book.Fits(areas); err != nil {
		return err
	}
	in, out := bufio.NewScanner(env.Stdin), json.NewEncoder(env.Stdout)
	in.Buffer(nil, 64<<20)
	var ledger score.Ledger
	var last time.Time
	for n := 1; in.Scan(); n++ {
		var act score.Action
		dec := json.NewDecoder(bytes.NewReader(in.Bytes()))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&act); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
		if act.Class == "replacement" {
			return errors.New("use --replacement with a live clock")
		}
		if act.At.Before(last) {
			return fmt.Errorf("line %d is older than the one before it", n)
		}
		last = act.At
		act.Lookups = append(act.Lookups, ledger.Look(areas, &act))
		ledger.Add(areas, &act)
		if err := out.Encode(score.Evaluate(book, areas, &act, act.At)); err != nil {
			return err
		}
	}
	return in.Err()
}

// replacementJSON bounds work before decoding and rejects ambiguous objects.
// A case variant of a field is accepted by encoding/json, but never alongside
// another spelling of the same key.
func replacementJSON(r io.Reader) ([]byte, error) {
	const limit = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > limit {
		return nil, errors.New("replacement exceeds 1 MiB")
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("replacement must be UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var scan func(int) error
	scan = func(depth int) error {
		if depth > 64 {
			return errors.New("replacement JSON is too deeply nested")
		}
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		end, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		seen := map[string]bool{}
		for dec.More() {
			if end == '{' {
				key, err := dec.Token()
				if err != nil {
					return err
				}
				folded := strings.Map(func(r rune) rune {
					lowest := r
					for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
						lowest = min(lowest, next)
					}
					return lowest
				}, key.(string))
				if seen[folded] {
					return fmt.Errorf("duplicate replacement JSON key %q", key)
				}
				seen[folded] = true
			}
			if err := scan(depth + 1); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	}
	if err := scan(0); err != nil {
		return nil, err
	}
	return raw, nil
}
