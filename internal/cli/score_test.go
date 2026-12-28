package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const exampleBook, exampleAreas = "../../examples/score/book.txt", "../../examples/score/areas.yaml"

func ask(t *testing.T, areas string, extra map[string]any) (answer, string, int) {
	t.Helper()
	book, err := os.ReadFile(exampleBook)
	if err != nil {
		t.Fatal(err)
	}
	// The book was signed with these areas, unless a test says otherwise.
	raw, err := os.ReadFile(areas)
	if err != nil {
		t.Fatal(err)
	}
	book = []byte(regexp.MustCompile(`(?m)^areas .*$`).ReplaceAllString(string(book), fmt.Sprintf("areas sha256:%x", sha256.Sum256(raw))))
	q := map[string]any{"command": map[string]any{"class": "file.delete", "target": "host/data", "argv": []string{"rm", "x"}, "digest": "d1"},
		"asker": map[string]any{"subject": "agent:helper", "owner": "human:alice"}, "text": string(book)}
	for k, v := range extra {
		q[k] = v
	}
	in, _ := json.Marshal(q)
	var out, errs bytes.Buffer
	code := Run(context.Background(), []string{"score", "--areas", areas}, Env{Stdin: bytes.NewReader(in), Stdout: &out, Stderr: &errs, Now: func() time.Time { return time.Unix(1768478400, 0) }})
	var a answer
	if code == 0 {
		if err := json.Unmarshal(out.Bytes(), &a); err != nil {
			t.Fatal(err)
		}
	}
	return a, errs.String(), code
}

// withLookup is the example's areas with one lookup program: a shell script.
func withLookup(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	raw, _ := os.ReadFile(exampleAreas)
	prog := filepath.Join(dir, "look")
	if err := os.WriteFile(prog, []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "areas.yaml")
	if err := os.WriteFile(name, append(raw, []byte("lookups:\n  - {class: \"file.*\", run: ["+prog+"], sources: [log, ledger, backups]}\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func exampleText(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(exampleBook)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestScoreTakesTheAreasOfTheBook(t *testing.T) {
	first, _, _ := ask(t, exampleAreas, nil)
	raw, _ := os.ReadFile(exampleAreas)
	named := exampleText(t) // as it is in the repository
	if a, errs, code := ask(t, exampleAreas, map[string]any{"text": named}); code != 0 || a.Areas != first.Areas || a.Areas != fmt.Sprintf("%x", sha256.Sum256(raw)) {
		t.Errorf("exit %d: %s", code, errs)
	}
	other := filepath.Join(t.TempDir(), "areas.yaml")
	if err := os.WriteFile(other, []byte(strings.Replace(string(raw), "destroys: true, ", "", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if a, errs, code := ask(t, other, map[string]any{"text": named}); code != ExitError || a.For != "" || !strings.Contains(errs, "not the ones that the book names") {
		t.Errorf("one edited line of the areas, and the book took it: %d %s", code, errs)
	}
	// The same bytes, and only those: a comment or a line end more is another file.
	if err := os.WriteFile(other, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, code := ask(t, other, map[string]any{"text": named}); code != ExitError {
		t.Error("another file with the same meaning")
	}
	// The back-test holds to it too.
	book := filepath.Join(t.TempDir(), "book.txt")
	if err := os.WriteFile(book, []byte(named), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	if code := Run(context.Background(), []string{"score", "--batch", "--book", book, "--areas", other}, Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errs}); code != ExitError {
		t.Error("--batch took other areas")
	}
}

func TestLookupSpeaksForItself(t *testing.T) {
	a, _, _ := ask(t, withLookup(t, `echo '{"lookups":[{"fact":"loses","value":"nothing","source":"render"}],"evidence":[{"name":"restored","for":"d1","source":"checks","at":"2026-01-15T12:00:00Z"}]}'`), nil)
	if a.Risk != 100 || a.Proof != "F" {
		t.Errorf("a lookup spoke in the name of others: %+v", a)
	}
}

func TestScoreAnswersTheChecker(t *testing.T) {
	a, _, code := ask(t, exampleAreas, nil)
	if code != 0 || len(a.Areas) != 64 || a.For != "d1" || a.Risk != 100 || a.Proof != "F" || a.At != 1768478400 || len(a.Book) != 64 {
		t.Errorf("exit %d: %+v", code, a)
	}
}

func TestScoreTakesNoWordOfTheAsker(t *testing.T) {
	plain, _, _ := ask(t, exampleAreas, nil)
	loud, _, code := ask(t, exampleAreas, map[string]any{"risk": 0, "proof": "S", "facts": map[string]string{"loses": "nothing"},
		"lookups":  []map[string]string{{"fact": "loses", "value": "nothing", "source": "backups"}},
		"evidence": []map[string]string{{"name": "restored", "for": "d1", "source": "checks"}}})
	if code != 0 || loud.Risk != plain.Risk || loud.Proof != plain.Proof {
		t.Errorf("%+v, without the claims %+v", loud, plain)
	}
}

func TestScoreLookups(t *testing.T) {
	good := `cat >/dev/null; echo '{"lookups":[{"fact":"loses","value":"remade","source":"backups"},{"fact":"made","value":"task","source":"ledger"},{"fact":"reach","value":"self","source":"log"},{"fact":"seen","value":"often","source":"log"},{"fact":"size","value":"few","source":"ledger"},{"fact":"busy","value":"no","source":"log"}]}'`
	if a, _, _ := ask(t, withLookup(t, good), nil); a.Risk != 10 {
		t.Errorf("a lookup that knows everything: %+v", a)
	}
	for name, script := range map[string]string{"fails": good + "; exit 1", "says nonsense": "echo hello", "says nothing": "true"} {
		if a, errs, code := ask(t, withLookup(t, script), nil); code != 0 || a.Risk != 100 || !strings.Contains(errs, "lookup") {
			t.Errorf("a lookup that %s: exit %d, %+v", name, code, a)
		}
	}
}

func TestDayAndExplain(t *testing.T) {
	day := func(sources, n string) answer {
		areas := withLookup(t, `cat >/dev/null; echo '{"day":`+n+`,"lookups":[{"fact":"loses","value":"remade","source":"backups"},{"fact":"made","value":"task","source":"ledger"},{"fact":"reach","value":"self","source":"log"},{"fact":"seen","value":"often","source":"log"},{"fact":"busy","value":"no","source":"log"}]}'`)
		raw, _ := os.ReadFile(areas)
		os.WriteFile(areas, []byte(strings.Replace(string(raw), "sources: [log, ledger, backups]}", "sources: "+sources+"}", 1)), 0o600)
		a, _, _ := ask(t, areas, nil)
		return a
	}
	if few, flood, other := day("[log, ledger, backups]", "0"), day("[log, ledger, backups]", "20"), day("[log, backups]", "0"); few.Risk != 10 || flood.Risk != 35 || other.Risk != 55 {
		t.Errorf("the count of the day: few %d, flood %d, from a program that is no ledger %d", few.Risk, flood.Risk, other.Risk)
	}
	if a, _, _ := ask(t, exampleAreas, nil); a.Explain != nil {
		t.Error("a checker gets more than it asked for")
	}
	var out, errs bytes.Buffer
	in, _ := json.Marshal(map[string]any{"command": map[string]any{"class": "file.delete", "target": "x", "digest": "d1"}, "text": exampleText(t)})
	Run(context.Background(), []string{"score", "--explain", "--areas", exampleAreas}, Env{Stdin: bytes.NewReader(in), Stdout: &out, Stderr: &errs, Now: time.Now})
	var a answer
	if json.Unmarshal(out.Bytes(), &a); a.Explain == nil || a.Explain.Facts["loses"] != "last" || a.Explain.Risk != a.Risk {
		t.Errorf("no explanation: %s %s", out.String(), errs.String())
	}
}

func TestScoreRefuses(t *testing.T) {
	for name, extra := range map[string]map[string]any{
		"another book":                     {"book": "sha256:" + strings.Repeat("0", 64)},
		"no book":                          {"text": ""},
		"a changed book":                   {"text": "rule book 1\n"},
		"areas that the book doesn't name": {"text": regexp.MustCompile(`areas sha256:\w+`).ReplaceAllString(exampleText(t), "areas sha256:"+strings.Repeat("0", 64))},
		"a book that names no areas":       {"text": regexp.MustCompile(`areas .*\n`).ReplaceAllString(exampleText(t), "")},
		"no digest":                        {"command": map[string]any{"class": "file.delete", "target": "x"}},
	} {
		if _, _, code := ask(t, exampleAreas, extra); code != ExitError {
			t.Errorf("%s: exit %d", name, code)
		}
	}
}

func TestScoreBatch(t *testing.T) {
	line := func(at string) string {
		return `{"at":"` + at + `","digest":"d","class":"service.restart","target":"app/web","asker":"agent:a","owner":"human:alice"}` + "\n"
	}
	run := func(in string) (string, int) {
		var out, errs bytes.Buffer
		code := Run(context.Background(), []string{"score", "--batch", "--book", exampleBook, "--areas", exampleAreas}, Env{Stdin: strings.NewReader(in), Stdout: &out, Stderr: &errs})
		return out.String(), code
	}
	if out, code := run(line("2026-01-01T00:00:00Z") + line("2026-01-01T00:01:00Z")); code != 0 || strings.Count(out, "\n") != 2 {
		t.Errorf("exit %d: %s", code, out)
	}
	if _, code := run(line("2026-01-02T00:00:00Z") + line("2026-01-01T00:00:00Z")); code != ExitError {
		t.Error("the past out of order would fool the ledger")
	}
	if _, code := run(strings.Replace(line("2026-01-02T00:00:00Z"), `"digest"`, `"risk":0,"digest"`, 1)); code != ExitError {
		t.Error("a field that nobody knows was taken")
	}
}

func TestNamedLookupFiles(t *testing.T) {
	for _, mode := range []string{"match", "changed executable", "missing executable", "missing entry", "changed dependency", "directory", "duplicate", "changed symlink target"} {
		t.Run(mode, func(t *testing.T) {
			areas := withLookup(t, `echo '{}' ; : > "$(dirname "$0")/ran"`)
			prog := filepath.Join(filepath.Dir(areas), "look")
			dep := prog + ".data"
			if err := os.WriteFile(dep, []byte("good"), 0600); err != nil {
				t.Fatal(err)
			}
			raw, _ := os.ReadFile(areas)
			entry := func(file string) string {
				data, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				return fmt.Sprintf("lookup sha256:%x %s\n", sha256.Sum256(data), file)
			}
			text := regexp.MustCompile(`(?m)^areas .*$`).ReplaceAllString(exampleText(t), fmt.Sprintf("areas sha256:%x", sha256.Sum256(raw)))
			text = strings.TrimRight(text, "\n") + "\n" + entry(dep)
			if mode != "missing entry" {
				text += entry(prog)
			}
			switch mode {
			case "changed executable":
				if err := os.WriteFile(prog, []byte("#!/bin/sh\necho '{}' # changed\n"), 0700); err != nil {
					t.Fatal(err)
				}
			case "missing executable":
				if err := os.Rename(prog, prog+".away"); err != nil {
					t.Fatal(err)
				}
			case "changed dependency":
				if err := os.WriteFile(dep, []byte("different"), 0600); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Rename(dep, dep+".away"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(dep, 0700); err != nil {
					t.Fatal(err)
				}
			case "duplicate":
				text += entry(prog)
			case "changed symlink target":
				if err := os.Rename(prog, prog+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(dep, prog); err != nil {
					t.Fatal(err)
				}
			}
			_, errs, code := ask(t, areas, map[string]any{"text": text})
			if mode == "match" {
				if code != 0 || errs != "" {
					t.Fatalf("exit %d: %s", code, errs)
				}
			} else {
				want := prog
				if mode == "changed dependency" || mode == "directory" {
					want = dep
				}
				if _, err := os.Stat(filepath.Join(filepath.Dir(areas), "ran")); !os.IsNotExist(err) {
					t.Fatalf("lookup must not run on rejection; stat returned %v", err)
				}
				if code == 0 || !strings.Contains(errs, want) {
					t.Fatalf("exit %d: wanted refusal naming %s, got %s", code, want, errs)
				}
			}
		})
	}
}

func TestLookupCacheFlag(t *testing.T) {
	areas := withLookup(t, `[ "$HINGE_LOOKUP_CACHE" = "/separate cache" ] && [ -z "$UNRELATED" ] && echo '{}'`)
	raw, _ := os.ReadFile(areas)
	book := regexp.MustCompile(`(?m)^areas .*$`).ReplaceAllString(exampleText(t), fmt.Sprintf("areas sha256:%x", sha256.Sum256(raw)))
	var q question
	q.Text, q.Command.Digest, q.Command.Class = book, "d1", "file.delete"
	in, _ := json.Marshal(q)
	t.Setenv("UNRELATED", "must not reach lookup")
	var out, errs bytes.Buffer
	code := Run(context.Background(), []string{"score", "--areas", areas, "--lookup-cache", "/separate cache"}, Env{
		Stdin: bytes.NewReader(in), Stdout: &out, Stderr: &errs,
	})
	if code != 0 || strings.Count(errs.String(), "unsigned") != 1 || strings.Count(errs.String(), "\n") != 1 {
		t.Fatalf("exit %d: %s", code, errs.String())
	}
}
