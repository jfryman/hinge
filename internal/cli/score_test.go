package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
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
	named := strings.Replace(exampleText(t), "owner ", "areas sha256:"+first.Areas+"\nowner ", 1)
	if a, errs, code := ask(t, exampleAreas, map[string]any{"text": named}); code != 0 || a.Areas != first.Areas {
		t.Errorf("exit %d: %s", code, errs)
	}
	raw, _ := os.ReadFile(exampleAreas)
	other := filepath.Join(t.TempDir(), "areas.yaml")
	if err := os.WriteFile(other, []byte(strings.Replace(string(raw), "destroys: true, ", "", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, code := ask(t, other, map[string]any{"text": named}); code != ExitError {
		t.Error("one edited line of the areas, and the book took it")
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
	good := `cat >/dev/null; echo '{"lookups":[{"fact":"loses","value":"remade","source":"backups"},{"fact":"made","value":"task","source":"log"},{"fact":"reach","value":"self","source":"log"},{"fact":"seen","value":"often","source":"log"},{"fact":"size","value":"few","source":"ledger"},{"fact":"busy","value":"no","source":"log"}]}'`
	if a, _, _ := ask(t, withLookup(t, good), nil); a.Risk != 10 {
		t.Errorf("a lookup that knows everything: %+v", a)
	}
	for name, script := range map[string]string{"fails": good + "; exit 1", "says nonsense": "echo hello", "says nothing": "true"} {
		if a, errs, code := ask(t, withLookup(t, script), nil); code != 0 || a.Risk != 100 || !strings.Contains(errs, "lookup") {
			t.Errorf("a lookup that %s: exit %d, %+v", name, code, a)
		}
	}
}

func TestScoreRefuses(t *testing.T) {
	for name, extra := range map[string]map[string]any{
		"another book":                     {"book": "sha256:" + strings.Repeat("0", 64)},
		"no book":                          {"text": ""},
		"a changed book":                   {"text": "rule book 1\n"},
		"areas that the book doesn't name": {"text": strings.Replace(exampleText(t), "owner ", "areas sha256:"+strings.Repeat("0", 64)+"\nowner ", 1)},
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
