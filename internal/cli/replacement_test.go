package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jfryman/hinge/internal/score"
)

// A recorder that knows no Go: it asks hinge for the bytes, signs them and puts
// the signatures into the file.
func TestReplacementSignedFromOutside(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1768478400, 0).UTC()
	dir := t.TempDir()
	raw, _ := os.ReadFile(exampleAreas)
	raw = regexp.MustCompile(`(?m)^commands:.*\n`).ReplaceAll(raw, []byte(`replacement_key: `+hex.EncodeToString(pub)+`
swaps: [{target: "shop/**", rows: {orders: min}}]
models: {a: [a-1], b: [b-1]}
commands:
  - {class: replacement, target: "shop/**", facts: {undo: tried, loses: nothing, made: agent, reach: app, access: none, leaves: "no", money: none, safety: none, seen: first, size: few, busy: "no", unread: "no"}}
`))
	raw = regexp.MustCompile(`(?m)^checkers:.*$`).ReplaceAll(raw, []byte("checkers: [reader]"))
	book, _ := os.ReadFile(exampleBook)
	book = regexp.MustCompile(`(?m)^areas .*$`).ReplaceAll(book, fmt.Appendf(nil, "areas sha256:%x", sha256.Sum256(raw)))
	areasFile, bookFile := filepath.Join(dir, "areas.yaml"), filepath.Join(dir, "book.txt")
	os.WriteFile(areasFile, raw, 0o600)
	os.WriteFile(bookFile, book, 0o600)
	run := func(act map[string]any, more ...string) []byte {
		in, _ := json.Marshal(act)
		var out, errs bytes.Buffer
		if code := Run(context.Background(), append([]string{"score", "--replacement", "--areas", areasFile, "--book", bookFile}, more...),
			Env{Stdin: bytes.NewReader(in), Stdout: &out, Stderr: &errs, Now: func() time.Time { return now }}); code != 0 {
			t.Fatalf("%d %s", code, errs.String())
		}
		return out.Bytes()
	}
	ago := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }
	digest := strings.Repeat("f", 64)
	saw := func(s, of string) map[string]any {
		return map[string]any{"at": ago(time.Minute), "record": strings.Repeat(s, 64), "pass": true, "of": of}
	}
	swap := map[string]any{"old": "blue", "new": "green", "mode": "park", "locked": ago(2 * time.Hour), "built": ago(time.Hour),
		"card": map[string]any{"orders": map[string]any{"direction": "min", "value": 5}}, "results": map[string]any{"orders": 5}, "compared": ago(time.Minute),
		"restore": saw("a", "shop/web"), "rollback": saw("b", "blue"), "alarm": saw("c", "green"), "review": saw("d", digest),
		"parked": ago(0), "off": true, "startable": true, "fenced": true, "writer": "green", "buildermodels": []string{"a-1"}, "checker": "reader", "checkermodel": "b-1"}
	act := map[string]any{"class": "replacement", "target": "shop/web", "count": 1, "at": ago(0), "digest": digest, "authors": []string{"maker"}, "asker": "maker", "replacement": swap}
	swap["cardsignature"] = ed25519.Sign(key, run(act, "--to-sign", "card"))
	swap["signature"] = ed25519.Sign(key, run(act, "--to-sign", "snapshot"))
	var got score.Result
	if err := json.Unmarshal(run(act), &got); err != nil || got.Outcome == score.Prove || got.Outcome == score.Ask || len(got.Opens) != 0 {
		t.Fatalf("%v %s %q", err, got.Outcome, got.Opens)
	}
	swap["startable"] = false
	json.Unmarshal(run(act), &got)
	if got.Outcome != score.Prove {
		t.Fatal("changed after the signature, and passed")
	}
}

func TestReplacementJSONLimits(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		wantErr   bool
	}{
		{"unique legacy spelling", `{"replacement":{"Old":"blue"}}`, false},
		{"same field under different spelling", `{"replacement":{"Old":"blue","old":"green"}}`, true},
		{"nested duplicate", `{"replacement":{"Card":{"rate":1,"rate":2}}}`, true},
		{"Unicode fold", `{"replacement":{"ſignature":null,"Signature":null}}`, true},
		{"at byte limit", `{}` + strings.Repeat(" ", (1<<20)-2), false},
		{"oversized scorecard", `{"replacement":{"Card":{"` + strings.Repeat("x", 1<<20) + `":1}}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := replacementJSON(strings.NewReader(tc.raw))
			if (err != nil) != tc.wantErr {
				t.Fatalf("got %v; want error %v", err, tc.wantErr)
			}
		})
	}
}
