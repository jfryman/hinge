package cli

import (
	"testing"
	"time"

	"github.com/jfryman/hinge/internal/facts"
)

func TestLookupFromForge(t *testing.T) {
	change := func() *facts.Change {
		return &facts.Change{Author: "helper", HeadSHA: "abc", DefaultBase: true, CI: facts.CI{Status: facts.CISuccess, SHA: "abc"},
			Files: []facts.File{{Path: "src/a.go", Status: "modified", Added: []string{"x"}, Removed: []string{"deny all"}}}}
	}
	get := func(edit func(*facts.Change), commit string) found {
		c := change()
		if edit != nil {
			edit(c)
		}
		return fromForge(c, "d1", commit, time.Unix(0, 0))
	}
	if f := get(nil, "abc"); len(f.Evidence) != 1 || f.Evidence[0].For != "d1" || len(f.Lookups) != 0 || len(f.Files[0].Lines) != 2 || f.Authors[0] != "helper" {
		t.Errorf("%+v", f)
	}
	for name, f := range map[string]found{
		"red checks":                get(func(c *facts.Change) { c.CI.Status = facts.CIFailed }, "abc"),
		"checks of an old commit":   get(func(c *facts.Change) { c.CI.SHA = "old" }, "abc"),
		"another commit is meant":   get(nil, "def"),
		"edits its own checks":      get(func(c *facts.Change) { c.Files[0].Path = ".gitlab-ci.yml" }, "abc"),
		"edits what the checks run": get(func(c *facts.Change) { c.Files[0].Path = "Makefile" }, "abc"),
		"takes tests away": get(func(c *facts.Change) {
			c.Files = append(c.Files, facts.File{Path: "src/a_test.go", Status: "modified", Added: []string{"t.Skip()"}, Removed: []string{"a", "b"}})
		}, "abc"),
		"deletes a test": get(func(c *facts.Change) {
			c.Files = append(c.Files, facts.File{Path: "tests/a.py", Status: "deleted", Removed: []string{"a"}})
		}, "abc"),
		"moves its checks away": get(func(c *facts.Change) {
			c.Files[0].OldPath, c.Files[0].Path = ".github/workflows/ci.yml", "docs/ci.yml"
		}, "abc"),
	} {
		if len(f.Evidence) != 0 && f.Evidence[0].Name == "ci" {
			t.Errorf("%s: counted as green", name)
		}
	}
	for name, f := range map[string]found{
		"cut off by the forge": get(func(c *facts.Change) { c.Incomplete = "too large" }, ""),
		"into another branch":  get(func(c *facts.Change) { c.DefaultBase = false }, ""),
		"another commit":       get(nil, "def"),
	} {
		if len(f.Lookups) != 1 || f.Lookups[0].Fact != "unread" {
			t.Errorf("%s: %+v", name, f.Lookups)
		}
	}
	if f := get(func(c *facts.Change) {
		c.Files = append(c.Files, facts.File{Path: "src/a_test.go", Status: "modified", Added: []string{"a", "b"}, Removed: []string{"c"}})
	}, "abc"); f.Evidence[0].Name != "ci" {
		t.Error("more tests than before is no reason to doubt them")
	}
	if f := get(func(c *facts.Change) { c.CI.At = time.Unix(-1000, 0) }, "abc"); f.Evidence[0].At != time.Unix(-1000, 0) {
		t.Error("green checks are as new as the question")
	}
	if f := get(func(c *facts.Change) { c.Files[0].Special = true }, "abc"); !f.Files[0].Special {
		t.Error("a link looks like a file")
	}
	if f := get(func(c *facts.Change) { c.Files[0].OldPath = "auth/a.go" }, ""); len(f.Files) != 2 || f.Files[0].Status != "deleted" {
		t.Errorf("a move: %+v", f.Files)
	}
}
