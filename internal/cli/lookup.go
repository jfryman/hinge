package cli

import (
	"context"
	"encoding/json"
	"flag"
	"strings"
	"time"

	"github.com/jfryman/hinge/internal/facts"
	"github.com/jfryman/hinge/internal/forge"
	"github.com/jfryman/hinge/internal/policy"
	"github.com/jfryman/hinge/internal/score"
)

// ciPaths define the checks: a merge that edits them can't be vouched for by
// its own green pipeline.
var ciPaths = []string{".github/**", ".gitlab-ci*", ".gitlab/**", "ci/**",
	"makefile", "justfile", "conftest.py", "pytest.ini", "tox.ini", "noxfile.py"}

// testPaths are the tests. New ones are welcome; a change that takes away more
// of them than it adds can't call on its own green pipeline.
var testPaths = []string{"**/test/**", "**/tests/**", "**/testdata/**", "*_test.*", "test_*", "*.test.*", "*.spec.*"}

// runLookup prints what the forge knows about a merge in the form that
// hinge score takes from a lookup. It reads with GET only.
func runLookup(ctx context.Context, args []string, env Env) error {
	fs := flag.NewFlagSet("hinge lookup", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	forgeName := fs.String("forge", "", "gitlab or github, when the URL doesn't show it")
	digest := fs.String("digest", "", "the command that this is looked up for")
	commit := fs.String("commit", "", "the commit that the command merges")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 || *digest == "" {
		return usageError("hinge lookup --digest <digest> [--commit <sha>] <url>")
	}
	ref, err := forge.ParseURL(fs.Arg(0), *forgeName)
	if err != nil {
		return err
	}
	if ref.Number == 0 {
		return usageError("that URL is a repository, not a merge request or pull request")
	}
	cl, err := env.NewClient(ref, token(env, ref.Forge))
	if err != nil {
		return err
	}
	c, err := cl.Fetch(ctx, ref, forge.Options{})
	if err != nil {
		return err
	}
	return json.NewEncoder(env.Stdout).Encode(fromForge(c, *digest, *commit, env.Now()))
}

func fromForge(c *facts.Change, digest, commit string, now time.Time) found {
	f := found{Authors: []string{c.Author}}
	ci := c.CI.Status == facts.CISuccess && (c.CI.SHA == "" || c.CI.SHA == c.HeadSHA) && (commit == "" || commit == c.HeadSHA)
	own, tests := false, 0
	add := func(path, status string, from facts.File) {
		f.Files = append(f.Files, score.File{Path: path, Status: status, Unread: from.NoPatch, Special: from.Special, Lines: append(append([]string{}, from.Added...), from.Removed...)})
		own = own || policy.MatchAny(ciPaths, strings.ToLower(path))
		if policy.MatchAny(testPaths, strings.ToLower(path)) {
			if status != "added" {
				tests -= len(from.Removed)
			}
			if status != "deleted" {
				tests += len(from.Added)
			}
		}
	}
	for _, x := range c.Files {
		if x.OldPath != "" && x.OldPath != x.Path { // a move is one path gone and one new
			add(x.OldPath, "deleted", x)
			add(x.Path, "added", x)
			continue
		}
		add(x.Path, x.Status, x)
	}
	if c.Incomplete != "" || !c.DefaultBase || commit != "" && commit != c.HeadSHA {
		f.Lookups = append(f.Lookups, score.Lookup{Fact: "unread", Value: "yes", Source: "forge", Detail: "not all of it, another branch, or another commit"})
	}
	if ci {
		name := "ci"
		if own || tests < 0 {
			name = "own-checks"
		}
		at := c.CI.At // when they ended, so that old ones go stale
		if at.IsZero() {
			at = now
		}
		f.Evidence = append(f.Evidence, score.Evidence{Name: name, For: digest, Source: "checks", At: at})
	}
	return f
}
