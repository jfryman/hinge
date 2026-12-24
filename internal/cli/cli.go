// Package cli is the hinge command line. Nothing here can merge: eval and
// backtest only read from the forge and print.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jfryman/hinge/internal/audit"
	"github.com/jfryman/hinge/internal/evaluate"
	"github.com/jfryman/hinge/internal/facts"
	"github.com/jfryman/hinge/internal/forge"
	"github.com/jfryman/hinge/internal/policy"
	"github.com/jfryman/hinge/internal/review"
	"github.com/jfryman/hinge/internal/tfplan"
)

// Version is set at build time with -ldflags "-X ...cli.Version=...".
var Version = "dev"

// Exit codes.
const (
	ExitOK         = 0  // the gate could merge this by itself (T0, T1, or approved T2)
	ExitError      = 1  // could not decide: treat as "do not merge"
	ExitUsage      = 2  //
	ExitNeedsHuman = 10 // decided: a human is needed
)

// Env is the process environment the CLI uses, injectable for tests.
type Env struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Getenv         func(string) string
	// NewClient overrides forge.New in tests.
	NewClient func(forge.Ref, string) (forge.Client, error)
	Now       func() time.Time
}

const usage = `hinge: a merge gate that computes a risk tier from facts it fetches itself

usage:
  hinge eval [flags] <merge-request-or-pull-request-url>   dry run: tier, reasons, checklist
  hinge backtest [flags] <repository-url>                  evaluate merged changes, compare with what happened
  hinge policy check <file>                                validate a policy file
  hinge score --book <file> --areas <file> [--batch]       risk and proof of any action, for a checker (JSON on stdin)
  hinge lookup --digest <digest> <merge-or-pull-request-url>  files and checks of a merge, as facts for hinge score
  hinge audit verify <file>                                check an audit log's hash chain
  hinge version

Tokens are read from HINGE_GITLAB_TOKEN or GITLAB_TOKEN, and HINGE_GITHUB_TOKEN,
GITHUB_TOKEN or GH_TOKEN. HINGE_HUMANS_ONLY=1 forces humans-only mode.
This build never merges anything.
`

// Run executes the CLI and returns the exit code.
func Run(ctx context.Context, args []string, env Env) int {
	if env.Getenv == nil {
		env.Getenv = func(string) string { return "" }
	}
	if env.Now == nil {
		env.Now = time.Now
	}
	if env.NewClient == nil {
		env.NewClient = func(r forge.Ref, tok string) (forge.Client, error) { return forge.New(r, tok, nil) }
	}
	if len(args) == 0 {
		fmt.Fprint(env.Stderr, usage)
		return ExitUsage
	}
	var err error
	code := ExitOK
	switch args[0] {
	case "eval":
		code, err = runEval(ctx, args[1:], env)
	case "backtest":
		err = runBacktest(ctx, args[1:], env)
	case "policy":
		err = runPolicy(args[1:], env)
	case "score":
		err = runScore(ctx, args[1:], env)
	case "lookup":
		err = runLookup(ctx, args[1:], env)
	case "audit":
		err = runAudit(args[1:], env)
	case "version", "--version":
		fmt.Fprintln(env.Stdout, "hinge", Version)
	case "help", "-h", "--help":
		fmt.Fprint(env.Stdout, usage)
	default:
		err = usageError("unknown command " + args[0])
	}
	if err != nil {
		fmt.Fprintln(env.Stderr, "hinge:", err)
		var ue usageError
		if errors.As(err, &ue) || errors.Is(err, flag.ErrHelp) {
			return ExitUsage
		}
		return ExitError
	}
	return code
}

type usageError string

func (e usageError) Error() string { return string(e) }

func token(env Env, f string) string {
	names := []string{"HINGE_GITLAB_TOKEN", "GITLAB_TOKEN"}
	if f == forge.GitHub {
		names = []string{"HINGE_GITHUB_TOKEN", "GITHUB_TOKEN", "GH_TOKEN"}
	}
	for _, n := range names {
		if v := env.Getenv(n); v != "" {
			return v
		}
	}
	return ""
}

func loadPolicy(path string, env Env) (*policy.Policy, error) {
	if path == "" {
		return nil, usageError("--policy <file> is required (start from examples/starter/policy.yaml)")
	}
	p, err := policy.LoadFile(path)
	if err != nil {
		return nil, err
	}
	if v := env.Getenv("HINGE_HUMANS_ONLY"); v != "" && v != "0" && !strings.EqualFold(v, "false") {
		p.Mode = policy.ModeHumansOnly
	}
	return p, nil
}

func fetchOptions(p *policy.Policy) forge.Options {
	return forge.Options{PlanAuthors: p.Proof.Plan.CommentAuthors, NeedPlan: func(files []facts.File) bool {
		for _, f := range files {
			if p.KindOf(f.Path).NeedsPlan {
				return true
			}
		}
		return false
	}}
}

func runEval(ctx context.Context, args []string, env Env) (int, error) {
	fs := flag.NewFlagSet("hinge eval", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	polPath := fs.String("policy", "", "policy file")
	asJSON := fs.Bool("json", false, "print the decision as JSON")
	forgeName := fs.String("forge", "", "gitlab or github (default: from the URL)")
	planJSON := fs.String("plan-json", "", "output of `terraform show -json <planfile>` for this commit")
	reviewJSON := fs.String("review-json", "", "structured review JSON for this commit")
	reviewAuthor := fs.String("review-author", "", "account that produced --review-json")
	record := fs.String("record", "", "author's track record as merged:reverted")
	auditPath := fs.String("audit", "", "append the decision to this audit log")
	if err := fs.Parse(args); err != nil {
		return 0, usageError(err.Error())
	}
	if fs.NArg() != 1 {
		return 0, usageError("eval needs exactly one merge request or pull request URL")
	}
	p, err := loadPolicy(*polPath, env)
	if err != nil {
		return 0, err
	}
	ref, err := forge.ParseURL(fs.Arg(0), *forgeName)
	if err != nil {
		return 0, err
	}
	if ref.Number == 0 {
		return 0, usageError("that URL is a repository, not a merge request or pull request")
	}
	cl, err := env.NewClient(ref, token(env, ref.Forge))
	if err != nil {
		return 0, err
	}
	c, err := cl.Fetch(ctx, ref, fetchOptions(p))
	if err != nil {
		return 0, err
	}
	if *planJSON != "" {
		b, err := os.ReadFile(*planJSON)
		if err != nil {
			return 0, err
		}
		if c.Plan, err = tfplan.ParseJSON(b); err != nil {
			return 0, err
		}
	}
	if *reviewJSON != "" {
		b, err := os.ReadFile(*reviewJSON)
		if err != nil {
			return 0, err
		}
		if c.Review, err = review.Parse(b, *reviewAuthor, c.HeadSHA); err != nil {
			return 0, err
		}
	}
	if *record != "" {
		m, r, ok := strings.Cut(*record, ":")
		mi, err1 := strconv.Atoi(m)
		ri, err2 := strconv.Atoi(r)
		if !ok || err1 != nil || err2 != nil {
			return 0, usageError("--record wants merged:reverted, for example 120:2")
		}
		c.Record = &facts.Record{Merged: mi, Reverted: ri}
	}
	d := evaluate.Evaluate(p, c)
	if *auditPath != "" {
		if err := audit.Append(*auditPath, audit.Record{Time: env.Now().UTC(), Version: Version, DryRun: true, Change: c, Decision: d}); err != nil {
			return 0, err
		}
	}
	if *asJSON {
		enc := json.NewEncoder(env.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(struct {
			DryRun   bool              `json:"dry_run"`
			Change   *facts.Change     `json:"change"`
			Decision evaluate.Decision `json:"decision"`
		}{true, c, d}); err != nil {
			return 0, err
		}
	} else {
		printDecision(env.Stdout, c, d)
	}
	if d.MergeEligible {
		return ExitOK, nil
	}
	return ExitNeedsHuman, nil
}

func printDecision(w io.Writer, c *facts.Change, d evaluate.Decision) {
	sep := "!"
	if c.Forge == forge.GitHub {
		sep = "#"
	}
	fmt.Fprintf(w, "hinge eval (dry run: nothing is merged)\n")
	fmt.Fprintf(w, "change:    %s %s%s%d  %q\n", c.Forge, c.Repo, sep, c.Number, c.Title)
	fmt.Fprintf(w, "author:    %s -> identity %s, ceiling %s\n", c.Author, d.Identity, d.Ceiling)
	rails := d.Guardrails
	if rails == "" {
		rails = "none"
	}
	fmt.Fprintf(w, "head:      %s  CI %s (%d checks)  guardrails %s  files %d\n", short(c.HeadSHA), orDash(c.CI.Status), len(c.CI.Checks), rails, len(c.Files))
	if c.Plan != nil {
		fmt.Fprintf(w, "plan:      %d to add, %d to change, %d to destroy, %d to replace (%s)\n", c.Plan.Add, c.Plan.Change, c.Plan.Destroy, c.Plan.Replace, c.Plan.Source)
	}
	if c.Merged != nil {
		fmt.Fprintf(w, "merged:    %s by %s\n", c.Merged.At.UTC().Format("2006-01-02 15:04Z"), orDash(c.Merged.By))
	}
	fmt.Fprintf(w, "tier:      %s  (risk %s, score %d)\n", d.Tier, d.RiskTier, d.Score)
	fmt.Fprintf(w, "action:    %s\n", d.Action)
	fmt.Fprintf(w, "reasons:\n")
	for _, r := range d.Reasons {
		fmt.Fprintf(w, "  %-16s %-22s %s\n", r.Effect, r.Code, r.Text)
	}
	if len(d.Checklist) == 0 {
		fmt.Fprintf(w, "checklist: nothing missing\n")
	} else {
		fmt.Fprintf(w, "checklist:\n")
	}
	for _, it := range d.Checklist {
		wb := ""
		if it.WouldBe != nil {
			wb = "  (risk would be " + it.WouldBe.String() + ")"
		}
		fmt.Fprintf(w, "  [%s] %s: %s%s\n", it.Who, it.ID, it.Text, wb)
		if it.Run != "" {
			fmt.Fprintf(w, "          run:   %s\n", it.Run)
		}
		if len(it.Files) > 0 {
			fmt.Fprintf(w, "          files: %s\n", strings.Join(it.Files, ", "))
		}
	}
	fmt.Fprintf(w, "policy:    sha256:%s\n", short(d.PolicyHash))
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func runPolicy(args []string, env Env) error {
	if len(args) != 2 || args[0] != "check" {
		return usageError("usage: hinge policy check <file>")
	}
	p, err := policy.LoadFile(args[1])
	if err != nil {
		return err
	}
	fmt.Fprintf(env.Stdout, "ok: %d kinds, %d doors, %d blast classes, %d identities, mode %s\nsha256:%s\n",
		len(p.Kinds), len(p.Doors), len(p.Blast), len(p.Identities), p.Mode, p.Hash())
	return nil
}

func runAudit(args []string, env Env) error {
	if len(args) != 2 || args[0] != "verify" {
		return usageError("usage: hinge audit verify <file>")
	}
	n, err := audit.Verify(args[1])
	if err != nil {
		return err
	}
	fmt.Fprintf(env.Stdout, "ok: %d records, chain intact\n", n)
	return nil
}
