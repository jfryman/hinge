package forge

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jfryman/hinge/internal/facts"
	"github.com/jfryman/hinge/internal/tfplan"
)

type gitlab struct {
	h        *getter
	mu       sync.Mutex
	defaults map[string]string // repo -> default branch
}

type glUser struct {
	Username string `json:"username"`
}

type glMR struct {
	IID          int         `json:"iid"`
	Title        string      `json:"title"`
	Description  string      `json:"description"`
	Author       glUser      `json:"author"`
	SourceBranch string      `json:"source_branch"`
	TargetBranch string      `json:"target_branch"`
	SHA          string      `json:"sha"`
	Draft        bool        `json:"draft"`
	Labels       []string    `json:"labels"`
	CreatedAt    time.Time   `json:"created_at"`
	MergedAt     *time.Time  `json:"merged_at"`
	MergedBy     *glUser     `json:"merged_by"`
	MergeUser    *glUser     `json:"merge_user"`
	WebURL       string      `json:"web_url"`
	ChangesCount string      `json:"changes_count"`
	HeadPipeline *glPipeline `json:"head_pipeline"`
}

type glPipeline struct {
	FinishedAt *time.Time `json:"finished_at"`
	ID         int        `json:"id"`
	ProjectID  int        `json:"project_id"`
	SHA        string     `json:"sha"`
	Status     string     `json:"status"`
	Source     string     `json:"source"`
	WebURL     string     `json:"web_url"`
}

type glJob struct {
	Status       string `json:"status"`
	Stage        string `json:"stage"`
	AllowFailure bool   `json:"allow_failure"`
	StartedAt    string `json:"started_at"`
	Runner       *struct {
		ID int `json:"id"`
	} `json:"runner"`
	Downstream *glPipeline `json:"downstream_pipeline"`
}

func (g *gitlab) hasRunnerEvidence(ctx context.Context, project string, p glPipeline, depth int) bool {
	if depth > 16 || p.ID <= 0 || p.Status != "success" || p.Source == "external" {
		return false
	}
	base := fmt.Sprintf("%s/pipelines/%d", project, p.ID)
	ran, valid := false, true
	trunc, err := pages(ctx, g.h, base+"/jobs?per_page=100", 100, func(jobs []glJob) bool {
		for _, j := range jobs {
			if j.Stage == "external" {
				continue
			}
			if j.Status != "success" && !j.AllowFailure {
				valid = false
				return false
			}
			if j.Runner != nil && j.Runner.ID > 0 && j.StartedAt != "" && (j.Status == "success" || j.Status == "failed") {
				ran = true
			}
		}
		return true
	})
	if err != nil || trunc || !valid {
		return false
	}
	trunc, err = pages(ctx, g.h, base+"/bridges?per_page=100", 100, func(bridges []glJob) bool {
		for _, b := range bridges {
			if b.AllowFailure {
				continue
			}
			child := b.Downstream
			if b.Status != "success" || child == nil || child.ID <= 0 || child.SHA == "" {
				valid = false
				return false
			}
			var childProject string
			if child.ProjectID > 0 {
				childProject = g.project(fmt.Sprint(child.ProjectID))
			} else if u, err := url.Parse(child.WebURL); err == nil {
				if path, ok := strings.CutSuffix(u.Path, fmt.Sprintf("/-/pipelines/%d", child.ID)); ok && len(path) > 1 {
					childProject = g.project(strings.TrimPrefix(path, "/"))
				}
			}
			var actual glPipeline
			if childProject == "" {
				valid = false
				return false
			}
			_, err := g.h.get(ctx, fmt.Sprintf("%s/pipelines/%d", childProject, child.ID), &actual)
			if err != nil || actual.ID != child.ID || actual.SHA != child.SHA ||
				!g.hasRunnerEvidence(ctx, childProject, actual, depth+1) {
				valid = false
				return false
			}
			ran = true
		}
		return true
	})
	return err == nil && !trunc && valid && ran
}

func (m *glMR) mergedBy() string {
	switch {
	case m.MergeUser != nil:
		return m.MergeUser.Username
	case m.MergedBy != nil:
		return m.MergedBy.Username
	}
	return ""
}

func glStatus(s string) string {
	switch s {
	case "success":
		return facts.CISuccess
	case "failed", "canceled", "canceling":
		return facts.CIFailed
	case "skipped", "":
		return "skipped"
	}
	return facts.CIPending // created, pending, running, manual, scheduled, ...
}

func (g *gitlab) project(repo string) string {
	return g.h.api + "/projects/" + url.PathEscape(repo)
}

func (g *gitlab) defaultBranch(ctx context.Context, repo string) (string, error) {
	g.mu.Lock()
	b, ok := g.defaults[repo]
	g.mu.Unlock()
	if ok {
		return b, nil
	}
	var p struct {
		DefaultBranch string `json:"default_branch"`
	}
	if _, err := g.h.get(ctx, g.project(repo), &p); err != nil {
		return "", err
	}
	g.mu.Lock()
	g.defaults[repo] = p.DefaultBranch
	g.mu.Unlock()
	return p.DefaultBranch, nil
}

func (g *gitlab) Fetch(ctx context.Context, ref Ref, opt Options) (*facts.Change, error) {
	mrURL := fmt.Sprintf("%s/merge_requests/%d", g.project(ref.Repo), ref.Number)
	var mr glMR
	if _, err := g.h.get(ctx, mrURL, &mr); err != nil {
		return nil, err
	}
	def, err := g.defaultBranch(ctx, ref.Repo)
	if err != nil {
		return nil, err
	}
	c := &facts.Change{Forge: GitLab, Repo: ref.Repo, Number: mr.IID, URL: mr.WebURL, Title: mr.Title,
		Description: mr.Description, Author: mr.Author.Username, SourceBranch: mr.SourceBranch,
		TargetBranch: mr.TargetBranch, DefaultBase: mr.TargetBranch == def, HeadSHA: mr.SHA, Draft: mr.Draft,
		Labels: mr.Labels, CreatedAt: mr.CreatedAt}
	if mr.MergedAt != nil {
		c.Merged = &facts.Merged{By: mr.mergedBy(), At: *mr.MergedAt}
	}
	if strings.HasSuffix(mr.ChangesCount, "+") {
		c.Incomplete = "the forge reports " + mr.ChangesCount + " changed files and returns only part of them"
	}

	type glDiff struct {
		OldPath     string `json:"old_path"`
		NewPath     string `json:"new_path"`
		NewFile     bool   `json:"new_file"`
		RenamedFile bool   `json:"renamed_file"`
		DeletedFile bool   `json:"deleted_file"`
		Diff        string `json:"diff"`
		TooLarge    bool   `json:"too_large"`
		Collapsed   bool   `json:"collapsed"`
		AMode       string `json:"a_mode"`
		BMode       string `json:"b_mode"`
	}
	cut := false
	plain := func(mode string) bool { return mode == "" || mode == "0" || strings.HasPrefix(mode, "100") }
	trunc, err := pages(ctx, g.h, mrURL+"/diffs?per_page=100", 30, func(page []glDiff) bool {
		for _, d := range page {
			f := facts.File{Path: d.NewPath, Status: "modified"}
			switch {
			case d.NewFile:
				f.Status = "added"
			case d.DeletedFile:
				f.Status = "deleted"
			case d.RenamedFile:
				f.Status, f.OldPath = "renamed", d.OldPath
			}
			f.Added, f.Removed = patchStats(d.Diff)
			f.Additions, f.Deletions = len(f.Added), len(f.Removed)
			// An empty file, a move and a new mode have an empty diff; a binary
			// file has a sentence instead of one.
			f.NoPatch = d.TooLarge || d.Collapsed || strings.HasPrefix(d.Diff, "Binary files ") ||
				d.Diff == "" && !d.NewFile && !d.DeletedFile && !d.RenamedFile && d.AMode == d.BMode
			cut = cut || d.TooLarge || d.Collapsed
			f.Special = !plain(d.AMode) || !plain(d.BMode)
			c.Files = append(c.Files, f)
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	if trunc && c.Incomplete == "" {
		c.Incomplete = "more than 3000 changed files"
	}
	if cut {
		// The list folds long diffs away; asked for the raw ones, it has them.
		var whole struct {
			Changes []glDiff `json:"changes"`
		}
		if _, err := g.h.get(ctx, mrURL+"/changes?access_raw_diffs=true", &whole); err != nil {
			return nil, err
		}
		long := map[string]glDiff{}
		for _, d := range whole.Changes {
			long[d.NewPath] = d
		}
		for i := range c.Files {
			f := &c.Files[i]
			if d, ok := long[f.Path]; f.NoPatch && ok && d.Diff != "" && !strings.HasPrefix(d.Diff, "Binary files ") && !d.TooLarge && !d.Collapsed {
				f.Added, f.Removed = patchStats(d.Diff)
				f.Additions, f.Deletions, f.NoPatch = len(f.Added), len(f.Removed), false
			}
		}
	}

	// CI: every status on the head commit (pipeline jobs and external
	// statuses), newest per name.
	type glCommitStatus struct {
		ID     int    `json:"id"`
		Name   string `json:"name"`
		Status string `json:"status"`

		FinishedAt *time.Time `json:"finished_at"`
	}
	if mr.SHA != "" {
		latest := map[string]glCommitStatus{}
		_, err = pages(ctx, g.h, fmt.Sprintf("%s/repository/commits/%s/statuses?per_page=100", g.project(ref.Repo), mr.SHA), 10,
			func(page []glCommitStatus) bool {
				for _, s := range page {
					if cur, ok := latest[s.Name]; !ok || s.ID > cur.ID {
						latest[s.Name] = s
					}
				}
				return true
			})
		if err != nil {
			return nil, err
		}
		for _, s := range latest {
			c.CI.Checks = append(c.CI.Checks, facts.Check{Name: s.Name, Status: glStatus(s.Status)})
			if s.FinishedAt != nil && s.FinishedAt.After(c.CI.At) {
				c.CI.At = *s.FinishedAt
			}
		}
		sort.Slice(c.CI.Checks, func(i, j int) bool { return c.CI.Checks[i].Name < c.CI.Checks[j].Name })
	}
	c.CI.SHA = mr.SHA
	c.CI.Status = rollup(c.CI.Checks)
	// Commit statuses are useful signals, but do not attest runner execution.
	if c.CI.Status == facts.CISuccess {
		c.CI.Status = facts.CIPending
	}
	if hp := mr.HeadPipeline; hp != nil && hp.SHA != "" && hp.SHA == mr.SHA {
		switch s := glStatus(hp.Status); s {
		case facts.CISuccess:
			if g.hasRunnerEvidence(ctx, g.project(ref.Repo), *hp, 0) {
				c.CI.Status = s
			}
		case "skipped":
		default:
			c.CI.Status = s
		}
		if hp.FinishedAt != nil {
			c.CI.At = *hp.FinishedAt
		}
	}

	var ap struct {
		ApprovedBy []struct {
			User glUser `json:"user"`
		} `json:"approved_by"`
	}
	if _, err := g.h.get(ctx, mrURL+"/approvals", &ap); err != nil {
		return nil, err
	}
	for _, a := range ap.ApprovedBy {
		// GitLab does not record which commit was approved. Turn on "remove
		// approvals when commits are added" so an approval means this head.
		c.Approvals = append(c.Approvals, facts.Approval{User: a.User.Username})
	}

	if len(opt.PlanAuthors) > 0 && (opt.NeedPlan == nil || opt.NeedPlan(c.Files)) {
		type glNote struct {
			Body   string `json:"body"`
			Author glUser `json:"author"`
			System bool   `json:"system"`
		}
		_, err = pages(ctx, g.h, mrURL+"/notes?per_page=100&sort=asc&order_by=created_at", 20, func(page []glNote) bool {
			for _, n := range page {
				if !n.System && in(opt.PlanAuthors, n.Author.Username) {
					if p := tfplan.ParseText(n.Body); p != nil {
						c.Plan = p // the latest plan comment wins
					}
				}
			}
			return true
		})
		if err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (g *gitlab) ListMerged(ctx context.Context, ref Ref, since time.Time) ([]Summary, error) {
	u := fmt.Sprintf("%s/merge_requests?state=merged&scope=all&order_by=updated_at&sort=desc&per_page=100&updated_after=%s",
		g.project(ref.Repo), url.QueryEscape(since.UTC().Format(time.RFC3339)))
	var out []Summary
	_, err := pages(ctx, g.h, u, 200, func(page []glMR) bool {
		for _, m := range page {
			if m.MergedAt != nil && !m.MergedAt.Before(since) {
				out = append(out, Summary{Number: m.IID, Title: m.Title, Description: m.Description, Author: m.Author.Username,
					MergedBy: m.mergedBy(), MergedAt: *m.MergedAt, URL: m.WebURL})
			}
		}
		return true
	})
	sort.Slice(out, func(i, j int) bool { return out[i].MergedAt.Before(out[j].MergedAt) })
	return out, err
}
