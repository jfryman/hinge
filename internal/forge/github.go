package forge

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/jfryman/hinge/internal/facts"
	"github.com/jfryman/hinge/internal/tfplan"
)

type github struct{ h *getter }

type ghUser struct {
	Login string `json:"login"`
}

type ghPR struct {
	Number    int        `json:"number"`
	Title     string     `json:"title"`
	Body      string     `json:"body"`
	User      ghUser     `json:"user"`
	Draft     bool       `json:"draft"`
	HTMLURL   string     `json:"html_url"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	MergedAt  *time.Time `json:"merged_at"`
	MergedBy  *ghUser    `json:"merged_by"`
	Changed   int        `json:"changed_files"`
	Labels    []struct {
		Name string `json:"name"`
	} `json:"labels"`
	Head struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"head"`
	Base struct {
		Ref  string `json:"ref"`
		Repo struct {
			DefaultBranch string `json:"default_branch"`
		} `json:"repo"`
	} `json:"base"`
}

func (g *github) repo(r string) string { return g.h.api + "/repos/" + r }

func (g *github) Fetch(ctx context.Context, ref Ref, opt Options) (*facts.Change, error) {
	prURL := fmt.Sprintf("%s/pulls/%d", g.repo(ref.Repo), ref.Number)
	var pr ghPR
	if _, err := g.h.get(ctx, prURL, &pr); err != nil {
		return nil, err
	}
	c := &facts.Change{Forge: GitHub, Repo: ref.Repo, Number: pr.Number, URL: pr.HTMLURL, Title: pr.Title,
		Description: pr.Body, Author: pr.User.Login, SourceBranch: pr.Head.Ref, TargetBranch: pr.Base.Ref,
		DefaultBase: pr.Base.Ref == pr.Base.Repo.DefaultBranch, HeadSHA: pr.Head.SHA, Draft: pr.Draft, CreatedAt: pr.CreatedAt}
	for _, l := range pr.Labels {
		c.Labels = append(c.Labels, l.Name)
	}
	if pr.MergedAt != nil {
		c.Merged = &facts.Merged{At: *pr.MergedAt}
		if pr.MergedBy != nil {
			c.Merged.By = pr.MergedBy.Login
		}
	}

	type ghFile struct {
		Filename  string `json:"filename"`
		Previous  string `json:"previous_filename"`
		Status    string `json:"status"`
		Additions int    `json:"additions"`
		Deletions int    `json:"deletions"`
		Patch     string `json:"patch"`
	}
	_, err := pages(ctx, g.h, prURL+"/files?per_page=100", 31, func(page []ghFile) bool {
		for _, d := range page {
			f := facts.File{Path: d.Filename, Status: "modified", Additions: d.Additions, Deletions: d.Deletions, NoPatch: d.Patch == ""}
			switch d.Status {
			case "added", "copied":
				f.Status = "added"
			case "removed":
				f.Status = "deleted"
			case "renamed":
				f.Status, f.OldPath = "renamed", d.Previous
			}
			f.Added, f.Removed = patchStats(d.Patch)
			c.Files = append(c.Files, f)
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	if pr.Changed > len(c.Files) {
		c.Incomplete = fmt.Sprintf("the forge reports %d changed files and returned %d", pr.Changed, len(c.Files))
	}

	// CI: check runs plus commit statuses on the head commit.
	latest := map[string]string{}
	type ghRuns struct {
		CheckRuns []struct {
			Name        string     `json:"name"`
			Status      string     `json:"status"`
			Conclusion  string     `json:"conclusion"`
			CompletedAt *time.Time `json:"completed_at"`
		} `json:"check_runs"`
	}
	u := fmt.Sprintf("%s/commits/%s/check-runs?per_page=100", g.repo(ref.Repo), pr.Head.SHA)
	for n := 0; u != "" && n < 10; n++ {
		var runs ghRuns
		next, err := g.h.get(ctx, u, &runs)
		if err != nil {
			return nil, err
		}
		for _, r := range runs.CheckRuns {
			if _, seen := latest[r.Name]; seen {
				continue // newest first
			}
			if r.CompletedAt != nil && r.CompletedAt.After(c.CI.At) {
				c.CI.At = *r.CompletedAt
			}
			switch {
			case r.Status != "completed":
				latest[r.Name] = facts.CIPending
			case r.Conclusion == "success":
				latest[r.Name] = facts.CISuccess
			case r.Conclusion == "neutral" || r.Conclusion == "skipped":
				latest[r.Name] = "skipped"
			default:
				latest[r.Name] = facts.CIFailed
			}
		}
		u = next
	}
	var st struct {
		Statuses []struct {
			Context string `json:"context"`
			State   string `json:"state"`
		} `json:"statuses"`
	}
	if _, err := g.h.get(ctx, fmt.Sprintf("%s/commits/%s/status?per_page=100", g.repo(ref.Repo), pr.Head.SHA), &st); err != nil {
		return nil, err
	}
	for _, s := range st.Statuses {
		switch s.State {
		case "success":
			latest[s.Context] = facts.CISuccess
		case "pending":
			latest[s.Context] = facts.CIPending
		default:
			latest[s.Context] = facts.CIFailed
		}
	}
	for name, s := range latest {
		c.CI.Checks = append(c.CI.Checks, facts.Check{Name: name, Status: s})
	}
	sort.Slice(c.CI.Checks, func(i, j int) bool { return c.CI.Checks[i].Name < c.CI.Checks[j].Name })
	c.CI.SHA, c.CI.Status = pr.Head.SHA, rollup(c.CI.Checks)

	// Approvals: each reviewer's latest review counts, on the commit it saw.
	type ghReview struct {
		User     ghUser `json:"user"`
		State    string `json:"state"`
		CommitID string `json:"commit_id"`
	}
	last := map[string]ghReview{}
	var order []string
	_, err = pages(ctx, g.h, prURL+"/reviews?per_page=100", 10, func(page []ghReview) bool {
		for _, r := range page {
			if r.State == "COMMENTED" {
				continue
			}
			if _, ok := last[r.User.Login]; !ok {
				order = append(order, r.User.Login)
			}
			last[r.User.Login] = r
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	for _, u := range order {
		if r := last[u]; r.State == "APPROVED" {
			c.Approvals = append(c.Approvals, facts.Approval{User: u, SHA: r.CommitID})
		}
	}

	if len(opt.PlanAuthors) > 0 && (opt.NeedPlan == nil || opt.NeedPlan(c.Files)) {
		type ghComment struct {
			Body string `json:"body"`
			User ghUser `json:"user"`
		}
		_, err = pages(ctx, g.h, fmt.Sprintf("%s/issues/%d/comments?per_page=100", g.repo(ref.Repo), ref.Number), 20, func(page []ghComment) bool {
			for _, n := range page {
				if in(opt.PlanAuthors, n.User.Login) {
					if p := tfplan.ParseText(n.Body); p != nil {
						c.Plan = p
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

func (g *github) ListMerged(ctx context.Context, ref Ref, since time.Time) ([]Summary, error) {
	var out []Summary
	u := g.repo(ref.Repo) + "/pulls?state=closed&sort=updated&direction=desc&per_page=100"
	_, err := pages(ctx, g.h, u, 200, func(page []ghPR) bool {
		for _, p := range page {
			if p.UpdatedAt.Before(since) {
				return false
			}
			if p.MergedAt != nil && !p.MergedAt.Before(since) {
				out = append(out, Summary{Number: p.Number, Title: p.Title, Description: p.Body, Author: p.User.Login,
					MergedAt: *p.MergedAt, URL: p.HTMLURL})
			}
		}
		return true
	})
	sort.Slice(out, func(i, j int) bool { return out[i].MergedAt.Before(out[j].MergedAt) })
	return out, err
}
