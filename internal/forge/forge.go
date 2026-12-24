// Package forge reads the facts about a change from GitLab or GitHub. It
// only ever sends GET requests: this package cannot merge, comment, approve
// or change anything.
package forge

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jfryman/hinge/internal/facts"
)

// Forge names.
const (
	GitLab = "gitlab"
	GitHub = "github"
)

// Ref points at a repository, and at one change in it when Number > 0.
type Ref struct {
	Forge  string
	API    string // API base URL, no trailing slash
	Repo   string // "group/sub/project" or "owner/repo"
	Number int
}

var (
	reGitLabMR = regexp.MustCompile(`^/(.+?)/-/merge_requests/(\d+)`)
	reGitHubPR = regexp.MustCompile(`^/([^/]+/[^/]+)/pull/(\d+)`)
)

// ParseURL understands the web URL of a GitLab merge request, a GitHub pull
// request, or a repository. forge may be "" (detect), "gitlab" or "github";
// a bare repository URL on a host other than github.com is taken as GitLab.
func ParseURL(raw, forge string) (Ref, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return Ref{}, fmt.Errorf("forge: %q is not an http(s) URL", raw)
	}
	base := u.Scheme + "://" + u.Host
	r := Ref{Forge: forge}
	if m := reGitLabMR.FindStringSubmatch(u.Path); m != nil && forge != GitHub {
		r.Forge, r.Repo = GitLab, m[1]
		r.Number, _ = strconv.Atoi(m[2])
	} else if m := reGitHubPR.FindStringSubmatch(u.Path); m != nil && forge != GitLab {
		r.Forge, r.Repo = GitHub, m[1]
		r.Number, _ = strconv.Atoi(m[2])
	} else {
		r.Repo = strings.TrimSuffix(strings.Trim(u.Path, "/"), ".git")
		if r.Forge == "" {
			r.Forge = GitLab
			if u.Host == "github.com" {
				r.Forge = GitHub
			}
		}
	}
	if r.Repo == "" || !strings.Contains(r.Repo, "/") {
		return Ref{}, fmt.Errorf("forge: no repository in %q", raw)
	}
	switch {
	case r.Forge == GitLab:
		r.API = base + "/api/v4"
	case u.Host == "github.com":
		r.API = "https://api.github.com"
	default:
		r.API = base + "/api/v3"
	}
	return r, nil
}

// Options tune what Fetch reads.
type Options struct {
	// PlanAuthors are accounts whose comments may carry plan output.
	PlanAuthors []string
	// NeedPlan says whether a change with these files wants a plan; comments
	// are only read when it returns true.
	NeedPlan func([]facts.File) bool
}

// Summary is one merged change in a listing.
type Summary struct {
	Number      int       `json:"number"`
	Title       string    `json:"title"`
	Description string    `json:"-"`
	Author      string    `json:"author"`
	MergedBy    string    `json:"merged_by,omitempty"`
	MergedAt    time.Time `json:"merged_at"`
	URL         string    `json:"url"`
}

// Client reads one forge.
type Client interface {
	// Fetch reads everything the evaluator needs about one change.
	Fetch(ctx context.Context, ref Ref, opt Options) (*facts.Change, error)
	// ListMerged lists changes merged since a time, oldest first.
	ListMerged(ctx context.Context, ref Ref, since time.Time) ([]Summary, error)
}

// New returns the client for a ref. The token is only ever sent to ref.API.
func New(ref Ref, token string, hc *http.Client) (Client, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	h := &getter{hc: hc, api: ref.API}
	switch ref.Forge {
	case GitLab:
		if token != "" {
			h.header = [2]string{"PRIVATE-TOKEN", token}
		}
		return &gitlab{h: h, defaults: map[string]string{}}, nil
	case GitHub:
		if token != "" {
			h.header = [2]string{"Authorization", "Bearer " + token}
		}
		return &github{h: h}, nil
	}
	return nil, fmt.Errorf("forge: unknown forge %q", ref.Forge)
}

// getter is a GET-only JSON client with pagination.
type getter struct {
	hc     *http.Client
	api    string
	header [2]string
}

var reNext = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

const maxBody = 64 << 20

// get decodes one JSON response into v and returns the next page URL.
func (g *getter) get(ctx context.Context, u string, v any) (string, error) {
	if !strings.HasPrefix(u, g.api+"/") {
		return "", fmt.Errorf("forge: refusing to call %q outside %s", u, g.api)
	}
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "hinge")
		if g.header[0] != "" {
			req.Header.Set(g.header[0], g.header[1])
		}
		resp, err := g.hc.Do(req)
		if err != nil {
			return "", fmt.Errorf("forge: GET %s: %w", u, err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		resp.Body.Close()
		if err != nil {
			return "", fmt.Errorf("forge: GET %s: %w", u, err)
		}
		if (resp.StatusCode == 429 || resp.StatusCode >= 502) && attempt < 3 {
			wait := time.Duration(attempt+1) * time.Second
			if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 && s <= 60 {
				wait = time.Duration(s) * time.Second
			}
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(wait):
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("forge: GET %s: HTTP %d", u, resp.StatusCode)
		}
		if err := json.Unmarshal(body, v); err != nil {
			return "", fmt.Errorf("forge: GET %s: %w", u, err)
		}
		if m := reNext.FindStringSubmatch(resp.Header.Get("Link")); m != nil {
			return m[1], nil
		}
		return "", nil
	}
}

// pages walks a paginated list, calling each for every page until it
// returns false. maxPages bounds the walk; reaching it reports truncated.
func pages[T any](ctx context.Context, g *getter, u string, maxPages int, each func([]T) bool) (truncated bool, err error) {
	for n := 0; u != ""; n++ {
		if n >= maxPages {
			return true, nil
		}
		var page []T
		next, err := g.get(ctx, u, &page)
		if err != nil {
			return false, err
		}
		if !each(page) {
			return false, nil
		}
		u = next
	}
	return false, nil
}

// patchStats gives the added and the removed lines of a unified diff.
// Lines before the first hunk are headers. After it, "+++ x" is the added line
// "++ x" and counts like any other.
func patchStats(patch string) (added, removed []string) {
	inside := false
	for _, l := range strings.Split(patch, "\n") {
		switch {
		case strings.HasPrefix(l, "@@"):
			inside = true
		case !inside && (strings.HasPrefix(l, "+++") || strings.HasPrefix(l, "---")):
		case strings.HasPrefix(l, "+"):
			added = append(added, l[1:])
		case strings.HasPrefix(l, "-"):
			removed = append(removed, l[1:])
		}
	}
	return added, removed
}

// rollup turns individual check states into one CI status.
func rollup(checks []facts.Check) string {
	status := facts.CIMissing
	for _, c := range checks {
		switch c.Status {
		case facts.CIFailed:
			return facts.CIFailed
		case facts.CIPending:
			status = facts.CIPending
		case facts.CISuccess:
			if status == facts.CIMissing {
				status = facts.CISuccess
			}
		}
	}
	return status
}

func in(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
