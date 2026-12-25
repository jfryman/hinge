package record

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// GitLab reads, and only reads, what the forge itself knows about a switch.
type GitLab struct {
	set   *Settings
	hc    *http.Client
	now   func() time.Time
	token func(context.Context) (string, error)
}

// Switch is the open merge request that takes one host out of the old way's list.
type Switch struct {
	MR      int       `json:"mr"`
	Commit  string    `json:"commit"`
	Main    string    `json:"main"` // the target's head it is based on
	Built   time.Time `json:"built"`
	Author  string    `json:"author"`
	Authors []string  `json:"authors"` // who opened, pushed and wrote
	Models  []string  `json:"models"`
	Plan    int       `json:"plan"` // number of the status that says nothing would change
	Review  *Verdict  `json:"-"`
}

// Digest names this exact plan: the host, the commit, what it is based on and
// the runner's own word for it.
func (s *Switch) Digest(project, host string) string {
	raw, _ := json.Marshal([]any{"swap plan v1", project, host, s.MR, s.Commit, s.Main, s.Plan})
	return sum(raw)
}

type user struct {
	ID       int    `json:"id"`
	Username string `json:"username"`
}

type mergeRequest struct {
	IID          int       `json:"iid"`
	State        string    `json:"state"`
	SHA          string    `json:"sha"`
	CreatedAt    time.Time `json:"created_at"`
	Author       user      `json:"author"`
	SourceBranch string    `json:"source_branch"`
	TargetBranch string    `json:"target_branch"`
	SourceID     int       `json:"source_project_id"`
	TargetID     int       `json:"target_project_id"`
	DiffRefs     struct {
		Base string `json:"base_sha"`
		Head string `json:"head_sha"`
	} `json:"diff_refs"`
}

var (
	commitID  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	agentLine = regexp.MustCompile(`(?m)^Agent:[ \t]*(\S.*?)[ \t]*$`)
)

func (g *GitLab) request(ctx context.Context, path string) (*http.Request, error) {
	tok, err := g.token(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(g.set.Forge.URL, "/")+"/api/v4/projects/"+url.PathEscape(g.set.Forge.Project)+path, nil)
	if err == nil {
		req.Header.Set("PRIVATE-TOKEN", tok)
	}
	return req, err
}

func (g *GitLab) get(ctx context.Context, path string, out any) error {
	req, err := g.request(ctx, path)
	if err != nil {
		return err
	}
	return fetch(g.hc, req, g.now, out)
}

// all reads every page. A list that never ends is an error, not a short list.
func all[T any](ctx context.Context, g *GitLab, path string) ([]T, error) {
	var out []T
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	for page := 1; page <= 50; page++ {
		var some []T
		if err := g.get(ctx, fmt.Sprintf("%s%sper_page=100&page=%d", path, sep, page), &some); err != nil {
			return nil, err
		}
		out = append(out, some...)
		if len(some) < 100 {
			return out, nil
		}
	}
	return nil, errors.New("GitLab: more than 5000 entries in " + path)
}

func (g *GitLab) file(ctx context.Context, commit string) (map[string]any, error) {
	var f struct {
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
		SHA256   string `json:"content_sha256"`
	}
	if err := g.get(ctx, "/repository/files/"+url.PathEscape(g.set.Forge.File)+"?ref="+url.QueryEscape(commit), &f); err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(f.Content)
	if err != nil || f.Encoding != "base64" || sum(raw) != f.SHA256 {
		return nil, errors.New("GitLab: the list came cut")
	}
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	var tree map[string]any
	if err := dec.Decode(&tree); err != nil {
		return nil, fmt.Errorf("the list can't be read: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, errors.New("the list has a second document")
	}
	return tree, nil
}

// listed finds the list of hosts that the old way still has.
func (g *GitLab) listed(tree map[string]any) (map[string]any, error) {
	at := tree
	for _, k := range strings.Split(g.set.Forge.List, ".") {
		next, ok := at[k].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("no list %s in %s", g.set.Forge.List, g.set.Forge.File)
		}
		at = next
	}
	return at, nil
}

func (g *GitLab) main(ctx context.Context) (string, map[string]any, error) {
	var b struct {
		Commit struct {
			ID string `json:"id"`
		} `json:"commit"`
	}
	if err := g.get(ctx, "/repository/branches/"+url.PathEscape(g.set.Forge.Branch), &b); err != nil {
		return "", nil, err
	}
	if !commitID.MatchString(b.Commit.ID) {
		return "", nil, errors.New("GitLab: no head of the target branch")
	}
	tree, err := g.file(ctx, b.Commit.ID)
	return b.Commit.ID, tree, err
}

// open lists the open merge requests that take this host out of the list,
// whatever else they do. A request whose list can't be read counts too.
func (g *GitLab) open(ctx context.Context, host string) (head string, tree map[string]any, found []mergeRequest, err error) {
	head, tree, err = g.main(ctx)
	if err != nil {
		return
	}
	old, err := g.listed(tree)
	if err != nil {
		return
	}
	if _, there := old[host]; !there {
		err = no("%s is not in the old way's list any more: the switch is merged", host)
		return
	}
	mrs, err := all[mergeRequest](ctx, g, "/merge_requests?state=opened&target_branch="+url.QueryEscape(g.set.Forge.Branch))
	if err != nil {
		return
	}
	for _, m := range mrs {
		if !commitID.MatchString(m.SHA) {
			err = fmt.Errorf("!%d has no commit yet", m.IID)
			return
		}
		theirs, e := g.file(ctx, m.SHA)
		if e == nil {
			var l map[string]any
			if l, e = g.listed(theirs); e == nil {
				if _, still := l[host]; still {
					continue
				}
			}
		}
		found = append(found, m)
	}
	return
}

// Find gets the switch of this host: exactly one, on top of the target's head,
// that does nothing but take this name out of the list, and that the runner
// itself has planned without a change.
func (g *GitLab) Find(ctx context.Context, host string) (*Switch, error) {
	head, tree, found, err := g.open(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(found) != 1 {
		return nil, no("%d open merge requests take %s out of the list, exactly one is needed", len(found), host)
	}
	var m mergeRequest
	mr := fmt.Sprintf("/merge_requests/%d", found[0].IID)
	if err := g.get(ctx, mr, &m); err != nil {
		return nil, err
	}
	if m.State != "opened" || m.TargetBranch != g.set.Forge.Branch || !commitID.MatchString(m.SHA) || m.DiffRefs.Head != m.SHA || m.CreatedAt.IsZero() || m.Author.Username == "" {
		return nil, no("!%d is not ready to be read", m.IID)
	}
	if m.SourceID == 0 || m.SourceID != m.TargetID {
		return nil, no("!%d comes from another project: who pushed there can't be read here", m.IID)
	}
	if m.DiffRefs.Base != head {
		return nil, no("!%d is not on top of today's %s: what was planned is not what would be merged", m.IID, m.TargetBranch)
	}
	type diff struct {
		Old     string `json:"old_path"`
		New     string `json:"new_path"`
		AMode   string `json:"a_mode"`
		BMode   string `json:"b_mode"`
		Deleted bool   `json:"deleted_file"`
	}
	diffs, err := all[diff](ctx, g, mr+"/diffs")
	if err != nil {
		return nil, err
	}
	if len(diffs) != 1 || diffs[0].New != g.set.Forge.File || diffs[0].Old != g.set.Forge.File || diffs[0].AMode != diffs[0].BMode || diffs[0].Deleted {
		return nil, no("!%d changes more than %s", m.IID, g.set.Forge.File)
	}
	theirs, err := g.file(ctx, m.SHA)
	if err != nil {
		return nil, err
	}
	old, err := g.listed(tree)
	if err != nil {
		return nil, err
	}
	delete(old, host)
	if !reflect.DeepEqual(tree, theirs) {
		return nil, no("!%d does more than take %s out of the list", m.IID, host)
	}

	out := &Switch{MR: m.IID, Commit: m.SHA, Main: head, Built: m.CreatedAt, Author: m.Author.Username}
	who := map[string]bool{m.Author.Username: true}
	type commit struct {
		ID      string `json:"id"`
		Email   string `json:"author_email"`
		Sender  string `json:"committer_email"`
		Message string `json:"message"`
	}
	commits, err := all[commit](ctx, g, mr+"/commits")
	if err != nil {
		return nil, err
	}
	if len(commits) == 0 || commits[0].ID != m.SHA {
		return nil, no("!%d: its commits don't end at its head", m.IID)
	}
	for _, c := range commits {
		who[c.Email], who[c.Sender] = true, true
		names := agentLine.FindAllStringSubmatch(c.Message, -1)
		for _, n := range names {
			out.Models = append(out.Models, n[1])
		}
		if len(names) == 0 { // a name no list of models has: the gate says no and why
			out.Models = append(out.Models, "not named in commit "+c.ID[:8])
		}
	}
	type event struct {
		User string `json:"author_username"`
		Push struct {
			Ref  string `json:"ref"`
			Type string `json:"ref_type"`
			To   string `json:"commit_to"`
		} `json:"push_data"`
	}
	events, err := all[event](ctx, g, "/events?action=pushed&after="+m.CreatedAt.Add(-72*time.Hour).Format(time.DateOnly))
	if err != nil {
		return nil, err
	}
	pushed := false
	for _, e := range events {
		if e.Push.Ref == m.SourceBranch && e.Push.Type == "branch" {
			who[e.User] = true
			pushed = pushed || e.Push.To == m.SHA
		}
	}
	if !pushed {
		return nil, no("!%d: GitLab doesn't say who pushed its head", m.IID)
	}
	delete(who, "")
	for n := range who {
		out.Authors = append(out.Authors, n)
	}
	sort.Strings(out.Authors)
	slices.Sort(out.Models)
	out.Models = slices.Compact(out.Models)

	if out.Plan, err = g.planned(ctx, m); err != nil {
		return nil, err
	}
	if out.Review, err = g.review(ctx, m); err != nil {
		return nil, err
	}
	return out, nil
}

// planned finds the runner's newest word on exactly this commit. Anybody who
// may push can set a status of the same name, so only its account counts.
func (g *GitLab) planned(ctx context.Context, m mergeRequest) (int, error) {
	type status struct {
		ID       int       `json:"id"`
		SHA      string    `json:"sha"`
		Name     string    `json:"name"`
		Status   string    `json:"status"`
		Text     string    `json:"description"`
		Finished time.Time `json:"finished_at"`
		Author   user      `json:"author"`
	}
	p := g.set.Forge.Plan
	list, err := all[status](ctx, g, "/repository/commits/"+m.SHA+"/statuses?all=true")
	if err != nil {
		return 0, err
	}
	var last *status
	for i, s := range list {
		if s.Name == p.Status && s.SHA == m.SHA && s.Author.ID == p.User && (last == nil || s.ID > last.ID) {
			last = &list[i]
		}
	}
	if last == nil {
		return 0, no("!%d: no plan by the runner itself on commit %s", m.IID, m.SHA[:8])
	}
	if last.Status != "success" || last.Text != p.Text || last.Finished.Before(m.CreatedAt) {
		return 0, no("!%d: the runner's plan is not \"%s\" but %s: %q", m.IID, p.Text, last.Status, cut(last.Text))
	}
	return last.ID, nil
}

// Verdict is the second reader's signed word on one commit.
type Verdict struct {
	Verdict string
	By      string
	Model   string
	At      time.Time
	Record  string
	Fault   string
}

// review looks for a signed verdict in the comments. Who wrote the comment
// doesn't matter: the signature does. A signed stop outweighs a pass.
func (g *GitLab) review(ctx context.Context, m mergeRequest) (*Verdict, error) {
	type note struct {
		Body   string `json:"body"`
		System bool   `json:"system"`
	}
	notes, err := all[note](ctx, g, fmt.Sprintf("/merge_requests/%d/notes", m.IID))
	if err != nil {
		return nil, err
	}
	var pass *Verdict
	for _, n := range notes {
		if n.System {
			continue
		}
		v := g.set.verdict(n.Body, g.set.Forge.Project, m.IID, m.SHA, m.TargetBranch)
		if v == nil {
			continue
		}
		if v.Verdict != "pass" {
			return nil, no("!%d: the second reader says stop: %q", m.IID, cut(v.Fault))
		}
		if pass == nil || v.At.After(pass.At) {
			pass = v
		}
	}
	return pass, nil
}

func (s *Settings) verdict(body, project string, mr int, commit, target string) *Verdict {
	body = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(body), "```json"), "```"), "```"))
	if len(body) > 20000 || !strings.HasPrefix(body, "{") {
		return nil
	}
	var whole struct {
		Verdict   map[string]any `json:"verdict"`
		Signature []byte         `json:"signature"`
	}
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if dec.Decode(&whole) != nil {
		return nil
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil
	}
	plain, err := plainJSON(whole.Verdict)
	if err != nil || !ed25519.Verify(s.reader, plain, whole.Signature) {
		return nil
	}
	var v struct {
		Kind, By, Project, Commit, Target, Verdict, Fault, Model string
		MR                                                       int
		At                                                       int64
		Stopped                                                  int `json:"stopped_before"`
	}
	if json.Unmarshal(plain, &v) != nil || v.Kind != s.Review.Kind || v.By != s.Review.By || v.Project != project || v.MR != mr || v.Commit != commit || v.Target != target {
		return nil
	}
	out := &Verdict{Verdict: v.Verdict, By: v.By, Model: v.Model, At: time.Unix(v.At, 0).UTC(), Record: sum(plain), Fault: v.Fault}
	if v.Verdict == "pass" && v.Stopped >= s.Review.Stops {
		out.Verdict, out.Fault = "stop", fmt.Sprintf("it stopped this %d times before it passed", v.Stopped)
	}
	return out
}

// plainJSON is the form the reader signs: sorted keys, no spaces, ASCII only.
func plainJSON(v any) ([]byte, error) {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	out := []byte{}
	for _, r := range strings.TrimSuffix(b.String(), "\n") {
		switch {
		case r < 0x80:
			out = append(out, byte(r))
		case r < 0x10000:
			out = fmt.Appendf(out, `\u%04x`, r)
		default:
			r -= 0x10000
			out = fmt.Appendf(out, `\u%04x\u%04x`, 0xd800+r>>10, 0xdc00+r&0x3ff)
		}
	}
	return out, nil
}

func cut(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}
