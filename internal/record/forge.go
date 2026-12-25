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
	PlanAt  time.Time `json:"plan_at"`
	PlanSum string    `json:"plan_sum"` // hash of that status as the forge gave it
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

func (g *GitLab) file(ctx context.Context, commit string) (string, map[string]any, error) {
	var f struct {
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
		SHA256   string `json:"content_sha256"`
	}
	if err := g.get(ctx, "/repository/files/"+url.PathEscape(g.set.Forge.File)+"?ref="+url.QueryEscape(commit), &f); err != nil {
		return "", nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(f.Content)
	if err != nil || f.Encoding != "base64" || sum(raw) != f.SHA256 {
		return "", nil, errors.New("GitLab: the list came cut")
	}
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	var tree map[string]any
	if err := dec.Decode(&tree); err != nil {
		return "", nil, fmt.Errorf("the list can't be read: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return "", nil, errors.New("the list has a second document")
	}
	return string(raw), tree, nil
}

// oneLess says whether two is one without exactly one line, the bare name of
// this host. Lines that are only a comment don't count. Together with the
// parsed trees being equal this leaves no room for a value that this program
// reads as the same and the runner as another (no or "no", 1:30, a tag).
func oneLess(one, two, host string) bool {
	lines := func(s string) (out []string) {
		for _, l := range strings.Split(s, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(l), "#") {
				out = append(out, l)
			}
		}
		return out
	}
	a, b := lines(one), lines(two)
	if len(a) != len(b)+1 {
		return false
	}
	i := 0
	for i < len(b) && a[i] == b[i] {
		i++
	}
	return strings.TrimSpace(a[i]) == host+":" && slices.Equal(a[i+1:], b[i:])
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

func (g *GitLab) main(ctx context.Context) (string, string, map[string]any, error) {
	var b struct {
		Commit struct {
			ID string `json:"id"`
		} `json:"commit"`
	}
	if err := g.get(ctx, "/repository/branches/"+url.PathEscape(g.set.Forge.Branch), &b); err != nil {
		return "", "", nil, err
	}
	if !commitID.MatchString(b.Commit.ID) {
		return "", "", nil, errors.New("GitLab: no head of the target branch")
	}
	text, tree, err := g.file(ctx, b.Commit.ID)
	return b.Commit.ID, text, tree, err
}

// open lists the open merge requests that take this host out of the list,
// whatever else they do. A request whose list can't be read counts too.
func (g *GitLab) open(ctx context.Context, host string) (head, text string, tree map[string]any, found []mergeRequest, err error) {
	head, text, tree, err = g.main(ctx)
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
		_, theirs, e := g.file(ctx, m.SHA)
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
	head, before, tree, found, err := g.open(ctx, host)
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
	after, theirs, err := g.file(ctx, m.SHA)
	if err != nil {
		return nil, err
	}
	old, err := g.listed(tree)
	if err != nil {
		return nil, err
	}
	delete(old, host)
	if !reflect.DeepEqual(tree, theirs) || !oneLess(before, after, host) {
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
		What string `json:"action_name"`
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
	pushed, born := false, false
	for _, e := range events {
		if e.Push.Ref == m.SourceBranch && e.Push.Type == "branch" {
			who[e.User] = true
			pushed = pushed || e.Push.To == m.SHA
			born = born || e.What == "pushed new"
		}
	}
	if !pushed {
		return nil, no("!%d: GitLab doesn't say who pushed its head", m.IID)
	}
	if !born {
		return nil, no("!%d: its branch is older than the three days of the push log that I read, somebody may be missing: make a new branch", m.IID)
	}
	delete(who, "")
	for n := range who {
		out.Authors = append(out.Authors, n)
	}
	sort.Strings(out.Authors)
	slices.Sort(out.Models)
	out.Models = slices.Compact(out.Models)

	if err = g.planned(ctx, m, out); err != nil {
		return nil, err
	}
	if err = g.stops(ctx, host); err != nil {
		return nil, err
	}
	if out.Review, err = g.review(ctx, m); err != nil {
		return nil, err
	}
	return out, nil
}

// planned finds the runner's newest word on exactly this commit. Anybody who
// may push can set a status of the same name, so only its account counts.
func (g *GitLab) planned(ctx context.Context, m mergeRequest, out *Switch) error {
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
		return err
	}
	var last *status
	for i, s := range list {
		if s.Name == p.Status && s.SHA == m.SHA && s.Author.ID == p.User && (last == nil || s.ID > last.ID) {
			last = &list[i]
		}
	}
	if last == nil {
		return no("!%d: no plan by the runner itself on commit %s", m.IID, m.SHA[:8])
	}
	if last.Status != "success" || last.Text != p.Text || last.Finished.Before(m.CreatedAt) {
		return no("!%d: the runner's plan is not \"%s\" but %s: %q", m.IID, p.Text, last.Status, cut(last.Text))
	}
	raw, _ := json.Marshal(last)
	out.Plan, out.PlanAt, out.PlanSum = last.ID, last.Finished, sum(raw)
	return nil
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

type note struct {
	Body   string `json:"body"`
	System bool   `json:"system"`
}

// review looks for a signed verdict in the comments. Who wrote the comment
// doesn't matter: the signature does. A signed stop outweighs a pass.
func (g *GitLab) review(ctx context.Context, m mergeRequest) (*Verdict, error) {
	notes, err := all[note](ctx, g, fmt.Sprintf("/merge_requests/%d/notes", m.IID))
	if err != nil {
		return nil, err
	}
	var pass *Verdict
	for _, n := range notes {
		if n.System {
			continue
		}
		v := g.set.verdict(n.Body, m.IID, m.SHA, m.TargetBranch)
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

type said struct {
	Kind, By, Project, Commit, Target, Verdict, Fault, Model string
	MR                                                       int
	At                                                       int64
	Stopped                                                  int `json:"stopped_before"`
	sum                                                      string
}

// signed is what the second reader said in this comment, nil if it isn't his.
func (s *Settings) signed(body string) *said {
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
	v := said{sum: sum(plain)}
	if json.Unmarshal(plain, &v) != nil || v.Kind != s.Review.Kind || v.By != s.Review.By || v.Project != s.Forge.Project {
		return nil
	}
	return &v
}

func (s *Settings) verdict(body string, mr int, commit, target string) *Verdict {
	v := s.signed(body)
	if v == nil || v.MR != mr || v.Commit != commit || v.Target != target {
		return nil
	}
	out := &Verdict{Verdict: v.Verdict, By: v.By, Model: v.Model, At: time.Unix(v.At, 0).UTC(), Record: v.sum, Fault: v.Fault}
	if v.Verdict == "pass" && v.Stopped >= s.Review.Stops {
		out.Verdict, out.Fault = "stop", fmt.Sprintf("it stopped this %d times before it passed", v.Stopped)
	}
	return out
}

// stops counts the second reader's signed stops for this host over all
// requests of the last days, also closed ones: a new request doesn't start from
// zero. It sees only stops that somebody has put into a comment.
func (g *GitLab) stops(ctx context.Context, host string) error {
	since := g.now().Add(-time.Duration(g.set.Review.Days) * 24 * time.Hour).UTC().Format(time.RFC3339)
	mrs, err := all[mergeRequest](ctx, g, "/merge_requests?state=all&target_branch="+url.QueryEscape(g.set.Forge.Branch)+"&updated_after="+url.QueryEscape(since))
	if err != nil {
		return err
	}
	seen, where := map[string]bool{}, map[int]bool{}
	for _, m := range mrs {
		notes, err := all[note](ctx, g, fmt.Sprintf("/merge_requests/%d/notes", m.IID))
		if err != nil {
			return err
		}
		for _, n := range notes {
			v := g.set.signed(n.Body)
			if n.System || v == nil || v.Verdict == "pass" || v.MR != m.IID || seen[v.sum] {
				continue
			}
			if _, theirs, e := g.file(ctx, v.Commit); e == nil {
				if l, e := g.listed(theirs); e == nil {
					if _, still := l[host]; still {
						continue // about another host
					}
				}
			}
			seen[v.sum], where[m.IID] = true, true
		}
	}
	if len(seen) >= g.set.Review.Stops {
		return no("the second reader stopped %s %d times in %d days, on %d requests: a person should look", host, len(seen), g.set.Review.Days, len(where))
	}
	return nil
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
