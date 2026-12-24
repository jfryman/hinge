package forge

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jfryman/hinge/internal/facts"
)

func TestParseURL(t *testing.T) {
	cases := []struct {
		raw, forge string
		want       Ref
	}{
		{"https://gitlab.example/group/sub/app/-/merge_requests/42", "", Ref{GitLab, "https://gitlab.example/api/v4", "group/sub/app", 42}},
		{"https://gitlab.example/group/app/-/merge_requests/7/diffs", "", Ref{GitLab, "https://gitlab.example/api/v4", "group/app", 7}},
		{"https://github.com/owner/repo/pull/9", "", Ref{GitHub, "https://api.github.com", "owner/repo", 9}},
		{"https://ghe.example/owner/repo/pull/9/files", "", Ref{GitHub, "https://ghe.example/api/v3", "owner/repo", 9}},
		{"https://github.com/owner/repo", "", Ref{GitHub, "https://api.github.com", "owner/repo", 0}},
		{"https://gitlab.example/group/app.git", "", Ref{GitLab, "https://gitlab.example/api/v4", "group/app", 0}},
		{"https://ghe.example/owner/repo", "github", Ref{GitHub, "https://ghe.example/api/v3", "owner/repo", 0}},
	}
	for _, c := range cases {
		got, err := ParseURL(c.raw, c.forge)
		if err != nil || got != c.want {
			t.Errorf("ParseURL(%q) = %+v, %v", c.raw, got, err)
		}
	}
	for _, bad := range []string{"", "not a url", "ssh://git@host/a/b", "https://host/onlyone"} {
		if _, err := ParseURL(bad, ""); err == nil {
			t.Errorf("ParseURL(%q): want an error", bad)
		}
	}
}

// serve answers GETs from a path->JSON table and fails the test on anything else.
func serve(t *testing.T, token [2]string, routes map[string]string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("%s %s: the forge package must only GET", r.Method, r.URL.Path)
		}
		if r.Header.Get(token[0]) != token[1] {
			t.Errorf("missing auth header on %s", r.URL.Path)
		}
		key := r.URL.EscapedPath()
		if r.URL.Query().Get("page") == "2" {
			key += "?page=2"
		}
		body, ok := routes[key]
		if !ok {
			t.Errorf("unexpected request %s", key)
			http.NotFound(w, r)
			return
		}
		if strings.HasSuffix(key, "/files") || strings.HasSuffix(key, "/diffs") {
			w.Header().Set("Link", fmt.Sprintf(`<http://%s%s?page=2>; rel="next"`, r.Host, key))
		}
		fmt.Fprint(w, body)
	}))
}

func TestGitLabFetch(t *testing.T) {
	const mr = "/api/v4/projects/group%2Fapp/merge_requests/7"
	srv := serve(t, [2]string{"PRIVATE-TOKEN", "t0k"}, map[string]string{
		"/api/v4/projects/group%2Fapp": `{"default_branch":"main"}`,
		mr: `{"iid":7,"title":"Add index","description":"d","author":{"username":"agent-mid"},"source_branch":"f","target_branch":"main",
		     "sha":"abc","draft":false,"labels":["x"],"created_at":"2026-01-02T03:04:05Z","merged_at":"2026-01-03T03:04:05Z",
		     "merge_user":{"username":"alice"},"web_url":"https://gitlab.example/group/app/-/merge_requests/7","changes_count":"3",
		     "head_pipeline":{"id":1,"sha":"abc","status":"success","finished_at":"2026-01-03T03:00:00Z"}}`,
		mr + "/diffs": `[{"old_path":"a.go","new_path":"a.go","diff":"@@ -1 +1,2 @@\n-old\n+new\n+DROP TABLE x\n"},
		                {"old_path":"old.md","new_path":"new.md","renamed_file":true,"diff":""}]`,
		mr + "/diffs?page=2": `[{"old_path":"gone.txt","new_path":"gone.txt","deleted_file":true,"diff":"@@ -1 +0,0 @@\n-x\n"},{"old_path":"a.zip","new_path":"a.zip","new_file":true,"diff":"Binary files /dev/null and b/a.zip differ\n"},{"old_path":".keep","new_path":".keep","new_file":true,"diff":""},{"old_path":"long.json","new_path":"long.json","collapsed":true,"diff":""}]`,
		mr + "/changes":      `{"changes":[{"old_path":"long.json","new_path":"long.json","diff":"@@ -1 +1 @@\n-1\n+2\n"}]}`,
		"/api/v4/projects/group%2Fapp/repository/commits/abc/statuses": `[{"id":1,"name":"test","status":"failed"},{"id":2,"name":"test","status":"success"},
		     {"id":3,"name":"lint","status":"failed"},{"id":4,"name":"plan-bot/plan","status":"success"}]`,
		"/api/v4/projects/group%2Fapp/pipelines/1/jobs":    `[{"status":"success","started_at":"2026-01-01","runner":{"id":7}}]`,
		"/api/v4/projects/group%2Fapp/pipelines/1/bridges": `[]`,
		mr + "/approvals": `{"approved_by":[{"user":{"username":"alice"}}]}`,
		mr + "/notes":     `[{"body":"Plan: 1 to add, 0 to change, 2 to destroy.","author":{"username":"mallory"}},{"body":"Plan: 1 to add, 0 to change, 0 to destroy.","author":{"username":"plan-bot"}}]`,
	})
	defer srv.Close()
	ref := Ref{GitLab, srv.URL + "/api/v4", "group/app", 7}
	cl, _ := New(ref, "t0k", nil)
	c, err := cl.Fetch(context.Background(), ref, Options{PlanAuthors: []string{"plan-bot"}})
	if err != nil {
		t.Fatal(err)
	}
	if c.Author != "agent-mid" || c.HeadSHA != "abc" || !c.DefaultBase || c.Merged == nil || c.Merged.By != "alice" || c.Incomplete != "" {
		t.Errorf("change: %+v", c)
	}
	if len(c.Files) != 6 || !c.Files[3].NoPatch || c.Files[4].NoPatch || c.Files[5].NoPatch || c.Files[5].Added[0] != "2" || c.Files[0].Additions != 2 || c.Files[0].Deletions != 1 || c.Files[0].Added[1] != "DROP TABLE x" ||
		c.Files[1].Status != "renamed" || c.Files[1].OldPath != "old.md" || c.Files[1].NoPatch || c.Files[2].Status != "deleted" {
		t.Errorf("files: %+v", c.Files)
	}
	// lint failed, but the pipeline's own verdict (allowed-to-fail) wins; the newest "test" status counts.
	if c.CI.Status != facts.CISuccess || c.CI.At.Hour() != 3 || len(c.CI.Checks) != 3 || c.CI.Checks[2] != (facts.Check{Name: "test", Status: "success"}) {
		t.Errorf("ci: %+v", c.CI)
	}
	if len(c.Approvals) != 1 || c.Approvals[0].User != "alice" {
		t.Errorf("approvals: %+v", c.Approvals)
	}
	if c.Plan == nil || c.Plan.Destroy != 0 || c.Plan.Add != 1 {
		t.Errorf("plan must come from the trusted author only: %+v", c.Plan)
	}
}

func TestGitHubFetch(t *testing.T) {
	const pr = "/api/v3/repos/owner/repo/pulls/9"
	srv := serve(t, [2]string{"Authorization", "Bearer t0k"}, map[string]string{
		pr: `{"number":9,"title":"Fix","body":"b","user":{"login":"agent-frontier"},"draft":true,"html_url":"https://ghe.example/owner/repo/pull/9",
		     "created_at":"2026-01-02T03:04:05Z","changed_files":4,"labels":[{"name":"bug"}],
		     "head":{"ref":"fix","sha":"def"},"base":{"ref":"release","repo":{"default_branch":"main"}}}`,
		pr + "/files":        `[{"filename":"a.go","status":"modified","additions":3,"deletions":1,"patch":"@@ -1 +1 @@\n+x := 1"},{"filename":"b.go","previous_filename":"c.go","status":"renamed"}]`,
		pr + "/files?page=2": `[{"filename":"d.bin","status":"removed"}]`,
		"/api/v3/repos/owner/repo/commits/def/check-runs": `{"check_runs":[{"name":"test","status":"completed","conclusion":"success"},
		     {"name":"test","status":"completed","conclusion":"failure"},{"name":"lint","status":"in_progress"},{"name":"docs","status":"completed","conclusion":"skipped"}]}`,
		"/api/v3/repos/owner/repo/commits/def/status": `{"statuses":[{"context":"plan-bot/plan","state":"success"}]}`,
		pr + "/reviews": `[{"user":{"login":"alice"},"state":"APPROVED","commit_id":"old"},{"user":{"login":"bob"},"state":"APPROVED","commit_id":"def"},
		     {"user":{"login":"alice"},"state":"CHANGES_REQUESTED","commit_id":"def"},{"user":{"login":"bob"},"state":"COMMENTED","commit_id":"def"}]`,
	})
	defer srv.Close()
	ref := Ref{GitHub, srv.URL + "/api/v3", "owner/repo", 9}
	cl, _ := New(ref, "t0k", nil)
	c, err := cl.Fetch(context.Background(), ref, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if c.Author != "agent-frontier" || c.HeadSHA != "def" || c.DefaultBase || !c.Draft || c.Merged != nil {
		t.Errorf("change: %+v", c)
	}
	if len(c.Files) != 3 || c.Files[0].Added[0] != "x := 1" || c.Files[1].OldPath != "c.go" || c.Files[2].Status != "deleted" {
		t.Errorf("files: %+v", c.Files)
	}
	if !strings.Contains(c.Incomplete, "reports 4 changed files and returned 3") {
		t.Errorf("incomplete = %q", c.Incomplete)
	}
	if c.CI.Status != facts.CIPending || len(c.CI.Checks) != 4 {
		t.Errorf("ci: %+v", c.CI)
	}
	if len(c.Approvals) != 1 || c.Approvals[0] != (facts.Approval{User: "bob", SHA: "def"}) {
		t.Errorf("approvals: %+v", c.Approvals)
	}
}

func TestListMergedAndErrors(t *testing.T) {
	srv := serve(t, [2]string{"PRIVATE-TOKEN", "t0k"}, map[string]string{
		"/api/v4/projects/group%2Fapp/merge_requests": `[{"iid":2,"title":"b","author":{"username":"u"},"merged_at":"2026-01-05T00:00:00Z","merged_by":{"username":"alice"}},
		     {"iid":1,"title":"a","author":{"username":"u"},"merged_at":"2025-12-01T00:00:00Z"},{"iid":3,"title":"c","author":{"username":"u"},"merged_at":"2026-01-04T00:00:00Z"}]`,
	})
	defer srv.Close()
	ref := Ref{GitLab, srv.URL + "/api/v4", "group/app", 0}
	cl, _ := New(ref, "t0k", nil)
	got, err := cl.ListMerged(context.Background(), ref, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil || len(got) != 2 || got[0].Number != 3 || got[1].MergedBy != "alice" {
		t.Fatalf("%+v %v", got, err)
	}
	g := &getter{hc: http.DefaultClient, api: srv.URL + "/api/v4", header: [2]string{"PRIVATE-TOKEN", "t0k"}}
	var v any
	if _, err := g.get(context.Background(), "https://elsewhere.example/api/v4/x", &v); err == nil {
		t.Error("a URL outside the API base must be refused, so the token cannot leak to another host")
	}
}

func TestGitLabRunnerEvidence(t *testing.T) {
	const base = "/api/v4/projects/group%2Fapp/pipelines/"
	const job = `{"status":"success","started_at":"2026-01-01","runner":{"id":7}}`
	for _, tc := range []struct {
		name, jobs, bridges string
		want                bool
	}{
		{"empty", "[]", "[]", false},
		{"external", `[{"stage":"external","status":"success"}]`, "[]", false},
		{"manual", "[" + job + `,{"status":"manual"}]`, "[]", false},
		{"optional", "[" + job + `,{"status":"manual","allow_failure":true}]`, "[]", true},
		{"missing-child", "[" + job + "]", `[{"status":"success"}]`, false},
		{"unreadable-jobs", "not JSON", "[]", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixtures := map[string]string{base + "1/bridges": tc.bridges}
			if tc.jobs != "" {
				fixtures[base+"1/jobs"] = tc.jobs
			}
			srv := serve(t, [2]string{"PRIVATE-TOKEN", "test"}, fixtures)
			defer srv.Close()
			ref := Ref{GitLab, srv.URL + "/api/v4", "group/app", 7}
			client, err := New(ref, "test", nil)
			if err != nil {
				t.Fatal(err)
			}
			g := client.(*gitlab)
			if got := g.hasRunnerEvidence(context.Background(), g.project(ref.Repo), glPipeline{ID: 1, Status: "success"}, 0); got != tc.want {
				t.Fatalf("runner evidence = %v; want %v", got, tc.want)
			}
		})
	}
}

func TestPatchLines(t *testing.T) {
	added, removed := patchStats("--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n-old\n+++ hidden: ClusterRole\n--- gone\n same")
	if len(added) != 1 || added[0] != "++ hidden: ClusterRole" || len(removed) != 2 {
		t.Errorf("%q %q", added, removed)
	}
}
