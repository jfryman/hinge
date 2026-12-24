// Package facts is the data hinge computes about one change (a GitLab merge
// request or a GitHub pull request). Every field is fetched or derived by
// hinge from the forge or from evidence files; nothing here is taken from
// what the author says about the change.
package facts

import "time"

// Change is everything the evaluator knows about one MR/PR.
type Change struct {
	Forge        string    `json:"forge"` // "gitlab" | "github"
	Repo         string    `json:"repo"`  // "group/project" or "owner/repo"
	Number       int       `json:"number"`
	URL          string    `json:"url"`
	Title        string    `json:"title"`
	Description  string    `json:"-"` // read for trailers only; never trusted as proof
	Author       string    `json:"author"`
	SourceBranch string    `json:"source_branch"`
	TargetBranch string    `json:"target_branch"`
	DefaultBase  bool      `json:"default_base"` // target is the repo's default branch
	HeadSHA      string    `json:"head_sha"`
	Draft        bool      `json:"draft"`
	Labels       []string  `json:"labels,omitempty"`
	CreatedAt    time.Time `json:"created_at"`

	Files []File `json:"files"`
	// Incomplete is set when the forge truncated the diff or the file list.
	// Missing facts never lower risk: the evaluator fails closed on it.
	Incomplete string `json:"incomplete,omitempty"`

	CI        CI         `json:"ci"`
	Approvals []Approval `json:"approvals,omitempty"`
	Plan      *Plan      `json:"plan,omitempty"`
	Review    *Review    `json:"review,omitempty"`
	Record    *Record    `json:"record,omitempty"`

	// Merged is set for changes that already merged (back-tests).
	Merged *Merged `json:"merged,omitempty"`
}

// File is one changed path.
type File struct {
	Path      string `json:"path"`
	OldPath   string `json:"old_path,omitempty"` // set on renames
	Status    string `json:"status"`             // added | modified | deleted | renamed
	Additions int    `json:"additions"`
	Deletions int    `json:"deletions"`
	// Added holds the added lines (without the leading "+"), for content
	// rules. Empty when the forge did not return a patch (binary, too large).
	Added   []string `json:"-"`
	Removed []string `json:"-"` // the lines that go, the same way
	NoPatch bool     `json:"no_patch,omitempty"`
	Special bool     `json:"special,omitempty"` // a link or a submodule; GitHub doesn't say, GitLab does
}

// CI status values.
const (
	CISuccess = "success"
	CIFailed  = "failed"
	CIPending = "pending"
	CIMissing = "missing"
)

// CI is the pipeline/check state for the head commit, read from the forge.
type CI struct {
	Status string    `json:"status"`
	SHA    string    `json:"sha,omitempty"` // commit the status belongs to
	Checks []Check   `json:"checks,omitempty"`
	At     time.Time `json:"at,omitzero"` // when the last of them ended; zero if the forge doesn't say
}

// Check is one job or check run.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // success | failed | pending | skipped
}

// Approval is one forge approval.
type Approval struct {
	User string `json:"user"`
	SHA  string `json:"sha,omitempty"` // commit approved, when the forge records it
}

// Plan summarises a Terraform/OpenTofu plan for the change.
type Plan struct {
	Source    string   `json:"source"` // "json" | "comment"
	Add       int      `json:"add"`
	Change    int      `json:"change"`
	Destroy   int      `json:"destroy"`
	Replace   int      `json:"replace"`
	Import    int      `json:"import,omitempty"`
	Forget    int      `json:"forget,omitempty"`
	Failed    bool     `json:"failed,omitempty"`    // the plan itself errored
	Destroyed []string `json:"destroyed,omitempty"` // addresses deleted or replaced
}

// Review is structured review evidence (for example a review-bot's JSON).
type Review struct {
	Author         string `json:"author,omitempty"`
	SHA            string `json:"sha,omitempty"`
	Ready          bool   `json:"ready"`
	Blockers       int    `json:"blockers"`
	Important      int    `json:"important"`
	SilentDropRisk string `json:"silent_drop_risk,omitempty"` // none | present | unknown
	TestsResult    string `json:"tests_result,omitempty"`     // pass | fail | not_run
}

// Record is the author identity's track record, from the gate's own audit
// log or an external ledger.
type Record struct {
	Merged   int `json:"merged"`
	Reverted int `json:"reverted"`
}

// Merged describes what actually happened to an already-merged change.
type Merged struct {
	By string    `json:"by"`
	At time.Time `json:"at"`
}
