package record

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Ask is what goes to the eye on a host: a fixed program that only reads. The
// lists name things to look up; the answer never has a file's content.
type Ask struct {
	V        int      `json:"v"`
	Nonce    string   `json:"nonce"`
	Files    []string `json:"files"`
	Packages []string `json:"packages"`
	Units    []string `json:"units"`
	Users    []string `json:"users"`
	Groups   []string `json:"groups"`
	Keys     []string `json:"keys"` // user:sha256 of an SSH key
}

// Seen is the eye's whole answer.
type Seen struct {
	V        int                        `json:"v"`
	Nonce    string                     `json:"nonce"`
	Host     string                     `json:"host"`
	Machine  string                     `json:"machine"` // hash of the machine's own id
	Boot     string                     `json:"boot"`
	Born     int64                      `json:"born"` // when its root file system was made
	At       float64                    `json:"at"`
	Agent    *Agent                     `json:"agent"` // the old way on this host; null: never there
	Failed   []string                   `json:"failed"`
	Files    map[string]File            `json:"files"`
	Packages map[string]json.RawMessage `json:"packages"`
	Units    map[string]Unit            `json:"units"`
	Users    map[string]json.RawMessage `json:"users"`
	Groups   map[string]json.RawMessage `json:"groups"`
	Keys     map[string]json.RawMessage `json:"keys"`
	End      string                     `json:"end"`
}

// Agent is the state of the old way.
type Agent struct {
	Lock      bool       `json:"lock"` // its own switch says: refuse every run
	Reason    string     `json:"reason"`
	Service   string     `json:"service"` // active, inactive ...
	Startable bool       `json:"startable"`
	Running   bool       `json:"running"`
	Odd       []string   `json:"odd"` // anything that could start it in spite of the lock
	Run       *Run       `json:"run"`
	Catalog   string     `json:"catalog"` // hash over everything it wants here
	Version   string     `json:"version"`
	Same      bool       `json:"same"` // the catalog on disk is the one that ran
	Wants     []Resource `json:"wants"`
}

// Run is its last run, by its own state files.
type Run struct {
	Time      float64 `json:"time"`
	Version   string  `json:"version"`
	Dry       bool    `json:"dry"`
	Completed bool    `json:"completed"`
	Cached    bool    `json:"cached"`
	OutOfSync *int64  `json:"out_of_sync"`
	Failed    *int64  `json:"failed"`
	Total     *int64  `json:"total"`
}

// Resource is one thing the old way looks after. No values, only names.
type Resource struct {
	Type    string `json:"type"`
	Title   string `json:"title"`
	Name    string `json:"name"`
	Secret  bool   `json:"secret"`
	Running bool   `json:"running"` // a unit that it wants to run
}

func (r Resource) String() string { return r.Type + "[" + r.Title + "]" }

// File is one file, without its content. Hash is null where not everybody on
// that host may read it, or it is too big.
type File struct {
	Kind  string  `json:"kind"`
	Mode  string  `json:"mode"`
	Owner string  `json:"owner"`
	Group string  `json:"group"`
	To    string  `json:"to"`
	Empty bool    `json:"empty"`
	Hash  *string `json:"sha256"`
	Own   *string `json:"but_for_its_name"` // the same with the host's own name and addresses taken out
}

type Unit struct {
	Active  string `json:"active"`
	Enabled string `json:"enabled"`
}

// Eyes look at one host.
type Eyes interface {
	Look(ctx context.Context, at Place, ask Ask) (*Seen, error)
}

const (
	maxAnswer = 32 << 20
	maxSkew   = 30 * time.Second
)

func nonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// parseSeen takes the whole answer or nothing: one JSON object, no field it
// doesn't know, nothing after it, and our number at both ends. A line in a log
// or a name that looks like a result stays a string in a field.
func parseSeen(raw []byte, ask Ask, at Place, now time.Time) (*Seen, error) {
	var s Seen
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("%s: the answer is cut or not an answer", at.Name)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%s: something follows the answer", at.Name)
	}
	if s.V != 1 || s.Nonce != ask.Nonce || s.End != ask.Nonce {
		return nil, fmt.Errorf("%s: not the answer to this question", at.Name)
	}
	if s.Host != at.Name {
		return nil, fmt.Errorf("%s: the machine there calls itself %q", at.Name, s.Host)
	}
	if s.Machine == "" || s.Boot == "" || s.Born <= 0 {
		return nil, fmt.Errorf("%s: it doesn't say which machine it is", at.Name)
	}
	if d := now.Sub(time.UnixMicro(int64(s.At * 1e6))); d > maxSkew || d < -maxSkew {
		return nil, fmt.Errorf("%s: its clock is %s away from mine", at.Name, d.Round(time.Second))
	}
	for name, n := range map[string][2]int{"files": {len(ask.Files), len(s.Files)}, "packages": {len(ask.Packages), len(s.Packages)}, "units": {len(ask.Units), len(s.Units)},
		"users": {len(ask.Users), len(s.Users)}, "groups": {len(ask.Groups), len(s.Groups)}, "keys": {len(ask.Keys), len(s.Keys)}} {
		if n[0] != n[1] {
			return nil, fmt.Errorf("%s: asked for %d %s, got %d", at.Name, n[0], name, n[1])
		}
	}
	return &s, nil
}

// sshEyes run the eye over SSH: a key made for this one look, a certificate
// from OpenBao that lasts minutes, and a login that can start one program.
type sshEyes struct {
	set *Settings
	bao *Bao
	now func() time.Time
}

func (e *sshEyes) Look(ctx context.Context, at Place, ask Ask) (*Seen, error) {
	dir, err := os.MkdirTemp("", "look-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	key := filepath.Join(dir, "key")
	if out, err := exec.CommandContext(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", key).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("ssh-keygen: %s", bytes.TrimSpace(out))
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		return nil, err
	}
	cert, err := e.bao.SignSSH(ctx, string(pub))
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(key+"-cert.pub", []byte(cert), 0o600); err != nil {
		return nil, err
	}
	in, _ := json.Marshal(ask)
	ctx, stop := context.WithTimeout(ctx, 90*time.Second)
	defer stop()
	host, port := at.Address, "22"
	if h, p, ok := strings.Cut(at.Address, ":"); ok {
		host, port = h, p
	}
	cmd := exec.CommandContext(ctx, "ssh", "-F", "none", "-T", "-p", port, "-i", key, "-o", "CertificateFile="+key+"-cert.pub", "-o", "IdentitiesOnly=yes",
		"-o", "IdentityAgent=none", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
		"-o", "GlobalKnownHostsFile=/dev/null", "-o", "UserKnownHostsFile="+e.set.SSH.KnownHosts, "-o", "HostKeyAlias="+at.Alias, "-o", "ClearAllForwardings=yes",
		e.set.SSH.User+"@"+host)
	cmd.Stdin, cmd.WaitDelay = bytes.NewReader(in), 2*time.Second
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir}
	var errs bytes.Buffer
	cmd.Stderr = &limited{w: &errs, left: 4096}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	raw, rerr := io.ReadAll(io.LimitReader(out, maxAnswer+1))
	if len(raw) > maxAnswer {
		_ = cmd.Process.Kill()
	}
	if err := errors.Join(rerr, cmd.Wait()); err != nil {
		return nil, fmt.Errorf("%s: the look failed: %v: %q", at.Name, err, strings.TrimSpace(errs.String()))
	}
	return parseSeen(raw, ask, at, e.now())
}

type limited struct {
	w    io.Writer
	left int
}

func (l *limited) Write(p []byte) (int, error) {
	if n := min(len(p), l.left); n > 0 {
		l.left -= n
		_, _ = l.w.Write(p[:n])
	}
	return len(p), nil
}

// askFor makes the questions about everything the old way looks after.
func askFor(wants []Resource) Ask {
	set := map[string]map[string]bool{}
	for _, r := range wants {
		if set[r.Type] == nil {
			set[r.Type] = map[string]bool{}
		}
		set[r.Type][r.Name] = true
	}
	list := func(t string) []string {
		out := []string{}
		for n := range set[t] {
			out = append(out, n)
		}
		sort.Strings(out)
		return out
	}
	return Ask{V: 1, Nonce: nonce(), Files: list("File"), Packages: list("Package"), Units: list("Service"), Users: list("User"), Groups: list("Group"),
		Keys: list("Ssh_authorized_key")}
}

// state is what a host has of one resource, "" if this kind leaves nothing to
// look at (a command that ran, a key inside a file).
func state(s *Seen, r Resource) string {
	switch r.Type {
	case "File":
		f := s.Files[r.Name]
		if f.Kind == "-" && f.Hash == nil && !r.Secret {
			return "" // there, but nobody can say whether it is the same
		}
		f.Own = nil
		raw, _ := json.Marshal(f)
		return string(raw)
	case "Package":
		return string(s.Packages[r.Name])
	case "User":
		return string(s.Users[r.Name])
	case "Group":
		return string(s.Groups[r.Name])
	case "Ssh_authorized_key":
		return string(s.Keys[r.Name])
	case "Service":
		u := s.Units[r.Name]
		return u.Active + "/" + u.Enabled
	}
	return ""
}

// states is the short form of everything that stays as it is while nobody
// touches the host. Units come and go by themselves; they have a row.
func states(s *Seen) map[string]string {
	out := map[string]string{}
	for _, r := range s.Agent.Wants {
		if v := state(s, r); v != "" && r.Type != "Service" {
			out[r.String()] = sum([]byte(v))[:16]
		}
	}
	return out
}

// butForItsName: two hosts' files that differ only in the host's own name.
func butForItsName(a, b File) bool {
	if a.Own == nil || b.Own == nil || *a.Own != *b.Own {
		return false
	}
	a.Hash, a.Own, b.Hash, b.Own = nil, nil, nil, nil
	return a == b
}

// missing lists what the old way looks after and the rebuilt host doesn't have
// just like it. A kind that can't be compared counts as missing: whoever knows
// better writes the reason into the settings.
func (s *Settings) missing(old, rebuilt *Seen) []string {
	out := []string{}
next:
	for _, r := range old.Agent.Wants {
		a, b := state(old, r), state(rebuilt, r)
		if a != "" && a == b || a != "" && r.Type == "File" && butForItsName(old.Files[r.Name], rebuilt.Files[r.Name]) {
			continue
		}
		for _, e := range s.Except {
			if e.re.MatchString(r.String()) {
				continue next
			}
		}
		why := "differs"
		if a == "" {
			why = "can't be compared"
		}
		out = append(out, r.String()+" "+why)
	}
	sort.Strings(out)
	return out
}
