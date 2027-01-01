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
	"slices"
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
	Trees    []string `json:"trees"` // folders with everything in them
	Lines    []string `json:"lines"` // "/path ^start": the lines that begin so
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
	Trees    map[string]Tree            `json:"trees"`
	Lines    map[string]*string         `json:"lines"` // hash over them, null: the file can't be read
	Packages map[string]Package         `json:"packages"`
	Units    map[string]Unit            `json:"units"`
	Users    map[string]User            `json:"users"`
	Groups   map[string]json.RawMessage `json:"groups"`
	Keys     map[string]Key             `json:"keys"`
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
	Deep    bool   `json:"deep"`    // a folder with everything in it
	Running bool   `json:"running"` // a unit that it wants to run
	Pinned  bool   `json:"pinned"`  // a package that has to be one version, not only there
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
	// Touched is when somebody last wrote to it or changed its rights, only
	// where Hash is null: then nothing else shows a new content.
	Touched int64 `json:"touched,omitempty"`
}

// Tree is what is inside a folder, by path from there.
type Tree struct {
	Unread bool            `json:"unread"` // too many things
	Inside map[string]File `json:"inside"`
}

type Package struct {
	Version *string  `json:"version"` // null: not there
	Arch    []string `json:"arch"`
}

type User struct {
	Shell  *string  `json:"shell"` // null: no such account
	Home   string   `json:"home"`
	Group  string   `json:"group"`
	Groups []string `json:"groups"`
	UID    int      `json:"uid"`
	Root   bool     `json:"root"`                // its number is 0
	Shares []string `json:"shares_its_uid_with"` // other names for the same number
	Keys   *string  `json:"all_keys"`            // hash over all SSH keys that let him in, with their options
}

// Key is one SSH key of one user. With is a hash over the options before it:
// a key that lost its from= or command= is another key.
type Key struct {
	Unread bool   `json:"unread"`
	There  bool   `json:"there"`
	With   string `json:"with"`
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
	for name, n := range map[string][2]int{"files": {len(ask.Files), len(s.Files)}, "trees": {len(ask.Trees), len(s.Trees)}, "lines": {len(ask.Lines), len(s.Lines)}, "packages": {len(ask.Packages), len(s.Packages)}, "units": {len(ask.Units), len(s.Units)},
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

// askFor makes the questions about everything the old way looks after, and
// about what the settings want compared in the place of something else.
func (s *Settings) askFor(wants []Resource) Ask {
	set := map[string]map[string]bool{}
	add := func(kind, name string) {
		if set[kind] == nil {
			set[kind] = map[string]bool{}
		}
		set[kind][name] = true
	}
	for _, r := range wants {
		add(r.Type, r.Name)
		if r.Deep {
			add("tree", r.Name)
		}
		for _, e := range s.Except {
			if e.re.MatchString(r.String()) {
				for _, path := range e.Compare {
					if strings.Contains(path, " ^") {
						add("lines", path)
					} else {
						add("File", path)
					}
				}
			}
		}
	}
	list := func(t string) []string {
		out := []string{}
		for n := range set[t] {
			out = append(out, n)
		}
		sort.Strings(out)
		return out
	}
	return Ask{V: 1, Nonce: nonce(), Files: list("File"), Trees: list("tree"), Lines: list("lines"), Packages: list("Package"), Units: list("Service"), Users: list("User"), Groups: list("Group"),
		Keys: list("Ssh_authorized_key")}
}

// thing is one line of a comparison: what it is called and what a host has of
// it. alike is "" where nothing can be compared with another host, now is
// everything known of it, to see on the same host whether it was touched.
type thing struct{ name, alike, now string }

func text(v any) string { raw, _ := json.Marshal(v); return string(raw) }

func fileThing(name string, f File, secret bool) thing {
	t := thing{name: name}
	plain := f
	plain.Own = nil
	t.now = text(plain)
	plain.Touched = 0
	if f.Kind != "-" || f.Hash != nil || secret {
		t.alike = text(plain)
	}
	return t
}

// things takes one resource apart: a folder with everything in it is many.
// A kind that leaves nothing to look at (a command that ran) can't be compared.
func things(s *Seen, r Resource) []thing {
	one := thing{name: r.String()}
	switch r.Type {
	case "File":
		out := []thing{fileThing(one.name, s.Files[r.Name], r.Secret)}
		if tree := s.Trees[r.Name]; r.Deep && tree.Unread {
			out = append(out, thing{name: one.name + "/**", now: "unread"})
		} else if r.Deep {
			for path, f := range tree.Inside {
				out = append(out, fileThing(one.name+"/"+path, f, false))
			}
		}
		return out
	case "Package":
		p := s.Packages[r.Name]
		one.now = text(p)
		if p.Version != nil && !r.Pinned { // a host built today has today's version
			some := "some"
			p.Version = &some
		}
		one.alike = text(p)
	case "User":
		u := s.Users[r.Name]
		one.now = text(u)
		if u.UID = 0; u.Shell == nil || u.Keys != nil { // the number may differ between hosts; root's may not
			one.alike = text(u)
		}
	case "Group":
		one.now = string(s.Groups[r.Name])
		one.alike = one.now
	case "Ssh_authorized_key":
		k := s.Keys[r.Name]
		one.now = text(k)
		if !k.Unread {
			one.alike = one.now
		}
	case "Service":
		u := s.Units[r.Name]
		one.alike = u.Active + "/" + u.Enabled // no now: units come and go by themselves, they have a row
	}
	return []thing{one}
}

// states is the short form of everything that stays as it is while nobody
// touches the host.
func (s *Settings) states(seen *Seen) map[string]string {
	out := map[string]string{}
	for _, r := range seen.Agent.Wants {
		for _, t := range things(seen, r) {
			if e := s.exception(t.name); t.now != "" && (e == nil || !e.Moves) {
				out[t.name] = sum([]byte(t.now))[:16]
			}
		}
	}
	for path, f := range seen.Files { // what is compared in the place of a command
		name := "File[" + path + "]"
		if e := s.exception(name); out[name] == "" && (e == nil || !e.Moves) {
			out[name] = sum([]byte(fileThing(name, f, false).now))[:16]
		}
	}
	for q, h := range seen.Lines {
		out["lines of "+q] = sum([]byte(text(h)))[:16]
	}
	return out
}

func (s *Settings) exception(name string) *Exception {
	for i := range s.Except {
		if s.Except[i].re.MatchString(name) {
			return &s.Except[i]
		}
	}
	return nil
}

// butForItsName: two hosts' files that differ only in the host's own name.
func butForItsName(a, b File) bool {
	if a.Own == nil || b.Own == nil || *a.Own != *b.Own {
		return false
	}
	a.Hash, a.Own, b.Hash, b.Own = nil, nil, nil, nil
	a.Touched, b.Touched = 0, 0
	return a == b
}

// alikeBut says whether two files are the same but for what may differ. Two
// files whose content nobody can read are not the same.
func alikeBut(a, b File, may []string) bool {
	if !slices.Contains(may, "content") {
		if a.Kind == "-" && (a.Hash == nil || b.Hash == nil) {
			return false
		}
		if a.Hash != nil && b.Hash != nil && *a.Hash != *b.Hash && !(a.Own != nil && b.Own != nil && *a.Own == *b.Own) {
			return false
		}
	}
	a.Hash, a.Own, a.Touched, b.Hash, b.Own, b.Touched = nil, nil, 0, nil, nil, 0
	if slices.Contains(may, "mode") {
		a.Mode, b.Mode = "", ""
	}
	return a == b
}

// missing lists what the old way looks after and the rebuilt host doesn't have
// just like it, or has beyond it inside a folder that is looked after as a
// whole. A thing that can't be compared counts as missing: whoever knows better
// writes the reason into the settings, and there what to compare in its place.
func (s *Settings) missing(old, rebuilt *Seen) []string {
	out := []string{}
	say := func(name, why string) {
		if line := name + " " + why; !slices.Contains(out, line) {
			out = append(out, line)
		}
	}
	same := func(name string, a, b File, x, y string) {
		e := s.exception(name)
		switch {
		case x != "" && x == y || butForItsName(a, b):
		case e != nil && len(e.MayDiffer) == 0:
		case e != nil && a.Kind != "" && alikeBut(a, b, e.MayDiffer):
		case x == "" && alikeBut(a, b, []string{"content"}):
			say(name, "can't be compared")
		default:
			say(name, "differs")
		}
	}
	for _, r := range old.Agent.Wants {
		mine, theirs := things(old, r), map[string]thing{}
		for _, t := range things(rebuilt, r) {
			theirs[t.name] = t
		}
		files := func(seen *Seen, name string) File {
			if r.Type != "File" {
				return File{}
			}
			if path, inside := strings.CutPrefix(name, r.String()+"/"); inside {
				if f, ok := seen.Trees[r.Name].Inside[path]; ok {
					return f
				}
				return File{Kind: "absent"}
			}
			return seen.Files[r.Name]
		}
		for _, t := range mine {
			same(t.name, files(old, t.name), files(rebuilt, t.name), t.alike, theirs[t.name].alike)
			delete(theirs, t.name)
		}
		for name := range theirs {
			if e := s.exception(name); e == nil || len(e.MayDiffer) > 0 {
				say(name, "is only on the rebuilt one")
			}
		}
		if e := s.exception(r.String()); e != nil {
			for _, path := range e.Compare {
				if strings.Contains(path, " ^") {
					if x, y := old.Lines[path], rebuilt.Lines[path]; x == nil || y == nil || *x != *y {
						say(r.String(), "differs in "+path)
					}
					continue
				}
				a, b := old.Files[path], rebuilt.Files[path]
				x := fileThing(path, a, false)
				if x.alike == "" || a.Kind == "absent" || x.alike != fileThing(path, b, false).alike && !butForItsName(a, b) {
					say(r.String(), "differs in "+path)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}
