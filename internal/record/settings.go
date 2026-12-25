// Package record is the independent witness of a one-for-one replacement: it
// measures the old one itself, watches the way back, and signs what it saw for
// `hinge score --replacement`. The builder gives it a host's name, nothing
// else. It decides nothing and changes nothing. See lode/recorder.md.
package record

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Settings say where to look. Whoever can write them decides what counts, so
// they belong to the person who signs the rule book.
type Settings struct {
	Version   int    `yaml:"version"`
	Book      string `yaml:"book"`       // folder of what was seen, append only
	PublicKey string `yaml:"public_key"` // hex Ed25519, the areas' replacement_key
	Old       string `yaml:"old"`        // names of the two ways, e.g. puppet and ansible
	New       string `yaml:"new"`

	Bao struct {
		URL     string `yaml:"url"`
		Auth    string `yaml:"auth"` // mount of the JWT login
		Role    string `yaml:"role"`
		JWTFile string `yaml:"jwt_file"`
		Sign    string `yaml:"sign"`  // transit/sign/<key>
		SSH     string `yaml:"ssh"`   // ssh/sign/<role>
		Token   string `yaml:"token"` // kv v2 path of the forge token, field "token"
	} `yaml:"bao"`

	Forge struct {
		URL     string `yaml:"url"`
		Project string `yaml:"project"`
		Branch  string `yaml:"branch"`
		File    string `yaml:"file"` // the switch is one name taken out of a list in this YAML file
		List    string `yaml:"list"` // dotted path of that list
		Plan    struct {
			Status string `yaml:"status"` // the commit status that says "nothing would change"
			User   int    `yaml:"user"`   // number of the account that alone may say so
			Text   string `yaml:"text"`
		} `yaml:"plan"`
	} `yaml:"forge"`

	SSH struct {
		User       string `yaml:"user"`
		KnownHosts string `yaml:"known_hosts"`
	} `yaml:"ssh"`

	Review struct {
		Kind   string `yaml:"kind"`
		By     string `yaml:"by"`
		Key    string `yaml:"key"`   // hex Ed25519 of the checker
		Stops  int    `yaml:"stops"` // so many stops before a pass, and a person should look
		Days   int    `yaml:"days"`  // over all requests for this host of so many days
		Target string `yaml:"-"`
	} `yaml:"review"`

	Bell struct {
		Prometheus   string            `yaml:"prometheus"`
		Alertmanager string            `yaml:"alertmanager"`
		Alerts       map[string]string `yaml:"alerts"` // alert name -> label with the host
	} `yaml:"bell"`

	Rows   []Row           `yaml:"rows"`   // beyond the built-in ones, from Prometheus
	Except []Exception     `yaml:"except"` // what the rebuilt host may lack, each with a reason
	Day    Day             `yaml:"day"`
	Hosts  map[string]Host `yaml:"hosts"`

	key    ed25519.PublicKey
	reader ed25519.PublicKey
}

// Row is one number from Prometheus. {host} in the query is the host's name,
// {address} its address. With Rule, that alert has to be loaded and healthy too.
type Row struct {
	Rule string `yaml:"rule"`

	Name      string `yaml:"name"`
	Query     string `yaml:"query"`
	Direction string `yaml:"direction"`
	Bar       int64  `yaml:"bar"` // the old one must be at least this well, or it gets no scorecard
}

// Exception is a resource the rebuilt host may lack or have differently.
type Exception struct {
	Resource string `yaml:"resource"`
	Why      string `yaml:"why"`
	// Compare: files that are compared in its place, because they show what it did.
	// "/path ^start" compares only the lines that begin so.
	Compare []string `yaml:"compare"`
	// MayDiffer: "content", "mode" or both; it still has to be there, and all
	// the rest has to be the same. Empty: nothing of it is compared.
	MayDiffer []string `yaml:"may_differ"`
	// Moves: it changes by itself, so on the old host too nobody has to have touched it.
	Moves bool `yaml:"moves"`

	re *regexp.Regexp
}

type Day struct {
	Many  int `yaml:"many"`
	Flood int `yaml:"flood"`
}

// Host is where one host is, and the one that was built without the old way.
type Host struct {
	Address string `yaml:"address"`
	Alias   string `yaml:"alias"` // the name in its host certificate
	Rebuilt *Place `yaml:"rebuilt"`
}

type Place struct {
	Name    string `yaml:"name"`
	Address string `yaml:"address"`
	Alias   string `yaml:"alias"`
}

var hostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func ReadSettings(path string) (*Settings, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseSettings(raw)
}

func ParseSettings(raw []byte) (*Settings, error) {
	var s Settings
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("settings: %w", err)
	}
	if s.Version != 1 {
		return nil, errors.New("settings: version 1 expected")
	}
	for name, v := range map[string]string{"book": s.Book, "old": s.Old, "new": s.New, "bao.url": s.Bao.URL, "bao.auth": s.Bao.Auth, "bao.role": s.Bao.Role,
		"bao.jwt_file": s.Bao.JWTFile, "bao.sign": s.Bao.Sign, "bao.ssh": s.Bao.SSH, "bao.token": s.Bao.Token, "forge.url": s.Forge.URL,
		"forge.project": s.Forge.Project, "forge.branch": s.Forge.Branch, "forge.file": s.Forge.File, "forge.list": s.Forge.List,
		"forge.plan.status": s.Forge.Plan.Status, "forge.plan.text": s.Forge.Plan.Text, "ssh.user": s.SSH.User, "ssh.known_hosts": s.SSH.KnownHosts,
		"review.kind": s.Review.Kind, "review.by": s.Review.By, "bell.prometheus": s.Bell.Prometheus, "bell.alertmanager": s.Bell.Alertmanager} {
		if v == "" {
			return nil, fmt.Errorf("settings: %s is missing", name)
		}
	}
	if s.Forge.Plan.User <= 0 || s.Review.Stops <= 0 || s.Review.Days <= 0 || s.Day.Many <= 0 || s.Day.Flood < s.Day.Many || s.Old == s.New || len(s.Hosts) == 0 {
		return nil, errors.New("settings: forge.plan.user, review.stops, review.days, day.many, day.flood, two different ways and at least one host are needed")
	}
	for _, k := range []struct {
		hex string
		to  *ed25519.PublicKey
	}{{s.PublicKey, &s.key}, {s.Review.Key, &s.reader}} {
		b, err := hex.DecodeString(k.hex)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, errors.New("settings: public_key and review.key are 64 hex digits each")
		}
		*k.to = b
	}
	for i := range s.Except {
		e := &s.Except[i]
		var err error
		if e.re, err = regexp.Compile("^(?:" + e.Resource + ")$"); err != nil || e.Resource == "" || e.Why == "" {
			return nil, fmt.Errorf("settings: except %q needs a pattern and a reason", e.Resource)
		}
		for _, m := range e.MayDiffer {
			if m != "content" && m != "mode" {
				return nil, fmt.Errorf("settings: except %q: may_differ takes content and mode, not %q", e.Resource, m)
			}
		}
		for _, p := range e.Compare {
			if p, _, _ = strings.Cut(p, " ^"); !strings.HasPrefix(p, "/") || path.Clean(p) != p {
				return nil, fmt.Errorf("settings: except %q compares %q, which is no plain path", e.Resource, p)
			}
		}
	}
	seen := map[string]bool{"changed": true, "unowned": true, "failed_units": true, "named_units_active": true, "secret_files": true}
	for _, r := range s.Rows {
		if r.Name == "" || seen[r.Name] || r.Query == "" || r.Direction != "min" && r.Direction != "max" {
			return nil, fmt.Errorf("settings: row %q needs its own name, a query and min or max", r.Name)
		}
		seen[r.Name] = true
	}
	for name, h := range s.Hosts {
		if !hostName.MatchString(name) || h.Address == "" || h.Alias == "" {
			return nil, fmt.Errorf("settings: host %q needs a plain name, address and alias", name)
		}
		if b := h.Rebuilt; b != nil && (!hostName.MatchString(b.Name) || b.Name == name || b.Address == "" || b.Address == h.Address || b.Alias == "") {
			return nil, fmt.Errorf("settings: the rebuilt one of %q must be another machine", name)
		}
	}
	return &s, nil
}
