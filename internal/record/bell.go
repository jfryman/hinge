package record

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Bell is Prometheus and Alertmanager. An alarm counts when it was delivered
// to us and both of them say, asked by us, that it is ringing.
type Bell struct {
	set *Settings
	hc  *http.Client
	now func() time.Time
}

// Ring is one alert as Alertmanager's webhook sends it.
type Ring struct {
	Status      string            `json:"status"`
	Labels      map[string]string `json:"labels"`
	StartsAt    time.Time         `json:"startsAt"`
	Fingerprint string            `json:"fingerprint"`
}

func (b *Bell) get(ctx context.Context, base, path string, q url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(base, "/")+path+"?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	return fetch(b.hc, req, b.now, out)
}

// value asks Prometheus for one whole number. No series, more than one, or a
// fraction is not a measurement.
func (b *Bell) value(ctx context.Context, query string) (int64, error) {
	var out struct {
		Status string `json:"status"`
		Data   struct {
			Type   string `json:"resultType"`
			Result []struct {
				Value [2]any `json:"value"`
			} `json:"result"`
		} `json:"data"`
		Warnings []string `json:"warnings"`
	}
	if err := b.get(ctx, b.set.Bell.Prometheus, "/api/v1/query", url.Values{"query": {query}}, &out); err != nil {
		return 0, err
	}
	if out.Status != "success" || out.Data.Type != "vector" || len(out.Data.Result) != 1 || len(out.Warnings) > 0 {
		return 0, fmt.Errorf("Prometheus has %d answers to %s", len(out.Data.Result), query)
	}
	text, _ := out.Data.Result[0].Value[1].(string)
	f, err := strconv.ParseFloat(text, 64)
	if err != nil || f != math.Trunc(f) || math.Abs(f) > 1e15 {
		return 0, fmt.Errorf("Prometheus: %q is no whole number", text)
	}
	return int64(f), nil
}

// host finds whose bell it is, "" if nobody's here.
func (b *Bell) host(r Ring) string {
	label, ok := b.set.Bell.Alerts[r.Labels["alertname"]]
	if !ok || r.Status != "firing" {
		return ""
	}
	v := bare(r.Labels[label])
	for name, h := range b.set.Hosts {
		if v != "" && (v == name || v == h.Alias || v == bare(h.Address)) {
			return name
		}
	}
	return ""
}

func bare(address string) string {
	if h, _, err := net.SplitHostPort(address); err == nil {
		return h
	}
	return address
}

// check asks both whether this alert is ringing and not silenced. When it began
// is not compared: two copies of Prometheus don't start it at the same moment.
func (b *Bell) check(ctx context.Context, r Ring) error {
	name := r.Labels["alertname"]
	label := b.set.Bell.Alerts[name]
	n, err := b.value(ctx, fmt.Sprintf("count(ALERTS{alertname=%s,alertstate=\"firing\",%s=%s})", strconv.Quote(name), label, strconv.Quote(r.Labels[label])))
	if err != nil || n < 1 {
		return errors.Join(errors.New("Prometheus has no such alert"), err)
	}
	var alerts []struct {
		Fingerprint string `json:"fingerprint"`
		Status      struct {
			State string `json:"state"`
		} `json:"status"`
	}
	if err := b.get(ctx, b.set.Bell.Alertmanager, "/api/v2/alerts", url.Values{"active": {"true"}, "silenced": {"false"}, "inhibited": {"false"},
		"filter": {"alertname=" + strconv.Quote(name)}}, &alerts); err != nil {
		return err
	}
	for _, a := range alerts {
		if a.Fingerprint == r.Fingerprint && a.Status.State == "active" {
			return nil
		}
	}
	return errors.New("Alertmanager has no such alert, or it is silenced")
}

// loaded says whether this alert is there and working: a bell path that works
// is worth nothing for a rule that nobody loaded.
func (b *Bell) loaded(ctx context.Context, rule string) error {
	var out struct {
		Status string `json:"status"`
		Data   struct {
			Groups []struct {
				Rules []struct {
					Name   string `json:"name"`
					Health string `json:"health"`
				} `json:"rules"`
			} `json:"groups"`
		} `json:"data"`
	}
	if err := b.get(ctx, b.set.Bell.Prometheus, "/api/v1/rules", url.Values{"type": {"alert"}, "rule_name[]": {rule}}, &out); err != nil {
		return err
	}
	n := 0
	for _, g := range out.Data.Groups {
		for _, r := range g.Rules {
			if r.Name != rule {
				continue
			}
			if r.Health != "ok" {
				return fmt.Errorf("the alert %s is loaded but %s", rule, r.Health)
			}
			n++
		}
	}
	if out.Status != "success" || n == 0 {
		return fmt.Errorf("no alert %s is loaded", rule)
	}
	return nil
}

// heads is what Prometheus remembers of the book: each last line it ever
// scraped here, hash to number. Whoever cuts the book's tail can't cut that.
func (b *Bell) heads(ctx context.Context, book string) (map[string]int, error) {
	var out struct {
		Status string `json:"status"`
		Data   struct {
			Type   string `json:"resultType"`
			Result []struct {
				Metric map[string]string `json:"metric"`
				Value  [2]any            `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	q := fmt.Sprintf("max by (hash) (max_over_time(%s{book=%s}[10d]))", headMetric, strconv.Quote(book))
	if err := b.get(ctx, b.set.Bell.Prometheus, "/api/v1/query", url.Values{"query": {q}}, &out); err != nil {
		return nil, err
	}
	if out.Status != "success" || out.Data.Type != "vector" {
		return nil, errors.New("Prometheus: no answer about the book")
	}
	heads := map[string]int{}
	for _, r := range out.Data.Result {
		text, _ := r.Value[1].(string)
		n, err := strconv.Atoi(text)
		if err != nil || r.Metric["hash"] == "" {
			return nil, errors.New("Prometheus: an odd line about the book")
		}
		heads[r.Metric["hash"]] = n
	}
	return heads, nil
}

func parseRings(raw []byte) ([]Ring, error) {
	var in struct {
		Alerts []Ring `json:"alerts"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, errors.New("not Alertmanager's form")
	}
	return in.Alerts, nil
}
