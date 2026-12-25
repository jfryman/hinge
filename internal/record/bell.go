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

func parseRings(raw []byte) ([]Ring, error) {
	var in struct {
		Alerts []Ring `json:"alerts"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, errors.New("not Alertmanager's form")
	}
	return in.Alerts, nil
}
