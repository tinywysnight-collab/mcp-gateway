package testkit

import (
	"bytes"
	"maps"
	"net/http"
	"testing"

	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

// Series is the complete set of allowed request labels. Retry series omit
// decision and outcome and exist only at the Gateway.
type Series struct {
	Protocol, Operation, Target, Decision, Outcome string
}

type Samples map[Series]uint64

func Scrape(t *testing.T, c *http.Client, root string, markers ...string) Samples {
	t.Helper()
	h, b := Request(t, c, "GET", root+"/metrics", "", nil, 200)
	if h.Get("X-Trace-Id") != "" {
		t.Fatal("business middleware ran on metrics port")
	}
	for _, word := range markers {
		if bytes.Contains(b, []byte(word)) {
			t.Fatal("sensitive marker in metrics")
		}
	}
	p := expfmt.NewTextParser(model.LegacyValidation)
	all, err := p.TextToMetricFamilies(bytes.NewReader(b))
	Check(t, err)
	if all["go_goroutines"] == nil {
		t.Fatal("missing runtime collector")
	}
	requests, histogram, retries := Samples{}, Samples{}, Samples{}
	for _, name := range []string{"gateway_requests_total", "gateway_request_duration_seconds", "gateway_retries_total"} {
		for _, m := range all[name].GetMetric() {
			labels := map[string]string{}
			for _, l := range m.Label {
				labels[l.GetName()] = l.GetValue()
			}
			k := Series{labels["protocol"], labels["operation"], labels["target"], labels["decision"], labels["outcome"]}
			if k.Protocol == "" || k.Operation == "" || k.Target == "" {
				t.Fatal("missing required label")
			}
			// Background discovery is concurrent with scrapes. Only compare
			// quiescent business series across the two metric families.
			switch k.Operation {
			case "GET /openapi.json", "server/discover", "initialize", "notifications/initialized", "ping", "tools/list", "resources/list":
				continue
			}
			if name == "gateway_retries_total" {
				if len(labels) != 3 {
					t.Fatal("unexpected retry labels")
				}
				retries[k] = uint64(m.GetCounter().GetValue())
				continue
			}
			if len(labels) != 5 || k.Decision == "" || k.Outcome == "" {
				t.Fatal("unexpected request labels")
			}
			if m.Histogram != nil {
				histogram[k] = m.Histogram.GetSampleCount()
			} else {
				requests[k] = uint64(m.GetCounter().GetValue())
			}
		}
	}
	if !maps.Equal(requests, histogram) {
		t.Fatal("request counter and histogram disagree")
	}
	maps.Copy(requests, retries)
	return requests
}

func (s Samples) Delta(t *testing.T, before Samples, k Series, n uint64) {
	t.Helper()
	if s[k] != before[k]+n {
		t.Fatalf("series %v changed from %d to %d, wanted +%d", k, before[k], s[k], n)
	}
}
