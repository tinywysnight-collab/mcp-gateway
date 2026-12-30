package testkit

import (
	"bytes"
	"strings"
	"testing"

	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

type Reader struct {
	Revision, Origin    string
	Applied, Checked    float64
	OK                  bool
	Reloads, Rejections float64
}

// Readers validates the wire contract independently of the exporter.
func Readers(t *testing.T, body []byte) map[string]Reader {
	t.Helper()
	p := expfmt.NewTextParser(model.LegacyValidation)
	all, err := p.TextToMetricFamilies(bytes.NewReader(body))
	Check(t, err)
	readers := map[string]Reader{}
	seen := map[string]map[string]bool{}
	for family, series := range all {
		if !strings.HasPrefix(family, "config_") {
			continue
		}
		for _, sample := range series.Metric {
			labels := map[string]string{}
			for _, label := range sample.Label {
				labels[label.GetName()] = label.GetValue()
			}
			component := labels["component"]
			if component == "" {
				t.Fatal("missing component")
			}
			r := readers[component]
			key := family
			wantLabels := 1
			v := sample.GetGauge().GetValue()
			switch family {
			case "config_active_info":
				wantLabels = 3
				r.Origin, r.Revision = labels["origin"], labels["revision"]
				if v != 1 || r.Revision == "" || (r.Origin != "startup" && r.Origin != "reload") {
					t.Fatal("invalid active sample")
				}
			case "config_last_applied_timestamp_seconds":
				r.Applied = v
			case "config_last_check_timestamp_seconds":
				r.Checked = v
			case "config_last_reload_success":
				if sample.Gauge == nil || (v != 0 && v != 1) {
					t.Fatal("invalid check result")
				}
				r.OK = v == 1
			case "config_reload_total":
				wantLabels = 2
				if sample.Counter == nil {
					t.Fatal("missing counter")
				}
				key += labels["result"]
				switch labels["result"] {
				case "success":
					r.Reloads = sample.Counter.GetValue()
				case "rejected":
					r.Rejections = sample.Counter.GetValue()
				default:
					t.Fatal("unexpected result")
				}
			default:
				t.Fatal("unexpected configuration family", family)
			}
			if seen[component] == nil {
				seen[component] = map[string]bool{}
			}
			if seen[component][key] || len(labels) != wantLabels {
				t.Fatal("duplicate or unexpected labels", component, key)
			}
			seen[component][key] = true
			readers[component] = r
		}
	}
	for component, r := range readers {
		if len(seen[component]) != 6 || !(r.Applied > 0 && r.Checked >= r.Applied) {
			t.Fatal("incomplete reader", component, r)
		}
	}
	return readers
}
