package telemetry

import (
	"time"

	"example.com/mcp-gateway/internal/refresh"
	"github.com/prometheus/client_golang/prometheus"
)

// RegisterConfig binds one enabled reader before serving. Const metrics are
// rebuilt on every scrape so no historical revision label is retained.
func (m *Monitor) RegisterConfig(component string, reader *refresh.Tracker) {
	desc := func(name, help string, labels ...string) *prometheus.Desc {
		return prometheus.NewDesc(name, help, labels, prometheus.Labels{"component": component})
	}
	m.registry.MustRegister(&configCollector{
		reader:  reader,
		active:  desc("config_active_info", "Currently active configuration.", "revision", "origin"),
		applied: desc("config_last_applied_timestamp_seconds", "Time of the last activation."),
		checked: desc("config_last_check_timestamp_seconds", "Time of the last completed check."),
		success: desc("config_last_reload_success", "Whether the most recent check succeeded."),
		total:   desc("config_reload_total", "Changes and rejected updates since startup.", "result"),
	})
}

type configCollector struct {
	reader                                   *refresh.Tracker
	active, applied, checked, success, total *prometheus.Desc
}

func (c *configCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.active
	ch <- c.applied
	ch <- c.checked
	ch <- c.success
	ch <- c.total
}

func (c *configCollector) Collect(ch chan<- prometheus.Metric) {
	s := c.reader.Snapshot()
	ok := 0.0
	if s.Success {
		ok = 1
	}
	ch <- prometheus.MustNewConstMetric(c.active, prometheus.GaugeValue, 1, s.Revision, s.Origin)
	ch <- prometheus.MustNewConstMetric(c.applied, prometheus.GaugeValue, float64(s.Applied.UnixNano())/float64(time.Second))
	ch <- prometheus.MustNewConstMetric(c.checked, prometheus.GaugeValue, float64(s.Checked.UnixNano())/float64(time.Second))
	ch <- prometheus.MustNewConstMetric(c.success, prometheus.GaugeValue, ok)
	ch <- prometheus.MustNewConstMetric(c.total, prometheus.CounterValue, float64(s.Reloads), "success")
	ch <- prometheus.MustNewConstMetric(c.total, prometheus.CounterValue, float64(s.Rejections), "rejected")
}
