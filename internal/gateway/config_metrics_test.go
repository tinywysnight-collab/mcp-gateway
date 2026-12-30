package gateway

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"example.com/mcp-gateway/internal/testkit"
)

func TestConfigMetricsBeforeTraffic(t *testing.T) {
	for _, mode := range []string{"local", "entra"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t, mode)
			scrape := toolMetrics(t, f)
			first := scrape()
			current := testkit.Readers(t, []byte(first))
			want := []string{"policy", "routes", "tls"}
			if mode == "local" {
				want = append(want, "users", "jwtkeys")
			} else {
				want = append(want, "entra_keys")
			}
			if len(current) != len(want) {
				t.Fatal(current)
			}
			for _, key := range want {
				r := current[key]
				if !r.OK || r.Origin != "startup" || r.Reloads != 0 || r.Rejections != 0 {
					t.Fatal(key, r)
				}
			}
			file := f.g.cfg.Permissions
			initial := testkit.Read(t, file)
			apply := func(id string) {
				t.Helper()
				testkit.Write(t, file, bytes.Replace(initial, []byte("version: v1"), []byte("version: "+id), 1))
				changed, err := f.g.Rules.Reload()
				if !changed || err != nil {
					t.Fatal("failed to apply policy", err)
				}
			}
			apply("v2")
			got := testkit.Readers(t, []byte(scrape()))["policy"]
			if got.Revision != "v2" || got.Reloads != 1 || got.Origin != "reload" {
				t.Fatal(got)
			}
			apply("unsafe version-marker")
			final := scrape()
			if strings.Contains(final, "version-marker") || testkit.Readers(t, []byte(final))["policy"].Revision != "unavailable" {
				t.Fatal("unsafe version in metrics")
			}
			business := func(body string) string {
				var lines []string
				for _, line := range strings.Split(body, "\n") {
					if strings.HasPrefix(line, "gateway_requests_") || strings.HasPrefix(line, "gateway_request_duration_") || strings.HasPrefix(line, "gateway_mcp_tool_calls_") || strings.HasPrefix(line, "gateway_retries_") {
						lines = append(lines, line)
					}
				}
				return strings.Join(lines, "\n")
			}
			if business(first) != business(final) {
				t.Fatal("scrape or reload changed request series")
			}
		})
	}
}

func TestConcurrentConfigScrapes(t *testing.T) {
	f := setup(t, "local")
	scrape := toolMetrics(t, f)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 2; i <= 5000; i++ {
			f.g.Rules.State.PublishVersion(fmt.Sprintf("v%d", i), func() {})
		}
	}()
	for range 12 {
		r := testkit.Readers(t, []byte(scrape()))["policy"]
		if r.Revision != fmt.Sprintf("v%d", int(r.Reloads)+1) {
			t.Fatal("mixed reader snapshot", r)
		}
	}
	<-done
}
