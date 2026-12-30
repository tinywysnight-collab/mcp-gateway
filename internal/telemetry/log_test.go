package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.com/mcp-gateway/internal/policy"
	"example.com/mcp-gateway/internal/refresh"
)

func TestStructuredEvents(t *testing.T) {
	var out bytes.Buffer
	monitor := &Monitor{log: newLogger("gateway", &out)}
	file := filepath.Join(t.TempDir(), "permissions.yaml")
	if err := os.WriteFile(file, []byte("version: v1\nservices: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rules, err := policy.New(file, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	rules.Watch(ctx, monitor.Events())
	for _, component := range []string{"routes", "mtls", "jwtkeys"} {
		ctx, cancel := context.WithCancel(t.Context())
		var state refresh.Tracker
		state.Publish("v1", func() {})
		state.Watch(ctx, nil, time.Millisecond, monitor.Events(), component, func() (bool, error) {
			cancel()
			if component == "jwtkeys" {
				err := errors.New("unsafe input\nexample-secret")
				state.Checked(err)
				return false, err
			}
			state.Publish("v2", func() {})
			return true, nil
		})
		cancel()
	}
	if strings.Contains(out.String(), "example-secret") {
		t.Fatal("logged a raw reload error")
	}
	rows := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(rows) != 7 {
		t.Fatalf("expected seven single-line events, got %d", len(rows))
	}
	for i, row := range rows {
		var item map[string]any
		if err := json.Unmarshal([]byte(row), &item); err != nil {
			t.Fatal(err)
		}
		if strings.Count(row, `"service":`) != 1 || item["service"] != "gateway" || item["log_type"] != "event" {
			t.Fatal("incorrect service or log type")
		}
		if item["event"] != []string{"policy_loaded", "routes_loaded", "routes_loaded", "reload_completed", "reload_completed", "reload_completed", "reload_rejected"}[i] ||
			item["component"] != []string{"policy", "routes", "routes", "mtls", "mtls", "jwtkeys", "jwtkeys"}[i] {
			t.Fatalf("incorrect event %s", row)
		}
		if i == 0 && item["policy_version"] != "v1" {
			t.Fatal("missing policy version")
		}
		if i < 6 && (item["origin"] != []string{"startup", "startup", "reload", "startup", "reload", "startup"}[i] || item["revision"] == nil) {
			t.Fatal("missing activation evidence")
		}
		if i == 6 && (item["level"] != "ERROR" || item["revision"] != "v1") {
			t.Fatal("missing error level")
		}
	}
}
