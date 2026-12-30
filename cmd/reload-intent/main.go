// Command reload-intent declares an approved release independently of its readers.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/jwtkeys"
	"example.com/mcp-gateway/internal/mtls"
	"example.com/mcp-gateway/internal/refresh"
	"example.com/mcp-gateway/pkg/gwauth"
	"go.yaml.in/yaml/v3"
)

type options struct {
	action, cluster, namespace, monitoring, scope, artifact, roots, kid, alg, history, kubeContext, prometheus string
	urgent, verifiedDenials                                                                                    bool
	timeout                                                                                                    time.Duration
}

func main() {
	var o options
	flag.StringVar(&o.action, "action", "render", "render, publish (apply and verify), or verify")
	flag.StringVar(&o.cluster, "cluster", "mcp", "monitoring cluster label")
	flag.StringVar(&o.namespace, "namespace", "business", "application namespace")
	flag.StringVar(&o.monitoring, "monitoring-namespace", "observability", "ConfigMap namespace")
	flag.StringVar(&o.scope, "scope", "", "policy, routes, users, local-jwtkeys, internal-jwtkeys or <workload>-tls")
	flag.StringVar(&o.artifact, "file", "", "approved YAML, public chain or verification keys")
	flag.StringVar(&o.roots, "ca", "", "public trust bundle for TLS")
	flag.StringVar(&o.kid, "kid", "", "configured PEM key ID")
	flag.StringVar(&o.alg, "algorithm", "", "configured local verifier algorithm")
	flag.StringVar(&o.history, "history", "", "durable private publisher directory for YAML releases")
	flag.StringVar(&o.kubeContext, "context", "", "explicit kubectl context for publication")
	flag.StringVar(&o.prometheus, "prometheus", "", "Prometheus base URL through a trusted proxy")
	flag.BoolVar(&o.urgent, "urgent", false, "urgent policy withdrawal")
	flag.BoolVar(&o.verifiedDenials, "verified-denials", false, "confirm direct denial checks before clearing urgent status")
	flag.DurationVar(&o.timeout, "timeout", 2*time.Minute, "time to wait for the target recording rule")
	flag.Parse()
	if err := run(context.Background(), o, os.Stdout, apply); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

func (o options) marker() string { return "mcp-" + o.namespace + "-" + o.scope }

func (o options) revision(raw []byte) (string, error) {
	switch o.scope {
	case "policy", "routes", "users":
		var doc map[string]any
		d := yaml.NewDecoder(bytes.NewReader(raw))
		required := map[string]string{"policy": "services", "routes": "routes", "users": "users"}[o.scope]
		if d.Decode(&doc) != nil || d.Decode(new(any)) != io.EOF {
			return "", errors.New("expected a single approved YAML artifact")
		}
		if o.scope == "routes" && doc["targets"] != nil {
			var settings config.Gateway
			dec := yaml.NewDecoder(bytes.NewReader(raw))
			dec.KnownFields(true)
			if dec.Decode(&settings) != nil {
				return "", errors.New("invalid approval settings")
			}
			settings.SettingsFile = o.artifact
			return settings.ApprovalRevision()
		}
		if doc[required] == nil {
			return "", errors.New("expected a single approved YAML artifact")
		}
		v, _ := doc["version"].(string)
		return refresh.SafeVersion(v), nil
	case "internal-jwtkeys":
		return gwauth.VerificationRevision(raw, o.kid)
	case "local-jwtkeys":
		return jwtkeys.PublicRevision(raw, o.kid, o.alg)
	default:
		if !strings.HasSuffix(o.scope, "-tls") {
			return "", errors.New("unsupported scope")
		}
		ca, err := os.ReadFile(o.roots)
		if err != nil {
			return "", errors.New("public CA file required")
		}
		return mtls.PublicRevision(raw, ca)
	}
}

// Only a private equality check is persisted. No content fingerprint, path,
// client credential or file bytes enter the ConfigMap, logs or metric labels.
type releases struct {
	Head   string
	Urgent bool
	Used   map[string][32]byte
}

func (o options) reserve(ctx context.Context, revision string, raw []byte) error {
	if o.scope != "policy" && o.scope != "users" && o.scope != "routes" {
		return nil
	}
	if o.scope == "routes" {
		var doc struct{ Targets map[string]any }
		if yaml.Unmarshal(raw, &doc) == nil && doc.Targets != nil {
			// Public approval identities are content-addressed, like public
			// key revisions. Rollback reuses the same reviewed digest set.
			return nil
		}
	}
	if o.history == "" && o.action == "render" {
		return nil
	}
	dir, err := os.Stat(o.history)
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
		return errors.New("use a private publisher history directory with mode 0700")
	}
	path := filepath.Join(o.history, o.cluster+"."+o.marker()+".json")
	state := releases{Used: make(map[string][32]byte)}
	data, err := os.ReadFile(path)
	if err == nil {
		if json.Unmarshal(data, &state) != nil || state.Used == nil || state.Head == "" {
			return errors.New("invalid publisher history")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New("cannot read publisher history")
	}
	sum := sha256.Sum256(raw)
	prev, known := state.Used[revision]
	if known && (prev != sum || state.Head != revision) {
		return errors.New("release ID already used, assign a fresh version even for rollback")
	}
	if o.action == "verify" && (!known || state.Urgent != o.urgent) {
		return errors.New("release is not current in publisher history")
	}
	if o.action != "publish" {
		return nil
	}
	if state.Urgent && !o.urgent {
		if !o.verifiedDenials || revision != state.Head || !o.confirmed(ctx, revision, "urgent", true) {
			return errors.New("verify all readers and direct denials before clearing urgency on the same release")
		}
	}
	state.Used[revision] = sum
	state.Head, state.Urgent = revision, o.urgent
	// Reserve before submitting. A failed submission is retried with the same artifact.
	tmp, err := os.CreateTemp(o.history, ".intent-")
	if err != nil {
		return errors.New("cannot reserve release")
	}
	defer os.Remove(tmp.Name())
	encodeErr := json.NewEncoder(tmp).Encode(state)
	if closeErr := tmp.Close(); encodeErr != nil || closeErr != nil || os.Rename(tmp.Name(), path) != nil {
		return errors.New("cannot save publisher history")
	}
	return nil
}

func apply(ctx context.Context, kubeContext string, body []byte) error {
	cmd := exec.CommandContext(ctx, "kubectl", "--context", kubeContext, "apply", "--server-side", "--field-manager=mcp-release", "-f", "-")
	cmd.Stdin = bytes.NewReader(body)
	if cmd.Run() != nil {
		return errors.New("target publication failed")
	}
	return nil
}

func run(parent context.Context, o options, out io.Writer, send func(context.Context, string, []byte) error) error {
	if !dnsLabel.MatchString(o.namespace) || !dnsLabel.MatchString(o.monitoring) || !dnsLabel.MatchString(o.cluster) || !dnsLabel.MatchString(o.scope) || o.urgent && o.scope != "policy" {
		return errors.New("invalid release scope or urgency")
	}
	if o.action != "render" && o.action != "publish" && o.action != "verify" {
		return errors.New("unknown action")
	}
	if o.action != "render" && (o.prometheus == "" || o.timeout <= 0 || (o.action == "publish" && o.kubeContext == "")) {
		return errors.New("provide Prometheus, a positive timeout and an explicit context for publication")
	}
	raw, err := os.ReadFile(o.artifact)
	if err != nil {
		return errors.New("cannot read approved artifact")
	}
	revision, err := o.revision(raw)
	if err != nil || refresh.SafeVersion(revision) == refresh.Unavailable {
		return errors.New("no safe revision for this scope and artifact")
	}
	urgency := "normal"
	if o.urgent {
		urgency = "urgent"
	}
	body, err := yaml.Marshal(map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{
		"namespace": o.monitoring, "name": o.marker(), "labels": map[string]string{
			"monitoring.example.com/revision": revision, "monitoring.example.com/urgency": urgency}}})
	if err != nil {
		return errors.New("cannot render target")
	}
	ctx, cancel := context.WithTimeout(parent, o.timeout)
	defer cancel()
	if o.action == "publish" && o.history != "" {
		lock := filepath.Join(o.history, "."+o.cluster+"."+o.marker()+".lock")
		if os.Mkdir(lock, 0700) != nil {
			return errors.New("cannot lock publisher history")
		}
		defer os.Remove(lock)
	}
	if err := o.reserve(ctx, revision, raw); err != nil {
		return err
	}
	if o.action == "render" {
		_, err = out.Write(body)
		return err
	}
	if o.action == "publish" {
		if err := send(ctx, o.kubeContext, body); err != nil {
			return err
		}
	}
	for {
		if o.confirmed(ctx, revision, urgency, false) {
			_, err = fmt.Fprintf(out, "Target visible for %s at %s (%s). Check reader convergence separately.\n", o.marker(), revision, urgency)
			return err
		}
		select {
		case <-ctx.Done():
			return errors.New("target unverified, inspect the marker, inventory feed and recording rules")
		case <-time.After(2 * time.Second):
		}
	}
}

// Check a unique, fresh target independently of the reader reports. Clearing
// urgency also requires a fresh all-applied result for this exact target.
func (o options) confirmed(ctx context.Context, revision, urgency string, complete bool) bool {
	match := fmt.Sprintf(`{cluster=%q,namespace=%q,marker=%q}`, o.cluster, o.namespace, o.marker())
	metric := "mcp_reload:target" + match
	if complete {
		metric = "mcp_reload:complete" + match
	}
	query := "(" + metric + " == 1) and (timestamp(" + metric + ") > time() - 90)"
	path := strings.TrimRight(o.prometheus, "/") + "/api/v1/query?" + url.Values{"query": {query}}.Encode()
	req, err := http.NewRequestWithContext(ctx, "GET", path, nil)
	if err != nil {
		return false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var response struct {
		Status string
		Data   struct {
			Result []struct{ Metric map[string]string }
		}
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&response) != nil || response.Status != "success" || len(response.Data.Result) != 1 {
		return false
	}
	m := response.Data.Result[0].Metric
	return m["cluster"] == o.cluster && m["namespace"] == o.namespace && m["marker"] == o.marker() && m["desired_revision"] == revision && m["urgency"] == urgency
}
