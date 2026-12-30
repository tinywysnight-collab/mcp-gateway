// Package gwauth provides a thin, copy-pasteable Go middleware and decorator
// layer for services behind MCP Gateway. It has zero dependency on Gateway
// internal packages: REST services only need this single file (gwauth.go),
// while MCP services add mcp.go alongside it.
//
// Responsibilities:
//   - mTLS caller authorization against hot-reloaded permissions.yaml
//   - Hot-reloading server mTLS certificate, private key, and client CA bundle
//   - Internal JWT verification (ES256, EdDSA, RS256; strict exp; permissions array)
//   - OpenTelemetry W3C traceparent continuation and Server child spans (OTLP HTTP)
//   - Standardized single-line UTC JSON access logs and REST response helpers
package gwauth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	tracesdk "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"go.yaml.in/yaml/v3"
)

const (
	// DefaultMetaPrefix is the reverse-DNS prefix for MCP metadata keys.
	// Replace with your organization's domain before onboarding production services.
	DefaultMetaPrefix = "com.example"

	// CatalogReadAction is the mTLS action required to read OpenAPI or list MCP tools.
	CatalogReadAction = "catalog.read"
)

// User holds the verified caller identity extracted from a Gateway internal JWT.
// Always use (Tenant, ID) as the canonical ownership key; Username is display-only.
type User struct {
	Tenant      string
	ID          string
	Username    string
	Permissions []string
}

// CallerRule maps an mTLS client certificate DNS SAN to an allowed action.
type CallerRule struct {
	Caller string `yaml:"caller"`
	Action string `yaml:"action"`
	Mode   string `yaml:"mode,omitempty"`
}

const (
	ModeUser     = "user"
	ModeWorkload = "workload"
)

// Identity is the certificate-bound principal for a business operation. User
// is populated only for delegated calls. Jobs never acquire a synthetic user.
type Identity struct {
	Mode, Caller string
	User
}

type identityKey struct{}

// IdentityFromContext returns the authenticated principal for this request.
func IdentityFromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(Identity)
	return id, ok
}

func checkedModes(modes []string) []string {
	if modes == nil {
		return []string{ModeUser}
	}
	out := slices.Clone(modes)
	slices.Sort(out)
	if len(out) == 0 || len(out) > 2 || len(out) == 2 && out[0] == out[1] {
		panic("gwauth: expected unique, nonempty auth modes")
	}
	for _, m := range out {
		if m != ModeUser && m != ModeWorkload {
			panic("gwauth: invalid auth mode")
		}
	}
	return out
}

func callerMode(mode string) string {
	if mode == "" {
		return ModeUser
	}
	return mode
}

func checkRuleMode(rule CallerRule, modes map[string]string) error {
	mode := callerMode(rule.Mode)
	if mode != ModeUser && mode != ModeWorkload {
		return errors.New("invalid caller mode")
	}
	key := strings.ToLower(rule.Caller)
	if previous := modes[key]; previous != "" && previous != mode {
		return errors.New("conflicting modes for one caller")
	}
	modes[key] = mode
	return nil
}

// MTLSFiles specifies the mounted server certificate, private key, trusted
// client CA bundle files, and optional expected DNS Subject Alternative Names
// hot-reloaded by Guard.Watch.
type MTLSFiles struct {
	CertFile    string
	KeyFile     string
	CAFile      string
	ExpectedDNS []string
}

// RetryPolicy describes operation-level retry metadata for OpenAPI / MCP discovery.
type RetryPolicy struct {
	Allowed    bool `json:"allowed"`
	MaxRetries int  `json:"maxRetries"`
}

// IdempotentGETRetry returns explicit opt-in retry metadata for strictly
// idempotent, bodyless REST GET operations (maxRetries clamped to 1..3).
func IdempotentGETRetry(maxRetries int) RetryPolicy {
	if maxRetries <= 0 {
		return RetryPolicy{}
	}
	if maxRetries > 3 {
		maxRetries = 3
	}
	return RetryPolicy{Allowed: true, MaxRetries: maxRetries}
}

// NoRetry returns the default non-retryable metadata for REST ops and MCP tools.
func NoRetry() RetryPolicy { return RetryPolicy{Allowed: false, MaxRetries: 0} }

// Options configures a Guard without taking over process startup, flags, or routing.
type Options struct {
	ServiceName      string
	PermissionsFile  string
	StaticRules      []CallerRule // Optional in-memory rules (useful in tests)
	JWTPublicKeyFile string       // PEM public key or JWKS JSON file (hot-reloaded by Watch)
	JWTPublicKeyData []byte       // Optional in-memory PEM/JWKS (useful in tests)
	JWTKeyID         string       // Default kid for a single PEM key
	MTLS             *MTLSFiles   // Optional server mTLS files hot-reloaded by Watch
	Issuer           string
	Audience         string
	MetaPrefix       string        // Defaults to DefaultMetaPrefix ("com.example")
	WatchInterval    time.Duration // Defaults to 250ms
	Tracer           trace.Tracer  // Optional; defaults to OTel TracerProvider with OTLP HTTP when configured
	Logger           *slog.Logger  // Optional; defaults to UTC JSON stdout logger
}

type tlsSnapshot struct {
	revision string
	pair     tls.Certificate
	roots    *x509.CertPool
	expires  time.Time
	certRaw  []byte
	keyRaw   []byte
	caRaw    []byte
}

// Guard enforces mTLS caller rules, verifies internal JWTs, manages hot-reloaded
// mTLS server credentials, creates OpenTelemetry server child spans, and emits
// structured JSON access logs.
type Guard struct {
	serviceName   string
	metaPrefix    string
	issuer        string
	audience      string
	defaultKid    string
	permFile      string
	pubKeyFile    string
	mtlsFiles     *MTLSFiles
	watchInterval time.Duration
	logger        *slog.Logger
	tracer        trace.Tracer
	ownedTP       *tracesdk.TracerProvider

	reloadMu                        sync.Mutex
	policyState, keyState, tlsState readerState

	policy   atomic.Pointer[policySnapshot]
	verifier atomic.Pointer[tokenVerifier]
	tlsSnap  atomic.Pointer[tlsSnapshot]
}

type policySnapshot struct {
	version string
	rules   []CallerRule
	raw     []byte
}

type pinnedKey struct {
	kid string
	alg jose.SignatureAlgorithm
	key crypto.PublicKey
}

type tokenVerifier struct {
	issuer   string
	audience string
	keys     []pinnedKey
	raw      []byte
}

type (
	userCtxKey       struct{}
	traceIDCtxKey    struct{}
	spanIDCtxKey     struct{}
	resourceIDCtxKey struct{}
	tokenCtxKey      struct{}
)

// UserFromContext returns the verified User placed by Guard middleware.
func UserFromContext(ctx context.Context) (User, bool) {
	u, ok := ctx.Value(userCtxKey{}).(User)
	return u, ok
}

// TraceIDFromContext returns the active 32-hex W3C trace ID from context.
func TraceIDFromContext(ctx context.Context) string {
	s, _ := ctx.Value(traceIDCtxKey{}).(string)
	return s
}

// SpanIDFromContext returns the active 16-hex OpenTelemetry span ID from context.
func SpanIDFromContext(ctx context.Context) string {
	s, _ := ctx.Value(spanIDCtxKey{}).(string)
	return s
}

// ResourceIDFromContext returns the extracted resource parameter value, if any.
func ResourceIDFromContext(ctx context.Context) string {
	s, _ := ctx.Value(resourceIDCtxKey{}).(string)
	return s
}

// InjectTrace writes the active W3C traceparent header onto an outbound HTTP
// request header (for example, Service A calling Service B).
func InjectTrace(ctx context.Context, h http.Header) {
	propagation.TraceContext{}.Inject(ctx, propagation.HeaderCarrier(h))
}

// InjectForwardAuth writes the verified short-lived internal bearer JWT and
// W3C traceparent header onto an outbound HTTP request header for multi-hop
// calls (Service A -> Service B within a shared audience domain), without
// exposing the raw token string for logging.
func InjectForwardAuth(ctx context.Context, h http.Header) bool {
	InjectTrace(ctx, h)
	raw, ok := ctx.Value(tokenCtxKey{}).(string)
	if !ok || raw == "" {
		return false
	}
	h.Set("Authorization", "Bearer "+raw)
	return true
}

func validPolicyName(s string) bool {
	return s != "" && !strings.Contains(s, "*") && strings.IndexFunc(s, unicode.IsSpace) < 0
}

var entraID = regexp.MustCompile(`(?i)^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

func validPolicyGroup(s string) bool {
	return strings.TrimSpace(s) != "" && !strings.Contains(s, "*") && strings.IndexFunc(s, unicode.IsControl) < 0
}

func isReservedRolePermission(s string) bool {
	return s == CatalogReadAction || s == "metrics.read" || s == "auth.login"
}

func validBusinessPermission(s string) bool {
	return validPolicyName(s) && !isReservedRolePermission(s)
}

func validExpectedDNS(name string) bool {
	return name != "" && !strings.Contains(name, "*") && strings.IndexFunc(name, unicode.IsSpace) < 0
}

func validResourceID(value string) bool {
	return strings.TrimSpace(value) != "" &&
		!strings.ContainsAny(value, "/\\") &&
		strings.IndexFunc(value, unicode.IsControl) < 0
}

var (
	safeLogResourceType = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	safeLogResourceID   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

func sanitizeLogResource(field, value string) (string, string) {
	if field == "" || value == "" || strings.Contains(value, "..") {
		return "", ""
	}
	kind := field
	if stripped, ok := strings.CutSuffix(kind, "ID"); ok && stripped != "" {
		kind = stripped
	} else if stripped, ok := strings.CutSuffix(kind, "Id"); ok && stripped != "" {
		kind = stripped
	}
	kind = strings.ToLower(kind)
	if !safeLogResourceType.MatchString(kind) || !safeLogResourceID.MatchString(value) {
		return "", ""
	}
	return kind, value
}

// New initializes a Guard from Options. Call Watch(ctx) in a goroutine to enable
// permissions.yaml, JWT public key, and server mTLS hot-reload, and defer Close(ctx) on exit.
func New(ctx context.Context, opts Options) (*Guard, error) {
	if !validPolicyName(strings.TrimSpace(opts.ServiceName)) || strings.TrimSpace(opts.ServiceName) != opts.ServiceName {
		return nil, errors.New("gwauth: valid ServiceName is required")
	}
	if opts.Issuer == "" || opts.Audience == "" {
		return nil, errors.New("gwauth: Issuer and Audience are required")
	}
	prefix := strings.TrimSpace(opts.MetaPrefix)
	if prefix == "" {
		prefix = DefaultMetaPrefix
	}
	interval := opts.WatchInterval
	if interval <= 0 {
		interval = 250 * time.Millisecond
	}
	logger := opts.Logger
	if logger == nil {
		logger = NewJSONLogger(opts.ServiceName, os.Stdout)
	}
	g := &Guard{
		serviceName:   opts.ServiceName,
		metaPrefix:    prefix,
		issuer:        opts.Issuer,
		audience:      opts.Audience,
		defaultKid:    opts.JWTKeyID,
		permFile:      opts.PermissionsFile,
		pubKeyFile:    opts.JWTPublicKeyFile,
		watchInterval: interval,
		logger:        logger,
		tracer:        opts.Tracer,
	}
	if opts.MTLS != nil {
		for _, dns := range opts.MTLS.ExpectedDNS {
			if !validExpectedDNS(dns) {
				return nil, fmt.Errorf("gwauth: invalid ExpectedDNS entry %q", dns)
			}
		}
		cp := *opts.MTLS
		cp.ExpectedDNS = slices.Clone(opts.MTLS.ExpectedDNS)
		g.mtlsFiles = &cp
	}

	if opts.PermissionsFile != "" {
		if _, _, err := g.ReloadPermissions(); err != nil {
			return nil, err
		}
	} else {
		modes := make(map[string]string)
		for _, r := range opts.StaticRules {
			if !validPolicyName(r.Caller) || !validPolicyName(r.Action) || checkRuleMode(r, modes) != nil {
				return nil, errors.New("gwauth: invalid StaticRules entry")
			}
		}
		g.policy.Store(&policySnapshot{version: "v1", rules: slices.Clone(opts.StaticRules)})
	}

	switch {
	case opts.JWTPublicKeyFile != "":
		if _, err := g.ReloadKeys(); err != nil {
			return nil, err
		}
	case len(opts.JWTPublicKeyData) > 0:
		v, err := parseTokenVerifier(opts.JWTPublicKeyData, g.issuer, g.audience, g.defaultKid)
		if err != nil {
			return nil, err
		}
		g.verifier.Store(v)
	default:
		return nil, errors.New("gwauth: JWTPublicKeyFile or JWTPublicKeyData is required")
	}

	if g.mtlsFiles != nil {
		if _, err := g.ReloadTLS(); err != nil {
			return nil, err
		}
	}

	if g.tracer == nil {
		tp, err := newTracerProvider(ctx, opts.ServiceName)
		if err != nil {
			return nil, err
		}
		g.ownedTP = tp
		g.tracer = tp.Tracer(opts.ServiceName)
	}
	return g, nil
}

// Close flushes and shuts down the OpenTelemetry TracerProvider created by New.
func (g *Guard) Close(ctx context.Context) error {
	if g.ownedTP != nil {
		return g.ownedTP.Shutdown(ctx)
	}
	return nil
}

// Logger returns the structured JSON logger configured on the Guard.
func (g *Guard) Logger() *slog.Logger { return g.logger }

// ServiceName returns the configured service name.
func (g *Guard) ServiceName() string { return g.serviceName }

// PermissionMetaKey returns "<MetaPrefix>/permission".
func (g *Guard) PermissionMetaKey() string { return g.metaPrefix + "/permission" }

// RetryMetaKey returns "<MetaPrefix>/retry".
func (g *Guard) RetryMetaKey() string { return g.metaPrefix + "/retry" }

type reloadFailure struct {
	unreadable bool
	err        error
	digest     [32]byte
}

func (e *reloadFailure) Error() string { return e.err.Error() }
func (e *reloadFailure) Unwrap() error { return e.err }

func hashInputs(parts ...[]byte) [32]byte {
	h := sha256.New()
	for _, p := range parts {
		var lenBuf [8]byte
		n := uint64(len(p))
		for i := range 8 {
			lenBuf[i] = byte(n >> (8 * i))
		}
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write(p)
	}
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

// Public revision encoding is pinned by testdata/reload.json. Keep this
// implementation self-contained for services that copy only gwauth.go.
func frame(buf []byte, data []byte) []byte {
	return append(binary.BigEndian.AppendUint32(buf, uint32(len(data))), data...)
}

func publicID(buf []byte) string {
	sum := sha256.Sum256(buf)
	return "p-" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:]))
}

// tlsRevision is computed only from the validated public chain and trust roots.
func tlsRevision(chain [][]byte, roots []*pem.Block) string {
	buf := frame(nil, []byte("tls"))
	for _, der := range chain {
		buf = frame(frame(buf, []byte("cert")), der)
	}
	ordered := make([][]byte, len(roots))
	for i, root := range roots {
		ordered[i] = root.Bytes
	}
	slices.SortFunc(ordered, bytes.Compare)
	for _, der := range slices.CompactFunc(ordered, bytes.Equal) {
		buf = frame(frame(buf, []byte("ca")), der)
	}
	return publicID(buf)
}

// keysRevision identifies the accepted verification set, including algorithm
// pins, independent of source format, JSON property order or list order.
func keysRevision(keys []pinnedKey) string {
	records := make([][]byte, 0, len(keys))
	for _, k := range keys {
		der, err := x509.MarshalPKIXPublicKey(k.key)
		if err != nil {
			return "unavailable"
		}
		record := frame(frame(nil, []byte(k.kid)), []byte(k.alg))
		records = append(records, frame(record, der))
	}
	slices.SortFunc(records, bytes.Compare)
	buf := frame(nil, []byte("jwtkeys"))
	for _, record := range records {
		buf = frame(buf, record)
	}
	return publicID(buf)
}

// ReaderStatus is a copy of the latest evidence from a live configuration reader.
type ReaderStatus struct {
	Revision, Origin    string
	Applied, Checked    time.Time
	Success             bool
	Reloads, Rejections uint64
}

type readerState struct {
	mu       sync.Mutex
	status   ReaderStatus
	rejected [32]byte
}

var releaseID = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$`)

func safeVersion(version string) string {
	if !releaseID.MatchString(version) {
		return "unavailable"
	}
	return version
}

func (r *readerState) snapshot() ReaderStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status
}

func (r *readerState) publish(revision string, commit func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	commit()
	s := &r.status
	if s.Origin == "" {
		s.Origin = "startup"
	} else {
		s.Origin = "reload"
		s.Reloads++
	}
	s.Revision = revision
	s.Applied = time.Now()
	s.Checked, s.Success = s.Applied, true
	r.rejected = [32]byte{}
}

func (r *readerState) checked(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := &r.status
	if err != nil {
		var failure *reloadFailure
		if !errors.As(err, &failure) || s.Success || failure.digest != r.rejected {
			s.Rejections++
		}
		if failure != nil {
			r.rejected = failure.digest
		}
	} else {
		r.rejected = [32]byte{}
	}
	s.Checked, s.Success = time.Now(), err == nil
}

// ConfigStatus omits static inputs and disabled readers. No file reads occur.
func (g *Guard) ConfigStatus() map[string]ReaderStatus {
	rows := make(map[string]ReaderStatus, 3)
	if g.permFile != "" {
		rows["policy"] = g.policyState.snapshot()
	}
	if g.pubKeyFile != "" {
		rows["jwtkeys"] = g.keyState.snapshot()
	}
	if g.mtlsFiles != nil {
		rows["tls"] = g.tlsState.snapshot()
	}
	return rows
}

// MetricsHandler serves the optional private mTLS listener. It never runs
// business middleware or registers an operation in a service catalog.
func (g *Guard) MetricsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if _, _, ok := g.CheckCaller(r.TLS, "metrics.read"); !ok {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		rows := g.ConfigStatus()
		for _, metric := range []string{"config_active_info", "config_last_applied_timestamp_seconds", "config_last_check_timestamp_seconds", "config_last_reload_success", "config_reload_total"} {
			kind := "gauge"
			if metric == "config_reload_total" {
				kind = "counter"
			}
			fmt.Fprintf(w, "# TYPE %s %s\n", metric, kind)
			for _, component := range []string{"policy", "jwtkeys", "tls"} {
				s, ok := rows[component]
				if !ok {
					continue
				}
				switch metric {
				case "config_active_info":
					fmt.Fprintf(w, "%s{component=%q,origin=%q,revision=%q} 1\n", metric, component, s.Origin, s.Revision)
				case "config_last_applied_timestamp_seconds":
					fmt.Fprintf(w, "%s{component=%q} %.9f\n", metric, component, float64(s.Applied.UnixNano())/float64(time.Second))
				case "config_last_check_timestamp_seconds":
					fmt.Fprintf(w, "%s{component=%q} %.9f\n", metric, component, float64(s.Checked.UnixNano())/float64(time.Second))
				case "config_last_reload_success":
					fmt.Fprintf(w, "%s{component=%q} %d\n", metric, component, boolByte(s.Success))
				case "config_reload_total":
					fmt.Fprintf(w, "%s{component=%q,result=\"success\"} %d\n", metric, component, s.Reloads)
					fmt.Fprintf(w, "%s{component=%q,result=\"rejected\"} %d\n", metric, component, s.Rejections)
				}
			}
		}
	})
}

func (g *Guard) logRejection(component, revision string, err error) {
	reason := "validation_failed"
	var failure *reloadFailure
	if errors.As(err, &failure) && failure.unreadable {
		reason = "file_read_failed"
	}
	g.logger.Error("reload rejected", "log_type", "event", "event", "reload_rejected", "component", component, "revision", revision, "reason", reason, "retained", true)
}

// Watch checks each enabled mount and emits one event per activation or
// distinct failure. A direct Reload before Watch may already have failed.
func (g *Guard) Watch(ctx context.Context) {
	type reader struct {
		component, event string
		state            *readerState
		check            func() (bool, error)
		reported         uint64
	}
	var readers []reader
	if g.permFile != "" {
		readers = append(readers, reader{"policy", "policy_loaded", &g.policyState, func() (bool, error) { _, changed, err := g.ReloadPermissions(); return changed, err }, 0})
	}
	if g.pubKeyFile != "" {
		readers = append(readers, reader{"jwtkeys", "jwt_keys_loaded", &g.keyState, g.ReloadKeys, 0})
	}
	if g.mtlsFiles != nil {
		readers = append(readers, reader{"tls", "tls_loaded", &g.tlsState, g.ReloadTLS, 0})
	}
	log := g.logger.With("log_type", "event")
	loaded := func(r *reader, s ReaderStatus) {
		fields := []any{"event", r.event, "component", r.component, "origin", s.Origin, "revision", s.Revision}
		if r.component == "policy" {
			fields = append(fields, "policy_version", s.Revision)
		}
		log.Info("configuration loaded", fields...)
	}
	for i := range readers {
		loaded(&readers[i], readers[i].state.snapshot())
	}
	ticker := time.NewTicker(g.watchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for i := range readers {
				r := &readers[i]
				changed, err := r.check()
				s := r.state.snapshot()
				if err != nil && s.Rejections != r.reported {
					g.logRejection(r.component, s.Revision, err)
					r.reported = s.Rejections
				} else if changed {
					loaded(r, s)
				}
			}
		}
	}
}

// ResolvedPermissions contains only the named receiver's caller rules.
// Only the Gateway uses local Roles or the selected tenant's action sets.
type ResolvedPermissions struct {
	Version       string
	Rules         []CallerRule
	Roles         map[string][]string
	GroupActions  map[string]map[string]bool
	ClientActions map[string]map[string]bool
}

// Keep presence information so a valid field cannot mask a null or empty sibling.
type permissionBinding struct {
	Action yaml.Node `yaml:"action"`
	Roles  yaml.Node `yaml:"roles"`
}

func bindingName(n yaml.Node) (string, bool) {
	var name string
	if n.ShortTag() != "!!str" || n.Decode(&name) != nil || !validPolicyName(name) {
		return "", false
	}
	return name, true
}

func (b permissionBinding) actions(roles map[string][]string, allowSystem bool) ([]string, error) {
	if b.Action.Kind == 0 && b.Roles.Kind == 0 {
		return nil, errors.New("expected an action or roles")
	}
	var actions []string
	if b.Action.Kind != 0 {
		action, ok := bindingName(b.Action)
		if !ok || (!allowSystem && isReservedRolePermission(action)) {
			return nil, errors.New("invalid or reserved action")
		}
		actions = append(actions, action)
	}
	if b.Roles.Kind != 0 {
		var names []yaml.Node
		if b.Roles.Decode(&names) != nil || len(names) == 0 {
			return nil, errors.New("expected a nonempty role list")
		}
		for _, name := range names {
			role, ok := bindingName(name)
			if !ok {
				return nil, errors.New("invalid role reference")
			}
			grants, ok := roles[role]
			if !ok {
				return nil, errors.New("unknown role")
			}
			actions = append(actions, grants...)
		}
	}
	return actions, nil
}

type tenantBindings map[string]map[string]yaml.Node

// A bare list is the original role-only syntax for AD groups and applications.
func identityBinding(n yaml.Node) (permissionBinding, error) {
	if n.ShortTag() == "!!seq" {
		return permissionBinding{Roles: n}, nil
	}
	// Node.Decode does not inherit the document decoder's KnownFields setting.
	var fields map[string]yaml.Node
	if n.Decode(&fields) != nil {
		return permissionBinding{}, errors.New("expected a binding or role list")
	}
	for key := range fields {
		if key != "action" && key != "roles" {
			return permissionBinding{}, errors.New("unknown binding field")
		}
	}
	return permissionBinding{Action: fields["action"], Roles: fields["roles"]}, nil
}

func (bindings tenantBindings) resolve(tenant string, roles map[string][]string, validKey func(string) bool) (map[string]map[string]bool, error) {
	var result map[string]map[string]bool
	for tid, entries := range bindings {
		if !validKey(tid) || entries == nil {
			return nil, errors.New("invalid tenant or mapping")
		}
		if tid == tenant {
			// A configured empty map revokes all grants, distinct from an absent tenant.
			result = make(map[string]map[string]bool, len(entries))
		}
		for id, node := range entries {
			if !validKey(id) {
				return nil, errors.New("invalid identity key")
			}
			binding, err := identityBinding(node)
			if err != nil {
				return nil, err
			}
			actions, err := binding.actions(roles, false)
			if err != nil {
				return nil, err
			}
			if tid == tenant {
				set := make(map[string]bool, len(actions))
				for _, action := range actions {
					set[action] = true
				}
				result[id] = set
			}
		}
	}
	return result, nil
}

// ResolvePermissions validates the entire shared policy before returning a
// receiver-specific view. Pass a tenant only for a Gateway using Entra.
func ResolvePermissions(raw []byte, receiver, tenant string) (*ResolvedPermissions, error) {
	// The YAML decoder silently drops null items from slices of strings and
	// structs. Preserve those items so [null] cannot look like a revocation.
	var doc struct {
		Version  string
		Roles    map[string][]yaml.Node
		Services map[string][]*struct {
			Caller  string
			Mode    yaml.Node
			Binding permissionBinding `yaml:",inline"`
		}
		EntraGroupRoles  tenantBindings `yaml:"entraGroupRoles"`
		EntraClientRoles tenantBindings `yaml:"entraClientRoles"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if dec.Decode(&doc) != nil || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("expected one valid YAML permissions document")
	}
	if !validPolicyName(receiver) || strings.TrimSpace(doc.Version) == "" || doc.Services == nil {
		return nil, errors.New("expected a receiver, version and services map")
	}
	if tenant != "" && receiver != "gateway" {
		return nil, errors.New("only the Gateway can select an Entra tenant")
	}
	roles := make(map[string][]string, len(doc.Roles))
	for role, names := range doc.Roles {
		if !validPolicyName(role) || names == nil {
			return nil, errors.New("each role needs a valid name and permission list")
		}
		actions := make([]string, len(names))
		for i, name := range names {
			action, ok := bindingName(name)
			if !ok || isReservedRolePermission(action) {
				return nil, errors.New("invalid or reserved permission in role")
			}
			actions[i] = action
		}
		roles[role] = actions
	}

	out := &ResolvedPermissions{Version: doc.Version}
	seen := make(map[CallerRule]bool)
	for name, rules := range doc.Services {
		if !validPolicyName(name) || rules == nil {
			return nil, errors.New("each service needs a valid name and rule list")
		}
		modes := make(map[string]string)
		for _, rule := range rules {
			if rule == nil || !validPolicyName(rule.Caller) {
				return nil, errors.New("expected an exact caller")
			}
			caller := CallerRule{Caller: rule.Caller}
			if rule.Mode.Kind != 0 {
				mode, ok := bindingName(rule.Mode)
				if !ok {
					return nil, errors.New("invalid caller mode")
				}
				if mode != ModeUser {
					caller.Mode = mode
				}
			}
			if err := checkRuleMode(caller, modes); err != nil {
				return nil, err
			}
			actions, err := rule.Binding.actions(roles, true)
			if err != nil {
				return nil, fmt.Errorf("caller binding: %w", err)
			}
			if name == receiver {
				for _, action := range actions {
					r := caller
					r.Action = action
					if !seen[r] {
						out.Rules = append(out.Rules, r)
						seen[r] = true
					}
				}
			}
		}
	}
	var err error
	out.GroupActions, err = doc.EntraGroupRoles.resolve(tenant, roles, validPolicyGroup)
	if err != nil {
		return nil, fmt.Errorf("entraGroupRoles: %w", err)
	}
	if tenant != "" && out.GroupActions == nil {
		return nil, errors.New("missing group map for configured tenant")
	}
	out.ClientActions, err = doc.EntraClientRoles.resolve(tenant, roles, entraID.MatchString)
	if err != nil {
		return nil, fmt.Errorf("entraClientRoles: %w", err)
	}
	if receiver == "gateway" && tenant == "" {
		out.Roles = roles
	}
	return out, nil
}

// ReloadPermissions reads and strictly validates PermissionsFile (matching
// Gateway policy.Reload rules), atomically publishing the new snapshot on
// success or preserving the prior snapshot on error.
func (g *Guard) ReloadPermissions() (version string, changed bool, err error) {
	if g.permFile == "" {
		return "", false, errors.New("gwauth: PermissionsFile is not configured")
	}
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()
	defer func() {
		if !changed {
			g.policyState.checked(err)
		}
	}()

	raw, err := os.ReadFile(g.permFile)
	if err != nil {
		return "", false, &reloadFailure{unreadable: true, err: errors.New("gwauth: permissions file unreadable"), digest: hashInputs([]byte("io-err"))}
	}
	if prev := g.policy.Load(); prev != nil && bytes.Equal(prev.raw, raw) {
		return prev.version, false, nil
	}
	doc, err := ResolvePermissions(raw, g.serviceName, "")
	if err != nil {
		return "", false, &reloadFailure{err: fmt.Errorf("gwauth: %w", err), digest: hashInputs(raw)}
	}
	next := &policySnapshot{version: doc.Version, rules: doc.Rules, raw: raw}
	revision := safeVersion(doc.Version)
	if prev := g.policy.Load(); prev != nil && prev.version == doc.Version {
		revision = "unavailable"
	}
	g.policyState.publish(revision, func() { g.policy.Store(next) })
	return doc.Version, true, nil
}

// ReloadKeys reads and validates JWTPublicKeyFile (PEM or JWKS), atomically
// swapping the active verifier only when the updated key set is valid.
func (g *Guard) ReloadKeys() (changed bool, err error) {
	if g.pubKeyFile == "" {
		return false, errors.New("gwauth: JWTPublicKeyFile is not configured")
	}
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()
	defer func() {
		if !changed {
			g.keyState.checked(err)
		}
	}()

	raw, err := os.ReadFile(g.pubKeyFile)
	if err != nil {
		return false, &reloadFailure{unreadable: true, err: errors.New("gwauth: JWT key file unreadable"), digest: hashInputs([]byte("io-err"))}
	}
	if prev := g.verifier.Load(); prev != nil && bytes.Equal(prev.raw, raw) {
		return false, nil
	}
	v, err := parseTokenVerifier(raw, g.issuer, g.audience, g.defaultKid)
	if err != nil {
		return false, &reloadFailure{err: err, digest: hashInputs(raw)}
	}
	revision := keysRevision(v.keys)
	if g.verifier.Load() != nil && g.keyState.snapshot().Revision == revision {
		g.verifier.Store(v)
		return false, nil
	}
	g.keyState.publish(revision, func() { g.verifier.Store(v) })
	return true, nil
}

// ReloadTLS reads and validates Options.MTLS (server certificate, private key,
// and client CA bundle), verifying serverAuth EKU, chain trust, and expiry
// before atomically activating the new TLS snapshot.
func (g *Guard) ReloadTLS() (changed bool, err error) {
	if g.mtlsFiles == nil {
		return false, errors.New("gwauth: MTLS files are not configured")
	}
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()
	defer func() {
		if !changed {
			g.tlsState.checked(err)
		}
	}()

	certRaw, err1 := os.ReadFile(g.mtlsFiles.CertFile)
	keyRaw, err2 := os.ReadFile(g.mtlsFiles.KeyFile)
	caRaw, err3 := os.ReadFile(g.mtlsFiles.CAFile)
	if err1 != nil || err2 != nil || err3 != nil {
		tag := []byte{boolByte(err1 != nil), boolByte(err2 != nil), boolByte(err3 != nil)}
		return false, &reloadFailure{unreadable: true, err: errors.New("gwauth: mTLS file unreadable"), digest: hashInputs(tag, certRaw, keyRaw, caRaw)}
	}
	if prev := g.tlsSnap.Load(); prev != nil &&
		bytes.Equal(prev.certRaw, certRaw) &&
		bytes.Equal(prev.keyRaw, keyRaw) &&
		bytes.Equal(prev.caRaw, caRaw) {
		return false, nil
	}
	snap, err := parseTLSSnapshot(certRaw, keyRaw, caRaw, g.mtlsFiles.ExpectedDNS, time.Now())
	if err != nil {
		return false, &reloadFailure{err: err, digest: hashInputs(certRaw, keyRaw, caRaw)}
	}
	g.tlsState.publish(snap.revision, func() { g.tlsSnap.Store(snap) })
	return true, nil
}

func boolByte(v bool) byte {
	if v {
		return 1
	}
	return 0
}

func decodeStrictPEMBlocks(raw []byte, expectedTypes ...string) ([]*pem.Block, error) {
	rest := bytes.TrimSpace(raw)
	if len(rest) == 0 {
		return nil, errors.New("gwauth: empty PEM bundle")
	}
	var blocks []*pem.Block
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, errors.New("gwauth: unexpected non-PEM content")
		}
		nl := bytes.IndexByte(rest, '\n')
		if nl < 0 {
			return nil, errors.New("gwauth: malformed PEM header")
		}
		hdr := bytes.TrimSuffix(rest[:nl], []byte("\r"))
		if len(hdr) <= len("-----BEGIN -----") || !bytes.HasSuffix(hdr, []byte("-----")) {
			return nil, errors.New("gwauth: malformed PEM header")
		}
		label := string(hdr[len("-----BEGIN ") : len(hdr)-len("-----")])
		if strings.Contains(label, "-----") || (len(expectedTypes) > 0 && !slices.Contains(expectedTypes, label)) {
			return nil, errors.New("gwauth: unexpected PEM block type")
		}
		endMarker := []byte("\n-----END " + label + "-----")
		endRel := bytes.Index(rest[nl:], endMarker)
		if endRel < 0 || bytes.Contains(rest[nl:nl+endRel], []byte("-----BEGIN ")) {
			return nil, errors.New("gwauth: malformed or nested PEM block")
		}
		markerEnd := nl + endRel + len(endMarker)
		nextPos := markerEnd
		if nextPos < len(rest) {
			if rest[nextPos] == '\r' {
				nextPos++
			}
			if nextPos < len(rest) {
				if rest[nextPos] != '\n' {
					return nil, errors.New("gwauth: malformed PEM footer")
				}
				nextPos++
			}
		}
		block, rem := pem.Decode(rest[:markerEnd])
		if block == nil || block.Type != label || len(bytes.TrimSpace(rem)) != 0 {
			return nil, errors.New("gwauth: corrupted PEM block")
		}
		blocks = append(blocks, block)
		rest = bytes.TrimSpace(rest[nextPos:])
	}
	return blocks, nil
}

func parseTLSSnapshot(certRaw, keyRaw, caRaw []byte, expectedDNS []string, now time.Time) (*tlsSnapshot, error) {
	if _, err := decodeStrictPEMBlocks(certRaw, "CERTIFICATE"); err != nil {
		return nil, errors.New("gwauth: invalid certificate chain PEM")
	}
	if keyBlocks, err := decodeStrictPEMBlocks(keyRaw, "PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY"); err != nil || len(keyBlocks) != 1 {
		return nil, errors.New("gwauth: invalid private key PEM")
	}
	pair, err := tls.X509KeyPair(certRaw, keyRaw)
	if err != nil || len(pair.Certificate) == 0 {
		return nil, errors.New("gwauth: invalid certificate or private key")
	}
	intermediates := x509.NewCertPool()
	var leaf *x509.Certificate
	var expires time.Time
	for i, der := range pair.Certificate {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, errors.New("gwauth: malformed certificate in chain")
		}
		if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return nil, errors.New("gwauth: certificate expired or not yet valid")
		}
		if expires.IsZero() || cert.NotAfter.Before(expires) {
			expires = cert.NotAfter
		}
		if i == 0 {
			leaf = cert
		} else {
			intermediates.AddCert(cert)
		}
	}
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return nil, errors.New("gwauth: server certificate lacks serverAuth extended key usage")
	}
	for _, wantDNS := range expectedDNS {
		if !validExpectedDNS(wantDNS) || !slices.ContainsFunc(leaf.DNSNames, func(s string) bool { return strings.EqualFold(s, wantDNS) }) {
			return nil, fmt.Errorf("gwauth: server certificate lacks expected DNS SAN %q", wantDNS)
		}
	}
	pair.Leaf = leaf

	caBlocks, err := decodeStrictPEMBlocks(caRaw, "CERTIFICATE")
	if err != nil {
		return nil, errors.New("gwauth: invalid CA bundle PEM")
	}
	roots := x509.NewCertPool()
	for _, block := range caBlocks {
		caCert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !caCert.IsCA {
			return nil, errors.New("gwauth: invalid CA certificate")
		}
		if now.Before(caCert.NotBefore) || !now.Before(caCert.NotAfter) {
			return nil, errors.New("gwauth: CA certificate expired or not yet valid")
		}
		roots.AddCert(caCert)
	}

	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil || len(chains) == 0 {
		return nil, errors.New("gwauth: server certificate does not chain to CA bundle")
	}
	for _, cert := range chains[0] {
		if cert.NotAfter.Before(expires) {
			expires = cert.NotAfter
		}
	}
	return &tlsSnapshot{
		revision: tlsRevision(pair.Certificate, caBlocks),
		pair:     pair,
		roots:    roots,
		expires:  expires,
		certRaw:  slices.Clone(certRaw),
		keyRaw:   slices.Clone(keyRaw),
		caRaw:    slices.Clone(caRaw),
	}, nil
}

// TLSConfig returns a dynamic server *tls.Config backed by Options.MTLS that
// serves the latest validated certificate and verifies client certificates
// against the latest CA pool on every handshake with TLS session tickets disabled.
func (g *Guard) TLSConfig() *tls.Config {
	if g.mtlsFiles == nil && g.tlsSnap.Load() == nil {
		return nil
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS12,
		ClientAuth:             tls.RequireAndVerifyClientCert,
		SessionTicketsDisabled: true,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			snap := g.tlsSnap.Load()
			if snap == nil || !time.Now().Before(snap.expires) {
				return nil, errors.New("gwauth: server TLS identity unavailable or expired")
			}
			return &tls.Config{
				MinVersion:             tls.VersionTLS12,
				Certificates:           []tls.Certificate{snap.pair},
				ClientCAs:              snap.roots,
				ClientAuth:             tls.RequireAndVerifyClientCert,
				SessionTicketsDisabled: true,
			}, nil
		},
	}
}

func (g *Guard) policyVersion() string {
	if snap := g.policy.Load(); snap != nil {
		return snap.version
	}
	return ""
}

// CheckCaller checks whether the verified mTLS client certificate DNS SAN has an
// active rule granting action for this service.
func (g *Guard) CheckCaller(state *tls.ConnectionState, action string) (caller, version string, ok bool) {
	caller, version, mode, ok := g.resolveCaller(state, action)
	return caller, version, ok && (mode == ModeUser || action == CatalogReadAction)
}

// Resolve mode and permission from a single snapshot, including on reused
// connections. A certificate naming two configured principals is ambiguous.
func (g *Guard) resolveCaller(state *tls.ConnectionState, action string) (caller, version, mode string, ok bool) {
	snap := g.policy.Load()
	if snap == nil {
		return
	}
	version = snap.version
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return
	}
	for _, rule := range snap.rules {
		for _, dns := range state.VerifiedChains[0][0].DNSNames {
			if !strings.EqualFold(dns, rule.Caller) {
				continue
			}
			if caller != "" && !strings.EqualFold(caller, dns) {
				return "", version, "", false
			}
			caller, mode = dns, callerMode(rule.Mode)
			ok = ok || rule.Action == action
		}
	}
	return
}

// Workload calls cannot attach a delegated identity, including on discovery
// requests. An empty Authorization header is still present.
func containsAuthorization(h http.Header) bool {
	for name := range h {
		if strings.EqualFold(name, "Authorization") {
			return true
		}
	}
	return false
}

func (g *Guard) catalogCaller(state *tls.ConnectionState, h http.Header) (caller, version, mode string, ok bool) {
	caller, version, mode, ok = g.resolveCaller(state, CatalogReadAction)
	return caller, version, mode, ok && (mode != ModeWorkload || !containsAuthorization(h))
}

func (g *Guard) verifyPrincipal(h http.Header, permission, mode string, modes []string) (User, error) {
	if !slices.Contains(modes, mode) {
		return User{}, errors.New("caller mode not allowed")
	}
	if mode == ModeWorkload {
		if containsAuthorization(h) {
			return User{}, errors.New("workload cannot present a bearer token")
		}
		return User{}, nil
	}
	return g.VerifyToken(h, permission)
}

func withPrincipal(ctx context.Context, caller, mode string, user User, hdr http.Header) context.Context {
	ctx = context.WithValue(ctx, identityKey{}, Identity{Caller: caller, Mode: mode, User: user})
	if mode == ModeUser {
		ctx = context.WithValue(ctx, userCtxKey{}, user)
		ctx = context.WithValue(ctx, tokenCtxKey{}, bearerToken(hdr))
	}
	return ctx
}

func verifiedHeaders(state *tls.ConnectionState, hdr http.Header) http.Header {
	if state != nil && len(state.VerifiedChains) > 0 {
		return hdr
	}
	return nil
}

func peerCallerSAN(state *tls.ConnectionState) string {
	if state != nil && len(state.VerifiedChains) > 0 && len(state.VerifiedChains[0][0].DNSNames) > 0 {
		return state.VerifiedChains[0][0].DNSNames[0]
	}
	return ""
}

type accessRecord struct {
	traceID       string
	spanID        string
	caller        string
	mode          string
	protocol      string
	operation     string
	permission    string
	policyVersion string
	resourceType  string
	resourceID    string
	tenantID      string
	userID        string
	username      string
	decision      string
	outcome       string
	reason        string
	httpStatus    int
	mcpError      int
	durationMS    float64
}

func (g *Guard) logAccess(ctx context.Context, msg string, rec accessRecord) {
	if rec.policyVersion != "" {
		rec.policyVersion = safeVersion(rec.policyVersion)
	}
	if rec.reason == "" {
		switch rec.outcome {
		case "denied":
			rec.reason = "access_denied"
		case "error":
			rec.reason = "request_failed"
		}
	}
	attrs := []any{
		"log_type", "access", "event", "request_completed",
		"trace_id", rec.traceID, "span_id", rec.spanID,
		"caller", rec.caller, "target_service", "none", "target", "",
		"protocol", rec.protocol, "operation", rec.operation,
		"resource_type", rec.resourceType, "resource_id", rec.resourceID,
		"permission", rec.permission, "policy_version", rec.policyVersion,
		"tenant_id", rec.tenantID, "user_id", rec.userID, "username", rec.username,
		"decision", rec.decision, "outcome", rec.outcome,
	}
	if rec.mode != "" {
		attrs = append(attrs, "auth_mode", rec.mode)
	}
	if rec.reason != "" {
		attrs = append(attrs, "reason", rec.reason)
	}
	attrs = append(attrs, "http_status", rec.httpStatus)
	if rec.protocol == "MCP" {
		attrs = append(attrs, "mcp_error", rec.mcpError)
	}
	attrs = append(attrs, "retry_count", 0, "duration_ms", rec.durationMS)
	g.logger.InfoContext(ctx, msg, attrs...)
}

func finishSpan(span trace.Span, start time.Time, protocol, op, decision, outcome string) float64 {
	span.SetAttributes(
		attribute.String("protocol", protocol),
		attribute.String("operation", op),
		attribute.String("decision", decision),
		attribute.String("outcome", outcome),
	)
	if outcome == "error" {
		span.SetStatus(codes.Error, "request failed")
	}
	return float64(time.Since(start).Microseconds()) / 1000
}

// VerifyToken verifies the Authorization Bearer internal JWT against the pinned
// asymmetric keys, issuer, sole audience, strict exp (zero leeway, <=30s clock
// skew only on iat/nbf), required tid/sub, and permissions array membership.
func (g *Guard) VerifyToken(h http.Header, requiredPermission string) (User, error) {
	v := g.verifier.Load()
	if v == nil {
		return User{}, errors.New("no verification keys loaded")
	}
	raw := bearerToken(h)
	if raw == "" || requiredPermission == "" {
		return User{}, errors.New("missing token")
	}
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256, jose.EdDSA, jose.RS256})
	if err != nil || len(tok.Headers) != 1 {
		return User{}, errors.New("invalid token")
	}
	hdr := tok.Headers[0]
	var std jwt.Claims
	var custom struct {
		Tenant      string   `json:"tid"`
		Username    string   `json:"preferred_username"`
		Permissions []string `json:"permissions"`
	}
	verified := false
	for _, k := range v.keys {
		if string(k.alg) != hdr.Algorithm {
			continue
		}
		if k.kid != "" && k.kid != hdr.KeyID {
			continue
		}
		if tok.Claims(k.key, &std, &custom) == nil {
			verified = true
			break
		}
	}
	if !verified {
		return User{}, errors.New("signature verification failed")
	}
	now := time.Now()
	if std.Issuer != v.issuer || len(std.Audience) != 1 || std.Audience[0] != v.audience || std.Subject == "" || custom.Tenant == "" {
		return User{}, errors.New("invalid required claims")
	}
	// Always reject at or after exp; allow <= 30s clock skew only on future iat/nbf.
	if std.IssuedAt == nil || std.Expiry == nil || !now.Before(std.Expiry.Time()) || std.IssuedAt.Time().After(now.Add(30*time.Second)) {
		return User{}, errors.New("token expired or invalid issue time")
	}
	if std.NotBefore != nil && std.NotBefore.Time().After(now.Add(30*time.Second)) {
		return User{}, errors.New("token not yet valid")
	}
	if !slices.Contains(custom.Permissions, requiredPermission) {
		return User{}, errors.New("permission not granted")
	}
	return User{
		Tenant:      custom.Tenant,
		ID:          std.Subject,
		Username:    custom.Username,
		Permissions: slices.Clone(custom.Permissions),
	}, nil
}

func extractPatternPlaceholders(pattern string) []string {
	idx := strings.IndexByte(pattern, '/')
	if idx < 0 {
		return nil
	}
	var out []string
	for _, seg := range strings.Split(pattern[idx:], "/") {
		if len(seg) > 2 && seg[0] == '{' && seg[len(seg)-1] == '}' {
			name := strings.TrimSuffix(seg[1:len(seg)-1], "...")
			if name == "" || name == "$" || strings.ContainsAny(name, " /{}\t\n\r*") {
				continue
			}
			if !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	return out
}

// Require decorates any standard http.Handler with mTLS caller authorization,
// internal JWT permissions verification, OpenTelemetry W3C child-span tracing
// (continued only after mTLS verification), and structured JSON access logging.
func (g *Guard) Require(op, permission, resourceParam string, next http.Handler) http.Handler {
	placeholders := extractPatternPlaceholders(op)
	if resourceParam != "" && !slices.Contains(placeholders, resourceParam) {
		placeholders = append(placeholders, resourceParam)
	}
	return g.requireWithPlaceholders(op, permission, resourceParam, placeholders, []string{ModeUser}, next)
}

func (g *Guard) requireWithPlaceholders(op, permission, resourceParam string, placeholders, modes []string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		spanCtx, span, traceID, spanID := g.StartServerSpan(r.Context(), verifiedHeaders(r.TLS, r.Header), op)
		defer span.End()

		caller, polVer, mode, ok := g.resolveCaller(r.TLS, permission)
		if !ok {
			WriteProblem(w, traceID, http.StatusForbidden, "ACCESS_DENIED", "Access denied.")
			dur := finishSpan(span, start, "REST", op, "deny", "denied")
			g.logAccess(spanCtx, "request denied", accessRecord{
				traceID: traceID, spanID: spanID, caller: peerCallerSAN(r.TLS),
				protocol: "REST", operation: op, permission: permission, policyVersion: polVer, mode: mode,
				decision: "deny", outcome: "denied", reason: "caller_denied",
				httpStatus: http.StatusForbidden, durationMS: dur,
			})
			return
		}

		user, err := g.verifyPrincipal(r.Header, permission, mode, modes)
		if err != nil {
			WriteProblem(w, traceID, http.StatusForbidden, "ACCESS_DENIED", "Access denied.")
			dur := finishSpan(span, start, "REST", op, "deny", "denied")
			g.logAccess(spanCtx, "request denied", accessRecord{
				traceID: traceID, spanID: spanID, caller: caller,
				protocol: "REST", operation: op, permission: permission, policyVersion: polVer, mode: mode,
				decision: "deny", outcome: "denied", reason: "invalid_scope",
				httpStatus: http.StatusForbidden, durationMS: dur,
			})
			return
		}

		checkNames := placeholders
		if r.Pattern != "" {
			for _, p := range extractPatternPlaceholders(r.Pattern) {
				if !slices.Contains(checkNames, p) {
					checkNames = append(slices.Clone(checkNames), p)
				}
			}
		}
		for _, name := range checkNames {
			if !validResourceID(r.PathValue(name)) {
				WriteProblem(w, traceID, http.StatusBadRequest, "INVALID_REQUEST", "Invalid resource.")
				dur := finishSpan(span, start, "REST", op, "deny", "denied")
				g.logAccess(spanCtx, "request denied", accessRecord{
					traceID: traceID, spanID: spanID, caller: caller,
					protocol: "REST", operation: op, permission: permission, policyVersion: polVer, mode: mode,
					tenantID: user.Tenant, userID: user.ID, username: user.Username,
					decision: "deny", outcome: "denied", reason: "invalid_resource",
					httpStatus: http.StatusBadRequest, durationMS: dur,
				})
				return
			}
		}

		var resourceID, logResType, logResID string
		if resourceParam != "" {
			cand := r.PathValue(resourceParam)
			if !validResourceID(cand) {
				WriteProblem(w, traceID, http.StatusBadRequest, "INVALID_REQUEST", "Invalid resource.")
				dur := finishSpan(span, start, "REST", op, "deny", "denied")
				g.logAccess(spanCtx, "request denied", accessRecord{
					traceID: traceID, spanID: spanID, caller: caller,
					protocol: "REST", operation: op, permission: permission, policyVersion: polVer, mode: mode,
					tenantID: user.Tenant, userID: user.ID, username: user.Username,
					decision: "deny", outcome: "denied", reason: "invalid_resource",
					httpStatus: http.StatusBadRequest, durationMS: dur,
				})
				return
			}
			resourceID = cand
			logResType, logResID = sanitizeLogResource(resourceParam, resourceID)
		}

		w.Header().Set("X-Trace-Id", traceID)
		reqCtx := withPrincipal(spanCtx, caller, mode, user, r.Header)
		reqCtx = context.WithValue(reqCtx, traceIDCtxKey{}, traceID)
		reqCtx = context.WithValue(reqCtx, spanIDCtxKey{}, spanID)
		if resourceID != "" {
			reqCtx = context.WithValue(reqCtx, resourceIDCtxKey{}, resourceID)
		}

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			if p := recover(); p != nil {
				if p == http.ErrAbortHandler {
					dur := finishSpan(span, start, "REST", op, "allow", "error")
					g.logAccess(reqCtx, "request completed", accessRecord{
						traceID: traceID, spanID: spanID, caller: caller,
						protocol: "REST", operation: op, permission: permission, policyVersion: polVer, mode: mode,
						resourceType: logResType, resourceID: logResID,
						tenantID: user.Tenant, userID: user.ID, username: user.Username,
						decision: "allow", outcome: "error", reason: "aborted",
						httpStatus: rec.status, durationMS: dur,
					})
					panic(http.ErrAbortHandler)
				}
				alreadyCommitted := rec.wroteHeader
				if !alreadyCommitted {
					WriteProblem(rec, traceID, http.StatusInternalServerError, "INTERNAL", "Internal server error.")
				}
				dur := finishSpan(span, start, "REST", op, "allow", "error")
				g.logAccess(reqCtx, "request completed", accessRecord{
					traceID: traceID, spanID: spanID, caller: caller,
					protocol: "REST", operation: op, permission: permission, policyVersion: polVer, mode: mode,
					resourceType: logResType, resourceID: logResID,
					tenantID: user.Tenant, userID: user.ID, username: user.Username,
					decision: "allow", outcome: "error", reason: "handler_panic",
					httpStatus: rec.status, durationMS: dur,
				})
				if alreadyCommitted {
					panic(http.ErrAbortHandler)
				}
				return
			}
			decision := "allow"
			outcome, reason := rec.outcome(reqCtx)
			if rec.status == http.StatusForbidden {
				decision, outcome, reason = "deny", "denied", "handler_forbidden"
			}
			dur := finishSpan(span, start, "REST", op, decision, outcome)
			g.logAccess(reqCtx, "request completed", accessRecord{
				traceID: traceID, spanID: spanID, caller: caller,
				protocol: "REST", operation: op, permission: permission, policyVersion: polVer, mode: mode,
				resourceType: logResType, resourceID: logResID,
				tenantID: user.Tenant, userID: user.ID, username: user.Username,
				decision: decision, outcome: outcome, reason: reason, httpStatus: rec.status, durationMS: dur,
			})
		}()

		next.ServeHTTP(rec, r.WithContext(reqCtx))
	})
}

// RequireFunc is a convenience wrapper around Require for http.HandlerFunc.
func (g *Guard) RequireFunc(op, permission, resourceParam string, next http.HandlerFunc) http.Handler {
	return g.Require(op, permission, resourceParam, next)
}

// CatalogOnly wraps discovery endpoints such as GET /openapi.json with mTLS
// catalog.read verification, post-mTLS W3C traceparent continuation, and access logging.
func (g *Guard) CatalogOnly(op string, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		spanCtx, span, traceID, spanID := g.StartServerSpan(r.Context(), verifiedHeaders(r.TLS, r.Header), op)
		defer span.End()

		caller, polVer, mode, ok := g.catalogCaller(r.TLS, r.Header)
		if !ok {
			WriteProblem(w, traceID, http.StatusForbidden, "ACCESS_DENIED", "Access denied.")
			dur := finishSpan(span, start, "REST", op, "deny", "denied")
			g.logAccess(spanCtx, "request denied", accessRecord{
				traceID: traceID, spanID: spanID, caller: peerCallerSAN(r.TLS),
				protocol: "REST", operation: op, permission: CatalogReadAction, policyVersion: polVer, mode: mode,
				decision: "deny", outcome: "denied", reason: "caller_denied",
				httpStatus: http.StatusForbidden, durationMS: dur,
			})
			return
		}
		w.Header().Set("X-Trace-Id", traceID)
		reqCtx := context.WithValue(spanCtx, traceIDCtxKey{}, traceID)
		reqCtx = context.WithValue(reqCtx, spanIDCtxKey{}, spanID)
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			p := recover()
			outcome, reason := rec.outcome(reqCtx)
			if p != nil {
				outcome, reason = "error", "handler_panic"
				if p == http.ErrAbortHandler {
					reason = "aborted"
				}
				if !rec.wroteHeader {
					rec.status = 0
				}
			}
			dur := finishSpan(span, start, "REST", op, "allow", outcome)
			g.logAccess(reqCtx, "request completed", accessRecord{
				traceID: traceID, spanID: spanID, caller: caller,
				protocol: "REST", operation: op, permission: CatalogReadAction, policyVersion: polVer, mode: mode,
				decision: "allow", outcome: outcome, reason: reason, httpStatus: rec.status, durationMS: dur,
			})
			if p != nil {
				panic(p)
			}
		}()
		next(rec, r.WithContext(reqCtx))
	})
}

// RESTRoute describes a single REST operation registered via RESTRegistry.
type RESTRoute struct {
	Method        string
	Path          string
	ID            string
	Permission    string
	ResourceParam string
	Expose        bool
	AuthModes     []string
	Retry         RetryPolicy
}

// RESTRegistry binds REST handlers, Guard.Require middleware, and OpenAPI 3.1
// metadata from a single source of truth so TestPermissionMetadata can verify
// live registrations against GET /openapi.json.
type RESTRegistry struct {
	guard      *Guard
	apiVersion string
	mux        *http.ServeMux
	mu         sync.RWMutex
	routes     []RESTRoute
	seenOps    map[string]bool
	seenIDs    map[string]string
}

// NewRESTRegistry creates a single-source-of-truth REST route and OpenAPI registry.
func (g *Guard) NewRESTRegistry(apiVersion string) *RESTRegistry {
	if apiVersion == "" {
		apiVersion = "1.0.0"
	}
	return &RESTRegistry{
		guard:      g,
		apiVersion: apiVersion,
		mux:        http.NewServeMux(),
		seenOps:    make(map[string]bool),
		seenIDs:    make(map[string]string),
	}
}

type registeredRESTHandler struct {
	method string
	http.Handler
}

func validRESTMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete,
		http.MethodPatch, http.MethodHead, http.MethodOptions, http.MethodTrace, "QUERY":
		return true
	default:
		return false
	}
}

func validRESTRetry(method string, p RetryPolicy) bool {
	if !p.Allowed {
		return p.MaxRetries == 0
	}
	return method == http.MethodGet && p.MaxRetries >= 1 && p.MaxRetries <= 3
}

func parseRESTPlaceholders(p string) ([]string, bool) {
	var out []string
	seen := make(map[string]bool)
	for _, seg := range strings.Split(p, "/") {
		if strings.HasPrefix(seg, "{") || strings.HasSuffix(seg, "}") {
			if !strings.HasPrefix(seg, "{") || !strings.HasSuffix(seg, "}") {
				return nil, false
			}
			name := seg[1 : len(seg)-1]
			if name == "" || strings.ContainsAny(name, " /{}\t\n\r*") || seen[name] {
				return nil, false
			}
			seen[name] = true
			out = append(out, name)
		}
	}
	return out, true
}

// Handle registers a canonical REST route, wraps handler with Guard.Require, and
// publishes its x-permission and x-retry metadata in GET /openapi.json.
// Panics at startup if the route declaration violates canonical path, method,
// permission, operationId, retry, or resourceParam invariants.
func (r *RESTRegistry) Handle(route RESTRoute, handler http.HandlerFunc) {
	op := route.Method + " " + route.Path
	route.AuthModes = checkedModes(route.AuthModes)
	if route.Expose && !slices.Contains(route.AuthModes, ModeUser) {
		panic("gwauth: workload-only operations cannot be exposed")
	}
	if handler == nil {
		panic(fmt.Sprintf("gwauth: nil handler for %s", op))
	}
	if !validRESTMethod(route.Method) {
		panic(fmt.Sprintf("gwauth: invalid HTTP method %q for %s", route.Method, route.Path))
	}
	if !isCanonicalRESTPath(route.Path) || route.Path == "/openapi.json" || route.Path == "/healthz" || route.Path == "/readyz" {
		panic(fmt.Sprintf("gwauth: non-canonical or reserved REST path %q for %s", route.Path, op))
	}
	placeholders, ok := parseRESTPlaceholders(route.Path)
	if !ok {
		panic(fmt.Sprintf("gwauth: invalid path placeholder in %s", op))
	}
	if !validPolicyName(route.ID) || route.ID == "read_openapi" {
		panic(fmt.Sprintf("gwauth: invalid or reserved operationId %q for %s", route.ID, op))
	}
	if !validBusinessPermission(route.Permission) {
		panic(fmt.Sprintf("gwauth: invalid or reserved permission %q for %s", route.Permission, op))
	}
	if !validRESTRetry(route.Method, route.Retry) {
		panic(fmt.Sprintf("gwauth: invalid retry policy %+v for %s", route.Retry, op))
	}
	if route.ResourceParam != "" && !slices.Contains(placeholders, route.ResourceParam) {
		panic(fmt.Sprintf("gwauth: resourceParam %q not present in path %s", route.ResourceParam, op))
	}

	muxPattern := op
	if route.Path == "/" {
		muxPattern = route.Method + " /{$}"
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seenOps[op] {
		panic(fmt.Sprintf("gwauth: duplicate REST route %s", op))
	}
	if prev, dup := r.seenIDs[route.ID]; dup {
		panic(fmt.Sprintf("gwauth: duplicate operationId %q across %s and %s", route.ID, prev, op))
	}
	r.mux.Handle(muxPattern, registeredRESTHandler{
		method:  route.Method,
		Handler: r.guard.requireWithPlaceholders(op, route.Permission, route.ResourceParam, placeholders, route.AuthModes, handler),
	})
	r.seenOps[op] = true
	r.seenIDs[route.ID] = op
	r.routes = append(r.routes, route)
}

// Routes returns a snapshot of all registered REST business routes.
func (r *RESTRegistry) Routes() []RESTRoute {
	r.mu.RLock()
	defer r.mu.RUnlock()
	routes := slices.Clone(r.routes)
	for i := range routes {
		routes[i].AuthModes = slices.Clone(routes[i].AuthModes)
	}
	return routes
}

// OpenAPI renders the resolved OpenAPI 3.1 JSON document for registered routes.
func (r *RESTRegistry) OpenAPI() []byte {
	routes := r.Routes()
	paths := map[string]map[string]any{
		"/openapi.json": {
			"get": map[string]any{
				"operationId":  "read_openapi",
				"x-permission": CatalogReadAction,
				"x-retry":      NoRetry(),
				"responses":    map[string]any{"200": map[string]string{"description": "OpenAPI document"}},
			},
		},
	}
	for _, s := range routes {
		if paths[s.Path] == nil {
			paths[s.Path] = map[string]any{}
		}
		op := map[string]any{
			"operationId":      s.ID,
			"x-permission":     s.Permission,
			"x-retry":          s.Retry,
			"x-gateway-expose": s.Expose,
			"x-auth-modes":     s.AuthModes,
			"responses": map[string]any{
				"200": map[string]string{"description": "Successful response"},
				"403": map[string]string{"description": "Access denied"},
			},
		}
		if s.ResourceParam != "" {
			op["x-resource-param"] = s.ResourceParam
		}
		var params []map[string]any
		for _, part := range strings.Split(s.Path, "/") {
			if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
				params = append(params, map[string]any{
					"name": part[1 : len(part)-1], "in": "path", "required": true,
					"schema": map[string]string{"type": "string"},
				})
			}
		}
		if len(params) > 0 {
			op["parameters"] = params
		}
		paths[s.Path][strings.ToLower(s.Method)] = op
	}
	raw, _ := json.Marshal(map[string]any{
		"openapi": "3.1.0",
		"info":    map[string]string{"title": r.guard.serviceName, "version": r.apiVersion},
		"paths":   paths,
	})
	return raw
}

func isCanonicalRESTPath(p string) bool {
	return p != "" && p[0] == '/' && path.Clean(p) == p
}

// Handler returns an http.Handler serving GET /openapi.json and all registered
// routes while requiring a verified mTLS peer, rejecting non-canonical paths
// without issuing unauthenticated 301/307 redirects, and logging every denial.
func (r *RESTRegistry) Handler() http.Handler {
	openapi := r.guard.CatalogOnly("GET /openapi.json", func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Trace-Id", TraceIDFromContext(req.Context()))
		_, _ = w.Write(r.OpenAPI())
	})
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.TLS == nil || len(req.TLS.VerifiedChains) == 0 {
			start := time.Now()
			spanCtx, span, traceID, spanID := r.guard.StartServerSpan(req.Context(), nil, "unverified")
			defer span.End()
			WriteProblem(w, traceID, http.StatusForbidden, "ACCESS_DENIED", "A verified peer is required.")
			dur := finishSpan(span, start, "REST", "unverified", "deny", "denied")
			r.guard.logAccess(spanCtx, "request denied", accessRecord{
				traceID: traceID, spanID: spanID,
				protocol: "REST", operation: "unverified", policyVersion: r.guard.policyVersion(),
				decision: "deny", outcome: "denied", reason: "unverified_peer",
				httpStatus: http.StatusForbidden, durationMS: dur,
			})
			return
		}
		if !isCanonicalRESTPath(req.URL.Path) {
			start := time.Now()
			spanCtx, span, traceID, spanID := r.guard.StartServerSpan(req.Context(), verifiedHeaders(req.TLS, req.Header), "unmatched")
			defer span.End()
			WriteProblem(w, traceID, http.StatusNotFound, "NOT_FOUND", "No such endpoint.")
			dur := finishSpan(span, start, "REST", "unmatched", "deny", "denied")
			r.guard.logAccess(spanCtx, "request denied", accessRecord{
				traceID: traceID, spanID: spanID, caller: peerCallerSAN(req.TLS),
				protocol: "REST", operation: "unmatched", policyVersion: r.guard.policyVersion(),
				decision: "deny", outcome: "denied", reason: "route_not_found",
				httpStatus: http.StatusNotFound, durationMS: dur,
			})
			return
		}
		if req.Method == http.MethodGet && req.URL.Path == "/openapi.json" {
			openapi.ServeHTTP(w, req)
			return
		}
		h, pattern := r.mux.Handler(req)
		regH, exact := h.(registeredRESTHandler)
		if pattern == "" || !exact || regH.method != req.Method {
			start := time.Now()
			spanCtx, span, traceID, spanID := r.guard.StartServerSpan(req.Context(), verifiedHeaders(req.TLS, req.Header), "unmatched")
			defer span.End()
			WriteProblem(w, traceID, http.StatusNotFound, "NOT_FOUND", "No such endpoint.")
			dur := finishSpan(span, start, "REST", "unmatched", "deny", "denied")
			r.guard.logAccess(spanCtx, "request denied", accessRecord{
				traceID: traceID, spanID: spanID, caller: peerCallerSAN(req.TLS),
				protocol: "REST", operation: "unmatched", policyVersion: r.guard.policyVersion(),
				decision: "deny", outcome: "denied", reason: "route_not_found",
				httpStatus: http.StatusNotFound, durationMS: dur,
			})
			return
		}
		r.mux.ServeHTTP(w, req)
	})
}

// WriteOK writes a standard docs/API-Responses.html JSON success envelope.
func WriteOK(w http.ResponseWriter, traceID string, data any) {
	body, err := json.Marshal(map[string]any{
		"data": data,
		"meta": map[string]string{"traceId": traceID},
	})
	if err != nil {
		WriteProblem(w, traceID, http.StatusInternalServerError, "INTERNAL", "Response serialization failed.")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Trace-Id", traceID)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// WriteProblem writes an RFC 9457 application/problem+json response with X-Trace-Id.
func WriteProblem(w http.ResponseWriter, traceID string, status int, code, detail string) {
	body, _ := json.Marshal(map[string]any{
		"type":    "urn:mcp-gateway:problem:" + strings.ToLower(strings.ReplaceAll(code, "_", "-")),
		"title":   http.StatusText(status),
		"status":  status,
		"code":    code,
		"detail":  detail,
		"traceId": traceID,
	})
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("X-Trace-Id", traceID)
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// LoadMTLS loads a static mTLS server TLS config requiring verified client
// certificates with TLS session tickets disabled. Prefer Options.MTLS +
// Guard.TLSConfig() in long-running services so rotated certificates hot-reload.
func LoadMTLS(certFile, keyFile, caFile string) (*tls.Config, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	snap, err := parseTLSSnapshot(certPEM, keyPEM, caPEM, nil, time.Now())
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS12,
		Certificates:           []tls.Certificate{snap.pair},
		ClientCAs:              snap.roots,
		ClientAuth:             tls.RequireAndVerifyClientCert,
		SessionTicketsDisabled: true,
	}, nil
}

// ServeWithDrain serves handler over mTLS on ln while exposing GET /healthz and
// GET /readyz. When ctx is canceled, /readyz immediately returns 503 while
// ServeWithDrain keeps serving requests for drainDelay before calling
// http.Server.Shutdown with shutdownTimeout.
func ServeWithDrain(ctx context.Context, ln net.Listener, tlsCfg *tls.Config, handler http.Handler, drainDelay, shutdownTimeout time.Duration, logger *slog.Logger) error {
	return ServeWithDrainHealth(ctx, ln, nil, tlsCfg, handler, drainDelay, shutdownTimeout, logger)
}

// ServeWithDrainHealth behaves like ServeWithDrain and additionally serves
// plain-HTTP GET /healthz and GET /readyz (404 on all other paths, 405 on
// non-GET methods) on healthLn when healthLn is non-nil so Kubernetes kubelet
// httpGet readiness probes can observe 503 during drainDelay without client certs.
func ServeWithDrainHealth(ctx context.Context, ln, healthLn net.Listener, tlsCfg *tls.Config, handler http.Handler, drainDelay, shutdownTimeout time.Duration, logger *slog.Logger) error {
	return serveListeners(ctx, ln, healthLn, nil, tlsCfg, handler, nil, drainDelay, shutdownTimeout, logger)
}

// ValidateMetricsListen requires a distinct numeric port when monitoring is enabled.
func ValidateMetricsListen(metrics, business, health string) error {
	if metrics == "" {
		return nil
	}
	_, port, err := net.SplitHostPort(metrics)
	n, parseErr := strconv.ParseUint(port, 10, 16)
	if err != nil || parseErr != nil || n == 0 {
		return errors.New("metricsListen requires host:port")
	}
	for _, addr := range []string{business, health} {
		if _, p, err := net.SplitHostPort(addr); err == nil {
			if other, err := strconv.ParseUint(p, 10, 16); err == nil && other == n {
				return errors.New("metricsListen requires a separate port")
			}
		}
	}
	return nil
}

// ServeWithMetrics binds the optional monitoring port before accepting traffic.
// Business and monitoring share the guard's rotating mTLS identity. Health stays separate.
func (g *Guard) ServeWithMetrics(ctx context.Context, ln, healthLn net.Listener, metricsListen string, handler http.Handler, drainDelay, shutdownTimeout time.Duration) error {
	var metricsLn net.Listener
	if metricsListen != "" {
		var err error
		metricsLn, err = net.Listen("tcp", metricsListen)
		if err != nil {
			return err
		}
		defer metricsLn.Close()
	}
	return serveListeners(ctx, ln, healthLn, metricsLn, g.TLSConfig(), handler, g.MetricsHandler(), drainDelay, shutdownTimeout, g.logger)
}

func serveListeners(ctx context.Context, ln, healthLn, metricsLn net.Listener, tlsCfg *tls.Config, handler, metrics http.Handler, drainDelay, shutdownTimeout time.Duration, logger *slog.Logger) error {
	if ln == nil || tlsCfg == nil {
		return errors.New("gwauth: listener and server TLS configuration are required")
	}
	if shutdownTimeout <= 0 {
		shutdownTimeout = 5 * time.Second
	}
	var ready atomic.Bool
	ready.Store(true)

	serveHealthPath := func(w http.ResponseWriter, r *http.Request) bool {
		switch r.URL.Path {
		case "/healthz":
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", http.MethodGet)
				w.WriteHeader(http.StatusMethodNotAllowed)
				return true
			}
			w.WriteHeader(http.StatusOK)
			return true
		case "/readyz":
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", http.MethodGet)
				w.WriteHeader(http.StatusMethodNotAllowed)
				return true
			}
			if !ready.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return true
			}
			w.WriteHeader(http.StatusOK)
			return true
		}
		return false
	}

	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveHealthPath(w, r) {
			return
		}
		handler.ServeHTTP(w, r)
	})

	discardStdLog := log.New(io.Discard, "", 0)
	srv := &http.Server{
		Handler:           wrapped,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		// Allow the Gateway's maximum five-minute forwarding deadline plus
		// time to write the reply. Health probes use a separate, shorter limit.
		WriteTimeout: 5*time.Minute + 10*time.Second,
		IdleTimeout:  90 * time.Second,
		ErrorLog:     discardStdLog,
	}
	servers := []*http.Server{srv}
	serveErr := make(chan error, 3)
	go func() { serveErr <- srv.Serve(tls.NewListener(ln, tlsCfg)) }()

	if healthLn != nil {
		healthSrv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if serveHealthPath(w, r) {
					return
				}
				http.NotFound(w, r)
			}),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       60 * time.Second,
			ErrorLog:          discardStdLog,
		}
		servers = append(servers, healthSrv)
		go func() { serveErr <- healthSrv.Serve(healthLn) }()
	}

	if metricsLn != nil {
		monitor := &http.Server{
			Handler: metrics, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
			WriteTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, ErrorLog: discardStdLog,
		}
		servers = append(servers, monitor)
		go func() { serveErr <- monitor.Serve(tls.NewListener(metricsLn, tlsCfg)) }()
	}

	if logger != nil {
		logger.Info("listeners ready", "log_type", "event", "event", "started")
	}

	var err error
	ctxShutdown := false
	select {
	case <-ctx.Done():
		ctxShutdown = true
		ready.Store(false)
		if drainDelay > 0 {
			if logger != nil {
				logger.Info("draining traffic", "log_type", "event", "event", "draining", "drain_delay_ms", drainDelay.Milliseconds())
			}
			timer := time.NewTimer(drainDelay)
			select {
			case <-timer.C:
			case err = <-serveErr:
				ctxShutdown = false
				timer.Stop()
			}
		}
	case err = <-serveErr:
	}

	if logger != nil {
		reason := "shutdown_requested"
		if !ctxShutdown {
			reason = "listener_exit"
		}
		logger.Info("stopping listeners", "log_type", "event", "event", "shutdown_started", "component", "listener", "reason", reason, "shutdown_timeout_ms", shutdownTimeout.Milliseconds())
	}
	start := time.Now()
	shutCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	forced, timedOut := false, false
	for _, s := range servers {
		if shutErr := s.Shutdown(shutCtx); shutErr != nil {
			forced = true
			_ = s.Close()
			if errors.Is(shutErr, context.DeadlineExceeded) {
				timedOut = true
			} else if logger != nil {
				logger.Warn("listener shutdown failed", "log_type", "event", "event", "shutdown_failed", "component", "listener", "reason", "listener_error")
			}
			if !ctxShutdown {
				err = errors.Join(err, shutErr)
			}
		}
	}
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	if timedOut && logger != nil {
		logger.Warn("graceful shutdown timed out", "log_type", "event", "event", "shutdown_timeout", "component", "listener", "reason", "deadline_exceeded", "shutdown_timeout_ms", shutdownTimeout.Milliseconds())
	}
	if logger != nil {
		logger.Info("listeners stopped", "log_type", "event", "event", "stopped", "forced_close", forced, "shutdown_duration_ms", time.Since(start).Milliseconds())
	}
	return err
}

// NewJSONLogger returns a single-line UTC JSON slog.Logger tagged with service.
func NewJSONLogger(serviceName string, out io.Writer) *slog.Logger {
	if out == nil {
		out = os.Stdout
	}
	return slog.New(slog.NewJSONHandler(out, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey && a.Value.Kind() == slog.KindTime {
				return slog.Time(slog.TimeKey, a.Value.Time().UTC())
			}
			return a
		},
	})).With("service", serviceName)
}

// StartServerSpan extracts any incoming W3C traceparent header and starts an
// OpenTelemetry SpanKindServer child span, returning its context, span, traceID,
// and spanID. Callers accepting untrusted network connections must pass nil hdr
// until mutual TLS client certificates are verified.
func (g *Guard) StartServerSpan(ctx context.Context, hdr http.Header, op string) (context.Context, trace.Span, string, string) {
	opts := []trace.SpanStartOption{trace.WithSpanKind(trace.SpanKindServer)}
	if hdr != nil {
		ctx = propagation.TraceContext{}.Extract(ctx, propagation.HeaderCarrier(hdr))
	} else {
		opts = append(opts, trace.WithNewRoot())
	}
	ctx, span := g.tracer.Start(ctx, op, opts...)
	sc := span.SpanContext()
	return ctx, span, sc.TraceID().String(), sc.SpanID().String()
}

func newTracerProvider(ctx context.Context, serviceName string) (*tracesdk.TracerProvider, error) {
	opts := []tracesdk.TracerProviderOption{
		tracesdk.WithResource(resource.NewSchemaless(attribute.String("service.name", serviceName))),
	}
	if os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "" || os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") != "" {
		exp, err := otlptracehttp.New(ctx)
		if err != nil {
			return nil, err
		}
		opts = append(opts, tracesdk.WithBatcher(exp))
	}
	return tracesdk.NewTracerProvider(opts...), nil
}

func pinAlgorithm(pub crypto.PublicKey) (jose.SignatureAlgorithm, bool) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P256() {
			return jose.ES256, true
		}
	case ed25519.PublicKey:
		if len(k) == ed25519.PublicKeySize {
			return jose.EdDSA, true
		}
	case *rsa.PublicKey:
		if k.N.BitLen() >= 2048 {
			return jose.RS256, true
		}
	}
	return "", false
}

func parseTokenVerifier(raw []byte, issuer, audience, defaultKid string) (*tokenVerifier, error) {
	keys, err := parsePinnedKeys(raw, defaultKid)
	if err != nil {
		return nil, err
	}
	if issuer == "" || audience == "" {
		return nil, errors.New("gwauth: invalid JWT verification settings")
	}
	return &tokenVerifier{issuer: issuer, audience: audience, keys: keys, raw: slices.Clone(raw)}, nil
}

func parsePinnedKeys(raw []byte, defaultKid string) ([]pinnedKey, error) {
	var keys []pinnedKey
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("gwauth: invalid JWT verification settings")
	}
	if trimmed[0] != '{' {
		blocks, err := decodeStrictPEMBlocks(trimmed, "PUBLIC KEY")
		if err != nil {
			return nil, errors.New("gwauth: expected only valid PUBLIC KEY PEM blocks")
		}
		for _, block := range blocks {
			pub, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				return nil, err
			}
			alg, ok := pinAlgorithm(pub)
			if !ok {
				return nil, errors.New("gwauth: unsupported public key")
			}
			keys = append(keys, pinnedKey{kid: defaultKid, alg: alg, key: pub})
		}
		if len(keys) > 1 {
			for i := range keys {
				keys[i].kid = ""
			}
		}
	} else {
		var set struct {
			Keys []json.RawMessage `json:"keys"`
		}
		if err := json.Unmarshal(raw, &set); err != nil || len(set.Keys) == 0 {
			return nil, errors.New("gwauth: invalid or empty JWKS")
		}
		seenKids := make(map[string]bool, len(set.Keys))
		for _, item := range set.Keys {
			var k jose.JSONWebKey
			var meta struct {
				Ops []string `json:"key_ops"`
			}
			if json.Unmarshal(item, &k) != nil || json.Unmarshal(item, &meta) != nil || !k.IsPublic() || !k.Valid() {
				return nil, errors.New("gwauth: invalid verification key in JWKS")
			}
			alg, ok := pinAlgorithm(k.Key)
			if !ok || (k.Algorithm != "" && k.Algorithm != string(alg)) || (k.Use != "" && k.Use != "sig") ||
				(meta.Ops != nil && (len(meta.Ops) != 1 || meta.Ops[0] != "verify")) {
				return nil, errors.New("gwauth: invalid verification key in JWKS")
			}
			if !validPolicyName(k.KeyID) || seenKids[k.KeyID] {
				return nil, errors.New("gwauth: missing or duplicate JWKS kid")
			}
			seenKids[k.KeyID] = true
			keys = append(keys, pinnedKey{kid: k.KeyID, alg: alg, key: k.Key})
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("gwauth: invalid JWT verification settings")
	}
	return keys, nil
}

func bearerToken(h http.Header) string {
	if h == nil || len(h.Values("Authorization")) != 1 {
		return ""
	}
	scheme, tok, ok := strings.Cut(h.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || tok == "" || strings.ContainsAny(tok, " \n\r\t,") {
		return ""
	}
	return tok
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
	writeFailed bool
}

func (s *statusRecorder) outcome(ctx context.Context) (string, string) {
	switch {
	case s.writeFailed && ctx.Err() != nil:
		return "error", "canceled"
	case s.writeFailed:
		return "error", "client_write_error"
	case s.status >= 400:
		return "error", "handler_http_error"
	default:
		return "success", ""
	}
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (s *statusRecorder) WriteHeader(code int) {
	if !s.wroteHeader {
		s.status = code
		s.wroteHeader = true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if !s.wroteHeader {
		s.wroteHeader = true
	}
	n, err := s.ResponseWriter.Write(b)
	if err != nil || n != len(b) {
		s.writeFailed = true
	}
	return n, err
}

func (s *statusRecorder) FlushError() error {
	err := http.NewResponseController(s.ResponseWriter).Flush()
	if err != nil && !errors.Is(err, http.ErrNotSupported) {
		s.writeFailed = true
	}
	if err == nil && !s.wroteHeader {
		s.status = http.StatusOK
		s.wroteHeader = true
	}
	return err
}

func (s *statusRecorder) Flush() {
	_ = s.FlushError()
}

// VerificationRevision gives release tooling the same public identity as the
// live receiver, including the multi-key PEM overlap rules.
func VerificationRevision(publicKeys []byte, defaultKid string) (string, error) {
	keys, err := parsePinnedKeys(publicKeys, defaultKid)
	if err != nil {
		return "", err
	}
	return keysRevision(keys), nil
}
