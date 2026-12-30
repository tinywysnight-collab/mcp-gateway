package gateway

import (
	"net/http"
	"slices"
	"strings"

	"example.com/mcp-gateway/internal/telemetry"
)

// Browser access is opt-in and independent of registered redirect URLs.
// Do not share authorization pages, callbacks, cookies or REST data over CORS.
func (g *Gateway) browserRequest(w http.ResponseWriter, r *http.Request, a *telemetry.Access) bool {
	if g.oauth == nil {
		return false
	}
	path := r.URL.Path
	var methods []string
	switch {
	case path == resourceMeta || path == serverMeta || strings.HasPrefix(path, resourceMeta+"/mcp/"):
		methods = []string{"GET"}
	case path == "/oauth/token" || (path == "/oauth/register" && !g.oauth.PreauthorizedOnly()):
		methods = []string{"POST"}
	case strings.HasPrefix(path, "/mcp/"):
		methods = []string{"GET", "POST", "DELETE"}
	default:
		return false
	}
	w.Header().Add("Vary", "Origin")
	origin := r.Header.Get("Origin")
	trusted := len(r.Header.Values("Origin")) == 1 && slices.Contains(g.cfg.Entra.OAuth.AllowedBrowserOrigins, origin)
	if trusted {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Expose-Headers", "WWW-Authenticate, X-Trace-Id, Mcp-Session-Id, MCP-Protocol-Version")
	}
	if r.Method != http.MethodOptions || origin == "" || r.Header.Get("Access-Control-Request-Method") == "" {
		return false
	}
	w.Header().Add("Vary", "Access-Control-Request-Method")
	a.Operation, a.Permission = "CORS preflight", "oauth.origin.check"
	if !trusted || !slices.Contains(methods, r.Header.Get("Access-Control-Request-Method")) {
		a.Decision, a.Reason = "deny", "origin_or_method_denied"
		w.WriteHeader(http.StatusForbidden)
		return true
	}
	w.Header().Set("Access-Control-Allow-Methods", strings.Join(methods, ", "))
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID, Mcp-Method, Mcp-Name")
	a.Decision = "allow"
	w.WriteHeader(http.StatusNoContent)
	return true
}
