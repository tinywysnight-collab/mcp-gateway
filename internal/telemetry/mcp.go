package telemetry

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync/atomic"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpReqStateKey struct{}

type mcpReqState struct {
	sawMiddleware        atomic.Bool
	isSingleNotification atomic.Bool
	notificationOp       atomic.Value // string
}

// rpcStreamScanner extracts top-level JSON-RPC error.code values across single
// objects and batch arrays of arbitrary length using O(1) auxiliary state and
// zero payload retention.
type rpcStreamScanner struct {
	started         bool
	done            bool
	invalid         bool
	isBatch         bool
	inString        bool
	escaped         bool
	capturingKey    bool
	keyOverflow     bool
	keyLen          int
	keyBuf          [8]byte
	depth           int
	objDepth        int
	objMask         uint64
	awaitingKey     [4]bool
	pendingErrorVal bool
	inErrorObj      bool
	parsingCode     bool
	codeStarted     bool
	codeNeg         bool
	codeHasDigits   bool
	codeBad         bool
	codeVal         int64
	elemHasCode     bool
	elemCode        int
	codes           []int
}

func isRPCWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func (s *rpcStreamScanner) setObj(d int, isObj bool) {
	if d >= 0 && d < 64 {
		if isObj {
			s.objMask |= 1 << uint(d)
		} else {
			s.objMask &^= 1 << uint(d)
		}
	}
}

func (s *rpcStreamScanner) isObj(d int) bool {
	return d >= 0 && d < 64 && (s.objMask&(1<<uint(d))) != 0
}

func (s *rpcStreamScanner) feed(p []byte) {
	for _, c := range p {
		if s.invalid {
			return
		}
		if s.done {
			if !isRPCWhitespace(c) {
				s.invalid = true
				return
			}
			continue
		}
		if s.inString {
			if s.escaped {
				s.escaped = false
				continue
			}
			if c == '\\' {
				s.escaped = true
				if s.capturingKey {
					s.keyOverflow = true
				}
				continue
			}
			if c == '"' {
				s.inString = false
				s.capturingKey = false
				continue
			}
			if s.capturingKey {
				if s.keyLen < len(s.keyBuf) {
					s.keyBuf[s.keyLen] = c
					s.keyLen++
				} else {
					s.keyOverflow = true
				}
			}
			continue
		}

		if s.parsingCode {
			if !s.codeStarted && isRPCWhitespace(c) {
				continue
			}
			if !s.codeStarted && c == '-' {
				s.codeNeg = true
				s.codeStarted = true
				continue
			}
			if c >= '0' && c <= '9' {
				s.codeStarted = true
				s.codeHasDigits = true
				if !s.codeBad {
					s.codeVal = s.codeVal*10 + int64(c-'0')
					if s.codeVal > 1<<30 {
						s.codeBad = true
					}
				}
				continue
			}
			if c == '.' || c == 'e' || c == 'E' || (!s.codeHasDigits) {
				s.codeBad = true
			}
			if s.codeHasDigits && !s.codeBad {
				val := int(s.codeVal)
				if s.codeNeg {
					val = -val
				}
				s.elemCode = val
				s.elemHasCode = true
			}
			s.parsingCode = false
		}

		if isRPCWhitespace(c) {
			continue
		}

		if !s.started {
			s.started = true
			switch c {
			case '{':
				s.isBatch = false
				s.depth = 1
				s.objDepth = 1
				s.setObj(1, true)
				s.awaitingKey[1] = true
				s.elemCode = 0
				s.elemHasCode = false
			case '[':
				s.isBatch = true
				s.depth = 1
				s.objDepth = 2
				s.setObj(1, false)
			default:
				s.invalid = true
			}
			continue
		}

		if s.pendingErrorVal && c != '{' {
			s.pendingErrorVal = false
		}

		switch c {
		case '"':
			if s.depth <= 3 && s.isObj(s.depth) && s.awaitingKey[s.depth] {
				s.awaitingKey[s.depth] = false
				s.capturingKey = true
				s.keyLen = 0
				s.keyOverflow = false
			}
			s.inString = true
		case ':':
			if !s.keyOverflow {
				if s.depth == s.objDepth && s.keyLen == 5 && string(s.keyBuf[:5]) == "error" {
					s.pendingErrorVal = true
				} else if s.inErrorObj && s.depth == s.objDepth+1 && s.keyLen == 4 && string(s.keyBuf[:4]) == "code" {
					s.parsingCode = true
					s.codeStarted = false
					s.codeNeg = false
					s.codeHasDigits = false
					s.codeBad = false
					s.codeVal = 0
				}
			}
			s.keyLen = 0
			s.keyOverflow = true
		case '{':
			if s.isBatch && s.depth == 1 {
				s.elemCode = 0
				s.elemHasCode = false
				s.inErrorObj = false
				s.pendingErrorVal = false
			}
			wasPendingErr := s.pendingErrorVal && s.depth == s.objDepth
			s.pendingErrorVal = false
			s.depth++
			s.setObj(s.depth, true)
			if s.depth <= 3 {
				s.awaitingKey[s.depth] = true
			}
			if wasPendingErr {
				s.inErrorObj = true
			}
		case '[':
			s.depth++
			s.setObj(s.depth, false)
		case '}':
			if s.inErrorObj && s.depth == s.objDepth+1 {
				s.inErrorObj = false
			}
			if s.depth == s.objDepth {
				code := 0
				if s.elemHasCode {
					code = s.elemCode
				}
				if len(s.codes) < 512 {
					s.codes = append(s.codes, code)
				}
			}
			s.depth--
			if s.depth < 0 {
				s.invalid = true
				return
			}
			if s.depth == 0 {
				s.done = true
			}
		case ']':
			s.depth--
			if s.depth < 0 {
				s.invalid = true
				return
			}
			if s.depth == 0 {
				s.done = true
			}
		case ',':
			if s.depth <= 3 && s.isObj(s.depth) {
				s.awaitingKey[s.depth] = true
			}
		}
	}
}

func (s *rpcStreamScanner) firstCode() int {
	if len(s.codes) == 0 {
		return 0
	}
	return s.codes[0]
}

func (s *rpcStreamScanner) completeJSON() bool {
	return s.started && s.done && !s.invalid
}

type mcpResponsePeek struct {
	http.ResponseWriter
	status  int
	wrote   bool
	scanner rpcStreamScanner
}

func (w *mcpResponsePeek) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *mcpResponsePeek) WriteHeader(code int) {
	if !w.wrote {
		w.status = code
		w.wrote = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *mcpResponsePeek) Write(p []byte) (int, error) {
	if !w.wrote {
		w.status = http.StatusOK
		w.wrote = true
	}
	w.scanner.feed(p)
	return w.ResponseWriter.Write(p)
}

func allowlistedNotificationOp(method string) string {
	if method == "notifications/initialized" {
		return method
	}
	return "unmatched"
}

// MCPHandler wraps a stateless server once, before it accepts requests. Keep
// unknown method names and tool names out of telemetry.
func MCPHandler(s *mcp.Server) http.Handler {
	return MCPHandlerWithOrigins(s, nil)
}

// MCPHandlerWithOrigins permits explicitly trusted browser clients. Internal
// services use MCPHandler and retain the default same-origin protection.
func MCPHandlerWithOrigins(s *mcp.Server, origins []string) http.Handler {
	s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if st, ok := ctx.Value(mcpReqStateKey{}).(*mcpReqState); ok && st != nil {
				if st.isSingleNotification.Load() {
					return next(ctx, method, req)
				}
				st.sawMiddleware.Store(true)
			}
			a := Current(ctx)
			if a == nil {
				return nil, errors.New("missing request telemetry")
			}
			switch method {
			case "server/discover", "initialize", "notifications/initialized", "ping", "tools/list", "resources/list":
				a.Operation = method
			case "tools/call", "resources/read":
				// A registered callback sets the operation after checking the call.
				a.Operation = "unmatched"
			default:
				a.Operation = "unmatched"
			}
			result, err := next(ctx, method, req)
			// No JSON-RPC error was returned for a canceled, pending operation.
			if a.Reason == "canceled" {
				return result, err
			}
			if err != nil {
				var rpc *jsonrpc.Error
				if errors.As(err, &rpc) {
					a.MCPError = int(rpc.Code)
				} else {
					a.MCPError = jsonrpc.CodeInternalError
				}
				if method == "tools/call" && a.Operation == "unmatched" {
					a.Decision = "deny"
					a.Outcome = "denied"
					a.Reason = "unknown_tool"
				} else if method == "resources/read" && a.Operation == "unmatched" {
					a.Decision = "deny"
					a.Outcome = "denied"
					a.Reason = "unknown_resource"
				} else if method != "tools/call" && method != "resources/read" && a.Operation == "unmatched" {
					a.Decision = "deny"
					a.Outcome = "denied"
					if a.Reason == "" {
						a.Reason = "unsupported_method"
					}
				} else if a.Outcome == "" {
					a.Outcome = "error"
				}
			}
			if tool, ok := result.(*mcp.CallToolResult); ok && tool != nil && tool.IsError && a.Outcome == "" {
				a.Outcome = "error"
			}
			return result, err
		}
	})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{
		Stateless:                    true,
		JSONResponse:                 true,
		PropagateRequestCancellation: true,
		Logger:                       slog.New(slog.DiscardHandler),
		OnRequestSummary: func(ctx context.Context, summary mcp.StreamableHTTPRequestSummary) {
			if !summary.IsNotification {
				return
			}
			if st, ok := ctx.Value(mcpReqStateKey{}).(*mcpReqState); ok && st != nil {
				st.notificationOp.Store(allowlistedNotificationOp(summary.Method))
				st.isSingleNotification.Store(true)
			}
		},
	})
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := &mcpReqState{}
		peek := &mcpResponsePeek{ResponseWriter: w, status: http.StatusOK}
		handler.ServeHTTP(peek, r.WithContext(context.WithValue(r.Context(), mcpReqStateKey{}, st)))
		a := Current(r.Context())
		if a == nil {
			return
		}
		if st.isSingleNotification.Load() && peek.status == http.StatusAccepted {
			op, _ := st.notificationOp.Load().(string)
			if op == "" {
				op = "unmatched"
			}
			a.Operation = op
			return
		}
		if !st.sawMiddleware.Load() {
			code := peek.scanner.firstCode()
			a.Operation = "unmatched"
			a.Decision = "deny"
			a.Outcome = "denied"
			if code != 0 {
				a.MCPError = code
			}
			if a.Reason == "" {
				switch {
				case code == jsonrpc.CodeInvalidParams:
					a.Reason = "invalid_params"
				case code == jsonrpc.CodeMethodNotFound:
					a.Reason = "unsupported_method"
				case peek.status == http.StatusMethodNotAllowed:
					a.Reason = "method_not_allowed"
				case peek.status == http.StatusRequestEntityTooLarge:
					a.Reason = "body_too_large"
				default:
					a.Reason = "invalid_request"
				}
			}
		}
	})
	protection := http.NewCrossOriginProtection()
	protection.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := Current(r.Context()); a != nil {
			a.Operation = "unmatched"
			a.Decision = "deny"
			a.Outcome = "denied"
			a.Reason = "cross_origin"
		}
		http.Error(w, "cross-origin request denied", http.StatusForbidden)
	}))
	for _, origin := range origins {
		if err := protection.AddTrustedOrigin(origin); err != nil {
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
		}
	}
	return protection.Handler(wrapped)
}
