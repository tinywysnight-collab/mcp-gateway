package telemetry

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"syscall"
)

// TransportError returns only observed, bounded causes. Error strings may
// include a request URL, credentials or contents of a failed response.
func TransportError(err error) string {
	var timeout interface{ Timeout() bool }
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.As(err, &dns):
		return "dns"
	case errors.As(err, &cert), errors.As(err, &record):
		return "tls"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection_reset"
	case errors.Is(err, syscall.EPIPE):
		return "broken_pipe"
	case errors.Is(err, net.ErrClosed), errors.Is(err, io.ErrClosedPipe):
		return "connection_closed"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "unexpected_eof"
	case errors.Is(err, io.EOF):
		return "eof"
	default:
		return "other"
	}
}

// Record the transport symptom separately from the operation's outcome.
// A connection closing does not tell us why it closed or whether a write ran.
func (a *Access) SetUpstreamError(cause string) {
	a.Outcome, a.UpstreamError = "error", cause
	switch cause {
	case "timeout":
		a.Reason = "upstream_timeout"
	case "eof", "unexpected_eof", "connection_reset", "broken_pipe", "connection_closed":
		a.Reason = "upstream_disconnect"
	default:
		a.Reason = "upstream_transport_error"
	}
}

func (a *Access) completeReason() {
	if a.Reason != "" || a.Outcome == "success" {
		return
	}
	switch {
	case a.Outcome == "denied":
		a.Reason = "access_denied"
	case a.MCPError != 0:
		a.Reason = "rpc_error"
	case a.HTTPStatus >= 400:
		a.Reason = "http_error"
	default:
		a.Reason = "request_failed"
	}
}
