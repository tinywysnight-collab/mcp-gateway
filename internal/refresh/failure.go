package refresh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
)

// HTTPStatus keeps the provider response status without its URL or body.
type HTTPStatus int

func (s HTTPStatus) Error() string { return fmt.Sprintf("source returned HTTP %d", s) }

var ErrUnavailable = errors.New("configuration source unavailable")

// FailureReason never includes file names, provider URLs or parser output.
func FailureReason(err error) string {
	var path *os.PathError
	var network net.Error
	var status HTTPStatus
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "file_not_found"
	case errors.Is(err, os.ErrPermission):
		return "permission_denied"
	case errors.As(err, &path):
		return "file_read_failed"
	case errors.As(err, &status):
		return fmt.Sprintf("http_%d", status)
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.As(err, &network):
		if network.Timeout() {
			return "timeout"
		}
		return "source_unavailable"
	case errors.Is(err, ErrUnavailable):
		return "source_unavailable"
	default:
		return "validation_failed"
	}
}
