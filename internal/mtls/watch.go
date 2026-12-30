package mtls

import (
	"context"
	"log/slog"
	"time"

	"example.com/mcp-gateway/internal/refresh"
)

// Watch blocks until ctx is canceled. Run once per manager.
func (m *Manager) Watch(ctx context.Context, poll time.Duration, log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	refresh.Run(ctx, []string{m.files.Certificate, m.files.PrivateKey, m.files.TrustBundle},
		poll, log.With("component", "mtls"), m.Reload)
}
