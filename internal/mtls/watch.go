package mtls

import (
	"context"
	"log/slog"
	"time"
)

// Watch blocks until ctx is canceled. Run once per manager.
func (m *Manager) Watch(ctx context.Context, poll time.Duration, log *slog.Logger) {
	m.State.Watch(ctx, []string{m.files.Certificate, m.files.PrivateKey, m.files.TrustBundle},
		poll, log, "mtls", m.Reload)
}
