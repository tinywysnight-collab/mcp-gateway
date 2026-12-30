package gateway

import (
	"context"
	"net/http/httptrace"
	"sync/atomic"
)

// A retry may dial a different connection or fail before acquiring one.
// Trace hooks can run concurrently, so keep state off the access record.
type upstreamConnection struct {
	kind atomic.Value // "new", "reused" or unknown
}

func (c *upstreamConnection) trace(ctx context.Context) context.Context {
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn: func(string) { c.kind.Store("") },
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Reused {
				c.kind.Store("reused")
			} else {
				c.kind.Store("new")
			}
		},
	})
}

func (c *upstreamConnection) observed() string {
	kind, _ := c.kind.Load().(string)
	return kind
}
