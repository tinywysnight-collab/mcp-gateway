// Package retry implements bounded retries for the Gateway's outbound REST GET.
package retry

import (
	"errors"
	"net"
	"net/http"
	"time"

	"example.com/mcp-gateway/sdk/catalog"
)

type Policy = catalog.RetryPolicy

var Default = catalog.DefaultRetry

// Do returns the final response and the number of retries sent after the first call.
// Use one context deadline for the entire operation. The caller closes the final body.
func Do(client *http.Client, req *http.Request, p Policy) (*http.Response, int, error) {
	return do(client, req, p, 100*time.Millisecond)
}

func do(client *http.Client, req *http.Request, p Policy, delay time.Duration) (*http.Response, int, error) {
	if !p.Valid(req.Method) || (req.Body != nil && req.Body != http.NoBody) {
		p = Policy{}
	}
	ctx := req.Context()
	for count := 0; ; count++ {
		res, err := client.Do(req)
		if count >= p.MaxRetries || ctx.Err() != nil || !transient(res, err) {
			return res, count, err
		}
		if res != nil {
			res.Body.Close()
		}
		select {
		case <-ctx.Done():
			return nil, count, ctx.Err()
		case <-time.After(delay << count):
		}
		if ctx.Err() != nil {
			return nil, count, ctx.Err()
		}
	}
}

func transient(res *http.Response, err error) bool {
	if err != nil {
		var e net.Error
		return errors.As(err, &e) && e.Timeout()
	}
	return res.StatusCode == 502 || res.StatusCode == 503 || res.StatusCode == 504
}
