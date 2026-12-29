package catalog

import "net/http"

// RetryPolicy declares whether the Gateway may retry an operation.
type RetryPolicy struct {
	Allowed    bool `json:"allowed" yaml:"allowed"`
	MaxRetries int  `json:"maxRetries" yaml:"maxRetries"`
}

func DefaultRetry(method string) RetryPolicy {
	if method == http.MethodGet {
		return RetryPolicy{Allowed: true, MaxRetries: 3}
	}
	return RetryPolicy{}
}

func (p RetryPolicy) Valid(method string) bool {
	if !p.Allowed {
		return p.MaxRetries == 0
	}
	return method == http.MethodGet && p.MaxRetries > 0 && p.MaxRetries <= 3
}
