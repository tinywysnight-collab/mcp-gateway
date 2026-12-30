package retry

import "net/http"

// Policy declares whether the Gateway may retry an operation.
type Policy struct {
	Allowed    bool `json:"allowed" yaml:"allowed"`
	MaxRetries int  `json:"maxRetries" yaml:"maxRetries"`
}

// Default returns the safe opt-in default retry policy (disabled for all
// methods, including GET, to prevent retrying non-idempotent backends).
func Default(_ string) Policy {
	return Policy{}
}

// IdempotentGET returns an explicit opt-in retry policy for strictly
// idempotent, bodyless REST GET operations (maxRetries clamped to 1..3).
func IdempotentGET(maxRetries int) Policy {
	if maxRetries <= 0 {
		return Policy{}
	}
	if maxRetries > 3 {
		maxRetries = 3
	}
	return Policy{Allowed: true, MaxRetries: maxRetries}
}

func (p Policy) Valid(method string) bool {
	if !p.Allowed {
		return p.MaxRetries == 0
	}
	return method == http.MethodGet && p.MaxRetries > 0 && p.MaxRetries <= 3
}
