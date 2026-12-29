// Package tokens verifies short-lived internal user tokens issued by the Gateway.
package tokens

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"example.com/mcp-gateway/sdk/jwtkeys"
	"github.com/go-jose/go-jose/v4/jwt"
)

var ErrToken = errors.New("invalid access token")

type User struct {
	Tenant, ID string
	Expires    time.Time
}

type Scope struct {
	Action     string `json:"action,omitempty"`
	Operation  string `json:"operation,omitempty"`
	ResourceID string `json:"resourceId,omitempty"`
}

type Claims struct {
	jwt.Claims
	Tenant string `json:"tid"`
	Scope
}

func Bearer(h http.Header) string {
	if len(h.Values("Authorization")) != 1 {
		return ""
	}
	scheme, token, ok := strings.Cut(h.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || strings.ContainsAny(token, " \n\r\t,") {
		return ""
	}
	return token
}

func Verify(v *jwtkeys.Verifier, raw string) (Claims, error) {
	payload, err := v.Verify(raw)
	var c Claims
	if err != nil || json.Unmarshal(payload, &c) != nil || c.Subject == "" || c.Tenant == "" || len(c.Audience) != 1 {
		return Claims{}, ErrToken
	}
	return c, nil
}

func VerifyInternal(v *jwtkeys.Verifier, raw string, want Scope) (User, error) {
	c, err := Verify(v, raw)
	if err != nil || want.Action == "" || want.Operation == "" || c.Scope != want {
		return User{}, ErrToken
	}
	return User{Tenant: c.Tenant, ID: c.Subject, Expires: c.Expiry.Time()}, nil
}
