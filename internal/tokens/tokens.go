// Package tokens verifies short-lived internal user tokens issued by the Gateway.
package tokens

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"example.com/mcp-gateway/internal/jwtkeys"
	"github.com/go-jose/go-jose/v4/jwt"
)

var ErrToken = errors.New("invalid access token")

type User struct {
	Tenant, ID, Username string
	Permissions          []string
	Expires              time.Time
}

type Claims struct {
	jwt.Claims
	Tenant      string   `json:"tid"`
	Username    string   `json:"preferred_username,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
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

// VerifyInternal validates a Gateway-issued internal JWT and requires that its
// permissions claim grants requiredPermission. Downstream hops (Service A -> B)
// use the exact same check against their own required permission.
func VerifyInternal(v *jwtkeys.Verifier, raw string, requiredPermission string) (User, error) {
	c, err := Verify(v, raw)
	if err != nil || requiredPermission == "" || len(c.Permissions) == 0 || !slices.Contains(c.Permissions, requiredPermission) {
		return User{}, ErrToken
	}
	return User{
		Tenant:      c.Tenant,
		ID:          c.Subject,
		Username:    c.Username,
		Permissions: slices.Clone(c.Permissions),
		Expires:     c.Expiry.Time(),
	}, nil
}
