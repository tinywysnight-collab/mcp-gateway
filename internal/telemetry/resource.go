package telemetry

import (
	"regexp"
	"strings"
)

var (
	safeResourceType = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	safeResourceID   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// SetResource records a bounded, business-agnostic resource type and identifier
// on the access entry while rejecting path traversal, whitespace, control
// characters, and oversized or arbitrary input values.
func SetResource(a *Access, field, value string) {
	if a == nil || field == "" || value == "" || strings.Contains(value, "..") {
		return
	}
	kind := field
	if stripped, ok := strings.CutSuffix(kind, "ID"); ok && stripped != "" {
		kind = stripped
	} else if stripped, ok := strings.CutSuffix(kind, "Id"); ok && stripped != "" {
		kind = stripped
	}
	kind = strings.ToLower(kind)
	if !safeResourceType.MatchString(kind) || !safeResourceID.MatchString(value) {
		return
	}
	a.ResourceType, a.ResourceID = kind, value
}
