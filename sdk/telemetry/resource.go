package telemetry

import "regexp"

var (
	orderID  = regexp.MustCompile(`^[0-9]{1,18}$`)
	ticketID = regexp.MustCompile(`^T[0-9]{1,18}$`)
)

// SetResource keeps arbitrary request values out of logs. Extend this
// allowlist only for identifiers approved for the audit stream.
func SetResource(a *Access, field, value string) {
	switch {
	case field == "orderID" && orderID.MatchString(value):
		a.ResourceType, a.ResourceID = "order", value
	case field == "ticketID" && ticketID.MatchString(value):
		a.ResourceType, a.ResourceID = "ticket", value
	}
}
