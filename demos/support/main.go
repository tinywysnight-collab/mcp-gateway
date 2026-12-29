package main

import (
	"example.com/mcp-gateway/demos/internal/records"
	"example.com/mcp-gateway/sdk/host"
)

var definition = records.Definition{
	Name: "support", Path: "/tickets", Field: "ticketID", Permission: "ticket.read",
	Get: "get_ticket", List: "list_tickets", AlexRecord: "T8", SamRecord: "T9", IDPrefix: "T",
	ListTitle:        "List Support Tickets",
	GetTitle:         "Get Support Ticket Details",
	ListDescription:  "List support tickets requested by the current user, including subject, summary, status, priority, severity, SLA countdown, assignee, checklist and conversation comments.",
	GetDescription:   "Get full details for one support ticket owned by the current user by ticketID, including SLA status, affected asset, resolution checklist and comment thread.",
	FieldDescription: "Support ticket identifier keeping its leading 'T' (for example 'T8' or login-prefixed 'alex-T8').",
	Build:            records.BuildTicket,
}

func main() { host.Main(definition.Name, definition.Run) }
