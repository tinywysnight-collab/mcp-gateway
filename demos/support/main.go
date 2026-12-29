package main

import (
	"example.com/mcp-gateway/demos/internal/records"
	"example.com/mcp-gateway/sdk/host"
)

var definition = records.Definition{
	Name: "support", Path: "/tickets", Field: "ticketID", Permission: "ticket.read",
	Get: "get_ticket", List: "list_tickets", AlexRecord: "T8", SamRecord: "T9", IDPrefix: "T",
}

func main() { host.Main(definition.Name, definition.Run) }
