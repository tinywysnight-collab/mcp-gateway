package main

import (
	"example.com/mcp-gateway/demos/internal/records"
	"example.com/mcp-gateway/sdk/host"
)

var definition = records.Definition{
	Name: "order", Path: "/orders", Field: "orderID", Permission: "order.read",
	Get: "get_order", List: "list_orders", AlexRecord: "42", SamRecord: "77",
	ListTitle:        "List Orders",
	GetTitle:         "Get Order Details",
	ListDescription:  "List hardware and procurement orders owned by the current user, including status, pricing summary, customer, shipping tracking, line items and fulfillment timeline.",
	GetDescription:   "Get full details for one order owned by the current user by orderID, including line items, totals, carrier tracking and fulfillment timeline.",
	FieldDescription: "Order identifier (for example '42' or login-prefixed 'alex-42').",
	Build:            records.BuildOrder,
}

func main() { host.Main(definition.Name, definition.Run) }
