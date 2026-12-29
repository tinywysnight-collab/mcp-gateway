package main

import (
	"example.com/mcp-gateway/demos/internal/records"
	"example.com/mcp-gateway/sdk/host"
)

var definition = records.Definition{
	Name: "order", Path: "/orders", Field: "orderID", Permission: "order.read",
	Get: "get_order", List: "list_orders", AlexRecord: "42", SamRecord: "77",
}

func main() { host.Main(definition.Name, definition.Run) }
