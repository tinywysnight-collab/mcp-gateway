package main

import (
	"example.com/mcp-gateway/internal/gateway"
	"example.com/mcp-gateway/internal/host"
)

func main() { host.Main("gateway", gateway.Run) }
