package main

import (
	"example.com/mcp-gateway/demos/internal/recordtest"
	"testing"
)

func TestPermissionMetadata(t *testing.T) { recordtest.PermissionMetadata(t, definition) }
func TestOwnerAndScope(t *testing.T)      { recordtest.OwnerAndScope(t, definition) }
