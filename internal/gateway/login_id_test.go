package gateway

import (
	"encoding/json"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestLoginPrefixedTicketID(t *testing.T) {
	const login = "sam-guest@outlook.example"
	for _, tc := range []struct{ field, id, user, want string }{
		{"ticketID", login + "-T8", login, "T8"},
		{"ticketID", "T8", login, "T8"},
		{"ticketID", "T8", "", "T8"},
		{"ticketID", login + "-T8", "", ""},
		{"ticketID", login + "-T8", "sam", ""},
		{"ticketID", "8", login, ""},
		{"ticketID", login + "-8", login, ""},
		{"ticketID", "T", login, ""},
		{"ticketID", "TT8", login, ""},
		{"ticketID", "T1234567890123456789", login, ""},
		{"orderID", "T8", login, ""},
		{"orderID", login + "-T8", login, ""},
	} {
		arg, _ := json.Marshal(map[string]string{tc.field: tc.id})
		got, ok := canonicalToolArgs(arg, tc.field, tc.user)
		want, _ := json.Marshal(map[string]string{tc.field: tc.want})
		if ok != (tc.want != "") || (ok && string(got) != string(want)) {
			t.Errorf("unexpected normalization of %s %q for %q", tc.field, tc.id, tc.user)
		}
	}
	for _, tc := range []struct{ in, want string }{
		{`{"ticketID":"T8"}`, `{"ticketID":"sam-guest@outlook.example-T8"}`},
		{`[{"ticketID":"T8"},{"ticketID":"T9"}]`, `[{"ticketID":"sam-guest@outlook.example-T8"},{"ticketID":"sam-guest@outlook.example-T9"}]`},
		{`[{"ticketID":"T8"},{"ticketID":"9"}]`, ""},
	} {
		block := &mcp.TextContent{Text: tc.in}
		ok := prefixResultIDs(&mcp.CallToolResult{Content: []mcp.Content{block}}, "ticketID", login)
		if ok != (tc.want != "") || (ok && block.Text != tc.want) || (!ok && block.Text != tc.in) {
			t.Errorf("unexpected ticket result %s for %s", block.Text, tc.in)
		}
	}
}

func TestLoginPrefixedOrderID(t *testing.T) {
	const login = "alex-lee+demo@example.test"
	for _, tc := range []struct{ arg, user, want string }{
		{`{"orderID":"alex-lee+demo@example.test-42"}`, login, `{"orderID":"42"}`},
		{`{"orderID":"42"}`, login, `{"orderID":"42"}`},
		{`{"orderID":"42"}`, "", `{"orderID":"42"}`},
		{`{"orderID":"alex-lee+demo@example.test-42"}`, "", ""},
		{`{"orderID":"alex-lee+demo@example.test-42"}`, "alex", ""},
		{`{"orderID":"alex-lee+demo@example.test-../42"}`, login, ""},
		{`{"orderID":"alex-lee+demo@example.test-"}`, login, ""},
		{`{"orderID":"-42"}`, "", ""},
	} {
		got, ok := canonicalToolArgs(json.RawMessage(tc.arg), "orderID", tc.user)
		if ok != (tc.want != "") || string(got) != tc.want {
			t.Errorf("canonicalToolArgs(%s, %q) = %s, %v", tc.arg, tc.user, got, ok)
		}
	}
	for _, tc := range []struct{ in, want string }{
		{`[]`, `[]`},
		{`{"orderID":"42"}`, `{"orderID":"alex-lee+demo@example.test-42"}`},
		{`[{"orderID":"42","total":9007199254740993},{"orderID":"77"}]`, `[{"orderID":"alex-lee+demo@example.test-42","total":9007199254740993},{"orderID":"alex-lee+demo@example.test-77"}]`},
		{`[{"orderID":"42"},{"ticketID":"T9"}]`, ""},
		{`{"orderID":"untrusted-42"}`, ""},
	} {
		block := &mcp.TextContent{Text: tc.in}
		result := &mcp.CallToolResult{Content: []mcp.Content{block}}
		ok := prefixResultIDs(result, "orderID", login)
		if ok != (tc.want != "") || (ok && block.Text != tc.want) || (!ok && block.Text != tc.in) {
			t.Errorf("prefixResultIDs(%s) = %s, %v", tc.in, block.Text, ok)
		}
	}
}
