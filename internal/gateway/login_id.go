package gateway

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var numericID = regexp.MustCompile(`^[0-9]{1,18}$`)

// A ticket keeps its leading T. A bare number is an order ID, not a ticket.
func validToolID(field, id string) bool {
	if field == "ticketID" {
		digits, ok := strings.CutPrefix(id, "T")
		return ok && numericID.MatchString(digits)
	}
	return numericID.MatchString(id)
}

// Only the verified login may prefix an ID. Strip it before issuing
// the resource grant so the token, audit ID and forwarded argument agree.
func canonicalToolArgs(args json.RawMessage, field, login string) (json.RawMessage, bool) {
	var params map[string]json.RawMessage
	if json.Unmarshal(args, &params) != nil {
		return nil, false
	}
	value, present := params[field]
	if !present {
		return args, true // Collection calls have no ID.
	}
	var id string
	if json.Unmarshal(value, &id) != nil {
		return nil, false
	}
	if validToolID(field, id) {
		return args, true
	}
	id, ok := strings.CutPrefix(id, login+"-")
	if !ok || login == "" || !validToolID(field, id) {
		return nil, false
	}
	params[field], _ = json.Marshal(id)
	out, err := json.Marshal(params)
	return out, err == nil
}

// The demo returns one JSON text block, either a record or a list of records.
// Preserve the shape and all other fields, including large JSON numbers.
func prefixResultIDs(result *mcp.CallToolResult, field, login string) bool {
	if len(result.Content) == 0 {
		return false
	}
	text, ok := result.Content[0].(*mcp.TextContent)
	if !ok {
		return false
	}
	data := []byte(strings.TrimSpace(text.Text))
	var rows []map[string]json.RawMessage
	var output any
	if len(data) > 0 && data[0] == '{' {
		var row map[string]json.RawMessage
		if json.Unmarshal(data, &row) != nil {
			return false
		}
		rows = append(rows, row)
		output = row
	} else {
		if json.Unmarshal(data, &rows) != nil || rows == nil {
			return false
		}
		output = rows
	}
	for _, row := range rows {
		var id string
		if json.Unmarshal(row[field], &id) != nil || !validToolID(field, id) {
			return false
		}
		row[field], _ = json.Marshal(login + "-" + id)
	}
	encoded, err := json.Marshal(output)
	if err != nil {
		return false
	}
	text.Text = string(encoded)
	return true
}
