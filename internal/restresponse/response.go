// Package restresponse is for JSON business APIs only. Never wrap MCP traffic.
package restresponse

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"go.opentelemetry.io/otel/trace"
)

type Meta struct {
	TraceID    string `json:"traceId"`
	NextCursor string `json:"nextCursor,omitempty"`
}
type Success struct {
	Data any  `json:"data"`
	Meta Meta `json:"meta"`
}
type Field struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}
type Problem struct {
	Type    string  `json:"type"`
	Title   string  `json:"title"`
	Status  int     `json:"status"`
	Detail  string  `json:"detail"`
	Code    string  `json:"code"`
	TraceID string  `json:"traceId"`
	Errors  []Field `json:"errors,omitempty"`
}

func traceID(ctx context.Context) (string, error) {
	id := trace.SpanContextFromContext(ctx).TraceID()
	if !id.IsValid() {
		return "", errors.New("start request telemetry before writing responses")
	}
	return id.String(), nil
}

func write(w http.ResponseWriter, status int, kind, id string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", kind)
	w.Header().Set("X-Trace-Id", id)
	w.WriteHeader(status)
	_, err = w.Write(raw)
	return err
}

func OK(ctx context.Context, w http.ResponseWriter, data any) error {
	return success(ctx, w, 200, data, "")
}
func Created(ctx context.Context, w http.ResponseWriter, location string, data any) error {
	if location == "" {
		return errors.New("created response requires Location")
	}
	w.Header().Set("Location", location)
	return success(ctx, w, 201, data, "")
}
func Page[T any](ctx context.Context, w http.ResponseWriter, data []T, nextCursor string) error {
	if data == nil {
		data = []T{}
	}
	return success(ctx, w, 200, data, nextCursor)
}
func success(ctx context.Context, w http.ResponseWriter, status int, data any, next string) error {
	id, err := traceID(ctx)
	if err != nil {
		return err
	}
	return write(w, status, "application/json", id, Success{Data: data, Meta: Meta{TraceID: id, NextCursor: next}})
}
func NoContent(ctx context.Context, w http.ResponseWriter) error {
	id, err := traceID(ctx)
	if err != nil {
		return err
	}
	w.Header().Set("X-Trace-Id", id)
	w.WriteHeader(204)
	return nil
}

// Fail receives stable codes and safe, user-facing messages. Never pass raw errors.
func Fail(ctx context.Context, w http.ResponseWriter, status int, code, detail string, fields ...Field) error {
	id, err := traceID(ctx)
	if err != nil {
		return err
	}
	if status < 400 || status >= 600 || http.StatusText(status) == "" || code == "" || detail == "" {
		return errors.New("invalid API error")
	}
	if status == 401 {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	p := Problem{Type: "urn:mcp-gateway:problem:" + strings.ToLower(strings.ReplaceAll(code, "_", "-")), Title: http.StatusText(status), Status: status, Detail: detail, Code: code, TraceID: id, Errors: fields}
	return write(w, status, "application/problem+json", id, p)
}
