package ascode

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// failingApply runs an apply whose last write (the monitor) fails, against an API whose own
// rollback answers serverOK. It returns the error text and the calls made after the failure.
func failingApply(t *testing.T, serverOK bool) (string, []string) {
	t.Helper()
	var calls []string
	failed := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rel := strings.TrimPrefix(r.URL.Path, "/v1/projects/prj_t/")
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if failed {
			line := r.Method + " " + rel
			if _, null := body["base_url"]; null && body["base_url"] == nil {
				line += " base_url=null"
			}
			calls = append(calls, line)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && rel == "settings/product-analytics":
			_, _ = w.Write([]byte(`{"kind":null,"base_url":null}`))
		case r.Method == http.MethodGet && (rel == "templates" || rel == "monitors"):
			_, _ = w.Write([]byte(`{"data":[],"next_cursor":null}`))
		case r.Method == http.MethodPost && rel == "templates":
			_, _ = w.Write([]byte(`{"id":"tpl_1"}`))
		case r.Method == http.MethodPost && rel == "monitors":
			failed = true
			http.Error(w, `{"detail":"boom"}`, http.StatusUnprocessableEntity)
		case r.Method == http.MethodPost && strings.HasSuffix(rel, "/rollback"):
			if serverOK {
				_, _ = w.Write([]byte(`{"ok":true,"objects":[{"kind":"template","id":"tpl_1","ok":true}]}`))
			} else {
				_, _ = w.Write([]byte(`{"ok":false,"objects":[{"kind":"settings","id":"settings/product-analytics","ok":false,"status":422}]}`))
			}
		case r.Method == http.MethodPut && rel == "settings/product-analytics":
			if body["base_url"] == nil {
				http.Error(w, `{"detail":"base_url: invalid type: null, expected a string"}`, http.StatusUnprocessableEntity)
				return
			}
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodDelete && rel == "settings/product-analytics":
			w.WriteHeader(http.StatusNoContent)
		default: // DELETE templates/tpl_1: the server's partial rollback already removed it
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c, err := New(srv.URL, "k", "prj_t", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	c.ApplyID = "apl_1"
	docs, err := ParseDocs([]byte(`apiVersion: watchtower.dev/v1
kind: ProductAnalytics
metadata: {name: pa}
spec: {kind: posthog, base_url: "https://ph.example"}
---
apiVersion: watchtower.dev/v1
kind: Template
metadata: {name: t1}
spec: {channel_kind: slack, body: x}
---
apiVersion: watchtower.dev/v1
kind: Monitor
metadata: {name: m1}
spec: {kind: http, interval_s: 60}
`))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := c.Plan(context.Background(), docs, false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Apply(context.Background(), plan, false, io.Discard)
	if err == nil {
		t.Fatal("the monitor create must fail the apply")
	}
	return err.Error(), calls
}

// B-C: when the server rolled the apply back, the client undoes nothing itself.
func TestNoClientUndoAfterAServerRollback(t *testing.T) {
	msg, calls := failingApply(t, true)
	if len(calls) != 1 || calls[0] != "POST applies/apl_1/rollback" || !strings.Contains(msg, "rolled back apply apl_1") {
		t.Fatalf("calls %v\n%s", calls, msg)
	}
}

// B-C: when the server rollback is incomplete, the client undo counts an already deleted object
// as undone and resets a never-set singleton with DELETE instead of a PUT of nulls.
func TestClientUndoAfterAFailedServerRollback(t *testing.T) {
	msg, calls := failingApply(t, false)
	got := strings.Join(calls, ", ")
	if got != "POST applies/apl_1/rollback, DELETE templates/tpl_1, DELETE settings/product-analytics" {
		t.Fatalf("calls: %s", got)
	}
	if !strings.Contains(msg, "rolled back 2 change(s)") || strings.Contains(msg, "undo ") {
		t.Fatalf("msg: %s", msg)
	}
}
