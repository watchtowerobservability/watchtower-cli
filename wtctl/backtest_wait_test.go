package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBacktestGivesUpAndSaysWhenItWasCut(t *testing.T) {
	done := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if done {
			_, _ = w.Write([]byte(`{"evaluations":7,"incomplete":true,"transitions":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"j1","status":"in_progress","done":3,"total":9}`))
	}))
	defer srv.Close()
	was := backtestWait
	backtestWait = 50 * time.Millisecond
	defer func() { backtestWait = was }()
	run := func() (string, error) {
		var out bytes.Buffer
		body := map[string]any{"from": "2026-01-01T00:00:00Z", "to": "2026-01-02T00:00:00Z"}
		err := backtestRun(context.Background(), srv.URL, &apiOpts{key: "k"}, "r", body, 60, false, &out)
		return out.String(), err
	}
	if _, err := run(); err == nil || !strings.Contains(err.Error(), "did not finish within") {
		t.Fatalf("a job that never ends: %v", err)
	}
	done, backtestWait = true, was
	if out, err := run(); err != nil || !strings.Contains(out, "INCOMPLETE") {
		t.Fatalf("%q %v", out, err)
	}
}
