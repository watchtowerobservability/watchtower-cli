package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestConfigSetLsUnset(t *testing.T) {
	doc := map[string]any{"log_levels": []any{map[string]any{"logger": "*", "level": "warn"}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/projects/p1/sdk-config" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodPut {
			doc = map[string]any{}
			_ = json.NewDecoder(r.Body).Decode(&doc)
		}
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer srv.Close()
	flags := []string{"--api", srv.URL, "--key", "k", "--project", "p1"}
	run := func(a ...string) string {
		var out bytes.Buffer
		if err := configMain(context.Background(), append(a, flags...), &out); err != nil {
			t.Fatalf("%v: %v", a, err)
		}
		return out.String()
	}
	run("set", "log-level", "db:*", "debug", "--for", "30m", "--service", "api")
	run("set", "log-level", "db:*", "trace", "--for", "30m", "--service", "api") // same id: replaced
	run("set", "kill", "calls", "--for", "5m")
	ovs := doc["overrides"].([]any)
	if len(ovs) != 2 {
		t.Fatalf("want 2 overrides, got %v", ovs)
	}
	first := ovs[1].(map[string]any)
	if first["id"] != "kill:calls" || doc["log_levels"] == nil {
		t.Fatalf("order or base rules lost: %v", doc)
	}
	exp := int64(ovs[0].(map[string]any)["expires_at"].(float64))
	if d := time.Until(time.Unix(exp, 0)); d < 29*time.Minute || d > 31*time.Minute {
		t.Fatalf("expiry %v", d)
	}
	if ls := run("ls"); !strings.Contains(ls, "log-level:db:*@api") || !strings.Contains(ls, "trace") {
		t.Fatalf("ls: %s", ls)
	}
	run("unset", "kill:calls")
	if len(doc["overrides"].([]any)) != 1 {
		t.Fatalf("unset left %v", doc["overrides"])
	}
	if err := configMain(context.Background(), append([]string{"set", "sample-rate", "x", "2"}, flags...), &bytes.Buffer{}); err == nil {
		t.Fatal("rate 2 accepted")
	}
}
