package ascode

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestVerifyBeforeScrubAndBacktest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch {
		case strings.HasSuffix(r.URL.Path, "/issue-settings/scrub-preview"):
			tags, _ := body["tags"].(map[string]any)
			tags["email"] = "[Filtered]"
			_ = json.NewEncoder(w).Encode(body)
		case strings.HasSuffix(r.URL.Path, "/alert-rules:backtest"):
			if body["rule"].(map[string]any)["name"] != "noisy" {
				t.Errorf("backtest body: %v", body)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"firing_count": 5})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c, err := New(srv.URL, "k", "prj_x", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	issue := &Doc{Kind: "IssueSettings", Spec: map[string]any{"assert": map[string]any{"scrubPreview": map[string]any{
		"message": "x", "tags": map[string]any{"lucida_id": "L1", "email": "a@b.c"}, "keep": []any{"tags.lucida_id", "tags.email"}}}}}
	rule := &Doc{Kind: "AlertRule", Spec: map[string]any{"kind": "log_count", "backtest": map[string]any{"window": "7d", "maxFires": 2.0}}}
	probs := c.VerifyBefore(context.Background(), []Change{
		{Op: OpUpdate, Kind: "IssueSettings", doc: issue},
		{Op: OpCreate, Kind: "AlertRule", Name: "noisy", doc: rule},
	})
	if len(probs) != 2 || !strings.Contains(probs[0], "tags.email must survive") || !strings.Contains(probs[1], "fired 5 times") {
		t.Fatalf("problems: %q", probs)
	}
}

func TestVerifyHelpers(t *testing.T) {
	if d, err := window("7d"); err != nil || d != 7*24*time.Hour {
		t.Fatalf("7d: %v %v", d, err)
	}
	if !sameExpr("expression", "a>1", "a > 1") || sameExpr("name", "a>1", "a > 1") || sameExpr("expr", "a>1", "a>2") {
		t.Fatal("sameExpr")
	}
	got := ReadBack([]Change{{Op: OpNoop}, {Op: OpUpdate, Kind: "Monitor", Name: "m", Fields: []string{"interval_s: 60 -> 30"}}})
	if len(got) != 1 || got[0] != "Monitor/m: interval_s: 60 -> 30" {
		t.Fatalf("readback: %q", got)
	}
}
