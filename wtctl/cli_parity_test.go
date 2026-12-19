package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParityCommandsHitTheirRoutes(t *testing.T) {
	seen := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen[r.Method+" "+r.URL.Path] = r.URL.RawQuery
		switch r.URL.Path {
		case "/v1/projects/p/readiness":
			_, _ = w.Write([]byte(`{"ready":false,"project":[{"id":"alert_routes","status":"fail","detail":"rule x routes to a deleted receiver"}],"services":[]}`))
		case "/v1/projects/p/agents":
			_, _ = w.Write([]byte(`{"data":[{"id":"a1","hostname":"h","labels":{"wt.duplicate_of":"a0"}}]}`))
		case "/v1/projects/p/checkins":
			_, _ = w.Write([]byte(`{"data":[{"monitor_id":"m1","name":"nightly"}]}`))
		case "/v1/projects/p/cron-monitors/m1/timeline":
			_, _ = w.Write([]byte(`{"state":"failing","bad_streak":2,"good_streak":0,"data":[{"at":"t","status":"missed"}]}`))
		case "/v1/projects/p/activity/subjects/u 1/erase":
			_, _ = w.Write([]byte(`{"account":"erased","actor":"none","sessions_revoked":1,"job_id":"j1"}`))
		default:
			_, _ = w.Write([]byte(`{"data":[]}`))
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	flags := []string{"--api", srv.URL, "--key", "k", "--project", "p"}
	var out bytes.Buffer
	if err := readinessMain(ctx, append([]string{"--failing"}, flags...), &out); err == nil || err.Error() != "not ready" {
		t.Fatalf("readiness err %v", err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(agentsMain(ctx, append([]string{"ls"}, flags...), &out))
	must(checkinsMain(ctx, append([]string{"timeline", "nightly", "--hours", "48"}, flags...), &out))
	must(alertsMain(ctx, append([]string{"ls", "--receiver", "rcv_1"}, flags...), &out))
	must(conditionsMain(ctx, append([]string{"ls", "--attr", "job=sync"}, flags...), &out))
	must(activityMain(ctx, append([]string{"stats", "--by", "metadata.plan", "--account", "acc"}, flags...), &out))
	must(activityMain(ctx, append([]string{"events", "--cursor-at", "2026-12-01T00:00:00Z", "--total"}, flags...), &out))
	must(eraseMain(ctx, append([]string{"activity-subject", "u 1"}, flags...), &out))
	for route, want := range map[string]string{
		"GET /v1/projects/p/readiness":                    "only=failing",
		"GET /v1/projects/p/cron-monitors/m1/timeline":    "hours=48",
		"GET /v1/projects/p/alerts":                       "receiver_id=rcv_1",
		"GET /v1/projects/p/conditions":                   "attr.job=sync",
		"GET /v1/projects/p/activity/stats":               "account_id=acc&by=metadata.plan",
		"GET /v1/projects/p/activity/events":              "cursor_at=2026-12-01T00%3A00%3A00Z",
		"POST /v1/projects/p/activity/subjects/u 1/erase": "",
	} {
		q, ok := seen[route]
		if !ok || !strings.Contains(q, want) {
			t.Errorf("%s: query %q (seen %v), want %q", route, q, ok, want)
		}
	}
	for _, s := range []string{"alert_routes", "warning: agent a1 on h duplicates a0", "missed", "state failing", "account erased"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("output lacks %q:\n%s", s, out.String())
		}
	}
	if err := activityMain(ctx, append([]string{"stats"}, flags...), &out); err == nil {
		t.Fatal("stats without --by must fail")
	}
}
