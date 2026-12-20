package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

// Item 4: a 429 creates the project's rate-limit file, `project delete` removes it.
func TestRateLimitFileOfAProject(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	limited := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		case limited:
			limited = false
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			_, _ = w.Write([]byte(`{"data":[],"next_cursor":null}`))
		}
	}))
	defer srv.Close()
	c, err := cliClient(ascode.New(srv.URL, "k", "prj_a", srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.List(context.Background(), ascode.ByKind("Monitor")); err != nil {
		t.Fatal(err)
	}
	dir, _ := watchtowerDir()
	path := ascode.RateHitsPath(dir, "prj_a")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("a 429 leaves %s: %v", path, err)
	}
	if err := projectMain(context.Background(), []string{"delete", "prj_a", "--api", srv.URL, "--key", "k"}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("project delete keeps %s: %v", path, err)
	}
}

// `doctor --prune` removes a file only on a 404.
func TestDoctorPruneRemovesOnlyMissingProjects(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(map[string]int{"/v1/projects/prj_gone": 404, "/v1/projects/prj_live": 200, "/v1/projects/prj_err": 500}[r.URL.Path])
	}))
	defer srv.Close()
	t.Setenv("WT_API", srv.URL)
	t.Setenv("WT_API_KEY", "k")
	dir, _ := watchtowerDir()
	for _, p := range []string{"prj_gone", "prj_live", "prj_err"} {
		ascode.NoteRateHit(ascode.RateHitsPath(dir, p), time.Now())
	}
	var out bytes.Buffer
	if err := pruneRateFiles(context.Background(), &out, false); err != nil {
		t.Fatal(err)
	}
	for p, kept := range map[string]bool{"prj_gone": false, "prj_live": true, "prj_err": true} {
		if _, err := os.Stat(ascode.RateHitsPath(dir, p)); (err == nil) != kept {
			t.Fatalf("%s: %v\n%s", p, err, out.String())
		}
	}
	t.Setenv("WT_API", "http://127.0.0.1:1") // no answer: nothing is removed
	if err := pruneRateFiles(context.Background(), &out, false); err != nil || !strings.Contains(out.String(), "removed 0 of 2") {
		t.Fatalf("%v\n%s", err, out.String())
	}
}

// Item 5c: without --window a rule is replayed over the longest range that fits, and it is named.
func TestBacktestWithoutWindowUsesTheLongest(t *testing.T) {
	var from, to string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/alert-rules"):
			_, _ = w.Write([]byte(`{"data":[{"id":"alr_1","name":"errors"}],"next_cursor":null}`))
		case strings.HasSuffix(r.URL.Path, "/alert-rules/alr_1"):
			_, _ = w.Write([]byte(`{"id":"alr_1","every_s":60}`))
		default:
			var body struct{ From, To string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			from, to = body.From, body.To
			_, _ = w.Write([]byte(`{"evaluations":8640,"firing_count":0,"firing_seconds":0,"est_notifications":0}`))
		}
	}))
	defer srv.Close()
	args := []string{"backtest", "--api", srv.URL, "--key", "k", "--project", "p", "errors"}
	var out bytes.Buffer
	if err := alertsMain(context.Background(), args, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "errors (window 6d): 8640 evaluations") {
		t.Fatalf("%s (%s to %s)", out.String(), from, to)
	}
	out.Reset()
	if err := alertsMain(context.Background(), append([]string{"backtest", "--json"}, args[1:]...), &out); err != nil || !strings.Contains(out.String(), `"window": "6d"`) {
		t.Fatalf("%v %s", err, out.String())
	}
}
