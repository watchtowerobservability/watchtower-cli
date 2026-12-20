package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

// Retest item 6: `wtctl how` answers a manifest feature with its example, `wtctl schema --examples`
// lists them, and every printed file passes `wtctl validate`.
func TestHowAndSchemaShowExamplesThatValidate(t *testing.T) {
	ctx := context.Background()
	for q, id := range map[string]string{
		"MonitorDefaults":                  "monitor-defaults",
		"defaults generate":                "defaults-generate",
		"overlays -f base -f overlay":      "overlays",
		"status page forEach":              "status-page-foreach",
		"Dashboard fromTemplate":           "dashboard-from-template",
		"git-sync of one directory":        "git-sync-directory",
		"Coolify deploy source mapping":    "coolify-deploy-source",
		"service is silent on purpose now": "",
	} {
		var out bytes.Buffer
		if err := howMain(ctx, []string{q}, &out); err != nil {
			t.Fatal(q, err)
		}
		if got := out.String(); id != "" && !strings.HasPrefix(got, "example: "+id+"\n") || id == "" && (strings.Contains(got, "example: ") || !strings.Contains(got, "freshness_rule")) {
			t.Fatalf("how %q:\n%s", q, got)
		}
	}
	var out bytes.Buffer
	if err := schemaMain(ctx, []string{"--examples"}, &out); err != nil || strings.Count(out.String(), "example: ") != len(ascode.Examples) {
		t.Fatalf("schema --examples: %v\n%s", err, out.String())
	}
	out.Reset()
	if err := schemaMain(ctx, []string{"--examples", "--kind", "StatusPage"}, &out); err != nil || !strings.Contains(out.String(), "forEach: {monitors: {tag: {public: \"true\"}}}") || strings.Count(out.String(), "example: ") != 1 {
		t.Fatalf("schema --examples --kind StatusPage: %v\n%s", err, out.String())
	}
	if err := schemaMain(ctx, []string{"--examples", "--kind", "Silence"}, &out); err == nil {
		t.Fatal("a kind without an example must say so")
	}
	t.Setenv("WT_STATUSPAGE_PUBLIC_URL", "https://status.example.com/hooks/watchtower")
	t.Setenv("WT_STATUSPAGE_PUBLIC_SECRET", "s")
	for _, e := range ascode.Examples {
		dir := t.TempDir()
		var args []string
		for _, f := range e.Files {
			p := filepath.Join(dir, filepath.FromSlash(f.Name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(f.Body), 0o644); err != nil {
				t.Fatal(err)
			}
			args = append(args, "-f", p)
		}
		out.Reset()
		if err := validateMain(ctx, args, &out); err != nil || !strings.Contains(out.String(), "valid") {
			t.Fatalf("validate %s: %v\n%s", e.ID, err, out.String())
		}
	}
}

// Retest item 7: without --window the backtest is tried again with a range that fits the
// evaluation cap; a window the caller named is sent once and the refusal reported.
func TestAlertsBacktestDefaultWindowFitsTheCap(t *testing.T) {
	var spans []time.Duration
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/alert-rules"):
			_, _ = w.Write([]byte(`{"data":[{"id":"rul_1","name":"errors"}],"next_cursor":null}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/alert-rules:backtest"):
			var in struct{ From, To time.Time }
			_ = json.NewDecoder(r.Body).Decode(&in)
			spans = append(spans, in.To.Sub(in.From))
			if in.To.Sub(in.From) > 12*time.Hour {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"title":"Unprocessable","status":422,"detail":"the range holds more than 8640 evaluations; shorten it or raise every_s"}`))
				return
			}
			_, _ = w.Write([]byte(`{"evaluations":8640,"firing_count":2,"firing_seconds":60,"est_notifications":2,"transitions":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	conn := []string{"--api", srv.URL, "--key", "k", "--project", "prj_1"}
	var o apiOpts
	var out bytes.Buffer
	if err := alertsBacktest(context.Background(), newAPIFlags("alerts backtest", &o), &o, append([]string{"errors"}, conn...), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "errors: 8640 evaluations, fired 2 time(s)") || len(spans) != 2 || spans[0] != 24*time.Hour || spans[1] != 12*time.Hour {
		t.Fatalf("out %q, ranges %v", out.String(), spans)
	}
	spans = nil
	var o2 apiOpts
	err := alertsBacktest(context.Background(), newAPIFlags("alerts backtest", &o2), &o2, append([]string{"errors", "--window", "7d"}, conn...), &out)
	if err == nil || !strings.Contains(err.Error(), "8640 evaluations") || len(spans) != 1 {
		t.Fatalf("a named window is sent as it is: %v, %v", err, spans)
	}
}

// Retest item 8: `project delete` takes the project's rate-limit hits file with it, and the
// --recover usage names --project.
func TestProjectDeleteRemovesItsRateLimitFile(t *testing.T) {
	cfg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfg)
	dir, err := watchtowerDir()
	if err != nil {
		t.Fatal(err)
	}
	gone, kept := ascode.RateHitsPath(dir, "prj_del"), ascode.RateHitsPath(dir, "prj_other")
	for _, p := range []string{gone, kept} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete || r.URL.Path != "/v1/projects/prj_del" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	var out bytes.Buffer
	if err := projectMain(context.Background(), []string{"delete", "prj_del", "--api", srv.URL, "--key", "k"}, &out); err != nil || out.String() != "deleted prj_del\n" {
		t.Fatalf("%v, %q", err, out.String())
	}
	if fileExists(gone) || !fileExists(kept) {
		t.Fatalf("only the deleted project's file goes: gone %v, kept %v", fileExists(gone), fileExists(kept))
	}
	if !strings.Contains(asCodeUsage, "wtctl apply --recover <apply-id> [--project <id>]") {
		t.Fatal("the --recover usage must name --project")
	}
}

// Retest item 1: `apply --resume <id> --quiet` prints the secrets the killed run saved and never
// showed, once, and only then is the journal gone; `--recover` has nothing left.
func TestApplyResumeQuietPrintsTheSecretsOfTheKilledRun(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	srv, dir, conn := setup(t)
	inner := srv.Config.Handler
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/meta":
			_, _ = w.Write([]byte(`{"features":["async_apply"]}`))
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/applies/apl_dead"):
			_, _ = w.Write([]byte(`{"id":"apl_dead","status":"succeeded","secrets":[]}`)) // made of the caller's own writes
		default:
			inner.ServeHTTP(w, r)
		}
	})
	state, err := watchtowerDir()
	if err != nil {
		t.Fatal(err)
	}
	journal := ascode.JournalPath(state, "apl_dead")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	saved := `{"pid":0,"started":1}` + "\n" + `{"kind":"HealthToken","name":"old","id":"hlt_0","field":"token","value":"wth_before_the_kill"}` + "\n"
	if err := os.WriteFile(journal, []byte(saved), 0o600); err != nil {
		t.Fatal(err)
	}
	var secrets, out bytes.Buffer
	secretOut = &secrets
	if err := applyMain(context.Background(), append([]string{"-f", dir, "--resume", "apl_dead", "--quiet"}, conn...), &out); err != nil {
		t.Fatal(err, out.String())
	}
	if got := secrets.String(); strings.Count(got, "wth_before_the_kill") != 1 || !strings.Contains(got, "HealthToken/old: token wth_before_the_kill (shown once; store it now)") {
		t.Fatalf("the earlier secret must be printed once: %q", got)
	}
	if !strings.Contains(out.String(), "apply id apl_dead") || fileExists(journal) {
		t.Fatalf("out %q, journal still there: %v", out.String(), fileExists(journal))
	}
	err = applyMain(context.Background(), append([]string{"--recover", "apl_dead"}, conn...), &out)
	if err == nil || !strings.Contains(err.Error(), "no saved secrets for apply apl_dead") {
		t.Fatalf("recover after the resume: %v", err)
	}
}
