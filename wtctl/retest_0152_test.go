package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
	"github.com/watchtowerobservability/watchtower-cli/internal/ascode/ascodetest"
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
	if err := schemaMain(ctx, []string{"--examples", "--kind", "StatusPage"}, &out); err != nil || !strings.Contains(out.String(), "forEach: {monitors: {tag: public}}") || strings.Count(out.String(), "example: ") != 1 {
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

// Retest item 7: a backtest is tried again with a range that fits the evaluation cap, and a
// window the caller named that had to be shortened is said to be.
func TestAlertsBacktestDefaultWindowFitsTheCap(t *testing.T) {
	var spans []time.Duration
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/alert-rules"):
			_, _ = w.Write([]byte(`{"data":[{"id":"rul_1","name":"errors"}],"next_cursor":null}`))
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/alert-rules/rul_1"):
			_, _ = w.Write([]byte(`{"id":"rul_1","every_s":60}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/alert-rules:backtest"):
			var in struct{ From, To time.Time }
			_ = json.NewDecoder(r.Body).Decode(&in)
			spans = append(spans, in.To.Sub(in.From))
			if in.To.Sub(in.From) > 2016*time.Minute { // a rule with the lower cap
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"title":"Unprocessable","status":422,"detail":"the range holds more than 2016 evaluations; shorten it or raise every_s"}`))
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
	if !strings.Contains(out.String(), "errors (window 33h36m0s): 8640 evaluations, fired 2 time(s)") || len(spans) != 2 || spans[0] != 6*24*time.Hour || spans[1] != 2016*time.Minute {
		t.Fatalf("out %q, ranges %v", out.String(), spans)
	}
	spans = nil
	out.Reset()
	var o2 apiOpts
	if err := alertsBacktest(context.Background(), newAPIFlags("alerts backtest", &o2), &o2, append([]string{"errors", "--window", "7d"}, conn...), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "errors (window 33h36m0s, shortened from 7d: ") || len(spans) != 2 || spans[0] != 7*24*time.Hour {
		t.Fatalf("out %q, ranges %v", out.String(), spans)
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

// serverApplies adds the server-side apply to the test API: `POST applies` runs the ops against
// it at once and stores the apply under its Idempotency-Key, which answers it ever after.
type serverApplies struct {
	inner http.Handler
	keys  []string       // Idempotency-Key of every POST applies
	byKey map[string]int // ops of the apply the key started
	runs  int
	end   string // status of the stored apply; "" is succeeded
}

func (a *serverApplies) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	base := "/v1/projects/" + ascodetest.Project + "/"
	switch {
	case r.URL.Path == "/v1/meta":
		_, _ = w.Write([]byte(`{"features":["async_apply"]}`))
	case r.Method == http.MethodPost && r.URL.Path == base+"applies":
		key := r.Header.Get("Idempotency-Key")
		a.keys = append(a.keys, key)
		if n, ok := a.byKey[key]; ok { // before the body, like the API
			w.WriteHeader(http.StatusAccepted)
			_, _ = fmt.Fprintf(w, `{"apply_id":"apl_srv","status":%q,"total":%d,"replayed":true}`, cmp.Or(a.end, "succeeded"), n)
			return
		}
		var in struct {
			Ops []struct {
				Method, Path string
				Body         json.RawMessage
			}
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if len(in.Ops) == 0 {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"detail":"ops must hold 1 to 20000 operations (got 0)"}`))
			return
		}
		for _, op := range in.Ops {
			req := httptest.NewRequest(op.Method, base+op.Path, bytes.NewReader(op.Body))
			req.Header = r.Header.Clone()
			a.inner.ServeHTTP(httptest.NewRecorder(), req)
		}
		a.byKey[key] = len(in.Ops)
		a.runs++
		w.WriteHeader(http.StatusAccepted)
		_, _ = fmt.Fprintf(w, `{"apply_id":"apl_srv","status":"running","total":%d,"replayed":false}`, len(in.Ops))
	case r.Method == http.MethodGet && r.URL.Path == base+"applies/apl_srv":
		n := a.byKey[a.keys[0]]
		_, _ = fmt.Fprintf(w, `{"id":"apl_srv","status":%q,"done":%d,"total":%d,"secrets":[]}`, cmp.Or(a.end, "succeeded"), n, n)
	default:
		a.inner.ServeHTTP(w, r)
	}
}

// 0.16.1: `apply --idempotency-key k` twice. The first run is stored under the key (the server
// runs it, the CLI waits); the second finds nothing to apply and prints the first one's apply id.
func TestApplyIdempotencyKeyReplaysTheApplyIDOnAnEmptyPlan(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	srv, dir, conn := setup(t)
	api := &serverApplies{inner: srv.Config.Handler, byKey: map[string]int{}}
	srv.Config.Handler = api
	args := append([]string{"-f", dir, "--idempotency-key", "k2"}, conn...)
	var out bytes.Buffer
	if err := applyMain(context.Background(), args, &out); err != nil {
		t.Fatal(err, out.String())
	}
	if got := out.String(); !strings.Contains(got, "applied 5 change(s)\n") || !strings.Contains(got, "apply id apl_srv") || srv.Count("Monitor") != 1 {
		t.Fatalf("first run: %q", got)
	}
	for _, more := range [][]string{nil, {"--async"}, {"--quiet"}, {"--kinds", "Monitor"}} { // again, in every form; the last one plans nothing
		out.Reset()
		if err := applyMain(context.Background(), append(more, args...), &out); err != nil {
			t.Fatal(err, out.String())
		}
		if got := out.String(); !strings.HasPrefix(got, "apply id apl_srv (idempotent replay)\n") {
			t.Fatalf("replay %v: %q", more, got)
		}
	}
	if api.runs != 1 || len(api.keys) != 5 || strings.Join(api.keys, ",") != "k2,k2,k2,k2,k2" {
		t.Fatalf("one run, the key sent as Idempotency-Key every time: %d run(s), keys %v", api.runs, api.keys)
	}
	// the replay of a failed apply fails too (without --async, which only reports)
	api.end = "failed"
	out.Reset()
	if err := applyMain(context.Background(), args, &out); err == nil || !strings.HasPrefix(out.String(), "apply id apl_srv (idempotent replay)\n") {
		t.Fatalf("replay of a failed apply: %q, %v", out.String(), err)
	}
	api.end = ""
	// a key the server never saw, nothing left to apply: the usual lines, no replay
	out.Reset()
	if err := applyMain(context.Background(), append([]string{"-f", dir, "--kinds", "Monitor", "--idempotency-key", "k3"}, conn...), &out); err != nil {
		t.Fatal(err, out.String())
	}
	if got := out.String(); !strings.Contains(got, "applied 0 change(s)") || strings.Contains(got, "replay") || api.runs != 1 {
		t.Fatalf("unknown key: %q", got)
	}
	out.Reset()
	if err := applyMain(context.Background(), append([]string{"-f", dir, "--kinds", "Monitor", "--async", "--idempotency-key", "k4"}, conn...), &out); err != nil || out.String() != "nothing to apply\n" {
		t.Fatalf("unknown key, async: %q, %v", out.String(), err)
	}
}
