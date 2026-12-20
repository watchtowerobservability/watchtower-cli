package ascode

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Crossly retest of CLI 0.15.2 (2026-12-20).

// keepsJournal is a secrets writer that notes whether the journal still existed at each write.
type keepsJournal struct {
	bytes.Buffer
	path    string
	missing bool
}

func (k *keepsJournal) Write(p []byte) (int, error) {
	if _, err := os.Stat(k.path); err != nil {
		k.missing = true
	}
	return k.Buffer.Write(p)
}

// Retest item 1: an apply dies after it created keys and before it printed their secrets. The
// resume prints them, once, and the journal is deleted only after that; --recover has nothing left.
func TestResumeAfterAKillPrintsTheEarlierSecretsOnce(t *testing.T) {
	ctx := context.Background()
	f, c := fake(t)
	dir := t.TempDir()
	c.ApplyID, c.NoRollback = "apl_killed", true
	c.SecretJournal = JournalPath(dir, c.ApplyID)
	// the killed run: both keys exist, the monitor was never written, nobody saw a secret
	f.reject = func(_, rel string, _ map[string]any) (int, string) {
		if rel == "monitors" {
			return http.StatusInternalServerError, `{"detail":"killed here"}`
		}
		return 0, ""
	}
	if _, err := applyDocs(t, c, manifests(t, twoKeysAndAMonitor...), nil); err == nil {
		t.Fatal("the first run must stop at the monitor")
	}
	want := "apply apl_killed was interrupted: 2 one-time secret(s) saved; `wtctl apply --recover apl_killed` prints them once and deletes the file\n"
	if n := InterruptedNotice(dir, ""); n != want {
		t.Fatalf("notice %q", n)
	}
	// --resume: plan again (the keys are there), apply the rest under the same id
	f.reject = nil
	shown := &keepsJournal{path: c.SecretJournal}
	done, err := applyDocs(t, c, manifests(t, twoKeysAndAMonitor...), shown)
	if err != nil || Count(done) != 1 || len(f.items["monitors"]) != 1 {
		t.Fatalf("resume wrote %d change(s), %v", Count(done), err)
	}
	if got := shown.String(); got != "IngestKey/k1: token tok_secret (shown once; store it now)\nIngestKey/k2: token tok_secret (shown once; store it now)\n" {
		t.Fatalf("the resume must print the earlier run's secrets once: %q", got)
	}
	if shown.missing {
		t.Fatal("the journal was deleted before its secrets were printed")
	}
	if _, err := os.Stat(c.SecretJournal); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the journal must go once the secrets are printed: %v", err)
	}
	if err := c.RecoverSecrets(ctx, dir, "apl_killed", io.Discard); err == nil || !strings.Contains(err.Error(), "no saved secrets") {
		t.Fatalf("recover after the resume: %v", err)
	}
	// a resume nobody can be shown the secrets of keeps the journal for --recover
	c.ApplyID = "apl_quiet"
	c.SecretJournal = JournalPath(dir, c.ApplyID)
	if err := appendSecrets(c.SecretJournal, []SecretEntry{{Kind: "IngestKey", Name: "k1", ID: "cre_1", Field: "token", Value: "tok_old"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := applyDocs(t, c, manifests(t, "Monitor m2 {kind: http}"), nil); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := c.RecoverSecrets(ctx, dir, "apl_quiet", &out); err != nil || !strings.Contains(out.String(), "tok_old") {
		t.Fatalf("recover: %q, %v", out.String(), err)
	}
}

// Retest item 7: a backtest with the default window is tried again with what the evaluation cap
// allows at the rule's interval; a window the caller named is kept and the refusal reported.
func TestBacktestDefaultWindowFitsTheEvaluationCap(t *testing.T) {
	refusal := errors.New(`POST alert-rules:backtest: 422 Unprocessable Entity: {"detail":"the range holds more than 8640 evaluations; shorten it or raise every_s"}`)
	for _, tc := range []struct {
		every float64
		win   time.Duration
		want  time.Duration
	}{
		{60, 7 * 24 * time.Hour, 6 * 24 * time.Hour}, // 8640 evaluations a minute apart
		{0, 24 * time.Hour, 12 * time.Hour},          // interval unknown: half
		{300, 7 * 24 * time.Hour, 84 * time.Hour},    // the cap would allow more than was refused: half
	} {
		if got, ok := FitWindow(refusal, tc.every, tc.win); !ok || got != tc.want {
			t.Fatalf("every %v, window %v: %v, %v", tc.every, tc.win, got, ok)
		}
	}
	if _, ok := FitWindow(errors.New("422: managed rules cannot be backtested"), 60, time.Hour); ok {
		t.Fatal("another refusal is not a window to shrink")
	}
	f, c := fake(t)
	var spans []time.Duration
	f.early = func(w http.ResponseWriter, r *http.Request, rel string) bool {
		if rel != "alert-rules:backtest" {
			return false
		}
		var in struct{ From, To time.Time }
		_ = json.NewDecoder(r.Body).Decode(&in)
		spans = append(spans, in.To.Sub(in.From))
		if in.To.Sub(in.From) > 6*24*time.Hour {
			w.WriteHeader(http.StatusUnprocessableEntity)
			fmt.Fprint(w, `{"detail":"the range holds more than 8640 evaluations; shorten it or raise every_s"}`)
			return true
		}
		fmt.Fprint(w, `{"firing_count":1}`)
		return true
	}
	rule := func(backtest string) Change {
		return planOf(t, c, "AlertRule r1 {every_s: 60, backtest: "+backtest+"}")[0]
	}
	note, probs := c.backtest(context.Background(), rule("{maxFires: 3}"))
	if len(probs) != 0 || !strings.Contains(note, "would have fired 1 times in 144h0m0s") {
		t.Fatalf("default window: %q, %v", note, probs)
	}
	if len(spans) != 2 || spans[0] != 7*24*time.Hour || spans[1] != 6*24*time.Hour {
		t.Fatalf("ranges asked: %v", spans)
	}
	if _, probs = c.backtest(context.Background(), rule("{window: 7d, maxFires: 3}")); len(probs) != 1 || !strings.Contains(probs[0], "8640 evaluations") || len(spans) != 3 {
		t.Fatalf("a named window is not shrunk: %v, %v", probs, spans)
	}
}

// Retest item 2: nothing is applied from the client first. A key whose token goes to a file and a
// kind that takes several requests are ops of the one POST like everything else; the token file is
// written when --wait reveals the secret.
func TestAsyncApplySendsEverythingInOnePost(t *testing.T) {
	ctx := context.Background()
	f, c := fake(t, "async_apply")
	a := withAsync(f)
	c.StateDir = t.TempDir()
	tok := filepath.Join(t.TempDir(), "k1.env")
	plan := planOf(t, c, "Environment prod {}", "IngestKey k1 {env: prod, scopes: [ingest:logs], write_token_to: "+tok+"}",
		"Pipeline p1 {signal: logs, config: {stages: []}}", "Monitor m1 {kind: http}")
	var seen []string
	st, err := c.ApplyAsync(ctx, plan, "key-1", "", time.Second, io.Discard, func(s ApplyStatus) { seen = append(seen, s.ApplyID+" "+s.Status) })
	if err != nil || st.ApplyID != srvApply || st.Status != "running" || st.Total != 6 || st.Replayed {
		t.Fatalf("%+v, %v", st, err)
	}
	if got := f.writes(); got != "POST applies" {
		t.Fatalf("one POST and nothing else, got: %s", got)
	}
	if len(seen) != 1 || seen[0] != srvApply+" running" {
		t.Fatalf("the apply id must be reported as soon as the server names it: %v", seen)
	}
	var paths []string
	for _, op := range a.ops {
		paths = append(paths, op.Path)
	}
	if got := strings.Join(paths, " "); got != "environments credentials monitors pipelines pipelines/$result:3.id/versions pipelines/$result:3.id/activate" {
		t.Fatalf("ops: %s", got)
	}
	if v := a.ops[5].Body.(map[string]any)["version"]; v != "$result:4.version" {
		t.Fatalf("activate must name the version op 4 answers, got %v", v)
	}
	if _, err := os.Stat(tok); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the token file is written by --wait, not before: %v", err)
	}
	var shown bytes.Buffer
	if _, err := c.WaitApply(ctx, srvApply, time.Second, &shown, nil); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(tok); err != nil || string(b) != "WT_INGESTKEY_K1=tok_secret\n" || shown.Len() != 0 {
		t.Fatalf("token file %q, %v; printed %q", b, err, shown.String())
	}
	key := f.items["credentials"][0]
	if key["env_id"] != f.items["environments"][0]["id"] || key["env_id"] == nil {
		t.Fatalf("the key names env %v, prod is %v", key["env_id"], f.items["environments"][0]["id"])
	}
	pip := fmt.Sprint(f.items["pipelines"][0]["id"])
	if len(f.items["pipelines/"+pip+"/versions"]) != 1 || f.items["pipelines/"+pip+"/activate"][0]["version"] != float64(1) {
		t.Fatalf("the pipeline's version and activation must land on %s: %v", pip, f.items)
	}
	if left, _ := filepath.Glob(filepath.Join(c.StateDir, "*")); len(left) != 0 {
		t.Fatalf("nothing stays in the state directory: %v", left)
	}
}

// Org-scoped kinds and a source whose secret goes to a file are ops like the rest: the org routes
// travel as /v1/orgs/<the project's org>/..., a key of a service account the same apply creates
// names that op, and --wait files every token. The output names what a rollback cannot undo.
func TestAsyncApplyTakesOrgKindsAndFiledSecrets(t *testing.T) {
	ctx := context.Background()
	f, c := fake(t, "async_apply")
	a := withAsync(f)
	c.StateDir = t.TempDir()
	tok := filepath.Join(t.TempDir(), "keys.env")
	plan := planOf(t, c, "ApiKey ci {role: admin, write_token_to: "+tok+"}", "Team platform {}", "ServiceAccount bot {}",
		"ServiceAccountKey bot/deploy {write_token_to: "+tok+"}", "ChangeSource github {write_token_to: "+tok+"}", "Monitor m1 {kind: http}")
	st, err := async(c, plan, "key-1", "", io.Discard)
	if err != nil || st.ApplyID != srvApply || st.Total != 6 || st.TokenFiles != 3 {
		t.Fatalf("%+v, %v", st, err)
	}
	if got := f.writes(); got != "POST applies" {
		t.Fatalf("one POST and nothing else, got: %s", got)
	}
	byPath := map[string]int{}
	for i, op := range a.ops {
		byPath[op.Path] = i
	}
	sa, ok := byPath["/v1/orgs/org_t/service-accounts"]
	if _, key := byPath[fmt.Sprintf("/v1/orgs/org_t/service-accounts/$result:%d.id/keys", sa)]; !ok || !key || byPath["/v1/orgs/org_t/api-keys"] != 0 {
		t.Fatalf("org ops: %v", byPath)
	}
	text := AsyncText(st)
	if len(st.NoUndo) != 1 || st.NoUndo[0] != "create Team/platform" || !strings.Contains(text, "does not undo") || !strings.Contains(text, "create Team/platform") ||
		!strings.Contains(text, "3 token(s) go to their write_token_to file") {
		t.Fatalf("no undo %v, text %q", st.NoUndo, text)
	}
	var shown bytes.Buffer
	if _, err := c.WaitApply(ctx, srvApply, time.Second, &shown, nil); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(tok)
	for _, line := range []string{"WT_APIKEY_CI=tok_secret\n", "WT_SERVICEACCOUNTKEY_BOT_DEPLOY=tok_secret\n", "WT_CHANGESOURCE_GITHUB=cs_secret\n"} {
		if !strings.Contains(string(b), line) {
			t.Fatalf("token file lacks %q: %q", line, b)
		}
	}
	if shown.Len() != 0 {
		t.Fatalf("a filed token is not printed: %q", shown.String())
	}
}

// --wait on a machine that did not run --async has no record of the ops: the manifests it is
// given name the object of each secret and the file its token goes to.
func TestWaitOnAnotherMachineFilesTheTokenFromTheManifests(t *testing.T) {
	ctx := context.Background()
	f, c := fake(t, "async_apply")
	withAsync(f)
	tok := filepath.Join(t.TempDir(), "k1.env")
	lines := []string{"IngestKey k1 {scopes: [ingest:logs], write_token_to: " + tok + "}", "IngestKey k2 {scopes: [ingest:logs]}"}
	if _, err := async(c, planOf(t, c, lines...), "", "", nil); err != nil { // no state directory: nothing is kept here
		t.Fatal(err)
	}
	c.StateDir, c.WaitDocs = t.TempDir(), manifests(t, lines...) // the other machine
	var shown bytes.Buffer
	if _, err := c.WaitApply(ctx, srvApply, time.Second, &shown, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(tok); string(b) != "WT_INGESTKEY_K1=tok_secret\n" {
		t.Fatalf("token file %q", b)
	}
	if got := shown.String(); got != "IngestKey/k2: token tok_secret (shown once; store it now)\n" {
		t.Fatalf("only the key without a file is printed, under its manifest name: %q", got)
	}
}

// Retest item 5: the Idempotency-Key answers its apply also when the plan is empty by now.
func TestAsyncApplyReplaysItsKeyOnAnEmptyPlan(t *testing.T) {
	ctx := context.Background()
	f, c := fake(t, "async_apply")
	a := withAsync(f)
	if _, err := async(c, planOf(t, c, threeMonitorsAndAnSlo...), "ci-42", "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WaitApply(ctx, srvApply, time.Second, nil, nil); err != nil {
		t.Fatal(err)
	}
	empty := planOf(t, c, threeMonitorsAndAnSlo...)
	if Count(empty) != 0 {
		t.Fatalf("the second plan must be empty: %d change(s)", Count(empty))
	}
	st, err := async(c, empty, "ci-42", "", nil)
	if err != nil || st.ApplyID != srvApply || !st.Replayed || a.posts != 1 {
		t.Fatalf("%+v, %v, %d run(s)", st, err, a.posts)
	}
	if got := AsyncText(st); !strings.HasPrefix(got, "apply id "+srvApply+" (idempotent replay)\n") {
		t.Fatalf("text: %q", got)
	}
	// a key the server never saw, or no key: nothing to apply
	st, err = async(c, empty, "ci-43", "", nil)
	if err != nil || AsyncText(st) != "nothing to apply\n" {
		t.Fatalf("%+v, %v", st, err)
	}
	before := len(f.calls)
	if st, err = async(c, empty, "", "", nil); err != nil || st.ApplyID != "" {
		t.Fatalf("%+v, %v", st, err)
	}
	for _, call := range f.calls[before:] {
		if strings.HasPrefix(call, "POST") {
			t.Fatalf("an empty plan without a key must send nothing: %s", call)
		}
	}
}

// --recover and --resume --async reach the secrets a server-side apply still holds.
func TestServerHeldSecretsAreRecoveredAndShownOnResume(t *testing.T) {
	ctx := context.Background()
	f, c := fake(t, "async_apply")
	withAsync(f)
	dir := t.TempDir()
	c.StateDir = dir
	if _, err := async(c, planOf(t, c, twoKeysAndAMonitor...), "", "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WaitApply(ctx, srvApply, time.Second, nil, nil); err != nil { // nobody was shown the secrets
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := c.RecoverSecrets(ctx, dir, srvApply, &out); err != nil || strings.Count(out.String(), "tok_secret") != 2 || !strings.Contains(out.String(), "IngestKey/k1: token") {
		t.Fatalf("recover: %q, %v", out.String(), err)
	}
	if err := c.RecoverSecrets(ctx, dir, srvApply, &out); err == nil || !strings.Contains(err.Error(), "no saved secrets") || !strings.Contains(err.Error(), "--project") {
		t.Fatalf("second recover: %v", err)
	}
	// a third key, never revealed, then a resume: its secret is printed before the new run starts
	if _, err := async(c, planOf(t, c, append([]string{"IngestKey k3 {scopes: [ingest:logs]}"}, twoKeysAndAMonitor...)...), "", srvApply, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WaitApply(ctx, srvApply, time.Second, nil, nil); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if _, err := async(c, planOf(t, c, "Monitor m7 {kind: http}"), "", srvApply, &out); err != nil || out.String() != "IngestKey/k3: token tok_secret (shown once; store it now)\n" {
		t.Fatalf("resume: %q, %v", out.String(), err)
	}
}
