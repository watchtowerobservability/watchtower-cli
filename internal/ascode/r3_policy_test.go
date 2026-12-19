package ascode

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func always429(after string) func(http.ResponseWriter, *http.Request, string) bool {
	return func(w http.ResponseWriter, _ *http.Request, _ string) bool {
		if after != "" {
			w.Header().Set("Retry-After", after)
		}
		http.Error(w, `{"code":"rate_limited"}`, http.StatusTooManyRequests)
		return true
	}
}

// The zero policy never waits and sends no Idempotency-Key: the first 429 comes back as
// *RateLimited with the answer's Retry-After, through every wrapping of plan and apply.
func TestZeroPolicyReturnsTheTypedError(t *testing.T) {
	f, c := fake(t)
	c.Retry = RetryPolicy{}
	f.early = always429("90")
	_, err := c.Plan(context.Background(), manifests(t, "Monitor m1 {kind: http}"), false)
	var rl *RateLimited
	if !errors.As(err, &rl) || rl.Status != http.StatusTooManyRequests || rl.After != 90*time.Second {
		t.Fatalf("err = %v (%+v)", err, rl)
	}
	if !strings.Contains(err.Error(), "GET monitors?limit=200: 429 Too Many Requests") {
		t.Fatalf("text: %v", err)
	}
	if len(f.calls) != 1 || len(f.slept) != 0 {
		t.Fatalf("%d calls, slept %v", len(f.calls), f.slept)
	}
	f.early = nil
	if err := c.Do(context.Background(), http.MethodPost, "monitors", nil, map[string]any{"name": "m"}, nil); err != nil || f.keys[0] != "" {
		t.Fatalf("err %v, key %q", err, f.keys)
	}
}

// The policies of the consumers: a service rides out at most 30 s in total and writes nothing
// anywhere; wtctl waits 10 minutes and announces; Notify is the only output.
func TestPolicySelection(t *testing.T) {
	f, c := fake(t)
	c, err := Bounded(c, nil)
	if err != nil || c.Retry.MaxWait != 30*time.Second || c.Retry.Notify != nil {
		t.Fatalf("Bounded: %+v, %v", c.Retry, err)
	}
	if _, err := Bounded(nil, io.EOF); err != io.EOF {
		t.Fatalf("Bounded keeps the constructor's error: %v", err)
	}
	f.early = always429("")
	err = c.Do(context.Background(), http.MethodGet, "monitors", nil, nil, nil)
	var rl *RateLimited
	var total time.Duration
	for _, d := range f.slept {
		total += d
	}
	if !errors.As(err, &rl) || len(f.slept) != 4 || total != 15*time.Second { // 1+2+4+8; 16 more would pass 30 s
		t.Fatalf("err %v, slept %v", err, f.slept)
	}

	// a Retry-After longer than the whole budget is not waited for at all
	f.slept, f.early = nil, always429("45")
	err = c.Do(context.Background(), http.MethodGet, "monitors", nil, nil, nil)
	if !errors.As(err, &rl) || rl.After != 45*time.Second || len(f.slept) != 0 {
		t.Fatalf("err %v, slept %v", err, f.slept)
	}

	var said []string
	c.Retry = RetryPolicy{MaxWait: time.Minute, Notify: func(_ context.Context, status int, wait time.Duration) {
		said = append(said, http.StatusText(status)+" "+wait.String())
	}}
	f.slept, f.early = nil, always429("20")
	_ = c.Do(context.Background(), http.MethodGet, "monitors", nil, nil, nil)
	if len(f.slept) != 3 || len(said) != 1 || said[0] != "Too Many Requests 20s" {
		t.Fatalf("slept %v, said %v", f.slept, said)
	}

	if p := RetryCLI(io.Discard); p.MaxWait != 10*time.Minute || p.Notify == nil {
		t.Fatalf("RetryCLI: %+v", p)
	}
}

// A context that ends stops the wait at once and is the error; a deadline that comes before the
// wait would end gives *RateLimited without sleeping (terraform's timeout caps the retries).
func TestRetryStopsWithTheContext(t *testing.T) {
	f, c := fake(t)
	f.early = always429("5")
	ctx, cancel := context.WithCancel(context.Background())
	c.sleep = func(ctx context.Context, d time.Duration) error {
		f.slept = append(f.slept, d)
		cancel() // the signal arrives during the first wait
		return ctx.Err()
	}
	err := c.Do(ctx, http.MethodGet, "monitors", nil, nil, nil)
	if !errors.Is(err, context.Canceled) || len(f.slept) != 1 || len(f.calls) != 1 {
		t.Fatalf("err %v, slept %v, %d calls", err, f.slept, len(f.calls))
	}

	// the real timer: an already cancelled context never starts a wait
	c.sleep = nil
	var rl *RateLimited
	if err := (&retrier{c: c}).wait(ctx, &RateLimited{Status: 429}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled before the wait: %v", err)
	}

	f, c = fake(t)
	f.early = always429("7200")
	c.now = time.Now
	c.Retry.MaxWait = 24 * time.Hour
	dctx, stop := context.WithDeadline(context.Background(), time.Now().Add(time.Hour))
	defer stop()
	err = c.Do(dctx, http.MethodGet, "monitors", nil, nil, nil)
	if !errors.As(err, &rl) || rl.After != 2*time.Hour || len(f.slept) != 0 {
		t.Fatalf("err %v, slept %v", err, f.slept)
	}
}

var twoKeysAndAMonitor = []string{"IngestKey k1 {scopes: [ingest:logs]}", "IngestKey k2 {scopes: [ingest:logs]}", "Monitor m1 {kind: http}"}

// A key's secret is on disk (0600, in a 0700 dir) as soon as the key exists, and the journal is
// gone once the apply has printed its secrets.
func TestSecretJournalIsWrittenAtCreateAndRemovedAtTheEnd(t *testing.T) {
	f, c := fake(t)
	dir := filepath.Join(t.TempDir(), "state")
	c.ApplyID = "apl_1"
	c.SecretJournal = JournalPath(dir, c.ApplyID)
	var during []SecretEntry
	f.reject = func(_, rel string, _ map[string]any) (int, string) {
		if rel == "monitors" { // the keys were created before this write
			during, _ = readSecrets(c.SecretJournal)
			if fi, err := os.Stat(c.SecretJournal); err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("journal: %v, %v", fi, err)
			}
			if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
				t.Errorf("dir: %v, %v", fi, err)
			}
		}
		return 0, ""
	}
	var shown bytes.Buffer
	if _, err := applyDocs(t, c, manifests(t, twoKeysAndAMonitor...), &shown); err != nil {
		t.Fatal(err)
	}
	if len(during) != 2 || during[0].Name != "k1" || during[0].Value != "tok_secret" || during[0].ID == "" || during[1].Field != "token" {
		t.Fatalf("journal during the apply: %+v", during)
	}
	if _, err := os.Stat(c.SecretJournal); !errors.Is(err, os.ErrNotExist) || strings.Count(shown.String(), "tok_secret") != 2 {
		t.Fatalf("journal after: %v; shown %q", err, shown.String())
	}

	// a rolled-back apply: nothing shown, the journal is gone too
	f.reject = func(_, rel string, _ map[string]any) (int, string) {
		if rel == "monitors" {
			return http.StatusUnprocessableEntity, `{"detail":"boom"}`
		}
		return 0, ""
	}
	shown.Reset()
	_, err := applyDocs(t, c, manifests(t, "IngestKey k3 {scopes: [ingest:logs]}", "Monitor m2 {kind: http}"), &shown)
	if err == nil || !strings.Contains(err.Error(), "void") || shown.Len() != 0 {
		t.Fatalf("err %v, shown %q", err, shown.String())
	}
	if _, err := os.Stat(c.SecretJournal); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("journal after a rollback: %v", err)
	}
}

// An interrupted apply whose undo could not delete a key prints that key's secret, not "void".
func TestInterruptedApplyPrintsTheSecretOfAKeyItCouldNotUndo(t *testing.T) {
	f, c := fake(t)
	c.SecretJournal = JournalPath(t.TempDir(), "apl_2")
	ctx, cancel := context.WithCancel(context.Background())
	f.early = func(w http.ResponseWriter, r *http.Request, rel string) bool {
		if r.Method == http.MethodDelete && strings.HasSuffix(rel, "_1") { // k1 cannot be deleted
			http.Error(w, `{"detail":"no"}`, http.StatusForbidden)
			return true
		}
		return false
	}
	f.reject = func(_, rel string, _ map[string]any) (int, string) {
		if rel == "monitors" {
			cancel() // SIGINT while the monitor is being written
			return http.StatusInternalServerError, `{}`
		}
		return 0, ""
	}
	plan, err := c.Plan(ctx, manifests(t, twoKeysAndAMonitor...), false)
	if err != nil {
		t.Fatal(err)
	}
	var shown bytes.Buffer
	_, err = c.Apply(ctx, plan, false, &shown)
	if err == nil || !strings.Contains(err.Error(), "1 key(s) this apply made are void (the keys were deleted again): IngestKey/k2") {
		t.Fatalf("err = %v", err)
	}
	if got := shown.String(); got != "IngestKey/k1: token tok_secret (shown once; store it now)\n" {
		t.Fatalf("shown %q", got)
	}
	if strings.Contains(err.Error(), "tok_secret") {
		t.Fatal("a secret value in the error text")
	}
	if _, err := os.Stat(c.SecretJournal); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("journal: %v", err)
	}
}

// After a hard kill the journal is still there: the next run names the apply (no secret values),
// and --recover prints each secret once with whether its key still exists, then deletes the file.
func TestRecoverAfterAHardKill(t *testing.T) {
	f, c := fake(t)
	dir := t.TempDir()
	if n := InterruptedNotice(dir, ""); n != "" {
		t.Fatalf("notice without journals: %q", n)
	}
	f.items["credentials"] = []map[string]any{{"id": "cre_1", "name": "k1"}, {"id": "cre_9", "name": "k3"}}
	path := JournalPath(dir, "apl_dead")
	for _, e := range []SecretEntry{
		{Kind: "IngestKey", Name: "k1", ID: "cre_1", Field: "token", Value: "tok_one"},
		{Kind: "IngestKey", Name: "k2", ID: "cre_2", Field: "token", Value: "tok_two"},
		{Kind: "IngestKey", Name: "k3", ID: "cre_3", Field: "token", Value: "tok_three"},
	} {
		if err := appendSecrets(path, []SecretEntry{e}); err != nil {
			t.Fatal(err)
		}
	}
	fh, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = fh.WriteString(`{"kind":"IngestKey","name":"k4","va`) // the kill cut the last line
	_ = fh.Close()

	want := "apply apl_dead was interrupted: 3 one-time secret(s) saved; `wtctl apply --recover apl_dead` prints them once and deletes the file\n"
	if n := InterruptedNotice(dir, ""); n != want || InterruptedNotice(dir, "apl_dead") != "" {
		t.Fatalf("notice %q", n)
	}
	ctx := context.Background()
	for _, bad := range []string{"", "../apl_dead", "apl_*"} {
		if err := c.RecoverSecrets(ctx, dir, bad, io.Discard); err == nil || !strings.Contains(err.Error(), "not an apply id") {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	var out bytes.Buffer
	if err := c.RecoverSecrets(ctx, dir, "apl_dead", &out); err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(got) != 3 ||
		got[0] != "IngestKey/k1: token tok_one (shown once; store it now) [the key still exists]" ||
		!strings.HasSuffix(got[1], "tok_two (shown once; store it now) [the key no longer exists: this secret is void]") ||
		!strings.HasSuffix(got[2], "[another key has this name now: this secret is void]") {
		t.Fatalf("recovered:\n%s", out.String())
	}
	if f.writes() != "" {
		t.Fatalf("recover wrote: %s", f.writes())
	}
	err := c.RecoverSecrets(ctx, dir, "apl_dead", &out)
	if err == nil || !strings.Contains(err.Error(), "no saved secrets for apply apl_dead") || InterruptedNotice(dir, "") != "" {
		t.Fatalf("second recover: %v", err)
	}
}

// A journal whose process still runs is another apply at work: nothing is said about it and
// --recover refuses it. Once that process is gone it is an interrupted apply.
func TestARunningApplysJournalIsNotInterrupted(t *testing.T) {
	_, c := fake(t)
	dir := t.TempDir()
	path := JournalPath(dir, "apl_busy")
	if err := appendSecrets(path, []SecretEntry{{Kind: "IngestKey", Name: "k1", ID: "cre_1", Field: "token", Value: "tok_one"}}); err != nil {
		t.Fatal(err)
	}
	if err := appendSecrets(path, []SecretEntry{{Kind: "IngestKey", Name: "k2", ID: "cre_2", Field: "token", Value: "tok_two"}}); err != nil {
		t.Fatal(err)
	}
	if o := readOwner(path); o.PID != os.Getpid() || o.Started == 0 {
		t.Fatalf("owner %+v", o)
	}
	if ownerAlive(journalOwner{}) || ownerAlive(journalOwner{PID: os.Getpid()}) {
		t.Fatal("no owner, or this process on another apply's journal, is not a running apply")
	}
	orig := ownerAlive
	t.Cleanup(func() { ownerAlive = orig })
	alive := true
	var asked []int
	ownerAlive = func(o journalOwner) bool { asked = append(asked, o.PID); return alive }

	if n := InterruptedNotice(dir, ""); n != "" || len(asked) != 1 || asked[0] != os.Getpid() {
		t.Fatalf("notice %q, asked %v", n, asked)
	}
	var out bytes.Buffer
	err := c.RecoverSecrets(context.Background(), dir, "apl_busy", &out)
	if err == nil || !strings.Contains(err.Error(), "still running") || out.Len() != 0 {
		t.Fatalf("recover of a running apply: %v, %q", err, out.String())
	}
	if es, _ := readSecrets(path); len(es) != 2 {
		t.Fatalf("the journal must stay: %d entries", len(es))
	}

	// A live pid alone is not enough (the OS may have given it to another process): without a
	// heartbeat for 30 s the apply is interrupted, and one touch makes it running again.
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	clock := fi.ModTime().Add(29 * time.Second)
	origNow := journalNow
	t.Cleanup(func() { journalNow = origNow })
	journalNow = func() time.Time { return clock }
	if n := InterruptedNotice(dir, ""); n != "" {
		t.Fatalf("29 s after the last heartbeat: %q", n)
	}
	clock = fi.ModTime().Add(30 * time.Second)
	if n := InterruptedNotice(dir, ""); !strings.Contains(n, "apply apl_busy was interrupted") {
		t.Fatalf("30 s after the last heartbeat: %q", n)
	}
	touchJournal(path)
	clock = clock.Add(journalBeat)
	if n := InterruptedNotice(dir, ""); n != "" {
		t.Fatalf("after a heartbeat: %q", n)
	}
	touchJournal(filepath.Join(dir, "apply-apl_none.secrets"))
	if _, err := os.Stat(filepath.Join(dir, "apply-apl_none.secrets")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a heartbeat must not create a journal: %v", err)
	}
	heartbeat(path)() // starts and stops

	alive = false
	if n := InterruptedNotice(dir, ""); !strings.Contains(n, "apply apl_busy was interrupted: 2 one-time secret(s) saved") {
		t.Fatalf("notice %q", n)
	}
	if err := c.RecoverSecrets(context.Background(), dir, "apl_busy", &out); err != nil || strings.Count(out.String(), "tok_") != 2 {
		t.Fatalf("recover: %v, %q", err, out.String())
	}
}
