package ascode

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

var threeMonitorsAndAnSlo = []string{
	"Monitor m1 {kind: http, interval_s: 60}",
	"Monitor m2 {kind: http, interval_s: 60}",
	"Monitor m3 {kind: http, interval_s: 60}",
	"Slo s1 {objective: 0.99, window_days: 30, sli: {availability: {monitor: m2}}}",
}

// Item 4: with the "batch" feature the writes of a kind travel as one POST batch, and the ids in
// its results resolve the references of the kinds after it.
func TestApplyBatchesAKindAndResolvesLaterReferences(t *testing.T) {
	f, c := fake(t, "applies", "batch")
	done, err := applyDocs(t, c, manifests(t, threeMonitorsAndAnSlo...), io.Discard)
	if err != nil || Count(done) != 4 {
		t.Fatalf("%d changes, %v", Count(done), err)
	}
	if got := f.writes(); got != "POST batch, POST monitors, POST monitors, POST monitors, POST slos" {
		t.Fatalf("writes: %s", got)
	}
	slo := f.items["slos"][0]
	mon, _ := getPath(slo, "sli.availability.monitor")
	if mon != f.items["monitors"][1]["id"] || mon == nil {
		t.Fatalf("the SLO names monitor %v, m2 is %v", mon, f.items["monitors"][1]["id"])
	}
	for i, ch := range done { // the result keeps the plan's order
		if want := []string{"m1", "m2", "m3", "s1"}[i]; ch.Name != want || ch.Op != OpCreate {
			t.Fatalf("done[%d] = %s", i, ch)
		}
	}
}

// An older server (no "batch" feature) and --no-batch get one request per write.
func TestApplyFallsBackToSingleRequests(t *testing.T) {
	for name, noBatch := range map[string]bool{"older server": false, "--no-batch": true} {
		f, c := fake(t, "applies")
		if noBatch {
			f.features = append(f.features, "batch")
			c.NoBatch = true
		}
		if _, err := applyDocs(t, c, manifests(t, threeMonitorsAndAnSlo...), io.Discard); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := f.writes(); got != "POST monitors, POST monitors, POST monitors, POST slos" {
			t.Fatalf("%s: writes: %s", name, got)
		}
	}
}

func TestBatchesHoldAtMost200Ops(t *testing.T) {
	f, c := fake(t, "batch")
	var lines []string
	for i := range 401 {
		lines = append(lines, fmt.Sprintf("Monitor m%03d {kind: http}", i))
	}
	if _, err := applyDocs(t, c, manifests(t, lines...), io.Discard); err != nil {
		t.Fatal(err)
	}
	if len(f.batches) != 2 || f.batches[0] != 200 || f.batches[1] != 200 || len(f.items["monitors"]) != 401 {
		t.Fatalf("batches %v, %d monitors", f.batches, len(f.items["monitors"]))
	}
}

func rejectM2(method, _ string, body map[string]any) (int, string) {
	if method == http.MethodPost && body["name"] == "m2" {
		return http.StatusUnprocessableEntity, `{"detail":"boom"}`
	}
	return 0, ""
}

// A failed op of a batch reads exactly like the same write failing alone, and the run rolls back.
func TestAFailedBatchOpReportsLikeASingleWrite(t *testing.T) {
	var msgs []string
	for _, noBatch := range []bool{false, true} {
		f, c := fake(t, "batch")
		c.NoBatch, c.ApplyID, f.reject = noBatch, "apl_1", rejectM2
		done, err := applyDocs(t, c, manifests(t, threeMonitorsAndAnSlo...), io.Discard)
		if err == nil || len(done) != 1 || done[0].Name != "m1" {
			t.Fatalf("done %v, err %v", done, err)
		}
		if !strings.HasSuffix(f.writes(), "POST applies/apl_1/rollback") {
			t.Fatalf("no rollback: %s", f.writes())
		}
		msgs = append(msgs, err.Error())
	}
	want := "create Monitor/m2: POST monitors: 422 Unprocessable Entity: {\"detail\":\"boom\"}\nrolled back apply apl_1 (0 object(s))"
	if msgs[0] != want || msgs[1] != want {
		t.Fatalf("batch:  %q\nsingle: %q", msgs[0], msgs[1])
	}
}

// --continue-on-error: the ops after a failed one are sent in a new batch.
func TestBatchContinuesPastAFailedOp(t *testing.T) {
	f, c := fake(t, "batch")
	c.ContinueOnError, f.reject = true, rejectM2
	done, err := applyDocs(t, c, manifests(t, threeMonitorsAndAnSlo[:3]...), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "create Monitor/m2") || len(done) != 2 || done[1].Name != "m3" {
		t.Fatalf("done %v, err %v", done, err)
	}
	if len(f.items["monitors"]) != 2 {
		t.Fatalf("%d monitors", len(f.items["monitors"]))
	}
}

// An op the server answers 429 inside a batch is waited out and sent again with the rest.
func TestARateLimitedBatchOpIsSentAgain(t *testing.T) {
	f, c := fake(t, "batch")
	once := true
	f.reject = func(_, _ string, body map[string]any) (int, string) {
		if body["name"] == "m2" && once {
			once = false
			return http.StatusTooManyRequests, `{"code":"rate_limited"}`
		}
		return 0, ""
	}
	if _, err := applyDocs(t, c, manifests(t, threeMonitorsAndAnSlo[:3]...), io.Discard); err != nil {
		t.Fatal(err)
	}
	if len(f.items["monitors"]) != 3 || len(f.slept) != 1 || len(f.batches) != 2 || f.batches[1] != 2 {
		t.Fatalf("%d monitors, slept %v, batches %v", len(f.items["monitors"]), f.slept, f.batches)
	}
}

// Items 3 and R2: the client undo waits out a 429, deletes what references others first (the
// receiver before its policy), and tries a delete the API refuses with 409 again after the rest.
func TestUndoRunsInReverseDependencyOrderAndWaits(t *testing.T) {
	f, c := fake(t)
	limited := false
	f.early = func(w http.ResponseWriter, r *http.Request, rel string) bool {
		if r.Method != http.MethodDelete {
			return false
		}
		if !limited {
			limited = true
			w.WriteHeader(http.StatusTooManyRequests)
			return true
		}
		// a policy cannot go while a receiver uses it, nor (for this test) while a template exists
		if strings.HasPrefix(rel, "escalation-policies/") && len(f.items["receivers"])+len(f.items["templates"]) > 0 {
			http.Error(w, `{"detail":"a receiver, another policy or an open page uses this policy"}`, http.StatusConflict)
			return true
		}
		return false
	}
	f.reject = func(_, rel string, _ map[string]any) (int, string) {
		if rel == "monitors" {
			return http.StatusUnprocessableEntity, `{"detail":"boom"}`
		}
		return 0, ""
	}
	_, err := applyDocs(t, c, manifests(t,
		"Receiver r1 {kind: escalation_policy, config: {policy: p1}}",
		"Monitor m1 {kind: http}",
		"EscalationPolicy p1 {steps: []}",
		"Template t1 {channel_kind: slack, body: x}",
	), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "rolled back 3 change(s)") || strings.Contains(err.Error(), "undo ") {
		t.Fatalf("err = %v", err)
	}
	var dels []string
	for _, call := range f.calls {
		if kind, _, ok := strings.Cut(call, "/"); ok && strings.HasPrefix(call, "DELETE ") {
			dels = append(dels, strings.TrimPrefix(kind, "DELETE "))
		}
	}
	if got := strings.Join(dels, ", "); got != "receivers, receivers, escalation-policies, templates, escalation-policies" {
		t.Fatalf("deletes: %s", got)
	}
	if len(f.slept) != 1 || f.slept[0] != time.Second {
		t.Fatalf("slept %v", f.slept)
	}
	if n := len(f.items["receivers"]) + len(f.items["escalation-policies"]) + len(f.items["templates"]); n != 0 {
		t.Fatalf("%d objects left", n)
	}
}

// N1: a --kinds subset resolves its references against what is live (the referenced kind is only
// read); a target that is in the files but not selected and not live names the kinds to add.
func TestSubsetResolvesAgainstLiveAndNamesTheKindsToAdd(t *testing.T) {
	f, c := fake(t)
	f.items["monitors"] = []map[string]any{{"id": "mon_live", "name": "m2"}}
	if _, err := applyDocs(t, c, manifests(t, threeMonitorsAndAnSlo[3]), io.Discard); err != nil {
		t.Fatal(err)
	}
	if mon, _ := getPath(f.items["slos"][0], "sli.availability.monitor"); mon != "mon_live" || f.writes() != "POST slos" {
		t.Fatalf("monitor %v, writes %s", mon, f.writes())
	}

	f, c = fake(t)
	all := manifests(t, threeMonitorsAndAnSlo...)
	c.Skipped = LeftOut(all, all[3:])
	_, err := c.Plan(context.Background(), all[3:], false)
	if err == nil || !strings.Contains(err.Error(), "Slo/s1 -> Monitor/m2") || !strings.Contains(err.Error(), "add Monitor to --kinds") {
		t.Fatalf("err = %v", err)
	}
	if f.writes() != "" {
		t.Fatalf("plan wrote: %s", f.writes())
	}
}

// Item 6 of the findings: one-time secrets are printed once when the apply succeeded; a rolled-back
// apply prints none and says in one line that the keys it made are void.
func TestOneTimeSecretsOnlyAfterASuccessfulApply(t *testing.T) {
	keys := []string{"IngestKey k1 {scopes: [ingest:logs]}", "IngestKey k2 {scopes: [ingest:logs]}", "Monitor m1 {kind: http}"}
	f, c := fake(t)
	var shown bytes.Buffer
	if _, err := applyDocs(t, c, manifests(t, keys...), &shown); err != nil {
		t.Fatal(err)
	}
	if got := shown.String(); strings.Count(got, "tok_secret") != 2 || !strings.Contains(got, "IngestKey/k1: token tok_secret") {
		t.Fatalf("shown: %q", got)
	}

	for _, serverRollback := range []bool{true, false} {
		f, c = fake(t)
		shown.Reset()
		f.rollbackOK = serverRollback
		c.ApplyID = "apl_1"
		f.reject = func(_, rel string, _ map[string]any) (int, string) {
			if rel == "monitors" {
				return http.StatusUnprocessableEntity, `{"detail":"boom"}`
			}
			return 0, ""
		}
		_, err := applyDocs(t, c, manifests(t, keys...), &shown)
		if err == nil || shown.Len() != 0 {
			t.Fatalf("server rollback %v: err %v, shown %q", serverRollback, err, shown.String())
		}
		if strings.Count(err.Error(), "void") != 1 || !strings.Contains(err.Error(), "2 key(s) this apply made are void (the keys were deleted again): IngestKey/k1, IngestKey/k2") {
			t.Fatalf("server rollback %v: %v", serverRollback, err)
		}
	}
}
