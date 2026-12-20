package ascode

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// asyncFake adds the server-side apply of contract B to the fake: `POST applies` takes the ops and
// answers 202 at once, every `GET applies/{id}` runs up to two more ops, so a poll sees progress.
// Like the server it fills `$result:<index>.id`, keeps one-time secrets for one `?reveal=secrets`.
type asyncFake struct {
	f        *fakeAPI
	keys     map[string]bool
	posts    int
	ops      []batchOp
	done     int
	status   string
	failed   map[string]any
	ids      []any
	outs     []map[string]any // the answer of each op that ran
	secrets  []map[string]any
	resume   []string // "resume" of each POST applies
	applyIDs []string // X-WT-Apply-Id of each write that is not a POST applies
	list     []map[string]any
}

const srvApply = "apl_srv1"

// fill replaces the `$result:<n>.<field>` strings of v by that field of op n's answer.
func (a *asyncFake) fill(v any) any {
	switch x := v.(type) {
	case string:
		if m := resultRe.FindStringSubmatch(x); m != nil {
			if n, _ := strconv.Atoi(m[1]); n < len(a.outs) {
				return a.outs[n][m[2]]
			}
		}
	case map[string]any:
		for k, e := range x {
			x[k] = a.fill(e)
		}
	case []any:
		for k, e := range x {
			x[k] = a.fill(e)
		}
	}
	return v
}

var resultRe = regexp.MustCompile(`^\$result:(\d+)\.(\w+)$`)

// fillPath is fill for each segment of an op path.
func (a *asyncFake) fillPath(p string) string {
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		segs[i] = fmt.Sprint(a.fill(seg))
	}
	return strings.Join(segs, "/")
}

func withAsync(f *fakeAPI) *asyncFake {
	a := &asyncFake{f: f, keys: map[string]bool{}}
	f.early = func(w http.ResponseWriter, r *http.Request, rel string) bool {
		switch {
		case r.Method == http.MethodPost && rel == "applies":
			key := r.Header.Get("Idempotency-Key")
			if key == "" {
				w.WriteHeader(http.StatusPreconditionRequired)
				return true
			}
			replayed := a.keys[key]
			if !replayed {
				var in struct {
					Ops    []batchOp `json:"ops"`
					Resume string    `json:"resume"`
				}
				raw, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(raw, &in)
				if len(in.Ops) == 0 { // a new key with no ops
					w.WriteHeader(http.StatusUnprocessableEntity)
					fmt.Fprint(w, `{"detail":"ops must hold 1 to 2000 operations (got 0)"}`)
					return true
				}
				a.keys[key], a.ops, a.done, a.status, a.ids, a.outs = true, in.Ops, 0, "running", nil, nil
				a.posts++
				a.resume = append(a.resume, in.Resume)
			}
			w.WriteHeader(http.StatusAccepted)
			fmt.Fprintf(w, `{"apply_id":%q,"status":%q,"total":%d,"replayed":%v}`, srvApply, a.status, len(a.ops), replayed)
			return true
		case r.Method == http.MethodGet && rel == "applies/"+srvApply && r.URL.Query().Get("reveal") == "secrets":
			_ = json.NewEncoder(w).Encode(map[string]any{"secrets": a.secrets})
			a.secrets = nil
			return true
		case r.Method == http.MethodGet && rel == "applies/"+srvApply:
			for n := 0; n < 2 && a.status == "running"; n++ {
				if a.done == len(a.ops) {
					a.status = "succeeded"
					break
				}
				op := a.ops[a.done]
				body, _ := a.fill(op.Body).(map[string]any)
				path := a.fillPath(op.Path)
				st, b := f.write(op.Method, path, body)
				if st >= 400 {
					a.status, a.failed = "failed", map[string]any{"index": a.done, "status": st, "body": json.RawMessage(b)}
					break
				}
				var out map[string]any
				_ = json.Unmarshal(b, &out)
				if strings.HasSuffix(path, "/versions") {
					out["version"] = float64(1)
				}
				a.outs = append(a.outs, out)
				for _, field := range []string{"token", "secret"} { // named below the org, like the server
					if v, ok := out[field]; ok {
						a.secrets = append(a.secrets, map[string]any{"index": a.done, "kind": strings.TrimPrefix(op.Path, "/v1/orgs/org_t/"), "object": out["id"], "field": field, "value": v})
					}
				}
				a.ids = append(a.ids, body["id"])
				a.done++
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": srvApply, "status": a.status, "done": a.done, "total": len(a.ops),
				"failed": a.failed, "results_ids": a.ids})
			return true
		case r.Method == http.MethodGet && rel == "applies":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": a.list, "next_cursor": nil})
			return true
		case r.Method == http.MethodGet && strings.HasPrefix(rel, "applies/"):
			http.NotFound(w, r)
			return true
		case r.Method != http.MethodGet:
			a.applyIDs = append(a.applyIDs, r.Header.Get("X-WT-Apply-Id"))
		}
		return false
	}
	return a
}

func planOf(t *testing.T, c *Client, lines ...string) []Change {
	t.Helper()
	plan, err := c.Plan(context.Background(), manifests(t, lines...), false)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// async is ApplyAsync with the test's defaults.
func async(c *Client, plan []Change, key, resume string, secrets io.Writer) (ApplyStatus, error) {
	return c.ApplyAsync(context.Background(), plan, key, resume, 2*time.Second, secrets, nil)
}

// Contract B: --async sends the whole plan as one POST applies under one Idempotency-Key (a
// reference to an object the same apply creates travels as `$result:<index>.id`), --wait polls it
// to the end, --resume records later writes under the same apply id.
func TestAsyncApplyWaitAndResume(t *testing.T) {
	ctx := context.Background()
	f, c := fake(t, "batch", "async_apply")
	a := withAsync(f)
	c.Commit = "abc123"
	c.ApplyID = NewApplyID() // a fresh POST applies must not carry the CLI's own id
	plan := planOf(t, c, threeMonitorsAndAnSlo...)
	st, err := async(c, plan, "key-1", "", nil)
	if err != nil || st.ApplyID != srvApply || st.Total != 4 || st.Status != "running" || a.posts != 1 {
		t.Fatalf("%+v, %v, %d post(s)", st, err, a.posts)
	}
	if mon, _ := getPath(a.ops[3].Body.(map[string]any), "sli.availability.monitor"); mon != "$result:1.id" {
		t.Fatalf("the SLO must name op 1's result, got %v", mon)
	}
	if len(f.items["monitors"]) != 0 {
		t.Fatal("the POST must answer before the ops ran")
	}
	if again, err := async(c, plan, "key-1", "", nil); err != nil || again.ApplyID != srvApply || a.posts != 1 {
		t.Fatalf("the same key must answer the same apply: %+v, %v, %d run(s)", again, err, a.posts)
	}
	var seen []string
	st, err = c.WaitApply(ctx, srvApply, 2*time.Second, io.Discard, func(s ApplyStatus) { seen = append(seen, fmt.Sprintf("%s %d/%d", s.Status, s.Done, s.Total)) })
	if err != nil || st.Status != "succeeded" || len(f.items["monitors"]) != 3 || len(f.items["slos"]) != 1 {
		t.Fatalf("%+v, %v", st, err)
	}
	if mon, _ := getPath(f.items["slos"][0], "sli.availability.monitor"); mon == nil || mon != f.items["monitors"][1]["id"] {
		t.Fatalf("the SLO names monitor %v, m2 is %v", mon, f.items["monitors"][1]["id"])
	}
	if got := strings.Join(seen, ", "); got != "running 2/4, running 4/4, succeeded 4/4" {
		t.Fatalf("progress: %s", got)
	}
	if len(f.slept) != 2 || f.slept[0] != 2*time.Second {
		t.Fatalf("waits: %v", f.slept)
	}
	// resume: re-plan, what is missing goes out as ordinary writes recorded under the server's apply id
	if _, err := c.Resumable(ctx, srvApply); err != nil {
		t.Fatal(err)
	}
	c.ApplyID, c.NoRollback = srvApply, true
	done, err := applyDocs(t, c, manifests(t, append([]string{"Monitor m8 {kind: http}"}, threeMonitorsAndAnSlo...)...), io.Discard)
	if err != nil || Count(done) != 1 || len(f.items["monitors"]) != 4 {
		t.Fatalf("resume wrote %d change(s), %v", Count(done), err)
	}
	if len(a.applyIDs) != 1 || a.applyIDs[0] != srvApply {
		t.Fatalf("the resumed write must carry X-WT-Apply-Id %s: %v", srvApply, a.applyIDs)
	}
	// --resume --async: what is left travels as a new POST applies naming the apply
	c.ApplyID = ""
	if _, err := async(c, planOf(t, c, "Monitor m9 {kind: http}"), "", srvApply, nil); err != nil || a.resume[len(a.resume)-1] != srvApply {
		t.Fatalf("resume async: %v, %v", err, a.resume)
	}
}

func TestAsyncApplyFailureCanBeResumedUnlessRolledBack(t *testing.T) {
	ctx := context.Background()
	f, c := fake(t, "async_apply")
	a := withAsync(f)
	f.reject = rejectM2
	if _, err := async(c, planOf(t, c, threeMonitorsAndAnSlo...), "", "", nil); err != nil {
		t.Fatal(err)
	}
	st, err := c.WaitApply(ctx, srvApply, time.Second, nil, nil)
	if err == nil || st.Status != "failed" || st.Done != 1 {
		t.Fatalf("%+v, %v", st, err)
	}
	for _, want := range []string{"failed at op 2 of 4", "422", "boom", "wtctl apply --resume " + srvApply, "wtctl rollback " + srvApply} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error lacks %q: %v", want, err)
		}
	}
	if _, err := c.Resumable(ctx, srvApply); err != nil {
		t.Fatalf("a failed apply is resumable: %v", err)
	}
	a.status = "interrupted"
	if _, err := c.Resumable(ctx, srvApply); err != nil {
		t.Fatalf("an interrupted apply is resumable: %v", err)
	}
	if _, err := c.WaitApply(ctx, srvApply, time.Second, nil, nil); err == nil || !strings.Contains(err.Error(), "interrupted") {
		t.Fatalf("wait on an interrupted apply: %v", err)
	}
	a.status = "rolled_back"
	if _, err := c.Resumable(ctx, srvApply); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("a rolled-back apply must not be resumed: %v", err)
	}
	a.status, a.done = "running", 0 // m2 is refused again on the next poll, so only this read sees it running
	f.reject = func(string, string, map[string]any) (int, string) { return 0, "" }
	for range 4 {
		a.ops = append(a.ops, batchOp{Method: "POST", Path: "monitors", Body: map[string]any{"name": "more"}})
	}
	if _, err := c.Resumable(ctx, srvApply); err == nil || !strings.Contains(err.Error(), "--wait") {
		t.Fatalf("a running apply must be waited for: %v", err)
	}
	if _, err := c.ApplyState(ctx, "apl_none"); err == nil || !strings.Contains(err.Error(), "no apply apl_none") {
		t.Fatalf("unknown apply: %v", err)
	}
}

// An older server is refused with a clear error before anything is sent.
func TestAsyncApplyNeedsTheFeature(t *testing.T) {
	ctx := context.Background()
	f, c := fake(t, "batch")
	withAsync(f)
	_, err := async(c, planOf(t, c, "Monitor m1 {kind: http}"), "", "", nil)
	_, werr := c.WaitApply(ctx, srvApply, time.Second, nil, nil)
	_, rerr := c.Resumable(ctx, srvApply)
	for _, e := range []error{err, werr, rerr} {
		if e == nil || !strings.Contains(e.Error(), "async_apply") || !strings.Contains(e.Error(), "newer server") {
			t.Fatalf("want the feature error, got %v", e)
		}
	}
	if w := f.writes(); w != "" {
		t.Fatalf("nothing may be written: %s", w)
	}
}

// Creates that answer with a one-time secret are ops like any other: the server keeps the secrets
// and --wait prints them once, through the journal.
func TestAsyncApplyRevealsOneTimeSecretsOnce(t *testing.T) {
	ctx := context.Background()
	f, c := fake(t, "async_apply")
	a := withAsync(f)
	c.StateDir = t.TempDir()
	st, err := async(c, planOf(t, c, twoKeysAndAMonitor...), "", "", nil)
	if err != nil || st.Total != 3 || len(a.ops) != 3 {
		t.Fatalf("%+v, %v", st, err)
	}
	var shown bytes.Buffer
	if _, err := c.WaitApply(ctx, srvApply, time.Second, &shown, nil); err != nil {
		t.Fatal(err)
	}
	want := "IngestKey/k1: token tok_secret (shown once; store it now)\nIngestKey/k2: token tok_secret (shown once; store it now)\n"
	if shown.String() != want {
		t.Fatalf("shown %q", shown.String())
	}
	if left, _ := filepath.Glob(JournalPath(c.StateDir, "*")); len(left) != 0 {
		t.Fatalf("the journal must go once the secrets are printed: %v", left)
	}
	shown.Reset()
	if _, err := c.WaitApply(ctx, srvApply, time.Second, &shown, nil); err != nil || shown.Len() != 0 {
		t.Fatalf("a second wait shows nothing: %q, %v", shown.String(), err)
	}
}

// Item 5: --quiet prints the final lines only, --summary the counts per kind first.
func TestApplyTextModes(t *testing.T) {
	_, c := fake(t)
	done, err := applyDocs(t, c, manifests(t, threeMonitorsAndAnSlo...), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	tail := "applied 4 change(s)\napply id apl_x (undo: wtctl rollback apl_x)\n"
	if got := ApplyText(done, "quiet", false, false, "apl_x", 0); got != tail {
		t.Fatalf("quiet: %q", got)
	}
	if got := ApplyText(done, "summary", false, false, "apl_x", 0); got != "Monitor +3 ~0 -0 =0\nSlo +1 ~0 -0 =0\n4 object(s), 4 change(s)\n"+tail {
		t.Fatalf("summary: %q", got)
	}
	full := ApplyText(done, "", false, false, "apl_x", 0)
	if strings.Count(full, "\n") != 6 || !strings.HasPrefix(full, "+ Monitor/m1") || !strings.HasSuffix(full, tail) {
		t.Fatalf("default: %q", full)
	}
	if got := ApplyText(done, "quiet", true, false, "apl_x", 0); got != "would apply 4 change(s)\n" {
		t.Fatalf("dry quiet: %q", got)
	}
	if got := ApplyText(done[:1], "quiet", false, true, "apl_x", 0) + ApplyText(done[:1], "summary", false, true, "apl_x", 0); got != "" {
		t.Fatalf("a failed quiet run prints only its error: %q", got)
	}
}

func TestValidateResultJSON(t *testing.T) {
	err := errors.New("the schema rejects the manifests:\n  Monitor/m1: interval_s: must be an integer\n  AlertRule/cpu high: unknown field \"sevrity\"\n  yaml: line 3: mapping values are not allowed")
	b, _ := json.Marshal(NewValidateResult("cfg", map[string]int{"Monitor": 1, "AlertRule": 1}, err))
	want := `{"file":"cfg","valid":false,"objects":2,"kinds":{"AlertRule":1,"Monitor":1},"errors":[` +
		`{"object":"Monitor/m1","field":"interval_s","message":"must be an integer"},` +
		`{"object":"AlertRule/cpu high","field":"","message":"unknown field \"sevrity\""},` +
		`{"object":"","field":"","message":"yaml: line 3: mapping values are not allowed"}]}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
	b, _ = json.Marshal(NewValidateResult("cfg", nil, nil))
	if string(b) != `{"file":"cfg","valid":true,"objects":0,"kinds":{},"errors":[]}` {
		t.Fatalf("valid: %s", b)
	}
}

// Item 7: the Retry Notify hook counts 429 waits per project; status shows the last 24 hours.
func TestRateLimitHitsAreCountedForADay(t *testing.T) {
	path := RateHitsPath(filepath.Join(t.TempDir(), "state"), "prj/../x")
	if filepath.Base(path) != "ratelimit-prj____x.json" {
		t.Fatalf("path %s", path)
	}
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	clock := now.Add(-25 * time.Hour)
	said := 0
	p := CountRateLimits(RetryPolicy{Notify: func(context.Context, int, time.Duration) { said++ }}, path, func() time.Time { return clock })
	p.Notify(context.Background(), http.StatusTooManyRequests, time.Second) // older than a day by `now`
	clock = now.Add(-time.Hour)
	p.Notify(context.Background(), http.StatusTooManyRequests, time.Second)
	p.Notify(context.Background(), http.StatusServiceUnavailable, time.Second) // not the limit
	clock = now.Add(-time.Minute)
	p.Notify(context.Background(), http.StatusTooManyRequests, time.Second)
	got := ReadRateHits(path, now)
	if got.Count != 2 || got.Last == nil || !got.Last.Equal(now.Add(-time.Minute)) || said != 4 {
		t.Fatalf("%+v, said %d", got, said)
	}
	if none := ReadRateHits(filepath.Join(t.TempDir(), "absent.json"), now); none.Count != 0 || none.Last != nil {
		t.Fatalf("%+v", none)
	}
}

// Item 7: status reads the last apply and the open config drift; export --since keeps what later
// applies wrote, what the audit events show was edited outside an apply, and what drifted.
func TestStatusAndExportSince(t *testing.T) {
	ctx := context.Background()
	f, c := fake(t)
	a := withAsync(f)
	if _, err := applyDocs(t, c, manifests(t, threeMonitorsAndAnSlo...), io.Discard); err != nil {
		t.Fatal(err)
	}
	id := func(col string, i int) any { return f.items[col][i]["id"] }
	obj := func(col string, i int, method string) map[string]any {
		return map[string]any{"kind": col, "id": id(col, i), "method": method, "created": method == "POST"}
	}
	a.list = []map[string]any{ // newest first
		{"id": "apl_4", "commit": "c4", "created_at": "2026-12-19T09:58:00Z", "status": "failed", "objects": []any{obj("monitors", 0, "PUT"), map[string]any{"kind": "monitors", "id": "mon_gone", "method": "DELETE"}}},
		{"id": "apl_3", "created_at": "2026-12-19T09:00:00Z", "rolled_back_at": "2026-12-19T09:01:00Z", "objects": []any{obj("monitors", 1, "PUT")}},
		{"id": "apl_1", "actor": "api_key:key_ci", "created_at": "2026-12-18T08:00:00Z", "objects": []any{obj("monitors", 1, "POST")}},
	}
	f.items["builtin-conditions"] = []map[string]any{{"key": "config_drift", "enabled": true}}
	st := c.Status(ctx)
	if st.LastApply == nil || *st.LastApply != (LastApply{ID: "apl_4", Commit: "c4", Status: "failed", CreatedAt: "2026-12-19T09:58:00Z", AgeS: 120}) {
		t.Fatalf("last apply %+v", st.LastApply)
	}
	if st.Drift != 0 || !st.DriftWatched || len(st.Notes) != 0 {
		t.Fatalf("%+v", st)
	}
	if txt := st.Text(); !strings.Contains(txt, "last apply   apl_4  commit c4  2m ago  failed") || !strings.Contains(txt, "config drift 0 open\n") {
		t.Fatalf("text:\n%s", txt)
	}
	from := ""
	f.early = func(next func(http.ResponseWriter, *http.Request, string) bool) func(http.ResponseWriter, *http.Request, string) bool {
		return func(w http.ResponseWriter, r *http.Request, rel string) bool {
			switch rel {
			case "conditions": // the SLO was edited in the console: its drift condition is open
				fmt.Fprintf(w, `{"data":[{"key":"config_drift:slos/%v"},{"key":"other:x"}],"next_cursor":null,"total":2}`, id("slos", 0))
			case "audit-events": // newest first
				from = r.URL.Query().Get("from")
				ev := func(action, typ string, target any) map[string]any {
					e := map[string]any{"action": action, "target_type": typ, "target_id": target, "actor_type": "user", "actor_id": "usr_1", "at": "2026-12-19T07:00:00Z"}
					if action == "monitor.created" || action == "config.apply" { // the apply's own
						e["actor_type"], e["actor_id"], e["at"] = "api_key", "key_ci", "2026-12-18T08:00:00Z"
					}
					return e
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"next_cursor": nil, "data": []any{
					ev("monitor.updated", "monitor", id("monitors", 2)), // m3: a console edit
					ev("alert.firing", "alert", "alr_1"),                // not configuration
					ev("monitor.deleted", "monitor", "mon_old"),         // deleted in the console
					ev("monitor.created", "monitor", id("monitors", 1)), // m2: the named apply's own write
					ev("config.apply", "apply", "apl_1"),
				}})
			default:
				return next(w, r, rel)
			}
			return true
		}
	}(f.early)
	if st := c.Status(ctx); st.Drift != 1 {
		t.Fatalf("drift %d", st.Drift)
	}
	docs, info, err := c.ExportSince(ctx, []string{"Monitor", "Slo"}, "apl_1")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range docs {
		names = append(names, d.Kind+"/"+d.Metadata.Name)
	}
	// m1: written by apl_4; m3: edited in the console; s1: drifted. m2: only the named apply's own
	// write and the rolled-back apl_3.
	if got := strings.Join(names, ", "); got != "Monitor/m1, Monitor/m3, Slo/s1" {
		t.Fatalf("exported %s", got)
	}
	if from != "2026-12-18T08:00:00Z" {
		t.Fatalf("the audit events must be read from the apply's created_at, got %q", from)
	}
	if info.Applies != 1 || info.Edited != 1 || info.Drifted != 1 || strings.Join(info.Deleted, ",") != "Monitor/mon_gone,Monitor/mon_old" {
		t.Fatalf("%+v", info)
	}
	if all, err := c.Export(ctx, []string{"Monitor"}); err != nil || len(all) != 3 {
		t.Fatalf("the filter must not outlive ExportSince: %d, %v", len(all), err)
	}
	if _, _, err := c.ExportSince(ctx, nil, "apl_none"); err == nil || !strings.Contains(err.Error(), "no apply apl_none") {
		t.Fatalf("unknown apply: %v", err)
	}
}

// Every kind answers to the audit names the server uses for it: its snake-case name and its path.
func TestAuditNamesOfKinds(t *testing.T) {
	byName, byPath := kindsByAudit()
	for name, kind := range map[string]string{"alert_rule": "AlertRule", "monitor": "Monitor", "credential": "IngestKey", "oncall_schedule": "Schedule",
		"issue_settings": "IssueSettings", "alert_settings": "AlertSettings", "health_token": "HealthToken"} {
		if ByKind(kind) == nil {
			continue // a kind this build does not have
		}
		if !slices.Contains(byName[name], ByKind(kind)) {
			t.Errorf("%s does not find %s", name, kind)
		}
	}
	if byPath["monitors"] != ByKind("Monitor") {
		t.Fatal("collection path")
	}
}

// The shapes production returned (0.15.0 exported four objects right after the apply that wrote
// them): documents recorded as `<path>` + `<last segment>`, a service audited as target_type
// `service` under two kinds, and two events for one settings write. An apply's own writes are no
// edits; a write after it, or by someone else while it ran, still is.
func TestExportSinceCountsOffTheAppliesOwnWrites(t *testing.T) {
	ctx := context.Background()
	f, c := fake(t)
	a := withAsync(f)
	if _, err := applyDocs(t, c, manifests(t, "Monitor m1 {kind: http}"), io.Discard); err != nil {
		t.Fatal(err)
	}
	f.items["catalog/services"] = []map[string]any{{"service": "crossly-backup", "tier": "low"}}
	mon := f.items["monitors"][0]["id"]
	o := func(kind string, id any) map[string]any {
		return map[string]any{"kind": kind, "id": id, "method": "PUT"}
	}
	a.list = []map[string]any{{"id": "apl_a", "actor": "api_key:key_ci", "created_at": "2026-12-19T10:00:00Z", "status": "succeeded", "objects": []any{
		o("redaction", "detectors"), o("", "alert-settings"), o("catalog/services", "crossly-backup"), o("services/crossly-backup", "settings"),
		o("settings", "product-analytics"), o("ai", "settings"), o("activity", "theme"), o("", "managed-rule-overrides"), o("monitors", mon),
	}}}
	for obj, want := range map[[2]string]string{{"redaction", "detectors"}: "RedactionDetectors/", {"", "alert-settings"}: "AlertSettings/",
		{"catalog/services", "crossly-backup"}: "ServiceCatalog/crossly-backup", {"services/crossly-backup", "settings"}: "ServiceSettings/crossly-backup",
		{"settings", "product-analytics"}: "ProductAnalytics/", {"ai", "settings"}: "AiSettings/", {"activity", "theme"}: "ActivityTheme/", {"monitors", "mon_9"}: "Monitor/mon_9"} {
		if k, name := resolveObject(obj[0], obj[1]); k == nil || sinceKey(k, name) != want {
			t.Errorf("%v resolves to %v %q, want %s", obj, k, name, want)
		}
	}
	ev := func(at, actor, action, typ string, target any) map[string]any {
		typ0, id, _ := strings.Cut(actor, ":")
		return map[string]any{"at": "2026-12-19T" + at + "Z", "actor_type": typ0, "actor_id": id, "action": action, "target_type": typ, "target_id": target}
	}
	own := []any{ // what the apply's own writes left in the audit log, oldest first
		ev("09:59:59", "api_key:key_ci", "redaction_detectors.updated", "project", "prj_t"),
		ev("10:00:01", "api_key:key_ci", "alert_settings.updated", "project", "prj_t"),
		ev("10:00:01", "api_key:key_ci", "alert_settings.response_updated", "project", "prj_t"),
		ev("10:00:02", "api_key:key_ci", "catalog.service_upserted", "service", "crossly-backup"),
		ev("10:00:03", "api_key:key_ci", "service_settings.updated", "service", "crossly-backup"),
		ev("10:00:04", "api_key:key_ci", "monitor.updated", "monitor", mon),
	}
	var later []any
	f.early = func(next func(http.ResponseWriter, *http.Request, string) bool) func(http.ResponseWriter, *http.Request, string) bool {
		return func(w http.ResponseWriter, r *http.Request, rel string) bool {
			if rel != "audit-events" {
				return next(w, r, rel)
			}
			all := append(append([]any{}, own...), later...)
			slices.Reverse(all) // the API lists newest first
			_ = json.NewEncoder(w).Encode(map[string]any{"data": all, "next_cursor": nil})
			return true
		}
	}(f.early)
	export := func() (string, Since) {
		t.Helper()
		docs, info, err := c.ExportSince(ctx, []string{"Monitor", "AlertSettings", "ServiceCatalog", "RedactionDetectors"}, "apl_a")
		if err != nil {
			t.Fatal(err)
		}
		var kinds []string
		for _, d := range docs {
			kinds = append(kinds, d.Kind)
		}
		return strings.Join(kinds, ","), info
	}
	if got, info := export(); got != "" || info.Edited != 0 || info.Applies != 0 || len(info.Deleted) != 0 {
		t.Fatalf("right after the apply nothing changed: exported %q, %+v", got, info)
	}
	// a console edit after the apply is still found
	later = []any{ev("11:00:00", "user:usr_1", "monitor.updated", "monitor", mon)}
	if got, info := export(); got != "Monitor" || info.Edited != 1 {
		t.Fatalf("console edit after the apply: exported %q, %+v", got, info)
	}
	// someone else while the apply ran, and the apply's own key long after it ended
	later = []any{ev("10:00:02", "user:usr_1", "catalog.service_updated", "service", "crossly-backup"),
		ev("12:00:00", "api_key:key_ci", "alert_settings.updated", "project", "prj_t")}
	if got, info := export(); got != "AlertSettings,ServiceCatalog" || info.Edited != 2 {
		t.Fatalf("another actor inside, the same actor after: exported %q, %+v", got, info)
	}
	// a server that says when the apply ended: the same key one minute later is an edit
	a.list[0]["ended_at"] = "2026-12-19T10:00:05Z"
	later = []any{ev("10:01:00", "api_key:key_ci", "monitor.updated", "monitor", mon)}
	if got, info := export(); got != "Monitor" || info.Edited != 1 {
		t.Fatalf("after ended_at: exported %q, %+v", got, info)
	}
}

// The apply records its actor as `pat:<uuid>`, the audit events carry the token's own id: the type decides.
func TestApplyWindowOwnsByActorType(t *testing.T) {
	at := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	w := &applyWindow{actor: "pat:816e679a-785a", start: at, last: at, keys: map[string]bool{"k": true}, names: map[string]bool{}}
	if !w.owns(auditEvent{ActorType: "pat", ActorID: "pat_41dsksmy2t"}, at, []string{"k"}) {
		t.Fatal("same actor type with another id form is the apply's own write")
	}
	if w.owns(auditEvent{ActorType: "user", ActorID: "usr_1"}, at, []string{"k"}) {
		t.Fatal("another actor type is an edit")
	}
}

// Item 3: with `audit_apply_id` an event is an apply's own only when it names that apply or a later
// one; a PATCH with the same token a second later is an edit, and so is a console write.
func TestExportSinceByTheStampedApplyID(t *testing.T) {
	ctx := context.Background()
	f, c := fake(t, "audit_apply_id")
	a := withAsync(f)
	if _, err := applyDocs(t, c, manifests(t, "Monitor m1 {kind: http, interval_s: 60}", "Monitor m2 {kind: http}", "Monitor m3 {kind: http}"), io.Discard); err != nil {
		t.Fatal(err)
	}
	id := func(i int) any { return f.items["monitors"][i]["id"] }
	a.list = []map[string]any{
		{"id": "apl_b", "actor": "api_key:key_ci", "created_at": "2026-12-19T10:00:30Z", "status": "succeeded", "objects": []any{}},
		{"id": "apl_a", "actor": "api_key:key_ci", "created_at": "2026-12-19T10:00:00Z", "status": "succeeded", "objects": []any{
			map[string]any{"kind": "monitors", "id": id(0), "method": "POST"}, map[string]any{"kind": "monitors", "id": id(1), "method": "POST"},
		}},
	}
	ev := func(target any, apply string) map[string]any {
		e := map[string]any{"at": "2026-12-19T10:00:01Z", "actor_type": "api_key", "actor_id": "key_ci", "action": "monitor.updated", "target_type": "monitor", "target_id": target}
		if apply != "" {
			e["metadata"] = map[string]any{"apply_id": apply}
		}
		return e
	}
	next := f.early
	f.early = func(w http.ResponseWriter, r *http.Request, rel string) bool {
		if rel != "audit-events" {
			return next(w, r, rel)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"next_cursor": nil, "data": []any{ev(id(2), "apl_b"), ev(id(1), "apl_a"), ev(id(1), "apl_a"), ev(id(0), "")}})
		return true
	}
	f.items["monitors"][0]["interval_s"] = 120 // the PATCH
	docs, info, err := c.ExportSince(ctx, []string{"Monitor"}, "apl_a")
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) != 1 || docs[0].Metadata.Name != "m1" || fmt.Sprint(docs[0].Spec["interval_s"]) != "120" || info.Edited != 1 {
		t.Fatalf("exported %+v, %+v", docs, info)
	}
}
