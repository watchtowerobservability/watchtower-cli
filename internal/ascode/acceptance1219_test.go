package ascode_test

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

func kindsOf(docs []ascode.Doc) string {
	var out []string
	for _, d := range docs {
		out = append(out, d.Kind+"/"+d.Metadata.Name)
	}
	return strings.Join(out, " ")
}

// B-A: an SLO's own burn rules are not exported; a burn alert a person added is.
func TestExportSkipsTheBurnRulesAnSloOwns(t *testing.T) {
	c, _ := client(t)
	ctx := context.Background()
	for _, r := range []map[string]any{
		{"name": "cdn burn (page)", "kind": "slo_burn", "query": map[string]any{"slo_burn": map[string]any{"slo": "slo_1", "tier": "page"}}},
		{"name": "budget gone in 4h", "kind": "slo_burn", "query": map[string]any{"slo_burn": map[string]any{"slo": "slo_1", "tier": "page", "mode": map[string]any{"exhaustion": map[string]any{"within_h": 4}}}}},
		{"name": "errors", "kind": "error_rate"},
	} {
		if err := c.Do(ctx, "POST", "alert-rules", nil, r, nil); err != nil {
			t.Fatal(err)
		}
	}
	docs, err := c.Export(ctx, []string{"AlertRule"})
	if got := kindsOf(docs); err != nil || got != "AlertRule/budget gone in 4h AlertRule/errors" {
		t.Fatalf("export = %q, %v", got, err)
	}
}

// B-B: against an API that cannot store a pending override, the object is deferred and the rest
// of the atomic apply is kept.
func TestOverrideOfARuleNotYetThereIsDeferred(t *testing.T) {
	c, srv := client(t)
	ctx := context.Background()
	docs, err := ascode.ParseDocs([]byte(`apiVersion: watchtower.dev/v1
kind: Template
metadata: {name: t1}
spec: {channel_kind: slack, body: x}
---
apiVersion: watchtower.dev/v1
kind: ManagedRuleOverride
metadata: {name: service_silent/crossly-backup}
spec: {enabled: false}
`))
	if err != nil {
		t.Fatal(err)
	}
	c.ApplyID = "apl_test"
	plan, err := c.Plan(ctx, docs, false)
	if err != nil {
		t.Fatal(err)
	}
	done, err := c.Apply(ctx, plan, false, io.Discard)
	if err != nil {
		t.Fatalf("a deferred override must not fail the apply: %v", err)
	}
	last := done[len(done)-1]
	if last.Op != ascode.OpDeferred || !strings.Contains(last.String(), "> ManagedRuleOverride/service_silent/crossly-backup (no managed rule") {
		t.Fatalf("last = %s", last)
	}
	if ascode.Count(done) != 1 || srv.Count("Template") != 1 {
		t.Fatalf("the template must stay applied: count %d, templates %d", ascode.Count(done), srv.Count("Template"))
	}
}

// B-E: a key that cannot read the org's members gets told what userRef needs.
func TestUserRefWithoutMemberAccessNamesTheKey(t *testing.T) {
	c, _ := client(t)
	docs, err := ascode.ParseDocs([]byte("apiVersion: watchtower.dev/v1\nkind: Schedule\nmetadata: {name: s}\nspec: {owner: \"$user:a@b.c\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Plan(context.Background(), docs, false); err == nil || !strings.Contains(err.Error(), "org-scoped key") {
		t.Fatalf("err = %v", err)
	}
}

// B-F: `--kinds StatusPage` exports the page and its receiver, nothing else.
func TestExportKindsStatusPage(t *testing.T) {
	t.Setenv("WT_STATUSPAGE_WEB_URL", "https://hook.example/x")
	t.Setenv("WT_STATUSPAGE_WEB_SECRET", "s3cr3t")
	c, _ := client(t)
	ctx := context.Background()
	dir := t.TempDir()
	src := `apiVersion: watchtower.dev/v1
kind: Receiver
metadata: {name: other}
spec: {kind: webhook, config: {url: "https://example.com/h"}}
---
apiVersion: watchtower.dev/v1
kind: StatusPage
metadata: {name: web}
spec: {components: [{monitor: mon_1}]}
`
	if err := os.WriteFile(filepath.Join(dir, "a.yaml"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if n := ascode.CountStatusPages(dir); n != 1 {
		t.Fatalf("CountStatusPages = %d", n)
	}
	docs, err := ascode.LoadDocs(dir)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := c.Plan(ctx, docs, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Apply(ctx, plan, false, io.Discard); err != nil {
		t.Fatal(err)
	}
	exp, err := c.Export(ctx, []string{" StatusPage"})
	if got := kindsOf(exp); err != nil || got != "Receiver/status-web StatusPage/web" {
		t.Fatalf("export = %q, %v", got, err)
	}
	if exp, err = c.Export(ctx, []string{"StatusPage", "Receiver"}); err != nil || !strings.Contains(kindsOf(exp), "Receiver/other") {
		t.Fatalf("a kind named beside StatusPage is exported whole: %q, %v", kindsOf(exp), err)
	}
}

// B-H: export writes no id that names the exporting project, and a manifest that carries another
// project's root route id never changes the target's.
func TestExportOmitsTheProjectsOwnIDs(t *testing.T) {
	pa := ascode.ExportDoc(ascode.ByKind("ProductAnalytics"), "", map[string]any{"kind": "lucida", "base_url": "https://l.example", "project_id": "01a1f2e3-ebaa-7000-8000-000000000000"})
	if _, has := pa.Spec["project_id"]; has || pa.Spec["kind"] != "lucida" {
		t.Fatalf("ProductAnalytics = %v", pa.Spec)
	}
	rt := ascode.ExportDoc(ascode.ByKind("Routing"), "", map[string]any{"id": "rte_source", "routes": []any{map[string]any{"id": "rte_child"}}})
	if _, has := rt.Spec["id"]; has || rt.Spec["routes"].([]any)[0].(map[string]any)["id"] != "rte_child" {
		t.Fatalf("Routing = %v", rt.Spec)
	}

	c, srv := client(t)
	ctx := context.Background()
	docs, err := ascode.ParseDocs([]byte("apiVersion: watchtower.dev/v1\nkind: Routing\nmetadata: {name: routing}\nspec: {id: rte_source, group_wait_s: 5}\n"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := c.Plan(ctx, docs, false)
	if err != nil {
		t.Fatal(err)
	}
	if s := plan[0].String(); strings.Contains(s, "rte_source") || !strings.Contains(s, "group_wait_s") {
		t.Fatalf("plan proposes the source project's id: %s", s)
	}
	if _, err := c.Apply(ctx, plan, false, io.Discard); err != nil {
		t.Fatal(err)
	}
	live, err := c.Get(ctx, ascode.ByKind("Routing"), "")
	if err != nil || live.Body["id"] != "root" {
		t.Fatalf("the target keeps its own root id: %v %v (%d writes)", live.Body, err, srv.Writes())
	}
}

func TestPlanCounts(t *testing.T) {
	got := ascode.Counts([]ascode.Change{{Op: ascode.OpCreate, Kind: "Monitor"}, {Op: ascode.OpNoop, Kind: "Monitor"}, {Op: ascode.OpUpdate, Kind: "Slo"}}, 2)
	if got != "Monitor +1 ~0 -0 =1\nSlo +0 ~1 -0 =0\nStatusPage 2 (planned as its receiver and routes above)\n5 object(s), 2 change(s)\n" {
		t.Fatalf("counts = %q", got)
	}
}

// A burn alert's `$slo:Name` is applied after its Slo and sent as that Slo's id in this project.
func TestBurnAlertResolvesItsSloByName(t *testing.T) {
	c, srv := client(t)
	ctx := context.Background()
	docs, err := ascode.ParseDocs([]byte(`apiVersion: watchtower.dev/v1
kind: AlertRule
metadata: {name: budget gone in 4h}
spec: {kind: slo_burn, query: {slo_burn: {slo: "$slo:checkout", tier: page, mode: {exhaustion: {within_h: 4}}}}}
---
apiVersion: watchtower.dev/v1
kind: Slo
metadata: {name: checkout}
spec: {objective: 0.99, window_days: 30}
`))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := c.Plan(ctx, docs, false)
	if err != nil || len(plan) != 2 || plan[0].Kind != "Slo" {
		t.Fatalf("the Slo comes first: %v %v", plan, err)
	}
	if _, err := c.Apply(ctx, plan, false, io.Discard); err != nil {
		t.Fatal(err)
	}
	id, _ := srv.Body("Slo", "checkout")["id"].(string)
	burn := srv.Body("AlertRule", "budget gone in 4h")["query"].(map[string]any)["slo_burn"].(map[string]any)
	if id == "" || burn["slo"] != id {
		t.Fatalf("slo = %v, want %q", burn["slo"], id)
	}
	if again, err := c.Plan(ctx, docs, false); err != nil || ascode.Count(again) != 0 {
		t.Fatalf("second plan must be 0 changes: %v %v", again, err)
	}
}
