package ascode_test

import (
	"context"
	"testing"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

const actionManifest = `apiVersion: watchtower.dev/v1
kind: Action
metadata: {name: redeploy}
spec:
  monitor: web
  preset: coolify_deploy
  params: {base_url: "https://coolify.example.com", uuid: abc}
  secrets: {token: {secretRef: "env:COOLIFY_TOKEN"}}
  cooldown_s: 600
---
apiVersion: watchtower.dev/v1
kind: Action
metadata: {name: restart-on-rule}
spec:
  alert_rule: errors
  method: POST
  url: "https://hooks.example.com/restart"
  secrets: {X-Api-Key: {secretRef: "env:HOOK_KEY"}}
---
apiVersion: watchtower.dev/v1
kind: AlertRule
metadata: {name: errors}
spec: {expr: "x > 1"}
---
apiVersion: watchtower.dev/v1
kind: Monitor
metadata: {name: web}
spec: {kind: http}
`

// An Action is applied after the Monitor and AlertRule it names, with their ids and its secrets sent.
func TestActionAppliesAfterItsTargets(t *testing.T) {
	c, srv := client(t)
	ctx := context.Background()
	old := ascode.LookupEnv
	t.Cleanup(func() { ascode.LookupEnv = old })
	ascode.LookupEnv = func(n string) (string, bool) { return "v-" + n, true }
	plan, err := c.Plan(ctx, resolved(t, actionManifest), false)
	if err != nil {
		t.Fatal(err)
	}
	pos := map[string]int{}
	for i, ch := range plan {
		pos[ch.Kind] = i
	}
	if pos["Action"] < pos["Monitor"] || pos["Action"] < pos["AlertRule"] {
		t.Fatalf("an Action before its target: %v", pos)
	}
	if _, err := c.Apply(ctx, plan, false, nil); err != nil {
		t.Fatal(err)
	}
	a := srv.Body("Action", "redeploy")
	if a["monitor_id"] != srv.Body("Monitor", "web")["id"] || a["monitor"] != nil {
		t.Fatalf("monitor not resolved: %v", a)
	}
	if s, _ := a["secrets"].(map[string]any); s["token"] != "v-COOLIFY_TOKEN" {
		t.Fatalf("secrets sent: %v", a["secrets"])
	}
	if r := srv.Body("Action", "restart-on-rule"); r["rule_id"] != srv.Body("AlertRule", "errors")["id"] {
		t.Fatalf("rule not resolved: %v", r)
	}
}

// Export names the target again, writes a secretRef per secret name and leaves out what the server owns.
func TestExportActionNamesAndPlaceholders(t *testing.T) {
	k := ascode.ByKind("Action")
	d := ascode.ExportDoc(k, "redeploy", map[string]any{
		"id": "rca_1", "name": "redeploy", "monitor_id": "mon_x", "rule_id": nil, "preset": "coolify_deploy",
		"params": map[string]any{"uuid": "abc"}, "method": "POST", "url": "https://c/api/v1/deploy?uuid=abc",
		"secret_names": []any{"token", "X-Api-Key"}, "warnings": []any{"w"}, "last_run_at": nil, "cooldown_s": float64(600)})
	for _, f := range []string{"id", "secret_names", "warnings", "last_run_at", "method", "url"} {
		if _, ok := d.Spec[f]; ok {
			t.Errorf("%s exported: %v", f, d.Spec)
		}
	}
	s, _ := d.Spec["secrets"].(map[string]any)
	if ref, _ := s["token"].(map[string]any); ref["secretRef"] != "env:WT_ACTION_REDEPLOY_TOKEN" || len(s) != 2 {
		t.Fatalf("secrets %v", s)
	}
	custom := ascode.ExportDoc(k, "c", map[string]any{"name": "c", "method": "POST", "url": "https://h/x", "secret_names": []any{}})
	if custom.Spec["method"] != "POST" || custom.Spec["url"] != "https://h/x" || custom.Spec["secrets"] != nil {
		t.Fatalf("custom %v", custom.Spec)
	}
}
