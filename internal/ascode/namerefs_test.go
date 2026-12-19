package ascode_test

import (
	"context"
	"strings"
	"testing"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

func resolved(t *testing.T, src string) []ascode.Doc {
	t.Helper()
	docs, err := ascode.ParseDocs([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if docs, err = ascode.Resolve(docs); err != nil {
		t.Fatal(err)
	}
	return docs
}

// A3: `policyRef` and `$policy:Name` resolve to the policy created earlier in the same apply.
func TestRefKeysAndSigilsResolveInCreateOrder(t *testing.T) {
	c, srv := client(t)
	ctx := context.Background()
	docs := resolved(t, `apiVersion: watchtower.dev/v1
kind: Receiver
metadata: {name: pager}
spec: {kind: escalation_policy, config: {policyRef: oncall}}
---
apiVersion: watchtower.dev/v1
kind: AlertRule
metadata: {name: errors}
spec: {expr: "x > 1", owner_id: "$monitor:missing", envRef: production}
---
apiVersion: watchtower.dev/v1
kind: EscalationPolicy
metadata: {name: oncall}
spec: {steps: []}
---
apiVersion: watchtower.dev/v1
kind: Environment
metadata: {name: production}
spec: {}
`)
	if docs[0].Spec["config"].(map[string]any)["policy"] != "oncall" {
		t.Fatalf("policyRef must become the declared field: %v", docs[0].Spec)
	}
	if _, err := c.Plan(ctx, docs, false); err == nil || !strings.Contains(err.Error(), "Monitor/missing") {
		t.Fatalf("plan must stop on the unresolved monitor: %v", err)
	}
	docs[1].Spec["owner_id"] = "$policy:oncall"
	plan, err := c.Plan(ctx, docs, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Apply(ctx, plan, false, nil); err != nil {
		t.Fatal(err)
	}
	pol := srv.Body("EscalationPolicy", "oncall")
	rule := srv.Body("AlertRule", "errors")
	if rule["owner_id"] != pol["id"] || rule["env_id"] != srv.Body("Environment", "production")["id"] {
		t.Fatalf("rule refs: %v", rule)
	}
	if srv.Body("Receiver", "pager")["config"].(map[string]any)["policy_id"] != pol["id"] {
		t.Fatal("receiver policy not resolved")
	}
}

// A4: secretRef forms; a missing env var stops the apply before anything is written.
func TestSecretRefFormsAndMissingSecretWritesNothing(t *testing.T) {
	c, srv := client(t)
	docs := resolved(t, `apiVersion: watchtower.dev/v1
kind: Receiver
metadata: {name: hook}
spec: {kind: webhook, secrets: {url: {secretRef: env:WT_TEST_HOOK_URL}, token: {secretRef: store:vault/hooks/token}}}
---
apiVersion: watchtower.dev/v1
kind: Template
metadata: {name: t}
spec: {body: x}
`)
	plan, err := c.Plan(context.Background(), docs, false)
	if err != nil {
		t.Fatal(err)
	}
	old := ascode.LookupEnv
	t.Cleanup(func() { ascode.LookupEnv = old })
	ascode.LookupEnv = func(string) (string, bool) { return "", false }
	_, err = c.Apply(context.Background(), plan, false, nil)
	if err == nil || !strings.Contains(err.Error(), "secret not provided") || srv.Writes() != 0 {
		t.Fatalf("err=%v writes=%d", err, srv.Writes())
	}
	ascode.LookupEnv = func(string) (string, bool) { return "https://h", true }
	if _, err := c.Apply(context.Background(), plan, false, nil); err != nil {
		t.Fatal(err)
	}
	s := srv.Body("Receiver", "hook")["secrets"].(map[string]any)
	if s["url"] != "https://h" || s["token"] != "wt+secret://vault/hooks/token" {
		t.Fatalf("secrets sent: %v", s)
	}
	if _, err := ascode.ParseDocs([]byte("apiVersion: watchtower.dev/v1\nkind: Receiver\nmetadata: {name: x}\nspec: {secrets: {url: {secretRef: plain}}}\n")); err == nil {
		t.Fatal("a bad secretRef must be refused")
	}
}

// A7: plan shows the owner, adopts sdk objects, and --prune deletes only this source's objects.
func TestOwnershipAdoptAndPruneBySource(t *testing.T) {
	c, srv := client(t)
	ctx := context.Background()
	c.ManagedBy = "config:crossly"
	docs := resolved(t, "apiVersion: watchtower.dev/v1\nkind: Template\nmetadata: {name: a}\nspec: {body: x}\n---\napiVersion: watchtower.dev/v1\nkind: Template\nmetadata: {name: b}\nspec: {body: x}\n---\napiVersion: watchtower.dev/v1\nkind: Template\nmetadata: {name: c}\nspec: {body: x}\n")
	plan, _ := c.Plan(ctx, docs, false)
	if _, err := c.Apply(ctx, plan, false, nil); err != nil {
		t.Fatal(err)
	}
	srv.Body("Template", "a")["managed_by"] = "sdk"
	srv.Body("Template", "b")["managed_by"] = "config:crossly"
	srv.Body("Template", "c")["managed_by"] = "ui"
	plan, err := c.Plan(ctx, docs[:1], true)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, ch := range plan {
		got = append(got, ch.Op+" "+ch.Name+" "+ch.Owner)
	}
	if strings.Join(got, ",") != "update a sdk,delete b config:crossly" || !strings.Contains(plan[0].String(), "[owner sdk]") {
		t.Fatalf("plan: %v", got)
	}
	if !strings.Contains(plan[0].String(), "(ownership change only)") {
		t.Fatalf("explicit source must print the ownership change: %s", plan[0])
	}
	// no --source and no field change: an sdk object is not a change (Crossly 0.12.1: 368 "adopt" lines)
	c.ManagedBy = ascode.ManagedBy0
	if plan, _ = c.Plan(ctx, docs[:1], false); ascode.Count(plan) != 0 {
		t.Fatalf("ownership-only difference counted: %v", plan)
	}
	srv.Body("Template", "a")["body"] = "y"
	if plan, _ = c.Plan(ctx, docs[:1], false); ascode.Count(plan) != 1 || !strings.Contains(plan[0].String(), "(adopt)") {
		t.Fatalf("a field change adopts: %v", plan)
	}
}
