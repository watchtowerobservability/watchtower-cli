package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

// `plan --summary` prints the counts only.
func TestPlanSummary(t *testing.T) {
	_, dir, conn := setup(t)
	var out bytes.Buffer
	if err := planMain(context.Background(), append([]string{"-f", dir, "--summary"}, conn...), &out); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "Monitor +1 ~0 -0 =0\n") || !strings.Contains(got, "5 object(s), 4 change(s)\n") || strings.Contains(got, "api-health") {
		t.Fatalf("summary:\n%s", got)
	}
}

// B-F: `--kinds StatusPage` keeps what a StatusPage expands into: its receiver and the routing tree.
func TestKindsStatusPage(t *testing.T) {
	docs := []ascode.Doc{
		{Kind: "Receiver", Metadata: ascode.Metadata{Name: "status-web"}, Spec: map[string]any{"kind": "status_page"}},
		{Kind: "Receiver", Metadata: ascode.Metadata{Name: "slack"}, Spec: map[string]any{"kind": "slack_webhook"}},
		{Kind: "Routing", Metadata: ascode.Metadata{Name: "routing"}, Spec: map[string]any{}},
		{Kind: "Monitor", Metadata: ascode.Metadata{Name: "m"}, Spec: map[string]any{}},
	}
	got, err := onlyKinds(docs, "Monitor, StatusPage")
	if err != nil || len(got) != 3 || got[0].Metadata.Name != "status-web" || got[1].Kind != "Routing" || got[2].Kind != "Monitor" {
		t.Fatalf("kept %v, %v", got, err)
	}
}

// F11: the markdown plan has a table per kind with fields and --verify results.
func TestPlanMarkdown(t *testing.T) {
	md := planMarkdown([]ascode.Change{
		{Op: ascode.OpUpdate, Kind: "AlertRule", Name: "errors | api", Fields: []string{"threshold: 1 -> 2"},
			Verify: []string{"backtest: would have fired 3 times in 7d, limit 5: ok"}},
		{Op: ascode.OpNoop, Kind: "Monitor", Name: "m"},
	})
	for _, want := range []string{"## Watchtower plan: 1 change(s)", "### AlertRule (+0 ~1 -0 =0)", "| update | errors \\| api | threshold: 1 -> 2 | backtest: would have fired 3 times in 7d, limit 5: ok |", "### Monitor (+0 ~0 -0 =1)"} {
		if !strings.Contains(md, want) {
			t.Fatalf("missing %q in\n%s", want, md)
		}
	}
}
