package main

import (
	"strings"
	"testing"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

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
