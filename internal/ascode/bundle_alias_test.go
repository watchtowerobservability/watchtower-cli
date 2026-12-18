package ascode_test

import (
	"testing"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

// A watchtower.json with camelCase alertRules (every Crossly worker type) and a daily ops_digest.
func TestBundleAlertRulesAndReportSchedules(t *testing.T) {
	docs, err := ascode.ParseDocs([]byte(`{
  "alertRules": [
    {"name": "calls error rate", "kind": "metric", "query": {"promql": "x"}, "condition": {"threshold": {"op": "gt", "value": 0}}},
    {"name": "conditions opened", "kind": "condition", "query": {"condition": {}}, "condition": {"threshold": {"op": "gt", "value": 0}}}
  ],
  "report_schedules": [
    {"name": "ops digest", "kind": "ops_digest", "rrule": "FREQ=DAILY;BYHOUR=9", "tz": "America/New_York", "receiver": "discord"}
  ]
}`))
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, d := range docs {
		kinds[d.Kind]++
	}
	if kinds["AlertRule"] != 2 || kinds["ReportSchedule"] != 1 {
		t.Fatalf("kinds %v", kinds)
	}
	if ascode.ByKind("ReportSchedule") == nil || !ascode.ByKind("ReportSchedule").CreateOnly {
		t.Fatal("ReportSchedule kind")
	}
}
