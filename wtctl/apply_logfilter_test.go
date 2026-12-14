package main

import (
	"strings"
	"testing"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

func TestCheckLogFilters(t *testing.T) {
	docs, err := ascode.ParseDocs([]byte(`
apiVersion: watchtower.dev/v1
kind: AlertRule
metadata: {name: boom}
spec:
  kind: log
  query: {log_count: {filter: {query: "boom", services: [api]}}}
---
apiVersion: watchtower.dev/v1
kind: AlertRule
metadata: {name: either}
spec:
  kind: log
  query: {log_count: {filter: {text: "A|B"}}}
---
apiVersion: watchtower.dev/v1
kind: AlertRule
metadata: {name: fine}
spec:
  kind: log
  query: {log_count: {filter: {text_any: [A, B], severities: [ERROR]}}}
`))
	if err != nil {
		t.Fatal(err)
	}
	warns, err := checkLogFilters(docs)
	if err == nil || !strings.Contains(err.Error(), "AlertRule/boom: query.log_count.filter.query: unknown key") || !strings.Contains(err.Error(), "text_any") {
		t.Fatalf("unknown key must fail the plan, got %v", err)
	}
	if strings.Contains(err.Error(), "fine") {
		t.Fatalf("a valid filter was refused: %v", err)
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "AlertRule/either") || !strings.Contains(warns[0], "text_any") {
		t.Fatalf("want one `|` warning for either, got %q", warns)
	}
	if _, err := checkLogFilters(docs[1:]); err != nil {
		t.Fatalf("a warning must not fail the plan: %v", err)
	}
}
