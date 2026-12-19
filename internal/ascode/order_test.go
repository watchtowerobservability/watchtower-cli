package ascode

import (
	"strings"
	"testing"
)

func doc(kind, name string, spec map[string]any) Doc {
	return Doc{APIVersion: APIVersion, Kind: kind, Metadata: Metadata{Name: name}, Spec: spec}
}

func TestOrderDocsFollowsReferences(t *testing.T) {
	// the policy names a monitor: the monitor goes first, although its kind ranks later
	docs := []Doc{
		doc("Receiver", "pager", map[string]any{"kind": "webhook", "config": map[string]any{"policy": "oncall"}}),
		doc("EscalationPolicy", "oncall", map[string]any{"note": "$monitor:web"}),
		doc("Monitor", "web", map[string]any{}),
	}
	out, err := orderDocs(docs)
	if err != nil {
		t.Fatal(err)
	}
	pos := map[string]int{}
	for i, d := range out {
		pos[d.Kind] = i
	}
	if pos["Monitor"] > pos["EscalationPolicy"] || pos["EscalationPolicy"] > pos["Receiver"] {
		t.Fatalf("an object before what it references: %v", pos)
	}
}

func TestOrderDocsNamesACycle(t *testing.T) {
	docs := []Doc{
		doc("Receiver", "a", map[string]any{"config": map[string]any{"policy": "$policy:p"}}),
		doc("EscalationPolicy", "p", map[string]any{"note": "$receiver:a"}),
	}
	_, err := orderDocs(docs)
	if err == nil || !strings.Contains(err.Error(), "reference cycle") || !strings.Contains(err.Error(), "Receiver/a") || !strings.Contains(err.Error(), "EscalationPolicy/p") {
		t.Fatalf("cycle not named: %v", err)
	}
}
