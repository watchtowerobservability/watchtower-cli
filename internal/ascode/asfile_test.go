package ascode_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

// Factoring defaults then expanding them gives back exactly the input: no object gains a label or
// a threshold it never had (Crossly 0.12.1: labels.area "(unset) -> ops").
func TestAsFileFactorThenExpandIsIdentity(t *testing.T) {
	rule := func(name string, spec string) ascode.Doc {
		var m map[string]any
		if err := json.Unmarshal([]byte(spec), &m); err != nil {
			t.Fatal(err)
		}
		return ascode.Doc{APIVersion: ascode.APIVersion, Kind: "AlertRule", Metadata: ascode.Metadata{Name: name}, Spec: m}
	}
	in := []ascode.Doc{
		rule("a", `{"labels":{"area":"ops","team":"crossly"},"condition":{"kind":"x","threshold":{"op":"gt","value":0}},"enabled":true}`),
		rule("b", `{"labels":{"area":"ops","team":"crossly"},"condition":{"kind":"x","threshold":{"op":"gt","value":0}},"enabled":true}`),
		rule("c", `{"labels":{"sev":"p1"},"condition":{"kind":"x"},"enabled":true}`),
		rule("d", `{"labels":{"area":"web","team":"crossly"},"condition":{"kind":"y","threshold":{"op":"lt","value":5}}}`),
		rule("e", `{"labels":{},"condition":null,"enabled":false}`),
		rule("f", `{"labels":{"area":"ops"},"condition":{"kind":"x","threshold":null},"enabled":true}`),
	}
	b, err := ascode.MarshalFile(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := ascode.ParseDocs(b)
	if err != nil || len(out) != len(in) {
		t.Fatalf("%v %d\n%s", err, len(out), b)
	}
	got := map[string]string{}
	for _, d := range out {
		j, _ := json.Marshal(d.Spec)
		got[d.Metadata.Name] = string(j)
	}
	for _, d := range in {
		want, _ := json.Marshal(d.Spec)
		if got[d.Metadata.Name] != string(want) {
			t.Errorf("%s: got %s want %s\n%s", d.Metadata.Name, got[d.Metadata.Name], want, b)
		}
	}
	// a nested key every map shares is still factored
	b, _ = ascode.MarshalFile([]ascode.Doc{in[0], in[1], in[5]})
	if !strings.Contains(string(b), "defaults:\n    alertRules:\n        condition:\n            kind: x\n") || strings.Count(string(b), "area: ops") != 1 {
		t.Fatalf("nested keys not factored:\n%s", b)
	}
}
