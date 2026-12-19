package ascode

import (
	"reflect"
	"testing"
)

func TestRouteIDsLeaveTheExportAndComeBackFromLive(t *testing.T) {
	exp := []any{map[string]any{"id": "rte_a", "receiver": "x", "routes": []any{map[string]any{"id": "rte_b"}}}}
	dropRouteIDs(exp)
	want := []any{map[string]any{"receiver": "x", "routes": []any{map[string]any{}}}}
	if !reflect.DeepEqual(exp, want) {
		t.Fatalf("export = %v", exp)
	}
	spec := map[string]any{"id": "rte_other", "routes": exp}
	live := map[string]any{"id": "rte_root", "routes": []any{map[string]any{"id": "rte_1", "routes": []any{map[string]any{"id": "rte_2"}}}}}
	ownRoot(&Kind{Name: "Routing"}, spec, live)
	got := spec["routes"].([]any)[0].(map[string]any)
	if spec["id"] != "rte_root" || got["id"] != "rte_1" || got["routes"].([]any)[0].(map[string]any)["id"] != "rte_2" {
		t.Fatalf("spec = %v", spec)
	}
}
