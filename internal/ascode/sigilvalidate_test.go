package ascode

import "testing"

func TestSigilKeysMarksReferenceFields(t *testing.T) {
	got := map[string]bool{}
	sigilKeys(map[string]any{"owner": "$user:a@b.c", "routes": []any{map[string]any{"value": "$monitor:api", "name": "x"}}}, got)
	if !got["owner"] || !got["value"] || got["name"] {
		t.Fatalf("got %v", got)
	}
}
