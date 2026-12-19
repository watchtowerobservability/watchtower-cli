package ascode

import (
	"strings"
	"testing"
)

func TestStatusPageForEachExpandsTaggedMonitors(t *testing.T) {
	src := "kind: StatusPage\nmetadata: {name: p}\nspec:\n  receiver: hook\n  components:\n    - forEach: {monitors: {tag: {public: \"true\"}}}\n      name: \"{{monitor.name}}\"\n      group: \"{{monitor.tags.group}}\"\n"
	_, pages, err := splitStatusPages([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	mon := func(n string, tags map[string]any) Doc {
		return Doc{Kind: "Monitor", Metadata: Metadata{Name: n}, Spec: map[string]any{"config": map[string]any{"tags": tags}}}
	}
	docs, err := expandStatusPages([]Doc{mon("web", map[string]any{"public": true}), mon("db", nil)}, pages)
	if err != nil {
		t.Fatal(err)
	}
	live := map[string]Item{"api": {Body: map[string]any{"config": map[string]any{"tags": map[string]any{"public": "true", "group": "API"}}}}}
	docs, err = expandForEach(docs, live)
	if err != nil {
		t.Fatal(err)
	}
	routes := docs[len(docs)-1].Spec["routes"].([]any)
	var got []string
	for _, r := range routes {
		ms := r.(map[string]any)["matchers"].([]any)
		if len(ms) == 1 {
			got = append(got, ms[0].(map[string]any)["value"].(string))
		}
	}
	if strings.Join(got, ",") != "$monitor:api,$monitor:web" {
		t.Fatalf("routes %v", got)
	}
}

func TestStatusPageForEachRejectsUnknownKeys(t *testing.T) {
	for _, fe := range []map[string]any{
		{"services": map[string]any{}},
		{"monitors": map[string]any{"label": map[string]any{"a": "b"}}},
		{"monitors": map[string]any{"tag": map[string]any{}}},
	} {
		if _, err := forEachRoute(fe, nil, "r"); err == nil {
			t.Fatalf("accepted %v", fe)
		}
	}
	ok := map[string]any{"monitors": map[string]any{"tag": map[string]any{"a": "b"}}}
	if _, err := forEachRoute(ok, []string{"{{service.name}}"}, "r"); err == nil {
		t.Fatal("accepted unknown placeholder")
	}
}
