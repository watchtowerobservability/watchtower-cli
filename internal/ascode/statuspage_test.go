package ascode

import (
	"bytes"
	"testing"
)

func TestStatusPageManifestKind(t *testing.T) {
	b, pages, err := splitStatusPages([]byte("apiVersion: watchtower.dev/v1\nkind: StatusPage\nmetadata: {name: p}\nspec: {components: [{monitor: m}]}\n"))
	if err != nil || len(pages) != 1 || pages[0].Name != "p" || len(bytes.TrimSpace(b)) != 0 {
		t.Fatalf("%v %v %q", err, pages, b)
	}
}

func TestStatusPageSectionUsesExistingReceiver(t *testing.T) {
	_, pages, err := splitStatusPages([]byte("statusPage:\n  name: p\n  receiver: forumulate-hook\n  components: [{name: Website, monitor: m, group: Web}]\n"))
	if err != nil || len(pages) != 1 || pages[0].Receiver != "forumulate-hook" || pages[0].Components[0].Group != "Web" {
		t.Fatalf("%v %+v", err, pages)
	}
	docs, err := expandStatusPages(nil, pages)
	if err != nil || len(docs) != 1 || docs[0].Kind != "Routing" || docs[0].Spec["receiver"] != "forumulate-hook" {
		t.Fatalf("%v %+v", err, docs)
	}
}

func TestManifestAcceptsStatusPageSection(t *testing.T) {
	src := "statusPage:\n  name: p\n  receiver: hook\n  components: [{name: Website, monitor: web}]"
	m, err := ParseManifest([]byte(src), "o/r", "watchtower.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !m.Kinds()["Routing"] {
		t.Fatalf("kinds %v", m.Kinds())
	}
	for _, d := range m.Docs {
		if d.Metadata.Labels[ManagedByKey] != "config:o/r@watchtower.yaml" {
			t.Fatalf("%s owner %v", d.Kind, d.Metadata.Labels)
		}
	}
}

func TestSameSourceReadsTheOldStamp(t *testing.T) {
	if !SameSource("manifest:o/r@w.yaml", "config:o/r@w.yaml") || !SameSource("config:x", "config:x") {
		t.Fatal("old and new stamps of one source differ")
	}
	if SameSource("", "") || SameSource("config:a", "config:b") || SameSource("sdk", "config:sdk") {
		t.Fatal("different sources match")
	}
}

func TestExportFoldsStatusPage(t *testing.T) {
	docs := []Doc{
		{Kind: "Receiver", Metadata: Metadata{Name: "status-snap"}, Spec: map[string]any{"kind": "status_page"}},
		{Kind: "Routing", Metadata: Metadata{Name: "routing"}, Spec: map[string]any{"receiver": "pager", "routes": []any{
			map[string]any{"matchers": []any{map[string]any{"name": "monitor", "op": "eq", "value": "web"}}, "receiver": "status-snap", "continue": true},
			map[string]any{"matchers": []any{}, "receiver": "status-snap", "continue": true},
			map[string]any{"matchers": []any{map[string]any{"name": "severity", "op": "eq", "value": "critical"}}, "receiver": "pager"},
		}}},
	}
	out := foldStatusPages(docs)
	if len(out) != 3 || out[2].Kind != "StatusPage" || out[2].Metadata.Name != "snap" || out[2].Spec["receiver"] != "status-snap" {
		t.Fatalf("%+v", out)
	}
	if rs := out[1].Spec["routes"].([]any); len(rs) != 1 || rs[0].(map[string]any)["receiver"] != "pager" {
		t.Fatalf("routes left %v", rs)
	}
	// and back: the folded page expands into the same routes
	back, err := expandStatusPages(out[:2], []statusPage{{Name: "snap", Receiver: "status-snap", Components: []struct {
		Monitor string         `yaml:"monitor"`
		ForEach map[string]any `yaml:"forEach"`
		Name    string         `yaml:"name"`
		Label   string         `yaml:"label"`
		Group   string         `yaml:"group"`
	}{{Monitor: "web"}}}})
	if err != nil || len(back[1].Spec["routes"].([]any)) != 3 {
		t.Fatalf("%v %+v", err, back)
	}
}
