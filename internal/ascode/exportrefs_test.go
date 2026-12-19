package ascode

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	rcvID = "rcv_01ma3ntb80e8mamf6bphkqmrkn"
	monID = "mon_01m7smcewkeq6apps5qzke752z"
	usrID = "usr_01m7shnddteyetwp7jg9360m2s"
	schID = "sch_01m7shnddteyetwp7jg9360m2s"
)

// B2: every id an export meets becomes a name reference, and reads back to the same field.
func TestIDRefsRoundTrip(t *testing.T) {
	names := map[string]string{rcvID: "Crossly ops (Discord)", monID: "api", usrID: "a@b.c", schID: "Primary"}
	spec := map[string]any{
		"notify": map[string]any{"receiver": rcvID},
		"labels": map[string]any{"monitor": monID, "team": "core"},
		"owner":  usrID,
		"layers": []any{map[string]any{"members": []any{map[string]any{"user": usrID}}}},
		"extra":  []any{schID, "mon_01m7smcewkeq6apps5qzke7zzz"},
	}
	idRefs(spec, func(_, id string) string { return names[id] })
	notify := spec["notify"].(map[string]any)
	if notify["receiverRef"] != "Crossly ops (Discord)" || notify["receiver"] != nil {
		t.Fatalf("notify %v", notify)
	}
	if spec["labels"].(map[string]any)["monitorRef"] != "api" || spec["owner"] != "$user:a@b.c" {
		t.Fatalf("spec %v", spec)
	}
	if ex := spec["extra"].([]any); ex[0] != "$schedule:Primary" || ex[1] != "mon_01m7smcewkeq6apps5qzke7zzz" {
		t.Fatalf("list %v", ex)
	}
	if err := rewriteRefKeys(spec, map[string]string{}); err != nil {
		t.Fatal(err)
	}
	if notify["receiver"] != "$receiver:Crossly ops (Discord)" || spec["labels"].(map[string]any)["monitor"] != "$monitor:api" {
		t.Fatalf("read back %v", spec)
	}
	member := spec["layers"].([]any)[0].(map[string]any)["members"].([]any)[0].(map[string]any)
	if member["user"] != "$user:a@b.c" {
		t.Fatalf("member %v", member)
	}
	if got := sigilTargets(spec); !slices.Contains(got, "User/a@b.c") || !slices.Contains(got, "Receiver/Crossly ops (Discord)") {
		t.Fatalf("targets %v", got)
	}
	if refKind("User") != userKind || refKind("Monitor") != ByKind("Monitor") {
		t.Fatal("refKind")
	}
}

// A burn alert names its SLO, never the exporting project's slo id.
func TestBurnAlertExportsItsSloByName(t *testing.T) {
	const sloID = "slo_01m7shnddteyetwp7jg9360m2s"
	spec := map[string]any{"kind": "slo_burn", "query": map[string]any{"slo_burn": map[string]any{"slo": sloID, "tier": "page"}}}
	idRefs(spec, func(kind, id string) string {
		if kind == "Slo" && id == sloID {
			return "checkout availability"
		}
		return ""
	})
	burn := spec["query"].(map[string]any)["slo_burn"].(map[string]any)
	if burn["slo"] != "$slo:checkout availability" {
		t.Fatalf("burn %v", burn)
	}
	if got := sigilTargets(spec); !slices.Contains(got, "Slo/checkout availability") {
		t.Fatalf("targets %v", got)
	}
}

// B1: a sealed receiver exports a secretRef per secret key of its kind.
func TestExportSealedReceiverSecrets(t *testing.T) {
	d := ExportDoc(ByKind("Receiver"), "Crossly ops (Discord)", map[string]any{
		"id": rcvID, "name": "Crossly ops (Discord)", "kind": "discord", "config": map[string]any{}, "has_secrets": true})
	s, _ := d.Spec["secrets"].(map[string]any)
	url, _ := s["url"].(map[string]any)
	if url["secretRef"] != "env:WT_RECEIVER_CROSSLY_OPS_DISCORD_URL" || d.Spec["has_secrets"] != nil {
		t.Fatalf("spec %v", d.Spec)
	}
	if err := checkSecretRefs(ByKind("Receiver"), d.Spec); err != nil {
		t.Fatal(err)
	}
	open := ExportDoc(ByKind("Receiver"), "x", map[string]any{"name": "x", "kind": "discord", "has_secrets": false})
	if open.Spec["secrets"] != nil {
		t.Fatalf("no secrets stored, none exported: %v", open.Spec)
	}
}

// B4: apiKeys/ingestKeys, with the 0.12 spellings still read.
func TestSectionPlural(t *testing.T) {
	if plural("apiKey") != "apiKeys" || plural("policy") != "policies" {
		t.Fatal(plural("apiKey"), plural("policy"))
	}
	if sectionKind("apiKeies") != "ApiKey" || sectionKind("ingestKeies") != "IngestKey" || sectionKind("apiKeys") != "ApiKey" {
		t.Fatal("aliases")
	}
	if slices.Contains(SectionNames(), "apiKeies") {
		t.Fatal("the misspelling is listed")
	}
}

// F12: an overlay is a JSON merge patch by kind + name, and names the file that set a field.
func TestOverlay(t *testing.T) {
	base := []Doc{{Kind: "Monitor", Metadata: Metadata{Name: "m"}, Spec: map[string]any{"interval_s": 60, "labels": map[string]any{"a": "1", "b": "2"}}}}
	over := []Doc{
		{Kind: "Monitor", Metadata: Metadata{Name: "m"}, Spec: map[string]any{"labels": map[string]any{"b": nil, "c": "3"}}},
		{Kind: "Monitor", Metadata: Metadata{Name: "n"}, Spec: map[string]any{"interval_s": 30}},
	}
	from := map[string]map[string]string{}
	out := Overlay(base, over, "staging.yaml", from)
	labels := out[0].Spec["labels"].(map[string]any)
	if len(out) != 2 || out[0].Spec["interval_s"] != 60 || labels["a"] != "1" || labels["b"] != nil || labels["c"] != "3" {
		t.Fatalf("%+v", out)
	}
	plan := []Change{{Op: OpUpdate, Kind: "Monitor", Name: "m", Fields: []string{"labels.c: <none> -> 3", "interval_s: 1 -> 60"}}}
	WithOrigins(plan, from)
	if plan[0].Fields[0] != "labels.c: <none> -> 3 (set by staging.yaml)" || plan[0].Fields[1] != "interval_s: 1 -> 60" {
		t.Fatalf("%q", plan[0].Fields)
	}
}

// F8: --secrets-file feeds secret references; the environment wins.
func TestSecretsFile(t *testing.T) {
	old := LookupEnv
	t.Cleanup(func() { LookupEnv = old })
	LookupEnv = func(n string) (string, bool) { return map[string]string{"B": "env"}[n], n == "B" }
	p := filepath.Join(t.TempDir(), "w.env")
	if err := os.WriteFile(p, []byte("# c\nexport A=\"x y\"\n\nB=file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UseSecretsFile(p); err != nil {
		t.Fatal(err)
	}
	if a, _ := LookupEnv("A"); a != "x y" {
		t.Fatalf("A=%q", a)
	}
	if b, _ := LookupEnv("B"); b != "env" {
		t.Fatalf("B=%q", b)
	}
	docs := []Doc{{Kind: "Receiver", Metadata: Metadata{Name: "r"}, Spec: map[string]any{"secrets": map[string]any{"url": map[string]any{"secretRef": "env:A"}}}}}
	uses, names := SecretEnvs(docs)
	if len(names) != 1 || names[0] != "A" || uses["A"][0] != "Receiver/r" {
		t.Fatalf("%v %v", names, uses)
	}
}

// B3: a live status page (route ids, monitor ids named by export, no catch-all) folds and expands back.
func TestFoldLiveStatusPage(t *testing.T) {
	docs := []Doc{
		{Kind: "Receiver", Metadata: Metadata{Name: "Forumulate status: API"}, Spec: map[string]any{"kind": "status_page"}},
		{Kind: "Routing", Metadata: Metadata{Name: "routing"}, Spec: map[string]any{"receiver": "pager", "routes": []any{
			map[string]any{"id": "rte_1", "matchers": []any{map[string]any{"name": "monitor", "op": "eq", "value": "$monitor:api"}},
				"receiver": "Forumulate status: API", "continue": true, "group_by": nil, "routes": []any{}},
		}}},
	}
	out := foldStatusPages(docs)
	if len(out) != 3 || out[2].Spec["all_alerts"] != false {
		t.Fatalf("%+v", out)
	}
	comps := out[2].Spec["components"].([]any)
	if comps[0].(map[string]any)["monitor"] != "api" {
		t.Fatalf("components %v", comps)
	}
	var page statusPage // decoded, as a manifest gives it
	if err := yaml.Unmarshal([]byte("{name: \"Forumulate status: API\", receiver: \"Forumulate status: API\", all_alerts: false, components: [{monitor: api}]}"), &page); err != nil {
		t.Fatal(err)
	}
	back, err := expandStatusPages(out[:2], []statusPage{page})
	if err != nil {
		t.Fatal(err)
	}
	rs := back[1].Spec["routes"].([]any)
	m := rs[0].(map[string]any)["matchers"].([]any)[0].(map[string]any)
	if len(rs) != 1 || m["value"] != "$monitor:api" {
		t.Fatalf("routes %v", rs)
	}
}
