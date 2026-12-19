package ascode_test

import (
	"strings"
	"testing"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

// Every kind the -f directory knows is a section of the single file, under its kind name and its plural.
func TestEveryKindIsASection(t *testing.T) {
	for _, k := range ascode.Kinds {
		if ascode.PartKind(k.Name) != k.Name || ascode.PartKind(ascode.SectionName(k.Name)) != k.Name {
			t.Errorf("%s: section %q does not map back", k.Name, ascode.SectionName(k.Name))
		}
	}
	if ascode.PartKind("alert_rules") != "AlertRule" || ascode.PartKind("alerts") != "AlertRule" || ascode.PartKind("services") != "ServiceCatalog" {
		t.Fatal("legacy section names")
	}
}

func TestDefaultsGenerateAndIgnoredKeys(t *testing.T) {
	docs, err := ascode.ParseDocs([]byte(`
$schema: ./watchtower.schema.json
x-owner: platform
defaults:
  monitors: {interval_s: 60, config: {timeout_ms: 5000, method: GET}}
services:
  - {name: api}
  - {name: web}
monitors:
  - {name: home, kind: http, config: {url: "https://x", method: HEAD}, x-note: ignored}
EscalationPolicy:
  - metadata: {name: primary}
    spec: {steps: []}
generate:
  - forEach: services
    kind: Monitor
    template: {name: "{{service}}-health", kind: http, config: {url: "https://{{ item }}/healthz"}}
  - forEach: [a, b]
    kind: alertRules
    template: {name: "rule-{{item}}", kind: metric}
`))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]any{}
	for _, d := range docs {
		got[d.Kind+"/"+d.Metadata.Name] = d.Spec
	}
	home := got["Monitor/home"]
	if home == nil || home["interval_s"] != float64(60) || home["x-note"] != nil {
		t.Fatalf("home %v", home)
	}
	cfg := home["config"].(map[string]any)
	if cfg["method"] != "HEAD" || cfg["timeout_ms"] != float64(5000) {
		t.Fatalf("deep merge %v", cfg)
	}
	web := got["Monitor/web-health"]
	if web == nil || web["config"].(map[string]any)["url"] != "https://web/healthz" || web["interval_s"] != float64(60) {
		t.Fatalf("generated %v", web)
	}
	if got["AlertRule/rule-b"] == nil || got["EscalationPolicy/primary"] == nil || got["ServiceCatalog/api"] == nil {
		t.Fatalf("docs %v", got)
	}
}

func TestUnknownSectionListsValid(t *testing.T) {
	_, err := ascode.ParseDocs([]byte("monitorz: []\n"))
	if err == nil || !strings.Contains(err.Error(), "monitors") || !strings.Contains(err.Error(), "Monitor") {
		t.Fatalf("err %v", err)
	}
	_, err = ascode.ParseManifest([]byte("monitorz: []\n"), "o/r", "ops/watchtower.yaml")
	if err == nil || !strings.HasPrefix(err.Error(), "ops/watchtower.yaml: ") {
		t.Fatalf("server path must name the file: %v", err)
	}
	if _, err := ascode.ParseManifest([]byte("monitors: [{name: a, kind: http}]\n"), "o/r", "w.yaml"); err != nil {
		t.Fatalf("server path takes the single-file format: %v", err)
	}
}

func TestExportAsFileRoundTrips(t *testing.T) {
	in := []ascode.Doc{
		{APIVersion: ascode.APIVersion, Kind: "Monitor", Metadata: ascode.Metadata{Name: "a"}, Spec: map[string]any{"interval_s": float64(60), "kind": "http"}},
		{APIVersion: ascode.APIVersion, Kind: "Monitor", Metadata: ascode.Metadata{Name: "b"}, Spec: map[string]any{"interval_s": float64(60), "kind": "tcp"}},
		{APIVersion: ascode.APIVersion, Kind: "Monitor", Metadata: ascode.Metadata{Name: "c"}, Spec: map[string]any{"interval_s": float64(30), "kind": "http"}},
		{APIVersion: ascode.APIVersion, Kind: "Routing", Metadata: ascode.Metadata{Name: "routing"}, Spec: map[string]any{"receiver": "r"}},
	}
	b, err := ascode.MarshalFile(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "defaults:") || strings.Count(string(b), "interval_s") != 2 {
		t.Fatalf("defaults not factored:\n%s", b)
	}
	out, err := ascode.ParseDocs(b)
	if err != nil || len(out) != 4 {
		t.Fatalf("%v %d\n%s", err, len(out), b)
	}
	for _, d := range out {
		if d.Metadata.Name == "c" && d.Spec["interval_s"] != float64(30) || d.Metadata.Name == "b" && d.Spec["kind"] != "tcp" {
			t.Fatalf("round trip %v", d)
		}
	}
	f1, err := ascode.Fmt([]byte("monitors:\n  - kind: http\n    name: a # keep\napiVersion: v\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(f1), "apiVersion: v\nmonitors:\n  - name: a # keep\n") {
		t.Fatalf("fmt:\n%s", f1)
	}
	if f2, _ := ascode.Fmt(f1); string(f2) != string(f1) {
		t.Fatal("fmt is not stable")
	}
}

func TestSummaryGroupsByKind(t *testing.T) {
	s := ascode.Summary([]ascode.Change{
		{Op: ascode.OpUpdate, Kind: "Environment", Name: "prod", Fields: []string{"x.y: 1 -> 2"}},
		{Op: ascode.OpCreate, Kind: "Monitor", Name: "a"},
		{Op: ascode.OpNoop, Kind: "Monitor", Name: "b"},
	}) // in plan order, which Plan sorts by references (E8)
	if !strings.HasPrefix(s, "Environment +0 ~1 -0 =0\n") || !strings.Contains(s, "Monitor +1 ~0 -0 =1") ||
		!strings.Contains(s, "apply order: Environment -> Monitor") || !strings.HasSuffix(s, "2 change(s)\n") {
		t.Fatal(s)
	}
	if p := ascode.FieldPaths(ascode.Change{Fields: []string{"x.y: 1 -> 2"}}); len(p) != 1 || p[0] != "x.y" {
		t.Fatal(p)
	}
}

func TestKindSchemasFromOpenAPI(t *testing.T) {
	s := ascode.KindSchemas(map[string]any{
		"paths": map[string]any{"/v1/projects/{prj}/monitors": map[string]any{"post": map[string]any{"requestBody": map[string]any{
			"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/CreateMonitor"}}}}}}},
		"components": map[string]any{"schemas": map[string]any{
			"CreateMonitor": map[string]any{"properties": map[string]any{"slo": map[string]any{"$ref": "#/components/schemas/InlineSlo"}}},
			"InlineSlo":     map[string]any{"type": "object"},
			"Unused":        map[string]any{},
		}},
	})
	comps := s["components"].(map[string]any)["schemas"].(map[string]any)
	if comps["CreateMonitor"] == nil || comps["InlineSlo"] == nil || comps["Unused"] != nil {
		t.Fatalf("components %v", comps)
	}
	if s["$defs"].(map[string]any)["Monitor"].(map[string]any)["$ref"] != "#/components/schemas/CreateMonitor" {
		t.Fatal("monitor def")
	}
}
