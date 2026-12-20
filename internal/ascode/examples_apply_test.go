package ascode_test

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
	"github.com/watchtowerobservability/watchtower-cli/internal/ascode/ascodetest"
)

// absolute: the tests change the working directory
var openapiDoc, _ = filepath.Abs("../../../apps/web/openapi.json")

// loadFiles writes the files into the working directory and loads them like `-f a -f b`.
func loadFiles(t *testing.T, files []ascode.ExampleFile) []ascode.Doc {
	t.Helper()
	var docs []ascode.Doc
	for i, f := range files {
		p := filepath.FromSlash(f.Name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(f.Body), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := ascode.LoadDocs(p)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			docs = got
		} else {
			docs = ascode.Overlay(docs, got, f.Name, map[string]map[string]string{})
		}
	}
	docs, err := ascode.Resolve(docs)
	if err != nil {
		t.Fatal(err)
	}
	return docs
}

func enforcing(t *testing.T) (*ascodetest.Server, *ascode.Client) {
	t.Helper()
	s := ascodetest.New(t)
	s.Enforce(t, openapiDoc)
	c, err := ascode.New(s.URL, "test-key", ascodetest.Project, s.Client())
	if err != nil {
		t.Fatal(err)
	}
	return s, c
}

// applyClean applies docs; the plan after it must show no change.
func applyClean(t *testing.T, c *ascode.Client, docs []ascode.Doc) {
	t.Helper()
	ctx := context.Background()
	plan, err := c.Plan(ctx, docs, false)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if _, err := c.Apply(ctx, plan, false, io.Discard); err != nil {
		t.Fatalf("apply: %v", err)
	}
	again, err := c.Plan(ctx, docs, false)
	if err != nil {
		t.Fatalf("plan after apply: %v", err)
	}
	if ascode.Count(again) != 0 {
		t.Fatalf("plan after apply:\n%s", ascode.Summary(again))
	}
}

var exported = regexp.MustCompile(`\b(WT_[A-Z_]+)=(\S+)`)

// Every example applies as printed to an empty project whose API enforces its schema, and then
// plans as no change.
func TestExamplesApplyToAnEmptyProject(t *testing.T) {
	for _, e := range ascode.Examples {
		t.Run(e.ID, func(t *testing.T) {
			t.Chdir(t.TempDir())
			for _, env := range exported.FindAllStringSubmatch(e.Run, -1) {
				t.Setenv(env[1], env[2])
			}
			if !strings.Contains(e.Run, "apply") {
				t.Fatal("the commands never apply")
			}
			_, c := enforcing(t)
			docs := loadFiles(t, e.Files)
			if e.ID == "git-sync-directory" { // applied, and synced by the server, as one directory
				var err error
				if docs, err = ascode.LoadDocs("ops/watchtower/"); err != nil || len(docs) != len(e.Files) {
					t.Fatalf("%d documents, %v", len(docs), err)
				}
				if docs, err = ascode.Resolve(docs); err != nil {
					t.Fatal(err)
				}
			}
			applyClean(t, c, docs)
		})
	}
}

// The fake refuses what the API refused in the reported examples.
func TestEnforcingFakeRefusesInvalidManifests(t *testing.T) {
	for name, src := range map[string]string{
		"env_id":                     "monitors:\n  - {name: a, kind: http, config: {url: \"https://x.example\"}}\n",
		"config.timeout_ms: unknown": "monitors:\n  - {name: a, env: production, kind: http, config: {url: \"https://x.example\", timeout_ms: 5000}}\n",
		"config.tags: unknown":       "monitors:\n  - {name: a, env: production, kind: http, config: {url: \"https://x.example\", tags: {a: b}}}\n",
		"is a credential":            "receivers:\n  - {name: a, kind: webhook, config: {url: \"https://x.example\"}}\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			_, c := enforcing(t)
			docs := loadFiles(t, []ascode.ExampleFile{{Name: "watchtower.yaml", Body: src}})
			plan, err := c.Plan(context.Background(), docs, false)
			if err == nil {
				_, err = c.Apply(context.Background(), plan, false, io.Discard)
			}
			want, _, _ := strings.Cut(name, ": unknown")
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

// Item 2: monitors with tags and a StatusPage forEach over a tag list exactly the tagged ones;
// tagging another and applying again adds it.
func TestStatusPageForEachFollowsMonitorTags(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("WT_STATUSPAGE_P_URL", "https://status.example.com/hooks/watchtower")
	t.Setenv("WT_STATUSPAGE_P_SECRET", "0123456789abcdef")
	s, c := enforcing(t)
	file := func(adminTags string) []ascode.Doc {
		return loadFiles(t, []ascode.ExampleFile{{Name: "watchtower.yaml", Body: `monitors:
  - {name: website, env: production, kind: http, tags: [public], config: {url: "https://example.com"}}
  - {name: admin, env: production, kind: http, tags: ` + adminTags + `, config: {url: "https://admin.example.com"}}
status_pages:
  - name: p
    all_alerts: false
    components:
      - forEach: {monitors: {tag: public}}
`}})
	}
	listed := func() (names []string) {
		routing, err := c.List(context.Background(), ascode.ByKind("Routing"))
		if err != nil {
			t.Fatal(err)
		}
		routes, _ := routing[""].Body["routes"].([]any)
		for _, r := range routes {
			m, _ := r.(map[string]any)["matchers"].([]any)
			id := m[0].(map[string]any)["value"]
			for _, n := range []string{"website", "admin"} {
				if s.Body("Monitor", n)["id"] == id {
					names = append(names, n)
				}
			}
		}
		return names
	}
	applyClean(t, c, file("[internal]"))
	if got := strings.Join(listed(), ","); got != "website" {
		t.Fatalf("components %s", got)
	}
	applyClean(t, c, file("[internal, public]"))
	if got := strings.Join(listed(), ","); got != "admin,website" {
		t.Fatalf("components %s", got)
	}
}
