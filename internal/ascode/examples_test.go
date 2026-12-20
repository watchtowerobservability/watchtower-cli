package ascode

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// planExample writes the example's files and runs them through the loader, the overlays and Plan
// against the fake, then through the request builder of a server-side apply (nothing is executed).
func planExample(t *testing.T, e Example) (map[string]Change, []batchOp) {
	t.Helper()
	dir := t.TempDir()
	var docs []Doc
	from := map[string]map[string]string{}
	for i, f := range e.Files {
		p := filepath.Join(dir, filepath.FromSlash(f.Name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(f.Body), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := LoadDocs(p)
		if err != nil {
			t.Fatalf("%s: %s: %v", e.ID, f.Name, err)
		}
		if i == 0 {
			docs = got
		} else {
			docs = Overlay(docs, got, f.Name, from)
		}
		named := strings.Contains(e.Run, filepath.Base(f.Name))
		for d := filepath.Dir(f.Name); d != "."; d = filepath.Dir(d) { // or a directory above it
			named = named || strings.Contains(e.Run, d+"/")
		}
		if !named {
			t.Fatalf("%s: the commands never name %s", e.ID, f.Name)
		}
	}
	docs, err := Resolve(docs)
	if err != nil {
		t.Fatalf("%s: %v", e.ID, err)
	}
	f, c := fake(t, "async_apply")
	a := withAsync(f)
	f.items["environments"] = []map[string]any{{"id": "env_1", "name": "production"}} // every project has it
	for _, env := range exportRe.FindAllStringSubmatch(e.Run, -1) {                   // the variables the commands export
		t.Setenv(env[1], env[2])
	}
	t.Chdir(dir) // a relative write_token_to stays in the test's directory
	plan, err := c.Plan(context.Background(), docs, false)
	if err != nil {
		t.Fatalf("%s: plan: %v", e.ID, err)
	}
	by := map[string]Change{}
	for _, ch := range plan {
		if !ch.Changed() || ch.doc == nil {
			t.Fatalf("%s: %s/%s plans as %s against an empty project", e.ID, ch.Kind, ch.Name, ch.Op)
		}
		by[ch.Kind+"/"+ch.Name] = ch
		if ch.Kind == "Routing" {
			by["Routing"] = ch
		}
	}
	if _, err := async(c, plan, "", "", nil); err != nil {
		t.Fatalf("%s: building the requests: %v", e.ID, err)
	}
	return by, a.ops
}

// exportRe finds the NAME=value pairs of an example's commands.
var exportRe = regexp.MustCompile(`\b(WT_[A-Z_]+)=(\S+)`)

// Retest item 6: every example of `wtctl how` / `wtctl schema --examples` loads and plans as printed.
func TestExamplesLoadAndPlan(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range Examples {
		by, ops := planExample(t, e)
		if len(by) == 0 || e.About == "" || e.Run == "" || len(e.Kinds) == 0 {
			t.Fatalf("%s: an example needs objects, a text, commands and kinds", e.ID)
		}
		if !strings.HasPrefix(e.Text(), "example: "+e.ID+"\n") || !strings.Contains(e.Text(), e.Files[0].Name) {
			t.Fatalf("%s: text %q", e.ID, e.Text())
		}
		spec := func(key string) map[string]any {
			ch, ok := by[key]
			if !ok {
				t.Fatalf("%s: no %s in the plan (%d objects)", e.ID, key, len(by))
			}
			return ch.doc.Spec
		}
		at := func(key, path string) string {
			v, _ := getPath(spec(key), path)
			return fmt.Sprint(v)
		}
		seen[e.ID] = true
		switch e.ID {
		case "monitor-defaults":
			if at("MonitorDefaults/pollers", "match.nameGlob") != "poller.*" || at("MonitorDefaults/pollers", "set.grace_s") != "900" {
				t.Fatalf("spec %v", spec("MonitorDefaults/pollers"))
			}
			// the receiver is created by the same apply: its name travels as a reference to that op
			var sent map[string]any
			for _, op := range ops {
				if strings.HasPrefix(op.Path, "monitor-defaults/") {
					sent, _ = op.Body.(map[string]any)
				}
			}
			if v, _ := getPath(sent, "set.notify.receiver"); v != "$result:0.id" {
				t.Fatalf("notify.receiver is sent as %v", v)
			}
		case "defaults-generate":
			for _, m := range []string{"Monitor/home", "Monitor/api-health", "Monitor/web-health"} {
				if at(m, "interval_s") != "60" || at(m, "timeout_ms") != "5000" {
					t.Fatalf("%s lacks the defaults: %v", m, spec(m))
				}
			}
			if at("Monitor/web-health", "config.url") != "https://web.example.com/healthz" || len(by) != 5 /* 2 services, 3 monitors */ {
				t.Fatalf("generated: %v (%d objects)", spec("Monitor/web-health"), len(by))
			}
		case "overlays":
			if at("Monitor/home", "interval_s") != "60" || at("Monitor/home", "config.url") != "https://example.com" ||
				at("Monitor/home", "timeout_ms") != "5000" || at("Monitor/home", "kind") != "http" || len(by) != 2 {
				t.Fatalf("merged: %v (%d objects)", spec("Monitor/home"), len(by))
			}
		case "status-page-foreach":
			routes, _ := json.Marshal(spec("Routing")["routes"])
			if !bytes.Contains(routes, []byte("website")) || bytes.Contains(routes, []byte("admin")) || by["Receiver/status-public"].doc == nil {
				t.Fatalf("routes %s", routes)
			}
		case "dashboard-from-template":
			if at("Dashboard/API overview", "fromTemplate") != "service-overview" || at("Dashboard/API overview", "service") != "api" {
				t.Fatalf("spec %v", spec("Dashboard/API overview"))
			}
		case "git-sync-directory":
			var body struct{ Repo, Path, Branch, Mode string }
			dec := json.NewDecoder(strings.NewReader(GitSyncBody))
			dec.DisallowUnknownFields() // the fields of POST manifest-sources
			if err := dec.Decode(&body); err != nil || body.Path != "ops/watchtower/" || len(by) != 2 || body.Repo == "" || body.Branch == "" || body.Mode != "apply" {
				t.Fatalf("manifest source %+v, %v", body, err)
			}
			if !strings.Contains(e.Run, GitSyncBody) {
				t.Fatal("the curl line must send the checked body")
			}
		case "coolify-deploy-source":
			if at("CiSource/coolify", "provider") != "coolify" || at("CiSource/coolify", "mapping.service") != "crossly-web" ||
				at("CiSource/deploy-hook", "mapping.release") != "/commit" {
				t.Fatalf("sources %v, %v", spec("CiSource/coolify"), spec("CiSource/deploy-hook"))
			}
		default:
			t.Fatalf("example %s has no check of its own", e.ID)
		}
	}
	for _, id := range []string{"monitor-defaults", "defaults-generate", "overlays", "status-page-foreach", "dashboard-from-template", "git-sync-directory", "coolify-deploy-source"} {
		if !seen[id] {
			t.Fatalf("example %s is gone", id)
		}
	}
	if got := ExamplesOf("Dashboard"); len(got) != 1 || got[0].ID != "dashboard-from-template" || len(ExamplesOf("")) != len(Examples) {
		t.Fatalf("by kind: %v", got)
	}
}
