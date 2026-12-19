package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

// Item 5: --quiet keeps the final lines only, --summary prints the counts per kind first.
func TestApplyQuietAndSummary(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	_, dir, conn := setup(t)
	var out bytes.Buffer
	if err := applyMain(context.Background(), append([]string{"-f", dir, "--quiet"}, conn...), &out); err != nil {
		t.Fatal(err, out.String())
	}
	got := out.String()
	if strings.Contains(got, "Monitor/") || !strings.HasPrefix(got, "applied 5 change(s)\napply id apl_") || strings.Count(got, "\n") != 2 {
		t.Fatalf("quiet: %q", got)
	}
	out.Reset()
	if err := applyMain(context.Background(), append([]string{"-f", dir, "--summary"}, conn...), &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); strings.Contains(got, "Monitor/") || !strings.Contains(got, "Monitor +0 ~0 -0 =1\n") || !strings.Contains(got, "applied 0 change(s)\n") {
		t.Fatalf("summary: %q", got)
	}
	if err := applyMain(context.Background(), append([]string{"-f", dir, "--quiet", "--summary"}, conn...), &out); err == nil {
		t.Fatal("--quiet with --summary must be refused")
	}
}

// Contract B on an older server: --async, --wait and --resume say what is missing and write nothing.
func TestApplyAsyncNeedsANewerServer(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	srv, dir, conn := setup(t)
	for _, extra := range [][]string{{"--async"}, {"--wait", "apl_1"}, {"--resume", "apl_1"}} {
		err := applyMain(context.Background(), append(append([]string{"-f", dir}, extra...), conn...), &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "async_apply") {
			t.Fatalf("%v: %v", extra, err)
		}
	}
	if srv.Writes() != 0 {
		t.Fatalf("%d write(s) on a server without the feature", srv.Writes())
	}
}

func TestValidateJSON(t *testing.T) {
	dir := t.TempDir()
	good := "apiVersion: watchtower.dev/v1\nkind: Monitor\nmetadata: {name: web}\nspec: {kind: http, config: {url: \"https://x.example\"}, interval_s: 60}\n"
	for _, bad := range []bool{false, true} {
		y := good
		if bad {
			y = strings.Replace(good, "interval_s", "intervl_s", 1)
		}
		if err := os.WriteFile(filepath.Join(dir, "m.yaml"), []byte(y), 0o644); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err := validateMain(context.Background(), []string{"-f", dir, "--json"}, &out)
		var res ascode.ValidateResult
		if e := json.Unmarshal(out.Bytes(), &res); e != nil {
			t.Fatalf("not one JSON document: %q", out.String())
		}
		if res.File != dir || res.Objects != 1 || res.Kinds["Monitor"] != 1 || res.Valid == bad {
			t.Fatalf("bad=%v: %+v", bad, res)
		}
		var ec exitCode
		if bad && (!errors.As(err, &ec) || ec != 1 || len(res.Errors) < 1 || res.Errors[0].Object != "Monitor/web") {
			t.Fatalf("invalid: exit %v, errors %+v", err, res.Errors)
		}
		if !bad && (err != nil || len(res.Errors) != 0) {
			t.Fatalf("valid: %v %+v", err, res.Errors)
		}
	}
}

// Item 7: status prints the project lines before the plan; a server that has no applies yet
// (or a key that may not read them) costs a note, not the command.
func TestStatusShowsProjectLinesAndPlan(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	_, dir, conn := setup(t)
	var out bytes.Buffer
	if err := statusMain(context.Background(), append([]string{"-f", dir}, conn...), &out); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{"last apply   none recorded", "config drift 0 open", "rate limit   0 hit(s) in the last 24 h", " change(s)\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("status lacks %q:\n%s", want, got)
		}
	}
	out.Reset()
	if err := statusMain(context.Background(), append([]string{"-f", dir, "--json"}, conn...), &out); err != nil {
		t.Fatal(err)
	}
	first, _, _ := strings.Cut(out.String(), "\n")
	var st ascode.ProjectStatus
	if err := json.Unmarshal([]byte(first), &st); err != nil || st.Project == "" || st.LastApply != nil {
		t.Fatalf("first JSON line %q: %v", first, err)
	}
}
