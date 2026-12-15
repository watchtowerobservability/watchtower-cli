package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func clearDeployEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"WT_DEPLOY_KEY", "WT_PROJECT_ID", "WT_API_KEY", "WT_PROJECT", "WT_API_URL", "WT_API"} {
		t.Setenv(k, "")
	}
	saved := ctxFilled
	ctxFilled = map[string]bool{}
	t.Cleanup(func() { ctxFilled = saved })
}

func TestResolveDeployPrecedence(t *testing.T) {
	clearDeployEnv(t)
	root := t.TempDir()
	sub := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".watchtower.json"), []byte(`{"project":"prj_file","api":"https://file"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	// stored login, exported by applyContext
	t.Setenv("WT_API_KEY", "login-key")
	t.Setenv("WT_PROJECT", "prj_login")
	t.Setenv("WT_API_URL", "https://login")
	ctxFilled = map[string]bool{"WT_API_KEY": true, "WT_PROJECT": true, "WT_API_URL": true}

	o := releaseOpts{}
	if err := resolveDeploy(&o, sub); err != nil {
		t.Fatal(err)
	}
	if o.key != "login-key" || o.project != "prj_file" || o.api != "https://file" {
		t.Fatalf("login + file: %+v", o)
	}

	t.Setenv("WT_DEPLOY_KEY", "env-key")
	t.Setenv("WT_PROJECT_ID", "prj_env")
	o = releaseOpts{}
	if err := resolveDeploy(&o, sub); err != nil {
		t.Fatal(err)
	}
	if o.key != "env-key" || o.project != "prj_env" {
		t.Fatalf("env over login/file: %+v", o)
	}

	o = releaseOpts{key: "flag-key", project: "prj_flag", api: "https://flag"}
	if err := resolveDeploy(&o, sub); err != nil {
		t.Fatal(err)
	}
	if o.key != "flag-key" || o.project != "prj_flag" || o.api != "https://flag" {
		t.Fatalf("flags win: %+v", o)
	}
}

func TestDeployMarkFailsLoudly(t *testing.T) {
	clearDeployEnv(t)
	dir := t.TempDir()
	err := deployMain(context.Background(), []string{"mark", "--services", "web", "--release", "abc", "--dir", dir}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("expected an error with no credentials")
	}
	for _, want := range []string{"wt login", "wt init", "API key", "project"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q lacks %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "abc") {
		t.Fatalf("unexpected content: %q", err)
	}
	if err := deployMain(context.Background(), []string{"mark", "--optional", "--services", "web", "--release", "abc", "--dir", dir}, &bytes.Buffer{}); err != nil {
		t.Fatalf("--optional must exit 0: %v", err)
	}
}

func TestInitWritesProjectFile(t *testing.T) {
	clearDeployEnv(t)
	dir := t.TempDir()
	if err := initMain(context.Background(), []string{"--dir", dir, "--project", "prj_x"}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	pf, _, err := findProjectFile(dir)
	if err != nil || pf.Project != "prj_x" {
		t.Fatalf("got %+v %v", pf, err)
	}
}
