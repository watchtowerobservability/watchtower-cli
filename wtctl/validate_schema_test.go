package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateChecksFieldsOffline(t *testing.T) {
	dir := t.TempDir()
	write := func(y string) {
		if err := os.WriteFile(filepath.Join(dir, "m.yaml"), []byte(y), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	good := "apiVersion: watchtower.dev/v1\nkind: Monitor\nmetadata: {name: web}\nspec: {kind: http, config: {url: \"https://x.example\"}, interval_s: 60, slo: true}\n"
	write(good)
	var out bytes.Buffer
	if err := validateMain(context.Background(), []string{"-f", dir}, &out); err != nil {
		t.Fatalf("valid monitor rejected: %v", err)
	}
	write(strings.Replace(good, "interval_s", "intervl_s", 1))
	err := validateMain(context.Background(), []string{"-f", dir}, &out)
	if err == nil || !strings.Contains(err.Error(), "Monitor/web: intervl_s: unknown field") {
		t.Fatalf("typo not reported: %v", err)
	}
	// the notifier's own receivers are accepted, any other push receiver is not
	sys := "apiVersion: watchtower.dev/v1\nkind: Receiver\nmetadata: {name: contact:push}\nspec: {kind: push}\n"
	write(sys)
	if err := validateMain(context.Background(), []string{"-f", dir}, &out); err != nil {
		t.Fatalf("system receiver rejected: %v", err)
	}
	write(strings.Replace(sys, "contact:push", "mine", 1))
	if err := validateMain(context.Background(), []string{"-f", dir}, &out); err == nil {
		t.Fatal("kind push accepted on a user receiver")
	}
}

func TestBundledSchemaMatchesDocs(t *testing.T) {
	docs, err := os.ReadFile("../../docs/product/watchtower.schema.json")
	if os.IsNotExist(err) {
		t.Skip("docs/ exists only in the monorepo, not in the CLI mirror")
	}
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(docs, kindSchemaJSON) {
		t.Fatal("go/wtctl/watchtower.schema.json differs from docs/product/watchtower.schema.json; copy it over")
	}
}
