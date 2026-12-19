package main

import (
	"bytes"
	"flag"
	"strings"
	"testing"
)

func TestUsageNeverPrintsTheKey(t *testing.T) {
	t.Setenv("WT_API_KEY", "wtu_secret_value")
	fs := newFlagSet("x", flag.ContinueOnError)
	var out bytes.Buffer
	fs.SetOutput(&out)
	fs.String("key", "wtu_secret_value", "API key")
	_ = fs.Parse([]string{"-h"})
	_ = fs.Parse([]string{"--nope"})
	if strings.Contains(out.String(), "wtu_secret_value") || !strings.Contains(out.String(), "set from $WT_API_KEY") {
		t.Fatalf("usage: %s", out.String())
	}
}
