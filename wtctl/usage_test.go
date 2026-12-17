package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestUsageListsDeploy(t *testing.T) {
	var b bytes.Buffer
	printUsage(&b)
	if !strings.Contains(b.String(), "wtctl deploy") {
		t.Fatalf("top-level usage lacks wtctl deploy:\n%s", b.String())
	}
}
