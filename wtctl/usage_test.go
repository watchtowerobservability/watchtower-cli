package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestUsageListsDeploy(t *testing.T) {
	var b bytes.Buffer
	printUsage(&b)
	for _, want := range []string{"wtctl deploy --sha <sha> --services <a,b>", "wtctl deploy mark"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("top-level usage lacks %q:\n%s", want, b.String())
		}
	}
}
