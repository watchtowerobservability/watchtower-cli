package main

import (
	"strings"
	"testing"
	"time"
)

func TestScratchBody(t *testing.T) {
	b := scratchBody("Crossly Scratch!", "", 2*time.Hour)
	if b["ttl_s"] != int64(7200) || b["ephemeral"] != true || b["name"] != "Crossly Scratch!" {
		t.Fatalf("body %v", b)
	}
	if s, _ := b["slug"].(string); !strings.HasPrefix(s, "crossly-scratch-") {
		t.Fatalf("slug %q", s)
	}
	if b := scratchBody("x", "mine", time.Hour); b["slug"] != "mine" {
		t.Fatalf("explicit slug lost: %v", b)
	}
}
