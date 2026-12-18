package main

import "testing"

func TestHTTPMonitorBody(t *testing.T) {
	b := httpMonitor("https://x/healthz", "", "api", "env1", 60)
	if b["name"] != "api" || b["service"] != "api" || b["kind"] != "http" || b["config"].(map[string]any)["url"] != "https://x/healthz" {
		t.Fatalf("%v", b)
	}
	if b := httpMonitor("https://x", "", "", "e", 30); b["name"] != "https://x" || b["service"] != nil {
		t.Fatalf("%v", b)
	}
}
