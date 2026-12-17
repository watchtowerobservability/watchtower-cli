package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const sdkPackageJSON = "node_modules/@watchtowerobservability/node/package.json"

// runtimeDetected: run the runtime checks by default inside an app (container) using the SDK.
func runtimeDetected() bool {
	return fileExists(sdkPackageJSON) || os.Getenv("WT_INGEST_KEY") != ""
}

// runtimeChecks are the in-container checks of `wtctl doctor`: is the SDK installed and preloaded,
// which keys are set (names only, never values), does ingest answer, is the clock right, when did
// the SDK last flush.
func (d *doctor) runtimeChecks(ctx context.Context) {
	if b, err := os.ReadFile(sdkPackageJSON); err != nil {
		d.add("sdk.version", "warning", "no "+sdkPackageJSON+" here", "run doctor in the app's directory (where node_modules is), or install @watchtowerobservability/node")
	} else {
		var p struct{ Version string }
		_ = json.Unmarshal(b, &p)
		d.add("sdk.version", "ok", "@watchtowerobservability/node "+p.Version, "")
	}
	opts := os.Getenv("NODE_OPTIONS")
	pre := (strings.Contains(opts, "--import") || strings.Contains(opts, "--require") || strings.Contains(opts, "-r ")) && strings.Contains(opts, "@watchtowerobservability/node")
	d.line("sdk.preload", pre, "preload in NODE_OPTIONS: "+dash(opts), "set NODE_OPTIONS=\"--import @watchtowerobservability/node/register\" so the SDK loads before the app")

	var names []string
	for _, kv := range os.Environ() {
		n, v, _ := strings.Cut(kv, "=")
		if v != "" && (strings.HasPrefix(n, "WT_") || strings.HasPrefix(n, "OTEL_EXPORTER_OTLP")) && (strings.Contains(n, "KEY") || strings.Contains(n, "TOKEN") || strings.HasSuffix(n, "HEADERS")) {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	d.line("keys.present", len(names) > 0, "keys set: "+dash(strings.Join(names, ", ")), "set WT_INGEST_KEY=<wti_ key> in the container's environment")

	ep := firstEnv("WT_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_ENDPOINT", "WT_INGEST_URL")
	if ep == "" {
		ep = "https://ingest.watchtowerops.net"
	}
	// any HTTP answer means the host is reachable; only a transport error fails
	resp, _, err := d.get(ctx, strings.TrimRight(ep, "/")+"/healthz", "")
	d.line("ingest.reachable", err == nil, "ingest "+ep+" answers: "+errOrStatus(err, resp), "check DNS, egress firewall and proxy settings of the container for "+ep)
	if err == nil {
		if t, e := http.ParseTime(resp.Header.Get("Date")); e == nil {
			skew := time.Since(t).Round(time.Second)
			d.line("clock.skew.ingest", skew < 2*time.Minute && skew > -2*time.Minute, fmt.Sprintf("clock skew against ingest: %s", skew), "sync the host clock (NTP); containers use the host's clock")
		}
	}

	// shortcut: the SDK writes no status file yet; read $WT_STATUS_FILE ({"last_flush_at": RFC 3339}) when one is set.
	f := os.Getenv("WT_STATUS_FILE")
	if f == "" {
		d.add("sdk.last_flush", "ok", "last flush: n/a (the SDK writes no status file; set $WT_STATUS_FILE when it does)", "")
		return
	}
	var st struct {
		LastFlush string `json:"last_flush_at"`
	}
	b, err := os.ReadFile(filepath.Clean(f))
	if err == nil {
		err = json.Unmarshal(b, &st)
	}
	t, perr := time.Parse(time.RFC3339, st.LastFlush)
	switch {
	case err != nil || perr != nil:
		d.add("sdk.last_flush", "warning", "cannot read the last flush from "+f, "check the SDK can write "+f)
	case time.Since(t) > 5*time.Minute:
		d.add("sdk.last_flush", "warning", "last flush "+time.Since(t).Round(time.Second).String()+" ago", "the SDK has not exported for a while: check the app emits telemetry and ingest accepts the key")
	default:
		d.add("sdk.last_flush", "ok", "last flush "+time.Since(t).Round(time.Second).String()+" ago", "")
	}
}
