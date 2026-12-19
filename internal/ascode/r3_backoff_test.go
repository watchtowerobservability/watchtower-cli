package ascode

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Round 3 item 2: a 429 with Retry-After is waited out, announced once, and the create is retried
// with the same Idempotency-Key.
func TestRateLimitedCreateWaitsAndKeepsItsKey(t *testing.T) {
	f, c := fake(t)
	n := 0
	f.early = func(w http.ResponseWriter, r *http.Request, _ string) bool {
		if n++; r.Method != http.MethodPost || n > 2 {
			return false
		}
		w.Header().Set("Retry-After", "12")
		http.Error(w, `{"code":"rate_limited","detail":null}`, http.StatusTooManyRequests)
		return true
	}
	if err := c.Do(context.Background(), http.MethodPost, "monitors", nil, map[string]any{"name": "m"}, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.slept) != 2 || f.slept[0] != 12*time.Second || f.slept[1] != 12*time.Second {
		t.Fatalf("slept %v", f.slept)
	}
	if got := f.notice.String(); got != "rate limited, waiting 12s\n" {
		t.Fatalf("notice %q", got)
	}
	if len(f.keys) != 3 || f.keys[0] == "" || f.keys[0] != f.keys[1] || f.keys[1] != f.keys[2] {
		t.Fatalf("idempotency keys %q", f.keys)
	}
	if len(f.items["monitors"]) != 1 {
		t.Fatalf("created %d monitors", len(f.items["monitors"]))
	}
}

// A 503 with an HTTP-date Retry-After waits until that date; a 429 the server replays from the
// idempotency store gets a new key (the refused request wrote nothing).
func TestRetryAfterDateAndReplayedRefusal(t *testing.T) {
	f, c := fake(t)
	first := true
	f.early = func(w http.ResponseWriter, _ *http.Request, _ string) bool {
		if !first {
			return false
		}
		first = false
		w.Header().Set("Retry-After", c.now().Add(30*time.Second).Format(http.TimeFormat))
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	if _, err := c.List(context.Background(), ByKind("Monitor")); err != nil {
		t.Fatal(err)
	}
	if len(f.slept) != 1 || f.slept[0] != 30*time.Second || f.notice.String() != "server unavailable (503), waiting 30s\n" {
		t.Fatalf("slept %v, notice %q", f.slept, f.notice.String())
	}

	first = true
	f.early = func(w http.ResponseWriter, _ *http.Request, _ string) bool {
		if !first {
			return false
		}
		first = false
		w.Header().Set("Idempotent-Replayed", "true")
		w.WriteHeader(http.StatusTooManyRequests)
		return true
	}
	if err := c.Do(context.Background(), http.MethodPost, "monitors", nil, map[string]any{"name": "m"}, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.keys) != 2 || f.keys[0] == f.keys[1] || f.keys[1] == "" {
		t.Fatalf("a replayed refusal needs a new key: %q", f.keys)
	}
}

// Without Retry-After the waits double from 1 s to the 60 s cap and the call gives up once it
// would have waited more than 10 minutes in total, reporting the 429.
func TestBackoffIsExponentialCappedAndGivesUp(t *testing.T) {
	f, c := fake(t)
	f.early = func(w http.ResponseWriter, _ *http.Request, _ string) bool {
		w.WriteHeader(http.StatusTooManyRequests)
		return true
	}
	err := c.Do(context.Background(), http.MethodDelete, "monitors/mon_1", nil, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "DELETE monitors/mon_1: 429 Too Many Requests") {
		t.Fatalf("err = %v", err)
	}
	var total time.Duration
	for _, d := range f.slept {
		total += d
	}
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second, time.Minute}
	if len(f.slept) != 14 || len(f.calls) != 15 || total > 10*time.Minute || f.slept[13] != time.Minute {
		t.Fatalf("%d waits, %d calls, %s in total: %v", len(f.slept), len(f.calls), total, f.slept)
	}
	for i, w := range want {
		if f.slept[i] != w {
			t.Fatalf("wait %d = %s, want %s", i, f.slept[i], w)
		}
	}
	// the 60 s waits are announced once, not once per retry
	if n := strings.Count(f.notice.String(), "waiting 1m0s"); n != 1 {
		t.Fatalf("%d lines for the same wait:\n%s", n, f.notice.String())
	}

	c.jitter = func() float64 { return 0 } // jitter: half the step at least
	f.slept = nil
	f.early = func(w http.ResponseWriter, _ *http.Request, _ string) bool {
		if len(f.slept) >= 3 {
			return false
		}
		w.WriteHeader(http.StatusTooManyRequests)
		return true
	}
	if _, err := c.List(context.Background(), ByKind("Monitor")); err != nil {
		t.Fatal(err)
	}
	if len(f.slept) != 3 || f.slept[0] != time.Second || f.slept[1] != time.Second || f.slept[2] != 2*time.Second {
		t.Fatalf("with no jitter: %v", f.slept) // 0.5 s is raised to the 1 s floor, then 1 s, 2 s
	}
}
