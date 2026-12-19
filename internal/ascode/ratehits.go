package ascode

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The CLI counts its own rate-limit hits per project in a small file of its state directory, so
// `wtctl status` can say how often the last day's commands had to wait. Best effort: a file that
// cannot be read or written never fails a command.

// How long a hit is kept, and how many at most.
const (
	rateHitsWindow = 24 * time.Hour
	rateHitsMax    = 1000
)

// RateHits is what the file answers: 429s waited out in the last 24 hours and when the last one was.
type RateHits struct {
	Count int        `json:"count"`
	Last  *time.Time `json:"last"`
}

// RateHitsPath is the counter file of a project (or org) below the state directory.
func RateHitsPath(dir, scope string) string {
	safe := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, scope)
	return filepath.Join(dir, "ratelimit-"+safe+".json")
}

type rateHitsFile struct {
	Hits []int64 `json:"hits"` // unix seconds, oldest first
}

func readRateHits(path string, now time.Time) []int64 {
	var f rateHitsFile
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &f)
	}
	keep := f.Hits[:0]
	for _, t := range f.Hits {
		if now.Sub(time.Unix(t, 0)) < rateHitsWindow {
			keep = append(keep, t)
		}
	}
	return keep
}

// NoteRateHit records one hit at now and forgets those older than 24 hours.
func NoteRateHit(path string, now time.Time) {
	hits := append(readRateHits(path, now), now.Unix())
	if len(hits) > rateHitsMax {
		hits = hits[len(hits)-rateHitsMax:]
	}
	b, err := json.Marshal(rateHitsFile{Hits: hits})
	if err != nil || os.MkdirAll(filepath.Dir(path), 0o700) != nil {
		return
	}
	_ = os.WriteFile(path, b, 0o600)
}

// ReadRateHits counts the hits of the 24 hours before now.
func ReadRateHits(path string, now time.Time) RateHits {
	hits := readRateHits(path, now)
	r := RateHits{Count: len(hits)}
	if len(hits) > 0 {
		t := time.Unix(hits[len(hits)-1], 0).UTC()
		r.Last = &t
	}
	return r
}

// CountRateLimits wraps a policy's Notify so every announced 429 wait is also counted in path
// (a 503 is a restarting server, not the limit). now is the clock; nil = time.Now.
func CountRateLimits(p RetryPolicy, path string, now func() time.Time) RetryPolicy {
	if now == nil {
		now = time.Now
	}
	inner := p.Notify
	p.Notify = func(ctx context.Context, status int, wait time.Duration) {
		if status == http.StatusTooManyRequests {
			NoteRateHit(path, now())
		}
		if inner != nil {
			inner(ctx, status, wait)
		}
	}
	return p
}
