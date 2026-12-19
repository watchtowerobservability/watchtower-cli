package ascode

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net/http"
	"strconv"
	"time"
)

// backoffCap is the longest exponential step.
const backoffCap = 60 * time.Second

// RetryPolicy says how long a Client waits out a 429 or 503 before it gives the caller the
// *RateLimited error. The zero value never waits: the first such answer is returned at once.
// A wait never runs past the context's deadline and ends immediately when the context ends.
type RetryPolicy struct {
	// MaxWait is the most one call may wait in total (the sum of its waits). 0 = no retry.
	MaxWait time.Duration
	// Notify is told about a wait before it starts, once per distinct wait of a call. The library
	// itself prints nothing.
	Notify func(ctx context.Context, status int, wait time.Duration)
}

// RetryBounded is for services and importers: a short limit is ridden out, a long one is the caller's to handle.
var RetryBounded = RetryPolicy{MaxWait: 30 * time.Second}

// RetryCLIMax is what a person at a terminal (or a terraform run) waits per call.
const RetryCLIMax = 10 * time.Minute

// RetryCLI is wtctl's policy: up to 10 minutes per call, each wait announced on w
// ("rate limited, waiting 12s").
func RetryCLI(w io.Writer) RetryPolicy {
	return RetryPolicy{MaxWait: RetryCLIMax, Notify: func(_ context.Context, status int, wait time.Duration) {
		why := "rate limited"
		if status == http.StatusServiceUnavailable {
			why = "server unavailable (503)"
		}
		fmt.Fprintf(w, "%s, waiting %s\n", why, wait)
	}}
}

// Bounded gives a new client the RetryBounded policy: `ascode.Bounded(ascode.New(...))`.
func Bounded(c *Client, err error) (*Client, error) {
	if err == nil {
		c.Retry = RetryBounded
	}
	return c, err
}

// RateLimited is the API's 429 or 503 the retry policy did not (or could not) wait out. After is
// the answer's Retry-After, 0 when it had none: a caller with its own schedule requeues after it.
type RateLimited struct {
	Status int
	After  time.Duration
	msg    string
}

func (e *RateLimited) Error() string { return e.msg }

// retryable statuses are waited out: the rate limit and a server that is restarting.
func retryable(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable
}

func newIdemKey() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "wtctl-" + hex.EncodeToString(b)
}

// retrier paces the retries of one API call. The budget counts the waits it asked for, not a clock.
type retrier struct {
	c     *Client
	step  time.Duration // the next exponential wait
	total time.Duration
	said  time.Duration // the wait last announced, so the same wait is announced once
}

// wait sleeps before the next try: the answer's Retry-After when it had one, else an exponential
// step with jitter. nil = try again. Otherwise the error for the caller: rl itself when the policy
// does not cover the wait (no retry, budget spent, or the context's deadline comes first), the
// context's error when it ended.
func (r *retrier) wait(ctx context.Context, rl *RateLimited) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p := r.c.Retry
	if p.MaxWait <= 0 {
		return rl
	}
	d := rl.After
	if d <= 0 {
		if r.step == 0 {
			r.step = time.Second
		}
		rnd := mrand.Float64
		if r.c.jitter != nil {
			rnd = r.c.jitter
		}
		d = r.step/2 + time.Duration(rnd()*float64(r.step/2)) // half the step to the whole step
		r.step = min(2*r.step, backoffCap)
	}
	d = max(d, time.Second)
	if r.total+d > p.MaxWait {
		return rl
	}
	if dl, ok := ctx.Deadline(); ok && r.c.clock().Add(d).After(dl) {
		return rl // the caller's deadline ends before the wait would
	}
	r.total += d
	if shown := d.Round(time.Second); shown != r.said && p.Notify != nil {
		r.said = shown
		p.Notify(ctx, rl.Status, shown)
	}
	if r.c.sleep != nil {
		return r.c.sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (c *Client) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// retryAfterWait reads a Retry-After header: delay seconds, or an HTTP date measured from now.
func retryAfterWait(v string, now time.Time) time.Duration {
	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(t.Sub(now), 0)
	}
	return 0
}
