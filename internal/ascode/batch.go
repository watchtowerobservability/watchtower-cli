package ascode

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
)

// batchMax is how many writes one `POST batch` carries (the server takes up to 500).
const batchMax = 200

// errNoBatch: the request cannot travel in a batch (it needs a header, or is not below the project).
var errNoBatch = errors.New("not batchable")

// batchOp is one write of `POST /v1/projects/{prj}/batch`; Path is relative to the project.
type batchOp struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Body   any    `json:"body,omitempty"`
	// IfMatch (server-side apply only): the version the write is conditional on, sent as If-Match.
	IfMatch string `json:"if_match,omitempty"`
}

// pending is a change whose request waits in the batch being collected; slot is its place in the result.
type pending struct {
	slot int
	k    *Kind
	ch   Change
	op   batchOp
}

// opResult is the answer to one write, sent alone or in a batch.
type opResult struct {
	status int
	out    map[string]any
	err    error
}

// HasFeature reports whether the server lists the feature in `GET /v1/meta` (asked once per client).
func (c *Client) HasFeature(ctx context.Context, name string) bool {
	if c.features == nil {
		var meta struct {
			Features []string `json:"features"`
		}
		_ = c.do(ctx, http.MethodGet, "/v1/meta", nil, &meta) // an older server or no answer: no features
		c.features = append([]string{}, meta.Features...)
	}
	return slices.Contains(c.features, name)
}

// batchKind: the kind's writes are one plain request each below the project. Org and account
// kinds and kinds with their own multi-request logic stay single requests.
func batchKind(k *Kind) bool { return k.ops == nil && !k.Org }

// batchable reports whether this apply should collect batches: a project client, not switched off,
// at least two writes of one batchable kind in a row (otherwise the server is not even asked), and
// a server that has the endpoint.
func (c *Client) batchable(ctx context.Context, plan []Change) bool {
	if c.NoBatch || c.Project == "" {
		return false
	}
	prev := ""
	for _, ch := range plan {
		if ch.Op == OpNoop {
			continue
		}
		if ch.Kind == prev && batchKind(ByKind(ch.Kind)) {
			return c.HasFeature(ctx, "batch")
		}
		prev = ch.Kind
	}
	return false
}

// record runs write with the client collecting instead of sending. ok only when the write is
// exactly one plain request; nothing was sent either way (reads still go out).
func (c *Client) record(write func() error) (batchOp, bool) {
	var ops []batchOp
	c.rec = &ops
	err := write()
	c.rec = nil
	if err != nil || len(ops) != 1 {
		return batchOp{}, false
	}
	return ops[0], true
}

// queue adds the change to the batch of its kind; false when it has to be sent on its own. A
// change of another kind, a full batch, or a reference to something still waiting in the batch
// sends what is collected first, so ids of earlier creates are known.
func (a *applier) queue(k *Kind, ch Change) (bool, error) {
	rec := func() (batchOp, bool) {
		return a.c.record(func() error { _, err := a.c.write(a.ctx, k, ch); return err })
	}
	if len(a.pend) > 0 && (a.pend[0].ch.Kind != ch.Kind || len(a.pend) == batchMax) {
		if err := a.flush(); err != nil {
			return false, err
		}
	}
	op, ok := rec()
	if !ok && len(a.pend) > 0 {
		if err := a.flush(); err != nil {
			return false, err
		}
		op, ok = rec()
	}
	if !ok {
		return false, nil
	}
	a.pend = append(a.pend, pending{slot: len(a.res), k: k, ch: ch, op: op})
	a.res = append(a.res, ch)
	return true, nil
}

// flush sends the collected writes and books each answer like a single write's. A failed op is
// reported exactly as if it had been sent alone and ends the run (the caller rolls back); with
// --continue-on-error the ops after it are sent in a new batch. An op the server answered 429 or
// 503 is waited out and sent again with the ones after it.
func (a *applier) flush() error {
	pend := a.pend
	a.pend = nil
	rt := retrier{c: a.c}
	for len(pend) > 0 {
		results, err := a.c.sendOps(a.ctx, pend)
		if err != nil {
			a.res = a.res[:pend[0].slot]
			return fmt.Errorf("batch of %d %s write(s): %w", len(pend), pend[0].ch.Kind, err)
		}
		n := len(results)
		for i, r := range results {
			p := pend[i]
			var rl *RateLimited
			if errors.As(r.err, &rl) && rt.wait(a.ctx, rl) == nil {
				n = i // this op and the rest go again
				break
			}
			if r.err != nil {
				err := fmt.Errorf("%s %s/%s: %w", p.ch.Op, p.ch.Kind, p.ch.Name, r.err)
				if !a.c.ContinueOnError {
					a.res = a.res[:p.slot]
					return err
				}
				a.failed, a.gone[p.slot] = append(a.failed, err), true
				continue
			}
			ch, err := a.settle(p.k, p.ch, r.out)
			a.res[p.slot] = ch
			if err != nil {
				a.res = a.res[:p.slot+1]
				return err
			}
		}
		pend = pend[n:]
	}
	return nil
}

// sendOps sends the writes in order and returns the answers of those that ran: all of them, or up
// to and including the first that failed. One write goes as its own request, more as one batch.
func (c *Client) sendOps(ctx context.Context, pend []pending) ([]opResult, error) {
	if len(pend) == 1 {
		var out map[string]any
		op := pend[0].op
		err := c.Do(ctx, op.Method, op.Path, nil, op.Body, &out)
		return []opResult{{out: out, err: err}}, nil
	}
	ops := make([]batchOp, len(pend))
	for i, p := range pend {
		ops[i] = p.op
	}
	var ans struct {
		Results []struct {
			Status int             `json:"status"`
			Body   json.RawMessage `json:"body"`
		} `json:"results"`
	}
	if err := c.do(ctx, http.MethodPost, "batch", map[string]any{"ops": ops}, &ans); err != nil {
		return nil, err
	}
	out := make([]opResult, 0, len(ans.Results))
	for i, r := range ans.Results {
		if i >= len(ops) {
			break
		}
		res := opResult{status: r.Status}
		if r.Status/100 != 2 {
			body := r.Body
			if string(body) == "null" {
				body = nil
			}
			res.err = apiErr(ops[i].Method, ops[i].Path, r.Status, body)
			return append(out, res), nil
		}
		_ = json.Unmarshal(r.Body, &res.out) // a list or null answer has no fields to read
		out = append(out, res)
	}
	if len(out) < len(ops) {
		return nil, fmt.Errorf("the server answered %d of %d ops and named no failure", len(out), len(ops))
	}
	return out, nil
}
