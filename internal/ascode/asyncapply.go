package ascode

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Server-side apply: `POST applies` hands the server the whole plan as ops and answers at once;
// `GET applies/{id}` reports the progress. A CI job polls instead of holding a connection open.

// asyncMax is how many ops one `POST applies` carries (the server's limit).
const asyncMax = 2000

// OpFailure is the op a server-side apply stopped at.
type OpFailure struct {
	Index  int             `json:"index"`
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body"`
}

// ApplyStatus is `GET applies/{id}`: one recorded apply and, for a server-side one, its progress.
type ApplyStatus struct {
	ID           string     `json:"id"`
	ApplyID      string     `json:"apply_id"` // the answer of `POST applies` names the id so; filled from ID otherwise
	Status       string     `json:"status"`   // running, succeeded, failed, interrupted or rolled_back
	Done         int        `json:"done"`
	Total        int        `json:"total"`
	Commit       *string    `json:"commit"`
	CreatedAt    string     `json:"created_at"`
	RolledBackAt *string    `json:"rolled_back_at"`
	Failed       *OpFailure `json:"failed"`
	ResultsIDs   []*string  `json:"results_ids"`
}

// Err is nil for an apply that succeeded, else what happened and what to run next.
func (s ApplyStatus) Err() error {
	id := s.ApplyID
	next := fmt.Sprintf("`wtctl apply --resume %s` applies what is missing under the same id; `wtctl rollback %s` undoes what ran", id, id)
	switch s.Status {
	case "succeeded":
		return nil
	case "failed":
		if f := s.Failed; f != nil {
			return fmt.Errorf("apply %s failed at op %d of %d: %d %s: %s\n%s", id, f.Index+1, s.Total, f.Status, http.StatusText(f.Status), strings.TrimSpace(string(f.Body)), next)
		}
		return fmt.Errorf("apply %s failed after %d of %d op(s)\n%s", id, s.Done, s.Total, next)
	case "interrupted":
		return fmt.Errorf("apply %s was interrupted after %d of %d op(s) (the API restarted while it ran)\n%s", id, s.Done, s.Total, next)
	case "rolled_back":
		return fmt.Errorf("apply %s was rolled back; it cannot be resumed: apply again", id)
	case "running":
		return fmt.Errorf("apply %s is still running (%d of %d): `wtctl apply --wait %s`", id, s.Done, s.Total, id)
	}
	return fmt.Errorf("apply %s: the server reports no status (%q)", id, s.Status)
}

// NeedAsync is the error for a server without the server-side apply, nil when it has it.
func (c *Client) NeedAsync(ctx context.Context) error {
	if c.HasFeature(ctx, "async_apply") {
		return nil
	}
	return fmt.Errorf("the server at %s has no server-side apply (`async_apply` is not among the features of GET /v1/meta): "+
		"--async, --wait and --resume need a newer server; apply without them", c.API.Server)
}

// asyncSeg is the run of the plan collected for the next `POST applies`.
type asyncSeg struct {
	ops  []batchOp
	sent []Change // the change of each op
}

// resultRef is what a reference to the object op n of the same POST creates is written as; the
// server puts the id of that op's answer in its place.
func resultRef(n int) string { return fmt.Sprintf("$result:%d.id", n) }

// asyncOp records the change as one op, false when it cannot be one: a kind that needs several
// requests or lives below the org, or a create whose one-time token goes to a file (write_token_to
// is written the moment the key exists).
func (c *Client) asyncOp(ctx context.Context, ch Change) (batchOp, bool) {
	k := ByKind(ch.Kind)
	if k == nil || !batchKind(k) {
		return batchOp{}, false
	}
	if ch.doc != nil && ch.Op == OpCreate {
		if p, _ := ch.doc.Spec["write_token_to"].(string); p != "" {
			return batchOp{}, false
		}
	}
	c.recIfMatch = true
	op, ok := c.record(func() error { _, err := c.write(ctx, k, ch); return err })
	c.recIfMatch = false
	return op, ok
}

// ApplyAsync runs the plan as a server-side apply under one apply id and holds nothing back.
// The writes go as ops of `POST applies`: a reference to an object an earlier op creates is sent
// as `$result:<index>.id`, a conditional write carries `if_match`, and the one-time secrets of
// created keys are kept by the server until WaitApply reveals them. A write that cannot be one op
// (asyncOp) is sent as an ordinary request under the same apply id, in plan order, after the ops
// before it have finished. The call returns when the last ops are handed over (Status running:
// follow with WaitApply), or with Status succeeded when the plan ended in ordinary requests.
// idemKey is the Idempotency-Key ("" = a fresh one): the same key again answers the same apply,
// never a second run. resume names an existing apply everything is recorded under. secrets gets
// the one-time secrets that arrive while it runs; progress may be nil. An empty status: nothing to do.
func (c *Client) ApplyAsync(ctx context.Context, plan []Change, idemKey, resume string, every time.Duration, secrets io.Writer, progress func(ApplyStatus)) (ApplyStatus, error) {
	st := ApplyStatus{ApplyID: resume}
	if c.Project == "" {
		return st, errors.New("a server-side apply needs a project: org-scoped manifests apply without --async")
	}
	if err := c.NeedAsync(ctx); err != nil {
		return st, err
	}
	if idemKey == "" {
		idemKey = newIdemKey()
	}
	prevID, prevNoRB, prevJournal := c.ApplyID, c.NoRollback, c.SecretJournal
	defer func() { c.ApplyID, c.NoRollback, c.SecretJournal = prevID, prevNoRB, prevJournal }()
	c.NoRollback = true // like the server: a failed write ends the run, `--resume` or `rollback` decide
	var seg asyncSeg
	posts := 0
	// flush hands the collected ops to the server; with wait it stays until they are done and
	// learns the ids of what they created.
	flush := func(wait bool) error {
		if len(seg.ops) == 0 {
			return nil
		}
		ops, sent := seg.ops, seg.sent
		seg = asyncSeg{}
		for _, ch := range sent { // the placeholders are only valid inside this POST
			if ch.Op == OpCreate && strings.HasPrefix(c.ids[ch.Kind+"/"+ch.Name], "$result:") {
				delete(c.ids, ch.Kind+"/"+ch.Name)
			}
		}
		body := map[string]any{"ops": ops}
		if c.Commit != "" {
			body["commit"] = c.Commit
		}
		if c.ManagedBy != "" {
			body["managed_by"] = c.ManagedBy
		}
		if st.ApplyID != "" {
			body["resume"] = st.ApplyID
		}
		key := idemKey
		if posts > 0 {
			key = fmt.Sprintf("%s-%d", idemKey, posts+1)
		}
		posts++
		var got ApplyStatus
		c.ApplyID = st.ApplyID // "" for a new apply: the server names it
		if err := c.Do(ctx, http.MethodPost, "applies", map[string]string{"Idempotency-Key": key}, body, &got); err != nil {
			return err
		}
		if got.ApplyID == "" {
			got.ApplyID = got.ID
		}
		if got.ApplyID == "" {
			return errors.New("the server accepted the apply and named no apply id")
		}
		st = got
		if !wait {
			return nil
		}
		done, err := c.WaitApply(ctx, st.ApplyID, every, secrets, progress)
		if err != nil {
			return err
		}
		st = done
		for i, ch := range sent {
			if i < len(done.ResultsIDs) && done.ResultsIDs[i] != nil && ch.Op == OpCreate && !ByKind(ch.Kind).ByName {
				c.remember(ch.Kind, ch.Name, *done.ResultsIDs[i])
			}
		}
		return nil
	}
	for i := range plan {
		ch := plan[i]
		if ch.Op == OpNoop {
			continue
		}
		op, ok := c.asyncOp(ctx, ch)
		if ok && len(seg.ops) == asyncMax {
			if err := flush(true); err != nil {
				return st, err
			}
			op, ok = c.asyncOp(ctx, ch) // again: the ids of the ops before it are known now
		}
		if ok {
			if k := ByKind(ch.Kind); ch.Op == OpCreate && !k.ByName {
				c.remember(ch.Kind, ch.Name, resultRef(len(seg.ops)))
			} else if ch.Op == OpCreate {
				c.remember(ch.Kind, ch.Name, ch.Name)
			}
			seg.ops, seg.sent = append(seg.ops, op), append(seg.sent, ch)
			continue
		}
		if err := flush(true); err != nil {
			return st, err
		}
		if st.ApplyID == "" { // the plan starts with an ordinary request: it opens the apply, the ops resume it
			st.ApplyID = NewApplyID()
		}
		c.ApplyID = st.ApplyID
		if c.StateDir != "" {
			c.SecretJournal = JournalPath(c.StateDir, st.ApplyID)
		}
		if _, err := c.Apply(ctx, []Change{ch}, false, secrets); err != nil {
			return st, fmt.Errorf("%w\napply %s keeps what it wrote: `wtctl apply --resume %s` applies the rest, `wtctl rollback %s` undoes it", err, st.ApplyID, st.ApplyID, st.ApplyID)
		}
		st.Status = "succeeded"
	}
	err := flush(false)
	return st, err
}

// AsyncText is what `wtctl apply --async` prints when ApplyAsync returned without an error.
func AsyncText(st ApplyStatus) string {
	id := st.ApplyID
	switch {
	case id == "":
		return "nothing to apply\n"
	case st.Status == "running":
		return fmt.Sprintf("apply id %s: %d op(s) running on the server (follow: wtctl apply --wait %s; undo: wtctl rollback %s)\n"+
			"one-time secrets of created keys are printed once by --wait\n", id, st.Total, id, id)
	}
	return fmt.Sprintf("apply id %s: finished (undo: wtctl rollback %s)\n", id, id)
}

// reveal fetches the one-time secrets the server kept for the apply (`?reveal=secrets`: returned
// once, then cleared), saves them to the journal like a sync apply's, prints them to w and deletes
// the journal. With a nil w nothing is asked: the secrets stay on the server for a later reveal.
func (c *Client) reveal(ctx context.Context, id string, w io.Writer) error {
	if w == nil {
		return nil
	}
	var got struct {
		Secrets []struct {
			Index  int    `json:"index"`
			Kind   string `json:"kind"`
			Object string `json:"object"`
			Field  string `json:"field"`
			Value  string `json:"value"`
		} `json:"secrets"`
	}
	if err := c.do(ctx, http.MethodGet, "applies/"+url.PathEscape(id)+"?reveal=secrets", nil, &got); err != nil {
		return fmt.Errorf("reading the one-time secrets of apply %s: %w", id, err)
	}
	if len(got.Secrets) == 0 {
		return nil
	}
	_, byPath := kindsByAudit()
	es := make([]SecretEntry, 0, len(got.Secrets))
	for _, s := range got.Secrets {
		e := SecretEntry{Kind: s.Kind, Name: s.Object, ID: s.Object, Field: s.Field, Value: s.Value}
		if k := byPath[s.Kind]; k != nil { // the collection path; --recover lists the kind by its name
			e.Kind = k.Name
		}
		es = append(es, e)
	}
	path := ""
	if c.StateDir != "" {
		path = JournalPath(c.StateDir, id)
		_ = appendSecrets(path, es) // on disk before the terminal: a closed pipe cannot lose them
	}
	for _, e := range es {
		if _, err := fmt.Fprintf(w, "%s/%s: %s %s (shown once; store it now)\n", e.Kind, e.Name, e.Field, e.Value); err != nil {
			return fmt.Errorf("printing the secrets of apply %s failed (%w); `wtctl apply --recover %s` prints them", id, err, id)
		}
	}
	if path != "" {
		_ = os.Remove(path)
	}
	return nil
}

// ApplyState reads one apply (`GET applies/{id}`).
func (c *Client) ApplyState(ctx context.Context, id string) (ApplyStatus, error) {
	var st ApplyStatus
	err := c.do(ctx, http.MethodGet, "applies/"+url.PathEscape(id), nil, &st)
	if errors.Is(err, ErrNotFound) {
		return st, fmt.Errorf("no apply %s in project %s (ids: wtctl history)", id, c.Project)
	}
	if st.ApplyID == "" {
		st.ApplyID = st.ID
	}
	if st.ApplyID == "" {
		st.ApplyID = id
	}
	return st, err
}

// WaitApply polls the apply every `every` until it is no longer running. progress is told each
// time the number of finished ops moved and once at the end. When it has ended, the one-time
// secrets of the keys it created are fetched and printed to secrets, once (nil: left on the server).
// The error is the apply's own (ApplyStatus.Err) or the failed read.
func (c *Client) WaitApply(ctx context.Context, id string, every time.Duration, secrets io.Writer, progress func(ApplyStatus)) (ApplyStatus, error) {
	if err := c.NeedAsync(ctx); err != nil {
		return ApplyStatus{}, err
	}
	last := -1
	for {
		st, err := c.ApplyState(ctx, id)
		if err != nil {
			return st, err
		}
		if progress != nil && (st.Done != last || st.Status != "running") {
			last = st.Done
			progress(st)
		}
		if st.Status != "running" {
			// also after a failure: nothing was rolled back, the keys it made exist
			return st, errors.Join(st.Err(), c.reveal(ctx, id, secrets))
		}
		if err := c.pause(ctx, every); err != nil {
			return st, err
		}
	}
}

// Resumable checks that more writes may be recorded under the apply: it exists, is not running and
// was not rolled back. Works for an apply of either kind, server-side or one request per write.
func (c *Client) Resumable(ctx context.Context, id string) (ApplyStatus, error) {
	if err := c.NeedAsync(ctx); err != nil {
		return ApplyStatus{}, err
	}
	st, err := c.ApplyState(ctx, id)
	if err != nil {
		return st, err
	}
	if st.Status == "running" || st.Status == "rolled_back" || st.RolledBackAt != nil {
		if st.Status != "running" {
			st.Status = "rolled_back"
		}
		return st, st.Err()
	}
	return st, nil
}

// pause waits d (the test seam c.sleep when set) or until the context ends.
func (c *Client) pause(ctx context.Context, d time.Duration) error {
	if c.sleep != nil {
		return c.sleep(ctx, d)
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
