package ascode

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Server-side apply: `POST applies` hands the server the whole plan as ops and answers at once;
// `GET applies/{id}` reports the progress. A CI job polls instead of holding a connection open.

// asyncMax is how many ops one `POST applies` carries (the server's limit).
const asyncMax = 20000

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
	// Replayed: `POST applies` answered an apply its Idempotency-Key started before; nothing ran again.
	Replayed bool `json:"replayed"`
	// Set by ApplyAsync: the changes `rollback` leaves as they are, and how many created keys
	// have a write_token_to file that WaitApply writes.
	NoUndo     []string `json:"-"`
	TokenFiles int      `json:"-"`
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

// asyncMade is an object a server-side apply creates: what its one-time secret is printed as and,
// for a key with write_token_to, the file the token goes to when --wait reveals it.
type asyncMade struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	File string `json:"file,omitempty"`
	Env  string `json:"env,omitempty"`
}

// asyncSeg is what is collected for the next `POST applies`.
type asyncSeg struct {
	ops  []batchOp
	made map[int]asyncMade // by the index of the op that answers the object's id
}

// resultRef is what a reference to the object op n of the same POST creates is written as; the
// server puts the id of that op's answer in its place.
func resultRef(n int) string { return fmt.Sprintf("$result:%d.id", n) }

// asyncOps records the requests of the change as ops, the first at index base. An org-scoped kind
// is an op on `/v1/orgs/<the project's org>/...`. errNoBatch: it cannot be an op, which is only a
// new Organization or Project (no route of this project or its org creates them).
func (c *Client) asyncOps(ctx context.Context, ch Change, base int) ([]batchOp, error) {
	k := ByKind(ch.Kind)
	if k == nil || k.Account || k.Name == "Project" {
		return nil, errNoBatch
	}
	var ops []batchOp
	c.rec, c.recAsync, c.recBase = &ops, true, base
	_, err := c.write(ctx, k, ch)
	c.rec, c.recAsync = nil, false
	return ops, err
}

// orgNoUndo are the last path segments of org routes whose POST the server does not record for a
// rollback (services/api applies_async_org.rs).
var orgNoUndo = []string{"projects", "teams", "rotate", "test", "members", "grants", "revoke"}

// undoable reports whether `rollback` undoes the ops: every write below the project is recorded
// with its before-image; below the org only the create of an object the rollback may delete is.
func undoable(ops []batchOp) bool {
	for _, op := range ops {
		if !strings.HasPrefix(op.Path, "/v1/orgs/") {
			continue
		}
		last := op.Path[strings.LastIndex(op.Path, "/")+1:]
		if op.Method != http.MethodPost || strings.Contains(last, ":") || slices.Contains(orgNoUndo, last) {
			return false
		}
	}
	return true
}

// ApplyAsync hands the plan to the server as one apply and returns at once: nothing is applied
// from here first. Every write is an op of one `POST applies`: keys, receivers and the objects of
// the project's org included. A reference to an object an earlier op creates is sent as
// `$result:<index>.id`, a conditional write carries `if_match`, a kind that needs several requests
// is several ops, and the one-time secrets of created keys are kept by the server until WaitApply
// reveals them (a write_token_to file is written then). Status running: follow with WaitApply.
// A new Organization or Project is created by an ordinary request after the POST was accepted.
// NoUndo names the changes `rollback` does not undo. A plan of more than asyncMax ops is sent in
// parts, each resuming the apply when the one before it has ended.
// idemKey is the Idempotency-Key ("" = a fresh one): the same key again answers the same apply,
// never a second run (Replayed), also for a plan that is empty by now. resume names an existing
// apply everything is recorded under; the secrets it still holds are printed first. secrets gets
// the one-time secrets that arrive while it runs; progress may be nil. An empty status: nothing to do.
func (c *Client) ApplyAsync(ctx context.Context, plan []Change, idemKey, resume string, every time.Duration, secrets io.Writer, progress func(ApplyStatus)) (ApplyStatus, error) {
	st := ApplyStatus{ApplyID: resume}
	if c.Project == "" {
		return st, errors.New("a server-side apply needs a project: org-scoped manifests apply without --async")
	}
	if err := c.NeedAsync(ctx); err != nil {
		return st, err
	}
	ownKey := idemKey != ""
	if !ownKey {
		idemKey = newIdemKey()
	}
	if resume != "" { // a new run starts the server's list of secrets again
		if _, err := c.reveal(ctx, resume, secrets); err != nil {
			return st, err
		}
	}
	prevID, prevNoRB, prevJournal := c.ApplyID, c.NoRollback, c.SecretJournal
	defer func() { c.ApplyID, c.NoRollback, c.SecretJournal = prevID, prevNoRB, prevJournal }()
	c.NoRollback = true // like the server: a failed write ends the run, `--resume` or `rollback` decide
	var seg asyncSeg
	var noUndo []string // changes a rollback of the apply leaves as they are
	posts, files := 0, 0
	// flush hands the collected ops to the server; with wait it stays until they are done and
	// learns the ids of what they created.
	flush := func(wait bool) error {
		if len(seg.ops) == 0 {
			return nil
		}
		ops, made := seg.ops, seg.made
		seg = asyncSeg{}
		for _, m := range made { // the placeholders are only valid inside this POST
			if strings.HasPrefix(c.ids[m.Kind+"/"+m.Name], "$result:") {
				delete(c.ids, m.Kind+"/"+m.Name)
			}
		}
		key := idemKey
		if posts > 0 {
			key = fmt.Sprintf("%s-%d", idemKey, posts+1)
		}
		posts++
		got, err := c.postApply(ctx, ops, key, st.ApplyID)
		if err != nil {
			return err
		}
		st = got
		st.NoUndo, st.TokenFiles = noUndo, files
		if !st.Replayed {
			c.saveMade(st.ApplyID, made)
		}
		if progress != nil {
			progress(st)
		}
		if !wait {
			return nil
		}
		done, err := c.WaitApply(ctx, st.ApplyID, every, secrets, progress)
		if err != nil {
			return err
		}
		st = done
		st.NoUndo, st.TokenFiles = noUndo, files
		for i, m := range made {
			if i < len(done.ResultsIDs) && done.ResultsIDs[i] != nil && !ByKind(m.Kind).ByName {
				c.remember(m.Kind, m.Name, *done.ResultsIDs[i])
			}
		}
		return nil
	}
	var later []Change
	for i := range plan {
		ch := plan[i]
		if ch.Op == OpNoop {
			continue
		}
		ops, err := c.asyncOps(ctx, ch, len(seg.ops))
		if err == nil && len(seg.ops)+len(ops) > asyncMax {
			if err := flush(true); err != nil {
				return st, err
			}
			ops, err = c.asyncOps(ctx, ch, 0) // again: the ids of the ops before it are known now
		}
		switch {
		case errors.Is(err, errNoBatch):
			later = append(later, ch)
			noUndo = append(noUndo, ch.Op+" "+ch.Kind+"/"+ch.Name)
			continue
		case err != nil:
			return st, fmt.Errorf("%s %s/%s: %w", ch.Op, ch.Kind, ch.Name, err)
		case len(ops) == 0:
			continue
		}
		if !undoable(ops) {
			noUndo = append(noUndo, ch.Op+" "+ch.Kind+"/"+ch.Name)
		}
		if ch.Op == OpCreate {
			m := asyncMade{Kind: ch.Kind, Name: ch.Name}
			if ch.doc != nil {
				m.File, _ = ch.doc.Spec["write_token_to"].(string)
				m.Env, _ = ch.doc.Spec["token_env"].(string)
			}
			if m.File != "" {
				files++
			}
			if seg.made == nil {
				seg.made = map[int]asyncMade{}
			}
			seg.made[len(seg.ops)] = m
			if ByKind(ch.Kind).ByName {
				c.remember(ch.Kind, ch.Name, ch.Name)
			} else {
				c.remember(ch.Kind, ch.Name, resultRef(len(seg.ops)))
			}
		}
		seg.ops = append(seg.ops, ops...)
	}
	if len(seg.ops) == 0 && posts == 0 && ownKey && resume == "" {
		// nothing is left to send: the key still proves which apply it started
		got, err := c.postApply(ctx, []batchOp{}, idemKey, "")
		switch {
		case err == nil:
			st = got
			st.Replayed = true
		case !strings.Contains(err.Error(), ": 422 "): // 422: the key is new and there are no ops
			return st, err
		}
	}
	if err := flush(false); err != nil {
		return st, err
	}
	if len(later) == 0 {
		return st, nil
	}
	st.NoUndo = noUndo
	if st.ApplyID == "" {
		st.ApplyID, st.Status = NewApplyID(), "succeeded"
	}
	c.ApplyID = st.ApplyID
	if c.StateDir != "" {
		c.SecretJournal = JournalPath(c.StateDir, st.ApplyID)
	}
	if _, err := c.Apply(ctx, later, false, secrets); err != nil {
		return st, fmt.Errorf("%w\napply %s keeps what it wrote: `wtctl apply --resume %s` applies the rest, `wtctl rollback %s` undoes it", err, st.ApplyID, st.ApplyID, st.ApplyID)
	}
	return st, nil
}

// postApply is one `POST applies`: the ops under the Idempotency-Key, recorded under the apply
// `resume` when given. The answer says `replayed` for an apply the key started before.
func (c *Client) postApply(ctx context.Context, ops []batchOp, key, resume string) (ApplyStatus, error) {
	body := map[string]any{"ops": ops}
	if c.Commit != "" {
		body["commit"] = c.Commit
	}
	if c.ManagedBy != "" {
		body["managed_by"] = c.ManagedBy
	}
	if resume != "" {
		body["resume"] = resume
	}
	var got ApplyStatus
	prev := c.ApplyID
	c.ApplyID = resume // "" for a new apply: the server names it
	err := c.Do(ctx, http.MethodPost, "applies", map[string]string{"Idempotency-Key": key}, body, &got)
	c.ApplyID = prev
	if err != nil {
		return got, err
	}
	if got.ApplyID == "" {
		got.ApplyID = got.ID
	}
	if got.ApplyID == "" {
		return got, errors.New("the server accepted the apply and named no apply id")
	}
	return got, nil
}

// AsyncText is what `wtctl apply --async` prints when ApplyAsync returned without an error.
func AsyncText(st ApplyStatus) string {
	id := st.ApplyID
	var sb strings.Builder
	switch {
	case id == "":
		return "nothing to apply\n"
	case st.Replayed:
		fmt.Fprintf(&sb, "apply id %s (idempotent replay)\nthe Idempotency-Key started this apply before: nothing was sent again; it is %s, %d op(s) (follow: wtctl apply --wait %s)\n", id, st.Status, st.Total, id)
		return sb.String()
	case st.Status == "running":
		fmt.Fprintf(&sb, "apply id %s: %d op(s) running on the server (follow: wtctl apply --wait %s; undo: wtctl rollback %s)\n"+
			"one-time secrets of created keys are printed once by --wait\n", id, st.Total, id, id)
	default:
		fmt.Fprintf(&sb, "apply id %s: finished (undo: wtctl rollback %s)\n", id, id)
	}
	if st.TokenFiles > 0 {
		fmt.Fprintf(&sb, "%d token(s) go to their write_token_to file when `wtctl apply --wait %s` runs: on this machine, or anywhere with `-f <these manifests>`\n", st.TokenFiles, id)
	}
	if len(st.NoUndo) > 0 {
		fmt.Fprintf(&sb, "`wtctl rollback %s` does not undo (org-level changes without a before-image, new orgs, projects and teams): %s\n", id, strings.Join(st.NoUndo, ", "))
	}
	return sb.String()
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
			_, rerr := c.reveal(ctx, id, secrets)
			return st, errors.Join(st.Err(), rerr)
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
