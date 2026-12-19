package ascode

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

// specErr is a manifest that cannot be turned into a request (a missing secret, an unresolved
// reference): it stops the run even with --continue-on-error.
type specErr struct{ error }

// applier is the state of one Apply run.
type applier struct {
	c       *Client
	ctx     context.Context
	j       *journal
	secrets io.Writer
	res     []Change
	gone    map[int]bool // slots of res whose write failed under --continue-on-error
	failed  []error
	pend    []pending // writes of one kind collected for the next batch
}

func (c *Client) apply(ctx context.Context, plan []Change, dry bool, secrets io.Writer, j *journal) ([]Change, error) {
	a := &applier{c: c, ctx: ctx, j: j, secrets: secrets, res: make([]Change, 0, len(plan)), gone: map[int]bool{}}
	batch := !dry && c.batchable(ctx, plan)
	var refused []error // dry run: what the server would refuse, all of it, before anything is written
	for _, ch := range plan {
		k := ByKind(ch.Kind)
		if dry && ch.Op == OpCreate && serverDryRun[ch.Kind] {
			r := c.checkCreate(ctx, ch)
			if r.fatal != nil {
				return append(a.res, ch), r.fatal
			}
			if r.problem != nil {
				refused = append(refused, r.problem)
			}
			ch.Checked = r.checked
		}
		if dry || ch.Op == OpNoop {
			a.res = append(a.res, ch)
			continue
		}
		if batch && batchKind(k) {
			queued, err := a.queue(k, ch)
			if err != nil {
				return a.done(), err
			}
			if queued {
				continue
			}
		}
		if err := a.flush(); err != nil {
			return a.done(), err
		}
		out, err := c.write(ctx, k, ch)
		var se specErr
		switch {
		case errors.As(err, &se):
			return a.done(), fmt.Errorf("%s/%s: %w", ch.Kind, ch.Name, se.error)
		case errors.Is(err, ErrDeferred): // B-B: nothing to write yet; the rest of the run goes on and is not rolled back
			ch.Op, ch.Note = OpDeferred, strings.TrimPrefix(err.Error(), ErrDeferred.Error()+": ")
			a.res = append(a.res, ch)
			continue
		case err != nil && c.ContinueOnError: // --continue-on-error: report it, go on with the rest
			a.failed = append(a.failed, fmt.Errorf("%s %s/%s: %w", ch.Op, ch.Kind, ch.Name, err))
			continue
		case err != nil:
			return a.done(), fmt.Errorf("%s %s/%s: %w", ch.Op, ch.Kind, ch.Name, err)
		}
		ch, err = a.settle(k, ch, out)
		a.res = append(a.res, ch)
		if err != nil {
			return a.done(), err
		}
	}
	if err := a.flush(); err != nil {
		return a.done(), err
	}
	if len(refused) > 0 {
		return a.done(), errors.Join(refused...)
	}
	return a.done(), errors.Join(a.failed...)
}

// done is the result so far, without the writes that failed under --continue-on-error.
func (a *applier) done() []Change {
	if len(a.gone) == 0 {
		return a.res
	}
	out := make([]Change, 0, len(a.res))
	for i, ch := range a.res {
		if !a.gone[i] {
			out = append(out, ch)
		}
	}
	return out
}

// write sends the one change (or, while a batch is collected, records its request).
func (c *Client) write(ctx context.Context, k *Kind, ch Change) (map[string]any, error) {
	if ch.Op == OpDelete {
		return nil, c.Delete(ctx, k, ch.live)
	}
	spec, err := ExpandSecrets(k, ch.doc.Spec)
	if err == nil {
		spec, err = c.resolveRefs(k, localSpec(k, spec), true)
	}
	if err != nil {
		return nil, specErr{err}
	}
	ownRoot(k, spec, ch.live.Body)
	if ch.Op == OpUpdate {
		return c.Update(ctx, k, ch.live, ch.Name, spec)
	}
	return c.Create(ctx, k, ch.Name, spec)
}

// settle books a write the API accepted: the resolved op, the new id for later references, the
// journal entry a rollback needs and the one-time secret. The returned change goes into the result
// even with an error (the token file could not be written).
func (a *applier) settle(k *Kind, ch Change, out map[string]any) (Change, error) {
	if out["pending"] == true {
		ch.Note = "stored as pending: it takes effect when Watchtower creates the rule"
	}
	if ch.Op == OpDelete {
		a.j.stuck = append(a.j.stuck, "delete "+ch.Kind+"/"+ch.Name)
		return ch, nil
	}
	wasApply := ch.Op == OpApply
	if wasApply {
		ch.Op = OpUpdate
		if u, _ := out["unchanged"].(bool); u {
			ch.Op = OpNoop
		} else {
			a.j.stuck = append(a.j.stuck, "apply "+ch.Kind+"/"+ch.Name)
		}
	}
	id, _ := out["id"].(string)
	if id == "" {
		id = ch.live.Ref
	}
	if k.ByName {
		id = ch.Name
	}
	a.c.remember(ch.Kind, ch.Name, id)
	p, _ := ch.doc.Spec["write_token_to"].(string)
	toFile := p != "" && ch.Op == OpCreate
	var note strings.Builder
	if !toFile {
		ShowOnce(&note, ch.Kind, ch.Name, out)
	}
	secret := (p != "" || note.Len() > 0) && ch.Op == OpCreate
	if note.Len() > 0 && a.c.SecretJournal != "" { // on disk before anything else can go wrong
		if err := appendSecrets(a.c.SecretJournal, secretEntries(ch.Kind, ch.Name, id, out)); err != nil {
			// the journal cannot hold it: show it now rather than risk losing it
			if a.secrets != nil {
				_, _ = io.WriteString(a.secrets, note.String())
				note.Reset()
			}
		}
	}
	if wasApply { // not journaled: nothing to undo it with
		if a.secrets != nil {
			_, _ = io.WriteString(a.secrets, note.String())
		}
		return ch, nil
	}
	a.j.steps = append(a.j.steps, step{ch: ch, id: id, secret: secret, note: note.String()})
	if toFile { // the one-time token goes to its file at once, so a later failure cannot lose it
		if err := saveToken(k, ch.Name, ch.doc.Spec, out); err != nil {
			ShowOnce(a.secrets, ch.Kind, ch.Name, out)
			return ch, fmt.Errorf("%s/%s: writing the token to %s: %w (printed above, store it now)", ch.Kind, ch.Name, p, err)
		}
	}
	return ch, nil
}
