package ascode

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// ErrDeferred marks a write that cannot happen yet and is not a failure: apply reports the object
// as deferred and goes on (B-B).
var ErrDeferred = errors.New("deferred")

// rollback undoes the journal and reports what it did. It runs only when the server could not roll
// the apply back itself (or the run had no apply id). The order is the reverse of the apply order,
// which put every object after the ones it references: what refers to others goes first. A delete
// the API still refuses with 409 (something made outside this run uses the object) is tried again
// after the rest, as long as a pass undoes anything.
func (c *Client) rollback(ctx context.Context, j *journal) string {
	ctx = context.WithoutCancel(ctx)
	n := 0
	var failed []string
	stuck := j.stuck
	todo := make([]int, 0, len(j.steps))
	for i := len(j.steps) - 1; i >= 0; i-- {
		todo = append(todo, i)
	}
	for len(todo) > 0 {
		var again []int
		errs := map[int]error{}
		for _, i := range todo {
			s := &j.steps[i]
			if s.ch.Op == OpCreate && ByKind(s.ch.Kind).NoDelete {
				stuck = append(stuck, "create "+s.ch.Kind+"/"+s.ch.Name)
				continue
			}
			err := c.undo(ctx, *s)
			if err != nil && strings.Contains(err.Error(), ": 409 ") {
				again, errs[i] = append(again, i), err
				continue
			}
			if err != nil {
				failed = append(failed, fmt.Sprintf("undo %s %s/%s: %v", s.ch.Op, s.ch.Kind, s.ch.Name, err))
				continue
			}
			n++
			s.void = s.secret // Apply says once, for all of them, that these secrets are void
		}
		if len(again) == len(todo) { // no progress: they stay
			for _, i := range again {
				s := j.steps[i]
				failed = append(failed, fmt.Sprintf("undo %s %s/%s: %v", s.ch.Op, s.ch.Kind, s.ch.Name, errs[i]))
			}
			break
		}
		todo = again
	}
	msg := fmt.Sprintf("rolled back %d change(s)", n)
	if len(stuck) > 0 {
		msg += "; could not be undone: " + strings.Join(stuck, ", ")
	}
	if len(failed) > 0 {
		msg += "\n  " + strings.Join(failed, "\n  ")
	}
	return msg
}

// undo reverts one journaled write.
func (c *Client) undo(ctx context.Context, s step) error {
	k := ByKind(s.ch.Kind)
	switch {
	case k.Singleton: // created (--against-empty aside, never) or updated: its previous values go back
		return c.undoSingleton(ctx, k, s.ch)
	case s.ch.Op == OpCreate:
		err := c.Delete(ctx, k, Item{Ref: s.id, Name: s.ch.Name})
		if errors.Is(err, ErrNotFound) {
			return nil // B-C: already gone (the server's partial rollback deleted it)
		}
		return err
	}
	// update: put the previous values back (fresh read: the version moved)
	cur, err := c.Get(ctx, k, s.ch.Name)
	if err == nil {
		_, err = c.Update(ctx, k, cur, s.ch.Name, Project(s.ch.doc.Spec, s.ch.live.Body))
	}
	return err
}

// undoSingleton puts a settings singleton back (B-C). A PUT kind gets its previous values without
// the nulls, which the API rejects (`base_url: null`); one that had no value at all before this
// apply is reset with DELETE where the API has one. A PATCH kind takes its nulls: they clear a field.
func (c *Client) undoSingleton(ctx context.Context, k *Kind, ch Change) error {
	prev := Project(ch.doc.Spec, ch.live.Body)
	if k.updateMethod() == http.MethodPut {
		dropNulls(prev)
		if len(prev) == 0 {
			err := c.do(ctx, http.MethodDelete, k.Path, nil, nil)
			// shortcut: "no DELETE route" is read from the 404/405 answer; upgrade when every settings singleton has a reset
			if errors.Is(err, ErrNotFound) || err != nil && strings.Contains(err.Error(), ": 405 ") {
				return errors.New("it had no value before this apply and the API has no reset for it; set it back by hand")
			}
			return err
		}
	}
	cur, err := c.Get(ctx, k, ch.Name)
	if err == nil {
		_, err = c.Update(ctx, k, cur, ch.Name, prev)
	}
	return err
}

// dropNulls deletes the null fields of m, at any map depth.
func dropNulls(m map[string]any) {
	for f, v := range m {
		if v == nil {
			delete(m, f)
		} else if sub, ok := v.(map[string]any); ok {
			dropNulls(sub)
		}
	}
}
