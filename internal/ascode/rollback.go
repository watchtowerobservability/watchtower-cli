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

// rollback undoes the journal in reverse and reports what it did. It runs only when the server
// could not roll the apply back itself (or the run had no apply id).
func (c *Client) rollback(ctx context.Context, j *journal) string {
	ctx = context.WithoutCancel(ctx)
	n := 0
	var failed []string
	stuck := j.stuck
	for i := len(j.steps) - 1; i >= 0; i-- {
		s := j.steps[i]
		k := ByKind(s.ch.Kind)
		var err error
		switch {
		case s.ch.Op == OpCreate && k.NoDelete:
			stuck = append(stuck, "create "+s.ch.Kind+"/"+s.ch.Name)
			continue
		case s.ch.Op == OpCreate && k.Singleton: // --against-empty aside, a singleton is never created
			err = c.undoSingleton(ctx, k, s.ch)
		case s.ch.Op == OpCreate:
			if err = c.Delete(ctx, k, Item{Ref: s.id, Name: s.ch.Name}); errors.Is(err, ErrNotFound) {
				err = nil // B-C: already gone (the server's partial rollback deleted it)
			}
		case k.Singleton:
			err = c.undoSingleton(ctx, k, s.ch)
		default: // update: put the previous values back (fresh read: the version moved)
			var cur Item
			if cur, err = c.Get(ctx, k, s.ch.Name); err == nil {
				_, err = c.Update(ctx, k, cur, s.ch.Name, Project(s.ch.doc.Spec, s.ch.live.Body))
			}
		}
		if err != nil {
			failed = append(failed, fmt.Sprintf("undo %s %s/%s: %v", s.ch.Op, s.ch.Kind, s.ch.Name, err))
			continue
		}
		n++
		if s.secret {
			failed = append(failed, fmt.Sprintf("note: %s/%s was deleted, so the one-time secret already shown or written for it is void", s.ch.Kind, s.ch.Name))
		}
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
