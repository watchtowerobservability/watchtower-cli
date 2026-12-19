package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

// diffMain is `wtctl diff`: the plan, with exit status 1 when anything differs.
func diffMain(ctx context.Context, args []string, out io.Writer) error {
	n, err := showPlan(ctx, "diff", args, out)
	if err == nil && n > 0 {
		return exitCode(1)
	}
	return err
}

// statusMain is `wtctl status`: the same plan as diff (desired state matched by name, nothing
// written), exit 0 whether or not it differs.
func statusMain(ctx context.Context, args []string, out io.Writer) error {
	_, err := showPlan(ctx, "status", args, out)
	return err
}

func showPlan(ctx context.Context, name string, args []string, out io.Writer) (int, error) {
	var o asCodeOpts
	c, err := o.client(o.flags(name), args)
	if err != nil {
		return 0, err
	}
	plan, err := o.plan(ctx, c)
	if err != nil {
		return 0, err
	}
	if o.json {
		return ascode.Count(plan), printChanges(out, plan)
	}
	fmt.Fprint(out, ascode.Summary(plan))
	return ascode.Count(plan), nil
}

// printChanges writes one JSON object per change: {op, kind, name, fields, paths} (paths: the changed field paths).
func printChanges(out io.Writer, plan []ascode.Change) error {
	enc := json.NewEncoder(out)
	for _, ch := range plan {
		if err := enc.Encode(map[string]any{"op": ch.Op, "kind": ch.Kind, "name": ch.Name, "fields": ch.Fields, "paths": ascode.FieldPaths(ch), "owner": ch.Owner, "note": ch.Note}); err != nil {
			return err
		}
	}
	return nil
}
