package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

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

// statusMain is `wtctl status`: the project's last apply, open config drift and this machine's
// rate-limit hits, then (with manifest files) the same plan as diff; nothing is written and it
// exits 0 whether or not the plan differs. --json prints the status object on the first line,
// then one line per change.
func statusMain(ctx context.Context, args []string, out io.Writer) error {
	var o asCodeOpts
	c, err := o.client(o.flags("status"), args)
	if err != nil {
		return err
	}
	var plan []ascode.Change
	if o.file != "" {
		if plan, err = o.plan(ctx, c); err != nil {
			return err
		}
	}
	if c.Project != "" { // applies and conditions belong to a project
		st := c.Status(ctx)
		if dir, derr := watchtowerDir(); derr == nil {
			st.RateLimit = ascode.ReadRateHits(ascode.RateHitsPath(dir, c.Scope()), time.Now())
		}
		if o.json {
			if err := json.NewEncoder(out).Encode(st); err != nil {
				return err
			}
		} else {
			fmt.Fprint(out, st.Text())
		}
	}
	if o.file == "" {
		return nil
	}
	if o.json {
		return printChanges(out, plan)
	}
	fmt.Fprint(out, ascode.Summary(plan))
	return nil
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
