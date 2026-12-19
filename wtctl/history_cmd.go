package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

// historyMain is `wtctl history`: the project's recorded applies, newest first.
func historyMain(ctx context.Context, args []string, out io.Writer) error {
	var o asCodeOpts
	fs := o.flags("history")
	limit := fs.Int("limit", 20, "applies to show")
	c, err := o.client(fs, args)
	if err != nil {
		return err
	}
	if dir, err := watchtowerDir(); err == nil {
		fmt.Fprint(os.Stderr, ascode.InterruptedNotice(dir, ""))
	}
	rows, err := c.Applies(ctx, *limit)
	if err != nil {
		return err
	}
	if o.json {
		enc := json.NewEncoder(out)
		for _, r := range rows {
			if err := enc.Encode(r); err != nil {
				return err
			}
		}
		return nil
	}
	for _, r := range rows {
		objs, _ := r["objects"].([]any)
		state := ""
		if r["rolled_back_at"] != nil {
			state = fmt.Sprintf("  rolled back %v", r["rolled_back_at"])
		}
		fmt.Fprintf(out, "%v  %v  %v  commit %v  by %v  %d object(s)%s\n", r["id"], r["created_at"], r["source"], r["commit"], r["actor"], len(objs), state)
	}
	return nil
}

// rollbackMain is `wtctl rollback <apply-id>`: the server restores what that apply changed.
func rollbackMain(ctx context.Context, args []string, out io.Writer) error {
	var o asCodeOpts
	fs := o.flags("rollback")
	fs.SetOutput(io.Discard)
	if len(args) == 0 || args[0] == "" || args[0][0] == '-' {
		return errors.New("usage: wtctl rollback <apply-id> [--project <id>]   (ids: wtctl history)")
	}
	c, err := o.client(fs, args[1:])
	if err != nil {
		return err
	}
	msg, err := c.RollbackApply(ctx, args[0])
	if msg != "" {
		fmt.Fprintln(out, msg)
	}
	return err
}
