package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// receiversMain is `wtctl receivers ls | test <name|id>`. A test waits (bounded, server side)
// for the final delivery state.
func receiversMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(opsUsage)
	}
	var o apiOpts
	fs := newAPIFlags("receivers "+args[0], &o)
	switch args[0] {
	case "ls", "list":
		_, base, err := parseSub(fs, &o, args[1:], 0)
		if err != nil {
			return err
		}
		rows, err := listPages(ctx, base+"/receivers", o.key, 1000)
		if err != nil {
			return err
		}
		return o.emit(out, rows, "id", "name", "kind", "enabled")
	case "test":
		dry := fs.Bool("dry-run", false, "render and validate the test without delivering it")
		pos, base, err := parseSub(fs, &o, args[1:], 1)
		if err != nil {
			return err
		}
		rows, err := listPages(ctx, base+"/receivers", o.key, 1000)
		if err != nil {
			return err
		}
		id := ""
		for _, r := range rows {
			if r["id"] == pos[0] || r["name"] == pos[0] {
				id, _ = r["id"].(string)
			}
		}
		if id == "" {
			return fmt.Errorf("no receiver %q", pos[0])
		}
		var body any
		if *dry {
			body = map[string]any{"dry_run": true}
		}
		var v map[string]any
		if err := call(ctx, http.MethodPost, base+"/receivers/"+url.PathEscape(id)+"/test", o.key, body, &v); err != nil {
			return err
		}
		if o.json {
			return emitOne(out, v)
		}
		if _, err := fmt.Fprintf(out, "test %v to %s: %v\n", v["notification_id"], pos[0], v["delivery"]); err != nil {
			return err
		}
		if v["delivery"] == "failed" {
			return fmt.Errorf("delivery failed: %v", v["reason"])
		}
		return nil
	}
	return errors.New(opsUsage)
}
