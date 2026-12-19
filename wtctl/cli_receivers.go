package main

import (
	"context"
	"encoding/json"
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
		id, kind := "", ""
		for _, r := range rows {
			if r["id"] == pos[0] || r["name"] == pos[0] {
				id, _ = r["id"].(string)
				kind, _ = r["kind"].(string)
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
		if _, err := fmt.Fprintln(out, receiverTestLine(pos[0], kind, *dry, v)); err != nil {
			return err
		}
		if v["delivery"] == "failed" {
			return fmt.Errorf("delivery failed: %v", v["reason"])
		}
		return nil
	}
	return errors.New(opsUsage)
}

// receiverTestLine is the one line `receivers test` prints. A dry run answers 200
// `{receiver_id, kind, payload}` (nothing sent); a real test 202 `{notification_id, delivery, reason}`.
func receiverTestLine(target, kind string, dry bool, v map[string]any) string {
	if k, _ := v["kind"].(string); k != "" {
		kind = k
	}
	if kind == "" {
		kind = "receiver"
	}
	if id, _ := v["receiver_id"].(string); id != "" && id != target {
		target += " (" + id + ")"
	}
	if _, has := v["payload"]; dry || has {
		line := fmt.Sprintf("dry run: %s test to %s is valid, nothing sent", kind, target)
		if b, err := json.Marshal(v["payload"]); err == nil && v["payload"] != nil {
			if len(b) > 300 {
				b = append(b[:300], "..."...)
			}
			line += "; would send " + string(b)
		}
		return line
	}
	line := fmt.Sprintf("%s test to %s", kind, target)
	if n, _ := v["notification_id"].(string); n != "" {
		line += ": notification " + n
	}
	d, _ := v["delivery"].(string)
	if d == "" {
		d = "queued"
	}
	line += ", delivery " + d
	if r, _ := v["reason"].(string); r != "" {
		line += " (" + r + ")"
	}
	return line
}
