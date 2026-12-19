package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// alertsMain is `wtctl alerts ls|test|backtest|silence`. A rule is named by its id or its name.
func alertsMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(opsUsage)
	}
	var o apiOpts
	fs := newAPIFlags("alerts "+args[0], &o)
	switch args[0] {
	case "ls", "list":
		state := fs.String("state", "", "firing, acknowledged, resolved ...")
		sev := fs.String("severity", "", "severity")
		svc := fs.String("service", "", "service")
		recv := fs.String("receiver", "", "only alerts routed to this receiver id")
		limit := fs.Int("limit", 100, "rows")
		_, base, err := parseSub(fs, &o, args[1:], 0)
		if err != nil {
			return err
		}
		q := url.Values{}
		setIf(q, "state", *state)
		setIf(q, "severity", *sev)
		setIf(q, "service", *svc)
		setIf(q, "receiver_id", *recv)
		rows, err := listPages(ctx, base+"/alerts?"+q.Encode(), o.key, *limit)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if l, ok := r["labels"].(map[string]any); ok {
				r["alertname"] = l["alertname"]
			}
		}
		return o.emit(out, rows, "id", "state", "severity", "alertname", "started_at")
	case "rules":
		_, base, err := parseSub(fs, &o, args[1:], 0)
		if err != nil {
			return err
		}
		rows, err := listPages(ctx, base+"/alert-rules", o.key, 10000)
		if err != nil {
			return err
		}
		return o.emit(out, rows, "id", "name", "enabled", "severity", "route_warnings")
	case "test":
		recv := fs.String("receiver", "", "receiver id; default the project's only receiver")
		pos, base, err := parseSub(fs, &o, args[1:], 1)
		if err != nil {
			return err
		}
		id, _, err := findRule(ctx, base, o.key, pos[0])
		if err != nil {
			return err
		}
		if *recv == "" {
			rs, err := listPages(ctx, base+"/receivers", o.key, 2)
			if err != nil {
				return err
			}
			if len(rs) != 1 {
				return fmt.Errorf("the project has %d receivers: pass --receiver <id>", len(rs))
			}
			*recv, _ = rs[0]["id"].(string)
		}
		var v map[string]any
		if err := call(ctx, http.MethodPost, base+"/alert-rules/test-notification", o.key, map[string]any{"rule_id": id, "receiver_id": *recv}, &v); err != nil {
			return err
		}
		if o.json {
			return emitOne(out, v)
		}
		_, err = fmt.Fprintf(out, "test notification %v sent to %s\n", v["notification_id"], *recv)
		return err
	case "backtest":
		return alertsBacktest(ctx, fs, &o, args[1:], out)
	case "route":
		return routingTest(ctx, args[1:], out) // F14: which receivers an alert with these labels reaches, and why
	case "silence":
		dur := fs.Duration("for", time.Hour, "how long")
		reason := fs.String("reason", "", "why (required)")
		pos, base, err := parseSub(fs, &o, args[1:], 1)
		if err != nil {
			return err
		}
		if *reason == "" {
			return errors.New("--reason is required")
		}
		_, name, err := findRule(ctx, base, o.key, pos[0])
		if err != nil {
			return err
		}
		body := map[string]any{"matchers": []map[string]string{{"name": "alertname", "op": "eq", "value": name}},
			"ends_at": time.Now().UTC().Add(*dur).Format(time.RFC3339), "comment": *reason}
		var v map[string]any
		if err := call(ctx, http.MethodPost, base+"/silences", o.key, body, &v); err != nil {
			return err
		}
		if o.json {
			return emitOne(out, v)
		}
		_, err = fmt.Fprintf(out, "silenced %s until %v (%v)\n", name, v["ends_at"], v["id"])
		return err
	}
	return errors.New(opsUsage)
}

// findRule resolves an alert rule id or name to (id, name).
func findRule(ctx context.Context, base, key, ref string) (string, string, error) {
	rules, err := listPages(ctx, base+"/alert-rules", key, 10000)
	if err != nil {
		return "", "", err
	}
	for _, r := range rules {
		id, _ := r["id"].(string)
		name, _ := r["name"].(string)
		if id == ref || name == ref {
			return id, name, nil
		}
	}
	return "", "", fmt.Errorf("no alert rule %q", ref)
}

// daysDur is a duration flag that also takes whole days (7d).
type daysDur time.Duration

func (d *daysDur) String() string { return time.Duration(*d).String() }

func (d *daysDur) Set(s string) error {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil || days < 1 {
			return fmt.Errorf("bad duration %q", s)
		}
		*d = daysDur(time.Duration(days) * 24 * time.Hour)
		return nil
	}
	v, err := time.ParseDuration(s)
	*d = daysDur(v)
	return err
}

// digestPreview prints what the ops_digest report schedule named ref (id or name) would send
// for [from, to). done is false when no such schedule exists.
func digestPreview(ctx context.Context, base string, o apiOpts, ref string, from, to time.Time, out io.Writer) (bool, error) {
	rows, err := listPages(ctx, base+"/report-schedules", o.key, 1000)
	if err != nil {
		return false, nil
	}
	for _, r := range rows {
		if (r["id"] != ref && r["name"] != ref) || r["kind"] != "ops_digest" {
			continue
		}
		q := url.Values{"from": {from.Format(time.RFC3339)}, "to": {to.Format(time.RFC3339)}}
		var v map[string]any
		id, _ := r["id"].(string)
		if err := call(ctx, http.MethodGet, base+"/report-schedules/"+url.PathEscape(id)+"/preview?"+q.Encode(), o.key, nil, &v); err != nil {
			return true, err
		}
		if o.json {
			return true, emitOne(out, v)
		}
		items, _ := v["rows"].([]any)
		for _, it := range items {
			if c, ok := it.([]any); ok && len(c) == 3 {
				if _, err := fmt.Fprintf(out, "%-15v %v (%v)\n", c[0], c[1], c[2]); err != nil {
					return true, err
				}
			}
		}
		_, err := fmt.Fprintf(out, "digest preview: %d row(s), nothing sent\n", len(items))
		return true, err
	}
	return false, nil
}
