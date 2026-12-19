package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

// alertsBacktest is `wtctl alerts backtest <rule|file.yaml> [--window 7d]` (F14): replay a live rule,
// or every AlertRule of a manifest file before it exists, and print how often it would have fired
// and when.
func alertsBacktest(ctx context.Context, fs *flag.FlagSet, o *apiOpts, args []string, out io.Writer) error {
	since := daysDur(24 * time.Hour)
	fs.Var(&since, "since", "how far back to replay the rule (30m, 24h, 7d)")
	fs.Var(&since, "window", "alias of --since")
	pos, base, err := parseSub(fs, o, args, 1)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	from := now.Add(-time.Duration(since))
	if _, serr := os.Stat(pos[0]); serr == nil { // a manifest file or directory
		return backtestFile(ctx, base, o, pos[0], from, now, out)
	}
	id, _, err := findRule(ctx, base, o.key, pos[0])
	if err != nil {
		// a digest is a report schedule, not a rule: preview what it would send
		if done, perr := digestPreview(ctx, base, *o, pos[0], from, now, out); done {
			return perr
		}
		return err
	}
	body := map[string]any{"rule_id": id, "from": from.Format(time.RFC3339), "to": now.Format(time.RFC3339)}
	return backtestRun(ctx, base, o, pos[0], body, out)
}

// backtestFile backtests the AlertRule manifests of a file or directory, names resolved like plan.
func backtestFile(ctx context.Context, base string, o *apiOpts, file string, from, to time.Time, out io.Writer) error {
	docs, err := ascode.LoadDocs(file)
	if err != nil {
		return err
	}
	if docs, err = onlyKinds(docs, "AlertRule"); err != nil {
		return err
	}
	if docs, err = ascode.Resolve(docs); err != nil {
		return err
	}
	if len(docs) == 0 {
		return fmt.Errorf("%s: no AlertRule manifests", file)
	}
	c, err := cliClient(ascode.New(o.api, o.key, o.project, guardedClient(0)))
	if err != nil {
		return err
	}
	plan, err := c.Plan(ctx, docs, false) // loads the ids the rules' references name
	if err != nil {
		return err
	}
	for _, ch := range plan {
		rule, err := c.RuleBody(ch)
		if err != nil {
			return fmt.Errorf("AlertRule/%s: %w", ch.Name, err)
		}
		body := map[string]any{"rule": rule, "from": from.Format(time.RFC3339), "to": to.Format(time.RFC3339)}
		if err := backtestRun(ctx, base, o, "AlertRule/"+ch.Name, body, out); err != nil {
			return err
		}
	}
	return nil
}

// backtestRun posts one backtest, polls a long one's job, and prints the result with fire times.
func backtestRun(ctx context.Context, base string, o *apiOpts, label string, body map[string]any, out io.Writer) error {
	var v map[string]any
	if err := call(ctx, http.MethodPost, base+"/alert-rules:backtest", o.key, body, &v); err != nil {
		return backtestHint(err)
	}
	// a long range answers 202 with a job: poll it
	for jid, _ := v["id"].(string); jid != "" && v["transitions"] == nil; {
		switch v["status"] {
		case "failure":
			return fmt.Errorf("backtest failed: %v", v["error"])
		case "success":
			r, _ := v["result"].(map[string]any)
			v = r
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
		if err := call(ctx, http.MethodGet, base+"/alert-rules/backtest-jobs/"+url.PathEscape(jid), o.key, nil, &v); err != nil {
			return err
		}
	}
	if o.json {
		return emitOne(out, v)
	}
	if _, err := fmt.Fprintf(out, "%s: %v evaluations, fired %v time(s) for %vs, ~%v notification(s)\n",
		label, v["evaluations"], v["firing_count"], v["firing_seconds"], v["est_notifications"]); err != nil {
		return err
	}
	ts, _ := v["transitions"].([]any)
	for _, t := range ts {
		if m, ok := t.(map[string]any); ok && m["state"] == "firing" {
			fmt.Fprintf(out, "  fired at %v\n", m["at"])
		}
	}
	return nil
}

// backtestHint adds what to do to the API's refusal to backtest a rule Watchtower manages.
func backtestHint(err error) error {
	if err != nil && strings.Contains(err.Error(), "managed rules cannot be backtested") {
		return fmt.Errorf("%w\nhint: backtest a copy instead: `wtctl export --kinds AlertRule --out rules/`, or write the rule to rule.yaml, then `wtctl alerts backtest rule.yaml`", err)
	}
	return err
}
