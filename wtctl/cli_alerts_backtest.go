package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

// alertsBacktest is `wtctl alerts backtest <rule|file.yaml> [--window 7d]` (F14): replay a live rule,
// or every AlertRule of a manifest file before it exists, and print how often it would have fired
// and when. Without --window a rule is replayed over the longest range the API takes for it; a
// longer --window than that is shortened to it, and the result says so.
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
	fit := true // no window named: what the rule's interval replays in seconds (a digest keeps the 24 h)
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "since" || f.Name == "window" {
			fit = false
		}
	})
	if _, serr := os.Stat(pos[0]); serr == nil { // a manifest file or directory
		return backtestFile(ctx, base, o, pos[0], backtestRange{from, now, fit}, out)
	}
	id, _, err := findRule(ctx, base, o.key, pos[0])
	if err != nil {
		// a digest is a report schedule, not a rule: preview what it would send
		if done, perr := digestPreview(ctx, base, *o, pos[0], from, now, out); done {
			return perr
		}
		return err
	}
	var rule map[string]any // its interval decides what a range can hold
	if err := call(ctx, http.MethodGet, base+"/alert-rules/"+url.PathEscape(id), o.key, nil, &rule); err != nil {
		return err
	}
	every, _ := rule["every_s"].(float64)
	if fit {
		from = now.Add(-defaultWindow(every))
	}
	body := map[string]any{"rule_id": id, "from": from.Format(time.RFC3339), "to": now.Format(time.RFC3339)}
	return backtestRun(ctx, base, o, pos[0], body, every, !fit, out)
}

// defaultWindow is the range replayed when none is named, for a rule evaluated every everyS
// seconds: 1440 evaluations, which answers in seconds, at most 30 days.
func defaultWindow(everyS float64) time.Duration {
	if everyS <= 0 {
		everyS = 60 // the API's default interval
	}
	return min(mostRange, time.Duration(1440*everyS*float64(time.Second)))
}

// backtestRange is the replayed range; fit: no window was named.
type backtestRange struct {
	from, to time.Time
	fit      bool
}

// backtestFile backtests the AlertRule manifests of a file or directory, names resolved like plan.
func backtestFile(ctx context.Context, base string, o *apiOpts, file string, r backtestRange, out io.Writer) error {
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
		every, _ := rule["every_s"].(float64)
		if n, isInt := rule["every_s"].(int); isInt {
			every = float64(n)
		}
		from := r.from
		if r.fit {
			from = r.to.Add(-defaultWindow(every))
		}
		body := map[string]any{"rule": rule, "from": from.Format(time.RFC3339), "to": r.to.Format(time.RFC3339)}
		if err := backtestRun(ctx, base, o, "AlertRule/"+ch.Name, body, every, !r.fit, out); err != nil {
			return err
		}
	}
	return nil
}

// mostRange is the longest range the API replays.
const mostRange = 30 * 24 * time.Hour

// backtestWait is how long one backtest may take before the CLI gives up on it (a var for tests).
var backtestWait = 2 * time.Minute

// backtestRun posts one backtest, polls a long one's job, and prints the result with fire times.
// A range longer than 30 days, or one the API refuses for holding too many evaluations, is
// shortened until it fits; a named window that was is said to be.
func backtestRun(ctx context.Context, base string, o *apiOpts, label string, body map[string]any, every float64, named bool, out io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, backtestWait)
	defer cancel()
	var v map[string]any
	late := func(err error) error {
		if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return err
		}
		progress := ""
		if v["total"] != nil {
			progress = fmt.Sprintf(" (%v of %v evaluations done)", v["done"], v["total"])
		}
		return fmt.Errorf("the backtest did not finish within %s%s; replay a shorter --window", ascode.WindowText(backtestWait), progress)
	}
	asked := time.Duration(0) // the window before it was shortened
	span := func() (time.Time, time.Time) {
		from, _ := time.Parse(time.RFC3339, fmt.Sprint(body["from"]))
		to, _ := time.Parse(time.RFC3339, fmt.Sprint(body["to"]))
		return from, to
	}
	shorten := func(d time.Duration) {
		from, to := span()
		if asked == 0 {
			asked = to.Sub(from)
		}
		body["from"] = to.Add(-d).Format(time.RFC3339)
	}
	if from, to := span(); to.Sub(from) > mostRange {
		shorten(mostRange)
	}
	for {
		err := call(ctx, http.MethodPost, base+"/alert-rules:backtest", o.key, body, &v)
		if err == nil {
			break
		}
		from, to := span()
		short, ok := ascode.FitWindow(err, every, to.Sub(from))
		if !ok {
			return late(err)
		}
		shorten(short)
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
			return late(ctx.Err())
		case <-time.After(time.Second):
		}
		if err := call(ctx, http.MethodGet, base+"/alert-rules/backtest-jobs/"+url.PathEscape(jid), o.key, nil, &v); err != nil {
			return late(err)
		}
	}
	from, to := span()
	window, note := ascode.WindowText(to.Sub(from)), ""
	if named && asked > 0 {
		note = ", shortened from " + ascode.WindowText(asked) + ": the longest range the API replays for this rule"
	}
	if v["incomplete"] == true {
		note += ", INCOMPLETE: the server's time limit cut it short; replay a shorter --window"
	}
	if o.json {
		v["window"], v["from"], v["to"] = window, body["from"], body["to"]
		if named && asked > 0 {
			v["requested_window"] = ascode.WindowText(asked)
		}
		return emitOne(out, v)
	}
	if _, err := fmt.Fprintf(out, "%s (window %s%s): %v evaluations, fired %v time(s) for %vs, ~%v notification(s)\n",
		label, window, note, v["evaluations"], v["firing_count"], v["firing_seconds"], v["est_notifications"]); err != nil {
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
