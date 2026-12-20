package ascode

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// A8: the checks `apply --verify` (and `plan --verify`) run. A manifest declares them in fields
// that are never sent (LocalFields):
//
//	IssueSettings  spec.assert.scrubPreview: {message, tags, contexts, keep: [tags.lucida_id, ...]} (or a list)
//	AlertRule      spec.backtest: {window: 7d, maxFires: 3}
//
// Changed receivers get a dry-run test after apply (never status_page ones: a test opens a real
// incident on the page). Each check returns problems; an empty list is a pass.

// VerifyBefore runs the scrub-preview assertions and the backtests of new or changed rules; nothing is written.
// Each step's results, passed or not, go to its Verify (F11: shown per object by `plan --format`).
func (c *Client) VerifyBefore(ctx context.Context, plan []Change) []string {
	var probs []string
	for i := range plan {
		ch := &plan[i]
		if ch.doc == nil {
			continue
		}
		switch ch.Kind {
		case "IssueSettings":
			p := c.scrubAsserts(ctx, ch.doc.Spec)
			probs = append(probs, p...)
			ch.Verify = append(ch.Verify, p...)
			if _, has := ch.doc.Spec["assert"]; has && len(p) == 0 {
				ch.Verify = append(ch.Verify, "scrubPreview: ok")
			}
		case "AlertRule":
			if ch.Changed() {
				note, p := c.backtest(ctx, *ch)
				probs = append(probs, p...)
				ch.Verify = append(ch.Verify, p...)
				if note != "" && len(p) == 0 {
					ch.Verify = append(ch.Verify, note)
				}
			}
		}
	}
	return probs
}

func (c *Client) scrubAsserts(ctx context.Context, spec map[string]any) []string {
	as, _ := spec["assert"].(map[string]any)
	var cases []any
	switch v := as["scrubPreview"].(type) {
	case map[string]any:
		cases = []any{v}
	case []any:
		cases = v
	}
	var probs []string
	for i, x := range cases {
		tc, _ := x.(map[string]any)
		body := map[string]any{}
		for _, f := range []string{"message", "tags", "contexts"} {
			if tc[f] != nil {
				body[f] = tc[f]
			}
		}
		if sf, ok := spec["safe_fields"]; ok { // try the manifest's globs before they are saved
			body["safe_fields"] = sf
		}
		var out map[string]any
		if err := c.do(ctx, http.MethodPost, "issue-settings/scrub-preview", body, &out); err != nil {
			probs = append(probs, fmt.Sprintf("scrubPreview[%d]: %v", i, err))
			continue
		}
		keep, _ := tc["keep"].([]any)
		for _, p := range keep {
			path, _ := p.(string)
			want := at(body, path)
			if got := at(out, path); want == nil || !reflect.DeepEqual(got, want) {
				probs = append(probs, fmt.Sprintf("scrubPreview[%d]: %s must survive scrubbing: sent %s, got %s", i, path, short(want), short(got)))
			}
		}
	}
	return probs
}

// at reads a dotted path (tags.lucida_id) from nested maps.
func at(m map[string]any, path string) any {
	var cur any = m
	for _, seg := range strings.Split(path, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[seg]
	}
	return cur
}

// WindowText is a window the way a backtest takes it: whole days as "6d".
func WindowText(d time.Duration) string {
	d = d.Round(time.Second)
	if day := 24 * time.Hour; d >= day && d%day == 0 {
		return fmt.Sprintf("%dd", d/day)
	}
	return d.String()
}

// window parses 7d, 12h, 30m.
func window(s string) (time.Duration, error) {
	if d, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(d)
		return time.Duration(n) * 24 * time.Hour, err
	}
	return time.ParseDuration(s)
}

// tooManyEvals is the API's refusal of a backtest range ("the range holds more than 8640 evaluations").
var tooManyEvals = regexp.MustCompile(`more than (\d+) evaluations`)

// FitWindow is the window to try a backtest with after the API refused win for holding too many
// evaluations: what the cap in the refusal allows at the rule's interval (everyS seconds; 0 =
// unknown), else half of win. ok is false for any other error, or when nothing shorter is left.
func FitWindow(err error, everyS float64, win time.Duration) (fit time.Duration, ok bool) {
	if err == nil {
		return 0, false
	}
	m := tooManyEvals.FindStringSubmatch(err.Error())
	if m == nil {
		return 0, false
	}
	limit, _ := strconv.Atoi(m[1])
	fit = time.Duration(float64(limit) * everyS * float64(time.Second))
	if fit <= 0 || fit >= win {
		fit = win / 2
	}
	fit = fit.Truncate(time.Second)
	return fit, fit > 0
}

// backtest returns the passing result ("would have fired 3 times in 7d, limit 5: ok") or problems.
func (c *Client) backtest(ctx context.Context, ch Change) (string, []string) {
	bt, _ := ch.doc.Spec["backtest"].(map[string]any)
	if bt == nil {
		return "", nil
	}
	where := "AlertRule/" + ch.Name + " backtest"
	ws, _ := bt["window"].(string)
	named := ws != ""
	if !named {
		ws = "7d"
	}
	win, err := window(ws)
	if err != nil || win <= 0 {
		return "", []string{fmt.Sprintf("%s: window %q: want e.g. 7d or 12h", where, ws)}
	}
	maxF, ok := bt["maxFires"].(float64)
	if !ok {
		if n, isInt := bt["maxFires"].(int); isInt {
			maxF, ok = float64(n), true
		}
	}
	if !ok {
		return "", []string{where + ": maxFires (a number) is required"}
	}
	k := ByKind("AlertRule")
	spec, err := c.resolveRefs(k, localSpec(k, ch.doc.Spec), false)
	if err != nil {
		return "", []string{fmt.Sprintf("%s: %v", where, err)}
	}
	if spec["fromTemplate"] != nil {
		return "backtest skipped for a fromTemplate rule until it exists", nil
	}
	to := time.Now().UTC()
	body := map[string]any{"rule": withName(k, ch.Name, spec), "from": to.Add(-win).Format(time.RFC3339), "to": to.Format(time.RFC3339)}
	var out struct {
		FiringCount int  `json:"firing_count"`
		Incomplete  bool `json:"incomplete"`
	}
	every, _ := spec["every_s"].(float64)
	if n, isInt := spec["every_s"].(int); isInt {
		every = float64(n)
	}
	for {
		err := c.do(ctx, http.MethodPost, "alert-rules:backtest", body, &out)
		if err == nil {
			break
		}
		short, ok := FitWindow(err, every, win)
		if !ok {
			return "", []string{fmt.Sprintf("%s: %v", where, err)}
		}
		win = short
		body["from"] = to.Add(-win).Format(time.RFC3339)
	}
	// a window the rule's interval cannot hold is shortened, named or not, and the line says so
	if asked, _ := window(ws); win != asked {
		if was := ws; named {
			ws = WindowText(win) + " (shortened from " + was + ": the API's evaluation cap)"
		} else {
			ws = WindowText(win)
		}
	}
	if float64(out.FiringCount) > maxF {
		return "", []string{fmt.Sprintf("%s: would have fired %d times in %s, limit %v: over", where, out.FiringCount, ws, maxF)}
	}
	return fmt.Sprintf("backtest: would have fired %d times in %s, limit %v: ok", out.FiringCount, ws, maxF), nil
}

// RuleBody is the API body of a planned AlertRule, references resolved (F14: `wtctl alerts
// backtest <file>` replays a rule before it exists).
func (c *Client) RuleBody(ch Change) (map[string]any, error) {
	k := ByKind("AlertRule")
	if ch.doc == nil || ch.Kind != k.Name {
		return nil, fmt.Errorf("%s/%s is not an AlertRule manifest", ch.Kind, ch.Name)
	}
	spec, err := c.resolveRefs(k, localSpec(k, ch.doc.Spec), true)
	if err != nil {
		return nil, err
	}
	for _, f := range k.Extras {
		delete(spec, f)
	}
	return withName(k, ch.Name, spec), nil
}

// VerifyReceivers sends a dry-run test through every created or updated receiver (nothing is
// delivered); status_page receivers are never tested.
func (c *Client) VerifyReceivers(ctx context.Context, done []Change) []string {
	var probs []string
	var live map[string]Item
	for _, ch := range done {
		if ch.Kind != "Receiver" || !ch.Changed() || ch.Op == OpDelete || ch.doc == nil || ch.doc.Spec["kind"] == "status_page" {
			continue
		}
		if live == nil {
			var err error
			if live, err = c.List(ctx, ByKind("Receiver")); err != nil {
				return append(probs, "receivers: "+err.Error())
			}
		}
		it, ok := live[ch.Name]
		if !ok {
			probs = append(probs, "Receiver/"+ch.Name+": not found after apply")
			continue
		}
		if err := c.do(ctx, http.MethodPost, "receivers/"+url.PathEscape(it.Ref)+"/test", map[string]any{"dry_run": true}, nil); err != nil {
			probs = append(probs, fmt.Sprintf("Receiver/%s test --dry-run: %v", ch.Name, err))
		}
	}
	return probs
}

// ReadBack lists what a fresh plan still finds different after apply, naming each field.
func ReadBack(plan []Change) []string {
	var probs []string
	for _, ch := range plan {
		if !ch.Changed() {
			continue
		}
		if len(ch.Fields) == 0 {
			probs = append(probs, fmt.Sprintf("%s/%s: still %s after apply", ch.Kind, ch.Name, ch.Op))
		}
		for _, f := range ch.Fields {
			probs = append(probs, fmt.Sprintf("%s/%s: %s", ch.Kind, ch.Name, f))
		}
	}
	return probs
}
