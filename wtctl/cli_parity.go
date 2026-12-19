package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// API parity commands added after 2026-12-15: readiness, agents, hosts, cron timelines, Activity
// events and stats, and the one-call Activity subject erase.

const parityUsage = `usage: wtctl readiness [--service s] [--failing] [--kind app|infra|job|browser] [--include-archived]   (exit 1 when not ready)
       wtctl agents ls | show <id>   (warns on wt.duplicate_of: a standby twin of another agent on the host)
       wtctl hosts ls | show <host>   (host-metrics agents' hosts, with the rules that watch each)
       wtctl checkins timeline <name|slug|id> [--hours 24]
       wtctl activity events [--q text] [--action a] [--account id] [--from t] [--to t] [--cursor-at t] [--total] [--limit 50]
       wtctl activity stats --by action|actor|day|hour|5m|metadata.<key> [--group f] [--distinct account_id] [--q text] [--from t] [--to t]
       wtctl erase activity-subject <id>   (needs erase:activity or admin; legal holds answer legal_hold)`

// remarshal converts a decoded JSON value into a typed one.
func remarshal(from, to any) error {
	b, err := json.Marshal(from)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, to)
}

func readinessMain(ctx context.Context, args []string, out io.Writer) error {
	var o apiOpts
	fs := newAPIFlags("readiness", &o)
	service := fs.String("service", "", "only this service")
	failing := fs.Bool("failing", false, "only services with a failing item")
	kind := fs.String("kind", "", "app, infra, job or browser")
	archived := fs.Bool("include-archived", false, "also check services silent past service_archive_days")
	_, base, err := parseSub(fs, &o, args, 0)
	if err != nil {
		return err
	}
	q := url.Values{}
	setIf(q, "service", *service)
	setIf(q, "kind", *kind)
	if *failing {
		q.Set("only", "failing")
	}
	if *archived {
		q.Set("include_archived", "true")
	}
	var raw map[string]any
	if err := call(ctx, http.MethodGet, base+"/readiness?"+q.Encode(), o.key, nil, &raw); err != nil {
		return err
	}
	var v struct {
		Ready    bool             `json:"ready"`
		Project  []map[string]any `json:"project"`
		Services []struct {
			Service string           `json:"service"`
			Items   []map[string]any `json:"items"`
		} `json:"services"`
	}
	if err := remarshal(raw, &v); err != nil {
		return err
	}
	if o.json {
		err = emitOne(out, raw)
	} else {
		rows := readinessRows("(project)", v.Project)
		for _, s := range v.Services {
			rows = append(rows, readinessRows(s.Service, s.Items)...)
		}
		err = o.emit(out, rows, "service", "id", "status", "detail", "fix")
	}
	if err == nil && !v.Ready {
		err = errors.New("not ready")
	}
	return err
}

func readinessRows(service string, items []map[string]any) []map[string]any {
	rows := make([]map[string]any, 0, len(items))
	for _, it := range items {
		r := map[string]any{"service": service}
		for k, x := range it {
			r[k] = x
		}
		rows = append(rows, r)
	}
	return rows
}

func agentsMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(parityUsage)
	}
	var o apiOpts
	fs := newAPIFlags("agents "+args[0], &o)
	var rows []map[string]any
	switch args[0] {
	case "ls", "list":
		_, base, err := parseSub(fs, &o, args[1:], 0)
		if err != nil {
			return err
		}
		if rows, err = listPages(ctx, base+"/agents", o.key, 10000); err != nil {
			return err
		}
	case "show":
		pos, base, err := parseSub(fs, &o, args[1:], 1)
		if err != nil {
			return err
		}
		var v map[string]any
		if err := call(ctx, http.MethodGet, base+"/agents/"+url.PathEscape(pos[0]), o.key, nil, &v); err != nil {
			return err
		}
		if o.json {
			return emitOne(out, v)
		}
		rows = []map[string]any{v}
	default:
		return errors.New(parityUsage)
	}
	for _, r := range rows {
		if l, ok := r["labels"].(map[string]any); ok && l["wt.duplicate_of"] != nil {
			r["duplicate_of"] = l["wt.duplicate_of"]
		}
	}
	if err := o.emit(out, rows, "id", "hostname", "status", "version", "duplicate_of", "last_seen"); err != nil || o.json {
		return err
	}
	for _, r := range rows {
		if d := r["duplicate_of"]; d != nil {
			if _, err := fmt.Fprintf(out, "warning: agent %v on %v duplicates %v (one host-metrics agent per host and project: stop one)\n", r["id"], r["hostname"], d); err != nil {
				return err
			}
		}
	}
	return nil
}

func hostsMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(parityUsage)
	}
	var o apiOpts
	fs := newAPIFlags("hosts "+args[0], &o)
	switch args[0] {
	case "ls", "list":
		_, base, err := parseSub(fs, &o, args[1:], 0)
		if err != nil {
			return err
		}
		rows, err := listPages(ctx, base+"/hosts", o.key, 10000)
		if err != nil {
			return err
		}
		return o.emit(out, rows, "id", "name")
	case "show":
		pos, base, err := parseSub(fs, &o, args[1:], 1)
		if err != nil {
			return err
		}
		var v map[string]any
		if err := call(ctx, http.MethodGet, base+"/hosts/"+url.PathEscape(pos[0]), o.key, nil, &v); err != nil {
			return err
		}
		return emitOne(out, v)
	}
	return errors.New(parityUsage)
}

// checkinsTimeline is `checkins timeline <ref>`: the cron monitor's runs, missed and late ones.
func checkinsTimeline(ctx context.Context, args []string, out io.Writer) error {
	var o apiOpts
	fs := newAPIFlags("checkins timeline", &o)
	hours := fs.Int("hours", 24, "hours back, 1 to 720")
	pos, base, err := parseSub(fs, &o, args, 1)
	if err != nil {
		return err
	}
	rows, err := listPages(ctx, base+"/checkins", o.key, 5000)
	if err != nil {
		return err
	}
	id := pos[0]
	for _, r := range rows {
		if r["name"] == pos[0] || r["slug"] == pos[0] {
			id, _ = r["monitor_id"].(string)
		}
	}
	var v map[string]any
	u := base + "/cron-monitors/" + url.PathEscape(id) + "/timeline?hours=" + strconv.Itoa(*hours)
	if err := call(ctx, http.MethodGet, u, o.key, nil, &v); err != nil {
		return err
	}
	if o.json {
		return emitOne(out, v)
	}
	var t struct {
		Data []map[string]any `json:"data"`
	}
	if err := remarshal(v, &t); err != nil {
		return err
	}
	if err := o.emit(out, t.Data, "at", "status", "duration_ms", "check_in_id"); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "state %v (bad streak %v, good streak %v)\n", v["state"], v["bad_streak"], v["good_streak"])
	return err
}

// queryFlags binds string flags; flag name -> query param (account -> account_id ...).
func queryFlags(fs *flag.FlagSet, names ...string) func(url.Values) {
	vals := map[string]*string{}
	for _, f := range names {
		vals[f] = fs.String(f, "", f)
	}
	return func(q url.Values) {
		for f, v := range vals {
			setIf(q, strings.NewReplacer("account", "account_id", "actor", "actor_id", "-", "_").Replace(f), *v)
		}
	}
}

// activityEventsMain is `activity events`: the project's Activity log, with cursor_at (start at
// a time) and total.
func activityEventsMain(ctx context.Context, args []string, out io.Writer) error {
	var o apiOpts
	fs := newAPIFlags("activity events", &o)
	set := queryFlags(fs, "q", "action", "account", "actor", "from", "to", "cursor-at", "outcome", "severity", "order")
	total := fs.Bool("total", false, "also print the matching total (exact up to 100,000)")
	limit := fs.Int("limit", 50, "rows (max 200)")
	_, base, err := parseSub(fs, &o, args, 0)
	if err != nil {
		return err
	}
	q := url.Values{"limit": {strconv.Itoa(min(*limit, 200))}}
	set(q)
	if *total {
		q.Set("total", "true")
	}
	var page map[string]any
	if err := call(ctx, http.MethodGet, base+"/activity/events?"+q.Encode(), o.key, nil, &page); err != nil {
		return err
	}
	if o.json {
		return emitOne(out, page)
	}
	var p struct {
		Data []map[string]any `json:"data"`
	}
	if err := remarshal(page, &p); err != nil {
		return err
	}
	if err := o.emit(out, p.Data, "occurred_at", "action", "account_id", "outcome", "id"); err != nil {
		return err
	}
	if *total {
		_, err = fmt.Fprintf(out, "total %v (exact %v)\n", page["total"], page["total_exact"])
	}
	return err
}

// activityStatsMain is `activity stats`: counts by a field, a time bucket or metadata.<key>.
func activityStatsMain(ctx context.Context, args []string, out io.Writer) error {
	var o apiOpts
	fs := newAPIFlags("activity stats", &o)
	by := fs.String("by", "", "action, actor, account, target_type, outcome, severity, day, hour, 5m or metadata.<key>")
	distinct := fs.String("distinct", "", "account_id or actor_id: one exact distinct count")
	set := queryFlags(fs, "group", "q", "action", "account", "actor", "from", "to", "outcome", "severity")
	_, base, err := parseSub(fs, &o, args, 0)
	if err != nil {
		return err
	}
	if *by == "" && *distinct == "" {
		return errors.New("--by (or --distinct) is required, e.g. --by metadata.plan")
	}
	q := url.Values{}
	setIf(q, "by", *by)
	setIf(q, "distinct", *distinct)
	set(q)
	var page struct {
		Data []map[string]any `json:"data"`
	}
	if err := call(ctx, http.MethodGet, base+"/activity/stats?"+q.Encode(), o.key, nil, &page); err != nil {
		return err
	}
	return o.emit(out, page.Data, "key", "value")
}

// eraseActivitySubject forgets one Activity subject (account and actor) in one call.
func eraseActivitySubject(ctx context.Context, args []string, out io.Writer) error {
	var o apiOpts
	fs := newAPIFlags("erase activity-subject", &o)
	pos, base, err := parseSub(fs, &o, args, 1)
	if err != nil {
		return err
	}
	var v map[string]any
	if err := call(ctx, http.MethodPost, base+"/activity/subjects/"+url.PathEscape(pos[0])+"/erase", o.key, map[string]any{}, &v); err != nil {
		return err
	}
	if o.json {
		return emitOne(out, v)
	}
	_, err = fmt.Fprintf(out, "account %v, actor %v, %v session(s) revoked; certificate: GET .../activity/erasures/%v/certificate\n",
		v["account"], v["actor"], v["sessions_revoked"], v["job_id"])
	return err
}

// attrFilters turns repeated k=v flags into attr.k=v query params.
func attrFilters(q url.Values, attrs repeated) error {
	for _, a := range attrs {
		k, v, ok := strings.Cut(a, "=")
		if !ok || k == "" {
			return fmt.Errorf("--attr %q: want key=value", a)
		}
		q.Add("attr."+k, v)
	}
	return nil
}
