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
	"os"
	"strconv"
	"strings"
	"time"
)

// Day-two commands over the /v1 API: issues, conditions, alerts, check-ins. Every one takes
// --json (one JSON object per line for lists, the API object otherwise) and exits non-zero on a
// failed call.

const opsUsage = `usage: wtctl issues ls [--status unresolved] [--query q] [--limit 50] | show <id> | resolve <id> [--in-release v|--next-release] | ignore <id> [--for 24h] [--count n]
       wtctl conditions ls [--kind k] [--state open|closed|all] [--condition-key k] [--owner o] [--severity s] [--attr k=v]... | close <key> [--resolution text] | close-all --key-prefix p [--resolution text]
       wtctl alerts ls [--state firing] [--severity s] [--service s] [--receiver id] | rules   (route_warnings: deleted or disabled receivers) | test <rule> [--receiver id] | backtest <rule|file.yaml> [--window 7d] | route --labels k=v,... | silence <rule> --for 1h --reason text
       wtctl receivers ls | test <name|id> [--dry-run]
       wtctl checkins ls | timeline <name|slug|id> [--hours 24]
       (all take --json and --api --key --project, or $WT_API_URL $WT_TOKEN/$WT_API_KEY $WT_PROJECT; the API defaults to https://watchtowerops.net)`

type apiOpts struct {
	api, key, project string
	json              bool
}

func newAPIFlags(name string, o *apiOpts) *flag.FlagSet {
	fs := newFlagSet(name, flag.ContinueOnError)
	fs.StringVar(&o.api, "api", apiEnv(), "API base URL; default $WT_API_URL")
	fs.StringVar(&o.key, "key", os.Getenv("WT_API_KEY"), "API token; default $WT_TOKEN or $WT_API_KEY")
	fs.StringVar(&o.project, "project", os.Getenv("WT_PROJECT"), "project id; default $WT_PROJECT")
	fs.BoolVar(&o.json, "json", false, "print JSON")
	return fs
}

func (o *apiOpts) base() (string, error) {
	o.api = orDefaultAPI(o.api)
	if o.key == "" || o.project == "" {
		return "", errors.New("--key and --project are required (or $WT_TOKEN, $WT_PROJECT, or wtctl login); --api defaults to $WT_API_URL, then " + defaultAPI)
	}
	return strings.TrimRight(o.api, "/") + "/v1/projects/" + url.PathEscape(o.project), nil
}

// parseSub parses `<sub> [flags] [args]` and returns the positionals and the project base URL.
func parseSub(fs *flag.FlagSet, o *apiOpts, args []string, npos int) ([]string, string, error) {
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return nil, "", err
	}
	if len(pos) != npos {
		return nil, "", errors.New(opsUsage)
	}
	base, err := o.base()
	return pos, base, err
}

// emit prints rows as JSON lines or a table.
func (o *apiOpts) emit(out io.Writer, rows []map[string]any, cols ...string) error {
	f := "table"
	if o.json {
		f = "json"
	}
	return printRows(out, f, rows, cols)
}

// emitOne prints one object as indented JSON (it is the readable form too).
func emitOne(out io.Writer, v any) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// listPages GETs every page of a {data, next_cursor} list.
func listPages(ctx context.Context, u, key string, max int) ([]map[string]any, error) {
	var all []map[string]any
	cursor := ""
	sep := "?"
	if strings.Contains(u, "?") {
		sep = "&"
	}
	for {
		var page struct {
			Data   []map[string]any `json:"data"`
			Cursor *string          `json:"next_cursor"`
		}
		q := u + sep + "limit=" + strconv.Itoa(min(max, 200))
		if cursor != "" {
			q += "&cursor=" + url.QueryEscape(cursor)
		}
		if err := call(ctx, http.MethodGet, q, key, nil, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Data...)
		if page.Cursor == nil || *page.Cursor == "" || len(all) >= max {
			return all, nil
		}
		cursor = *page.Cursor
	}
}

// listAll GETs a {data} list of a route that is not paginated. It sends no ?limit=: such a route
// answers 400 to a parameter it does not know (oncall/who, checkins).
func listAll(ctx context.Context, u, key string) ([]map[string]any, error) {
	var page struct {
		Data []map[string]any `json:"data"`
	}
	err := call(ctx, http.MethodGet, u, key, nil, &page)
	return page.Data, err
}

func issuesMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(opsUsage)
	}
	var o apiOpts
	fs := newAPIFlags("issues "+args[0], &o)
	switch args[0] {
	case "ls", "list":
		status := fs.String("status", "unresolved", "unresolved, resolved, ignored or all")
		query := fs.String("query", "", "search text")
		limit := fs.Int("limit", 50, "rows")
		_, base, err := parseSub(fs, &o, args[1:], 0)
		if err != nil {
			return err
		}
		q := url.Values{}
		if *status != "all" {
			q.Set("status", *status)
		}
		setIf(q, "query", *query)
		rows, err := listPages(ctx, base+"/issues?"+q.Encode(), o.key, *limit)
		if err != nil {
			return err
		}
		return o.emit(out, rows, "id", "status", "level", "times_seen", "last_seen", "title")
	case "show":
		pos, base, err := parseSub(fs, &o, args[1:], 1)
		if err != nil {
			return err
		}
		var v map[string]any
		if err := call(ctx, http.MethodGet, base+"/issues/"+url.PathEscape(pos[0]), o.key, nil, &v); err != nil {
			return err
		}
		return emitOne(out, v)
	case "resolve", "ignore":
		inRel := fs.String("in-release", "", "resolve: resolved in this release")
		next := fs.Bool("next-release", false, "resolve: resolved in the next release")
		dur := fs.Duration("for", 0, "ignore: for this long, then back to unresolved")
		count := fs.Int("count", 0, "ignore: until this many more events")
		pos, base, err := parseSub(fs, &o, args[1:], 1)
		if err != nil {
			return err
		}
		body := map[string]any{"status": "resolved"}
		if args[0] == "resolve" {
			if *inRel != "" {
				body["resolved_in_release"] = *inRel
			}
			if *next {
				body["resolved_in_next_release"] = true
			}
		} else {
			body["status"] = "ignored"
			if *dur > 0 {
				body["ignore_until"] = time.Now().UTC().Add(*dur).Format(time.RFC3339)
			}
			if *count > 0 {
				body["ignore_count"] = *count
			}
		}
		var v map[string]any
		if err := call(ctx, http.MethodPatch, base+"/issues/"+url.PathEscape(pos[0]), o.key, body, &v); err != nil {
			return err
		}
		if o.json {
			return emitOne(out, v)
		}
		_, err = fmt.Fprintf(out, "%s %v\n", pos[0], v["status"])
		return err
	}
	return errors.New(opsUsage)
}

func conditionsMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(opsUsage)
	}
	var o apiOpts
	fs := newAPIFlags("conditions "+args[0], &o)
	switch args[0] {
	case "ls", "list":
		kind := fs.String("kind", "", "condition kind")
		state := fs.String("state", "", "open, closed or all (default all)")
		limit := fs.Int("limit", 200, "rows")
		ckey := fs.String("condition-key", "", "exact condition key")
		owner := fs.String("owner", "", "owner")
		sev := fs.String("severity", "", "severity")
		var attrs repeated
		fs.Var(&attrs, "attr", "k=v attribute filter (repeatable)")
		_, base, err := parseSub(fs, &o, args[1:], 0)
		if err != nil {
			return err
		}
		q := url.Values{}
		setIf(q, "kind", *kind)
		setIf(q, "state", *state)
		setIf(q, "key", *ckey)
		setIf(q, "owner", *owner)
		setIf(q, "severity", *sev)
		if err := attrFilters(q, attrs); err != nil {
			return err
		}
		rows, err := listPages(ctx, base+"/conditions?"+q.Encode(), o.key, *limit)
		if err != nil {
			return err
		}
		return o.emit(out, rows, "key", "kind", "state", "recheck_overdue", "severity", "owner", "occurrences", "opened_at", "expires_at", "message")
	case "close-all":
		prefix := fs.String("key-prefix", "", "close every open condition whose key starts with this (required)")
		res := fs.String("resolution", "", "why they closed (default closed)")
		_, base, err := parseSub(fs, &o, args[1:], 0)
		if err != nil {
			return err
		}
		if *prefix == "" {
			return errors.New("--key-prefix is required: closing every condition is not a bulk close")
		}
		body := map[string]any{"key_prefix": *prefix}
		if *res != "" {
			body["resolution"] = *res
		}
		var v map[string]any
		if err := call(ctx, http.MethodPost, base+"/conditions/close", o.key, body, &v); err != nil {
			return err
		}
		if o.json {
			return emitOne(out, v)
		}
		_, err = fmt.Fprintf(out, "closed %v under %s\n", v["closed"], *prefix)
		return err
	case "close":
		res := fs.String("resolution", "", "why it closed (default closed)")
		pos, base, err := parseSub(fs, &o, args[1:], 1)
		if err != nil {
			return err
		}
		body := map[string]any{}
		if *res != "" {
			body["resolution"] = *res
		}
		var v map[string]any
		if err := call(ctx, http.MethodPost, base+"/conditions/"+url.PathEscape(pos[0])+"/close", o.key, body, &v); err != nil {
			return err
		}
		if o.json {
			return emitOne(out, v)
		}
		_, err = fmt.Fprintln(out, "closed "+pos[0])
		return err
	}
	return errors.New(opsUsage)
}

func checkinsMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == "timeline" {
		return checkinsTimeline(ctx, args[1:], out)
	}
	if len(args) == 0 || (args[0] != "ls" && args[0] != "list") {
		return errors.New(opsUsage)
	}
	var o apiOpts
	fs := newAPIFlags("checkins ls", &o)
	_, base, err := parseSub(fs, &o, args[1:], 0)
	if err != nil {
		return err
	}
	rows, err := listAll(ctx, base+"/checkins", o.key)
	if err != nil {
		return err
	}
	return o.emit(out, rows, "monitor_id", "name", "expect_every_s", "grace_s", "last_status", "last_at", "overdue")
}
