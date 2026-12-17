package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

// apiAttrs is the attr= query values: key=value becomes key:eq:value; --logger becomes a
// logger.name filter (contains its longest literal run when it has a *, refined by match).
func (o *queryOpts) apiAttrs() []string {
	var out []string
	for _, a := range o.attrs {
		if k, v, ok := strings.Cut(a, "="); ok && !strings.Contains(k, ":") {
			a = k + ":eq:" + v
		}
		out = append(out, a)
	}
	if o.logger != "" {
		if !strings.Contains(o.logger, "*") {
			out = append(out, "logger.name:eq:"+o.logger)
		} else if lit := longestLiteral(o.logger); lit != "" {
			out = append(out, "logger.name:contains:"+lit)
		}
	}
	return out
}

func longestLiteral(glob string) (best string) {
	for _, p := range strings.Split(glob, "*") {
		if len(p) > len(best) {
			best = p
		}
	}
	return best
}

// match applies --attr and --logger to one log row on the client: the live tail has no attr
// parameter, and a logger glob is only approximated by the server.
func (o *queryOpts) match(r map[string]any) bool {
	attrs, _ := r["attrs"].(map[string]any)
	get := func(k string) (string, bool) {
		v, ok := attrs[k]
		if !ok {
			return "", false
		}
		return fmt.Sprint(v), true
	}
	if o.logger != "" {
		v, _ := get("logger.name")
		if ok, _ := path.Match(o.logger, v); !ok {
			return false
		}
	}
	for _, a := range o.apiAttrs() {
		parts := strings.SplitN(a, ":", 3)
		if len(parts) < 2 {
			continue
		}
		v, has := get(parts[0])
		want := ""
		if len(parts) == 3 {
			want = parts[2]
		}
		switch parts[1] {
		case "eq":
			if !has || v != want {
				return false
			}
		case "neq":
			if has && v == want {
				return false
			}
		case "contains":
			if !strings.Contains(v, want) {
				return false
			}
		case "exists":
			if !has {
				return false
			}
		}
	}
	return true
}

// logsSearchAgg is `wtctl logs search 'text'` (the query logs table) and `wtctl logs agg --field f`.
func logsSearchAgg(ctx context.Context, args []string, out io.Writer) error {
	if args[0] == "search" {
		return queryMain(ctx, append([]string{"logs"}, args[1:]...), out)
	}
	var o queryOpts
	fs := flag.NewFlagSet("logs agg", flag.ContinueOnError)
	field := fs.String("field", "", "field or attribute to count, e.g. logger.name, service, severity_text (required)")
	top := fs.Int("top", 20, "most common values")
	o.flags(fs, 0)
	if _, err := parseInterleaved(fs, args[1:]); err != nil {
		return err
	}
	base, err := o.base()
	if err != nil {
		return err
	}
	if *field == "" {
		return errors.New("--field is required\n" + queryUsage)
	}
	q := url.Values{"field": {*field}, "top_n": {strconv.Itoa(*top)}, "from": {time.Now().UTC().Add(-o.since).Format(time.RFC3339)}}
	setIf(q, "text", o.text)
	setIf(q, "services", o.services)
	setIf(q, "severities", o.severities)
	for _, a := range o.apiAttrs() {
		q.Add("attr", a)
	}
	var r struct {
		Top   []map[string]any `json:"top"`
		Other int64            `json:"other"`
		Total int64            `json:"total"`
	}
	if err := call(ctx, http.MethodGet, base+"/logs/aggregate?"+q.Encode(), o.key, nil, &r); err != nil {
		return err
	}
	if o.output == "json" {
		return printRows(out, "json", r.Top, nil)
	}
	if err := printRows(out, "table", r.Top, []string{"value", "count"}); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "(other %d, total %d)\n", r.Other, r.Total)
	return err
}

// queryText is `wtctl query '<sql or kql>'`: SELECT/WITH go to /query/sql, anything else to
// /query/search in --lang (kql by default).
func queryText(ctx context.Context, args []string, out io.Writer) error {
	var o queryOpts
	fs := flag.NewFlagSet("query", flag.ContinueOnError)
	lang := fs.String("lang", "", "sql, kql, lucene or pipe; default sql for SELECT/WITH, else kql")
	dataset := fs.String("dataset", "", "search: dataset (logs, spans, ...)")
	o.flags(fs, 1000)
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New(queryUsage)
	}
	base, err := o.base()
	if err != nil {
		return err
	}
	if *lang == "" {
		*lang = "kql"
		if w := strings.ToLower(strings.Fields(pos[0] + " x")[0]); w == "select" || w == "with" {
			*lang = "sql"
		}
	}
	now := time.Now().UTC()
	from, to := now.Add(-o.since).Format(time.RFC3339), now.Format(time.RFC3339)
	var r struct {
		Columns []string `json:"columns"`
		Data    [][]any  `json:"data"`
	}
	if *lang == "sql" {
		err = call(ctx, http.MethodPost, base+"/query/sql", o.key, map[string]any{"sql": pos[0], "from": from, "to": to, "max_rows": o.limit}, &r)
	} else {
		body := map[string]any{"language": *lang, "q": pos[0], "from": from, "to": to}
		if *dataset != "" {
			body["dataset"] = *dataset
		}
		err = call(ctx, http.MethodPost, base+"/query/search", o.key, body, &r)
	}
	if err != nil {
		return err
	}
	rows := make([]map[string]any, len(r.Data))
	for i, row := range r.Data {
		rows[i] = map[string]any{}
		for j, c := range r.Columns {
			if j < len(row) {
				rows[i][c] = row[j]
			}
		}
	}
	return printRows(out, o.output, rows, r.Columns)
}
