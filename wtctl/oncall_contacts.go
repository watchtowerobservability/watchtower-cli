package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const oncallUsage = `usage: wtctl oncall who [--policy <name>]   (who a page reaches now, by which contacts, which are disabled)
       wtctl oncall contacts enable <receiver id>   (turn a disabled contact:<kind> receiver back on)`

// oncallMain is `wtctl oncall who | contacts enable <id>` (Crossly F4).
func oncallMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(oncallUsage)
	}
	var o apiOpts
	fs := newAPIFlags("oncall "+args[0], &o)
	switch args[0] {
	case "who":
		policy := fs.String("policy", "", "only this escalation policy (by name)")
		_, base, err := parseSub(fs, &o, args[1:], 0)
		if err != nil {
			return err
		}
		rows, err := listAll(ctx, base+"/oncall/who", o.key)
		if err != nil {
			return err
		}
		return o.emit(out, whoRows(rows, *policy), "policy", "user", "reachable", "via", "disabled")
	case "contacts":
		if len(args) < 2 || args[1] != "enable" {
			return errors.New(oncallUsage)
		}
		pos, base, err := parseSub(fs, &o, args[2:], 1)
		if err != nil {
			return err
		}
		var v map[string]any
		if err := call(ctx, http.MethodPost, base+"/oncall/contacts/"+url.PathEscape(pos[0])+"/enable", o.key, nil, &v); err != nil {
			return err
		}
		if o.json {
			return emitOne(out, v)
		}
		_, err = fmt.Fprintf(out, "enabled %v (%v)\n", v["name"], v["id"])
		return err
	}
	return errors.New(oncallUsage)
}

// whoRows keeps the rows of `policy` (all when empty) and joins the list columns for a table,
// `-` for an empty one.
func whoRows(rows []map[string]any, policy string) []map[string]any {
	var out []map[string]any
	for _, r := range rows {
		if policy != "" && r["policy"] != policy {
			continue
		}
		c := map[string]any{}
		for k, v := range r {
			c[k] = v
		}
		// the person, not only the user id, when the API names them
		name, _ := r["user_name"].(string)
		if email, _ := r["user_email"].(string); email != "" && name != "" {
			c["user"] = name + " <" + email + ">"
		} else if name+email != "" {
			c["user"] = name + email
		}
		for _, k := range []string{"via", "disabled"} {
			var s []string
			if l, ok := r[k].([]any); ok {
				for _, x := range l {
					s = append(s, fmt.Sprint(x))
				}
			}
			c[k] = "-"
			if len(s) > 0 {
				c[k] = strings.Join(s, ", ")
			}
		}
		out = append(out, c)
	}
	return out
}
