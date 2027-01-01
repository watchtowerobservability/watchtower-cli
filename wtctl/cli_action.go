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
	"strings"
)

const actionUsage = `usage: wtctl action create <name> (--monitor <mon_id> | --alert-rule <rul_id>) (--preset <name> [--param k=v]... | --url <url> [--method POST] [--header k=v]... [--body text])
                          [--token-env ENVVAR] [--secret-header NAME=ENVVAR]... [--cooldown s] [--max-attempts n] [--min-locations n] [--deploy-quiet s] [--dry-run]
       wtctl action list [--monitor <mon_id>] [--alert-rule <rul_id>]
       wtctl action get <id> | delete <id> | runs <id> | presets
       wtctl action test <id> [--send]   (default: shows the call it would make, sends nothing; --send really calls it once now)
       secrets are read from the environment variables you name, never from flag values; a value may be a wt+secret://<store>/<path>#<key> reference
       (all take --json and --api --key --project, or $WT_API_URL $WT_TOKEN/$WT_API_KEY $WT_PROJECT)`

// actionMain is `wtctl action create|list|get|delete|test|runs|presets`: recovery actions, the call a
// monitor or alert rule fires to heal what it watches (a redeploy, a restart).
func actionMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(actionUsage)
	}
	var o apiOpts
	fs := newAPIFlags("action "+args[0], &o)
	switch args[0] {
	case "create":
		return actionCreate(ctx, fs, &o, args[1:], out)
	case "list", "ls":
		monitor := fs.String("monitor", "", "only the actions of this monitor id")
		rule := fs.String("alert-rule", "", "only the actions of this alert rule id")
		_, base, err := actionSub(fs, &o, args[1:], 0)
		if err != nil {
			return err
		}
		q := url.Values{}
		if *monitor != "" {
			q.Set("monitor", *monitor)
		}
		if *rule != "" {
			q.Set("alert_rule", *rule)
		}
		u := base + "/actions"
		if len(q) > 0 {
			u += "?" + q.Encode()
		}
		rows, err := listPages(ctx, u, o.key, 1000)
		if err != nil {
			return err
		}
		return o.emit(out, rows, "id", "name", "monitor_id", "rule_id", "preset", "enabled", "dry_run", "last_run_at")
	case "get", "delete":
		pos, base, err := actionSub(fs, &o, args[1:], 1)
		if err != nil {
			return err
		}
		u := base + "/actions/" + url.PathEscape(pos[0])
		if args[0] == "delete" {
			if err := call(ctx, http.MethodDelete, u, o.key, nil, nil); err != nil {
				return err
			}
			_, err = fmt.Fprintln(out, "deleted "+pos[0])
			return err
		}
		var v map[string]any
		if err := call(ctx, http.MethodGet, u, o.key, nil, &v); err != nil {
			return err
		}
		return emitOne(out, v)
	case "runs":
		pos, base, err := actionSub(fs, &o, args[1:], 1)
		if err != nil {
			return err
		}
		rows, err := listPages(ctx, base+"/actions/"+url.PathEscape(pos[0])+"/runs", o.key, 1000)
		if err != nil {
			return err
		}
		return o.emit(out, rows, "id", "alert_id", "attempt", "outcome", "reason", "status", "elapsed_ms", "recovered_s", "started_at")
	case "presets":
		_, base, err := actionSub(fs, &o, args[1:], 0)
		if err != nil {
			return err
		}
		var page struct {
			Data []map[string]any `json:"data"`
		}
		if err := call(ctx, http.MethodGet, base+"/action-presets", o.key, nil, &page); err != nil {
			return err
		}
		return o.emit(out, page.Data, "name", "method", "endpoint", "description")
	case "test":
		send := fs.Bool("send", false, "really call the endpoint once now (ignores cooldown and maintenance)")
		pos, base, err := actionSub(fs, &o, args[1:], 1)
		if err != nil {
			return err
		}
		var v map[string]any
		if err := call(ctx, http.MethodPost, base+"/actions/"+url.PathEscape(pos[0])+"/test", o.key, map[string]any{"send": *send}, &v); err != nil {
			return err
		}
		if o.json {
			return emitOne(out, v)
		}
		_, err = fmt.Fprintln(out, actionTestText(v))
		if err == nil && v["error"] != nil && v["error"] != "" {
			err = fmt.Errorf("action call failed: %v", v["error"])
		}
		return err
	}
	return errors.New(actionUsage)
}

func actionSub(fs *flag.FlagSet, o *apiOpts, args []string, npos int) ([]string, string, error) {
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return nil, "", err
	}
	if len(pos) != npos {
		return nil, "", errors.New(actionUsage)
	}
	base, err := o.base()
	return pos, base, err
}

// kvFlags turns repeated k=v values into a map; sep names the part after the key in the error.
func kvFlags(list []string, what string) (map[string]string, error) {
	m := map[string]string{}
	for _, kv := range list {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("%s %q: want NAME=value", what, kv)
		}
		m[k] = v
	}
	return m, nil
}

// envSecret reads a secret from the environment variable the flag names; the value never appears on a command line.
func envSecret(name string) (string, error) {
	v := os.Getenv(name)
	if v == "" {
		return "", fmt.Errorf("environment variable %s is empty or not set", name)
	}
	return v, nil
}

// actionBody builds the create request from the flags.
func actionBody(name string, fs *flag.FlagSet, f *actionFlags) (map[string]any, error) {
	if (f.monitor == "") == (f.rule == "") {
		return nil, errors.New("pass exactly one of --monitor or --alert-rule")
	}
	if (f.preset == "") == (f.url == "") {
		return nil, errors.New("pass exactly one of --preset or --url")
	}
	body := map[string]any{"name": name}
	if f.monitor != "" {
		body["monitor_id"] = f.monitor
	} else {
		body["rule_id"] = f.rule
	}
	if f.preset != "" {
		params, err := kvFlags(f.params, "--param")
		if err != nil {
			return nil, err
		}
		body["preset"], body["params"] = f.preset, params
	} else {
		body["url"] = f.url
		if f.method != "" {
			body["method"] = f.method
		}
	}
	if len(f.headers) > 0 {
		h, err := kvFlags(f.headers, "--header")
		if err != nil {
			return nil, err
		}
		body["headers"] = h
	}
	if f.body != "" {
		body["body"] = f.body
	}
	secrets := map[string]string{}
	if f.tokenEnv != "" {
		v, err := envSecret(f.tokenEnv)
		if err != nil {
			return nil, err
		}
		secrets["token"] = v
	}
	hdr, err := kvFlags(f.secretHeaders, "--secret-header")
	if err != nil {
		return nil, err
	}
	for h, env := range hdr {
		v, err := envSecret(env)
		if err != nil {
			return nil, err
		}
		secrets[h] = v
	}
	if len(secrets) > 0 {
		body["secrets"] = secrets
	}
	fs.Visit(func(fl *flag.Flag) { // only what was asked for: the server owns the defaults
		switch fl.Name {
		case "cooldown":
			body["cooldown_s"] = f.cooldown
		case "max-attempts":
			body["max_attempts"] = f.maxAttempts
		case "min-locations":
			body["min_locations"] = f.minLocations
		case "deploy-quiet":
			body["deploy_quiet_s"] = f.deployQuiet
		case "dry-run":
			body["dry_run"] = f.dryRun
		}
	})
	return body, nil
}

type actionFlags struct {
	monitor, rule, preset, url, method, body, tokenEnv string
	params, headers, secretHeaders                     repeated
	cooldown, maxAttempts, minLocations, deployQuiet   int
	dryRun                                             bool
}

func actionCreate(ctx context.Context, fs *flag.FlagSet, o *apiOpts, args []string, out io.Writer) error {
	var f actionFlags
	fs.StringVar(&f.monitor, "monitor", "", "the monitor id the action fires for")
	fs.StringVar(&f.rule, "alert-rule", "", "the alert rule id the action fires for")
	fs.StringVar(&f.preset, "preset", "", "a preset (see `wtctl action presets`)")
	fs.Var(&f.params, "param", "preset parameter k=v (repeat)")
	fs.StringVar(&f.tokenEnv, "token-env", "", "NAME of the environment variable that holds the preset's auth token")
	fs.Var(&f.secretHeaders, "secret-header", "HEADER=ENVVAR: send the value of $ENVVAR as header HEADER (repeat)")
	fs.StringVar(&f.url, "url", "", "custom action: the URL to call")
	fs.StringVar(&f.method, "method", "", "custom action: the HTTP method (default POST)")
	fs.Var(&f.headers, "header", "custom action: public header k=v (repeat)")
	fs.StringVar(&f.body, "body", "", "custom action: request body")
	fs.IntVar(&f.cooldown, "cooldown", 600, "seconds between two calls (30..86400)")
	fs.IntVar(&f.maxAttempts, "max-attempts", 2, "calls per incident before escalating (1..10)")
	fs.IntVar(&f.minLocations, "min-locations", 2, "failing locations needed before it fires (1..20)")
	fs.IntVar(&f.deployQuiet, "deploy-quiet", 600, "seconds a deploy of the same service suppresses it (0..86400)")
	fs.BoolVar(&f.dryRun, "dry-run", false, "record what would be called, call nothing")
	pos, base, err := actionSub(fs, o, args, 1)
	if err != nil {
		return err
	}
	body, err := actionBody(pos[0], fs, &f)
	if err != nil {
		return err
	}
	var v map[string]any
	if err := call(ctx, http.MethodPost, base+"/actions", o.key, body, &v); err != nil {
		return err
	}
	return emitOne(out, v)
}

// actionTestText is what `action test` prints: the call (url already redacted by the server), then the outcome.
func actionTestText(v map[string]any) string {
	req, _ := v["request"].(map[string]any)
	var names []string
	for _, h := range anyList(req["header_names"]) {
		names = append(names, fmt.Sprint(h))
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%v %v\n  headers: %s\n  body: %v bytes\n", req["method"], req["url"], strings.Join(names, ", "), req["body_bytes"])
	if v["sent"] != true {
		sb.WriteString("dry call: nothing was sent")
		return sb.String()
	}
	fmt.Fprintf(&sb, "sent: status %v, %v ms", v["status"], v["elapsed_ms"])
	if e, _ := v["error"].(string); e != "" {
		sb.WriteString(", error: " + e)
	}
	return sb.String()
}

func anyList(v any) []any { l, _ := v.([]any); return l }
