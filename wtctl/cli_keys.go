package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const keysUsage = `usage: wtctl keys ls
       wtctl keys create <name> --scope ingest:logs,ingest:traces --write-env <file> [--env production] [--env-var WT_INGEST_KEY]
         (check-ins: wtctl keys create cron --scope ingest:checkins --write-env .env; scopes: ingest:{logs,traces,metrics,
          errors,checkins,profiles,rum,alerts,feedback,activity}, agent:fleet, probes:read, {read,test,erase}:activity)
       wtctl keys rotate <name|id> --write-env <file> [--env-var WT_INGEST_KEY]
       wtctl erase user --value <id> [--subject-key user.id] [--signals logs,traces,errors] [--reason text] [--preview]
       (keys are the project's credentials, always bound to --project; the secret goes only to --write-env, 0600)`

// keysMain is `wtctl keys`: the project's credentials. A new secret is written to --write-env and
// never printed; without --write-env, create refuses (rotate always needs it).
func keysMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(keysUsage)
	}
	if a := args[0]; a == "-h" || a == "--help" || a == "help" {
		_, err := fmt.Fprintln(out, keysUsage)
		return err
	}
	var o apiOpts
	fs := newAPIFlags("keys "+args[0], &o)
	envFile := fs.String("write-env", "", "env file the secret is written to (created 0600)")
	envVar := fs.String("env-var", "WT_INGEST_KEY", "variable name in --write-env")
	switch args[0] {
	case "ls", "list":
		_, base, err := keySub(fs, &o, args[1:], 0)
		if err != nil {
			return err
		}
		rows, err := listPages(ctx, base+"/credentials", o.key, 1000)
		if err != nil {
			return err
		}
		return o.emit(out, rows, "id", "name", "prefix", "scopes", "last_used_at", "revoked_at")
	case "create":
		scope := fs.String("scope", "", "comma-separated scopes, e.g. ingest:logs,ingest:checkins (required)")
		fs.StringVar(scope, "scopes", "", "same as --scope")
		env := fs.String("env", "production", "environment name or id")
		bind := fs.Bool("bind-project", true, "a project credential is always bound to --project; false is refused")
		pos, base, err := keySub(fs, &o, args[1:], 1)
		if err != nil {
			return err
		}
		if !*bind {
			return errors.New("--bind-project=false: keys create makes project credentials only; mint org keys in Settings")
		}
		if *scope == "" || *envFile == "" {
			return errors.New("--scope and --write-env are required (the secret is never printed)\n" + keysUsage)
		}
		envID, err := findEnvID(ctx, base, o.key, *env)
		if err != nil {
			return err
		}
		body := map[string]any{"name": pos[0], "env_id": envID, "scopes": strings.Split(*scope, ",")}
		var v map[string]any
		if err := call(ctx, http.MethodPost, base+"/credentials", o.key, body, &v); err != nil {
			return err
		}
		return saveSecret(out, o.json, v, *envFile, *envVar)
	case "rotate":
		pos, base, err := keySub(fs, &o, args[1:], 1)
		if err != nil {
			return err
		}
		if *envFile == "" {
			return errors.New("--write-env <file> is required (the secret is never printed)")
		}
		rows, err := listPages(ctx, base+"/credentials", o.key, 1000)
		if err != nil {
			return err
		}
		id := ""
		for _, r := range rows {
			if r["revoked_at"] == nil && (r["id"] == pos[0] || r["name"] == pos[0]) {
				id, _ = r["id"].(string)
			}
		}
		if id == "" {
			return fmt.Errorf("no active key %q", pos[0])
		}
		var v map[string]any
		if err := call(ctx, http.MethodPost, base+"/credentials/"+url.PathEscape(id)+"/rotate", o.key, nil, &v); err != nil {
			return err
		}
		return saveSecret(out, o.json, v, *envFile, *envVar)
	}
	return errors.New(keysUsage)
}

// keySub is parseSub with keys' own usage for a wrong number of names.
func keySub(fs *flag.FlagSet, o *apiOpts, args []string, npos int) ([]string, string, error) {
	pos, base, err := parseSub(fs, o, args, npos)
	if err != nil && err.Error() == opsUsage {
		err = errors.New(keysUsage)
	}
	return pos, base, err
}

// saveSecret writes the response's one-time token into the env file and prints the key without it.
func saveSecret(out io.Writer, asJSON bool, v map[string]any, file, name string) error {
	tok, _ := v["token"].(string)
	if tok == "" {
		tok, _ = v["secret"].(string)
	}
	delete(v, "token")
	delete(v, "secret")
	if tok == "" {
		return errors.New("the API returned no secret")
	}
	env, err := readEnvFile(file)
	if err != nil {
		return err
	}
	env[name] = tok
	if err := writeEnvFile(file, env); err != nil {
		return fmt.Errorf("writing %s: %w (the key was created: rotate it again once the file is writable)", file, err)
	}
	if asJSON {
		v["written_to"] = file
		return emitOne(out, v)
	}
	_, err = fmt.Fprintf(out, "%v (%v): secret written to %s as %s\n", v["name"], v["prefix"], file, name)
	return err
}

// eraseMain is `wtctl erase user`: a GDPR erasure through POST /deletions (--preview only counts).
func eraseMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == "activity-subject" {
		return eraseActivitySubject(ctx, args[1:], out)
	}
	if len(args) == 0 || args[0] != "user" {
		return errors.New(keysUsage)
	}
	var o apiOpts
	fs := newAPIFlags("erase user", &o)
	key := fs.String("subject-key", "user.id", "attribute holding the user id") // --key is the API token
	value := fs.String("value", "", "the user's id (required)")
	signals := fs.String("signals", "logs,traces,errors", "any of logs,traces,errors,rum,replay,profiles")
	reason := fs.String("reason", "user erasure request (wtctl)", "recorded on the request")
	preview := fs.Bool("preview", false, "count the matching rows and delete nothing")
	_, base, err := parseSub(fs, &o, args[1:], 0)
	if err != nil {
		return err
	}
	if *value == "" {
		return errors.New("--value is required")
	}
	body := map[string]any{"kind": "user", "subject": map[string]string{"key": *key, "value": *value},
		"signals": strings.Split(*signals, ","), "reason": *reason, "preview": *preview,
		"from": "1970-01-01T00:00:00Z", "to": time.Now().UTC().Add(time.Hour).Format(time.RFC3339)}
	var v map[string]any
	if err := call(ctx, http.MethodPost, base+"/deletions", o.key, body, &v); err != nil {
		return err
	}
	if o.json {
		return emitOne(out, v)
	}
	if *preview {
		_, err = fmt.Fprintf(out, "would erase %v (nothing deleted)\n", v["preview_count_by_signal"])
		return err
	}
	_, err = fmt.Fprintf(out, "erasure %v: %v\n", v["id"], v["state"])
	return err
}
