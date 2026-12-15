package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// projectFile is `.watchtower.json`, written by `wtctl init --project`: the repo's project (and
// optionally API URL), so `wtctl deploy mark` from a laptop needs no exported variables.
type projectFile struct {
	Project string `json:"project"`
	API     string `json:"api,omitempty"`
}

// findProjectFile walks up from dir to the first .watchtower.json; a missing file is not an error.
func findProjectFile(dir string) (projectFile, string, error) {
	var pf projectFile
	d, err := filepath.Abs(dir)
	if err != nil {
		return pf, "", err
	}
	for {
		p := filepath.Join(d, ".watchtower.json")
		b, err := os.ReadFile(p)
		if err == nil {
			if err := json.Unmarshal(b, &pf); err != nil {
				return pf, p, fmt.Errorf("%s: %w", p, err)
			}
			return pf, p, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return pf, p, err
		}
		up := filepath.Dir(d)
		if up == d {
			return pf, "", nil
		}
		d = up
	}
}

// resolveDeploy fills api, key and project. Precedence: flags > $WT_DEPLOY_KEY/$WT_PROJECT_ID >
// $WT_API_KEY/$WT_PROJECT set in the shell > .watchtower.json > the stored login (context).
// The context was already exported into unset variables by applyContext; ctxFilled tells them apart.
func resolveDeploy(o *releaseOpts, dir string) error {
	pf, _, err := findProjectFile(dir)
	if err != nil {
		return err
	}
	shell := func(k string) string {
		if ctxFilled[k] {
			return ""
		}
		return os.Getenv(k)
	}
	first := func(vs ...string) string {
		for _, v := range vs {
			if v != "" {
				return v
			}
		}
		return ""
	}
	o.key = first(o.key, os.Getenv("WT_DEPLOY_KEY"), os.Getenv("WT_API_KEY"))
	o.project = first(o.project, os.Getenv("WT_PROJECT_ID"), shell("WT_PROJECT"), pf.Project, os.Getenv("WT_PROJECT"))
	apiShell := shell("WT_API_URL")
	if apiShell == "" {
		apiShell = shell("WT_API")
	}
	o.api = first(o.api, apiShell, pf.API, apiEnv())
	var miss []string
	if o.key == "" {
		miss = append(miss, "an API key (run `wt login`, or set $WT_DEPLOY_KEY, or pass --key)")
	}
	if o.project == "" {
		miss = append(miss, "a project (run `wt init --project <id>` to write .watchtower.json, or set $WT_PROJECT_ID, or pass --project)")
	}
	if o.api == "" {
		miss = append(miss, "an API URL (run `wt login --api <url>`, or set $WT_API_URL, or pass --api)")
	}
	if len(miss) == 0 {
		return nil
	}
	msg := "deploy marker not sent, missing:"
	for _, m := range miss {
		msg += "\n  - " + m
	}
	return errors.New(msg)
}
