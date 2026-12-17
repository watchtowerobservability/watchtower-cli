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
	"time"
)

// ciSHAEnv are the commit variables CI systems export, first match wins.
var ciSHAEnv = []string{"GITHUB_SHA", "CI_COMMIT_SHA", "BUILDKITE_COMMIT", "CIRCLE_SHA1", "BITBUCKET_COMMIT", "GIT_COMMIT", "DRONE_COMMIT_SHA"}

func ciSource() string {
	switch {
	case os.Getenv("GITHUB_ACTIONS") != "":
		return "github-actions"
	case os.Getenv("GITLAB_CI") != "":
		return "gitlab-ci"
	case os.Getenv("BUILDKITE") != "":
		return "buildkite"
	case os.Getenv("CIRCLECI") != "":
		return "circleci"
	}
	return "wtctl"
}

// deployUsage: Coolify exposes the commit as SOURCE_COMMIT (`--sha "$SOURCE_COMMIT"`).
const deployUsage = "usage: wtctl deploy [mark] --services a,b,c|--service s [--env production] [--release|--sha|--version <sha>] [--committed-at <RFC 3339>] [--status succeeded|failed|started] [--dir .] [--optional] [--api url --key key --project prj]"

// deployMain is `wtctl deploy`: ensure the release for a commit (with its commit info) exists and
// record one deployment per service. Both calls are idempotent, so a CI retry is safe.
func deployMain(ctx context.Context, args []string, out io.Writer) error {
	const usage = deployUsage
	if len(args) > 0 && args[0] == "mark" {
		args = args[1:]
	}
	var o releaseOpts
	var services, envName, status string
	var optional bool
	fs := flag.NewFlagSet("deploy", flag.ContinueOnError)
	fs.StringVar(&o.api, "api", "", "API base URL; default $WT_API_URL, .watchtower.json, then the stored login")
	fs.StringVar(&o.key, "key", "", "API key; default $WT_DEPLOY_KEY, $WT_API_KEY, then the stored login")
	fs.StringVar(&o.project, "project", "", "project id; default $WT_PROJECT_ID, $WT_PROJECT, .watchtower.json, then the stored login")
	fs.BoolVar(&optional, "optional", false, "when credentials are missing, warn and exit 0 instead of failing")
	fs.StringVar(&o.version, "release", "", "release version; default the CI commit sha, else git HEAD")
	fs.StringVar(&o.version, "sha", "", "alias of --release")
	fs.StringVar(&o.version, "version", "", "alias of --release")
	fs.StringVar(&services, "service", "", "alias of --services")
	committedAt := fs.String("committed-at", "", "commit time (RFC 3339) of --release, recorded on the release when git cannot tell")
	fs.StringVar(&o.dir, "dir", ".", "git repository")
	fs.StringVar(&services, "services", "", "comma-separated services shipped; default the project's app and job services seen in the environment")
	fs.StringVar(&envName, "env", "production", "environment name or id")
	fs.StringVar(&status, "status", "succeeded", "started, succeeded or failed")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w\n%s", err, usage)
	}
	var svcs []string
	for _, s := range strings.Split(services, ",") {
		if s = strings.TrimSpace(s); s != "" {
			svcs = append(svcs, s)
		}
	}
	if err := resolveDeploy(&o, o.dir); err != nil {
		if optional {
			fmt.Fprintln(os.Stderr, "wtctl: WARNING: "+err.Error()+"\n(--optional: exiting 0)")
			return nil
		}
		return err
	}
	if o.version == "" {
		for _, e := range ciSHAEnv {
			if o.version = os.Getenv(e); o.version != "" {
				break
			}
		}
	}
	if o.version == "" {
		sha, err := git(ctx, o.dir, "rev-parse", "HEAD")
		if err != nil {
			return errors.New("no --release and no commit sha from CI env or git: " + err.Error())
		}
		o.version = strings.TrimSpace(sha)
	}
	base := strings.TrimRight(o.api, "/") + "/v1/projects/" + url.PathEscape(o.project)
	rel := map[string]any{"version": o.version}
	if cs, err := gitCommits(ctx, o.dir, o.version); err == nil && len(cs) > 0 && strings.HasPrefix(cs[0].SHA, o.version[:min(7, len(o.version))]) {
		rel["commits"] = cs[:1]
		fmt.Fprintf(out, "commit %.10s %s <%s>\n", cs[0].SHA, cs[0].Message, cs[0].AuthorEmail)
	}
	if *committedAt != "" {
		if _, err := time.Parse(time.RFC3339, *committedAt); err != nil {
			return fmt.Errorf("--committed-at: %w", err)
		}
		rel["commits"] = []map[string]string{{"sha": o.version, "timestamp": *committedAt}}
	}
	if ref := firstEnv("GITHUB_REF_NAME", "CI_COMMIT_REF_NAME", "BUILDKITE_BRANCH", "CIRCLE_BRANCH"); ref != "" {
		rel["ref"] = ref
	}
	if err := call(ctx, http.MethodPost, base+"/releases", o.key, rel, nil); err != nil {
		return fmt.Errorf("release %s: %w", o.version, err)
	}
	envID, err := findEnvID(ctx, base, o.key, envName)
	if err != nil {
		return err
	}
	if len(svcs) == 0 {
		if svcs, err = projectServices(ctx, base, o.key, envID); err != nil {
			return fmt.Errorf("listing the project's services: %w", err)
		}
		if len(svcs) == 0 {
			return errors.New(usage + "\nno services seen in " + envName + " yet: pass --services")
		}
	}
	for _, s := range svcs {
		dep := map[string]any{"version": o.version, "env_id": envID, "service": s, "status": status,
			"source": ciSource(), "external_id": o.version + "/" + s + "/" + envID}
		if err := call(ctx, http.MethodPost, base+"/deployments", o.key, dep, nil); err != nil {
			return fmt.Errorf("deployment of %s: %w", s, err)
		}
		fmt.Fprintf(out, "deployed %s@%.10s to %s (%s)\n", s, o.version, envName, status)
	}
	fmt.Fprintln(out, "release: "+releaseURL(o.api, o.project, o.version))
	return nil
}

// releaseURL is the web app's Releases page with this release picked (impact and deployment health).
// The console serves the web app on the API's origin; $WT_WEB_URL overrides it.
func releaseURL(api, project, version string) string {
	web := os.Getenv("WT_WEB_URL")
	if web == "" {
		web = api
	}
	return strings.TrimRight(web, "/") + "/releases?project=" + url.QueryEscape(project) + "&release=" + url.QueryEscape(version)
}

// projectServices lists the app and job services seen in the environment (infra and CI
// services are not deployed by a release).
func projectServices(ctx context.Context, base, key, envID string) ([]string, error) {
	var names []string
	cursor := ""
	for {
		var page struct {
			Data []struct {
				Service string `json:"service"`
				Kind    string `json:"kind"`
			} `json:"data"`
			Next *string `json:"next_cursor"`
		}
		u := base + "/services?limit=200&env_id=" + url.QueryEscape(envID)
		if cursor != "" {
			u += "&cursor=" + url.QueryEscape(cursor)
		}
		if err := call(ctx, http.MethodGet, u, key, nil, &page); err != nil {
			return nil, err
		}
		for _, s := range page.Data {
			if s.Kind != "infra" && s.Kind != "ci" && s.Service != "" {
				names = append(names, s.Service)
			}
		}
		if page.Next == nil || *page.Next == "" {
			return names, nil
		}
		cursor = *page.Next
	}
}

func findEnvID(ctx context.Context, base, key, name string) (string, error) {
	var envs struct{ Data []struct{ ID, Name string } }
	if err := call(ctx, http.MethodGet, base+"/environments?limit=200", key, nil, &envs); err != nil {
		return "", err
	}
	for _, e := range envs.Data {
		if e.Name == name || e.ID == name {
			return e.ID, nil
		}
	}
	return "", errors.New("no environment named " + name)
}
