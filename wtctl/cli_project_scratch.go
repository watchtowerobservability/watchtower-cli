package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

const projectUsage = `usage: wtctl project create --ephemeral [--ttl 2h] --name <name> [--slug s] [--org org_...]   (scratch project: deleted at its TTL, notifications are dry runs, prints its id and a key once)
       wtctl project create --ephemeral --rate-limit-low ...   (test project limited to 2 requests/s, burst 5, to see the 429 path: Retry-After, the CLI's waiting)
       wtctl project delete <prj_...>
       (both take --json and --api --key, or $WT_API_URL $WT_TOKEN/$WT_API_KEY; --org defaults to $WT_ORG, else the key's org)`

// projectMain is `wtctl project create|delete`: POST /v1/orgs/{org}/projects, DELETE /v1/projects/{prj}.
func projectMain(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(projectUsage)
	}
	var o apiOpts
	fs := newAPIFlags("project "+args[0], &o)
	switch args[0] {
	case "create":
		ephemeral := fs.Bool("ephemeral", false, "scratch project (required: only scratch projects are created here)")
		ttl := fs.Duration("ttl", 2*time.Hour, "lifetime of the scratch project (5m to 168h)")
		name := fs.String("name", "", "project name")
		slug := fs.String("slug", "", "project slug; default from the name")
		org := fs.String("org", os.Getenv("WT_ORG"), "org id; default $WT_ORG, else the key's org")
		low := fs.Bool("rate-limit-low", false, "with --ephemeral: every request on the project's routes also counts in a bucket of 2 requests/s, burst 5 (limit `project_test`), so the 429 path can be seen")
		pos, err := parseInterleaved(fs, args[1:])
		if err != nil {
			return err
		}
		// B-D: say what is missing; the usage text alone gave no reason
		switch {
		case len(pos) != 0:
			return fmt.Errorf("project create: unexpected argument %q\n%s", pos[0], projectUsage)
		case *name == "":
			return fmt.Errorf("project create: --name is required\n%s", projectUsage)
		case !*ephemeral:
			return fmt.Errorf("project create: --ephemeral is required (only scratch projects are created here)\n%s", projectUsage)
		}
		if err := o.account(); err != nil {
			return fmt.Errorf("project create: %w", err)
		}
		body := scratchBody(*name, *slug, *ttl)
		if *low {
			// an older server would ignore the field and hand back a project with the normal limit
			if !metaHas(ctx, o.api, o.key, "rate_limit_test") {
				return fmt.Errorf("project create: --rate-limit-low needs a server with the `rate_limit_test` feature (GET /v1/meta); %s does not list it", o.api)
			}
			body["rate_limit_test"] = true
		}
		return projectCreate(ctx, out, &o, *org, body)
	case "delete":
		pos, err := parseInterleaved(fs, args[1:])
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return fmt.Errorf("project delete: give one project id (prj_...)\n%s", projectUsage)
		}
		if err := o.account(); err != nil {
			return fmt.Errorf("project delete: %w", err)
		}
		u := strings.TrimRight(o.api, "/") + "/v1/projects/" + url.PathEscape(pos[0])
		if err := call(ctx, "DELETE", u, o.key, nil, nil); err != nil {
			return err
		}
		if dir, derr := watchtowerDir(); derr == nil { // its rate-limit hits (`wtctl status`) go with it
			_ = os.Remove(ascode.RateHitsPath(dir, pos[0]))
		}
		_, err = fmt.Fprintf(out, "deleted %s\n", pos[0])
		return err
	}
	return errors.New(projectUsage)
}

// account fills the API URL like apply does (the hosted API when nothing names one) and requires a key.
func (o *apiOpts) account() error {
	o.api = orDefaultAPI(o.api)
	if o.key == "" {
		return errors.New("no API key: pass --key, set $WT_TOKEN or run `wtctl login`")
	}
	return nil
}

var nonSlug = regexp.MustCompile(`[^a-z0-9-]+`)

// scratchBody is the create request: the slug is the name's, made unique per run.
func scratchBody(name, slug string, ttl time.Duration) map[string]any {
	if slug == "" {
		slug = strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(name), "-"), "-")
		if len(slug) > 40 {
			slug = slug[:40]
		}
		slug = fmt.Sprintf("%s-%x", slug, time.Now().Unix()&0xffffff)
	}
	return map[string]any{"name": name, "slug": slug, "ephemeral": true,
		"ttl_s": int64(ttl / time.Second), "default_alerting": false}
}

func projectCreate(ctx context.Context, out io.Writer, o *apiOpts, org string, body map[string]any) error {
	api := strings.TrimRight(o.api, "/")
	if org == "" {
		var k struct {
			OrgID string `json:"org_id"`
		}
		if err := call(ctx, "GET", api+"/v1/auth/key", o.key, nil, &k); err != nil {
			return fmt.Errorf("--org is required (finding the key's org failed: %w)", err)
		}
		if k.OrgID == "" {
			return errors.New("--org is required (the key does not name its org)")
		}
		org = k.OrgID
	}
	var res struct {
		ID        string `json:"id"`
		Slug      string `json:"slug"`
		Ephemeral struct {
			ExpiresAt string `json:"expires_at"`
			Token     string `json:"token"`
		} `json:"ephemeral"`
	}
	if err := call(ctx, "POST", api+"/v1/orgs/"+url.PathEscape(org)+"/projects", o.key, body, &res); err != nil {
		return err
	}
	if o.json {
		return emitOne(out, res)
	}
	// the key is shown once: print it so the caller can export it
	_, err := fmt.Fprintf(out, "project  %s (%s)\nexpires  %s\nkey      %s\n\nexport WT_PROJECT=%s WT_API_KEY=%s\n",
		res.ID, res.Slug, res.Ephemeral.ExpiresAt, res.Ephemeral.Token, res.ID, res.Ephemeral.Token)
	return err
}

// metaHas reports whether the server lists the feature in `GET /v1/meta`; false when it cannot be asked.
func metaHas(ctx context.Context, api, key, feature string) bool {
	var meta struct {
		Features []string `json:"features"`
	}
	if err := call(ctx, "GET", strings.TrimRight(api, "/")+"/v1/meta", key, nil, &meta); err != nil {
		return false
	}
	return slices.Contains(meta.Features, feature)
}
