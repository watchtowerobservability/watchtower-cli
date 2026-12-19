package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

const asCodeUsage = "usage: wtctl plan [--detailed-exitcode|--exit-code] [--verify] [-f watchtower.yaml] [--kinds Monitor,AlertRule] [--prune] (like diff; exit 2 with --detailed-exitcode when changes are planned)\n" +
	"       wtctl apply -f <dir|file> --project <id> (or --org <id> for org-only manifests) [--kinds Monitor,AlertRule] [--dry-run] [--verify] [--prune] [--watch] [--interval 5s] [--api <url>] [--key <key>]\n" +
	"       wtctl diff -f <dir|file> --project <id> [--kinds Monitor,AlertRule] [--part alerts,catalog] [--prune] [--json]\n" +
	"       wtctl status [-f watchtower.json] [--part alerts,catalog] [--json]   (what apply would change; exit 0, nothing written)\n" +
	"       wtctl export --project <id> [--kinds AlertRule,Monitor] [--out <dir> | --as-file watchtower.yaml]\n" +
	"       wtctl validate [-f <dir|file>] [--kinds ...]   (offline: parse, defaults, generators, kinds)\n" +
	"       wtctl fmt [-f <file>] [--check]   (stable key order, in place)\n" +
	"       wtctl schema [--openapi apps/web/openapi.json] [--kind Monitor]   (JSON Schema of the manifest kinds)"

// secretOut receives secrets the API shows once; a variable so tests can capture it.
var secretOut io.Writer = os.Stderr

type asCodeOpts struct {
	api, key, project, org, file, kinds, outDir string
	source                                      string
	dryRun, prune, pruneUnmanaged, json, verify bool
}

func (o *asCodeOpts) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.StringVar(&o.api, "api", apiEnv(), "API base URL; default $WT_API_URL")
	fs.StringVar(&o.key, "key", os.Getenv("WT_API_KEY"), "API key; default $WT_API_KEY")
	fs.StringVar(&o.project, "project", os.Getenv("WT_PROJECT"), "project id; default $WT_PROJECT")
	fs.StringVar(&o.org, "org", os.Getenv("WT_ORG"), "org id for org-only manifests (Project, ApiKey, ...) applied without --project; default $WT_ORG, else the key's org")
	dflt := ""
	for _, f := range []string{"watchtower.yaml", "watchtower.json"} {
		if dflt == "" && fileExists(f) {
			dflt = f
		}
	}
	fs.StringVar(&o.file, "f", dflt, "manifest file or directory, or a watchtower.yaml/.json bundle (default ./watchtower.yaml, else ./watchtower.json)")
	fs.StringVar(&o.kinds, "kinds", "", "comma-separated kinds: apply, plan and diff read only these from -f (a key with only monitors:write can apply the monitors of a full export); export writes only these")
	fs.StringVar(&o.kinds, "part", "", "alias of --kinds: kind or section names (Monitor, monitors, alertRules, alert_rules, alerts, catalog, ...)")
	fs.BoolVar(&o.json, "json", false, "print the changes as JSON lines {op, kind, name, fields}")
	fs.BoolVar(&o.prune, "prune", false, "also delete live resources of the manifests' kinds that no manifest names")
	fs.BoolVar(&o.pruneUnmanaged, "prune-unmanaged", false, "with --prune, also delete resources not marked managed-by wtctl (made in the console)")
	fs.BoolVar(&o.verify, "verify", false, "run the declared checks: IssueSettings assert.scrubPreview and AlertRule backtest before writing; after apply also a dry-run test of changed receivers and a read-back that fails on leftover drift")
	fs.StringVar(&o.source, "source", "", "config source name: objects are stamped managed_by config:<source> and --prune deletes only that source's objects (default: wtctl)")
	return fs
}

func (o *asCodeOpts) client(fs *flag.FlagSet, args []string) (*ascode.Client, error) {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return nil, fmt.Errorf("%w\n%s", err, asCodeUsage)
	}
	if err := o.defaults(); err != nil {
		return nil, err
	}
	if o.project == "" && o.org == "" && accountOnly(o.file) { // creating orgs: the account has none yet
		return ascode.NewAccount(o.api, o.key, guardedClient(0))
	}
	if o.project == "" && orgOnly(o.file) { // provisioning: no project exists yet
		return ascode.NewOrgFromKey(context.Background(), o.api, o.key, o.org, guardedClient(0))
	}
	c, err := ascode.New(o.api, o.key, o.project, guardedClient(0))
	if err == nil && o.source != "" {
		c.ManagedBy = "config:" + o.source // A7
	}
	return c, err
}

// accountOnly reports whether the manifests at file are non-empty and all account-level (Organization).
func accountOnly(file string) bool {
	docs, err := ascode.LoadDocs(file)
	if file == "" || err != nil || len(docs) == 0 {
		return false
	}
	for _, d := range docs {
		if k := ascode.ByKind(d.Kind); k == nil || !k.Account {
			return false
		}
	}
	return true
}

// orgOnly reports whether the manifests at file are non-empty and all of org-scoped kinds.
func orgOnly(file string) bool {
	if file == "" {
		return false
	}
	docs, err := ascode.LoadDocs(file)
	if err != nil || len(docs) == 0 {
		return false
	}
	for _, d := range docs {
		if k := ascode.ByKind(d.Kind); k == nil || !k.Org {
			return false
		}
	}
	return true
}

// onlyKinds keeps the manifests of the comma-separated kinds; an unknown kind is an error, not an empty plan.
func onlyKinds(docs []ascode.Doc, kinds string) ([]ascode.Doc, error) {
	if kinds == "" {
		return docs, nil
	}
	want := map[string]bool{}
	for _, k := range strings.Split(kinds, ",") {
		kind := ascode.ByKind(strings.TrimSpace(k))
		if kind == nil {
			kind = ascode.ByKind(ascode.PartKind(strings.TrimSpace(k)))
		}
		if kind == nil {
			return nil, fmt.Errorf("--kinds: unknown kind %q", strings.TrimSpace(k))
		}
		want[kind.Name] = true
	}
	return slices.DeleteFunc(docs, func(d ascode.Doc) bool { return !want[d.Kind] }), nil
}

// plan loads the manifests and plans them against the live project.
func (o *asCodeOpts) plan(ctx context.Context, c *ascode.Client) ([]ascode.Change, error) {
	if o.file == "" {
		return nil, errors.New("-f <dir|file> is required")
	}
	docs, err := ascode.LoadDocs(o.file)
	if err != nil {
		return nil, err
	}
	if docs, err = onlyKinds(docs, o.kinds); err != nil {
		return nil, err
	}
	if docs, err = ascode.Resolve(docs); err != nil { // hook: references/secretRef resolvers (ascode.Resolvers)
		return nil, err
	}
	warns, err := checkLogFilters(docs)
	if err != nil {
		return nil, err
	}
	for _, w := range warns {
		fmt.Fprintln(os.Stderr, "warning: "+w)
	}
	c.PruneUnmanaged = o.pruneUnmanaged
	ch, err := c.Plan(ctx, docs, o.prune)
	if o.prune && o.pruneUnmanaged && err == nil {
		fmt.Fprintln(os.Stderr, "warning: --prune-unmanaged deletes resources not marked managed by wtctl")
	} else if len(c.Unmanaged) > 0 {
		fmt.Fprintf(os.Stderr, "warning: --prune kept %d resource(s) not marked managed by wtctl (pass --prune-unmanaged to delete): %s\n", len(c.Unmanaged), strings.Join(c.Unmanaged, ", "))
	}
	return ch, err
}

// applyMain is `wtctl apply`: create or update every manifest, delete extras only with --prune.
func applyMain(ctx context.Context, args []string, out io.Writer) error {
	var o asCodeOpts
	fs := o.flags("apply")
	fs.BoolVar(&o.dryRun, "dry-run", false, "show what would change and write nothing (a failed apply rolls back what it wrote)")
	watch := fs.Bool("watch", false, "keep running and apply again whenever the files change")
	every := fs.Duration("interval", 5*time.Second, "how often --watch looks at the files")
	c, err := o.client(fs, args)
	if err != nil {
		return err
	}
	if *watch {
		// A bad edit is reported and the next good one applies: the provisioning loop of C01.
		return watchLoop(ctx, o.file, *every, out, func(ctx context.Context) error { return o.applyOnce(ctx, c, out) })
	}
	return o.applyOnce(ctx, c, out)
}

// applyOnce plans and applies the manifests one time.
func (o *asCodeOpts) applyOnce(ctx context.Context, c *ascode.Client, out io.Writer) error {
	plan, err := o.plan(ctx, c)
	if err != nil {
		return err
	}
	if err := o.verifyBefore(ctx, c, plan); err != nil {
		return err
	}
	done, err := c.Apply(ctx, plan, o.dryRun, secretOut)
	if o.json {
		if e := printChanges(out, done); e != nil {
			return e
		}
		return err
	}
	for _, ch := range done {
		if ch.Changed() {
			fmt.Fprintln(out, ch)
		}
	}
	if err != nil {
		return err
	}
	verb := "applied"
	if o.dryRun {
		verb = "would apply"
	}
	fmt.Fprintf(out, "%s %d change(s)\n", verb, ascode.Count(done))
	if !o.verify || o.dryRun {
		return nil
	}
	probs := c.VerifyReceivers(ctx, done)
	again, err := o.plan(ctx, c)
	if err != nil {
		return fmt.Errorf("--verify read-back: %w", err)
	}
	if probs = append(probs, ascode.ReadBack(again)...); len(probs) > 0 {
		return fmt.Errorf("--verify failed after apply:\n  %s", strings.Join(probs, "\n  "))
	}
	fmt.Fprintln(out, "verified: receivers tested (dry run), read-back shows no drift")
	return nil
}

// verifyBefore runs the checks declared in the manifests (--verify) before anything is written.
func (o *asCodeOpts) verifyBefore(ctx context.Context, c *ascode.Client, plan []ascode.Change) error {
	if !o.verify {
		return nil
	}
	if probs := c.VerifyBefore(ctx, plan); len(probs) > 0 {
		return fmt.Errorf("--verify failed (nothing was written):\n  %s", strings.Join(probs, "\n  "))
	}
	return nil
}

// defaultAPI is the hosted API, used when neither a flag, $WT_API_URL, .watchtower.json nor the login names one (E4).
const defaultAPI = "https://watchtowerops.net"

// defaults fills what the flags left empty like `deploy` does: $WT_TOKEN for the key, then the
// project (and API URL) from the nearest .watchtower.json, then the hosted API.
func (o *asCodeOpts) defaults() error {
	if o.key == "" {
		o.key = os.Getenv("WT_TOKEN")
	}
	pf, _, err := findProjectFile(".")
	if err != nil {
		return err
	}
	if o.project == "" && o.org == "" {
		o.project = pf.Project
	}
	if o.api == "" {
		o.api = pf.API
	}
	if o.api == "" {
		o.api = defaultAPI
	}
	return nil
}
