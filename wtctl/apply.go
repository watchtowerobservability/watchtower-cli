package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

const asCodeUsage = "usage: wtctl plan [--detailed-exitcode|--exit-code] [--verify] [--format text|markdown|json] [-f base -f overlay ...] [--secrets-file f.env] [--kinds Monitor,AlertRule] [--prune] (like diff; exit 2 with --detailed-exitcode when changes are planned)\n" +
	"       wtctl apply -f <dir|file> [-f overlay ...] --project <id> (or --org <id> for org-only manifests) [--secrets-file f.env] [--kinds Monitor,AlertRule] [--dry-run] [--verify] [--prune] [--watch] [--interval 5s] [--api <url>] [--key <key>]\n" +
	"       wtctl apply ... [--commit <sha>] [--continue-on-error] [--no-batch]   (atomic by default: a failed write rolls the run back)\n" +
	"       wtctl apply ... [--quiet | --summary]   (only the final lines, or the counts per kind first, instead of every object)\n" +
	"       wtctl apply ... --idempotency-key k   (the server runs the apply under the key and the CLI waits; the same key again prints `apply id <id> (idempotent replay)`, never a second run)\n" +
	"       wtctl apply ... --async [--idempotency-key k]   (the server runs the whole plan, keys, receivers and org-level objects included, under one apply id; prints the id at once and exits 0; a key used before prints `apply id <id> (idempotent replay)`)\n" +
	"       wtctl apply --wait <apply-id> [--project <id>] [-f <the manifests>]   (poll a server-side apply to the end, print its one-time secrets once and write its write_token_to files: on the machine that ran --async, or anywhere with the same -f; exit 1 unless it succeeded)\n" +
	"       wtctl apply ... --resume <apply-id>   (plan again and apply what is missing under the same apply id; after failed or interrupted; prints the one-time secrets the earlier run left unprinted, also with --quiet)\n" +
	"       wtctl apply --recover <apply-id> [--project <id>]   (print the one-time secrets an interrupted apply saved, or a server-side apply still holds, once; --project (or $WT_PROJECT, .watchtower.json) names the apply's project)\n" +
	"       wtctl plan ... --against-empty   (as if the project held nothing: can this config build a project from scratch)\n" +
	"       wtctl plan ... --summary   (counts per kind only)\n" +
	"       wtctl history [--limit 20] [--json] | rollback <apply-id>\n" +
	"       wtctl secrets list|template -f <dir|file> [--secrets-file f.env]   (secretRefs and whether each is set; list exits 1 when one is missing)\n" +
	"       wtctl diff -f <dir|file> --project <id> [--kinds Monitor,AlertRule] [--part alerts,catalog] [--prune] [--json]\n" +
	"       wtctl status [--project <id>] [-f watchtower.json] [--part alerts,catalog] [--json]   (last apply, open config drift, rate-limit hits, and what apply would change; exit 0, nothing written)\n" +
	"       wtctl export --project <id> [--kinds AlertRule,Monitor] [--out <dir> | --as-file watchtower.yaml] [--include-user] [--since <apply-id>]\n" +
	"       wtctl validate [-f <dir|file>] [--kinds ...] [--json]   (offline: parse, defaults, generators, kinds)\n" +
	"       wtctl fmt [-f <file>] [--check]   (stable key order, in place)\n" +
	"       wtctl schema [--openapi apps/web/openapi.json] [--kind Monitor]   (JSON Schema of the manifest kinds)\n" +
	"       wtctl schema --examples [--kind MonitorDefaults]   (syntax examples: MonitorDefaults, defaults:/generate:, overlays, StatusPage forEach, Dashboard fromTemplate, git-sync, Coolify deploy source; also `wtctl how overlays`)"

// secretOut receives secrets the API shows once; a variable so tests can capture it.
var secretOut io.Writer = os.Stderr

type asCodeOpts struct {
	api, key, project, org, file, kinds, outDir string
	source, secretsFile                         string
	overlays                                    []string // F12: later -f files, merged over file by kind + name
	fileSet                                     bool
	skipped                                     map[string]bool // manifests --kinds left out, for the unresolved-reference hint
	stateDir                                    string          // where apply journals one-time secrets until it has printed them
	dryRun, prune, pruneUnmanaged, json, verify bool
	mode                                        string // apply output: "" every object, "quiet" or "summary"
	async                                       bool   // apply --async: the server runs the plan
	resume, idemKey                             string // apply --resume <apply-id>; --idempotency-key
}

func (o *asCodeOpts) flags(name string) *flag.FlagSet {
	fs := newFlagSet(name, flag.ContinueOnError)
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
	o.file = dflt
	fs.Func("f", "manifest file or directory, or a watchtower.yaml/.json bundle (default ./watchtower.yaml, else ./watchtower.json); repeat to overlay: later files merge over earlier ones by kind + name (JSON merge patch)", func(v string) error {
		if !o.fileSet {
			o.file, o.fileSet = v, true
		} else {
			o.overlays = append(o.overlays, v)
		}
		return nil
	})
	fs.StringVar(&o.secretsFile, "secrets-file", "", "KEY=VALUE file the secretRefs (env:NAME) also read; the environment wins; values are never printed")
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
	if o.secretsFile != "" {
		if err := ascode.UseSecretsFile(o.secretsFile); err != nil {
			return nil, fmt.Errorf("--secrets-file: %w", err)
		}
	}
	if o.project == "" && o.org == "" && accountOnly(o.file) { // creating orgs: the account has none yet
		return cliClient(ascode.NewAccount(o.api, o.key, guardedClient(0)))
	}
	if o.project == "" && orgOnly(o.file) { // provisioning: no project exists yet
		return ascode.NewOrgFromKey(context.Background(), o.api, o.key, o.org, guardedClient(0), ascode.RetryCLI(os.Stderr))
	}
	c, err := cliClient(ascode.New(o.api, o.key, o.project, guardedClient(0)))
	if err == nil {
		c.RequireSecrets = true // B1: plan stops before a write that lacks a secret
	}
	if err == nil && o.source != "" {
		c.ManagedBy = "config:" + o.source // A7
	}
	return c, err
}

// cliClient gives a new as-code client wtctl's retry policy: a 429 or 503 is waited out for up to
// 10 minutes per call and each wait is announced on stderr.
func cliClient(c *ascode.Client, err error) (*ascode.Client, error) {
	if err == nil {
		c.Retry = ascode.RetryCLI(os.Stderr)
		if dir, derr := watchtowerDir(); derr == nil { // `wtctl status` shows the last day's hits
			c.Retry = ascode.CountRateLimits(c.Retry, ascode.RateHitsPath(dir, c.Scope()), nil)
		}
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
	pages := false // B-F: StatusPage is its status_page receivers and the routing tree
	for _, k := range strings.Split(kinds, ",") {
		if ascode.StatusPagePart(strings.TrimSpace(k)) {
			pages = true
			continue
		}
		kind := ascode.ByKind(strings.TrimSpace(k))
		if kind == nil {
			kind = ascode.ByKind(ascode.PartKind(strings.TrimSpace(k)))
		}
		if kind == nil {
			return nil, fmt.Errorf("--kinds: unknown kind %q", strings.TrimSpace(k))
		}
		want[kind.Name] = true
	}
	return slices.DeleteFunc(docs, func(d ascode.Doc) bool { return !want[d.Kind] && !(pages && ascode.OfStatusPage(d)) }), nil
}

// plan loads the manifests and plans them against the live project.
func (o *asCodeOpts) plan(ctx context.Context, c *ascode.Client) ([]ascode.Change, error) {
	if o.file == "" {
		return nil, errors.New("-f <dir|file> is required")
	}
	docs, from, err := o.load()
	if err != nil {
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
	c.PruneUnmanaged, c.Skipped = o.pruneUnmanaged, o.skipped
	ch, err := c.Plan(ctx, docs, o.prune)
	ascode.WithOrigins(ch, from)
	if o.prune && o.pruneUnmanaged && err == nil {
		fmt.Fprintln(os.Stderr, "warning: --prune-unmanaged deletes resources not marked managed by wtctl")
	} else if len(c.Unmanaged) > 0 {
		fmt.Fprintf(os.Stderr, "warning: --prune kept %d resource(s) not marked managed by wtctl (pass --prune-unmanaged to delete): %s\n", len(c.Unmanaged), strings.Join(c.Unmanaged, ", "))
	}
	return ch, err
}

// load reads -f, merges every later -f over it (F12) and keeps --kinds; from names the overlay
// file that set each field.
func (o *asCodeOpts) load() ([]ascode.Doc, map[string]map[string]string, error) {
	docs, err := ascode.LoadDocs(o.file)
	if err != nil {
		return nil, nil, err
	}
	from := map[string]map[string]string{}
	for _, f := range o.overlays {
		over, err := ascode.LoadDocs(f)
		if err != nil {
			return nil, nil, err
		}
		docs = ascode.Overlay(docs, over, f, from)
	}
	all := docs
	if o.kinds != "" {
		all = slices.Clone(docs) // onlyKinds filters in place
	}
	docs, err = onlyKinds(docs, o.kinds)
	o.skipped = ascode.LeftOut(all, docs)
	return docs, from, err
}

// applyMain is `wtctl apply`: create or update every manifest, delete extras only with --prune.
func applyMain(ctx context.Context, args []string, out io.Writer) error {
	var o asCodeOpts
	fs := o.flags("apply")
	fs.BoolVar(&o.dryRun, "dry-run", false, "show what would change and write nothing (a failed apply rolls back what it wrote)")
	commit := fs.String("commit", "", "commit sha recorded with this apply (X-WT-Commit; see wtctl history)")
	fs.Bool("atomic", true, "on a failed write, the server rolls back every write of this run (default; deletes included)")
	cont := fs.Bool("continue-on-error", false, "keep applying past a failed write and roll nothing back; exit 1 listing the failures")
	noBatch := fs.Bool("no-batch", false, "send one request per write even when the server has the batch endpoint (default: up to 200 writes of a kind per request)")
	recoverID := fs.String("recover", "", "apply id of an interrupted apply: print the one-time secrets it saved (or, for a server-side apply, the server still holds), once, say which of the keys still exist, and delete the file; needs the apply's --project")
	watch := fs.Bool("watch", false, "keep running and apply again whenever the files change")
	every := fs.Duration("interval", 5*time.Second, "how often --watch looks at the files")
	quiet := fs.Bool("quiet", false, "print only errors, the final `applied N change(s)` line, the apply id and one-time secrets")
	summary := fs.Bool("summary", false, "print the counts per kind (as plan --summary) instead of one line per object")
	fs.BoolVar(&o.async, "async", false, "send the whole plan as one server-side apply (POST applies), print the apply id and exit 0; nothing is applied from here first; follow it with --wait, which prints the one-time secrets")
	fs.StringVar(&o.idemKey, "idempotency-key", "", "the Idempotency-Key of the apply: the server runs it (as --async; without --async the CLI waits for it to end) and the same key again prints `apply id <id> (idempotent replay)` instead of a second run, also when nothing is left to apply; a failed run keeps what it wrote (--resume or rollback)")
	waitID := fs.String("wait", "", "apply id of a server-side apply: poll it to the end, progress on stderr; exit 0 when it succeeded, else 1")
	fs.StringVar(&o.resume, "resume", "", "apply id of a failed or interrupted apply: plan again and apply what is missing under the same id, so one rollback covers all of it")
	c, err := o.client(fs, args)
	if err != nil {
		return err
	}
	switch {
	case *quiet && *summary:
		return errors.New("--quiet and --summary: pick one")
	case o.async && (o.dryRun || *watch || *cont):
		return errors.New("--async cannot be combined with --dry-run, --watch or --continue-on-error")
	case o.idemKey != "" && (*watch || *cont):
		return errors.New("--idempotency-key cannot be combined with --watch or --continue-on-error (the server runs the apply)")
	case *quiet:
		o.mode = "quiet"
	case *summary:
		o.mode = "summary"
	}
	if *waitID != "" {
		if o.file != "" { // the manifests name the write_token_to files on a machine that did not run --async
			docs, _, lerr := o.load()
			if lerr != nil && o.fileSet {
				return lerr
			}
			c.WaitDocs = docs
		}
		return waitApply(ctx, c, *waitID, out)
	}
	c.Commit, c.ContinueOnError, c.NoBatch = *commit, *cont, *noBatch
	dir, derr := watchtowerDir()
	if *recoverID != "" {
		if derr != nil {
			return derr
		}
		return c.RecoverSecrets(ctx, dir, *recoverID, secretOut)
	}
	if derr == nil {
		o.stateDir = dir
		fmt.Fprint(os.Stderr, ascode.InterruptedNotice(dir, ""))
	}
	// Ctrl-C or SIGTERM ends the run through the normal failure path: the undo runs and the secrets
	// of keys it could not delete are printed. A second signal kills; --recover then has the secrets.
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); stop() }()
	if *watch {
		// A bad edit is reported and the next good one applies: the provisioning loop of C01.
		return watchLoop(ctx, o.file, *every, out, func(ctx context.Context) error { return o.applyOnce(ctx, c, out) })
	}
	return o.applyOnce(ctx, c, out)
}

// applyOnce plans and applies the manifests one time.
func (o *asCodeOpts) applyOnce(ctx context.Context, c *ascode.Client, out io.Writer) error {
	c.ApplyID = ascode.NewApplyID() // one recorded apply per run (wtctl history / rollback)
	if o.resume != "" {
		if _, err := c.Resumable(ctx, o.resume); err != nil {
			return err
		}
		// a failed resume rolls nothing back: the apply keeps what it has and can be resumed again
		c.ApplyID, c.NoRollback = o.resume, true
	}
	c.StateDir = o.stateDir
	if o.resume != "" { // the keys the earlier run made: their secrets were never printed if it was killed
		if err := c.ShowSecrets(ctx, o.resume, secretOut); err != nil {
			return err
		}
	}
	if o.stateDir != "" {
		c.SecretJournal = ascode.JournalPath(o.stateDir, c.ApplyID)
	}
	plan, err := o.plan(ctx, c)
	if err != nil {
		return err
	}
	if err := o.verifyBefore(ctx, c, plan); err != nil {
		return err
	}
	if o.async {
		st, err := c.ApplyAsync(ctx, plan, o.idemKey, o.resume, 2*time.Second, secretOut, applyProgress)
		if err != nil {
			return err
		}
		_, err = fmt.Fprint(out, ascode.AsyncText(st))
		return err
	}
	var done []ascode.Change
	if o.idemKey != "" && !o.dryRun {
		// Only an apply the server runs is stored under an Idempotency-Key (each write of an
		// ordinary apply has its own), so with a key the server runs it and the CLI waits here.
		st, err := c.ApplyAsync(ctx, plan, o.idemKey, o.resume, 2*time.Second, secretOut, applyProgress)
		if err != nil {
			return err
		}
		if st.Replayed {
			// a retried step must not pass for an apply that failed or has not ended
			if _, err = fmt.Fprint(out, ascode.AsyncText(st)); err == nil && st.Status != "succeeded" {
				_, err = c.WaitApply(ctx, st.ApplyID, 2*time.Second, secretOut, applyProgress)
			}
			return err
		}
		if st.ApplyID != "" {
			if st.Status == "running" {
				if _, err := c.WaitApply(ctx, st.ApplyID, 2*time.Second, secretOut, applyProgress); err != nil {
					return err
				}
			}
			if len(st.NoUndo) > 0 {
				fmt.Fprintf(os.Stderr, "`wtctl rollback %s` does not undo: %s\n", st.ApplyID, strings.Join(st.NoUndo, ", "))
			}
			c.ApplyID, done = st.ApplyID, slices.Clone(plan)
			for i := range done {
				if done[i].Op == ascode.OpApply { // a rule group was sent: it counts as written
					done[i].Op = ascode.OpUpdate
				}
			}
		}
	}
	if done == nil { // also a key the server never saw with nothing left to apply: the usual lines
		done, err = c.Apply(ctx, plan, o.dryRun, secretOut)
	}
	if o.json {
		if e := printChanges(out, done); e != nil {
			return e
		}
		return err
	}
	fmt.Fprint(out, ascode.ApplyText(done, o.mode, o.dryRun, err != nil, c.ApplyID, ascode.CountStatusPages(o.file)))
	if err != nil && o.resume != "" {
		return fmt.Errorf("%w\nnothing was rolled back: `wtctl apply --resume %s` again applies the rest, `wtctl rollback %s` undoes the whole apply", err, o.resume, o.resume)
	}
	if err != nil {
		return err
	}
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

// applyProgress prints the progress of a server-side apply on stderr.
func applyProgress(s ascode.ApplyStatus) {
	fmt.Fprintf(os.Stderr, "apply %s: %s %d/%d\n", s.ApplyID, s.Status, s.Done, s.Total)
}

// waitApply is `wtctl apply --wait <apply-id>`: progress on stderr, the final lines on out.
func waitApply(ctx context.Context, c *ascode.Client, id string, out io.Writer) error {
	if dir, derr := watchtowerDir(); derr == nil { // the revealed secrets are journaled like a sync apply's
		c.StateDir = dir
	}
	st, err := c.WaitApply(ctx, id, 2*time.Second, secretOut, applyProgress)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "applied %d change(s)\napply id %s (undo: wtctl rollback %s)\n", st.Done, id, id)
	return err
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
	o.api = orDefaultAPI(o.api)
	return nil
}
