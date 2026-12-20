package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

// kindSchemaJSON is a copy of docs/product/watchtower.schema.json (`wtctl schema --openapi
// apps/web/openapi.json`; go:embed cannot leave the module); keep the two identical.
//
//go:embed watchtower.schema.json
var kindSchemaJSON []byte

// validateMain is `wtctl validate`: everything plan checks before it talks to the API (sections,
// kinds, defaults, generators, secret references, resolvers), with no API call.
func validateMain(_ context.Context, args []string, out io.Writer) error {
	var o asCodeOpts
	fs := o.flags("validate")
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w\n%s", err, asCodeUsage)
	}
	if o.file == "" {
		return errors.New("-f <dir|file> is required")
	}
	n, err := o.validate()
	if o.json { // {"file","valid","objects","kinds","errors"}; the exit code is the same as without --json
		if e := json.NewEncoder(out).Encode(ascode.NewValidateResult(o.file, n, err)); e != nil {
			return e
		}
		if err != nil {
			return exitCode(1)
		}
		return nil
	}
	if err != nil {
		return err
	}
	total := 0
	kinds := make([]string, 0, len(n))
	for k := range n {
		kinds = append(kinds, fmt.Sprintf("%s %d", k, n[k]))
		total += n[k]
	}
	sort.Strings(kinds)
	fmt.Fprintf(out, "%s: %d object(s) valid (%s)\n", o.file, total, strings.Join(kinds, ", "))
	return nil
}

// validate runs the offline checks and counts the objects per kind (also those read before a
// later check failed; nil when the files do not load).
func (o *asCodeOpts) validate() (map[string]int, error) {
	docs, _, err := o.load()
	if err != nil {
		return nil, err
	}
	count := func(docs []ascode.Doc) map[string]int {
		n := map[string]int{}
		for _, d := range docs {
			n[d.Kind]++
		}
		// A StatusPage is read as its receiver and routes, so it is no document of its own: count it
		// here as `export` does, and the two numbers agree for the same directory.
		if pages := ascode.CountStatusPages(o.file); pages > 0 && (o.kinds == "" || kindsNameStatusPage(o.kinds)) {
			n["StatusPage"] = pages
		}
		return n
	}
	resolved, err := ascode.Resolve(docs)
	if err != nil {
		return count(docs), err
	}
	docs = resolved
	n := count(docs)
	if _, err := checkLogFilters(docs); err != nil {
		return n, err
	}
	var schema map[string]any
	if err := json.Unmarshal(kindSchemaJSON, &schema); err != nil {
		return n, fmt.Errorf("bundled schema: %w", err)
	}
	return n, ascode.ValidateDocs(schema, docs)
}

func kindsNameStatusPage(kinds string) bool {
	for _, k := range strings.Split(kinds, ",") {
		if ascode.StatusPagePart(strings.TrimSpace(k)) {
			return true
		}
	}
	return false
}

// fmtMain is `wtctl fmt`: rewrite manifest files with a stable key order; --check only reports.
func fmtMain(_ context.Context, args []string, out io.Writer) error {
	fs := newFlagSet("fmt", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	file := fs.String("f", "watchtower.yaml", "manifest file")
	check := fs.Bool("check", false, "exit 1 if the file is not formatted; write nothing")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w\nusage: wtctl fmt [-f watchtower.yaml] [--check]", err)
	}
	src, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	got, err := ascode.Fmt(src)
	if err != nil {
		return fmt.Errorf("%s: %w", *file, err)
	}
	if bytes.Equal(got, src) {
		return nil
	}
	if *check {
		fmt.Fprintf(out, "%s: not formatted\n", *file)
		return exitCode(1)
	}
	fmt.Fprintf(out, "formatted %s\n", *file)
	return os.WriteFile(*file, got, 0o644)
}

// schemaMain is `wtctl schema`: the JSON Schema of every manifest kind, derived from the API's
// OpenAPI document (a file with --openapi, else $WT_API_URL/openapi.json).
func schemaMain(ctx context.Context, args []string, out io.Writer) error {
	fs := newFlagSet("schema", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	api := fs.String("api", apiEnv(), "API base URL; default $WT_API_URL")
	file := fs.String("openapi", "", "OpenAPI document to derive from (offline)")
	kind := fs.String("kind", "", "print only this kind's spec schema")
	examples := fs.Bool("examples", false, "print manifest syntax examples instead (MonitorDefaults, defaults:/generate:, overlays, StatusPage forEach, Dashboard fromTemplate, git-sync, Coolify deploy source); with --kind only that kind's; offline")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w\nusage: wtctl schema [--openapi openapi.json] [--kind Monitor] [--examples]", err)
	}
	if *examples {
		name := ""
		if k := ascode.ByKind(ascode.PartKind(*kind)); k != nil {
			name = k.Name
		} else if *kind != "" {
			name = *kind // StatusPage is no kind of its own
		}
		found := ascode.ExamplesOf(name)
		if len(found) == 0 {
			return fmt.Errorf("no example for kind %q; `wtctl schema --examples` lists all", *kind)
		}
		for _, e := range found {
			if _, err := fmt.Fprintln(out, e.Text()); err != nil {
				return err
			}
		}
		return nil
	}
	var doc map[string]any
	if *file != "" {
		b, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			return fmt.Errorf("%s: %w", *file, err)
		}
	} else {
		key := os.Getenv("WT_API_KEY")
		if key == "" {
			key = "none" // openapi.json needs no key; New insists on one
		}
		c, err := cliClient(ascode.New(*api, key, "schema", guardedClient(0)))
		if err != nil {
			return err
		}
		if doc = c.OpenAPI(ctx); doc == nil {
			return fmt.Errorf("%s/openapi.json: not available; pass --openapi <file>", *api)
		}
	}
	s := ascode.KindSchemas(doc)
	var v any = s
	if *kind != "" {
		k := ascode.ByKind(ascode.PartKind(*kind))
		if k == nil {
			return fmt.Errorf("unknown kind %q (known: %s)", *kind, strings.Join(ascode.KindNames(), ", "))
		}
		v = s["$defs"].(map[string]any)[k.Name]
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
