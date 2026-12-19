package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

// exportMain is `wtctl export`: live resources as manifests with ${ENV} references for secrets,
// to stdout or one file per resource below --out.
func exportMain(ctx context.Context, args []string, out io.Writer) error {
	var o asCodeOpts
	fs := o.flags("export")
	fs.StringVar(&o.outDir, "out", "", "write one YAML file per resource into this directory")
	asFile := fs.String("as-file", "", "write one watchtower.yaml (sections per kind, common values factored into defaults:) to this path")
	user := fs.Bool("include-user", false, "also write your own ContactMethod and NotificationRule objects (per user: another person or project cannot apply them)")
	since := fs.String("since", "", "apply id: export only the objects changed since that apply (by a later apply, in the console or by an API call, from the audit events; deletes are listed on stderr)")
	c, err := o.client(fs, args)
	if err != nil {
		return err
	}
	c.IncludeUser = *user
	var kinds []string
	if o.kinds != "" {
		kinds = strings.Split(o.kinds, ",")
	}
	var docs []ascode.Doc
	if *since != "" {
		var info ascode.Since
		if docs, info, err = c.ExportSince(ctx, kinds, *since); err == nil {
			fmt.Fprintf(os.Stderr, "since %s: %d later apply(s), %d object(s) edited outside an apply, %d drifted, %d object(s) to export\n", *since, info.Applies, info.Edited, info.Drifted, len(docs))
			if len(info.Deleted) > 0 {
				fmt.Fprintf(os.Stderr, "deleted since (nothing to export): %s\n", strings.Join(info.Deleted, ", "))
			}
		}
	} else {
		docs, err = c.Export(ctx, kinds)
	}
	if err != nil {
		return err
	}
	if *asFile != "" {
		b, err := ascode.MarshalFile(docs)
		if err != nil {
			return err
		}
		if err := os.WriteFile(*asFile, b, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(out, "exported %d object(s) to %s\n", len(docs), *asFile)
		return nil
	}
	if o.outDir == "" {
		b, err := ascode.Marshal(docs)
		if err != nil {
			return err
		}
		_, err = out.Write(b)
		return err
	}
	if err := os.MkdirAll(o.outDir, 0o755); err != nil {
		return err
	}
	for _, d := range docs {
		b, err := ascode.Marshal([]ascode.Doc{d})
		if err != nil {
			return err
		}
		name := strings.ToLower(d.Kind + "-" + d.Metadata.Name)
		if k := ascode.ByKind(d.Kind); k != nil && k.Singleton {
			name = strings.ToLower(d.Kind) // routing.yaml, orgsso.yaml
		}
		name = strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' {
				return r
			}
			return '_'
		}, name)
		if err := os.WriteFile(o.outDir+"/"+name+".yaml", b, 0o644); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "exported %d object(s) to %s\n", len(docs), o.outDir)
	return nil
}
