package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

// secretsMain is `wtctl secrets list|template -f <dir|file>` (F8): the environment variables the
// manifests' secretRefs read. list prints each with set/missing and the objects using it, exit 1
// when one is missing; template prints a KEY= line per variable for a .env.example. Values are
// never printed.
func secretsMain(_ context.Context, args []string, out io.Writer) error {
	if len(args) == 0 || (args[0] != "list" && args[0] != "template") {
		return errors.New("usage: wtctl secrets list|template -f <dir|file> [-f overlay ...] [--secrets-file f.env]\n" +
			"exit codes: 0 every secret is set (template: always 0), 1 a secret is missing, 2 usage")
	}
	var o asCodeOpts
	fs := o.flags("secrets " + args[0])
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args[1:]); err != nil {
		return fmt.Errorf("%w\n%s", err, asCodeUsage)
	}
	if o.file == "" {
		return errors.New("-f <dir|file> is required")
	}
	if o.secretsFile != "" {
		if err := ascode.UseSecretsFile(o.secretsFile); err != nil {
			return fmt.Errorf("--secrets-file: %w", err)
		}
	}
	docs, _, err := o.load()
	if err != nil {
		return err
	}
	if docs, err = ascode.Resolve(docs); err != nil {
		return err
	}
	uses, names := ascode.SecretEnvs(docs)
	if args[0] == "template" {
		fmt.Fprintln(out, "# Secrets the Watchtower manifests read (wtctl secrets template). Fill in, keep out of git.")
		for _, n := range names {
			fmt.Fprintf(out, "# %s\n%s=\n", strings.Join(uses[n], ", "), n)
		}
		return nil
	}
	missing := 0
	for _, n := range names {
		state := "set"
		if v, ok := ascode.LookupEnv(n); !ok || v == "" {
			state, missing = "MISSING", missing+1
		}
		fmt.Fprintf(out, "%-8s %s  (%s)\n", state, n, strings.Join(uses[n], ", "))
	}
	fmt.Fprintf(out, "%d secret(s), %d missing\n", len(names), missing)
	if missing > 0 {
		return exitCode(1)
	}
	return nil
}
