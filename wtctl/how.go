package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
	"github.com/watchtowerobservability/watchtower-cli/internal/howto"
)

// howMain is `wtctl how "<symptom>"`: the settings, commands and endpoints that match, offline.
func howMain(_ context.Context, args []string, out io.Writer) error {
	q := strings.Join(args, " ")
	if strings.TrimSpace(q) == "" {
		return errors.New(`usage: wtctl how "<symptom>"   (e.g. wtctl how "service is silent on purpose"; manifest syntax: wtctl how overlays, wtctl how "status page forEach")`)
	}
	hits := howto.Find(q, 5)
	// a manifest feature is answered with its syntax: files that load and plan as printed
	best, top := -1, 0
	for i, e := range ascode.Examples {
		if n := howto.Score(howto.Entry{ID: e.ID, Keys: e.Keys}, q); n > top {
			best, top = i, n
		}
	}
	if len(hits) > 0 && howto.Score(hits[0], q) > top { // a symptom, not a syntax question
		best = -1
	}
	if best >= 0 {
		if _, err := fmt.Fprint(out, ascode.Examples[best].Text()); err != nil {
			return err
		}
	} else if len(hits) == 0 {
		_, err := fmt.Fprintln(out, "no match; see /docs/how for the full list (manifest syntax: wtctl schema --examples)")
		return err
	}
	for _, e := range hits {
		fmt.Fprintf(out, "%s\n", e.ID)
		if e.Fix != "" {
			fmt.Fprintf(out, "  set:  %s\n", e.Fix)
		}
		if e.Cmd != "" {
			fmt.Fprintf(out, "  run:  %s\n", e.Cmd)
		}
		fmt.Fprintf(out, "  docs: %s\n", e.Doc)
	}
	return nil
}
