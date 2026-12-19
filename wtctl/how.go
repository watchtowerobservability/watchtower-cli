package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/watchtowerobservability/watchtower-cli/internal/howto"
)

// howMain is `wtctl how "<symptom>"`: the settings, commands and endpoints that match, offline.
func howMain(_ context.Context, args []string, out io.Writer) error {
	q := strings.Join(args, " ")
	if strings.TrimSpace(q) == "" {
		return errors.New(`usage: wtctl how "<symptom>"   (e.g. wtctl how "service is silent on purpose")`)
	}
	hits := howto.Find(q, 5)
	if len(hits) == 0 {
		_, err := fmt.Fprintln(out, "no match; see /docs/how for the full list")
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
