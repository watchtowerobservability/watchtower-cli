package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/watchtowerobservability/watchtower-cli/internal/ascode"
)

// planMain is `wtctl plan`: the diff against the live project; exit 0 unless --detailed-exitcode
// is set and changes are planned (then 2, like terraform plan).
func planMain(ctx context.Context, args []string, out io.Writer) error {
	var o asCodeOpts
	fs := o.flags("plan")
	detailed := fs.Bool("detailed-exitcode", false, "exit 2 when the plan has changes")
	exitAlias := fs.Bool("exit-code", false, "alias of --detailed-exitcode")
	empty := fs.Bool("against-empty", false, "plan as if the project held nothing: every object is a create, references resolve to the files' own objects")
	summary := fs.Bool("summary", false, "print only the counts per kind and the total (a plan of all creates is long)")
	format := fs.String("format", "text", "text, markdown (a table per kind with changed fields and --verify results) or json (one object per line, with verify)")
	c, err := o.client(fs, args)
	if err != nil {
		return err
	}
	c.AgainstEmpty = *empty
	plan, err := o.plan(ctx, c)
	if err != nil {
		return err
	}
	verr := o.verifyBefore(ctx, c, plan) // results land on each change, printed below
	if *summary {
		*format = "summary"
	}
	switch *format {
	case "summary":
		fmt.Fprint(out, ascode.Counts(plan, ascode.CountStatusPages(o.file)))
	case "json":
		if err := planJSON(out, plan); err != nil {
			return err
		}
	case "markdown", "md":
		fmt.Fprint(out, planMarkdown(plan))
	case "text", "":
		fmt.Fprint(out, ascode.Summary(plan))
	default:
		return fmt.Errorf("--format %q: want text, markdown or json", *format)
	}
	if verr != nil {
		return verr
	}
	if (*detailed || *exitAlias) && ascode.Count(plan) > 0 {
		return exitCode(2)
	}
	return nil
}

func planJSON(out io.Writer, plan []ascode.Change) error {
	enc := json.NewEncoder(out)
	for _, ch := range plan {
		if err := enc.Encode(map[string]any{"op": ch.Op, "kind": ch.Kind, "name": ch.Name, "fields": ch.Fields,
			"paths": ascode.FieldPaths(ch), "owner": ch.Owner, "verify": ch.Verify, "from": ch.From}); err != nil {
			return err
		}
	}
	return nil
}

// planMarkdown renders the plan for a person or a chat post (F11): a summary line, then a table per
// kind of the objects that change, their fields and --verify results.
func planMarkdown(plan []ascode.Change) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "## Watchtower plan: %d change(s)\n", ascode.Count(plan))
	var order []string
	byKind := map[string][]ascode.Change{}
	for _, ch := range plan {
		if _, seen := byKind[ch.Kind]; !seen {
			order = append(order, ch.Kind)
		}
		byKind[ch.Kind] = append(byKind[ch.Kind], ch)
	}
	cell := func(s []string) string {
		return strings.ReplaceAll(strings.ReplaceAll(strings.Join(s, "<br>"), "|", "\\|"), "\n", " ")
	}
	for _, kind := range order {
		n := map[string]int{}
		var rows []ascode.Change
		for _, ch := range byKind[kind] {
			n[ch.Op]++
			if ch.Op != ascode.OpNoop || len(ch.Verify) > 0 {
				rows = append(rows, ch)
			}
		}
		fmt.Fprintf(&sb, "\n### %s (+%d ~%d -%d =%d)\n", kind, n[ascode.OpCreate], n[ascode.OpUpdate]+n[ascode.OpApply], n[ascode.OpDelete], n[ascode.OpNoop])
		if len(rows) == 0 {
			continue
		}
		sb.WriteString("\n| op | name | fields | verify |\n|---|---|---|---|\n")
		for _, ch := range rows {
			fmt.Fprintf(&sb, "| %s | %s | %s | %s |\n", ch.Op, cell([]string{ch.Name}), cell(ch.Fields), cell(ch.Verify))
		}
	}
	return sb.String()
}
